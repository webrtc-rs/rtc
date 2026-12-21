//! `RTCRtpSender::replace_track` (webrtc#1006, W3C webrtc-pc `replaceTrack`).
//!
//! A sender switches tracks without renegotiation: the replacement is sent on the RTP streams
//! already negotiated, so it must carry the sender's SSRCs and RIDs, or leave them unset to take
//! the sender's, and the remote keeps the track it has. A track that cannot be sent without
//! renegotiation, or of another kind, is refused.
//!
//! Each case connects an offerer sending VP8, with RTX, to an answerer over loopback UDP. The
//! offerer's track names no RTX SSRC, so the sender mints one.

use anyhow::{Result, bail, ensure};
use bytes::BytesMut;
use rtc::media_stream::MediaStreamTrack;
use rtc::peer_connection::configuration::RTCConfigurationBuilder;
use rtc::peer_connection::configuration::media_engine::{
    MIME_TYPE_RTX, MIME_TYPE_VP8, MediaEngine,
};
use rtc::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtc::peer_connection::event::{RTCPeerConnectionEvent, RTCTrackEvent};
use rtc::peer_connection::message::RTCMessage;
use rtc::peer_connection::state::RTCPeerConnectionState;
use rtc::peer_connection::transport::{
    CandidateConfig, CandidateHostConfig, RTCDtlsRole, RTCIceCandidate,
};
use rtc::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtc::rtp;
use rtc::rtp_transceiver::RTCRtpSenderId;
use rtc::rtp_transceiver::rtp_sender::{
    RTCRtpCodec, RTCRtpCodecParameters, RTCRtpCodingParameters, RTCRtpEncodingParameters,
    RTCRtpRtxParameters, RtpCodecKind,
};
use rtc::sansio::Protocol;
use rtc::shared::error::Error;
use rtc::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

/// The answerer's track events, reduced to what these cases check.
#[derive(Debug, Clone, PartialEq)]
enum Track {
    Open(String),
    Mute(String),
    Unmute(String),
    Close(String),
}

fn vp8() -> RTCRtpCodec {
    RTCRtpCodec {
        mime_type: MIME_TYPE_VP8.to_owned(),
        clock_rate: 90000,
        channels: 0,
        sdp_fmtp_line: String::new(),
        rtcp_feedback: vec![],
    }
}

struct Side {
    pc: RTCPeerConnection,
    socket: UdpSocket,
    addr: SocketAddr,
    connected: bool,
}

impl Side {
    async fn new(role: RTCDtlsRole) -> Result<Self> {
        let mut media_engine = MediaEngine::default();
        media_engine.register_codec(
            RTCRtpCodecParameters {
                rtp_codec: vp8(),
                payload_type: 96,
            },
            RtpCodecKind::Video,
        )?;
        media_engine.register_codec(
            RTCRtpCodecParameters {
                rtp_codec: RTCRtpCodec {
                    mime_type: MIME_TYPE_RTX.to_owned(),
                    clock_rate: 90000,
                    channels: 0,
                    sdp_fmtp_line: "apt=96".to_owned(),
                    rtcp_feedback: vec![],
                },
                payload_type: 97,
            },
            RtpCodecKind::Video,
        )?;
        let mut pc = RTCPeerConnectionBuilder::new()
            .with_configuration(RTCConfigurationBuilder::new().build())
            .with_setting_engine(
                SettingEngineBuilder::new()
                    .with_answering_dtls_role(role)
                    .build(),
            )
            .with_media_engine(media_engine)
            .build(Instant::now())?;
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        let addr = socket.local_addr()?;
        let candidate = CandidateHostConfig {
            base_config: CandidateConfig {
                network: "udp".to_owned(),
                address: addr.ip().to_string(),
                port: addr.port(),
                component: 1,
                ..Default::default()
            },
            ..Default::default()
        }
        .new_candidate_host()?;
        pc.add_local_candidate(RTCIceCandidate::from(&candidate).to_json()?)?;
        Ok(Self {
            pc,
            socket,
            addr,
            connected: false,
        })
    }

    async fn flush(&mut self) -> Result<()> {
        while let Some(msg) = self.pc.poll_write() {
            self.socket
                .send_to(&msg.message, msg.transport.peer_addr)
                .await?;
        }
        Ok(())
    }

    fn read(&mut self, buf: &[u8], peer_addr: SocketAddr) -> Result<()> {
        self.pc.handle_read(TaggedBytesMut {
            now: Instant::now(),
            transport: TransportContext {
                local_addr: self.addr,
                peer_addr,
                ecn: None,
                transport_protocol: TransportProtocol::UDP,
            },
            message: BytesMut::from(buf),
        })?;
        Ok(())
    }
}

/// An offerer sending one VP8 track to an answerer.
struct Pair {
    offerer: Side,
    answerer: Side,
    sender: RTCRtpSenderId,
    ssrc: u32,
    sequence: u16,
    /// The answerer's track events so far.
    events: Vec<Track>,
    /// RTP packets the answerer's application received.
    received: usize,
}

impl Pair {
    async fn connected() -> Result<Self> {
        let mut offerer = Side::new(RTCDtlsRole::Server).await?;
        let answerer = Side::new(RTCDtlsRole::Client).await?;
        let ssrc = rand::random::<u32>();
        let sender = offerer.pc.add_track(MediaStreamTrack::new(
            "stream".to_owned(),
            "video".to_owned(),
            "video".to_owned(),
            RtpCodecKind::Video,
            vec![RTCRtpEncodingParameters {
                rtp_coding_parameters: RTCRtpCodingParameters {
                    ssrc: Some(ssrc),
                    ..Default::default()
                },
                codec: vp8(),
                ..Default::default()
            }],
        ))?;
        let mut pair = Self {
            offerer,
            answerer,
            sender,
            ssrc,
            sequence: 0,
            events: vec![],
            received: 0,
        };
        pair.negotiate()?;
        pair.run(true, |p| {
            p.offerer.connected && p.answerer.connected && p.received >= 10
        })
        .await?;
        ensure!(
            pair.events == [Track::Open("video".into())],
            "after connecting: {:?}",
            pair.events
        );
        Ok(pair)
    }

    /// An offer from the offerer and the answerer's answer.
    fn negotiate(&mut self) -> Result<()> {
        let now = Instant::now();
        let offer = self.offerer.pc.create_offer(None)?;
        self.offerer.pc.set_local_description(now, offer.clone())?;
        self.answerer.pc.set_remote_description(now, offer)?;
        let answer = self.answerer.pc.create_answer(None)?;
        self.answerer
            .pc
            .set_local_description(now, answer.clone())?;
        self.offerer.pc.set_remote_description(now, answer)?;
        Ok(())
    }

    fn send_rtp(&mut self) -> Result<()> {
        self.sequence = self.sequence.wrapping_add(1);
        let (sequence, ssrc) = (self.sequence, self.ssrc);
        let Some(mut sender) = self.offerer.pc.rtp_sender(self.sender) else {
            bail!("no sender");
        };
        let payload_type = sender.get_parameters().rtp_parameters.codecs[0].payload_type;
        sender.write_rtp(
            Instant::now(),
            rtp::packet::Packet {
                header: rtp::header::Header {
                    version: 2,
                    payload_type,
                    sequence_number: sequence,
                    timestamp: sequence as u32 * 3000,
                    ssrc,
                    ..Default::default()
                },
                payload: bytes::Bytes::from(vec![0xAA; 200]),
            },
        )?;
        Ok(())
    }

    fn drain_events(&mut self) -> Result<()> {
        while let Some(event) = self.offerer.pc.poll_event() {
            if let RTCPeerConnectionEvent::OnConnectionStateChangeEvent(state) = event {
                ensure!(state != RTCPeerConnectionState::Failed, "offerer failed");
                self.offerer.connected |= state == RTCPeerConnectionState::Connected;
            }
        }
        while let Some(event) = self.answerer.pc.poll_event() {
            match event {
                RTCPeerConnectionEvent::OnConnectionStateChangeEvent(state) => {
                    ensure!(state != RTCPeerConnectionState::Failed, "answerer failed");
                    self.answerer.connected |= state == RTCPeerConnectionState::Connected;
                }
                RTCPeerConnectionEvent::OnTrack(track) => self.events.push(match track {
                    RTCTrackEvent::OnOpen(init) => Track::Open(init.track_id),
                    RTCTrackEvent::OnMute(id) => Track::Mute(id),
                    RTCTrackEvent::OnUnmute(id) => Track::Unmute(id),
                    RTCTrackEvent::OnClose(id) => Track::Close(id),
                    other => bail!("unexpected track event {other:?}"),
                }),
                _ => {}
            }
        }
        while let Some(message) = self.answerer.pc.poll_read() {
            if let RTCMessage::RtpPacket(..) = message.message {
                self.received += 1;
            }
        }
        while self.offerer.pc.poll_read().is_some() {}
        Ok(())
    }

    /// Drives both peers, sending RTP every 10 ms if `send`, until `done` or 10 seconds.
    async fn run(&mut self, send: bool, done: impl Fn(&Self) -> bool) -> Result<()> {
        let (mut offerer_buf, mut answerer_buf) = (vec![0u8; 2000], vec![0u8; 2000]);
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut next_send = Instant::now();
        loop {
            self.offerer.flush().await?;
            self.answerer.flush().await?;
            self.drain_events()?;
            if done(self) {
                return Ok(());
            }
            ensure!(
                Instant::now() < deadline,
                "timed out; answerer track events {:?}, {} RTP received",
                self.events,
                self.received
            );
            if send && self.offerer.connected && Instant::now() >= next_send {
                self.send_rtp()?;
                next_send = Instant::now() + Duration::from_millis(10);
                continue;
            }
            let now = Instant::now();
            let wake = [
                self.offerer.pc.poll_timeout(),
                self.answerer.pc.poll_timeout(),
                Some(now + Duration::from_millis(10)),
            ]
            .into_iter()
            .flatten()
            .min()
            .unwrap_or(now);
            tokio::select! {
                _ = tokio::time::sleep(wake.saturating_duration_since(now)) => {
                    self.offerer.pc.handle_timeout(Instant::now())?;
                    self.answerer.pc.handle_timeout(Instant::now())?;
                }
                res = self.offerer.socket.recv_from(&mut offerer_buf) => {
                    let (n, from) = res?;
                    self.offerer.read(&offerer_buf[..n], from)?;
                }
                res = self.answerer.socket.recv_from(&mut answerer_buf) => {
                    let (n, from) = res?;
                    self.answerer.read(&answerer_buf[..n], from)?;
                }
            }
        }
    }
}

/// A track the offerer can send in place of its first one: `id`, in stream `stream`, of `kind`,
/// on `ssrc`.
fn track(id: &str, stream: &str, kind: RtpCodecKind, ssrc: u32) -> MediaStreamTrack {
    coded(
        id,
        stream,
        kind,
        RTCRtpCodingParameters {
            ssrc: Some(ssrc),
            ..Default::default()
        },
    )
}

/// Like [`track`], on the given SSRCs.
fn coded(
    id: &str,
    stream: &str,
    kind: RtpCodecKind,
    rtp_coding_parameters: RTCRtpCodingParameters,
) -> MediaStreamTrack {
    MediaStreamTrack::new(
        stream.to_owned(),
        id.to_owned(),
        id.to_owned(),
        kind,
        vec![RTCRtpEncodingParameters {
            rtp_coding_parameters,
            codec: vp8(),
            ..Default::default()
        }],
    )
}

impl Pair {
    fn replace(&mut self, track: MediaStreamTrack) -> rtc::shared::error::Result<()> {
        let Some(mut sender) = self.offerer.pc.rtp_sender(self.sender) else {
            return Err(Error::ErrRTPSenderNotExisted);
        };
        sender.replace_track(track)
    }

    fn sender_track_id(&mut self) -> Option<String> {
        let sender = self.offerer.pc.rtp_sender(self.sender)?;
        Some(sender.track().track_id().clone())
    }

    /// The SSRC and RTX SSRC of the track the sender is sending.
    fn sender_ssrcs(&mut self) -> Option<(Option<u32>, Option<u32>)> {
        let sender = self.offerer.pc.rtp_sender(self.sender)?;
        let parameters = &sender.track().codings().first()?.rtp_coding_parameters;
        Some((parameters.ssrc, parameters.rtx.as_ref().map(|rtx| rtx.ssrc)))
    }
}

#[tokio::test]
async fn a_track_on_the_senders_ssrc_replaces_it_without_renegotiation() -> Result<()> {
    let mut pair = Pair::connected().await?;
    let ssrc = pair.ssrc;
    let sent = pair.sender_ssrcs();
    ensure!(
        matches!(sent, Some((Some(_), Some(_)))),
        "the sender minted no RTX SSRC: {sent:?}"
    );

    // The replacement names no RTX SSRC, so it takes the sender's.
    pair.replace(track("camera", "other", RtpCodecKind::Video, ssrc))?;
    ensure!(pair.sender_track_id().as_deref() == Some("camera"));
    ensure!(pair.sender_ssrcs() == sent, "{:?}", pair.sender_ssrcs());

    let before = pair.received;
    pair.run(true, |p| p.received >= before + 10).await?;
    ensure!(
        pair.events == [Track::Open("video".into())],
        "the remote keeps its track: {:?}",
        pair.events
    );

    // A later renegotiation keeps the sender's msid, so the remote still has the one track.
    let offer = pair.offerer.pc.create_offer(None)?;
    ensure!(
        offer.sdp.contains("a=msid:stream video"),
        "offer after replacing:\n{}",
        offer.sdp
    );
    pair.negotiate()?;
    let before = pair.received;
    pair.run(true, |p| p.received >= before + 10).await?;
    ensure!(
        pair.events == [Track::Open("video".into())],
        "after renegotiating: {:?}",
        pair.events
    );
    Ok(())
}

#[tokio::test]
async fn a_track_on_another_ssrc_is_refused() -> Result<()> {
    let mut pair = Pair::connected().await?;
    let other = pair.ssrc.wrapping_add(1);
    let result = pair.replace(track("camera", "stream", RtpCodecKind::Video, other));
    ensure!(
        result == Err(Error::ErrRTPSenderNewTrackHasIncorrectEnvelope),
        "{result:?}"
    );
    ensure!(pair.sender_track_id().as_deref() == Some("video"));
    Ok(())
}

#[tokio::test]
async fn a_track_of_another_kind_is_refused() -> Result<()> {
    let mut pair = Pair::connected().await?;
    let ssrc = pair.ssrc;
    let result = pair.replace(track("mic", "stream", RtpCodecKind::Audio, ssrc));
    ensure!(
        result == Err(Error::ErrRTPSenderNewTrackHasIncorrectKind),
        "{result:?}"
    );
    ensure!(pair.sender_track_id().as_deref() == Some("video"));
    Ok(())
}

#[tokio::test]
async fn a_track_with_the_senders_ssrcs_replaces_it() -> Result<()> {
    let mut pair = Pair::connected().await?;
    let sent = pair.sender_ssrcs();
    let Some((Some(ssrc), Some(rtx))) = sent else {
        bail!("the sender minted no RTX SSRC: {sent:?}");
    };
    let camera = RTCRtpCodingParameters {
        ssrc: Some(ssrc),
        rtx: Some(RTCRtpRtxParameters { ssrc: rtx }),
        ..Default::default()
    };
    // And a track that leaves its SSRC unset takes the sender's too.
    let unset = RTCRtpCodingParameters::default();
    for parameters in [camera, unset] {
        pair.replace(coded("camera", "stream", RtpCodecKind::Video, parameters))?;
        ensure!(pair.sender_ssrcs() == sent, "{:?}", pair.sender_ssrcs());
    }
    let before = pair.received;
    pair.run(true, |p| p.received >= before + 10).await?;
    Ok(())
}

#[tokio::test]
async fn a_track_on_another_rtx_ssrc_is_refused() -> Result<()> {
    let mut pair = Pair::connected().await?;
    let sent = pair.sender_ssrcs();
    let Some((Some(ssrc), Some(rtx))) = sent else {
        bail!("the sender minted no RTX SSRC: {sent:?}");
    };
    let result = pair.replace(coded(
        "camera",
        "stream",
        RtpCodecKind::Video,
        RTCRtpCodingParameters {
            ssrc: Some(ssrc),
            rtx: Some(RTCRtpRtxParameters {
                ssrc: rtx.wrapping_add(1),
            }),
            ..Default::default()
        },
    ));
    ensure!(
        result == Err(Error::ErrRTPSenderNewTrackHasIncorrectEnvelope),
        "{result:?}"
    );
    ensure!(pair.sender_track_id().as_deref() == Some("video"));
    ensure!(pair.sender_ssrcs() == sent);
    Ok(())
}
