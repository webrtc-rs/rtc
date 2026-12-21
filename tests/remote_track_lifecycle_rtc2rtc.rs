//! A remote track's life after it opens: muted, unmuted and ended (rtc#382).
//!
//! W3C webrtc-pc gives a received track two ways to stop. A session description that stops this
//! side receiving on its transceiver, or an RTCP BYE for one of its SSRCs, **mutes** it ("process
//! the removal of a remote track"); media arriving again on a transceiver that can receive
//! **unmutes** it. Stopping the transceiver ends it for good, whether through
//! `RTCRtpTransceiver::stop`, a description that rejects its media section, or closing the peer
//! connection ("stop sending and receiving", which "fires an event").
//!
//! Each case connects an offerer sending VP8 to an answerer over loopback UDP and checks the
//! answerer's track events, in order.

use anyhow::{Result, bail, ensure};
use bytes::BytesMut;
use rtc::media_stream::MediaStreamTrack;
use rtc::peer_connection::configuration::RTCConfigurationBuilder;
use rtc::peer_connection::configuration::media_engine::{MIME_TYPE_VP8, MediaEngine};
use rtc::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtc::peer_connection::event::{RTCPeerConnectionEvent, RTCTrackEvent};
use rtc::peer_connection::state::RTCPeerConnectionState;
use rtc::peer_connection::transport::{
    CandidateConfig, CandidateHostConfig, RTCDtlsRole, RTCIceCandidate,
};
use rtc::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtc::rtcp::goodbye::Goodbye;
use rtc::rtp;
use rtc::rtp_transceiver::rtp_sender::{
    RTCRtpCodec, RTCRtpCodecParameters, RTCRtpCodingParameters, RTCRtpEncodingParameters,
    RtpCodecKind,
};
use rtc::rtp_transceiver::{RTCRtpSenderId, RTCRtpTransceiverDirection, RTCRtpTransceiverId};
use rtc::sansio::Protocol;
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

    fn offerer_transceiver(&self) -> RTCRtpTransceiverId {
        self.sender.into()
    }

    fn answerer_transceiver(&mut self) -> Result<RTCRtpTransceiverId> {
        match self.answerer.pc.get_transceivers().next() {
            Some(id) => Ok(id),
            None => bail!("the answerer has no transceiver"),
        }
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
            if let rtc::peer_connection::message::RTCMessage::RtpPacket(..) = message.message {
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

    /// Lets traffic settle for `ms` with no condition to meet.
    async fn settle(&mut self, send: bool, ms: u64) -> Result<()> {
        let until = Instant::now() + Duration::from_millis(ms);
        self.run(send, move |_| Instant::now() >= until).await
    }
}

fn video() -> String {
    "video".into()
}

#[tokio::test]
async fn a_remote_inactive_direction_mutes_and_resuming_unmutes() -> Result<()> {
    let mut pair = Pair::connected().await?;

    let transceiver = pair.offerer_transceiver();
    pair.offerer
        .pc
        .rtp_transceiver(transceiver)
        .unwrap()
        .set_direction(RTCRtpTransceiverDirection::Inactive);
    pair.negotiate()?;
    pair.settle(false, 300).await?;
    ensure!(
        pair.events == [Track::Open(video()), Track::Mute(video())],
        "inactive: {:?}",
        pair.events
    );

    // A second description that keeps it inactive does not mute it again.
    pair.negotiate()?;
    pair.settle(false, 200).await?;
    ensure!(pair.events.len() == 2, "renegotiated: {:?}", pair.events);

    pair.offerer
        .pc
        .rtp_transceiver(transceiver)
        .unwrap()
        .set_direction(RTCRtpTransceiverDirection::Sendonly);
    pair.negotiate()?;
    pair.run(true, |p| p.events.len() >= 3).await?;
    pair.settle(true, 200).await?;
    ensure!(
        pair.events
            == [
                Track::Open(video()),
                Track::Mute(video()),
                Track::Unmute(video())
            ],
        "resumed: {:?}",
        pair.events
    );
    Ok(())
}

#[tokio::test]
async fn a_remote_recvonly_direction_mutes() -> Result<()> {
    let mut pair = Pair::connected().await?;
    let transceiver = pair.offerer_transceiver();
    pair.offerer
        .pc
        .rtp_transceiver(transceiver)
        .unwrap()
        .set_direction(RTCRtpTransceiverDirection::Recvonly);
    pair.negotiate()?;
    pair.settle(false, 300).await?;
    ensure!(
        pair.events == [Track::Open(video()), Track::Mute(video())],
        "{:?}",
        pair.events
    );
    Ok(())
}

#[tokio::test]
async fn an_rtcp_bye_mutes_and_media_unmutes() -> Result<()> {
    let mut pair = Pair::connected().await?;
    let ssrc = pair.ssrc;
    pair.offerer
        .pc
        .rtp_sender(pair.sender)
        .unwrap()
        .write_rtcp(
            Instant::now(),
            vec![Box::new(Goodbye {
                sources: vec![ssrc],
                reason: bytes::Bytes::new(),
            })],
        )?;
    pair.run(false, |p| p.events.len() >= 2).await?;
    ensure!(
        pair.events == [Track::Open(video()), Track::Mute(video())],
        "BYE: {:?}",
        pair.events
    );

    pair.run(true, |p| p.events.len() >= 3).await?;
    ensure!(
        pair.events[2] == Track::Unmute(video()),
        "media after BYE: {:?}",
        pair.events
    );
    Ok(())
}

#[tokio::test]
async fn stopping_the_receiving_transceiver_ends_the_track_once() -> Result<()> {
    let mut pair = Pair::connected().await?;
    let transceiver = pair.answerer_transceiver()?;
    pair.answerer
        .pc
        .rtp_transceiver(transceiver)
        .unwrap()
        .stop()?;
    pair.settle(true, 200).await?;
    ensure!(
        pair.events == [Track::Open(video()), Track::Close(video())],
        "stopped: {:?}",
        pair.events
    );

    // Negotiating the stop rejects the section; the track has already ended.
    let now = Instant::now();
    let offer = pair.answerer.pc.create_offer(None)?;
    pair.answerer.pc.set_local_description(now, offer.clone())?;
    pair.offerer.pc.set_remote_description(now, offer)?;
    let answer = pair.offerer.pc.create_answer(None)?;
    pair.offerer.pc.set_local_description(now, answer.clone())?;
    pair.answerer.pc.set_remote_description(now, answer)?;
    pair.settle(false, 200).await?;
    ensure!(
        pair.events.len() == 2,
        "after negotiating: {:?}",
        pair.events
    );
    Ok(())
}

#[tokio::test]
async fn a_remote_rejection_ends_the_track() -> Result<()> {
    let mut pair = Pair::connected().await?;
    let transceiver = pair.offerer_transceiver();
    pair.offerer
        .pc
        .rtp_transceiver(transceiver)
        .unwrap()
        .stop()?;
    pair.negotiate()?;
    pair.settle(false, 300).await?;
    ensure!(
        pair.events == [Track::Open(video()), Track::Close(video())],
        "rejected: {:?}",
        pair.events
    );
    Ok(())
}

#[tokio::test]
async fn closing_the_peer_connection_ends_the_track() -> Result<()> {
    let mut pair = Pair::connected().await?;
    pair.answerer.pc.close(Instant::now())?;
    pair.drain_events()?;
    ensure!(
        pair.events == [Track::Open(video()), Track::Close(video())],
        "closed: {:?}",
        pair.events
    );
    Ok(())
}

#[tokio::test]
async fn a_track_that_never_opened_ends_without_an_event() -> Result<()> {
    let mut offerer = Side::new(RTCDtlsRole::Server).await?;
    let mut answerer = Side::new(RTCDtlsRole::Client).await?;
    offerer
        .pc
        .add_transceiver_from_kind(RtpCodecKind::Video, None)?;
    let now = Instant::now();
    let offer = offerer.pc.create_offer(None)?;
    offerer.pc.set_local_description(now, offer.clone())?;
    answerer.pc.set_remote_description(now, offer)?;
    let answer = answerer.pc.create_answer(None)?;
    answerer.pc.set_local_description(now, answer)?;
    let id = answerer.pc.get_transceivers().next().unwrap();
    answerer.pc.rtp_transceiver(id).unwrap().stop()?;
    answerer.pc.close(now)?;
    while let Some(event) = answerer.pc.poll_event() {
        if let RTCPeerConnectionEvent::OnTrack(track) = event {
            bail!("unexpected {track:?} for a track that never opened");
        }
    }
    Ok(())
}
