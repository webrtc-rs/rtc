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
use rtc::interceptor::{
    Interceptor, Packet, Registry, Slot, StreamInfo, TaggedInterceptorEvent, TaggedPacket,
};
use rtc::media_stream::MediaStreamTrack;
use rtc::peer_connection::configuration::RTCConfigurationBuilder;
use rtc::peer_connection::configuration::interceptor_registry::register_default_interceptors;
use rtc::peer_connection::configuration::media_engine::{MIME_TYPE_VP8, MediaEngine};
use rtc::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtc::peer_connection::event::{RTCPeerConnectionEvent, RTCTrackEvent};
use rtc::peer_connection::state::RTCPeerConnectionState;
use rtc::peer_connection::transport::{
    CandidateConfig, CandidateHostConfig, RTCDtlsRole, RTCIceCandidate,
};
use rtc::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtc::rtcp::goodbye::Goodbye;
use rtc::rtcp::receiver_report::ReceiverReport;
use rtc::rtp;
use rtc::rtp_transceiver::rtp_sender::{
    RTCRtpCodec, RTCRtpCodecParameters, RTCRtpCodingParameters, RTCRtpEncodingParameters,
    RtpCodecKind,
};
use rtc::rtp_transceiver::{RTCRtpSenderId, RTCRtpTransceiverDirection, RTCRtpTransceiverId};
use rtc::sansio::Protocol;
use rtc::shared::error::Error;
use rtc::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use rtc::statistics::StatsSelector;
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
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
    RTCRtpCodec::default()
        .with_mime_type(MIME_TYPE_VP8.to_owned())
        .with_clock_rate(90000)
        .with_channels(0)
}

/// Notes the SSRCs that outgoing receiver reports are about.
#[derive(Default)]
struct ReportRecorder {
    reported: Arc<Mutex<Vec<u32>>>,
    read_queue: VecDeque<TaggedPacket>,
    write_queue: VecDeque<TaggedPacket>,
}

impl Protocol<TaggedPacket, TaggedPacket, TaggedInterceptorEvent> for ReportRecorder {
    type Rout = TaggedPacket;
    type Wout = TaggedPacket;
    type Eout = TaggedInterceptorEvent;
    type Error = Error;
    type Time = Instant;

    fn handle_read(&mut self, msg: TaggedPacket) -> rtc::shared::error::Result<()> {
        self.read_queue.push_back(msg);
        Ok(())
    }
    fn poll_read(&mut self) -> Option<TaggedPacket> {
        self.read_queue.pop_front()
    }
    fn handle_write(&mut self, msg: TaggedPacket) -> rtc::shared::error::Result<()> {
        if let Packet::Rtcp(packets) = &msg.message.packet {
            for packet in packets {
                if let Some(report) = packet.as_any().downcast_ref::<ReceiverReport>() {
                    let ssrcs = report.reports.iter().map(|report| report.ssrc);
                    self.reported.lock().unwrap().extend(ssrcs);
                }
            }
        }
        self.write_queue.push_back(msg);
        Ok(())
    }
    fn poll_write(&mut self) -> Option<TaggedPacket> {
        self.write_queue.pop_front()
    }
}

impl Interceptor for ReportRecorder {
    fn bind_local_stream(&mut self, _info: &StreamInfo) {}
    fn unbind_local_stream(&mut self, _info: &StreamInfo) {}
    fn bind_remote_stream(&mut self, _info: &StreamInfo) {}
    fn unbind_remote_stream(&mut self, _info: &StreamInfo) {}
}

struct Side {
    pc: RTCPeerConnection,
    /// The SSRCs its receiver reports were about.
    reported: Arc<Mutex<Vec<u32>>>,
    socket: UdpSocket,
    addr: SocketAddr,
    connected: bool,
}

impl Side {
    async fn new(role: RTCDtlsRole) -> Result<Self> {
        let mut media_engine = MediaEngine::default();
        media_engine.register_codec(
            RTCRtpCodecParameters::default()
                .with_rtp_codec(vp8())
                .with_payload_type(96),
            RtpCodecKind::Video,
        )?;
        let recorder = ReportRecorder::default();
        let reported = recorder.reported.clone();
        let registry = register_default_interceptors(Registry::new(), &mut media_engine)?
            .with(Slot::Wire.app_side(1), recorder);
        let mut pc = RTCPeerConnectionBuilder::new()
            .with_configuration(RTCConfigurationBuilder::new().build())
            .with_setting_engine(
                SettingEngineBuilder::new()
                    .with_answering_dtls_role(role)
                    .build(),
            )
            .with_media_engine(media_engine)
            .with_interceptor_registry(registry)
            .build(Instant::now())?;
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        let addr = socket.local_addr()?;
        let candidate = CandidateHostConfig::default()
            .with_base_config(
                CandidateConfig::default()
                    .with_network("udp".to_owned())
                    .with_address(addr.ip().to_string())
                    .with_port(addr.port())
                    .with_component(1),
            )
            .new_candidate_host()?;
        pc.add_local_candidate(RTCIceCandidate::from(&candidate).to_json()?)?;
        Ok(Self {
            pc,
            reported,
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
        self.pc.handle_read(TaggedBytesMut::new(
            Instant::now(),
            TransportContext::new(self.addr, peer_addr, TransportProtocol::UDP),
            BytesMut::from(buf),
        ))?;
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

fn track(id: &str, ssrc: u32) -> MediaStreamTrack {
    MediaStreamTrack::new(
        "stream".to_owned(),
        id.to_owned(),
        id.to_owned(),
        RtpCodecKind::Video,
        vec![
            RTCRtpEncodingParameters::default()
                .with_rtp_coding_parameters(RTCRtpCodingParameters::default().with_ssrc(ssrc))
                .with_codec(vp8()),
        ],
    )
}

impl Pair {
    async fn connected() -> Result<Self> {
        let mut offerer = Side::new(RTCDtlsRole::Server).await?;
        let answerer = Side::new(RTCDtlsRole::Client).await?;
        let ssrc = rand::random::<u32>();
        let sender = offerer.pc.add_track(track("video", ssrc))?;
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
            rtp::packet::Packet::new(
                rtp::header::Header::default()
                    .with_version(2)
                    .with_payload_type(payload_type)
                    .with_sequence_number(sequence)
                    .with_timestamp(sequence as u32 * 3000)
                    .with_ssrc(ssrc),
                bytes::Bytes::from(vec![0xAA; 200]),
            ),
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
                    RTCTrackEvent::OnEnded(id) => Track::Close(id),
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
            vec![Box::new(
                Goodbye::default()
                    .with_sources(vec![ssrc])
                    .with_reason(bytes::Bytes::new()),
            )],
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

/// A section that is used again for another track leaves nothing of the first one behind: no
/// receiver reports and no stats.
#[tokio::test]
async fn a_replaced_track_is_released() -> Result<()> {
    let mut pair = Pair::connected().await?;
    let (old, new) = (pair.ssrc, pair.ssrc.wrapping_add(1));

    pair.offerer.pc.remove_track(pair.sender)?;
    pair.sender = pair.offerer.pc.add_track(track("second", new))?;
    pair.ssrc = new;
    pair.negotiate()?;

    pair.answerer.reported.lock().unwrap().clear();
    pair.run(true, |p| p.answerer.reported.lock().unwrap().contains(&new))
        .await?;
    let reported = pair.answerer.reported.lock().unwrap().clone();
    ensure!(!reported.contains(&old), "reports on {reported:?}");

    let now = Instant::now();
    let sent = pair.offerer.pc.get_stats(now, StatsSelector::None);
    let sent: Vec<u32> = sent
        .outbound_rtp_streams()
        .map(|stream| stream.sent_rtp_stream_stats.rtp_stream_stats.ssrc)
        .collect();
    ensure!(sent == [new], "outbound stats of {sent:?}");
    let received = pair.answerer.pc.get_stats(now, StatsSelector::None);
    let received: Vec<u32> = received
        .inbound_rtp_streams()
        .map(|stream| stream.received_rtp_stream_stats.rtp_stream_stats.ssrc)
        .collect();
    ensure!(received == [new], "inbound stats of {received:?}");
    Ok(())
}
