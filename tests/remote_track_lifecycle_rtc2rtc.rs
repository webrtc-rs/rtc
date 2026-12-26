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
use rtc::peer_connection::configuration::media_engine::{
    MIME_TYPE_RTX, MIME_TYPE_VP8, MediaEngine,
};
use rtc::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtc::peer_connection::event::{RTCPeerConnectionEvent, RTCTrackEvent};
use rtc::peer_connection::sdp::RTCSessionDescription;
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
    RTCRtpRtxParameters, RtpCodecKind,
};
use rtc::rtp_transceiver::{
    RTCRtpSenderId, RTCRtpTransceiverDirection, RTCRtpTransceiverId, RTCRtpTransceiverInit,
};
use rtc::sansio::Protocol;
use rtc::shared::error::Error;
use rtc::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use rtc::statistics::StatsSelector;
use std::collections::{BTreeSet, VecDeque};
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

/// Notes the SSRCs that outgoing receiver reports are about, and those of the bound remote streams.
#[derive(Default)]
struct ReportRecorder {
    reported: Arc<Mutex<Vec<u32>>>,
    bound: Arc<Mutex<BTreeSet<u32>>>,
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
    fn bind_remote_stream(&mut self, info: &StreamInfo) {
        self.bound.lock().unwrap().insert(info.ssrc);
    }
    fn unbind_remote_stream(&mut self, info: &StreamInfo) {
        self.bound.lock().unwrap().remove(&info.ssrc);
    }
}

struct Side {
    pc: RTCPeerConnection,
    /// The SSRCs its receiver reports were about.
    reported: Arc<Mutex<Vec<u32>>>,
    /// The SSRCs of the remote streams its interceptors have.
    bound: Arc<Mutex<BTreeSet<u32>>>,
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
        media_engine.register_codec(
            RTCRtpCodecParameters::default()
                .with_rtp_codec(
                    RTCRtpCodec::default()
                        .with_mime_type(MIME_TYPE_RTX.to_owned())
                        .with_clock_rate(90000)
                        .with_sdp_fmtp_line("apt=96".to_owned()),
                )
                .with_payload_type(97),
            RtpCodecKind::Video,
        )?;
        let recorder = ReportRecorder::default();
        let (reported, bound) = (recorder.reported.clone(), recorder.bound.clone());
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
            bound,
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
        self.negotiate_edited(str::to_owned)
    }

    /// As `negotiate`, but what reaches the answerer is `edit` of the offer.
    fn negotiate_edited(&mut self, edit: impl Fn(&str) -> String) -> Result<()> {
        let now = Instant::now();
        let offer = self.offerer.pc.create_offer(None)?;
        self.offerer.pc.set_local_description(now, offer.clone())?;
        let offer = RTCSessionDescription::offer(edit(&offer.sdp))?;
        self.answerer.pc.set_remote_description(now, offer)?;
        let answer = self.answerer.pc.create_answer(None)?;
        self.answerer
            .pc
            .set_local_description(now, answer.clone())?;
        self.offerer.pc.set_remote_description(now, answer)?;
        Ok(())
    }

    /// SSRC and packet count of each of the offerer's outbound streams in the stats, by SSRC.
    fn sent_stats(&mut self) -> Vec<(u32, u64)> {
        let stats = (self.offerer.pc).get_stats(Instant::now(), StatsSelector::None);
        let mut streams: Vec<_> = stats
            .outbound_rtp_streams()
            .map(|stream| &stream.sent_rtp_stream_stats)
            .map(|s| (s.rtp_stream_stats.ssrc, s.packets_sent.unwrap_or_default()))
            .collect();
        streams.sort_unstable();
        streams
    }

    /// SSRC and packet count of each of the answerer's inbound streams in the stats, by SSRC.
    fn received_stats(&mut self) -> Vec<(u32, u64)> {
        let stats = (self.answerer.pc).get_stats(Instant::now(), StatsSelector::None);
        let mut streams: Vec<_> = stats
            .inbound_rtp_streams()
            .map(|stream| &stream.received_rtp_stream_stats)
            .map(|s| {
                (
                    s.rtp_stream_stats.ssrc,
                    s.packets_received.unwrap_or_default(),
                )
            })
            .collect();
        streams.sort_unstable();
        streams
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

    let sent = pair.sent_stats();
    ensure!(matches!(sent[..], [(ssrc, _)] if ssrc == new), "{sent:?}");
    let received = pair.received_stats();
    ensure!(
        matches!(received[..], [(ssrc, _)] if ssrc == new),
        "{received:?}"
    );
    Ok(())
}

/// The RTX stream of a replaced track is released too when the same offer no longer has RTX.
#[tokio::test]
async fn a_replaced_track_is_released_with_its_rtx_stream() -> Result<()> {
    let mut pair = Pair::connected().await?;
    ensure!(pair.answerer.bound.lock().unwrap().len() == 2);

    pair.offerer.pc.remove_track(pair.sender)?;
    let new = pair.ssrc.wrapping_add(1);
    pair.sender = pair.offerer.pc.add_track(track("second", new))?;
    pair.negotiate_edited(|offer| {
        let is_rtx = |line: &str| {
            line.starts_with("a=rtpmap:97")
                || line.starts_with("a=fmtp:97")
                || line.starts_with("a=rtcp-fb:97")
                || line.starts_with("a=ssrc-group:FID")
        };
        let lines = offer.split_inclusive("\r\n").filter(|line| !is_rtx(line));
        lines
            .collect::<String>()
            .replace("UDP/TLS/RTP/SAVPF 96 97", "UDP/TLS/RTP/SAVPF 96")
    })?;
    let bound = pair.answerer.bound.lock().unwrap().clone();
    ensure!(bound.is_empty(), "still bound: {bound:?}");
    Ok(())
}

/// Without its track the transceiver only stops sending, which does not delete stats (W3C
/// webrtc-stats section 8.1): the counters go on when the stream is back.
#[tokio::test]
async fn removing_a_track_keeps_its_stats() -> Result<()> {
    let mut pair = Pair::connected().await?;
    let sent = pair.sent_stats();

    pair.offerer.pc.remove_track(pair.sender)?;
    pair.negotiate()?;
    assert_eq!(pair.sent_stats(), sent);

    pair.sender = pair.offerer.pc.add_track(track("video", pair.ssrc))?;
    pair.negotiate()?;
    assert_eq!(pair.sent_stats(), sent);
    let received = pair.received;
    pair.run(true, |p| p.received > received).await?;
    assert!(pair.sent_stats()[0].1 > sent[0].1);
    Ok(())
}

/// A stream that another transceiver takes over keeps its stats, also when the first one gets
/// another stream.
#[tokio::test]
async fn tracks_that_swap_sections_keep_their_stats() -> Result<()> {
    let mut pair = Pair::connected().await?;
    let other = pair.ssrc.wrapping_add(1);
    let other_sender = pair.offerer.pc.add_track(track("other", other))?;
    pair.negotiate()?;
    let (sent, received) = (pair.sent_stats(), pair.received_stats());
    assert_eq!(sent.len(), 2);

    pair.offerer.pc.remove_track(pair.sender)?;
    pair.offerer.pc.remove_track(other_sender)?;
    pair.offerer.pc.add_track(track("other", other))?;
    pair.sender = pair.offerer.pc.add_track(track("video", pair.ssrc))?;
    pair.negotiate()?;
    assert_eq!(pair.sent_stats(), sent);
    assert_eq!(pair.received_stats(), received);
    Ok(())
}

#[tokio::test]
async fn a_stopped_transceiver_has_no_stats() -> Result<()> {
    let mut pair = Pair::connected().await?;
    let id = pair.offerer_transceiver();
    let mut transceiver = pair.offerer.pc.rtp_transceiver(id).expect("transceiver");
    transceiver.stop()?;
    pair.negotiate()?;
    assert_eq!(pair.sent_stats(), []);
    assert_eq!(pair.received_stats(), []);
    Ok(())
}

/// Only the stream of a simulcast layer that is dropped ends (W3C webrtc-stats section 8.1).
#[tokio::test]
async fn dropping_a_simulcast_layer_keeps_the_others() -> Result<()> {
    const LAYERS: [(&str, u32); 3] = [("low", 11), ("mid", 22), ("high", 33)];
    let codings = LAYERS.map(|(rid, ssrc)| {
        RTCRtpEncodingParameters::default()
            .with_rtp_coding_parameters(
                RTCRtpCodingParameters::default()
                    .with_ssrc(ssrc)
                    .with_rid(rid.to_owned()),
            )
            .with_codec(vp8())
    });
    let mut offerer = Side::new(RTCDtlsRole::Server).await?;
    let sender = offerer.pc.add_track(MediaStreamTrack::new(
        "stream".to_owned(),
        "video".to_owned(),
        "video".to_owned(),
        RtpCodecKind::Video,
        codings.to_vec(),
    ))?;
    let mut pair = Pair {
        offerer,
        answerer: Side::new(RTCDtlsRole::Client).await?,
        sender,
        ssrc: 0,
        sequence: 0,
        events: vec![],
        received: 0,
    };
    pair.negotiate()?;
    pair.run(false, |p| p.offerer.connected && p.answerer.connected)
        .await?;

    for (rid, ssrc) in LAYERS {
        let mut sender = pair.offerer.pc.rtp_sender(sender).expect("sender");
        let mut header = rtp::header::Header::default()
            .with_version(2)
            .with_payload_type(96)
            .with_sequence_number(1)
            .with_ssrc(ssrc);
        for extension in sender
            .get_parameters()
            .rtp_parameters
            .header_extensions
            .clone()
        {
            let value = match extension.uri.as_str() {
                "urn:ietf:params:rtp-hdrext:sdes:mid" => "0",
                "urn:ietf:params:rtp-hdrext:sdes:rtp-stream-id" => rid,
                _ => continue,
            };
            header.set_extension(extension.id as u8, value.to_owned().into())?;
        }
        let payload = bytes::Bytes::from_static(&[0xAA; 200]);
        sender.write_rtp(Instant::now(), rtp::packet::Packet::new(header, payload))?;
    }
    pair.run(false, |p| p.received == 3).await?;
    assert_eq!(pair.received_stats(), [(11, 1), (22, 1), (33, 1)]);

    pair.negotiate_edited(|offer| {
        let lines = offer.split_inclusive("\r\n");
        let lines = lines.filter(|line| !line.starts_with("a=rid:high"));
        lines.collect::<String>().replace(";high", "")
    })?;
    assert_eq!(pair.received_stats(), [(11, 1), (22, 1)]);
    let bound = pair.answerer.bound.lock().unwrap().clone();
    assert_eq!(bound, BTreeSet::from([11, 22]));

    // Found once, a layer needs no header extensions.
    let mut sender = pair.offerer.pc.rtp_sender(sender).expect("sender");
    let header = rtp::header::Header::default()
        .with_version(2)
        .with_payload_type(96)
        .with_sequence_number(2)
        .with_ssrc(11);
    let payload = bytes::Bytes::from_static(&[0xAA; 200]);
    sender.write_rtp(Instant::now(), rtp::packet::Packet::new(header, payload))?;
    pair.run(false, |p| p.received == 4).await?;
    assert_eq!(pair.received_stats(), [(11, 2), (22, 1)]);
    Ok(())
}

/// The RTX SSRC that a track had is another track's now: that one's packets are not retransmissions
/// of the first, whether it is sent with another RTX SSRC or not at all any more.
#[tokio::test]
async fn a_former_rtx_ssrc_is_not_counted_as_retransmission() -> Result<()> {
    for is_removed in [false, true] {
        let mut pair = Pair::connected().await?;
        let mut rtx = pair.answerer.bound.lock().unwrap().clone();
        rtx.remove(&pair.ssrc);
        let rtx = *rtx.first().expect("RTX SSRC");
        let video = pair.ssrc;

        pair.offerer.pc.remove_track(pair.sender)?;
        let other = track("other", rtx);
        pair.sender = if is_removed {
            pair.negotiate()?;
            // In a section of its own, so that the first one stays inactive.
            let encoding = other.codings()[0].clone();
            let init = RTCRtpTransceiverInit::default()
                .with_direction(RTCRtpTransceiverDirection::Sendonly)
                .with_send_encodings(vec![encoding]);
            let id = (pair.offerer.pc).add_transceiver_from_track(other, Some(init))?;
            id.into()
        } else {
            pair.offerer.pc.add_track(track("video", video))?;
            pair.offerer.pc.add_track(other)?
        };
        pair.ssrc = rtx;
        pair.negotiate()?;
        let received = pair.received;
        pair.run(true, |p| p.received >= received + 5).await?;

        let now = Instant::now();
        let stats = pair.answerer.pc.get_stats(now, StatsSelector::None);
        let retransmitted: Vec<_> = stats
            .inbound_rtp_streams()
            .map(|stream| stream.retransmitted_packets_received.unwrap_or_default())
            .collect();
        assert_eq!(retransmitted, [0, 0], "received, removed: {is_removed}");
        let stats = pair.offerer.pc.get_stats(now, StatsSelector::None);
        let retransmitted: Vec<_> = stats
            .outbound_rtp_streams()
            .map(|stream| stream.retransmitted_packets_sent.unwrap_or_default())
            .collect();
        assert_eq!(retransmitted, [0, 0], "sent, removed: {is_removed}");
    }
    Ok(())
}

/// A lost packet is retransmitted, and that counts for the track that lost it (W3C webrtc-stats
/// section 8.8: as a part of `packetsSent`). Also if the RTX SSRC is the one that a removed track,
/// whose stats are kept, had for its media.
#[tokio::test]
async fn a_retransmission_counts_for_the_track_it_repairs() -> Result<()> {
    for is_reused in [false, true] {
        let mut pair = Pair::connected().await?;
        let (old, new) = (pair.ssrc, pair.ssrc.wrapping_add(1));
        pair.offerer.pc.remove_track(pair.sender)?;
        pair.negotiate()?;
        let (old_sent, old_received) = (pair.sent_stats()[0], pair.received_stats()[0]);

        let rtx = if is_reused { old } else { new.wrapping_add(1) };
        let coding = RTCRtpCodingParameters::default()
            .with_ssrc(new)
            .with_rtx(RTCRtpRtxParameters::default().with_ssrc(rtx));
        let encoding = RTCRtpEncodingParameters::default()
            .with_rtp_coding_parameters(coding)
            .with_codec(vp8());
        let init = RTCRtpTransceiverInit::default()
            .with_direction(RTCRtpTransceiverDirection::Sendonly)
            .with_send_encodings(vec![encoding]);
        let track = track("second", new);
        let id = (pair.offerer.pc).add_transceiver_from_track(track, Some(init))?;
        pair.sender = id.into();
        pair.ssrc = new;
        pair.negotiate()?;
        let (sequence, received) = (pair.sequence, pair.received);
        pair.run(true, |p| p.received >= received + 5).await?;

        // Lost.
        pair.send_rtp()?;
        while pair.offerer.pc.poll_write().is_some() {}
        pair.run(true, |p| p.received >= received + 10).await?;
        pair.run(false, |p| {
            p.received - received == usize::from(p.sequence - sequence)
        })
        .await?;

        let written = u64::from(pair.sequence - sequence);
        let now = Instant::now();
        let stats = pair.offerer.pc.get_stats(now, StatsSelector::None);
        let stream = stats
            .outbound_rtp_streams()
            .find(|stream| stream.sent_rtp_stream_stats.rtp_stream_stats.ssrc == new)
            .expect("outbound stats");
        let retransmitted = stream.retransmitted_packets_sent.unwrap_or_default();
        assert!(retransmitted > 0);
        let sent = &stream.sent_rtp_stream_stats;
        assert_eq!(sent.packets_sent, Some(written + retransmitted));
        // The payload of an RTX packet starts with the original sequence number (RFC 4588).
        let bytes = written * 200 + retransmitted * 202;
        assert_eq!(sent.bytes_sent, Some(bytes));
        assert_eq!(stream.retransmitted_bytes_sent, Some(retransmitted * 202));

        let stats = pair.answerer.pc.get_stats(now, StatsSelector::None);
        let stream = stats
            .inbound_rtp_streams()
            .find(|stream| stream.received_rtp_stream_stats.rtp_stream_stats.ssrc == new)
            .expect("inbound stats");
        assert!(stream.retransmitted_packets_received > Some(0));

        // And not for the removed one.
        assert!(pair.sent_stats().contains(&old_sent));
        assert!(pair.received_stats().contains(&old_received));
    }
    Ok(())
}
