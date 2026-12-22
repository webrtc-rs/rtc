//! Media of sections that declare no SSRC, across renegotiations (rtc#339).
//!
//! An offerer sends RTP to an answerer over loopback UDP. Its offers reach the answerer without
//! `a=ssrc` lines, so the answerer finds each stream by its MID header extension (RFC 9143
//! section 9.2), and, unless a case says otherwise, without the `a=msid` appdata.

use anyhow::{Context, Result, ensure};
use bytes::{Bytes, BytesMut};
use rtc::media_stream::MediaStreamTrack;
use rtc::peer_connection::configuration::media_engine::MediaEngine;
use rtc::peer_connection::event::{RTCPeerConnectionEvent, RTCTrackEvent};
use rtc::peer_connection::message::RTCMessage;
use rtc::peer_connection::sdp::RTCSessionDescription;
use rtc::peer_connection::state::RTCPeerConnectionState;
use rtc::peer_connection::transport::{CandidateConfig, CandidateHostConfig, RTCIceCandidate};
use rtc::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtc::rtp;
use rtc::rtp_transceiver::rtp_sender::{
    RTCRtpCodingParameters, RTCRtpEncodingParameters, RTCRtpHeaderExtensionCapability, RtpCodecKind,
};
use rtc::rtp_transceiver::{RTCRtpSenderId, RTCRtpTransceiverId};
use rtc::sansio::Protocol;
use rtc::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use rtc::statistics::StatsSelector;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

const MID_URI: &str = "urn:ietf:params:rtp-hdrext:sdes:mid";

struct Side {
    pc: RTCPeerConnection,
    socket: UdpSocket,
}

impl Side {
    async fn new() -> Result<Self> {
        let mut media_engine = MediaEngine::default();
        media_engine.register_default_codecs()?;
        for kind in [RtpCodecKind::Audio, RtpCodecKind::Video] {
            let uri = MID_URI.to_owned();
            media_engine.register_header_extension(
                RTCRtpHeaderExtensionCapability { uri },
                kind,
                None,
            )?;
        }
        let mut pc = RTCPeerConnectionBuilder::new()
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
        Ok(Self { pc, socket })
    }

    async fn pump(&mut self) -> Result<()> {
        self.pc.handle_timeout(Instant::now())?;
        while let Some(msg) = self.pc.poll_write() {
            self.socket
                .send_to(&msg.message, msg.transport.peer_addr)
                .await?;
        }
        let mut buf = [0u8; 2048];
        while let Ok((n, peer_addr)) = self.socket.try_recv_from(&mut buf) {
            self.pc.handle_read(TaggedBytesMut {
                now: Instant::now(),
                transport: TransportContext {
                    local_addr: self.socket.local_addr()?,
                    peer_addr,
                    ecn: None,
                    transport_protocol: TransportProtocol::UDP,
                },
                message: BytesMut::from(&buf[..n]),
            })?;
        }
        Ok(())
    }
}

/// One sending section of the offerer.
#[derive(Clone, Copy)]
struct Stream {
    sender: RTCRtpSenderId,
    ssrc: u32,
}

struct Pair {
    offerer: Side,
    answerer: Side,
    streams: Vec<Stream>,
    /// The answerer's last answer.
    answer: Option<RTCSessionDescription>,
    sequence: u16,
    connected: bool,
    /// (track id, stream id, SSRC) of each track the answerer opened.
    opened: Vec<(String, String, u32)>,
    /// (track id, SSRC) of each packet the answerer's application received.
    received: Vec<(String, u32)>,
}

fn track(kind: RtpCodecKind, ssrc: u32) -> MediaStreamTrack {
    MediaStreamTrack::new(
        "stream".to_owned(),
        format!("{kind}-track"),
        kind.to_string(),
        kind,
        vec![RTCRtpEncodingParameters {
            rtp_coding_parameters: RTCRtpCodingParameters {
                ssrc: Some(ssrc),
                ..Default::default()
            },
            ..Default::default()
        }],
    )
}

fn bare(msid: &str) -> String {
    msid.split(' ').next().unwrap_or_default().to_owned()
}

fn named(msid: &str) -> String {
    msid.to_owned()
}

impl Pair {
    /// Connected, and every section's track open and receiving.
    async fn connected(kinds: &[RtpCodecKind], msid: impl Fn(&str) -> String) -> Result<Self> {
        let (mut offerer, answerer) = (Side::new().await?, Side::new().await?);
        let mut streams = vec![];
        for (ssrc, kind) in (1000..).step_by(1000).zip(kinds) {
            let sender = offerer.pc.add_track(track(*kind, ssrc))?;
            streams.push(Stream { sender, ssrc });
        }
        let mut pair = Self {
            offerer,
            answerer,
            streams,
            answer: None,
            sequence: 0,
            connected: false,
            opened: vec![],
            received: vec![],
        };
        pair.negotiate(msid)?;
        pair.media().await?;
        ensure!(pair.opened.len() == kinds.len(), "{:?}", pair.opened);
        Ok(pair)
    }

    /// An offer/answer exchange. The answerer gets the offer without `a=ssrc` lines and with each
    /// `a=msid` value rewritten.
    fn negotiate(&mut self, msid: impl Fn(&str) -> String) -> Result<()> {
        let now = Instant::now();
        let offer = self.offerer.pc.create_offer(None)?;
        self.offerer.pc.set_local_description(now, offer.clone())?;
        let sdp: String = offer
            .sdp
            .split_terminator("\r\n")
            .filter(|line| !line.starts_with("a=ssrc"))
            .map(|line| match line.strip_prefix("a=msid:") {
                Some(value) => format!("a=msid:{}\r\n", msid(value)),
                None => format!("{line}\r\n"),
            })
            .collect();
        let answerer = &mut self.answerer.pc;
        answerer.set_remote_description(now, RTCSessionDescription::offer(sdp)?)?;
        let answer = answerer.create_answer(None)?;
        answerer.set_local_description(now, answer.clone())?;
        self.answer = Some(answer.clone());
        self.offerer.pc.set_remote_description(now, answer)?;
        Ok(())
    }

    fn send(&mut self, stream: Stream, with_mid: bool) -> Result<()> {
        let transceiver = RTCRtpTransceiverId::from(stream.sender);
        let mid = self
            .offerer
            .pc
            .rtp_transceiver(transceiver)
            .and_then(|t| t.mid().clone())
            .context("mid")?;
        self.send_with_mid(stream, with_mid.then_some(mid))
    }

    fn send_with_mid(&mut self, stream: Stream, mid: Option<String>) -> Result<()> {
        let pc = &mut self.offerer.pc;
        let mut sender = pc.rtp_sender(stream.sender).context("sender")?;
        let parameters = sender.get_parameters().rtp_parameters.clone();
        self.sequence = self.sequence.wrapping_add(1);
        let mut header = rtp::header::Header {
            version: 2,
            payload_type: parameters.codecs[0].payload_type,
            sequence_number: self.sequence,
            timestamp: u32::from(self.sequence) * 960,
            ssrc: stream.ssrc,
            ..Default::default()
        };
        if let Some(mid) = mid {
            let extension = parameters
                .header_extensions
                .iter()
                .find(|e| e.uri == MID_URI)
                .context("MID extension")?;
            header.set_extension(extension.id as u8, Bytes::from(mid))?;
        }
        let payload = Bytes::from_static(&[0; 32]);
        sender.write_rtp(Instant::now(), rtp::packet::Packet { header, payload })?;
        Ok(())
    }

    async fn pump(&mut self) -> Result<()> {
        self.offerer.pump().await?;
        self.answerer.pump().await?;
        while self.offerer.pc.poll_event().is_some() {}
        while self.offerer.pc.poll_read().is_some() {}
        while let Some(event) = self.answerer.pc.poll_event() {
            match event {
                RTCPeerConnectionEvent::OnConnectionStateChangeEvent(state) => {
                    self.connected = state == RTCPeerConnectionState::Connected;
                }
                RTCPeerConnectionEvent::OnTrack(RTCTrackEvent::OnOpen(init)) => {
                    let stream_id = init.stream_ids.concat();
                    self.opened.push((init.track_id, stream_id, init.ssrc));
                }
                _ => {}
            }
        }
        while let Some(msg) = self.answerer.pc.poll_read() {
            if let RTCMessage::RtpPacket(track_id, packet) = msg.message {
                self.received.push((track_id, packet.header.ssrc));
            }
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
        Ok(())
    }

    /// Sends `streams` until 5 more packets of each are received. Returns their track ids.
    async fn media_of(&mut self, streams: &[Stream], with_mid: bool) -> Result<Vec<String>> {
        let before = self.received.len();
        let until = Instant::now() + Duration::from_secs(10);
        loop {
            self.pump().await?;
            let new = &self.received[before..];
            let of = |ssrc| new.iter().filter(move |(_, s)| *s == ssrc);
            if streams.iter().all(|s| of(s.ssrc).count() >= 5) {
                let last = |s: &Stream| of(s.ssrc).next_back().map(|(id, _)| id.clone());
                return streams.iter().map(|s| last(s).context("id")).collect();
            }
            ensure!(
                Instant::now() < until,
                "no media: connected {}, opened {:?}, received {new:?}",
                self.connected,
                self.opened
            );
            if self.connected {
                for stream in streams {
                    self.send(*stream, with_mid)?;
                }
            }
        }
    }

    async fn media(&mut self) -> Result<Vec<String>> {
        self.media_of(&self.streams.clone(), true).await
    }

    /// The last section, video, sends from `ssrc` instead, on the same transceiver and so with the
    /// same MID.
    fn change_ssrc(&mut self, ssrc: u32) -> Result<()> {
        let stream = self.streams.last_mut().context("stream")?;
        self.offerer.pc.remove_track(stream.sender)?;
        let sender = self
            .offerer
            .pc
            .add_track(track(RtpCodecKind::Video, ssrc))?;
        ensure!(sender == stream.sender, "the transceiver is not reused");
        stream.ssrc = ssrc;
        Ok(())
    }

    /// As `change_ssrc`, and sends without the answerer having seen an offer for it: the offerer
    /// goes by the answer it has.
    fn change_ssrc_unannounced(&mut self, ssrc: u32) -> Result<()> {
        self.change_ssrc(ssrc)?;
        let now = Instant::now();
        let offer = self.offerer.pc.create_offer(None)?;
        self.offerer.pc.set_local_description(now, offer)?;
        let answer = self.answer.clone().context("answer")?;
        self.offerer.pc.set_remote_description(now, answer)?;
        Ok(())
    }

    /// The track id and packet count of an inbound stream's statistics.
    fn inbound(&mut self, ssrc: u32) -> (String, u64) {
        let pc = &mut self.answerer.pc;
        pc.get_stats(Instant::now(), StatsSelector::None)
            .inbound_rtp_streams()
            .find(|s| s.received_rtp_stream_stats.rtp_stream_stats.ssrc == ssrc)
            .map(|s| {
                let packets = s.received_rtp_stream_stats.packets_received;
                (s.track_identifier.clone(), packets)
            })
            .unwrap_or_default()
    }

    fn inbound_ssrcs(&mut self) -> Vec<u32> {
        let report = self
            .answerer
            .pc
            .get_stats(Instant::now(), StatsSelector::None);
        let mut ssrcs: Vec<u32> = report
            .inbound_rtp_streams()
            .map(|s| s.received_rtp_stream_stats.rtp_stream_stats.ssrc)
            .collect();
        ssrcs.sort_unstable();
        ssrcs
    }
}

const VIDEO: &[RtpCodecKind] = &[RtpCodecKind::Video];
const BOTH: &[RtpCodecKind] = &[RtpCodecKind::Audio, RtpCodecKind::Video];

/// A renegotiation that changes nothing keeps the tracks and what they learned from RTP, so
/// packets that no longer carry the MID still arrive.
#[tokio::test]
async fn a_renegotiation_keeps_the_tracks_and_their_streams() -> Result<()> {
    for (kinds, first) in [
        (VIDEO, bare as fn(&str) -> String),
        (VIDEO, named),
        (BOTH, bare),
        (BOTH, named),
    ] {
        let mut pair = Pair::connected(kinds, first).await?;
        let tracks = pair.media().await?;
        pair.negotiate(bare)?;
        let streams = pair.streams.clone();
        assert_eq!(tracks, pair.media_of(&streams, false).await?);
        assert_eq!(kinds.len(), pair.opened.len(), "{:?}", pair.opened);
    }
    Ok(())
}

/// The sender moves to another SSRC with a new offer. The new stream takes over the track, which
/// opens again to tell its SSRC, and late packets of the old one do not take it back.
#[tokio::test]
async fn a_new_ssrc_takes_over_the_track_after_a_renegotiation() -> Result<()> {
    for (kinds, msid) in [
        (VIDEO, named as fn(&str) -> String),
        (VIDEO, bare),
        (BOTH, named),
        (BOTH, bare),
    ] {
        let mut pair = Pair::connected(kinds, msid).await?;
        let tracks = pair.media().await?;
        let old = pair.streams.last().context("stream")?.ssrc;
        let new = old + 1;
        pair.change_ssrc(new)?;
        pair.negotiate(msid)?;
        assert_eq!(tracks, pair.media().await?);
        let (id, _, ssrc) = pair.opened.last().context("open")?;
        assert_eq!((tracks.last(), new), (Some(id), *ssrc));
        assert_eq!(kinds.len() + 1, pair.opened.len(), "{:?}", pair.opened);
        let expected: Vec<u32> = pair.streams.iter().map(|s| s.ssrc).collect();
        assert_eq!(expected, pair.inbound_ssrcs(), "the old stream's stats");

        // Late packets, also after another offer.
        for _ in 0..2 {
            let before = pair.received.len();
            pair.change_ssrc_unannounced(old)?;
            for _ in 0..5 {
                pair.send(*pair.streams.last().context("stream")?, true)?;
                pair.pump().await?;
            }
            pair.change_ssrc_unannounced(new)?;
            assert_eq!(tracks, pair.media().await?);
            assert!(!pair.received[before..].iter().any(|(_, s)| *s == old));
            pair.negotiate(msid)?;
        }
        assert_eq!(kinds.len() + 1, pair.opened.len(), "{:?}", pair.opened);
    }
    Ok(())
}

/// Without a new offer another SSRC of the section takes over once the current one is silent,
/// and so can the first one when the sender returns to it, after a probation.
#[tokio::test]
async fn another_ssrc_takes_over_a_silent_stream() -> Result<()> {
    let mut pair = Pair::connected(BOTH, bare).await?;
    let tracks = pair.media().await?;
    let first = pair.streams.last().context("stream")?.ssrc;
    for ssrc in [first + 1, first] {
        pair.change_ssrc_unannounced(ssrc)?;
        assert_eq!(tracks, pair.media().await?);
    }
    Ok(())
}

/// A track moved to another stream is the same track: it does not open again, and its receiver
/// reports the new stream.
#[tokio::test]
async fn a_track_moved_to_another_stream_does_not_open_again() -> Result<()> {
    for kinds in [VIDEO, BOTH] {
        let mut pair = Pair::connected(kinds, named).await?;
        let tracks = pair.media().await?;
        pair.negotiate(|_| "other".to_owned())?;
        let streams = pair.streams.clone();
        assert_eq!(tracks, pair.media_of(&streams, false).await?);
        assert_eq!(kinds.len(), pair.opened.len(), "{:?}", pair.opened);
        let pc = &mut pair.answerer.pc;
        for id in pc.get_receivers().collect::<Vec<_>>() {
            let receiver = pc.rtp_receiver(id).context("receiver")?;
            assert_eq!("other", receiver.track().stream_id());
        }
    }
    Ok(())
}

/// A track that loses its id to the one another section names opens under its new id and keeps
/// its stream, whose packets may no longer carry the MID.
#[tokio::test]
async fn a_track_that_loses_its_id_keeps_its_stream() -> Result<()> {
    let mut pair = Pair::connected(BOTH, named).await?;
    pair.negotiate(|msid| match msid {
        "stream audio-track" => "stream".to_owned(),
        _ => "stream audio-track".to_owned(),
    })?;
    let received: Vec<u64> = [1000, 2000].map(|ssrc| pair.inbound(ssrc).1).to_vec();
    let renamed = pair.inbound(1000).0;
    assert!(
        !renamed.is_empty() && !renamed.ends_with("-track"),
        "{renamed}"
    );
    assert_eq!("audio-track", pair.inbound(2000).0);
    let streams = pair.streams.clone();
    let tracks = pair.media_of(&streams, false).await?;
    assert_eq!("audio-track", tracks[1]);
    assert_ne!("audio-track", tracks[0]);
    assert_eq!(4, pair.opened.len(), "{:?}", pair.opened);

    // Statistics name the tracks the streams have now, and go on counting.
    for ((ssrc, track), received) in [1000, 2000].into_iter().zip(&tracks).zip(received) {
        let (id, packets) = pair.inbound(ssrc);
        assert_eq!(track, &id);
        assert!(
            received > 0 && packets > received,
            "{received} to {packets}"
        );
    }
    Ok(())
}

/// A stream whose MID no section has is discarded (RFC 9143 section 9.2). It does not
/// take over the only section's track, even after a renegotiation.
#[tokio::test]
async fn an_unknown_mid_does_not_claim_the_only_section() -> Result<()> {
    let mut pair = Pair::connected(VIDEO, bare).await?;
    pair.negotiate(bare)?;
    let tracks = pair.media().await?;
    let known = pair.streams[0].ssrc;
    pair.change_ssrc_unannounced(9999)?;
    for _ in 0..5 {
        pair.send_with_mid(pair.streams[0], Some("unknown".to_owned()))?;
        pair.pump().await?;
    }
    assert_eq!(1, pair.opened.len(), "{:?}", pair.opened);
    assert!(pair.received.iter().all(|(_, ssrc)| *ssrc == known));

    // The same stream without a MID, or with the section's, is the section's.
    let streams = pair.streams.clone();
    assert_eq!(tracks, pair.media_of(&streams, false).await?);
    Ok(())
}

/// Packets of a replaced SSRC that arrive only once its replacement has paused for longer than
/// the silence timeout are still late ones: the track stays with the replacement.
#[tokio::test]
async fn late_packets_do_not_take_over_a_paused_track() -> Result<()> {
    let mut pair = Pair::connected(BOTH, bare).await?;
    let old = *pair.streams.last().context("stream")?;
    let mut delayed = vec![];
    for _ in 0..10 {
        pair.send(old, true)?;
        while let Some(msg) = pair.offerer.pc.poll_write() {
            // An RTP packet's SSRC, which SRTP leaves in the clear.
            if msg.message.get(8..12) == Some(&old.ssrc.to_be_bytes()[..]) {
                delayed.push(msg);
            }
        }
    }
    assert_eq!(10, delayed.len());

    let new = old.ssrc + 1;
    pair.change_ssrc(new)?;
    pair.negotiate(bare)?;
    let tracks = pair.media().await?;
    let opened = pair.opened.clone();

    tokio::time::sleep(Duration::from_millis(1100)).await;
    // Most in a burst, and well after it the oldest and the newest.
    let newest = delayed.pop().context("newest")?;
    let oldest = delayed.remove(0);
    for (msgs, pause) in [(delayed, 240), (vec![oldest, newest], 0)] {
        for msg in msgs {
            let peer_addr = msg.transport.peer_addr;
            pair.offerer.socket.send_to(&msg.message, peer_addr).await?;
        }
        for _ in 0..5 {
            pair.pump().await?;
        }
        tokio::time::sleep(Duration::from_millis(pause)).await;
    }
    assert_eq!(opened, pair.opened);
    assert_eq!(tracks, pair.media().await?);
    assert_eq!(opened, pair.opened);
    Ok(())
}
