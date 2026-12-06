//! Media sections whose "a=msid" has no appdata, with no "a=ssrc" lines (rtc#339).
//!
//! RFC 9429 Section 5.2.1 has senders write "a=msid" without appdata, and nothing requires "a=ssrc"
//! lines. With an audio and a video section, each stream is then found by its MID header
//! extension (RFC 8843 Section 9.2). A renegotiation keeps the tracks (RFC 8830 Section 3.2.2), also
//! when the first offer had appdata and the next has none.

use anyhow::Result;
use bytes::{Bytes, BytesMut};
use rtc::media_stream::MediaStreamTrack;
use rtc::peer_connection::configuration::media_engine::MediaEngine;
use rtc::peer_connection::event::{RTCPeerConnectionEvent, RTCTrackEvent};
use rtc::peer_connection::message::{RTCMessage, TaggedRTCMessage};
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
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

const MID_URI: &str = "urn:ietf:params:rtp-hdrext:sdes:mid";
const TEST_TIMEOUT: Duration = Duration::from_secs(15);

struct Peer {
    pc: RTCPeerConnection,
    socket: UdpSocket,
    addr: SocketAddr,
    buf: Vec<u8>,
}

impl Peer {
    async fn new() -> Result<Self> {
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        let addr = socket.local_addr()?;
        let mut media_engine = MediaEngine::default();
        media_engine.register_default_codecs()?;
        for kind in [RtpCodecKind::Audio, RtpCodecKind::Video] {
            media_engine.register_header_extension(
                RTCRtpHeaderExtensionCapability {
                    uri: MID_URI.to_owned(),
                },
                kind,
                None,
            )?;
        }
        let mut pc = RTCPeerConnectionBuilder::new()
            .with_media_engine(media_engine)
            .build(Instant::now())?;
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
            buf: vec![0u8; 2048],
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

    fn handle_datagram(&mut self, n: usize, peer_addr: SocketAddr) {
        self.pc
            .handle_read(TaggedBytesMut {
                now: Instant::now(),
                transport: TransportContext {
                    local_addr: self.addr,
                    peer_addr,
                    ecn: None,
                    transport_protocol: TransportProtocol::UDP,
                },
                message: BytesMut::from(&self.buf[..n]),
            })
            .ok();
    }
}

/// What the answerer saw.
#[derive(Default)]
struct Seen {
    connected: bool,
    opened: Vec<String>,
    closed: Vec<String>,
    packets: HashMap<String, usize>,
}

async fn pump(offer: &mut Peer, answer: &mut Peer, seen: &mut Seen) -> Result<()> {
    offer.flush().await?;
    answer.flush().await?;
    let fallback = Instant::now() + Duration::from_millis(20);
    let next = offer
        .pc
        .poll_timeout()
        .unwrap_or(fallback)
        .min(answer.pc.poll_timeout().unwrap_or(fallback));
    let delay = next
        .saturating_duration_since(Instant::now())
        .min(Duration::from_millis(5));
    tokio::select! {
        _ = tokio::time::sleep(delay) => {
            offer.pc.handle_timeout(Instant::now()).ok();
            answer.pc.handle_timeout(Instant::now()).ok();
        }
        Ok((n, peer_addr)) = offer.socket.recv_from(&mut offer.buf) => offer.handle_datagram(n, peer_addr),
        Ok((n, peer_addr)) = answer.socket.recv_from(&mut answer.buf) => answer.handle_datagram(n, peer_addr),
    }
    while offer.pc.poll_event().is_some() {}
    while offer.pc.poll_read().is_some() {}
    while let Some(event) = answer.pc.poll_event() {
        match event {
            RTCPeerConnectionEvent::OnConnectionStateChangeEvent(state) => {
                seen.connected |= state == RTCPeerConnectionState::Connected;
            }
            RTCPeerConnectionEvent::OnTrack(RTCTrackEvent::OnOpen(init)) => {
                seen.opened.push(init.track_id)
            }
            RTCPeerConnectionEvent::OnTrack(RTCTrackEvent::OnClose(track_id)) => {
                seen.closed.push(track_id)
            }
            _ => {}
        }
    }
    while let Some(TaggedRTCMessage { message, .. }) = answer.pc.poll_read() {
        if let RTCMessage::RtpPacket(track_id, _) = message {
            *seen.packets.entry(track_id).or_default() += 1;
        }
    }
    Ok(())
}

/// The offer with its "a=ssrc" and "a=ssrc-group" lines removed, and the appdata of its
/// "a=msid" lines too unless `keep_appdata`.
fn munged(offer: &RTCSessionDescription, keep_appdata: bool) -> Result<RTCSessionDescription> {
    let mut sdp = String::new();
    for line in offer.sdp.split("\r\n").filter(|l| !l.is_empty()) {
        if line.starts_with("a=ssrc") {
            continue;
        }
        match line.strip_prefix("a=msid:") {
            Some(value) if !keep_appdata => {
                sdp += &format!("a=msid:{}", value.split(' ').next().unwrap_or_default())
            }
            _ => sdp += line,
        }
        sdp += "\r\n";
    }
    assert!(!sdp.contains("a=ssrc"), "{sdp}");
    Ok(RTCSessionDescription::offer(sdp)?)
}

async fn negotiate(offer: &mut Peer, answer: &mut Peer, keep_appdata: bool) -> Result<()> {
    let sdp = offer.pc.create_offer(None)?;
    offer
        .pc
        .set_local_description(Instant::now(), sdp.clone())?;
    answer
        .pc
        .set_remote_description(Instant::now(), munged(&sdp, keep_appdata)?)?;
    let sdp = answer.pc.create_answer(None)?;
    answer
        .pc
        .set_local_description(Instant::now(), sdp.clone())?;
    offer.pc.set_remote_description(Instant::now(), sdp)?;
    Ok(())
}

/// Sends one RTP packet on each sender, with the MID header extension.
fn send_rtp(offer: &mut Peer, senders: &[(RTCRtpSenderId, u32)], seq: u16) -> Result<()> {
    let mids: Vec<String> = senders
        .iter()
        .map(|(id, _)| {
            offer
                .pc
                .rtp_transceiver(RTCRtpTransceiverId::from(*id))
                .and_then(|t| t.mid().clone())
                .unwrap_or_default()
        })
        .collect();
    for ((id, ssrc), mid) in senders.iter().zip(mids) {
        let mut sender = offer.pc.rtp_sender(*id).expect("sender");
        let params = sender.get_parameters().clone();
        let mid_id = params
            .rtp_parameters
            .header_extensions
            .iter()
            .find(|e| e.uri == MID_URI)
            .map(|e| e.id as u8)
            .expect("the MID header extension is negotiated");
        let mut header = rtp::header::Header {
            version: 2,
            payload_type: params.rtp_parameters.codecs[0].payload_type,
            sequence_number: seq,
            timestamp: u32::from(seq) * 960,
            ssrc: *ssrc,
            ..Default::default()
        };
        header.set_extension(mid_id, Bytes::from(mid.into_bytes()))?;
        sender.write_rtp(
            Instant::now(),
            rtp::packet::Packet {
                header,
                payload: Bytes::from_static(&[0u8; 32]),
            },
        )?;
    }
    Ok(())
}

/// Runs until both tracks have received packets since `since`, sending RTP every round.
async fn stream(
    offer: &mut Peer,
    answer: &mut Peer,
    senders: &[(RTCRtpSenderId, u32)],
    seen: &mut Seen,
    seq: &mut u16,
) -> Result<HashMap<String, usize>> {
    let before = seen.packets.clone();
    let start = Instant::now();
    let mut last_sent = start - Duration::from_secs(1);
    loop {
        pump(offer, answer, seen).await?;
        if seen.connected && last_sent.elapsed() >= Duration::from_millis(10) {
            last_sent = Instant::now();
            *seq = seq.wrapping_add(1);
            send_rtp(offer, senders, *seq)?;
        }
        let gained: HashMap<String, usize> = seen
            .packets
            .iter()
            .map(|(id, n)| (id.clone(), n - before.get(id).copied().unwrap_or(0)))
            .filter(|(_, n)| *n > 0)
            .collect();
        if gained.len() == 2 && gained.values().all(|n| *n >= 5) {
            return Ok(gained);
        }
        assert!(
            start.elapsed() < TEST_TIMEOUT,
            "connected={} opened={:?} packets={:?}",
            seen.connected,
            seen.opened,
            seen.packets
        );
    }
}

fn track(kind: RtpCodecKind, ssrc: u32) -> MediaStreamTrack {
    MediaStreamTrack::new(
        "stream".to_owned(),
        format!("{kind}-track"),
        format!("{kind}"),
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

async fn connected_pair() -> Result<(Peer, Peer, Vec<(RTCRtpSenderId, u32)>)> {
    let mut offer = Peer::new().await?;
    let answer = Peer::new().await?;
    let mut senders = vec![];
    for kind in [RtpCodecKind::Audio, RtpCodecKind::Video] {
        let ssrc = rand::random::<u32>();
        senders.push((offer.pc.add_track(track(kind, ssrc))?, ssrc));
    }
    Ok((offer, answer, senders))
}

async fn run(first_offer_keeps_appdata: bool) -> Result<()> {
    let (mut offer, mut answer, senders) = connected_pair().await?;

    negotiate(&mut offer, &mut answer, first_offer_keeps_appdata).await?;
    let (mut seen, mut seq) = (Seen::default(), 0u16);
    let first = stream(&mut offer, &mut answer, &senders, &mut seen, &mut seq).await?;
    let tracks: HashSet<String> = first.keys().cloned().collect();
    assert_eq!(
        2,
        seen.opened.len(),
        "one track per section: {:?}",
        seen.opened
    );

    // The next offer has no appdata either way: the tracks stay, with what they learned from RTP.
    negotiate(&mut offer, &mut answer, false).await?;
    let second = stream(&mut offer, &mut answer, &senders, &mut seen, &mut seq).await?;
    assert_eq!(tracks, second.keys().cloned().collect::<HashSet<_>>());
    assert_eq!(2, seen.opened.len(), "reopened: {:?}", seen.opened);
    assert!(seen.closed.is_empty(), "closed: {:?}", seen.closed);
    Ok(())
}

#[tokio::test]
async fn audio_and_video_sections_without_appdata_or_ssrc() -> Result<()> {
    run(false).await
}

#[tokio::test]
async fn appdata_dropped_in_a_later_offer_keeps_the_tracks() -> Result<()> {
    run(true).await
}

/// The sender of a section without SSRCs restarts its stream with another SSRC, as after a
/// replaced track: the MID still names the section, so the new SSRC takes over the track.
#[tokio::test]
async fn a_new_ssrc_in_a_section_without_ssrcs_takes_over_its_track() -> Result<()> {
    let (mut offer, mut answer, mut senders) = connected_pair().await?;
    negotiate(&mut offer, &mut answer, false).await?;
    let (mut seen, mut seq) = (Seen::default(), 0u16);
    let tracks: HashSet<String> = stream(&mut offer, &mut answer, &senders, &mut seen, &mut seq)
        .await?
        .into_keys()
        .collect();

    // The same transceiver, and so the same MID, sends from a new SSRC.
    let (video, old) = senders[1];
    let new = old.wrapping_add(1);
    offer.pc.remove_track(video)?;
    let readded = offer.pc.add_track(track(RtpCodecKind::Video, new))?;
    assert_eq!(
        RTCRtpTransceiverId::from(video),
        RTCRtpTransceiverId::from(readded),
        "the transceiver is reused"
    );
    senders[1] = (readded, new);
    negotiate(&mut offer, &mut answer, false).await?;

    let after = stream(&mut offer, &mut answer, &senders, &mut seen, &mut seq).await?;
    assert_eq!(tracks, after.into_keys().collect::<HashSet<_>>());
    assert!(seen.closed.is_empty(), "closed: {:?}", seen.closed);
    Ok(())
}
