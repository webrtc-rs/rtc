//! Offers as endpoints other than browsers make them, and what has to become of them: the answer,
//! the media that flows afterwards over loopback UDP, and the session if one is refused
//! (webrtc#994 to webrtc#1001). The offers are those of this crate, edited on the way.

use anyhow::{Context, Result, ensure};
use bytes::{Bytes, BytesMut};
use rtc::media_stream::MediaStreamTrack;
use rtc::peer_connection::configuration::media_engine::{MIME_TYPE_OPUS, MediaEngine};
use rtc::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtc::peer_connection::event::{RTCPeerConnectionEvent, RTCTrackEvent};
use rtc::peer_connection::message::RTCMessage;
use rtc::peer_connection::sdp::RTCSessionDescription;
use rtc::peer_connection::state::RTCSignalingState;
use rtc::peer_connection::transport::{
    CandidateConfig, CandidateHostConfig, RTCDtlsRole, RTCIceCandidate,
};
use rtc::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtc::rtp;
use rtc::rtp_transceiver::rtp_sender::{
    RTCRtpCodec, RTCRtpCodingParameters, RTCRtpEncodingParameters, RtpCodecKind,
};
use rtc::rtp_transceiver::{RTCRtpSenderId, RTCRtpTransceiverDirection};
use rtc::sansio::Protocol;
use rtc::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

/// A peer with an audio track of its own.
struct Side {
    pc: RTCPeerConnection,
    socket: UdpSocket,
    sender: RTCRtpSenderId,
    ssrc: u32,
    sequence: u16,
    /// How many RTP packets went out.
    sent: usize,
    /// How many RTP packets the application received.
    received: usize,
    /// The ids of the tracks that opened, and of their streams.
    opened: Vec<(String, Vec<String>)>,
    /// By the events so far.
    state: RTCSignalingState,
}

impl Side {
    async fn new(ssrc: u32) -> Result<Self> {
        Self::with_role(ssrc, RTCDtlsRole::Unspecified).await
    }

    async fn with_role(ssrc: u32, answering_role: RTCDtlsRole) -> Result<Self> {
        let mut media_engine = MediaEngine::default();
        media_engine.register_default_codecs()?;
        let mut settings = SettingEngineBuilder::new();
        if answering_role != RTCDtlsRole::Unspecified {
            settings = settings.with_answering_dtls_role(answering_role);
        }
        let mut pc = RTCPeerConnectionBuilder::new()
            .with_media_engine(media_engine)
            .with_setting_engine(settings.build())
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
        let sender = pc.add_track(MediaStreamTrack::new(
            "stream".to_owned(),
            format!("track-{ssrc}"),
            String::new(),
            RtpCodecKind::Audio,
            vec![RTCRtpEncodingParameters {
                rtp_coding_parameters: RTCRtpCodingParameters {
                    ssrc: Some(ssrc),
                    ..Default::default()
                },
                codec: RTCRtpCodec {
                    mime_type: MIME_TYPE_OPUS.to_owned(),
                    clock_rate: 48000,
                    channels: 2,
                    ..Default::default()
                },
                ..Default::default()
            }],
        ))?;
        Ok(Self {
            pc,
            socket,
            sender,
            ssrc,
            sequence: 0,
            sent: 0,
            received: 0,
            opened: vec![],
            state: RTCSignalingState::Stable,
        })
    }

    fn send(&mut self) -> Result<()> {
        self.sequence += 1;
        let Some(mut sender) = self.pc.rtp_sender(self.sender) else {
            return Ok(());
        };
        let codecs = sender.get_parameters().rtp_parameters.codecs.clone();
        let header = rtp::header::Header {
            version: 2,
            payload_type: codecs.first().context("codec")?.payload_type,
            sequence_number: self.sequence,
            timestamp: u32::from(self.sequence) * 960,
            ssrc: self.ssrc,
            ..Default::default()
        };
        let payload = Bytes::from_static(&[0; 32]);
        sender.write_rtp(Instant::now(), rtp::packet::Packet { header, payload })?;
        Ok(())
    }

    async fn pump(&mut self) -> Result<()> {
        self.pc.handle_timeout(Instant::now())?;
        while let Some(msg) = self.pc.poll_write() {
            let is_rtp = msg.message.len() >= 12
                && (128..192).contains(&msg.message[0])
                && !(64..96).contains(&(msg.message[1] & 0x7f));
            self.sent += usize::from(is_rtp);
            let to = msg.transport.peer_addr;
            self.socket.send_to(&msg.message, to).await?;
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
        self.signaling_state();
        while let Some(msg) = self.pc.poll_read() {
            self.received += usize::from(matches!(msg.message, RTCMessage::RtpPacket(..)));
        }
        Ok(())
    }

    fn signaling_state(&mut self) -> RTCSignalingState {
        while let Some(event) = self.pc.poll_event() {
            match event {
                RTCPeerConnectionEvent::OnSignalingStateChangeEvent(state) => self.state = state,
                RTCPeerConnectionEvent::OnTrack(RTCTrackEvent::OnOpen(init)) => {
                    self.opened.push((init.track_id, init.stream_ids));
                }
                _ => {}
            }
        }
        self.state
    }

    fn offer(&mut self) -> Result<String> {
        let offer = self.pc.create_offer(None)?;
        self.pc
            .set_local_description(Instant::now(), offer.clone())?;
        Ok(offer.sdp)
    }

    fn receive_offer(&mut self, sdp: &str) -> Result<()> {
        let offer = RTCSessionDescription::offer(sdp.to_owned())?;
        Ok(self.pc.set_remote_description(Instant::now(), offer)?)
    }

    fn receive_answer(&mut self, sdp: &str) -> Result<()> {
        let answer = RTCSessionDescription::answer(sdp.to_owned())?;
        Ok(self.pc.set_remote_description(Instant::now(), answer)?)
    }

    /// Answers the offer it has.
    fn answer(&mut self) -> Result<String> {
        let answer = self.pc.create_answer(None)?;
        self.pc
            .set_local_description(Instant::now(), answer.clone())?;
        Ok(answer.sdp)
    }

    fn set_direction(&mut self, direction: RTCRtpTransceiverDirection) -> Result<()> {
        let id = self.pc.get_transceivers().next().context("transceiver")?;
        let mut transceiver = self.pc.rtp_transceiver(id).context("transceiver")?;
        transceiver.set_direction(direction);
        Ok(())
    }
}

async fn sides() -> Result<[Side; 2]> {
    Ok([Side::new(1000).await?, Side::new(2000).await?])
}

/// The first side offers, what reaches the other one is `edit` of it. Returns the answer.
fn negotiate(sides: &mut [Side; 2], edit: impl Fn(&str) -> String) -> Result<String> {
    let offer = edit(&sides[0].offer()?);
    sides[1].receive_offer(&offer)?;
    let answer = sides[1].answer()?;
    sides[0].receive_answer(&answer)?;
    Ok(answer)
}

async fn step(sides: &mut [Side; 2]) -> Result<()> {
    for side in sides.iter_mut() {
        side.send()?;
        side.pump().await?;
    }
    tokio::time::sleep(Duration::from_millis(2)).await;
    Ok(())
}

/// Both sides write media until it arrives where `expected` says (at the first side, at the
/// second), and checks that none is sent the other way.
async fn media(sides: &mut [Side; 2], expected: [bool; 2]) -> Result<()> {
    // What was on its way before.
    for _ in 0..5 {
        step(sides).await?;
    }
    let received = [sides[0].received, sides[1].received];
    let sent = [sides[0].sent, sides[1].sent];
    let until = Instant::now() + Duration::from_secs(10);
    let enough =
        |sides: &[Side; 2]| (0..2).all(|i| !expected[i] || sides[i].received >= received[i] + 20);
    let mut rounds = 0;
    while rounds < 50 || !enough(sides) {
        step(sides).await?;
        rounds += 1;
        ensure!(
            Instant::now() < until,
            "expected media {expected:?}, received {received:?} before and {:?} after",
            [sides[0].received, sides[1].received]
        );
    }
    for i in 0..2 {
        let count = sides[1 - i].sent - sent[1 - i];
        ensure!(expected[i] || count == 0, "{count} packets sent to {i}");
    }
    Ok(())
}

/// The session part of a description and its media sections.
fn split(sdp: &str) -> (String, Vec<String>) {
    let mut parts = sdp.split("\r\nm=");
    let session = parts.next().unwrap_or_default().to_owned() + "\r\n";
    let sections = parts.map(|s| format!("m={}\r\n", s.trim_end())).collect();
    (session, sections)
}

fn m_lines(sdp: &str) -> Vec<String> {
    let first = |section: &String| section.lines().next().unwrap_or_default().to_owned();
    split(sdp).1.iter().map(first).collect()
}

/// `sdp` without the lines that start with one of `prefixes`.
fn without(sdp: &str, prefixes: &[&str]) -> String {
    sdp.split_inclusive("\r\n")
        .filter(|line| !prefixes.iter().any(|prefix| line.starts_with(prefix)))
        .collect()
}

fn line<'a>(sdp: &'a str, prefix: &str) -> &'a str {
    sdp.lines()
        .find(|line| line.starts_with(prefix))
        .unwrap_or_default()
}

/// `sdp` with the port of its only section set to 0.
fn disabled(sdp: &str) -> String {
    sdp.replace("m=audio 9 ", "m=audio 0 ")
}

const DIRECTIONS: [&str; 4] = ["a=sendrecv", "a=sendonly", "a=recvonly", "a=inactive"];

/// webrtc#994: a session-level fingerprint is for the sections without their own (RFC 8122
/// section 5).
#[tokio::test]
async fn the_fingerprint_of_the_section_is_verified() -> Result<()> {
    let bogus = format!("a=fingerprint:sha-256 {}\r\n", ["11"; 32].join(":"));
    let mut sides = sides().await?;
    negotiate(&mut sides, |offer| {
        let own = line(offer, "a=fingerprint:");
        assert!(!own.is_empty());
        let (session, sections) = split(&without(offer, &["a=fingerprint:"]));
        format!("{session}{bogus}{}{own}\r\n", sections[0])
    })?;
    media(&mut sides, [true, true]).await
}

/// webrtc#995: the answer to an offer that takes a DTLS role has the other one (RFC 4145 section
/// 4.1), whatever role is configured, and it is what both sides do.
#[tokio::test]
async fn the_answer_has_the_dtls_role_that_the_offer_leaves() -> Result<()> {
    for (offered, answered) in [("active", "passive"), ("passive", "active")] {
        for configured in [
            RTCDtlsRole::Unspecified,
            RTCDtlsRole::Client,
            RTCDtlsRole::Server,
        ] {
            for is_session_level in [false, true] {
                let mut sides = [
                    Side::new(1000).await?,
                    Side::with_role(2000, configured).await?,
                ];
                let answer = negotiate(&mut sides, |offer| {
                    let (session, sections) = split(&without(offer, &["a=setup:"]));
                    let setup = format!("a=setup:{offered}\r\n");
                    match is_session_level {
                        true => format!("{session}{setup}{}", sections[0]),
                        false => format!("{session}{}{setup}", sections[0]),
                    }
                })?;
                assert_eq!(line(&answer, "a=setup:"), format!("a=setup:{answered}"));
                media(&mut sides, [true, true])
                    .await
                    .with_context(|| format!("{offered}, {configured}, {is_session_level}"))?;
            }
        }
    }
    Ok(())
}

/// webrtc#996: a side that is not to send does not, whatever the application writes, and goes on
/// when it may again (RFC 9429 section 5.11).
#[tokio::test]
async fn a_held_side_does_not_send() -> Result<()> {
    use RTCRtpTransceiverDirection::*;
    let mut sides = sides().await?;
    negotiate(&mut sides, str::to_owned)?;
    media(&mut sides, [true, true]).await?;
    for (offered, answered, expected) in [
        (Sendonly, Recvonly, [false, true]),
        (Inactive, Inactive, [false, false]),
        (Recvonly, Sendonly, [true, false]),
        (Sendrecv, Sendrecv, [true, true]),
    ] {
        sides[0].set_direction(offered)?;
        let answer = negotiate(&mut sides, str::to_owned)?;
        assert_eq!(
            line(&answer, &format!("a={answered}")),
            format!("a={answered}")
        );
        media(&mut sides, expected)
            .await
            .with_context(|| format!("offered {offered}"))?;
    }
    Ok(())
}

/// webrtc#996 and webrtc#999: a first offer that only sends, without naming its SSRC (RFC 8834
/// section 4.8). It gets a transceiver of its own (RFC 9429 section 5.10), and the track of the
/// application waits for an offer.
#[tokio::test]
async fn a_track_without_a_section_is_not_sent() -> Result<()> {
    let mut sides = sides().await?;
    sides[0].set_direction(RTCRtpTransceiverDirection::Sendonly)?;
    let answer = negotiate(&mut sides, |offer| without(offer, &["a=ssrc", "a=msid:"]))?;
    assert_eq!(line(&answer, "a=recvonly"), "a=recvonly");
    media(&mut sides, [false, true]).await?;
    // The track has an id, and is in a stream (RFC 8830 section 3.1).
    let [(track_id, stream_ids)] = &sides[1].opened[..] else {
        panic!("opened: {:?}", sides[1].opened);
    };
    assert!(!track_id.is_empty() && !stream_ids[0].is_empty());

    let offer = sides[1].offer()?;
    assert_eq!(m_lines(&offer).len(), 2, "{offer}");
    sides[0].receive_offer(&offer)?;
    let answer = sides[0].answer()?;
    sides[1].receive_answer(&answer)?;
    media(&mut sides, [true, true]).await
}

#[tokio::test]
async fn an_inactive_first_offer_is_answered_inactive() -> Result<()> {
    let mut sides = sides().await?;
    sides[0].set_direction(RTCRtpTransceiverDirection::Inactive)?;
    let answer = negotiate(&mut sides, str::to_owned)?;
    assert_eq!(line(&answer, "a=inactive"), "a=inactive");
    media(&mut sides, [false, false]).await
}

/// webrtc#997: a section is answered with the type it is offered with (RFC 3264 section 6.1).
/// Rejecting it is all a transceiver can do, whose kind does not change.
#[tokio::test]
async fn a_section_that_changes_its_type_is_rejected_as_that_type() -> Result<()> {
    let to_video = |offer: &str| {
        offer
            .replace("m=audio ", "m=video ")
            .replace("opus/48000/2", "VP8/90000")
    };
    let to_data = |offer: &str| {
        let (session, sections) = split(&without(offer, &["a=rtpmap", "a=fmtp", "a=rtcp-fb"]));
        let (_, attributes) = sections[0].split_once("\r\n").unwrap();
        let m_line = "m=application 9 UDP/DTLS/SCTP webrtc-datachannel";
        format!("{session}{m_line}\r\n{attributes}a=sctp-port:5000\r\n")
    };
    let to_text = |offer: &str| offer.replace("m=audio ", "m=text ");
    let edits: [(&str, &dyn Fn(&str) -> String); 3] = [
        ("m=video 0 UDP/TLS/RTP/SAVPF ", &to_video),
        ("m=application 0 UDP/DTLS/SCTP webrtc-datachannel", &to_data),
        ("m=text 0 UDP/TLS/RTP/SAVPF ", &to_text),
    ];
    for (expected, edit) in edits {
        let mut sides = sides().await?;
        negotiate(&mut sides, str::to_owned)?;
        media(&mut sides, [true, true]).await?;

        // As long as it is not answered, nothing changes, and it can be withdrawn.
        let offer = edit(&sides[0].offer()?);
        sides[1].receive_offer(&offer)?;
        media(&mut sides, [true, true]).await?;
        for side in &mut sides {
            let rollback = RTCSessionDescription::rollback(None)?;
            if side.signaling_state() == RTCSignalingState::HaveLocalOffer {
                side.pc.set_local_description(Instant::now(), rollback)?;
            } else {
                side.pc.set_remote_description(Instant::now(), rollback)?;
            }
        }
        negotiate(&mut sides, str::to_owned)?;
        media(&mut sides, [true, true]).await?;

        let offer = edit(&sides[0].offer()?);
        sides[1].receive_offer(&offer)?;
        let answer = sides[1].answer()?;
        let lines = m_lines(&answer);
        assert!(
            lines.len() == 1 && lines[0].starts_with(expected),
            "{answer}"
        );
        assert_eq!(line(&answer, "a=mid:"), line(&offer, "a=mid:"));
        assert_eq!(line(&answer, "a=candidate:"), "");
        assert_eq!(line(&answer, "a=group:BUNDLE"), "");
        assert_eq!(sides[1].pc.get_transceivers().count(), 0);
        // Offers keep the section (RFC 3264 section 8).
        let offer = sides[1].pc.create_offer(None)?;
        assert!(
            m_lines(&offer.sdp)[0].starts_with(expected),
            "{}",
            offer.sdp
        );
    }
    Ok(())
}

/// webrtc#998: a section without a direction is `sendrecv`, unless the session has one (RFC 3264
/// section 6.1, RFC 8866 section 6.7).
#[tokio::test]
async fn a_section_without_a_direction_is_accepted() -> Result<()> {
    for (session_level, answered, expected) in [
        ("", "a=sendrecv", [true, true]),
        ("a=sendonly\r\n", "a=recvonly", [false, true]),
        ("a=inactive\r\n", "a=inactive", [false, false]),
    ] {
        let mut sides = sides().await?;
        let answer = negotiate(&mut sides, |offer| {
            let (session, sections) = split(&without(offer, &DIRECTIONS));
            format!("{session}{session_level}{}", sections[0])
        })?;
        assert_eq!(line(&answer, answered), answered, "{answer}");
        if expected == [true, true] {
            media(&mut sides, expected).await?;
        }
        assert_eq!(sides[1].signaling_state(), RTCSignalingState::Stable);
    }
    Ok(())
}

/// webrtc#998: a section of an unknown type is rejected, not left out (RFC 3264 section 6), and
/// later offers keep it (section 8).
#[tokio::test]
async fn a_section_of_an_unknown_type_is_rejected() -> Result<()> {
    let mut sides = sides().await?;
    let offer = sides[0].offer()?;
    let with_text = |sdp: &str| {
        let text = split(sdp).1[0]
            .replace("m=audio ", "m=text ")
            .replace("a=mid:0", "a=mid:t");
        sdp.replace("a=group:BUNDLE 0", "a=group:BUNDLE 0 t") + &text
    };
    sides[1].receive_offer(&with_text(&offer))?;
    let answer = sides[1].answer()?;
    let (session, sections) = split(&answer);
    assert_eq!(sections.len(), 2, "{answer}");
    assert!(sections[0].starts_with("m=audio 9 "), "{answer}");
    assert!(sections[1].starts_with("m=text 0 "), "{answer}");
    assert_eq!(line(&sections[1], "a=mid:"), "a=mid:t");
    assert_eq!(line(&session, "a=group:"), "a=group:BUNDLE 0");
    // The first side knows of one section only.
    sides[0].receive_answer(&format!("{session}{}", sections[0]))?;
    media(&mut sides, [true, true]).await?;

    let offer = sides[1].pc.create_offer(None)?;
    let lines = m_lines(&offer.sdp);
    assert!(
        lines.len() == 2 && lines[1].starts_with("m=text 0 "),
        "{}",
        offer.sdp
    );
    Ok(())
}

/// webrtc#1000: a section with port 0 is answered with port 0 and nothing of a transport (RFC 3264
/// section 8.2), whether or not the BUNDLE group still has it.
#[tokio::test]
async fn a_disabled_section_is_rejected() -> Result<()> {
    for prefixes in [&[][..], &["a=group:"]] {
        let mut sides = sides().await?;
        let offer = without(&disabled(&sides[0].offer()?), prefixes);
        sides[1].receive_offer(&offer)?;
        let answer = sides[1].answer()?;
        assert!(m_lines(&answer)[0].starts_with("m=audio 0 "), "{answer}");
        for prefix in [
            "a=candidate:",
            "a=end-of-candidates",
            "a=ice-ufrag",
            "a=group:",
        ] {
            assert_eq!(line(&answer, prefix), "", "{answer}");
        }
    }
    Ok(())
}

/// webrtc#1000: the same for data channels, which can be offered later.
#[tokio::test]
async fn a_disabled_data_section_is_rejected() -> Result<()> {
    let mut sides = sides().await?;
    sides[0].pc.create_data_channel("data", None)?;
    let offer = sides[0]
        .offer()?
        .replace("m=application 9 ", "m=application 0 ");
    sides[1].receive_offer(&offer)?;
    let answer = sides[1].answer()?;
    let (session, sections) = split(&answer);
    assert!(sections[0].starts_with("m=audio 9 "), "{answer}");
    assert!(
        sections[1].starts_with("m=application 0 UDP/DTLS/SCTP webrtc-datachannel"),
        "{answer}"
    );
    assert_eq!(line(&sections[1], "a=ice-ufrag"), "");
    assert_eq!(line(&session, "a=group:"), "a=group:BUNDLE 0");
    sides[0].receive_answer(&answer)?;
    media(&mut sides, [true, true]).await?;

    // Without a data channel the section stays rejected, with one it is offered.
    let offer = sides[1].pc.create_offer(None)?;
    assert!(m_lines(&offer.sdp)[1].starts_with("m=application 0 "));
    sides[1].pc.create_data_channel("data", None)?;
    let offer = sides[1].pc.create_offer(None)?;
    assert!(m_lines(&offer.sdp)[1].starts_with("m=application 9 "));
    Ok(())
}

/// webrtc#1000: a section that cannot get a transport has none in the answer. There is one, for
/// the BUNDLE group, or without a group for the first section.
#[tokio::test]
async fn only_a_section_with_a_transport_has_candidates() -> Result<()> {
    for (group, accepted) in [("a=group:BUNDLE 1", 1), ("a=group:BUNDLE 0", 0), ("", 0)] {
        let mut sides = sides().await?;
        sides[0]
            .pc
            .add_transceiver_from_kind(RtpCodecKind::Video, None)?;
        let answer = negotiate(&mut sides, |offer| {
            let bundled = line(offer, "a=group:").to_owned();
            match group {
                "" => without(offer, &["a=group:"]),
                _ => offer.replace(&bundled, group),
            }
        })?;
        let (session, sections) = split(&answer);
        assert_eq!(line(&session, "a=group:"), group, "{answer}");
        for (i, section) in sections.iter().enumerate() {
            let port = if i == accepted { " 9 " } else { " 0 " };
            assert!(m_lines(&answer)[i].contains(port), "{answer}");
            for prefix in ["a=candidate:", "a=ice-ufrag:"] {
                assert_eq!(!line(section, prefix).is_empty(), i == accepted, "{answer}");
            }
        }
        if accepted == 0 {
            media(&mut sides, [true, true]).await?;
        }
    }
    Ok(())
}

/// `section` with the transport attributes of another transport.
fn with_other_transport(section: &str) -> String {
    let own = [
        "a=ice-ufrag:",
        "a=ice-pwd:",
        "a=candidate:",
        "a=fingerprint:",
    ];
    let fingerprint = ["22"; 32].join(":");
    format!(
        "{}a=ice-ufrag:other\r\na=ice-pwd:{}\r\na=fingerprint:sha-256 {fingerprint}\r\n\
         a=candidate:1 1 udp 2130706431 127.0.0.1 9 typ host\r\n",
        without(section, &own),
        "o".repeat(24)
    )
}

/// `sdp` with the session-level fingerprint in each section instead.
fn with_section_fingerprints(sdp: &str) -> (String, Vec<String>) {
    let fingerprint = line(sdp, "a=fingerprint:");
    let (session, sections) = split(&without(sdp, &["a=fingerprint:"]));
    let sections = sections.iter().map(|s| format!("{s}{fingerprint}\r\n"));
    (session, sections.collect())
}

/// What an offer without a BUNDLE group has, a transport for each section, of which one is used:
/// that of the first section that is accepted. The others do not matter, whatever is in them
/// (RFC 8122 section 5, RFC 8839 section 5.4).
#[tokio::test]
async fn sections_with_a_transport_of_their_own_are_rejected() -> Result<()> {
    type Edit = fn(&str) -> String;
    let cases: [(&str, Edit, usize); 4] = [
        ("another transport", |s| s.to_owned(), 0),
        ("disabled", |s| s.replace("m=audio 9 ", "m=audio 0 "), 1),
        ("unknown type", |s| s.replace("m=audio ", "m=text "), 1),
        (
            "unknown codec",
            |s| {
                let s = without(s, &["a=rtpmap:", "a=fmtp:", "a=rtcp-fb:"]);
                let rest = s.split_once("\r\n").unwrap().1.to_owned();
                format!("m=audio 9 UDP/TLS/RTP/SAVPF 77\r\n{rest}a=rtpmap:77 none/8000\r\n")
            },
            1,
        ),
    ];
    for (what, edit, accepted) in cases {
        let mut sides = sides().await?;
        let is_first = accepted == 0;
        // Audio is the section that is accepted, first or second.
        let answer = {
            sides[0].pc.add_transceiver_from_kind(
                if is_first {
                    RtpCodecKind::Video
                } else {
                    RtpCodecKind::Audio
                },
                None,
            )?;
            let offer = sides[0].offer()?;
            let (session, mut sections) = with_section_fingerprints(&offer);
            sections[1 - accepted] = with_other_transport(&edit(&sections[1 - accepted]));
            let offer = without(&session, &["a=group:"]) + &sections.concat();
            sides[1].receive_offer(&offer).context(what)?;
            sides[1].answer()?
        };
        let sections = split(&answer).1;
        assert_eq!(sections.len(), 2, "{what}: {answer}");
        for (i, section) in sections.iter().enumerate() {
            let port = if i == accepted { " 9 " } else { " 0 " };
            assert!(
                section.lines().next().unwrap().contains(port),
                "{what}: {answer}"
            );
            let has_transport = !line(section, "a=ice-ufrag:").is_empty();
            assert_eq!(has_transport, i == accepted, "{what}: {answer}");
        }
        assert_eq!(line(&answer, "a=group:"), "", "{what}: {answer}");
        if is_first {
            sides[0].receive_answer(&answer)?;
            media(&mut sides, [true, true]).await.context(what)?;
        } else {
            // The media of the first side is in the section that is rejected.
            sides[0].receive_answer(&answer)?;
            media(&mut sides, [true, false]).await.context(what)?;
        }
    }
    Ok(())
}

/// ICE credentials at session level are only for the sections without their own (RFC 8839 section
/// 5.4).
#[tokio::test]
async fn the_ice_credentials_of_the_section_are_used() -> Result<()> {
    let mut sides = sides().await?;
    negotiate(&mut sides, |offer| {
        let (session, sections) = split(offer);
        let other = "a=ice-ufrag:other\r\na=ice-pwd:oooooooooooooooooooooooo\r\n";
        format!("{session}{other}{}", sections[0])
    })?;
    media(&mut sides, [true, true]).await
}

/// In an offer that bundles for the first time each section has its own ICE credentials (RFC 9429
/// section 5.2.1), and those of the tagged one are used (RFC 9143 section 7.1.3), which need not be
/// the first section. It is tagged in the answer too (RFC 9143 section 7.3.1).
#[tokio::test]
async fn a_bundle_group_has_the_transport_of_the_tagged_section() -> Result<()> {
    for tag in 0..2 {
        let mut sides = sides().await?;
        sides[0]
            .pc
            .add_transceiver_from_kind(RtpCodecKind::Video, None)?;
        let group = format!("a=group:BUNDLE {tag} {}", 1 - tag);
        let answer = negotiate(&mut sides, |offer| {
            let (session, mut sections) = split(offer);
            let own = ["a=fingerprint:"];
            sections[1 - tag] = without(&with_other_transport(&sections[1 - tag]), &own);
            session.replace(line(offer, "a=group:"), &group) + &sections.concat()
        })?;
        assert_eq!(line(&answer, "a=group:"), group, "{answer}");
        for (i, section) in split(&answer).1.iter().enumerate() {
            assert!(m_lines(&answer)[i].contains(" 9 "), "{answer}");
            let has_candidates = !line(section, "a=candidate:").is_empty();
            assert_eq!(has_candidates, i == tag, "{answer}");
        }
        media(&mut sides, [true, true]).await?;
    }
    Ok(())
}

/// If the only section with a transport has no codec for us, the bundle-only one that it was for
/// cannot be accepted either (RFC 9143 section 7.3.1).
#[tokio::test]
async fn a_bundle_only_section_is_not_tagged() -> Result<()> {
    let mut sides = sides().await?;
    sides[0]
        .pc
        .add_transceiver_from_kind(RtpCodecKind::Video, None)?;
    let (session, mut sections) = split(&sides[0].offer()?);
    let audio = without(&sections[0], &["a=rtpmap:", "a=fmtp:", "a=rtcp-fb:"]);
    let rest = audio.split_once("\r\n").unwrap().1;
    sections[0] = format!("m=audio 9 UDP/TLS/RTP/SAVPF 77\r\n{rest}a=rtpmap:77 none/8000\r\n");
    let own = ["a=ice-ufrag:", "a=ice-pwd:", "a=candidate:", "a=setup:"];
    sections[1] =
        without(&sections[1], &own).replace("m=video 9 ", "m=video 0 ") + "a=bundle-only\r\n";

    sides[1].receive_offer(&(session + &sections.concat()))?;
    let answer = sides[1].answer()?;
    assert_eq!(line(&answer, "a=group:"), "", "{answer}");
    assert_eq!(m_lines(&answer).len(), 2, "{answer}");
    for m_line in m_lines(&answer) {
        assert!(m_line.contains(" 0 "), "{answer}");
    }
    assert!(!answer.contains("a=bundle-only"), "{answer}");

    // Nor is anything left behind: the next offer is a usual one.
    sides[0].receive_answer(&answer)?;
    let mut next = Side::new(3000).await?;
    let offer = next.offer()?;
    // The sections of before stay.
    let (session, mut sections) = split(&offer);
    sections[0] = sections[0].replace("a=mid:0", "a=mid:2");
    let old =
        "m=audio 0 UDP/TLS/RTP/SAVPF 0\r\na=mid:0\r\nm=video 0 UDP/TLS/RTP/SAVPF 0\r\na=mid:1\r\n";
    let session = session.replace("a=group:BUNDLE 0", "a=group:BUNDLE 2");
    sides[1].receive_offer(&(session + old + &sections[0]))?;
    let answer = sides[1].answer()?;
    assert_eq!(line(&answer, "a=group:"), "a=group:BUNDLE 2", "{answer}");
    assert!(m_lines(&answer)[2].contains(" 9 "), "{answer}");
    Ok(())
}

/// The sections of a group share the DTLS association, so they cannot have different certificates.
#[tokio::test]
async fn a_bundle_group_with_two_certificates_is_refused() -> Result<()> {
    let mut sides = sides().await?;
    sides[0]
        .pc
        .add_transceiver_from_kind(RtpCodecKind::Video, None)?;
    let (session, mut sections) = with_section_fingerprints(&sides[0].offer()?);
    sections[1] = with_other_transport(&sections[1]);
    assert!(
        sides[1]
            .receive_offer(&(session + &sections.concat()))
            .is_err()
    );
    Ok(())
}

/// Ways to spoil a description, each failing another step of applying it.
fn spoilt(sdp: &str) -> Vec<(&'static str, String)> {
    let ufrag = line(sdp, "a=ice-ufrag:");
    let inactive = without(sdp, &DIRECTIONS) + "a=inactive\r\n";
    vec![
        ("no ufrag", without(&inactive, &["a=ice-ufrag:"])),
        ("no pwd", without(sdp, &["a=ice-pwd:"])),
        ("empty ufrag", sdp.replace(ufrag, "a=ice-ufrag:")),
        ("bad candidate", format!("{sdp}a=candidate:nonsense\r\n")),
        ("no mid", without(sdp, &["a=mid:"])),
        ("bad extension", format!("{sdp}a=extmap:x y\r\n")),
        ("bad format", sdp.replace("SAVPF 111", "SAVPF x")),
        // Everything else is fine, and the section would stop its transceiver.
        (
            "disabled, and a bad one",
            disabled(sdp) + "m=audio 9 UDP/TLS/RTP/SAVPF 111\r\na=mid:x\r\n",
        ),
    ]
}

/// webrtc#1001: a description that is refused leaves the session as it was (RFC 9429 section
/// 5.10), and the next one is applied.
#[tokio::test]
async fn a_refused_offer_changes_nothing() -> Result<()> {
    let mut sides = sides().await?;
    negotiate(&mut sides, str::to_owned)?;
    media(&mut sides, [true, true]).await?;

    let offer = sides[0].offer()?;
    for (what, bad) in spoilt(&offer) {
        let remote = sides[1].pc.remote_description().cloned();
        let result = sides[1].receive_offer(&bad);
        ensure!(result.is_err(), "{what} is accepted");
        assert_eq!(
            sides[1].signaling_state(),
            RTCSignalingState::Stable,
            "{what}"
        );
        let pc = &mut sides[1].pc;
        assert!(pc.pending_remote_description().is_none(), "{what}");
        assert_eq!(
            pc.remote_description().map(|desc| &desc.sdp),
            remote.as_ref().map(|desc| &desc.sdp),
            "{what}"
        );
        let ids: Vec<_> = pc.get_transceivers().collect();
        assert_eq!(ids.len(), 1, "{what}");
        let transceiver = pc.rtp_transceiver(ids[0]).context("transceiver")?;
        assert!(!transceiver.stopped(), "{what}");
        assert_eq!(
            transceiver.current_direction(),
            RTCRtpTransceiverDirection::Sendrecv,
            "{what}"
        );
        media(&mut sides, [true, true]).await.context(what)?;
    }

    sides[1].receive_offer(&offer)?;
    let answer = sides[1].answer()?;
    assert_eq!(line(&answer, "a=sendrecv"), "a=sendrecv");
    sides[0].receive_answer(&answer)?;
    media(&mut sides, [true, true]).await
}

/// webrtc#1001: the same for a first offer, which also has to have a fingerprint, and for an
/// answer.
#[tokio::test]
async fn a_refused_first_description_changes_nothing() -> Result<()> {
    let with_fingerprint = |sdp: &str| {
        let mut all = spoilt(sdp);
        all.push(("no fingerprint", without(sdp, &["a=fingerprint:"])));
        all
    };
    let mut sides = sides().await?;
    let offer = sides[0].offer()?;
    for (what, bad) in with_fingerprint(&offer) {
        ensure!(sides[1].receive_offer(&bad).is_err(), "{what} is accepted");
        assert_eq!(
            sides[1].signaling_state(),
            RTCSignalingState::Stable,
            "{what}"
        );
        let pc = &mut sides[1].pc;
        assert!(pc.remote_description().is_none(), "{what}");
        assert_eq!(pc.get_transceivers().count(), 1, "{what}");
    }
    sides[1].receive_offer(&offer)?;
    let answer = sides[1].answer()?;

    for (what, bad) in with_fingerprint(&answer) {
        ensure!(sides[0].receive_answer(&bad).is_err(), "{what} is accepted");
        assert_eq!(
            sides[0].signaling_state(),
            RTCSignalingState::HaveLocalOffer,
            "{what}"
        );
        let pc = &mut sides[0].pc;
        assert!(pc.remote_description().is_none(), "{what}");
        assert!(pc.current_local_description().is_none(), "{what}");
    }
    sides[0].receive_answer(&answer)?;
    media(&mut sides, [true, true]).await
}
