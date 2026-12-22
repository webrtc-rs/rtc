//! Media of bundled sections whose payload types change with the offerer's codec preferences
//! (rtc#328), over loopback UDP. The answerer has no preferences, and has to follow each section's
//! payload types when it sends as well as when it receives (RFC 9429 section 5.11), and the RTCP
//! feedback that is negotiated.

use anyhow::{Context, Result, ensure};
use bytes::{Bytes, BytesMut};
use rtc::interceptor::Registry;
use rtc::media_stream::MediaStreamTrack;
use rtc::peer_connection::configuration::interceptor_registry::register_default_interceptors;
use rtc::peer_connection::configuration::media_engine::{
    MIME_TYPE_H264, MIME_TYPE_RTX, MediaEngine,
};
use rtc::peer_connection::message::RTCMessage;
use rtc::peer_connection::transport::{CandidateConfig, CandidateHostConfig, RTCIceCandidate};
use rtc::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtc::rtp;
use rtc::rtp_transceiver::RTCRtpSenderId;
use rtc::rtp_transceiver::rtp_sender::{
    RTCPFeedback, RTCRtpCodec, RTCRtpCodecParameters, RTCRtpCodingParameters,
    RTCRtpEncodingParameters, RtpCodecKind,
};
use rtc::sansio::Protocol;
use rtc::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

fn codec(mime_type: &str, payload_type: u8, fmtp: &str, fb: &[&str]) -> RTCRtpCodecParameters {
    let feedback = |typ: &&str| RTCPFeedback {
        typ: (*typ).to_owned(),
        parameter: String::new(),
    };
    RTCRtpCodecParameters {
        rtp_codec: RTCRtpCodec {
            mime_type: mime_type.to_owned(),
            clock_rate: 90000,
            channels: 0,
            sdp_fmtp_line: fmtp.to_owned(),
            rtcp_feedback: fb.iter().map(feedback).collect(),
        },
        payload_type,
    }
}

/// H.264 of a level and its RTX, as payload types 102 and 103.
fn h264(level: &str) -> Vec<RTCRtpCodecParameters> {
    let fmtp =
        format!("level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e0{level}");
    vec![
        codec(MIME_TYPE_H264, 102, &fmtp, &["nack"]),
        codec(MIME_TYPE_RTX, 103, "apt=102", &[]),
    ]
}

/// The SSRC and the payload type of an RTP datagram. SRTP leaves the header readable.
fn rtp_header(datagram: &[u8]) -> Option<(u32, u8)> {
    let is_rtp = datagram.len() >= 12
        && (128..192).contains(&datagram[0])
        && !(64..96).contains(&(datagram[1] & 0x7f));
    is_rtp.then(|| {
        let ssrc = u32::from_be_bytes(datagram[8..12].try_into().unwrap());
        (ssrc, datagram[1] & 0x7f)
    })
}

/// A peer that sends two videos.
struct Side {
    pc: RTCPeerConnection,
    socket: UdpSocket,
    senders: Vec<(RTCRtpSenderId, u32)>,
    sequence: u16,
    /// The SSRC of a stream whose next packet gets lost.
    lose: Option<u32>,
    lost: Vec<u32>,
    /// (SSRC, payload type) of each RTP packet sent.
    sent: Vec<(u32, u8)>,
    /// How many generic NACKs were sent.
    nacks: usize,
    /// (SSRC, payload type, sequence number) of each packet the application received.
    received: Vec<(u32, u8, u16)>,
}

impl Side {
    async fn new(first_ssrc: u32) -> Result<Self> {
        let mut media_engine = MediaEngine::default();
        for codec in h264("1f") {
            media_engine.register_codec(codec, RtpCodecKind::Video)?;
        }
        let registry = register_default_interceptors(Registry::new(), &mut media_engine)?;
        let mut pc = RTCPeerConnectionBuilder::new()
            .with_media_engine(media_engine)
            .with_interceptor_registry(registry)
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
        let mut senders = vec![];
        for ssrc in [first_ssrc, first_ssrc + 1] {
            let track = MediaStreamTrack::new(
                "stream".to_owned(),
                format!("track-{ssrc}"),
                String::new(),
                RtpCodecKind::Video,
                vec![RTCRtpEncodingParameters {
                    rtp_coding_parameters: RTCRtpCodingParameters {
                        ssrc: Some(ssrc),
                        ..Default::default()
                    },
                    codec: h264("1f")[0].rtp_codec.clone(),
                    ..Default::default()
                }],
            );
            let transceiver = pc.add_transceiver_from_track(track, None)?;
            let transceiver = pc.rtp_transceiver(transceiver).context("transceiver")?;
            senders.push((transceiver.sender().context("sender")?, ssrc));
        }
        Ok(Self {
            pc,
            socket,
            senders,
            sequence: 0,
            lose: None,
            lost: vec![],
            sent: vec![],
            nacks: 0,
            received: vec![],
        })
    }

    /// Sends a packet of each video, with the payload type its sender's parameters have.
    fn send(&mut self) -> Result<()> {
        self.sequence += 1;
        for (id, ssrc) in &self.senders {
            let mut sender = self.pc.rtp_sender(*id).context("sender")?;
            let payload_type = sender.get_parameters().rtp_parameters.codecs[0].payload_type;
            let header = rtp::header::Header {
                version: 2,
                payload_type,
                sequence_number: self.sequence,
                timestamp: u32::from(self.sequence) * 3000,
                ssrc: *ssrc,
                ..Default::default()
            };
            let payload = Bytes::from_static(&[0; 32]);
            sender.write_rtp(Instant::now(), rtp::packet::Packet { header, payload })?;
        }
        Ok(())
    }

    async fn pump(&mut self) -> Result<()> {
        self.pc.handle_timeout(Instant::now())?;
        while let Some(msg) = self.pc.poll_write() {
            // Version 2 with FMT 1, and RTPFB. SRTCP leaves the header readable.
            if msg.message.starts_with(&[0x81, 205]) {
                self.nacks += 1;
            }
            if let Some((ssrc, payload_type)) = rtp_header(&msg.message) {
                self.sent.push((ssrc, payload_type));
                if self.lose == Some(ssrc) {
                    self.lose = None;
                    self.lost.push(ssrc);
                    continue;
                }
            }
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
        while self.pc.poll_event().is_some() {}
        while let Some(msg) = self.pc.poll_read() {
            if let RTCMessage::RtpPacket(_, packet) = msg.message {
                let header = packet.header;
                self.received
                    .push((header.ssrc, header.payload_type, header.sequence_number));
            }
        }
        Ok(())
    }
}

fn negotiate(offerer: &mut Side, answerer: &mut Side) -> Result<()> {
    let now = Instant::now();
    let offer = offerer.pc.create_offer(None)?;
    offerer.pc.set_local_description(now, offer.clone())?;
    answerer.pc.set_remote_description(now, offer)?;
    let answer = answerer.pc.create_answer(None)?;
    answerer.pc.set_local_description(now, answer.clone())?;
    offerer.pc.set_remote_description(now, answer)?;
    Ok(())
}

/// Sends media both ways until each side has received 5 more packets of both videos, in order and
/// with the payload types given.
async fn media(sides: &mut [Side; 2], payload_types: [u8; 2]) -> Result<()> {
    let before = sides.each_ref().map(|side| side.received.len());
    let ssrcs = [1, 0].map(|other: usize| [0, 1].map(|i| sides[other].senders[i].1));
    let until = Instant::now() + Duration::from_secs(10);
    loop {
        for side in sides.iter_mut() {
            // Only fails before the connection is there.
            let _ = side.send();
            side.pump().await?;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
        let is_complete = (0..2).all(|side| {
            (0..2).all(|i| {
                let expected = (ssrcs[side][i], payload_types[i]);
                let new = &sides[side].received[before[side]..];
                new.iter().filter(|p| (p.0, p.1) == expected).count() >= 5
            })
        });
        if is_complete {
            return Ok(());
        }
        ensure!(
            Instant::now() < until,
            "no media as {payload_types:?}: {:?}",
            sides.each_ref().map(|side| side.received.last())
        );
    }
}

/// Loses a packet of each video each way, and waits until it was received after all.
async fn retransmission(sides: &mut [Side; 2], rtx_payload_types: [u8; 2]) -> Result<()> {
    for from in 0..2 {
        for (i, rtx_payload_type) in rtx_payload_types.into_iter().enumerate() {
            let ssrc = sides[from].senders[i].1;
            let sent_before = sides[from].sent.len();
            sides[from].lose = Some(ssrc);
            sides[from].send()?;
            let lost = sides[from].sequence;
            let until = Instant::now() + Duration::from_secs(5);
            while !sides[1 - from]
                .received
                .iter()
                .any(|(s, _, sequence)| (*s, *sequence) == (ssrc, lost))
            {
                ensure!(
                    Instant::now() < until,
                    "{ssrc} was not retransmitted as {rtx_payload_type}, sent: {:?}",
                    sides[from].sent[sent_before..]
                        .iter()
                        .filter(|(s, _)| sides[from].senders.iter().all(|(_, ssrc)| ssrc != s))
                        .collect::<Vec<_>>()
                );
                for side in sides.iter_mut() {
                    side.send()?;
                    side.pump().await?;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            ensure!(sides[from].lost.last() == Some(&ssrc), "nothing was lost");
            let sent = &sides[from].sent[sent_before..];
            ensure!(
                sent.iter().any(|(_, p)| *p == rtx_payload_type),
                "retransmitted, but not as {rtx_payload_type}"
            );
        }
    }
    Ok(())
}

/// Loses a packet of each video each way, and checks that nothing is done about it.
async fn no_retransmission(sides: &mut [Side; 2]) -> Result<()> {
    let before = sides
        .each_ref()
        .map(|side| (side.nacks, side.sent.len(), side.received.len()));
    for i in 0..2 {
        for side in sides.iter_mut() {
            side.lose = Some(side.senders[i].1);
        }
        // NACKs are sent every 100 ms.
        let until = Instant::now() + Duration::from_millis(350);
        while Instant::now() < until {
            for side in sides.iter_mut() {
                side.send()?;
                side.pump().await?;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
    for (side, (nacks, sent, received)) in sides.iter().zip(before) {
        ensure!(side.lose.is_none(), "nothing was lost");
        ensure!(side.nacks == nacks, "{} NACKs", side.nacks - nacks);
        ensure!(
            side.sent[sent..].iter().all(|(_, p)| *p == 102),
            "retransmitted without NACK"
        );
        ensure!(side.received.len() > received + 20, "media stopped");
    }
    Ok(())
}

/// A renegotiation that only changes RTCP feedback is followed by both sides (RFC 4585 section
/// 4.2). NACK given up and back again has to go on with the RTX sequence numbers: SRTP discards
/// those it had before.
#[tokio::test]
async fn retransmission_follows_the_negotiated_feedback() -> Result<()> {
    for enabled_first in [false, true] {
        let mut sides = [Side::new(1000).await?, Side::new(2000).await?];
        for round in 0..4 {
            let is_enabled = enabled_first == (round % 2 == 0);
            let mut preferences = h264("1f");
            if !is_enabled {
                preferences[0].rtp_codec.rtcp_feedback.clear();
            }
            let pc = &mut sides[0].pc;
            let ids: Vec<_> = pc.get_transceivers().collect();
            for id in ids {
                let mut transceiver = pc.rtp_transceiver(id).context("transceiver")?;
                transceiver.set_codec_preferences(preferences.clone())?;
            }
            let [offerer, answerer] = &mut sides;
            negotiate(offerer, answerer)?;
            media(&mut sides, [102, 102]).await?;
            if is_enabled {
                let before = sides.each_ref().map(|side| side.nacks);
                retransmission(&mut sides, [103, 103]).await?;
                ensure!(sides.iter().zip(before).all(|(side, n)| side.nacks > n));
            } else {
                no_retransmission(&mut sides).await?;
            }
        }
    }
    Ok(())
}

#[tokio::test]
async fn media_follows_a_sections_payload_types() -> Result<()> {
    let mut sides = [Side::new(1000).await?, Side::new(2000).await?];
    let second = {
        let pc = &mut sides[0].pc;
        let ids: Vec<_> = pc.get_transceivers().collect();
        for id in &ids {
            let mut transceiver = pc.rtp_transceiver(*id).context("transceiver")?;
            transceiver.set_codec_preferences(h264("1f"))?;
        }
        ids[1]
    };
    let [offerer, answerer] = &mut sides;
    negotiate(offerer, answerer)?;
    media(&mut sides, [102, 102]).await?;
    retransmission(&mut sides, [103, 103]).await?;

    // Another level cannot have the payload type that the first section has.
    let mut transceiver = sides[0].pc.rtp_transceiver(second).context("transceiver")?;
    transceiver.set_codec_preferences(h264("0d"))?;
    let [offerer, answerer] = &mut sides;
    negotiate(offerer, answerer)?;
    media(&mut sides, [102, 96]).await?;
    retransmission(&mut sides, [103, 97]).await?;

    // Nor does it change if the other side offers.
    let [offerer, answerer] = &mut sides;
    negotiate(answerer, offerer)?;
    media(&mut sides, [102, 96]).await?;
    retransmission(&mut sides, [103, 97]).await
}
