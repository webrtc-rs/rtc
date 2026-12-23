//! An encoding that names no codec is sent with one that was negotiated (W3C webrtc-pc, `codec` of
//! `RTCRtpEncodingParameters`), and the interceptors have to know its stream: they answer NACKs for
//! it and report on it.

use anyhow::{Context, Result, ensure};
use bytes::{Bytes, BytesMut};
use rtc::interceptor::Registry;
use rtc::peer_connection::configuration::interceptor_registry::register_default_interceptors;
use rtc::peer_connection::configuration::media_engine::MediaEngine;
use rtc::peer_connection::event::RTCPeerConnectionEvent;
use rtc::peer_connection::message::RTCMessage;
use rtc::peer_connection::state::RTCPeerConnectionState;
use rtc::peer_connection::transport::{CandidateConfig, CandidateHostConfig, RTCIceCandidate};
use rtc::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtc::rtp;
use rtc::rtp_transceiver::rtp_sender::{RTCRtpEncodingParameters, RtpCodecKind};
use rtc::rtp_transceiver::{RTCRtpSenderId, RTCRtpTransceiverDirection, RTCRtpTransceiverInit};
use rtc::sansio::Protocol;
use rtc::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use std::collections::HashSet;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

/// The packet that is lost the first time it is sent.
const LOST: u16 = 20;

async fn peer() -> Result<(RTCPeerConnection, UdpSocket)> {
    let mut media_engine = MediaEngine::default();
    media_engine.register_default_codecs()?;
    let registry = register_default_interceptors(Registry::new(), &mut media_engine)?;
    let mut pc = RTCPeerConnectionBuilder::new()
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
    Ok((pc, socket))
}

/// Returns whether the connection has been established by one of the events since the last call.
fn receive(pc: &mut RTCPeerConnection, socket: &UdpSocket) -> Result<bool> {
    let mut buf = [0u8; 2048];
    while let Ok((n, peer_addr)) = socket.try_recv_from(&mut buf) {
        pc.handle_read(TaggedBytesMut::new(
            Instant::now(),
            TransportContext::new(socket.local_addr()?, peer_addr, TransportProtocol::UDP),
            BytesMut::from(&buf[..n]),
        ))?;
    }
    let mut is_connected = false;
    while let Some(event) = pc.poll_event() {
        is_connected |= matches!(
            event,
            RTCPeerConnectionEvent::OnConnectionStateChangeEvent(RTCPeerConnectionState::Connected)
        );
    }
    Ok(is_connected)
}

#[tokio::test]
async fn a_sender_without_a_codec_retransmits_and_reports() -> Result<()> {
    let (mut offerer, offerer_socket) = peer().await?;
    let (mut answerer, answerer_socket) = peer().await?;
    let id = offerer.add_transceiver_from_kind(
        RtpCodecKind::Video,
        Some(
            RTCRtpTransceiverInit::default()
                .with_direction(RTCRtpTransceiverDirection::Sendonly)
                .with_send_encodings(vec![RTCRtpEncodingParameters::default()]),
        ),
    )?;
    let sender_id = RTCRtpSenderId::from(id);

    let offer = offerer.create_offer(None)?;
    offerer.set_local_description(Instant::now(), offer.clone())?;
    answerer.set_remote_description(Instant::now(), offer)?;
    let answer = answerer.create_answer(None)?;
    answerer.set_local_description(Instant::now(), answer.clone())?;
    offerer.set_remote_description(Instant::now(), answer)?;

    let mut sender = offerer.rtp_sender(sender_id).context("sender")?;
    let parameters = sender.get_parameters();
    let ssrc = parameters.encodings[0].rtp_coding_parameters.ssrc;
    let ssrc = ssrc.context("SSRC")?;
    let codec = parameters.rtp_parameters.codecs.first().context("codec")?;
    let payload_type = codec.payload_type;

    let mut connected = [false, false];
    let mut sequence = 0;
    let mut received = HashSet::new();
    let (mut losses, mut reports) = (0, 0);
    let until = Instant::now() + Duration::from_secs(10);
    while reports == 0 || !received.contains(&LOST) {
        ensure!(
            Instant::now() < until,
            "{losses} lost, {reports} sender reports, {} packets of {sequence} received, \
             the lost one: {}",
            received.len(),
            received.contains(&LOST)
        );
        // Media only starts once it can arrive, so that nothing else is missing.
        if connected == [true, true] {
            sequence += 1;
            let header = rtp::header::Header::default()
                .with_version(2)
                .with_payload_type(payload_type)
                .with_sequence_number(sequence)
                .with_timestamp(u32::from(sequence) * 900)
                .with_ssrc(ssrc);
            let packet = rtp::packet::Packet::new(header, Bytes::from_static(&[0; 32]));
            let mut sender = offerer.rtp_sender(sender_id).context("sender")?;
            sender.write_rtp(Instant::now(), packet)?;
        }

        offerer.handle_timeout(Instant::now())?;
        while let Some(msg) = offerer.poll_write() {
            // The headers of SRTP and SRTCP are readable. RTX has an SSRC of its own.
            let data = &msg.message[..];
            let is_media = data.len() >= 12
                && (128..192).contains(&data[0])
                && !(192..=223).contains(&data[1])
                && data[8..12] == ssrc.to_be_bytes();
            if is_media && data[2..4] == LOST.to_be_bytes() && losses == 0 {
                losses += 1;
                continue;
            }
            let is_sender_report = data.len() >= 8
                && (128..192).contains(&data[0])
                && data[1] == 200
                && data[4..8] == ssrc.to_be_bytes();
            reports += usize::from(is_sender_report);
            let to = msg.transport.peer_addr;
            offerer_socket.send_to(&msg.message, to).await?;
        }
        answerer.handle_timeout(Instant::now())?;
        while let Some(msg) = answerer.poll_write() {
            let to = msg.transport.peer_addr;
            answerer_socket.send_to(&msg.message, to).await?;
        }
        connected[0] |= receive(&mut offerer, &offerer_socket)?;
        connected[1] |= receive(&mut answerer, &answerer_socket)?;
        while let Some(msg) = answerer.poll_read() {
            if let RTCMessage::RtpPacket(_, packet) = msg.message {
                received.insert(packet.header.sequence_number);
            }
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(losses, 1);
    Ok(())
}
