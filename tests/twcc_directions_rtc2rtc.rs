//! The transport-wide sequence number is only negotiated in the direction that something in the chain
//! handles: numbering what is sent, or reporting on what is received. The FlexFEC encoder relies on
//! it, as it reserves the space for the number (webrtc-rs/rtc#438).

use anyhow::{Context, Result, ensure};
use bytes::{Bytes, BytesMut};
use rtc::interceptor::{FlexFec03ReceiveBuilder, FlexFec03SendBuilder, Gcc, Registry, Slot};
use rtc::peer_connection::configuration::interceptor_registry::{
    CongestionFeedback, configure_congestion_control, configure_simulcast_extension_headers,
    configure_twcc, configure_twcc_receiver_only, configure_twcc_sender_only,
    register_default_interceptors,
};
use rtc::peer_connection::configuration::media_engine::{
    MIME_TYPE_FLEX_FEC03, MIME_TYPE_VP8, MediaEngine,
};
use rtc::peer_connection::event::RTCPeerConnectionEvent;
use rtc::peer_connection::message::RTCMessage;
use rtc::peer_connection::state::RTCPeerConnectionState;
use rtc::peer_connection::transport::{CandidateConfig, CandidateHostConfig, RTCIceCandidate};
use rtc::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtc::rtp;
use rtc::rtp_transceiver::RTCRtpTransceiverDirection::{self, Recvonly, Sendonly, Sendrecv};
use rtc::rtp_transceiver::rtp_sender::{
    RTCRtpCodec, RTCRtpCodecParameters, RTCRtpEncodingParameters, RTCRtpFecParameters, RtpCodecKind,
};
use rtc::rtp_transceiver::{RTCRtpSenderId, RTCRtpTransceiverInit};
use rtc::sansio::Protocol;
use rtc::shared::marshal::Unmarshal;
use rtc::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

const TWCC: &str = "http://www.ietf.org/id/draft-holmer-rmcat-transport-wide-cc-extensions-01";

const MID: &str = "urn:ietf:params:rtp-hdrext:sdes:mid";
const SSRC: u32 = 1234;

type Configure = fn(Registry, &mut MediaEngine) -> rtc::shared::error::Result<Registry>;

fn congestion_control(
    registry: Registry,
    media_engine: &mut MediaEngine,
) -> rtc::shared::error::Result<Registry> {
    configure_congestion_control(
        registry,
        Gcc::default(),
        CongestionFeedback::Twcc,
        media_engine,
    )
}

/// A transceiver whose sender, if it has one, protects its stream with FlexFEC.
fn init(direction: RTCRtpTransceiverDirection) -> Option<RTCRtpTransceiverInit> {
    let init = RTCRtpTransceiverInit::default().with_direction(direction);
    if !direction.has_send() {
        return Some(init);
    }
    let mut encoding = RTCRtpEncodingParameters::default();
    encoding.rtp_coding_parameters.ssrc = Some(SSRC);
    encoding.rtp_coding_parameters.fec = Some(RTCRtpFecParameters::default().with_ssrc(SSRC + 1));
    Some(init.with_send_encodings(vec![encoding]))
}

/// Whether each section of an offer has the extension, for sections that only send, only receive,
/// and do both.
fn is_offered(configure: &[Configure]) -> [bool; 3] {
    let mut media_engine = MediaEngine::default();
    media_engine.register_default_codecs().unwrap();
    let mut registry = Registry::new();
    for configure in configure {
        registry = configure(registry, &mut media_engine).unwrap();
    }
    let mut pc = RTCPeerConnectionBuilder::new()
        .with_media_engine(media_engine)
        .with_interceptor_registry(registry)
        .build(Instant::now())
        .unwrap();
    for wanted in [Sendonly, Recvonly, Sendrecv] {
        pc.add_transceiver_from_kind(RtpCodecKind::Video, init(wanted))
            .unwrap();
    }
    let offer = pc.create_offer(None).unwrap();
    let sections: Vec<_> = offer.sdp.split("\r\nm=").skip(1).collect();
    [0, 1, 2].map(|section| sections[section].contains(TWCC))
}

#[test]
fn twcc_is_offered_in_the_directions_that_are_configured() {
    assert_eq!(
        [false, true, true],
        is_offered(&[configure_twcc_receiver_only])
    );
    assert_eq!(
        [true, false, true],
        is_offered(&[configure_twcc_sender_only])
    );
    assert_eq!(
        [false, true, true],
        is_offered(&[register_default_interceptors])
    );
    assert_eq!([true; 3], is_offered(&[configure_twcc]));
    assert_eq!([true; 3], is_offered(&[congestion_control]));
}

/// The default interceptors only receive, and must not take the other direction away.
#[test]
fn the_order_of_the_calls_does_not_matter() {
    for other in [
        configure_twcc_sender_only as Configure,
        configure_twcc,
        congestion_control,
    ] {
        assert_eq!(
            [true; 3],
            is_offered(&[register_default_interceptors, other])
        );
        assert_eq!(
            [true; 3],
            is_offered(&[other, register_default_interceptors])
        );
    }
}

async fn peer(configure: &[Configure]) -> Result<(RTCPeerConnection, UdpSocket)> {
    let mut media_engine = MediaEngine::default();
    for (mime_type, fmtp, payload_type) in [
        (MIME_TYPE_VP8, "", 96),
        (MIME_TYPE_FLEX_FEC03, "repair-window=10000000", 49),
    ] {
        let codec = RTCRtpCodec::default()
            .with_mime_type(mime_type.to_owned())
            .with_clock_rate(90000)
            .with_sdp_fmtp_line(fmtp.to_owned());
        let codec = RTCRtpCodecParameters::default()
            .with_rtp_codec(codec)
            .with_payload_type(payload_type);
        media_engine.register_codec(codec, RtpCodecKind::Video)?;
    }
    configure_simulcast_extension_headers(&mut media_engine)?;
    let encoder = FlexFec03SendBuilder::new()
        .with_num_media_packets(5)
        .with_num_fec_packets(1);
    let mut registry = Registry::new()
        .with(Slot::FecEncoder, encoder.build())
        .with(Slot::FecDecoder, FlexFec03ReceiveBuilder::new().build());
    for configure in configure {
        registry = configure(registry, &mut media_engine)?;
    }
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

/// The packets of a block, of which one is lost.
const PACKETS: u16 = 5;
const LOST: u16 = 3;

/// The id of a header extension that is in no SDP.
const NOT_NEGOTIATED: u8 = 14;

fn payload(sequence_number: u16) -> Bytes {
    vec![sequence_number as u8; 100 + usize::from(sequence_number)].into()
}

/// Sends a block with one loss, which has to be repaired. Returns the transport-wide numbers of the
/// media packets, as they are on the wire.
async fn send_with_a_loss(configure: &[Configure]) -> Result<Vec<Option<Bytes>>> {
    let (mut offerer, offerer_socket) = peer(configure).await?;
    let (mut answerer, answerer_socket) = peer(&[configure_twcc]).await?;
    let id = offerer.add_transceiver_from_kind(RtpCodecKind::Video, init(Sendrecv))?;
    let sender_id = RTCRtpSenderId::from(id);

    let offer = offerer.create_offer(None)?;
    let extension_id = |uri: &str| -> Result<u8> {
        let mut lines = offer.sdp.lines();
        let id = lines.find_map(|line| line.strip_prefix("a=extmap:")?.strip_suffix(uri));
        Ok(id.context("no such extension")?.trim().parse()?)
    };
    // The section also receives, so it has the one of TWCC in any case.
    let (twcc, mid) = (extension_id(TWCC)?, extension_id(MID)?);
    offerer.set_local_description(Instant::now(), offer.clone())?;
    answerer.set_remote_description(Instant::now(), offer.clone())?;
    let answer = answerer.create_answer(None)?;
    answerer.set_local_description(Instant::now(), answer.clone())?;
    offerer.set_remote_description(Instant::now(), answer)?;

    let mut sender = offerer.rtp_sender(sender_id).context("sender")?;
    let coding = &sender.get_parameters().encodings[0].rtp_coding_parameters;
    ensure!(coding.fec.is_some(), "FlexFEC was not negotiated");

    let mut connected = [false, false];
    let mut is_sent = false;
    let mut numbers = BTreeMap::new();
    let mut received = BTreeMap::new();
    let until = Instant::now() + Duration::from_secs(10);
    while received.len() < usize::from(PACKETS) {
        ensure!(
            Instant::now() < until,
            "only received {:?}",
            received.keys()
        );
        if connected == [true, true] && !is_sent {
            is_sent = true;
            for sequence_number in 1..=PACKETS {
                let mut header = rtp::Header::default()
                    .with_version(2)
                    .with_payload_type(96)
                    .with_sequence_number(sequence_number)
                    .with_ssrc(SSRC);
                // As forwarded from another connection: with the number it had there, and an
                // extension that is not negotiated here.
                header.set_extension(NOT_NEGOTIATED, Bytes::from_static(&[1, 2, 3]))?;
                header.set_extension(twcc, Bytes::from_static(&[9, 9]))?;
                if sequence_number % 2 == 0 {
                    header.set_extension(mid, Bytes::from_static(b"0"))?;
                }
                let packet = rtp::Packet::new(header, payload(sequence_number));
                let mut sender = offerer.rtp_sender(sender_id).context("sender")?;
                sender.write_rtp(Instant::now(), packet)?;
            }
        }

        offerer.handle_timeout(Instant::now())?;
        while let Some(msg) = offerer.poll_write() {
            // The headers of SRTP are readable.
            let data = &msg.message[..];
            let is_media = data.len() >= 12
                && (128..192).contains(&data[0])
                && !(192..=223).contains(&data[1])
                && data[8..12] == SSRC.to_be_bytes();
            if is_media {
                let header = rtp::Header::unmarshal(&mut &data[..])?;
                assert_eq!(None, header.get_extension(NOT_NEGOTIATED));
                assert_eq!(
                    header.sequence_number % 2 == 0,
                    header.get_extension(mid).is_some()
                );
                numbers.insert(header.sequence_number, header.get_extension(twcc));
                if header.sequence_number == LOST {
                    continue;
                }
            }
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
                received.insert(packet.header.sequence_number, packet.payload);
            }
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    for (sequence_number, received) in received {
        assert_eq!(payload(sequence_number), received, "{sequence_number}");
    }
    Ok(numbers.into_values().collect())
}

#[tokio::test]
async fn packets_are_not_numbered_without_a_twcc_sender() -> Result<()> {
    let numbers = send_with_a_loss(&[configure_twcc_receiver_only]).await?;
    assert_eq!(vec![None; 5], numbers);
    Ok(())
}

#[tokio::test]
async fn numbered_packets_are_rebuilt_by_flexfec() -> Result<()> {
    let expected: Vec<Option<Bytes>> = (0..5).map(|n| Some(vec![0, n].into())).collect();
    for configure in [
        &[
            configure_twcc_sender_only as Configure,
            configure_twcc_receiver_only,
        ][..],
        &[configure_twcc_receiver_only, configure_twcc_sender_only],
        &[configure_twcc],
    ] {
        assert_eq!(expected, send_with_a_loss(configure).await?);
    }
    Ok(())
}
