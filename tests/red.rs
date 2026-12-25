//! End-to-end tests for RFC 2198 audio RED (`audio/red`) payloader wiring and SRTP recovery.

use bytes::Bytes;
use rtc::media_stream::MediaStreamTrack;
use rtc::peer_connection::RTCPeerConnectionBuilder;
use rtc::peer_connection::configuration::RTCConfigurationBuilder;
use rtc::peer_connection::configuration::media_engine::{
    MIME_TYPE_OPUS, MIME_TYPE_RED, MediaEngine,
};
use rtc::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtc::peer_connection::event::RTCPeerConnectionEvent;
use rtc::peer_connection::message::{RTCMessage, TaggedRTCMessage};
use rtc::peer_connection::state::RTCPeerConnectionState;
use rtc::peer_connection::transport::{CandidateConfig, CandidateHostConfig, RTCIceCandidate};
use rtc::rtp::codec::red::{RedPayloader, depacketize_packet};
use rtc::rtp::packetizer::{Packetizer, new_packetizer};
use rtc::rtp::sequence::new_fixed_sequencer;
use rtc::rtp_transceiver::rtp_sender::{
    RTCRtpCodec, RTCRtpCodecParameters, RTCRtpCodingParameters, RTCRtpEncodingParameters,
    RtpCodecKind,
};
use rtc::sansio::Protocol;
use rtc::shared::error::Error;
use rtc::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

const OPUS_RATE: u32 = 48_000;
const OPUS_20MS: u32 = 960;

fn red_codec(pt: u8, primary_pt: u8) -> RTCRtpCodecParameters {
    RTCRtpCodecParameters::default()
        .with_rtp_codec(
            RTCRtpCodec::default()
                .with_mime_type(MIME_TYPE_RED.to_owned())
                .with_clock_rate(OPUS_RATE)
                .with_channels(2)
                .with_sdp_fmtp_line(format!("{primary_pt}/{primary_pt}")),
        )
        .with_payload_type(pt)
}

fn opus_codec(pt: u8) -> RTCRtpCodecParameters {
    RTCRtpCodecParameters::default()
        .with_rtp_codec(
            RTCRtpCodec::default()
                .with_mime_type(MIME_TYPE_OPUS.to_owned())
                .with_clock_rate(OPUS_RATE)
                .with_channels(2)
                .with_sdp_fmtp_line("minptime=10;useinbandfec=1".to_owned()),
        )
        .with_payload_type(pt)
}

fn media_engine_with_red(red_pt: u8, opus_pt: u8) -> MediaEngine {
    let mut media_engine = MediaEngine::default();
    media_engine
        .register_codec(opus_codec(opus_pt), RtpCodecKind::Audio)
        .expect("register Opus");
    media_engine
        .register_codec(red_codec(red_pt, opus_pt), RtpCodecKind::Audio)
        .expect("register RED");
    media_engine
}

#[test]
fn red_codec_payloader_uses_fmtp_primary_payload_type() {
    let now = Instant::now();
    for (fmtp, expected_pt) in [("111/111", 111u8), ("109/109/109", 109), ("96", 96)] {
        let codec = RTCRtpCodec::default()
            .with_mime_type(MIME_TYPE_RED.to_owned())
            .with_clock_rate(OPUS_RATE)
            .with_channels(2)
            .with_sdp_fmtp_line(fmtp.to_owned());
        let mut packetizer = new_packetizer(
            now,
            1200,
            63,
            1,
            codec.payloader().expect("RED payloader"),
            Box::new(new_fixed_sequencer(1)),
            OPUS_RATE,
        );
        let pkts = packetizer
            .packetize(now, &Bytes::from_static(&[0xAA, 0xBB]), OPUS_20MS)
            .expect("packetize");
        assert_eq!(pkts.len(), 1);
        assert_eq!(pkts[0].payload.as_ref(), &[expected_pt, 0xAA, 0xBB]);

        // One redundant copy for each payload type after the primary one.
        let mut last = pkts;
        for _ in 0..4 {
            last = packetizer
                .packetize(now, &Bytes::from_static(&[0xAA, 0xBB]), OPUS_20MS)
                .expect("packetize");
        }
        let blocks = depacketize_packet(&last[0]).expect("depacketize");
        assert_eq!(blocks.len(), fmtp.split('/').count(), "{fmtp}");
    }

    // Missing, malformed, out-of-range, or heterogeneous fmtp is rejected cleanly.
    for bad_fmtp in ["", "abc", "128/128", "111/abc", "111/13"] {
        let bad = RTCRtpCodec::default()
            .with_mime_type(MIME_TYPE_RED.to_owned())
            .with_clock_rate(OPUS_RATE)
            .with_channels(2)
            .with_sdp_fmtp_line(bad_fmtp.to_owned());
        assert_eq!(bad.payloader().unwrap_err(), Error::ErrNoPayloaderForCodec);
    }
}

#[test]
fn rtc2rtc_audio_red_recovers_burst_loss_over_srtp_with_remapped_pts() {
    let mut now = Instant::now();
    let addr_a = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 51001);
    let addr_b = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 51002);

    // Offerer uses remapped RED PT 62 -> Opus PT 109 (valid under RFC 5761 rtcp-mux);
    // answerer registers local RED PT 63 -> Opus PT 111.
    let mut pc_a = RTCPeerConnectionBuilder::new()
        .with_configuration(RTCConfigurationBuilder::new().build())
        .with_media_engine(media_engine_with_red(62, 109))
        .with_setting_engine(SettingEngineBuilder::new().build())
        .build(now)
        .unwrap();
    let mut pc_b = RTCPeerConnectionBuilder::new()
        .with_configuration(RTCConfigurationBuilder::new().build())
        .with_media_engine(media_engine_with_red(63, 111))
        .with_setting_engine(SettingEngineBuilder::new().build())
        .build(now)
        .unwrap();

    let sender_id = pc_a
        .add_track(MediaStreamTrack::new(
            "stream".into(),
            "audio".into(),
            "audio".into(),
            RtpCodecKind::Audio,
            vec![
                RTCRtpEncodingParameters::default()
                    .with_rtp_coding_parameters(
                        RTCRtpCodingParameters::default().with_ssrc(0xAABB_CCDD),
                    )
                    .with_codec(red_codec(62, 109).rtp_codec),
            ],
        ))
        .unwrap();

    for (pc, addr) in [(&mut pc_a, addr_a), (&mut pc_b, addr_b)] {
        let cand = CandidateHostConfig::default()
            .with_base_config(
                CandidateConfig::default()
                    .with_network("udp".into())
                    .with_address(addr.ip().to_string())
                    .with_port(addr.port())
                    .with_component(1),
            )
            .new_candidate_host()
            .unwrap();
        pc.add_local_candidate(RTCIceCandidate::from(&cand).to_json().unwrap())
            .unwrap();
    }

    let offer = pc_a.create_offer(None).unwrap();
    pc_a.set_local_description(now, offer.clone()).unwrap();
    pc_b.set_remote_description(now, offer).unwrap();
    let answer = pc_b.create_answer(None).unwrap();
    pc_b.set_local_description(now, answer.clone()).unwrap();
    pc_a.set_remote_description(now, answer).unwrap();

    let (mut a_connected, mut b_connected) = (false, false);
    for _ in 0..200 {
        while let Some(msg) = pc_a.poll_write() {
            pc_b.handle_read(TaggedBytesMut::new(
                now,
                TransportContext::new(addr_b, addr_a, TransportProtocol::UDP),
                msg.message,
            ))
            .unwrap();
        }
        while let Some(msg) = pc_b.poll_write() {
            pc_a.handle_read(TaggedBytesMut::new(
                now,
                TransportContext::new(addr_a, addr_b, TransportProtocol::UDP),
                msg.message,
            ))
            .unwrap();
        }
        while let Some(ev) = pc_a.poll_event() {
            if matches!(
                ev,
                RTCPeerConnectionEvent::OnConnectionStateChangeEvent(
                    RTCPeerConnectionState::Connected
                )
            ) {
                a_connected = true;
            }
        }
        while let Some(ev) = pc_b.poll_event() {
            if matches!(
                ev,
                RTCPeerConnectionEvent::OnConnectionStateChangeEvent(
                    RTCPeerConnectionState::Connected
                )
            ) {
                b_connected = true;
            }
        }
        if a_connected && b_connected {
            break;
        }
        now += Duration::from_millis(20);
        pc_a.handle_timeout(now).unwrap();
        pc_b.handle_timeout(now).unwrap();
    }
    assert!(a_connected && b_connected, "peers failed to connect");

    let negotiated_red = pc_a
        .rtp_sender(sender_id)
        .unwrap()
        .get_parameters()
        .rtp_parameters
        .codecs
        .iter()
        .find(|c| c.rtp_codec.mime_type.eq_ignore_ascii_case(MIME_TYPE_RED))
        .expect("negotiated RED")
        .clone();
    assert_eq!(negotiated_red.payload_type, 62);
    assert_eq!(negotiated_red.rtp_codec.sdp_fmtp_line, "109/109");
    assert!(negotiated_red.rtp_codec.payloader().is_ok());

    let mut packetizer = new_packetizer(
        now,
        1200,
        negotiated_red.payload_type,
        0xAABB_CCDD,
        Box::new(RedPayloader::new(109).unwrap().with_depth(2)),
        Box::new(new_fixed_sequencer(1)),
        OPUS_RATE,
    );
    let mut seen = HashSet::new();
    let mut expected = Vec::new();
    let mut received = Vec::new();

    for i in 0..10u8 {
        let opus_frame = Bytes::from(vec![0xF8, 0xFF, i]);
        let packets = packetizer.packetize(now, &opus_frame, OPUS_20MS).unwrap();
        expected.push((packets[0].header.timestamp, opus_frame));

        pc_a.rtp_sender(sender_id)
            .unwrap()
            .write_rtp(now, packets[0].clone())
            .unwrap();

        while let Some(msg) = pc_a.poll_write() {
            // Drop a 2-packet burst (frames 3 & 4) and an isolated packet (frame 7).
            let is_rtp = matches!(
                msg.message.as_ref(),
                [128..192, pt, ..] if !(64..96).contains(&(pt & 0x7f))
            );
            if is_rtp && matches!(i, 3 | 4 | 7) {
                continue;
            }
            pc_b.handle_read(TaggedBytesMut::new(
                now,
                TransportContext::new(addr_b, addr_a, TransportProtocol::UDP),
                msg.message,
            ))
            .unwrap();
        }
        while let Some(TaggedRTCMessage {
            message: RTCMessage::RtpPacket(_, pkt),
            ..
        }) = pc_b.poll_read()
        {
            assert_eq!(pkt.header.payload_type, 62);
            for block in depacketize_packet(&pkt).unwrap() {
                assert_eq!(block.payload_type, 109);
                if seen.insert((block.payload_type, block.timestamp)) {
                    received.push((block.timestamp, block.payload, block.is_primary));
                }
            }
        }
        now += Duration::from_millis(20);
    }

    assert_eq!(received.len(), expected.len());
    for (idx, ((exp_ts, exp_data), (got_ts, got_data, is_primary))) in
        expected.iter().zip(received.iter()).enumerate()
    {
        assert_eq!(got_ts, exp_ts, "timestamp mismatch at frame {idx}");
        assert_eq!(got_data, exp_data, "payload mismatch at frame {idx}");
        assert_eq!(
            *is_primary,
            !matches!(idx, 3 | 4 | 7),
            "unexpected primary flag at frame {idx}"
        );
    }
}
