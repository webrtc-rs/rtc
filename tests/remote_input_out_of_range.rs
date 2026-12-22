//! A remote description or trickled candidate carries numbers the peer chooses. Values at the
//! ends of their types used to panic later: a candidate component above 256 underflowed its
//! priority, and a numeric mid of `isize::MAX` overflowed the next mid a local offer assigned.
use rtc::peer_connection::RTCPeerConnectionBuilder;
use rtc::peer_connection::configuration::RTCConfigurationBuilder;
use rtc::peer_connection::configuration::media_engine::{MIME_TYPE_OPUS, MediaEngine};
use rtc::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtc::peer_connection::sdp::RTCSessionDescription;
use rtc::peer_connection::transport::{
    CandidateConfig, CandidateHostConfig, RTCDtlsRole, RTCIceCandidate, RTCIceCandidateInit,
};
use rtc::rtp_transceiver::rtp_sender::RTCRtpCodec;
use rtc::rtp_transceiver::rtp_sender::RTCRtpCodecParameters;
use rtc::rtp_transceiver::rtp_sender::RtpCodecKind;
use std::time::Instant;

fn make_media_engine() -> MediaEngine {
    let mut me = MediaEngine::default();
    me.register_codec(
        RTCRtpCodecParameters::default()
            .with_rtp_codec(
                RTCRtpCodec::default()
                    .with_mime_type(MIME_TYPE_OPUS.to_owned())
                    .with_clock_rate(48000)
                    .with_channels(2),
            )
            .with_payload_type(111),
        RtpCodecKind::Audio,
    )
    .unwrap();
    me
}

fn build_pc(dtls_role: RTCDtlsRole) -> rtc::peer_connection::RTCPeerConnection {
    let se = SettingEngineBuilder::new()
        .with_answering_dtls_role(dtls_role)
        .build();
    let mut pc = RTCPeerConnectionBuilder::new()
        .with_configuration(RTCConfigurationBuilder::new().build())
        .with_media_engine(make_media_engine())
        .with_setting_engine(se)
        .build(Instant::now())
        .unwrap();
    let candidate = CandidateHostConfig::default()
        .with_base_config(
            CandidateConfig::default()
                .with_network("udp".to_owned())
                .with_address("127.0.0.1".to_owned())
                .with_port(9)
                .with_component(1),
        )
        .new_candidate_host()
        .unwrap();
    pc.add_local_candidate(RTCIceCandidate::from(&candidate).to_json().unwrap())
        .unwrap();
    pc
}

/// The answerer holds the offerer's description, with `mid` rewritten to `remote_mid`.
fn negotiated_with_remote_mid(remote_mid: &str) -> rtc::peer_connection::RTCPeerConnection {
    let mut offer_pc = build_pc(RTCDtlsRole::Server);
    let mut answer_pc = build_pc(RTCDtlsRole::Client);
    offer_pc
        .add_transceiver_from_kind(RtpCodecKind::Audio, None)
        .unwrap();
    let offer = offer_pc.create_offer(None).unwrap();
    assert!(offer.sdp.contains("a=mid:0\r\n") && offer.sdp.contains("a=group:BUNDLE 0\r\n"));
    let sdp = offer
        .sdp
        .replace("a=mid:0\r\n", &format!("a=mid:{remote_mid}\r\n"))
        .replace(
            "a=group:BUNDLE 0\r\n",
            &format!("a=group:BUNDLE {remote_mid}\r\n"),
        );
    answer_pc
        .set_remote_description(Instant::now(), RTCSessionDescription::offer(sdp).unwrap())
        .unwrap();
    let answer = answer_pc.create_answer(None).unwrap();
    answer_pc
        .set_local_description(Instant::now(), answer)
        .unwrap();
    answer_pc
}

fn mids(sdp: &str) -> Vec<&str> {
    sdp.lines()
        .filter_map(|line| line.strip_prefix("a=mid:"))
        .collect()
}

/// Whatever the mids of the remote description, transceivers get one that isn't used.
#[test]
fn test_mids_of_later_offers_are_unused() {
    let max = isize::MAX.to_string();
    let almost = (isize::MAX - 1).to_string();
    for (remote_mid, expected) in [
        (max.as_str(), ["0", "1", "2"]),
        (almost.as_str(), [max.as_str(), "0", "1"]),
        ("7", ["8", "9", "10"]),
        ("-5", ["0", "1", "2"]),
        ("audio", ["0", "1", "2"]),
    ] {
        let mut pc = negotiated_with_remote_mid(remote_mid);
        for _ in 0..3 {
            pc.add_transceiver_from_kind(RtpCodecKind::Audio, None)
                .unwrap();
            // Offering again doesn't change them.
            pc.create_offer(None).unwrap();
        }
        let offer = pc.create_offer(None).unwrap();
        let mut all = vec![remote_mid];
        all.extend(expected);
        assert_eq!(mids(&offer.sdp), all);
    }
}

/// As above, where the first that comes to mind is used already.
#[test]
fn test_mids_that_are_used_are_skipped() {
    let mut offer_pc = build_pc(RTCDtlsRole::Server);
    let mut answer_pc = build_pc(RTCDtlsRole::Client);
    for _ in 0..3 {
        offer_pc
            .add_transceiver_from_kind(RtpCodecKind::Audio, None)
            .unwrap();
    }
    let max = isize::MAX.to_string();
    let offer = offer_pc.create_offer(None).unwrap();
    let sdp = offer
        .sdp
        .replace("a=mid:2\r\n", &format!("a=mid:{max}\r\n"))
        .replace(
            "a=group:BUNDLE 0 1 2\r\n",
            &format!("a=group:BUNDLE 0 1 {max}\r\n"),
        );
    answer_pc
        .set_remote_description(Instant::now(), RTCSessionDescription::offer(sdp).unwrap())
        .unwrap();
    let answer = answer_pc.create_answer(None).unwrap();
    answer_pc
        .set_local_description(Instant::now(), answer)
        .unwrap();
    for _ in 0..2 {
        answer_pc
            .add_transceiver_from_kind(RtpCodecKind::Audio, None)
            .unwrap();
    }
    let offer = answer_pc.create_offer(None).unwrap();
    assert_eq!(mids(&offer.sdp), ["0", "1", &max, "2", "3"]);
}

#[test]
fn test_trickled_candidate_component_out_of_range_is_rejected() {
    let mut pc = negotiated_with_remote_mid("0");
    for component in ["300", "257", "65535", "0"] {
        let result = pc.add_remote_candidate(
            RTCIceCandidateInit::default()
                .with_candidate(format!(
                    "candidate:1 {component} udp 0 127.0.0.1 9 typ host"
                ))
                .with_sdp_mid("0".to_owned())
                .with_sdp_mline_index(0),
        );
        assert!(result.is_err(), "component {component} was accepted");
    }
    // An in-range component is still accepted.
    pc.add_remote_candidate(
        RTCIceCandidateInit::default()
            .with_candidate("candidate:1 1 udp 0 127.0.0.1 9 typ host".to_owned())
            .with_sdp_mid("0".to_owned())
            .with_sdp_mline_index(0),
    )
    .unwrap();
}
