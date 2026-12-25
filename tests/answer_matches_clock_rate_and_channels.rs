//! An answer accepts an offered codec only if one with the same clock rate and channel count is
//! registered, and preferred if there are preferences (RFC 9429 section 5.3.1).

use rtc::peer_connection::configuration::media_engine::MediaEngine;
use rtc::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtc::rtp_transceiver::rtp_sender::{RTCRtpCodec, RTCRtpCodecParameters, RtpCodecKind};
use rtc::shared::error::Error;
use std::time::Instant;

fn audio(name: &str, clock_rate: u32, channels: u16, payload_type: u8) -> RTCRtpCodecParameters {
    RTCRtpCodecParameters::default()
        .with_rtp_codec(
            RTCRtpCodec::default()
                .with_mime_type(format!("audio/{name}"))
                .with_clock_rate(clock_rate)
                .with_channels(channels),
        )
        .with_payload_type(payload_type)
}

fn peer(codecs: &[RTCRtpCodecParameters]) -> RTCPeerConnection {
    let mut media_engine = MediaEngine::default();
    for codec in codecs {
        media_engine
            .register_codec(codec.clone(), RtpCodecKind::Audio)
            .unwrap();
    }
    RTCPeerConnectionBuilder::new()
        .with_media_engine(media_engine)
        .build(Instant::now())
        .unwrap()
}

/// The `m=` line's port and the `a=rtpmap` values of the answer to an offer of `offered`.
fn answer(
    offered: &[RTCRtpCodecParameters],
    registered: &[RTCRtpCodecParameters],
    preferred: &[RTCRtpCodecParameters],
) -> (String, Vec<String>) {
    let mut offerer = peer(offered);
    offerer
        .add_transceiver_from_kind(RtpCodecKind::Audio, None)
        .unwrap();
    let offer = offerer.create_offer(None).unwrap();

    let mut answerer = peer(registered);
    answerer
        .set_remote_description(Instant::now(), offer)
        .unwrap();
    if !preferred.is_empty() {
        let id = answerer.get_transceivers().next().unwrap();
        answerer
            .rtp_transceiver(id)
            .unwrap()
            .set_codec_preferences(preferred.to_vec())
            .unwrap();
    }
    let sdp = answerer.create_answer(None).unwrap().sdp;

    let port = sdp
        .lines()
        .find_map(|line| line.strip_prefix("m=audio "))
        .and_then(|line| line.split(' ').next())
        .unwrap();
    let rtpmaps = sdp
        .lines()
        .filter_map(|line| line.strip_prefix("a=rtpmap:"))
        .map(str::to_owned)
        .collect();
    (port.to_owned(), rtpmaps)
}

#[test]
fn a_clock_rate_that_is_not_registered_is_not_accepted() {
    let opus = audio("opus", 48000, 2, 111);
    let wide = audio("telephone-event", 48000, 0, 110);
    let narrow = audio("telephone-event", 8000, 0, 126);
    let offered = [opus.clone(), wide.clone(), narrow.clone()];

    let (_, rtpmaps) = answer(&offered, &[opus.clone(), wide.clone()], &[]);
    assert_eq!(rtpmaps, ["111 opus/48000/2", "110 telephone-event/48000"]);

    let (_, rtpmaps) = answer(&offered, &[opus, wide, narrow], &[]);
    assert_eq!(
        rtpmaps,
        [
            "111 opus/48000/2",
            "110 telephone-event/48000",
            "126 telephone-event/8000"
        ]
    );
}

#[test]
fn opus_without_its_channel_count_is_not_accepted() {
    // RFC 7587 section 7: the number of channels in a=rtpmap MUST be 2.
    let (port, _) = answer(
        &[audio("opus", 48000, 0, 111)],
        &[audio("opus", 48000, 2, 111)],
        &[],
    );
    assert_eq!(port, "0");
}

#[test]
fn a_preference_without_a_channel_count_is_not_matched_by_stereo() {
    let stereo = audio("L16", 44100, 2, 96);
    let mono = audio("L16", 44100, 0, 97);
    let registered = [mono.clone(), stereo.clone()];

    let (_, rtpmaps) = answer(
        &[stereo.clone(), mono.clone()],
        &registered,
        std::slice::from_ref(&mono),
    );
    assert_eq!(rtpmaps, ["97 L16/44100"]);

    // Nothing that is preferred was offered.
    let (port, _) = answer(&[stereo], &registered, &[mono]);
    assert_eq!(port, "0");
}

#[test]
fn a_preference_with_another_clock_rate_is_unsupported() {
    let mut pc = peer(&[audio("telephone-event", 48000, 0, 110)]);
    let id = pc
        .add_transceiver_from_kind(RtpCodecKind::Audio, None)
        .unwrap();
    assert_eq!(
        pc.rtp_transceiver(id)
            .unwrap()
            .set_codec_preferences(vec![audio("telephone-event", 8000, 0, 110)]),
        Err(Error::ErrRTPTransceiverCodecUnsupported)
    );
}
