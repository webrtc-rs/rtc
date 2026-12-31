use rtc::media_stream::MediaStreamTrack;
use rtc::peer_connection::configuration::RTCConfigurationBuilder;
use rtc::peer_connection::configuration::media_engine::{
    MIME_TYPE_AV1, MIME_TYPE_H264, MIME_TYPE_RTX, MIME_TYPE_VP8, MediaEngine,
};
use rtc::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtc::rtp::{Header, Packet};
use rtc::rtp_transceiver::rtp_sender::{
    RTCRtpCodec, RTCRtpCodecParameters, RTCRtpCodingParameters, RTCRtpEncodingParameters,
    RtpCodecKind,
};
use rtc::rtp_transceiver::{RTCRtpSenderId, RTCRtpTransceiverDirection, RTCRtpTransceiverInit};
use rtc::shared::error::Error;
use std::time::Instant;

const BASE_SSRC: u32 = 0x1111_1111;
const ALT_SSRC: u32 = 0x2222_2222;
const LOW_RID: &str = "low";
const HIGH_RID: &str = "high";

fn video_codec(mime_type: &str, payload_type: u8) -> RTCRtpCodecParameters {
    RTCRtpCodecParameters::default()
        .with_rtp_codec(
            RTCRtpCodec::default()
                .with_mime_type(mime_type.to_owned())
                .with_clock_rate(90000)
                .with_channels(0),
        )
        .with_payload_type(payload_type)
}

fn video_media_engine(codecs: &[RTCRtpCodecParameters]) -> MediaEngine {
    let mut media_engine = MediaEngine::default();
    for codec in codecs {
        media_engine
            .register_codec(codec.clone(), RtpCodecKind::Video)
            .expect("register codec");
    }
    media_engine
}

fn encoding(
    codec: &RTCRtpCodecParameters,
    ssrc: u32,
    rid: Option<&str>,
) -> RTCRtpEncodingParameters {
    let mut coding = RTCRtpCodingParameters::default().with_ssrc(ssrc);
    coding.rid = rid.map(str::to_owned);
    RTCRtpEncodingParameters::default()
        .with_rtp_coding_parameters(coding)
        .with_codec(codec.rtp_codec.clone())
}

fn non_simulcast_encodings(
    vp8: &RTCRtpCodecParameters,
    h264: &RTCRtpCodecParameters,
) -> Vec<RTCRtpEncodingParameters> {
    vec![
        encoding(vp8, BASE_SSRC, None),
        encoding(h264, ALT_SSRC, None),
    ]
}

fn simulcast_encodings(codec: &RTCRtpCodecParameters) -> Vec<RTCRtpEncodingParameters> {
    vec![
        encoding(codec, BASE_SSRC, Some(LOW_RID)),
        encoding(codec, ALT_SSRC, Some(HIGH_RID)),
    ]
}

fn invalid_mixed_encodings(
    vp8: &RTCRtpCodecParameters,
    h264: &RTCRtpCodecParameters,
) -> Vec<RTCRtpEncodingParameters> {
    vec![
        encoding(vp8, BASE_SSRC, None),
        encoding(h264, ALT_SSRC, Some(HIGH_RID)),
    ]
}

fn video_track(encodings: Vec<RTCRtpEncodingParameters>) -> MediaStreamTrack {
    MediaStreamTrack::new(
        "stream".to_string(),
        "video".to_string(),
        "video".to_string(),
        RtpCodecKind::Video,
        encodings,
    )
}

fn assert_non_simulcast_offer(sdp: &str) {
    assert!(!sdp.contains("a=rid:"), "{sdp}");
    assert!(!sdp.contains("a=simulcast:"), "{sdp}");
    assert!(sdp.contains(&format!("a=ssrc:{BASE_SSRC}")), "{sdp}");
    assert!(!sdp.contains(&format!("a=ssrc:{ALT_SSRC}")), "{sdp}");
}

fn assert_non_simulcast_answer(sdp: &str) {
    assert!(!sdp.contains("a=rid:"), "{sdp}");
    assert!(!sdp.contains("a=simulcast:"), "{sdp}");
}

fn assert_simulcast_offer(sdp: &str) {
    assert!(sdp.contains("a=rid:low send"), "{sdp}");
    assert!(sdp.contains("a=rid:high send"), "{sdp}");
    assert!(sdp.contains("a=simulcast:send low;high"), "{sdp}");
}

fn assert_simulcast_answer(sdp: &str) {
    assert!(sdp.contains("a=rid:low recv"), "{sdp}");
    assert!(sdp.contains("a=rid:high recv"), "{sdp}");
    assert!(sdp.contains("a=simulcast:recv low;high"), "{sdp}");
}

#[test]
fn test_add_transceiver_from_kind_negotiates_non_first_codec() {
    let vp8 = video_codec(MIME_TYPE_VP8, 96);
    let h264 = video_codec(MIME_TYPE_H264, 102);

    let config = RTCConfigurationBuilder::new().build();
    let mut offerer = RTCPeerConnectionBuilder::new()
        .with_configuration(config.clone())
        .with_media_engine(video_media_engine(&[vp8.clone(), h264.clone()]))
        .build(Instant::now())
        .expect("build offerer");

    let transceiver_id = offerer
        .add_transceiver_from_kind(
            RtpCodecKind::Video,
            Some(
                RTCRtpTransceiverInit::default()
                    .with_direction(RTCRtpTransceiverDirection::Sendonly)
                    .with_send_encodings(non_simulcast_encodings(&vp8, &h264)),
            ),
        )
        .expect("add transceiver from kind");

    {
        let sender = offerer
            .rtp_sender(RTCRtpSenderId::from(transceiver_id))
            .expect("offerer sender");
        let provisional_track = sender.track().clone();
        assert_eq!(provisional_track.kind(), RtpCodecKind::Video);
        assert_eq!(provisional_track.codings().len(), 1);
        assert_eq!(
            provisional_track.codings()[0].rtp_coding_parameters.ssrc,
            Some(BASE_SSRC)
        );
    }

    let offer = offerer.create_offer(None).expect("create offer");
    offerer
        .set_local_description(Instant::now(), offer.clone())
        .expect("set local offer");
    assert_non_simulcast_offer(&offer.sdp);

    let mut answerer = RTCPeerConnectionBuilder::new()
        .with_configuration(config)
        .with_media_engine(video_media_engine(&[h264.clone()]))
        .build(Instant::now())
        .expect("build answerer");

    answerer
        .set_remote_description(Instant::now(), offer)
        .expect("set remote offer");
    let answer = answerer.create_answer(None).expect("create answer");
    assert!(answer.sdp.contains("H264/90000"), "{}", answer.sdp);
    assert!(!answer.sdp.contains("VP8/90000"), "{}", answer.sdp);
    assert_non_simulcast_answer(&answer.sdp);

    answerer
        .set_local_description(Instant::now(), answer.clone())
        .expect("set local answer");
    offerer
        .set_remote_description(Instant::now(), answer)
        .expect("set remote answer");

    let parameters = offerer
        .rtp_sender(RTCRtpSenderId::from(transceiver_id))
        .expect("offerer sender")
        .get_parameters()
        .clone();
    assert_eq!(parameters.rtp_parameters.codecs.len(), 1);
    assert_eq!(
        parameters.rtp_parameters.codecs[0].rtp_codec.mime_type,
        MIME_TYPE_H264
    );
    assert_eq!(parameters.encodings.len(), 1);
    assert_eq!(
        parameters.encodings[0].rtp_coding_parameters.ssrc,
        Some(BASE_SSRC)
    );
}

#[test]
fn test_add_transceiver_from_track_negotiates_non_first_codec() {
    let vp8 = video_codec(MIME_TYPE_VP8, 96);
    let h264 = video_codec(MIME_TYPE_H264, 102);

    let config = RTCConfigurationBuilder::new().build();
    let mut offerer = RTCPeerConnectionBuilder::new()
        .with_configuration(config.clone())
        .with_media_engine(video_media_engine(&[vp8.clone(), h264.clone()]))
        .build(Instant::now())
        .expect("build offerer");

    let transceiver_id = offerer
        .add_transceiver_from_track(
            video_track(non_simulcast_encodings(&vp8, &h264)),
            Some(
                RTCRtpTransceiverInit::default()
                    .with_direction(RTCRtpTransceiverDirection::Sendonly),
            ),
        )
        .expect("add transceiver from track");

    {
        let sender = offerer
            .rtp_sender(RTCRtpSenderId::from(transceiver_id))
            .expect("offerer sender");
        let provisional_track = sender.track().clone();
        assert_eq!(provisional_track.codings().len(), 1);
        assert_eq!(
            provisional_track.codings()[0].rtp_coding_parameters.ssrc,
            Some(BASE_SSRC)
        );
    }

    let offer = offerer.create_offer(None).expect("create offer");
    offerer
        .set_local_description(Instant::now(), offer.clone())
        .expect("set local offer");
    assert_non_simulcast_offer(&offer.sdp);

    let mut answerer = RTCPeerConnectionBuilder::new()
        .with_configuration(config)
        .with_media_engine(video_media_engine(&[h264.clone()]))
        .build(Instant::now())
        .expect("build answerer");

    answerer
        .set_remote_description(Instant::now(), offer)
        .expect("set remote offer");
    let answer = answerer.create_answer(None).expect("create answer");
    assert!(answer.sdp.contains("H264/90000"), "{}", answer.sdp);
    assert!(!answer.sdp.contains("VP8/90000"), "{}", answer.sdp);
    assert_non_simulcast_answer(&answer.sdp);

    answerer
        .set_local_description(Instant::now(), answer.clone())
        .expect("set local answer");
    offerer
        .set_remote_description(Instant::now(), answer)
        .expect("set remote answer");

    let parameters = offerer
        .rtp_sender(RTCRtpSenderId::from(transceiver_id))
        .expect("offerer sender")
        .get_parameters()
        .clone();
    assert_eq!(parameters.rtp_parameters.codecs.len(), 1);
    assert_eq!(
        parameters.rtp_parameters.codecs[0].rtp_codec.mime_type,
        MIME_TYPE_H264
    );
    assert_eq!(parameters.encodings.len(), 1);
    assert_eq!(
        parameters.encodings[0].rtp_coding_parameters.ssrc,
        Some(BASE_SSRC)
    );
}

#[test]
fn test_add_track_negotiates_non_first_codec() {
    let vp8 = video_codec(MIME_TYPE_VP8, 96);
    let h264 = video_codec(MIME_TYPE_H264, 102);

    let config = RTCConfigurationBuilder::new().build();
    let mut offerer = RTCPeerConnectionBuilder::new()
        .with_configuration(config.clone())
        .with_media_engine(video_media_engine(&[vp8.clone(), h264.clone()]))
        .build(Instant::now())
        .expect("build offerer");

    let sender_id = offerer
        .add_track(video_track(non_simulcast_encodings(&vp8, &h264)))
        .expect("add track");

    {
        let sender = offerer.rtp_sender(sender_id).expect("offerer sender");
        let provisional_track = sender.track().clone();
        assert_eq!(provisional_track.codings().len(), 1);
        assert_eq!(
            provisional_track.codings()[0].rtp_coding_parameters.ssrc,
            Some(BASE_SSRC)
        );
    }

    let offer = offerer.create_offer(None).expect("create offer");
    offerer
        .set_local_description(Instant::now(), offer.clone())
        .expect("set local offer");
    assert_non_simulcast_offer(&offer.sdp);

    let mut answerer = RTCPeerConnectionBuilder::new()
        .with_configuration(config)
        .with_media_engine(video_media_engine(&[h264.clone()]))
        .build(Instant::now())
        .expect("build answerer");

    answerer
        .set_remote_description(Instant::now(), offer)
        .expect("set remote offer");
    let answer = answerer.create_answer(None).expect("create answer");
    assert!(answer.sdp.contains("H264/90000"), "{}", answer.sdp);
    assert!(!answer.sdp.contains("VP8/90000"), "{}", answer.sdp);
    assert_non_simulcast_answer(&answer.sdp);

    answerer
        .set_local_description(Instant::now(), answer.clone())
        .expect("set local answer");
    offerer
        .set_remote_description(Instant::now(), answer)
        .expect("set remote answer");

    let parameters = offerer
        .rtp_sender(sender_id)
        .expect("offerer sender")
        .get_parameters()
        .clone();
    assert_eq!(parameters.rtp_parameters.codecs.len(), 1);
    assert_eq!(
        parameters.rtp_parameters.codecs[0].rtp_codec.mime_type,
        MIME_TYPE_H264
    );
    assert_eq!(parameters.encodings.len(), 1);
    assert_eq!(
        parameters.encodings[0].rtp_coding_parameters.ssrc,
        Some(BASE_SSRC)
    );
}

#[test]
fn test_add_transceiver_from_kind_preserves_simulcast() {
    let vp8 = video_codec(MIME_TYPE_VP8, 96);

    let config = RTCConfigurationBuilder::new().build();
    let mut offerer = RTCPeerConnectionBuilder::new()
        .with_configuration(config.clone())
        .with_media_engine(video_media_engine(&[vp8.clone()]))
        .build(Instant::now())
        .expect("build offerer");

    let transceiver_id = offerer
        .add_transceiver_from_kind(
            RtpCodecKind::Video,
            Some(
                RTCRtpTransceiverInit::default()
                    .with_direction(RTCRtpTransceiverDirection::Sendonly)
                    .with_send_encodings(simulcast_encodings(&vp8)),
            ),
        )
        .expect("add transceiver from kind");

    {
        let sender = offerer
            .rtp_sender(RTCRtpSenderId::from(transceiver_id))
            .expect("offerer sender");
        assert_eq!(sender.track().codings().len(), 2);
    }

    let offer = offerer.create_offer(None).expect("create offer");
    offerer
        .set_local_description(Instant::now(), offer.clone())
        .expect("set local offer");
    assert_simulcast_offer(&offer.sdp);

    let mut answerer = RTCPeerConnectionBuilder::new()
        .with_configuration(config)
        .with_media_engine(video_media_engine(&[vp8.clone()]))
        .build(Instant::now())
        .expect("build answerer");

    answerer
        .set_remote_description(Instant::now(), offer)
        .expect("set remote offer");
    let answer = answerer.create_answer(None).expect("create answer");
    assert!(answer.sdp.contains("VP8/90000"), "{}", answer.sdp);
    assert_simulcast_answer(&answer.sdp);

    answerer
        .set_local_description(Instant::now(), answer.clone())
        .expect("set local answer");
    offerer
        .set_remote_description(Instant::now(), answer)
        .expect("set remote answer");

    let parameters = offerer
        .rtp_sender(RTCRtpSenderId::from(transceiver_id))
        .expect("offerer sender")
        .get_parameters()
        .clone();
    assert_eq!(parameters.rtp_parameters.codecs.len(), 1);
    assert_eq!(
        parameters.rtp_parameters.codecs[0].rtp_codec.mime_type,
        MIME_TYPE_VP8
    );
    assert_eq!(parameters.encodings.len(), 2);
}

#[test]
fn test_add_transceiver_from_track_preserves_simulcast() {
    let vp8 = video_codec(MIME_TYPE_VP8, 96);

    let config = RTCConfigurationBuilder::new().build();
    let mut offerer = RTCPeerConnectionBuilder::new()
        .with_configuration(config.clone())
        .with_media_engine(video_media_engine(&[vp8.clone()]))
        .build(Instant::now())
        .expect("build offerer");

    let transceiver_id = offerer
        .add_transceiver_from_track(
            video_track(simulcast_encodings(&vp8)),
            Some(
                RTCRtpTransceiverInit::default()
                    .with_direction(RTCRtpTransceiverDirection::Sendonly),
            ),
        )
        .expect("add transceiver from track");

    {
        let sender = offerer
            .rtp_sender(RTCRtpSenderId::from(transceiver_id))
            .expect("offerer sender");
        assert_eq!(sender.track().codings().len(), 2);
    }

    let offer = offerer.create_offer(None).expect("create offer");
    offerer
        .set_local_description(Instant::now(), offer.clone())
        .expect("set local offer");
    assert_simulcast_offer(&offer.sdp);

    let mut answerer = RTCPeerConnectionBuilder::new()
        .with_configuration(config)
        .with_media_engine(video_media_engine(&[vp8.clone()]))
        .build(Instant::now())
        .expect("build answerer");

    answerer
        .set_remote_description(Instant::now(), offer)
        .expect("set remote offer");
    let answer = answerer.create_answer(None).expect("create answer");
    assert!(answer.sdp.contains("VP8/90000"), "{}", answer.sdp);
    assert_simulcast_answer(&answer.sdp);

    answerer
        .set_local_description(Instant::now(), answer.clone())
        .expect("set local answer");
    offerer
        .set_remote_description(Instant::now(), answer)
        .expect("set remote answer");

    let parameters = offerer
        .rtp_sender(RTCRtpSenderId::from(transceiver_id))
        .expect("offerer sender")
        .get_parameters()
        .clone();
    assert_eq!(parameters.rtp_parameters.codecs.len(), 1);
    assert_eq!(
        parameters.rtp_parameters.codecs[0].rtp_codec.mime_type,
        MIME_TYPE_VP8
    );
    assert_eq!(parameters.encodings.len(), 2);
}

#[test]
fn test_add_track_preserves_simulcast() {
    let vp8 = video_codec(MIME_TYPE_VP8, 96);

    let config = RTCConfigurationBuilder::new().build();
    let mut offerer = RTCPeerConnectionBuilder::new()
        .with_configuration(config.clone())
        .with_media_engine(video_media_engine(&[vp8.clone()]))
        .build(Instant::now())
        .expect("build offerer");

    let sender_id = offerer
        .add_track(video_track(simulcast_encodings(&vp8)))
        .expect("add track");

    {
        let sender = offerer.rtp_sender(sender_id).expect("offerer sender");
        assert_eq!(sender.track().codings().len(), 2);
    }

    let offer = offerer.create_offer(None).expect("create offer");
    offerer
        .set_local_description(Instant::now(), offer.clone())
        .expect("set local offer");
    assert_simulcast_offer(&offer.sdp);

    let mut answerer = RTCPeerConnectionBuilder::new()
        .with_configuration(config)
        .with_media_engine(video_media_engine(&[vp8.clone()]))
        .build(Instant::now())
        .expect("build answerer");

    answerer
        .set_remote_description(Instant::now(), offer)
        .expect("set remote offer");
    let answer = answerer.create_answer(None).expect("create answer");
    assert!(answer.sdp.contains("VP8/90000"), "{}", answer.sdp);
    assert_simulcast_answer(&answer.sdp);

    answerer
        .set_local_description(Instant::now(), answer.clone())
        .expect("set local answer");
    offerer
        .set_remote_description(Instant::now(), answer)
        .expect("set remote answer");

    let parameters = offerer
        .rtp_sender(sender_id)
        .expect("offerer sender")
        .get_parameters()
        .clone();
    assert_eq!(parameters.rtp_parameters.codecs.len(), 1);
    assert_eq!(
        parameters.rtp_parameters.codecs[0].rtp_codec.mime_type,
        MIME_TYPE_VP8
    );
    assert_eq!(parameters.encodings.len(), 2);
}

#[test]
fn test_add_transceiver_from_kind_rejects_invalid_rid_mix() {
    let vp8 = video_codec(MIME_TYPE_VP8, 96);
    let h264 = video_codec(MIME_TYPE_H264, 102);

    let config = RTCConfigurationBuilder::new().build();
    let mut offerer = RTCPeerConnectionBuilder::new()
        .with_configuration(config)
        .with_media_engine(video_media_engine(&[vp8.clone(), h264.clone()]))
        .build(Instant::now())
        .expect("build offerer");

    let result = offerer.add_transceiver_from_kind(
        RtpCodecKind::Video,
        Some(
            RTCRtpTransceiverInit::default()
                .with_direction(RTCRtpTransceiverDirection::Sendonly)
                .with_send_encodings(invalid_mixed_encodings(&vp8, &h264)),
        ),
    );

    assert!(matches!(result, Err(Error::ErrRTPSenderRidNil)));
}

/// The error names what is missing, as the direction is fine (rtc#445).
#[test]
fn test_add_transceiver_from_kind_needs_an_encoding_to_send() {
    let mut pc = RTCPeerConnectionBuilder::new()
        .with_media_engine(default_media_engine())
        .build(Instant::now())
        .expect("build peer connection");

    for kind in [RtpCodecKind::Audio, RtpCodecKind::Video] {
        for direction in [
            RTCRtpTransceiverDirection::Sendonly,
            RTCRtpTransceiverDirection::Sendrecv,
        ] {
            let init = RTCRtpTransceiverInit::default().with_direction(direction);
            let error = pc
                .add_transceiver_from_kind(kind, Some(init.clone()))
                .expect_err("no encodings");
            assert_eq!(
                error,
                Error::ErrPeerConnAddTransceiverFromKindNoSendEncodings
            );
            assert!(error.to_string().contains("send_encodings"), "{error}");

            pc.add_transceiver_from_kind(
                kind,
                Some(init.with_send_encodings(vec![RTCRtpEncodingParameters::default()])),
            )
            .expect("one default encoding is enough");
        }
    }
}

#[test]
fn test_add_transceiver_from_track_rejects_invalid_rid_mix() {
    let vp8 = video_codec(MIME_TYPE_VP8, 96);
    let h264 = video_codec(MIME_TYPE_H264, 102);

    let config = RTCConfigurationBuilder::new().build();
    let mut offerer = RTCPeerConnectionBuilder::new()
        .with_configuration(config)
        .with_media_engine(video_media_engine(&[vp8.clone(), h264.clone()]))
        .build(Instant::now())
        .expect("build offerer");

    let result = offerer.add_transceiver_from_track(
        video_track(invalid_mixed_encodings(&vp8, &h264)),
        Some(RTCRtpTransceiverInit::default().with_direction(RTCRtpTransceiverDirection::Sendonly)),
    );

    assert!(matches!(result, Err(Error::ErrRTPSenderRidNil)));
}

#[test]
fn test_add_track_rejects_invalid_rid_mix() {
    let vp8 = video_codec(MIME_TYPE_VP8, 96);
    let h264 = video_codec(MIME_TYPE_H264, 102);

    let config = RTCConfigurationBuilder::new().build();
    let mut offerer = RTCPeerConnectionBuilder::new()
        .with_configuration(config)
        .with_media_engine(video_media_engine(&[vp8.clone(), h264.clone()]))
        .build(Instant::now())
        .expect("build offerer");

    let result = offerer.add_track(video_track(invalid_mixed_encodings(&vp8, &h264)));

    assert!(matches!(result, Err(Error::ErrRTPSenderRidNil)));
}

fn default_media_engine() -> MediaEngine {
    let mut media_engine = MediaEngine::default();
    media_engine
        .register_default_codecs()
        .expect("register default codecs");
    media_engine
}

/// RFC 4588 / issue #119: with the default codecs registered, an RTX codec
/// (`video/rtx`, `apt=<primary>`) must be offered and must survive answer
/// negotiation instead of being dropped. Before registering default RTX codecs,
/// the answerer's media engine had no RTX codec to associate with, so RTX was
/// silently dropped from the answer.
#[test]
fn test_default_codecs_negotiate_rtx() {
    let config = RTCConfigurationBuilder::new().build();
    let mut offerer = RTCPeerConnectionBuilder::new()
        .with_configuration(config.clone())
        .with_media_engine(default_media_engine())
        .build(Instant::now())
        .expect("build offerer");

    // A recvonly transceiver with no codec preferences offers the full default
    // codec set, i.e. every primary video codec and its associated RTX codec.
    offerer
        .add_transceiver_from_kind(
            RtpCodecKind::Video,
            Some(
                RTCRtpTransceiverInit::default()
                    .with_direction(RTCRtpTransceiverDirection::Recvonly),
            ),
        )
        .expect("add transceiver from kind");

    let offer = offerer.create_offer(None).expect("create offer");
    offerer
        .set_local_description(Instant::now(), offer.clone())
        .expect("set local offer");

    // The offer advertises an RTX codec associated with VP8 (apt=96).
    assert!(
        offer.sdp.contains("rtx/90000"),
        "offer missing rtx rtpmap:\n{}",
        offer.sdp
    );
    assert!(
        offer.sdp.contains("apt=96"),
        "offer missing apt=96 fmtp:\n{}",
        offer.sdp
    );

    let mut answerer = RTCPeerConnectionBuilder::new()
        .with_configuration(config)
        .with_media_engine(default_media_engine())
        .build(Instant::now())
        .expect("build answerer");

    answerer
        .set_remote_description(Instant::now(), offer)
        .expect("set remote offer");
    let answer = answerer.create_answer(None).expect("create answer");

    // RTX is retained through negotiation rather than dropped from the answer.
    assert!(
        answer.sdp.contains("rtx/90000"),
        "answer missing rtx rtpmap:\n{}",
        answer.sdp
    );
    assert!(
        answer.sdp.contains("apt=96"),
        "answer missing apt=96 fmtp:\n{}",
        answer.sdp
    );
}

fn send_offer(offerer: &mut RTCPeerConnection, answerer: &mut RTCPeerConnection) {
    let now = Instant::now();
    let offer = offerer.create_offer(None).expect("create offer");
    offerer
        .set_local_description(now, offer.clone())
        .expect("set local offer");
    answerer
        .set_remote_description(now, offer)
        .expect("set remote offer");
}

fn send_answer(answerer: &mut RTCPeerConnection, offerer: &mut RTCPeerConnection) {
    let now = Instant::now();
    let answer = answerer.create_answer(None).expect("create answer");
    answerer
        .set_local_description(now, answer.clone())
        .expect("set local answer");
    offerer
        .set_remote_description(now, answer)
        .expect("set remote answer");
}

fn negotiate(offerer: &mut RTCPeerConnection, answerer: &mut RTCPeerConnection) {
    send_offer(offerer, answerer);
    send_answer(answerer, offerer);
}

fn rtx_codec(payload_type: u8, apt: u8) -> RTCRtpCodecParameters {
    let mut codec = video_codec(MIME_TYPE_RTX, payload_type);
    codec.rtp_codec.sdp_fmtp_line = format!("apt={apt}");
    codec
}

fn build(codecs: &[RTCRtpCodecParameters]) -> RTCPeerConnection {
    RTCPeerConnectionBuilder::new()
        .with_media_engine(video_media_engine(codecs))
        .build(Instant::now())
        .expect("build peer connection")
}

fn add_video(
    pc: &mut RTCPeerConnection,
    codec: &RTCRtpCodecParameters,
    ssrc: u32,
) -> RTCRtpSenderId {
    pc.add_track(video_track(vec![encoding(codec, ssrc, None)]))
        .expect("add a track")
}

fn write(pc: &mut RTCPeerConnection, id: RTCRtpSenderId, pt: u8, ssrc: u32) -> Result<(), Error> {
    let header = Header::default()
        .with_version(2)
        .with_payload_type(pt)
        .with_ssrc(ssrc);
    pc.rtp_sender(id)
        .expect("sender")
        .write_rtp(Instant::now(), Packet::new(header, Default::default()))
}

/// An SFU that also receives video replaces a forwarded H.264 track with a VP8 one.
#[test]
fn test_add_track_after_removing_one_with_another_codec() {
    let h264 = video_codec(MIME_TYPE_H264, 102);
    let vp8 = video_codec(MIME_TYPE_VP8, 96);
    let mut offerer = build(&[h264.clone(), vp8.clone()]);
    let mut answerer = build(&[h264.clone(), vp8.clone()]);

    offerer
        .add_transceiver_from_kind(RtpCodecKind::Video, None)
        .expect("add a transceiver to receive");
    negotiate(&mut offerer, &mut answerer);
    let kept = add_video(&mut offerer, &h264, BASE_SSRC);
    let removed = add_video(&mut offerer, &h264, BASE_SSRC + 1);
    negotiate(&mut offerer, &mut answerer);
    offerer.remove_track(removed).expect("remove a track");
    negotiate(&mut offerer, &mut answerer);

    let added = add_video(&mut offerer, &vp8, ALT_SSRC);
    negotiate(&mut offerer, &mut answerer);
    assert_eq!(write(&mut offerer, added, 96, ALT_SSRC), Ok(()));
    assert_eq!(write(&mut offerer, kept, 102, BASE_SSRC), Ok(()));

    // The one that was removed is free for a track with its codec.
    let reused = add_video(&mut offerer, &h264, BASE_SSRC + 2);
    assert_eq!(reused, removed);
}

/// Only H.264 was negotiated so far, and the peer has the payload type of VP8 for something else.
#[test]
fn test_add_track_with_a_codec_that_was_not_negotiated() {
    let h264 = video_codec(MIME_TYPE_H264, 102);
    let vp8 = video_codec(MIME_TYPE_VP8, 96);
    let add_transceiver = |pc: &mut RTCPeerConnection| {
        let track = video_track(vec![encoding(&vp8, ALT_SSRC, None)]);
        let id = pc.add_transceiver_from_track(track, None);
        RTCRtpSenderId::from(id.expect("add a transceiver"))
    };
    let add_track = |pc: &mut RTCPeerConnection| add_video(pc, &vp8, ALT_SSRC);

    for add in [&add_track as &dyn Fn(&mut _) -> _, &add_transceiver] {
        let mut local = build(&[h264.clone(), vp8.clone(), rtx_codec(97, 96)]);
        let mut remote = build(&[
            video_codec(MIME_TYPE_H264, 96),
            video_codec(MIME_TYPE_VP8, 120),
            rtx_codec(121, 120),
        ]);
        add_video(&mut remote, &h264, BASE_SSRC);
        negotiate(&mut remote, &mut local);

        let added = add(&mut local);
        negotiate(&mut local, &mut remote);

        let mut sender = local.rtp_sender(added).expect("sender");
        let codecs = &sender.get_parameters().rtp_parameters.codecs;
        let [codec, rtx] = &codecs[..] else {
            panic!("not VP8 and RTX: {codecs:?}");
        };
        let pt = codec.payload_type;
        assert_eq!(codec.rtp_codec.mime_type, MIME_TYPE_VP8);
        assert_ne!(pt, 96, "the peer has 96 for H.264");
        assert_eq!(rtx.rtp_codec.sdp_fmtp_line, format!("apt={pt}"));
        assert_eq!(write(&mut local, added, pt, ALT_SSRC), Ok(()));
    }
}

/// A client that only publishes offers H.264, while a VP8 track waits to be offered to it.
#[test]
fn test_offer_a_track_that_waited_while_another_codec_was_negotiated() {
    let h264 = video_codec(MIME_TYPE_H264, 102);
    let vp8 = video_codec(MIME_TYPE_VP8, 96);
    let mut server = build(&[h264.clone(), vp8.clone()]);
    let mut client = build(&[h264.clone(), vp8.clone()]);
    let encodings = vec![encoding(&h264, BASE_SSRC, None)];
    let init = RTCRtpTransceiverInit::default()
        .with_direction(RTCRtpTransceiverDirection::Sendonly)
        .with_send_encodings(encodings.clone());
    client
        .add_transceiver_from_track(video_track(encodings), Some(init))
        .expect("add a transceiver to send");

    let waiting = add_video(&mut server, &vp8, ALT_SSRC);
    negotiate(&mut client, &mut server);
    negotiate(&mut server, &mut client);
    assert_eq!(write(&mut server, waiting, 96, ALT_SSRC), Ok(()));
}

/// The track is added before the answer, and the section without a sender cannot have its codec.
#[test]
fn test_add_track_does_not_take_a_section_without_its_codec() {
    let h264 = video_codec(MIME_TYPE_H264, 102);
    let vp8 = video_codec(MIME_TYPE_VP8, 96);
    let av1 = video_codec(MIME_TYPE_AV1, 45);

    // The server does not know the only codec that it is offered.
    let mut server = build(&[h264.clone(), vp8.clone()]);
    let mut client = build(&[av1.clone(), vp8.clone()]);
    add_video(&mut client, &av1, BASE_SSRC);
    send_offer(&mut client, &mut server);
    let added = add_video(&mut server, &vp8, ALT_SSRC);
    send_answer(&mut server, &mut client);
    negotiate(&mut server, &mut client);
    assert_eq!(write(&mut server, added, 96, ALT_SSRC), Ok(()));

    // The server offers to receive, but only H.264 was negotiated so far.
    let mut server = build(&[h264.clone(), vp8.clone()]);
    let mut client = build(&[h264.clone(), vp8.clone()]);
    add_video(&mut client, &h264, BASE_SSRC);
    negotiate(&mut client, &mut server);
    server
        .add_transceiver_from_kind(RtpCodecKind::Video, None)
        .expect("add a transceiver to receive");
    send_offer(&mut server, &mut client);
    let added = add_video(&mut server, &vp8, ALT_SSRC);
    send_answer(&mut client, &mut server);
    negotiate(&mut server, &mut client);
    assert_eq!(write(&mut server, added, 96, ALT_SSRC), Ok(()));
}
