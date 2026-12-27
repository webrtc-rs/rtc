//! Answering an offer that carries two fmtp-compatible variants of one codec family.
//!
//! Within each matching tier, an offered codec whose fmtp line is *equal* to a preference's is
//! preferred over one the line is merely compatible with (parameters missing on either side count
//! as compatible). So every offered variant keeps the fmtp line the offer associated with its
//! payload type — in the answer SDP and in the negotiated send parameters.

use rtc::peer_connection::configuration::media_engine::{
    MIME_TYPE_G722, MIME_TYPE_OPUS, MIME_TYPE_PCMA, MIME_TYPE_PCMU, MIME_TYPE_TELEPHONE_EVENT,
    MediaEngine,
};
use rtc::peer_connection::sdp::RTCSessionDescription;
use rtc::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtc::rtp_transceiver::rtp_sender::{
    RTCRtpCodec, RTCRtpCodecParameters, RTCRtpEncodingParameters, RtpCodecKind,
};
use rtc::rtp_transceiver::{RTCRtpTransceiverDirection, RTCRtpTransceiverInit};
use std::time::Instant;

fn audio_codec(mime: &str, payload_type: u8, clock_rate: u32, fmtp: &str) -> RTCRtpCodecParameters {
    RTCRtpCodecParameters::default()
        .with_rtp_codec(
            RTCRtpCodec::default()
                .with_mime_type(mime.to_owned())
                .with_clock_rate(clock_rate)
                .with_channels(if mime == MIME_TYPE_OPUS { 2 } else { 0 })
                .with_sdp_fmtp_line(fmtp.to_owned()),
        )
        .with_payload_type(payload_type)
}

/// The base audio codec set: opus (full fmtp), G722, PCMU, PCMA.
fn base_audio_codecs() -> Vec<RTCRtpCodecParameters> {
    vec![
        audio_codec(MIME_TYPE_OPUS, 111, 48000, "minptime=10;useinbandfec=1"),
        audio_codec(MIME_TYPE_G722, 9, 8000, ""),
        audio_codec(MIME_TYPE_PCMU, 0, 8000, ""),
        audio_codec(MIME_TYPE_PCMA, 8, 8000, ""),
    ]
}

/// An audio offer whose two opus variants are mutually fmtp-compatible (`minptime=10` is a
/// subset of `minptime=10;useinbandfec=1`), listed in the opposite order to the answerer's
/// registered ones: the plain variant first, with payload type 100 ahead of 111.
const OPUS_PAIR_OFFER: &str = "v=0\r
o=- 1 1 IN IP4 0.0.0.0\r
s=-\r
t=0 0\r
a=group:BUNDLE 0\r
a=ice-options:trickle\r
m=audio 9 UDP/TLS/RTP/SAVPF 100 111\r
c=IN IP4 0.0.0.0\r
a=mid:0\r
a=sendrecv\r
a=rtcp-mux\r
a=setup:actpass\r
a=ice-ufrag:x\r
a=ice-pwd:x\r
a=fingerprint:sha-256 00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00\r
a=rtpmap:100 opus/48000/2\r
a=fmtp:100 minptime=10\r
a=rtpmap:111 opus/48000/2\r
a=fmtp:111 minptime=10;useinbandfec=1\r
";

/// An audio offer whose two DTMF entries at the same clock rate are mutually fmtp-compatible —
/// one with no range restriction, one restricted to `0-15` — listed in the opposite order to the
/// answerer's registered ones: the restricted `0-15` entry (112) ahead of the unrestricted 110.
const DTMF_PAIR_OFFER: &str = "v=0\r
o=- 1 1 IN IP4 0.0.0.0\r
s=-\r
t=0 0\r
a=group:BUNDLE 0\r
a=ice-options:trickle\r
m=audio 9 UDP/TLS/RTP/SAVPF 111 9 0 8 112 110\r
c=IN IP4 0.0.0.0\r
a=mid:0\r
a=sendrecv\r
a=rtcp-mux\r
a=setup:actpass\r
a=ice-ufrag:x\r
a=ice-pwd:x\r
a=fingerprint:sha-256 00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00\r
a=rtpmap:111 opus/48000/2\r
a=fmtp:111 minptime=10;useinbandfec=1\r
a=rtpmap:9 G722/8000\r
a=rtpmap:0 PCMU/8000\r
a=rtpmap:8 PCMA/8000\r
a=rtpmap:112 telephone-event/8000\r
a=fmtp:112 0-15\r
a=rtpmap:110 telephone-event/8000\r
";

fn answerer_with(codecs: &[RTCRtpCodecParameters]) -> RTCPeerConnection {
    let mut media_engine = MediaEngine::default();
    for codec in codecs {
        media_engine
            .register_codec(codec.clone(), RtpCodecKind::Audio)
            .expect("register codec");
    }

    RTCPeerConnectionBuilder::new()
        .with_media_engine(media_engine)
        .build(Instant::now())
        .expect("peer connection")
}

/// Adds a sending audio transceiver whose codec preferences are `codecs` — as an application
/// sets them — and returns its id.
fn answerer_preferring(
    answerer: &mut RTCPeerConnection,
    codecs: &[RTCRtpCodecParameters],
) -> rtc::rtp_transceiver::RTCRtpTransceiverId {
    let id = answerer
        .add_transceiver_from_kind(
            RtpCodecKind::Audio,
            Some(
                RTCRtpTransceiverInit::default()
                    .with_direction(RTCRtpTransceiverDirection::Sendrecv)
                    .with_send_encodings(vec![RTCRtpEncodingParameters::default()]),
            ),
        )
        .expect("transceiver");
    answerer
        .rtp_transceiver(id)
        .expect("transceiver")
        .set_codec_preferences(codecs.to_vec())
        .expect("codec preferences");
    id
}

/// Applies `offer` to the answerer and returns the answer SDP together with the negotiated send
/// codecs, from `RtpSender::get_parameters()`, which reports them verbatim.
fn answer_with(
    answerer: &mut RTCPeerConnection,
    transceiver_id: rtc::rtp_transceiver::RTCRtpTransceiverId,
    offer: &str,
) -> (String, Vec<RTCRtpCodecParameters>) {
    answerer
        .set_remote_description(
            Instant::now(),
            RTCSessionDescription::offer(offer.to_string()).expect("offer"),
        )
        .expect("set remote description");
    let answer = answerer.create_answer(None).expect("answer").sdp;

    let sender_id = answerer
        .rtp_transceiver(transceiver_id)
        .expect("transceiver")
        .sender()
        .expect("sender");
    let codecs = answerer
        .rtp_sender(sender_id)
        .expect("sender")
        .get_parameters()
        .rtp_parameters
        .codecs
        .clone();
    (answer, codecs)
}

/// The fmtp line `sdp` associates with `payload_type` (empty when there is none).
fn fmtp_of<'a>(sdp: &'a str, payload_type: &str) -> &'a str {
    sdp.lines()
        .find_map(|l| l.strip_prefix(&format!("a=fmtp:{payload_type} ")))
        .unwrap_or("")
}

/// Both offered variants keep the fmtp line the offer associated with their payload type, in the
/// answer SDP and in the negotiated send parameters.
fn assert_each_offered_variant_keeps_its_fmtp(
    answer: &str,
    offer: &str,
    send_codecs: &[RTCRtpCodecParameters],
    payload_types: &[&str],
) {
    for payload_type in payload_types {
        assert_eq!(
            fmtp_of(answer, payload_type),
            fmtp_of(offer, payload_type),
            "payload type {payload_type} must keep the fmtp it had in the offer"
        );
    }
    let send: Vec<(u8, &str)> = send_codecs
        .iter()
        .map(|codec| (codec.payload_type, codec.rtp_codec.sdp_fmtp_line.as_str()))
        .collect();
    for payload_type in payload_types {
        let payload_type: u8 = payload_type.parse().expect("payload type");
        let fmtp = fmtp_of(answer, &payload_type.to_string());
        assert_eq!(
            fmtp,
            send.iter()
                .find(|(pt, _)| *pt == payload_type)
                .map(|(_, fmtp)| *fmtp)
                .expect("send codec for payload type"),
            "payload type {payload_type} must mean the same to the sender as in the answer"
        );
    }
}

#[test]
fn answer_keeps_each_offered_variants_fmtp_for_fmtp_compatible_opus_variants() {
    // Two registered opus variants whose fmtp lines are mutually compatible, and an offer that
    // lists them in the opposite order. Each offered variant keeps the fmtp it had in the
    // offer, on its own payload type: PT 111 keeps `useinbandfec=1` and PT 100 stays plain.
    let registered = [
        audio_codec(MIME_TYPE_OPUS, 111, 48000, "minptime=10;useinbandfec=1"),
        audio_codec(MIME_TYPE_OPUS, 100, 48000, "minptime=10"),
    ];
    let mut answerer = answerer_with(&registered);
    let transceiver_id = answerer_preferring(&mut answerer, &registered);
    let (answer, send_codecs) = answer_with(&mut answerer, transceiver_id, OPUS_PAIR_OFFER);

    assert_each_offered_variant_keeps_its_fmtp(
        &answer,
        OPUS_PAIR_OFFER,
        &send_codecs,
        &["111", "100"],
    );
    assert_eq!(
        send_codecs
            .iter()
            .map(|codec| (codec.payload_type, codec.rtp_codec.sdp_fmtp_line.as_str()))
            .collect::<Vec<_>>(),
        vec![(111, "minptime=10;useinbandfec=1"), (100, "minptime=10"),],
        "each offered variant keeps the fmtp it had in the offer, on its own payload type"
    );
}

#[test]
fn answer_keeps_each_offered_variants_fmtp_for_dtmf_fmtp_ranges() {
    // Two registered DTMF codecs at the same clock rate, one with an empty fmtp line and one
    // restricted to the 0-15 DTMF range, offered in the opposite order. Each offered variant
    // keeps the fmtp it had in the offer, on its own payload type.
    let registered = base_audio_codecs()
        .into_iter()
        .chain([
            audio_codec(MIME_TYPE_TELEPHONE_EVENT, 110, 8000, ""),
            audio_codec(MIME_TYPE_TELEPHONE_EVENT, 112, 8000, "0-15"),
        ])
        .collect::<Vec<_>>();
    let mut answerer = answerer_with(&registered);
    let transceiver_id = answerer_preferring(&mut answerer, &registered);
    let (answer, send_codecs) = answer_with(&mut answerer, transceiver_id, DTMF_PAIR_OFFER);

    assert_each_offered_variant_keeps_its_fmtp(
        &answer,
        DTMF_PAIR_OFFER,
        &send_codecs,
        &["111", "9", "0", "8", "110", "112"],
    );
    assert_eq!(
        send_codecs
            .iter()
            .map(|codec| (codec.payload_type, codec.rtp_codec.sdp_fmtp_line.as_str()))
            .collect::<Vec<_>>(),
        vec![
            (111, "minptime=10;useinbandfec=1"),
            (9, ""),
            (0, ""),
            (8, ""),
            (110, ""),
            (112, "0-15"),
        ],
        "each offered variant keeps the fmtp it had in the offer, on its own payload type"
    );
}

/// Rewrites a description the way Chrome writes its own: it lists the plain variant's payload type
/// ahead of the fec one's and spells its own fmtp line — the fec line — on every opus payload
/// type.
fn chrome_style(sdp: &str) -> String {
    let reordered = sdp.replace("UDP/TLS/RTP/SAVPF 111 100", "UDP/TLS/RTP/SAVPF 100 111");
    assert_ne!(
        reordered, sdp,
        "the description should list payload type 111 ahead of 100"
    );
    let with_fec = reordered.replace(
        "a=fmtp:100 minptime=10\r\n",
        "a=fmtp:100 minptime=10;useinbandfec=1\r\n",
    );
    assert_ne!(
        with_fec, reordered,
        "the answer should carry a plain fmtp line for payload type 100"
    );
    with_fec
}

#[test]
fn a_reoffer_keeps_what_the_last_local_description_said_payload_types_mean() {
    // Two peers that register and prefer the same two fmtp-compatible opus variants. The answerer
    // writes its own fmtp lines into its answer — Chrome-style, the fec line on every opus
    // payload type, 100 listed ahead of 111 — so the remote section describes both payload types
    // with a fmtp line the offerer never used for 100. A payload type must keep its meaning
    // within a session (RFC 3264 section 8.3.2): what is answered and re-offered keeps 111 fec
    // and 100 plain, as each side's own last description said.
    let registered = [
        audio_codec(MIME_TYPE_OPUS, 111, 48000, "minptime=10;useinbandfec=1"),
        audio_codec(MIME_TYPE_OPUS, 100, 48000, "minptime=10"),
    ];
    let mut offerer = answerer_with(&registered);
    answerer_preferring(&mut offerer, &registered);
    let mut answerer = answerer_with(&registered);
    answerer_preferring(&mut answerer, &registered);

    let offer = offerer.create_offer(None).expect("offer").sdp;
    offerer
        .set_local_description(
            Instant::now(),
            RTCSessionDescription::offer(offer.clone()).expect("offer"),
        )
        .expect("apply offer");
    answerer
        .set_remote_description(
            Instant::now(),
            RTCSessionDescription::offer(offer).expect("offer"),
        )
        .expect("apply offer");
    let answer = answerer.create_answer(None).expect("answer").sdp;
    answerer
        .set_local_description(
            Instant::now(),
            RTCSessionDescription::answer(answer.clone()).expect("answer"),
        )
        .expect("apply answer");
    offerer
        .set_remote_description(
            Instant::now(),
            RTCSessionDescription::answer(chrome_style(&answer)).expect("answer"),
        )
        .expect("apply answer");

    // The offerer's re-offer keeps what its offer said, although the remote section spells the
    // fec line on both payload types, 100 ahead of 111.
    let reoffer = offerer.create_offer(None).expect("re-offer").sdp;
    assert_eq!(
        fmtp_of(&reoffer, "111"),
        "minptime=10;useinbandfec=1",
        "payload type 111 keeps meaning fec"
    );
    assert_eq!(
        fmtp_of(&reoffer, "100"),
        "minptime=10",
        "payload type 100 keeps meaning plain"
    );

    // The offerer re-offers. Chrome-style, its offer lists 100 ahead of 111 and spells the fec
    // line on both payload types. The answerer answers it: the answer keeps what its first
    // answer said each payload type means — 111 fec and 100 plain — although the remote section
    // spells fec on both, 100 first.
    let second_answer = {
        let next_offer = offerer.create_offer(None).expect("re-offer").sdp;
        answerer
            .set_remote_description(
                Instant::now(),
                RTCSessionDescription::offer(chrome_style(&next_offer)).expect("offer"),
            )
            .expect("apply re-offer");
        let answer = answerer.create_answer(None).expect("answer").sdp;
        answerer
            .set_local_description(
                Instant::now(),
                RTCSessionDescription::answer(answer.clone()).expect("answer"),
            )
            .expect("apply answer");
        answer
    };
    assert_eq!(
        fmtp_of(&second_answer, "111"),
        "minptime=10;useinbandfec=1",
        "payload type 111 keeps meaning what the first answer said"
    );
    assert_eq!(
        fmtp_of(&second_answer, "100"),
        "minptime=10",
        "payload type 100 keeps meaning what the first answer said"
    );
}

#[test]
fn a_rolled_back_offer_does_not_change_what_payload_types_mean() {
    // The peer answers Chrome-style, so only what the offerer itself said tells its payload types
    // apart. An offer of just the plain variant says nothing about 111, and once rolled back it must
    // not count (RFC 9429 section 4.1.10.2): the next offer keeps 111 fec and 100 plain.
    let registered = [
        audio_codec(MIME_TYPE_OPUS, 111, 48000, "minptime=10;useinbandfec=1"),
        audio_codec(MIME_TYPE_OPUS, 100, 48000, "minptime=10"),
    ];
    let mut offerer = answerer_with(&registered);
    let transceiver_id = answerer_preferring(&mut offerer, &registered);
    let mut answerer = answerer_with(&registered);
    answerer_preferring(&mut answerer, &registered);

    let offer = offerer.create_offer(None).expect("offer");
    offerer
        .set_local_description(Instant::now(), offer.clone())
        .expect("apply offer");
    answerer
        .set_remote_description(Instant::now(), offer)
        .expect("apply offer");
    let answer = answerer.create_answer(None).expect("answer").sdp;
    offerer
        .set_remote_description(
            Instant::now(),
            RTCSessionDescription::answer(chrome_style(&answer)).expect("answer"),
        )
        .expect("apply answer");

    let prefer = |offerer: &mut RTCPeerConnection, codecs: &[RTCRtpCodecParameters]| {
        offerer
            .rtp_transceiver(transceiver_id)
            .expect("transceiver")
            .set_codec_preferences(codecs.to_vec())
            .expect("codec preferences");
    };
    prefer(&mut offerer, &registered[1..]);
    // The second offer replaces the first one while that is pending.
    for _ in 0..2 {
        let plain_only = offerer.create_offer(None).expect("re-offer");
        offerer
            .set_local_description(Instant::now(), plain_only)
            .expect("apply re-offer");
    }
    offerer
        .set_local_description(
            Instant::now(),
            RTCSessionDescription::rollback(None).expect("rollback"),
        )
        .expect("roll back");
    prefer(&mut offerer, &registered);

    let reoffer = offerer.create_offer(None).expect("re-offer").sdp;
    assert_eq!(
        fmtp_of(&reoffer, "111"),
        "minptime=10;useinbandfec=1",
        "payload type 111 keeps meaning fec"
    );
    assert_eq!(
        fmtp_of(&reoffer, "100"),
        "minptime=10",
        "payload type 100 keeps meaning plain"
    );
}
