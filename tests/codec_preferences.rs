//! Codec preferences the application sets with `set_codec_preferences` (rtc#328): they reach the
//! SDP as given, nothing is added to them, and a remote description does not replace them (W3C
//! webrtc-pc, `setCodecPreferences`). An answer has only what was offered (RFC 9429 section 5.3.1).

use rtc::media_stream::MediaStreamTrack;
use rtc::peer_connection::configuration::media_engine::{
    MIME_TYPE_H264, MIME_TYPE_OPUS, MIME_TYPE_RTX, MIME_TYPE_VP8, MediaEngine,
};
use rtc::peer_connection::sdp::RTCSessionDescription;
use rtc::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtc::rtp_transceiver::rtp_sender::{
    RTCPFeedback, RTCRtpCodec, RTCRtpCodecParameters, RTCRtpCodingParameters,
    RTCRtpEncodingParameters, RtpCodecKind,
};
use rtc::rtp_transceiver::{
    RTCRtpTransceiverDirection, RTCRtpTransceiverId, RTCRtpTransceiverInit,
};
use rtc::shared::error::Error;
use std::time::Instant;

const OPUS_FMTP: &str = "minptime=10;useinbandfec=1";
const STEREO_FMTP: &str = "minptime=10;useinbandfec=1;sprop-stereo=1";
const H264_FMTP: &str = "level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f";

fn codec(mime_type: &str, fmtp: &str, fb: &[&str], payload_type: u8) -> RTCRtpCodecParameters {
    let (clock_rate, channels) = if mime_type.starts_with("audio/") {
        (48000, 2)
    } else {
        (90000, 0)
    };
    RTCRtpCodecParameters::default()
        .with_rtp_codec(
            RTCRtpCodec::default()
                .with_mime_type(mime_type.to_owned())
                .with_clock_rate(clock_rate)
                .with_channels(channels)
                .with_sdp_fmtp_line(fmtp.to_owned())
                .with_rtcp_feedback(
                    fb.iter()
                        .map(|typ| RTCPFeedback::default().with_typ((*typ).to_owned()))
                        .collect(),
                ),
        )
        .with_payload_type(payload_type)
}

/// Opus as registered, with the payload type given.
fn opus(payload_type: u8) -> RTCRtpCodecParameters {
    codec(
        MIME_TYPE_OPUS,
        OPUS_FMTP,
        &["nack", "transport-cc"],
        payload_type,
    )
}

/// Opus as preferred: with sprop-stereo and without NACK.
fn stereo() -> RTCRtpCodecParameters {
    codec(MIME_TYPE_OPUS, STEREO_FMTP, &["transport-cc"], 111)
}

fn vp8(payload_type: u8) -> RTCRtpCodecParameters {
    codec(MIME_TYPE_VP8, "", &["nack"], payload_type)
}

fn rtx(payload_type: u8, apt: u8) -> RTCRtpCodecParameters {
    codec(MIME_TYPE_RTX, &format!("apt={apt}"), &[], payload_type)
}

fn h264(payload_type: u8) -> RTCRtpCodecParameters {
    codec(MIME_TYPE_H264, H264_FMTP, &["nack"], payload_type)
}

fn peer_with(
    audio: &[RTCRtpCodecParameters],
    video: &[RTCRtpCodecParameters],
) -> RTCPeerConnection {
    let mut media_engine = MediaEngine::default();
    for (codecs, kind) in [(audio, RtpCodecKind::Audio), (video, RtpCodecKind::Video)] {
        for codec in codecs {
            media_engine.register_codec(codec.clone(), kind).unwrap();
        }
    }
    RTCPeerConnectionBuilder::new()
        .with_media_engine(media_engine)
        .build(Instant::now())
        .unwrap()
}

fn peer() -> RTCPeerConnection {
    peer_with(
        &[opus(111)],
        &[vp8(96), rtx(97, 96), h264(102), rtx(103, 102)],
    )
}

/// A peer that numbers its codecs differently.
fn other_peer() -> RTCPeerConnection {
    peer_with(
        &[opus(109)],
        &[h264(126), rtx(127, 126), vp8(120), rtx(121, 120)],
    )
}

/// A track whose encoding names no codec, so it does not narrow the transceiver's codecs.
fn track(kind: RtpCodecKind) -> MediaStreamTrack {
    let ssrc = Some(if kind == RtpCodecKind::Audio { 1 } else { 2 });
    MediaStreamTrack::new(
        "stream".to_owned(),
        kind.to_string(),
        kind.to_string(),
        kind,
        vec![
            RTCRtpEncodingParameters::default().with_rtp_coding_parameters({
                let mut coding = RTCRtpCodingParameters::default();
                coding.ssrc = ssrc;
                coding
            }),
        ],
    )
}

fn add(pc: &mut RTCPeerConnection, kind: RtpCodecKind) -> RTCRtpTransceiverId {
    pc.add_transceiver_from_track(track(kind), None).unwrap()
}

fn prefer(pc: &mut RTCPeerConnection, id: RTCRtpTransceiverId, codecs: &[RTCRtpCodecParameters]) {
    let mut transceiver = pc.rtp_transceiver(id).unwrap();
    transceiver.set_codec_preferences(codecs.to_vec()).unwrap();
}

/// One exchange, returning the offer's and the answer's SDP.
fn negotiate(offerer: &mut RTCPeerConnection, answerer: &mut RTCPeerConnection) -> [String; 2] {
    let offer = offerer.create_offer(None).unwrap();
    offerer
        .set_local_description(Instant::now(), offer.clone())
        .unwrap();
    answerer
        .set_remote_description(Instant::now(), offer.clone())
        .unwrap();
    let answer = finish(offerer, answerer);
    [offer.sdp, answer.sdp]
}

/// The answer half of an exchange whose offer both sides have.
fn finish(
    offerer: &mut RTCPeerConnection,
    answerer: &mut RTCPeerConnection,
) -> RTCSessionDescription {
    let answer = answerer.create_answer(None).unwrap();
    answerer
        .set_local_description(Instant::now(), answer.clone())
        .unwrap();
    offerer
        .set_remote_description(Instant::now(), answer.clone())
        .unwrap();
    answer
}

/// The codec lines of an SDP's media section: the payload types, then rtpmap, fmtp and rtcp-fb.
fn section(sdp: &str, kind: &str) -> Vec<String> {
    let section = sdp
        .split("\r\nm=")
        .find(|section| section.starts_with(kind))
        .unwrap();
    section
        .lines()
        .filter_map(|line| {
            line.strip_prefix(kind)
                .and_then(|m| m.split_once("SAVPF "))
                .map(|(_, formats)| formats.to_owned())
                .or_else(|| {
                    ["a=rtpmap:", "a=fmtp:", "a=rtcp-fb:"]
                        .iter()
                        .any(|prefix| line.starts_with(prefix))
                        .then(|| line[2..].to_owned())
                })
        })
        .collect()
}

const STEREO_SECTION: [&str; 4] = [
    "111",
    "rtpmap:111 opus/48000/2",
    "fmtp:111 minptime=10;useinbandfec=1;sprop-stereo=1",
    "rtcp-fb:111 transport-cc",
];

#[test]
fn an_offer_has_the_preferences_as_given() {
    let mut pc = peer();
    let audio = add(&mut pc, RtpCodecKind::Audio);
    let video = add(&mut pc, RtpCodecKind::Video);
    prefer(&mut pc, audio, &[stereo()]);
    prefer(&mut pc, video, &[vp8(96)]);
    let sdp = pc.create_offer(None).unwrap().sdp;
    assert_eq!(section(&sdp, "audio"), STEREO_SECTION);
    assert_eq!(
        section(&sdp, "video"),
        ["96", "rtpmap:96 VP8/90000", "rtcp-fb:96 nack"]
    );
    assert!(
        !sdp.contains("a=ssrc-group:FID"),
        "an RTX flow without an RTX codec: {sdp}"
    );

    // With its RTX it is there again, and in the order given.
    prefer(&mut pc, video, &[h264(102), vp8(96), rtx(97, 96)]);
    let sdp = pc.create_offer(None).unwrap().sdp;
    assert_eq!(section(&sdp, "video")[0], "102 96 97");
    assert!(sdp.contains("a=ssrc-group:FID 2 "));

    // An empty list resets them.
    prefer(&mut pc, video, &[]);
    let sdp = pc.create_offer(None).unwrap().sdp;
    assert_eq!(section(&sdp, "video")[0], "96 97 102 103");
}

#[test]
fn preferences_do_not_share_a_payload_type() {
    // VP8 has the payload type H.264 and its RTX are registered with, so those get others.
    let mut pc = peer();
    let video = add(&mut pc, RtpCodecKind::Video);
    let preferences = [vp8(102), rtx(103, 102), h264(0), rtx(0, 102)];
    prefer(&mut pc, video, &preferences);
    let sdp = pc.create_offer(None).unwrap().sdp;
    let lines = section(&sdp, "video");
    assert_eq!(lines[0], "102 103 98 99");
    for line in [
        "rtpmap:102 VP8/90000",
        "fmtp:103 apt=102",
        "rtpmap:98 H264/90000",
        "fmtp:99 apt=98",
    ] {
        assert!(lines.iter().any(|l| l == line), "no {line} in {lines:?}");
    }

    // The other side, which has no preferences and puts RTX last, answers with them.
    let mut other = other_peer();
    let [_, answer] = negotiate(&mut pc, &mut other);
    let lines = section(&answer, "video");
    assert_eq!(lines[0], "102 98 103 99");
    assert!(lines.iter().any(|l| l == "rtpmap:98 H264/90000"));

    // Given explicitly, it is an error, which leaves the preferences as they were.
    let mut pc = peer();
    let video = add(&mut pc, RtpCodecKind::Video);
    let mut transceiver = pc.rtp_transceiver(video).unwrap();
    assert_eq!(
        transceiver.set_codec_preferences(vec![vp8(102), h264(102)]),
        Err(Error::InvalidModificationError)
    );
    let sdp = pc.create_offer(None).unwrap().sdp;
    assert_eq!(section(&sdp, "video")[0], "96 97 102 103");
}

/// Checks that all sections of a description describe a payload type identically (RFC 8859 section
/// 4.7), and returns each section's payload types.
fn bundled(sdp: &str) -> Vec<String> {
    let mut codecs = std::collections::HashMap::new();
    let mut formats = vec![];
    for section in sdp.split("\r\nm=").skip(1) {
        let mut lines = section.lines();
        let (kind, payload_types) = lines.next().unwrap().split_once(' ').unwrap();
        let payload_types = payload_types.split_once("SAVPF ").unwrap().1;
        formats.push(payload_types.to_owned());
        for payload_type in payload_types.split(' ') {
            let mut description: Vec<&str> = section
                .lines()
                .filter(|line| {
                    ["a=rtpmap:", "a=fmtp:", "a=rtcp-fb:"].iter().any(|name| {
                        line.strip_prefix(name)
                            .and_then(|value| value.split_once(' '))
                            .is_some_and(|(p, _)| p == payload_type)
                    })
                })
                .collect();
            description.sort_unstable();
            let description = format!("{kind} {description:?}");
            let other = codecs.entry(payload_type).or_insert(description.clone());
            assert_eq!(*other, description, "{sdp}");
        }
    }
    formats
}

#[test]
fn sections_do_not_share_a_payload_type_for_different_codecs() {
    let mut pc = peer();
    let audio = add(&mut pc, RtpCodecKind::Audio);
    let video = add(&mut pc, RtpCodecKind::Video);
    let second = add(&mut pc, RtpCodecKind::Video);
    let plain = add(&mut pc, RtpCodecKind::Video);
    // 120 is preferred for three codecs, 121 for two, and H.264 has 102 in the last section, which
    // has no preferences.
    prefer(&mut pc, audio, &[opus(120)]);
    prefer(&mut pc, video, &[vp8(120), rtx(121, 120)]);
    prefer(&mut pc, second, &[h264(120), rtx(121, 120), vp8(102)]);
    let offer = pc.create_offer(None).unwrap().sdp;
    let formats = bundled(&offer);
    // The first keeps it. The others have those of the last section for the same codecs, except RTX
    // for VP8: nothing else has 121.
    assert_eq!(formats, ["120", "96 121", "102 103 96", "96 97 102 103"]);
    assert_eq!(bundled(&pc.create_offer(None).unwrap().sdp), formats);

    // Both sides agree on them, and later offers have the same.
    let mut other = other_peer();
    let [_, answer] = negotiate(&mut pc, &mut other);
    bundled(&answer);
    for id in [audio, video, second, plain] {
        let [sending, receiving] = in_use(&mut pc, id);
        assert!(!sending.is_empty());
        assert_eq!(sending, receiving);
    }
    let [again, _] = negotiate(&mut pc, &mut other);
    assert_eq!(bundled(&again)[..3], formats[..3]);
    let [_, answer] = negotiate(&mut other, &mut pc);
    bundled(&answer);

    // The same codec can have the same payload type in several sections.
    let mut pc = peer();
    for _ in 0..2 {
        let video = add(&mut pc, RtpCodecKind::Video);
        prefer(&mut pc, video, &[vp8(120), rtx(121, 120)]);
    }
    let offer = pc.create_offer(None).unwrap().sdp;
    assert_eq!(bundled(&offer), ["120 121", "120 121"]);
}

#[test]
fn a_changed_codec_moves_if_other_sections_still_have_its_payload_type() {
    let mut low = h264(102);
    low.rtp_codec.sdp_fmtp_line = H264_FMTP.replace("42e01f", "42e00d");
    // Whichever section changes, the other keeps the payload type.
    for (changed, with_preferences) in [(0, false), (0, true), (1, false), (1, true)] {
        let (mut pc, mut other) = (peer(), peer());
        let ids = [0, 1].map(|_| {
            let [video, theirs] = [&mut pc, &mut other].map(|pc| add(pc, RtpCodecKind::Video));
            prefer(&mut pc, video, &[h264(102), rtx(103, 102)]);
            // With or without preferences, the other side answers with the offer's payload types.
            if with_preferences {
                prefer(&mut other, theirs, &[h264(102), rtx(103, 102)]);
            }
            (video, theirs)
        });
        let [offer, _] = negotiate(&mut pc, &mut other);
        assert_eq!(bundled(&offer), ["102 103", "102 103"]);

        let (video, theirs) = ids[changed];
        prefer(&mut pc, video, &[low.clone(), rtx(103, 102)]);
        let mut expected = ["102 103", "102 103"];
        expected[changed] = "98 99";
        for _ in 0..2 {
            let [offer, answer] = negotiate(&mut pc, &mut other);
            assert_eq!(bundled(&offer), expected);
            // The other side takes them, and both use them.
            assert_eq!(bundled(&answer), expected);
            assert_eq!(in_use(&mut pc, video), [[98, 99], [98, 99]]);
            assert_eq!(in_use(&mut other, theirs), [[98, 99], [98, 99]]);
        }
        // Also if the other side offers.
        let [offer, answer] = negotiate(&mut other, &mut pc);
        assert_eq!([bundled(&offer), bundled(&answer)], [expected; 2]);

        // Both changed, they can have one again.
        prefer(&mut pc, ids[1 - changed].0, &[low.clone(), rtx(103, 102)]);
        let [offer, _] = negotiate(&mut pc, &mut other);
        bundled(&offer);
    }

    // The same goes for other differences: only one section has this Opus' parameters.
    let (mut pc, mut other) = (peer(), other_peer());
    let audio = add(&mut pc, RtpCodecKind::Audio);
    add(&mut pc, RtpCodecKind::Audio);
    let [offer, _] = negotiate(&mut pc, &mut other);
    assert_eq!(bundled(&offer), ["111", "111"]);
    prefer(&mut pc, audio, &[stereo()]);
    let [offer, _] = negotiate(&mut pc, &mut other);
    assert_eq!(bundled(&offer), ["98", "111"]);
    let lines = section(&offer, "audio");
    assert!(
        lines.contains(&format!("fmtp:98 {STEREO_FMTP}")),
        "{lines:?}"
    );
}

#[test]
fn an_answers_sections_agree_on_a_shared_payload_type() {
    let low_fmtp = H264_FMTP.replace("42e01f", "42e00d");
    let mut low = h264(102);
    low.rtp_codec.sdp_fmtp_line.clone_from(&low_fmtp);
    // The lower level, whichever section prefers it, also next to one without preferences.
    for preferences in [
        [Some(h264(102)), Some(low.clone())],
        [Some(low.clone()), Some(h264(102))],
        [None, Some(low.clone())],
        [Some(low.clone()), None],
    ] {
        let (mut pc, mut other) = (peer(), peer());
        let theirs = preferences.map(|preference| {
            let video = add(&mut pc, RtpCodecKind::Video);
            prefer(&mut pc, video, &[h264(102), rtx(103, 102)]);
            let theirs = add(&mut other, RtpCodecKind::Video);
            if let Some(preference) = preference {
                prefer(&mut other, theirs, &[preference, rtx(103, 102)]);
            }
            theirs
        });
        for _ in 0..2 {
            let [_, answer] = negotiate(&mut pc, &mut other);
            assert_eq!(bundled(&answer), ["102 103"; 2]);
            assert_eq!(answer.matches(&low_fmtp).count(), 2, "{answer}");
            // Both use what the answer says.
            for id in theirs {
                let sender = other.rtp_transceiver(id).unwrap().sender().unwrap();
                let mut sender = other.rtp_sender(sender).unwrap();
                let codecs = &sender.get_parameters().rtp_parameters.codecs;
                assert_eq!(codecs[0].rtp_codec.sdp_fmtp_line, low_fmtp);
            }
        }
        // An offer can tell them apart again.
        let [offer, answer] = negotiate(&mut other, &mut pc);
        bundled(&offer);
        bundled(&answer);
    }

    // Preferences count before what a section without them has, wherever that is.
    for stereo_section in 0..2 {
        let (mut pc, mut other) = (peer(), peer());
        let theirs = [0, 1].map(|_| {
            add(&mut pc, RtpCodecKind::Audio);
            add(&mut other, RtpCodecKind::Audio)
        });
        prefer(&mut other, theirs[stereo_section], &[stereo()]);
        let [_, answer] = negotiate(&mut pc, &mut other);
        assert_eq!(bundled(&answer), ["111"; 2]);
        assert_eq!(section(&answer, "audio"), STEREO_SECTION);
    }
}

#[test]
fn without_preferences_a_section_has_the_codecs_it_was_offered() {
    // The second section has other codecs than the first, and none that the last one offers is
    // supported, which rejects that one.
    let (mut pc, mut other) = (peer(), peer_with(&[opus(109)], &[h264(126), vp8(120)]));
    let videos = [0, 1, 2].map(|_| add(&mut pc, RtpCodecKind::Video));
    let theirs = [0, 1, 2].map(|_| add(&mut other, RtpCodecKind::Video));
    prefer(&mut pc, videos[0], &[h264(102)]);
    prefer(&mut pc, videos[1], &[vp8(96)]);
    let offer = pc.create_offer(None).unwrap();
    let last = offer.sdp.rfind("a=rtpmap:").unwrap();
    let (before, after) = offer.sdp.split_at(last);
    let unsupported = |sdp: &str| sdp.replace("VP8/", "unknown/").replace("H264/", "unknown/");
    let third = before.rfind("m=video").unwrap();
    let sdp = before[..third].to_owned() + &unsupported(&before[third..]) + &unsupported(after);
    let offer = RTCSessionDescription::offer(sdp).unwrap();
    let now = Instant::now();
    other.set_remote_description(now, offer).unwrap();
    let answer = other.create_answer(None).unwrap();
    assert_eq!(bundled(&answer.sdp)[..2], ["102", "96"]);
    assert!(answer.sdp.contains("m=video 0 "), "{}", answer.sdp);
    other.set_local_description(now, answer).unwrap();
    assert_eq!(in_use(&mut other, theirs[0]), [[102], [102]]);
    assert_eq!(in_use(&mut other, theirs[1]), [[96], [96]]);
}

#[test]
fn a_rollback_brings_the_payload_types_before_the_offer_back() {
    for with_preferences in [false, true] {
        let (mut pc, mut other) = (peer(), peer());
        let ids = [0, 1].map(|_| {
            let video = add(&mut pc, RtpCodecKind::Video);
            prefer(&mut pc, video, &[h264(102)]);
            video
        });
        let theirs = [0, 1].map(|_| add(&mut other, RtpCodecKind::Video));
        if with_preferences {
            prefer(&mut other, theirs[1], &[h264(102)]);
        }
        negotiate(&mut pc, &mut other);

        prefer(&mut pc, ids[1], &[h264(126)]);
        let offer = pc.create_offer(None).unwrap();
        // The payload type moves, as a peer that has no preferences could do it as well.
        let (first, second) = offer.sdp.split_at(offer.sdp.rfind("m=video").unwrap());
        let moved = first.to_owned() + &second.replace("102", "98");
        let offer = RTCSessionDescription::offer(moved).unwrap();
        for _ in 0..2 {
            let now = Instant::now();
            other.set_remote_description(now, offer.clone()).unwrap();
            assert_eq!(in_use(&mut other, theirs[1]), [[98], [98]]);
            let rollback = RTCSessionDescription::rollback(None).unwrap();
            other.set_remote_description(now, rollback).unwrap();
            assert_eq!(in_use(&mut other, theirs[1]), [[102], [102]]);
            assert_eq!(bundled(&other.create_offer(None).unwrap().sdp), ["102"; 2]);
        }
    }
}

#[test]
fn an_offered_payload_type_is_not_given_to_another_codec() {
    let (mut pc, mut other) = (peer(), other_peer());
    let video = add(&mut pc, RtpCodecKind::Video);
    let theirs = add(&mut other, RtpCodecKind::Video);
    prefer(&mut other, theirs, &[vp8(120)]);
    prefer(&mut pc, video, &[vp8(96), h264(110)]);
    let [offer, answer] = negotiate(&mut pc, &mut other);
    assert_eq!(bundled(&offer), ["96 110"]);
    assert_eq!(bundled(&answer), ["96"]);

    // 110 was H.264, though not answered, so RTX does not get it, and H.264 keeps it.
    prefer(&mut pc, video, &[vp8(96), rtx(110, 96), h264(98)]);
    let offer = pc.create_offer(None).unwrap().sdp;
    let lines = section(&offer, "video");
    assert_eq!(lines[0], "96 99 110");
    assert!(lines.iter().any(|l| l == "fmtp:99 apt=96"), "{lines:?}");
    assert!(lines.iter().any(|l| l == "rtpmap:110 H264/90000"));
}

#[test]
fn a_section_added_later_goes_around_negotiated_payload_types() {
    let (mut pc, mut other) = (peer(), other_peer());
    let video = add(&mut pc, RtpCodecKind::Video);
    prefer(&mut pc, video, &[vp8(120), rtx(121, 120)]);
    negotiate(&mut pc, &mut other);

    // The new sections prefer what the first has for other codecs, and VP8 with another number.
    let audio = add(&mut pc, RtpCodecKind::Audio);
    let second = add(&mut pc, RtpCodecKind::Video);
    prefer(&mut pc, audio, &[opus(120)]);
    prefer(&mut pc, second, &[h264(121), vp8(96), rtx(97, 96)]);
    let [offer, answer] = negotiate(&mut pc, &mut other);
    let formats = bundled(&offer);
    assert_eq!(formats[0], "120 121");
    assert!(
        formats[2].ends_with(" 120 121"),
        "VP8 is one codec: {formats:?}"
    );
    bundled(&answer);
}

#[test]
fn an_answer_has_no_payload_type_twice() {
    let (mut offerer, mut pc) = (peer(), peer());
    add(&mut offerer, RtpCodecKind::Video);
    let video = add(&mut pc, RtpCodecKind::Video);
    prefer(&mut pc, video, &[vp8(96), rtx(97, 96), rtx(119, 96)]);
    let [_, answer] = negotiate(&mut offerer, &mut pc);
    assert_eq!(section(&answer, "video")[0], "96 97");
    // An offer has both.
    let offer = pc.create_offer(None).unwrap().sdp;
    assert_eq!(section(&offer, "video")[0], "96 97 119");
}

#[test]
fn preferences_outlive_remote_answers_and_offers() {
    let (mut pc, mut other) = (peer(), other_peer());
    let audio = add(&mut pc, RtpCodecKind::Audio);
    let video = add(&mut pc, RtpCodecKind::Video);
    prefer(&mut pc, audio, &[stereo()]);
    prefer(&mut pc, video, &[vp8(96)]);

    for _ in 0..2 {
        let [offer, answer] = negotiate(&mut pc, &mut other);
        assert_eq!(section(&offer, "audio"), STEREO_SECTION);
        assert_eq!(section(&offer, "video")[0], "96");
        assert_eq!(section(&answer, "video")[0], "96");

        // The other side offers everything it has; the answer has only what is preferred.
        let [_, answer] = negotiate(&mut other, &mut pc);
        assert_eq!(section(&answer, "audio"), STEREO_SECTION);
        assert_eq!(section(&answer, "video")[0], "96");
    }

    // What the sender uses is what was negotiated, not the preference.
    let sender = pc.rtp_transceiver(audio).unwrap().sender().unwrap();
    let mut sender = pc.rtp_sender(sender).unwrap();
    let codecs = &sender.get_parameters().rtp_parameters.codecs;
    assert_eq!(codecs.len(), 1);
    assert_eq!(codecs[0].payload_type, 111);
}

#[test]
fn an_answer_has_the_offers_payload_types() {
    let (mut offerer, mut pc) = (other_peer(), peer());
    add(&mut offerer, RtpCodecKind::Audio);
    add(&mut offerer, RtpCodecKind::Video);
    let audio = add(&mut pc, RtpCodecKind::Audio);
    let video = add(&mut pc, RtpCodecKind::Video);
    prefer(&mut pc, audio, &[stereo()]);
    prefer(&mut pc, video, &[vp8(96), rtx(97, 96), h264(102)]);

    let [offer, answer] = negotiate(&mut offerer, &mut pc);
    assert_eq!(section(&offer, "video")[0], "126 127 120 121");
    assert_eq!(section(&answer, "video")[0], "120 121 126");
    assert_eq!(
        section(&answer, "audio"),
        [
            "109",
            "rtpmap:109 opus/48000/2",
            "fmtp:109 minptime=10;useinbandfec=1;sprop-stereo=1",
            "rtcp-fb:109 transport-cc",
        ]
    );
    // Both sides send with them.
    for (pc, id) in [(&mut offerer, video), (&mut pc, video)] {
        let sender = pc.rtp_transceiver(id).unwrap().sender().unwrap();
        let mut sender = pc.rtp_sender(sender).unwrap();
        let codecs = &sender.get_parameters().rtp_parameters.codecs;
        let vp8 = codecs
            .iter()
            .find(|c| c.rtp_codec.mime_type == MIME_TYPE_VP8)
            .unwrap();
        assert_eq!(vp8.payload_type, 120);
    }

    // And so do later offers from this side.
    let [offer, _] = negotiate(&mut pc, &mut offerer);
    assert_eq!(section(&offer, "video")[0], "120 121 126");
}

/// The payload types that the sender and the receiver of a transceiver use.
fn in_use(pc: &mut RTCPeerConnection, id: RTCRtpTransceiverId) -> [Vec<u8>; 2] {
    let payload_types =
        |codecs: &[RTCRtpCodecParameters]| codecs.iter().map(|c| c.payload_type).collect();
    let sender = pc.rtp_transceiver(id).unwrap().sender().unwrap();
    let receiver = pc.rtp_transceiver(id).unwrap().receiver().unwrap();
    [
        payload_types(
            &pc.rtp_sender(sender)
                .unwrap()
                .get_parameters()
                .rtp_parameters
                .codecs,
        ),
        payload_types(
            &pc.rtp_receiver(receiver)
                .unwrap()
                .get_parameters()
                .rtp_parameters
                .codecs,
        ),
    ]
}

#[test]
fn later_offers_have_the_preferences_an_answer_left_out() {
    let (mut pc, mut other) = (peer(), other_peer());
    let video = add(&mut pc, RtpCodecKind::Video);
    prefer(
        &mut pc,
        video,
        &[vp8(120), rtx(121, 120), h264(122), rtx(123, 122)],
    );
    let theirs = add(&mut other, RtpCodecKind::Video);
    prefer(&mut other, theirs, &[vp8(0)]);

    // The other side takes only VP8, without RTX.
    let [offer, answer] = negotiate(&mut pc, &mut other);
    assert_eq!(section(&offer, "video")[0], "120 121 122 123");
    assert_eq!(section(&answer, "video")[0], "120");
    assert_eq!(in_use(&mut pc, video), [vec![120], vec![120]]);

    // Every offer has all of it again, with the same payload types and the RTX flow.
    let [again, answer] = negotiate(&mut pc, &mut other);
    assert_eq!(section(&again, "video"), section(&offer, "video"));
    assert!(again.contains("a=ssrc-group:FID 2 "), "{again}");
    assert_eq!(section(&answer, "video")[0], "120");

    // Now the other side wants H.264 as well, which neither side had negotiated.
    prefer(&mut other, theirs, &[h264(0), rtx(0, 126), vp8(0)]);
    let [_, answer] = negotiate(&mut pc, &mut other);
    assert_eq!(section(&answer, "video")[0], "122 123 120");
    for (pc, id) in [(&mut pc, video), (&mut other, theirs)] {
        let expected = vec![122, 123, 120];
        assert_eq!(in_use(pc, id), [expected.clone(), expected]);
    }

    // And offers it with the payload types it now has.
    let [offer, answer] = negotiate(&mut other, &mut pc);
    assert_eq!(section(&offer, "video")[0], "122 123 120");
    assert_eq!(section(&answer, "video")[0], "120 122 123");
}

#[test]
fn codecs_that_were_not_negotiated_can_be_preferred_later() {
    // The other side offers H.264 only once VP8 is negotiated, with the payload type that this
    // side has it registered with, and VP8 with that of this side's H.264.
    let mut other = peer_with(&[], &[vp8(102), rtx(103, 102), h264(96), rtx(97, 96)]);
    let mut pc = peer();
    let theirs = add(&mut other, RtpCodecKind::Video);
    let video = add(&mut pc, RtpCodecKind::Video);
    prefer(&mut other, theirs, &[vp8(102)]);
    prefer(&mut pc, video, &[vp8(96)]);
    let [_, answer] = negotiate(&mut other, &mut pc);
    assert_eq!(section(&answer, "video")[0], "102");

    // H.264 cannot be offered as 102 anymore.
    prefer(&mut pc, video, &[h264(102), rtx(103, 102), vp8(96)]);
    let offer = pc.create_offer(None).unwrap().sdp;
    let lines = section(&offer, "video");
    assert_eq!(lines[0], "98 103 102");
    for line in [
        "rtpmap:98 H264/90000",
        "fmtp:103 apt=98",
        "rtpmap:102 VP8/90000",
    ] {
        assert!(lines.iter().any(|l| l == line), "no {line} in {lines:?}");
    }

    // An offer with it is answered with its payload types.
    prefer(&mut other, theirs, &[vp8(102), h264(96), rtx(97, 96)]);
    let [_, answer] = negotiate(&mut other, &mut pc);
    assert_eq!(section(&answer, "video")[0], "96 97 102");
    let expected = vec![96, 97, 102];
    assert_eq!(in_use(&mut pc, video), [expected.clone(), expected]);
    let [offer, _] = negotiate(&mut pc, &mut other);
    assert_eq!(section(&offer, "video")[0], "96 97 102");
}

#[test]
fn preferences_set_on_a_waiting_offer_apply_to_its_answer() {
    let (mut offerer, mut pc) = (other_peer(), peer());
    add(&mut offerer, RtpCodecKind::Video);
    let offer = offerer.create_offer(None).unwrap();
    offerer
        .set_local_description(Instant::now(), offer.clone())
        .unwrap();
    pc.set_remote_description(Instant::now(), offer).unwrap();
    // The transceiver the offer created, and a track that names its codec.
    let video = pc.get_transceivers().next().unwrap();
    prefer(&mut pc, video, &[vp8(0)]);
    let sender = pc.add_track(track(RtpCodecKind::Video)).unwrap();
    assert_eq!(RTCRtpTransceiverId::from(sender), video);

    let answer = finish(&mut offerer, &mut pc);
    assert_eq!(section(&answer.sdp, "video")[0], "120");
    let mut sender = pc.rtp_sender(sender).unwrap();
    let codecs = &sender.get_parameters().rtp_parameters.codecs;
    let payload_types: Vec<u8> = codecs.iter().map(|c| c.payload_type).collect();
    assert_eq!(payload_types, [120]);
}

#[test]
fn an_offer_without_a_preferred_codec_is_rejected() {
    let mut offerer = peer_with(&[], &[vp8(96)]);
    let mut pc = peer();
    add(&mut offerer, RtpCodecKind::Video);
    let video = add(&mut pc, RtpCodecKind::Video);
    prefer(&mut pc, video, &[h264(102), rtx(103, 102)]);
    let [_, answer] = negotiate(&mut offerer, &mut pc);
    assert!(answer.contains("m=video 0 "), "{answer}");
}

#[test]
fn an_offer_with_another_packetization_of_a_preferred_codec_is_rejected() {
    // Both sides can do packetization mode 0, but the application prefers only mode 1.
    let mut mode0 = h264(104);
    mode0.rtp_codec.sdp_fmtp_line =
        H264_FMTP.replace("packetization-mode=1", "packetization-mode=0");
    // Once it prefers mode 0 too, that is accepted.
    for (preferences, accepted) in [
        (vec![h264(102)], false),
        (vec![h264(102), mode0.clone()], true),
    ] {
        let mut offerer = peer_with(&[], std::slice::from_ref(&mode0));
        let mut pc = peer_with(&[], &[h264(102), mode0.clone()]);
        add(&mut offerer, RtpCodecKind::Video);
        let video = add(&mut pc, RtpCodecKind::Video);
        prefer(&mut pc, video, &preferences);
        let [_, answer] = negotiate(&mut offerer, &mut pc);
        assert_eq!(!answer.contains("m=video 0 "), accepted, "{answer}");
        if accepted {
            let section = section(&answer, "video");
            assert_eq!(section[0], "104");
            assert!(section[2].contains("packetization-mode=0"), "{section:?}");
        }
    }
}

#[test]
fn an_answer_has_a_higher_h264_level_only_if_both_sides_allow_it() {
    for (offered, expected) in [("0", "42e00d"), ("1", "42e01f")] {
        let mut low = h264(104);
        low.rtp_codec.sdp_fmtp_line = format!(
            "level-asymmetry-allowed={offered};packetization-mode=1;profile-level-id=42e00d"
        );
        let mut offerer = peer_with(&[], &[low]);
        let mut pc = peer();
        add(&mut offerer, RtpCodecKind::Video);
        let video = add(&mut pc, RtpCodecKind::Video);
        prefer(&mut pc, video, &[h264(102)]);
        let [_, answer] = negotiate(&mut offerer, &mut pc);
        let lines = section(&answer, "video");
        assert!(
            lines[2].ends_with(&format!("profile-level-id={expected}")),
            "{lines:?}"
        );
        // The preference itself stays as it is.
        let offer = pc.create_offer(None).unwrap().sdp;
        assert!(offer.contains(H264_FMTP), "{offer}");
    }
}

#[test]
fn preferences_need_a_supported_media_codec() {
    let mut pc = peer();
    let video = add(&mut pc, RtpCodecKind::Video);
    let mut transceiver = pc.rtp_transceiver(video).unwrap();
    assert_eq!(
        transceiver.set_codec_preferences(vec![rtx(97, 96)]),
        Err(Error::InvalidModificationError)
    );
    assert_eq!(
        transceiver.set_codec_preferences(vec![codec("video/unknown", "", &[], 99)]),
        Err(Error::ErrRTPTransceiverCodecUnsupported)
    );
    for payload_type in [64, 95, 128] {
        assert_eq!(
            transceiver.set_codec_preferences(vec![vp8(payload_type)]),
            Err(Error::InvalidModificationError)
        );
    }
    // The refused lists changed nothing.
    let sdp = pc.create_offer(None).unwrap().sdp;
    assert_eq!(section(&sdp, "video")[0], "96 97 102 103");

    for payload_type in [63, 96, 127] {
        prefer(&mut pc, video, &[vp8(payload_type)]);
        let sdp = pc.create_offer(None).unwrap().sdp;
        assert_eq!(section(&sdp, "video")[0], payload_type.to_string());
    }
}

#[test]
fn capabilities_are_the_media_engines_codecs() {
    let (mut pc, mut other) = (peer(), peer_with(&[opus(111)], &[vp8(96)]));
    let video = add(&mut pc, RtpCodecKind::Video);
    for negotiated in [false, true] {
        if negotiated {
            negotiate(&mut pc, &mut other);
        }
        let sender = pc.rtp_transceiver(video).unwrap().sender().unwrap();
        let receiver = pc.rtp_transceiver(video).unwrap().receiver().unwrap();
        for (kind, count) in [(RtpCodecKind::Audio, 1), (RtpCodecKind::Video, 4)] {
            let sender = pc.rtp_sender(sender).unwrap();
            assert_eq!(sender.get_capabilities(kind).unwrap().codecs.len(), count);
            let receiver = pc.rtp_receiver(receiver).unwrap();
            assert_eq!(receiver.get_capabilities(kind).unwrap().codecs.len(), count);
        }
    }
}

#[test]
fn without_preferences_a_tracks_codec_keeps_its_rtx() {
    let (mut pc, mut other) = (peer(), other_peer());
    let mut encoding = track(RtpCodecKind::Video).codings()[0].clone();
    encoding.codec = Some(vp8(96).rtp_codec);
    pc.add_transceiver_from_kind(
        RtpCodecKind::Video,
        Some(
            RTCRtpTransceiverInit::default()
                .with_direction(RTCRtpTransceiverDirection::Sendrecv)
                .with_send_encodings(vec![encoding]),
        ),
    )
    .unwrap();
    let [offer, answer] = negotiate(&mut pc, &mut other);
    assert_eq!(section(&offer, "video")[0], "96 97");
    assert_eq!(section(&answer, "video")[0], "96 97");
}
