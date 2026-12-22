//! Applies the codec preferences an application set to the codecs available to a media section.

use crate::rtp_transceiver::rtp_sender::rtp_codec::{
    CodecMatch, codec_parameters_fuzzy_search, find_rtx_payload_type, is_repair_codec,
    parse_rtx_apt, rtcp_feedback_intersection,
};
use crate::rtp_transceiver::rtp_sender::{RTCRtpCodec, RTCRtpCodecParameters};
use crate::rtp_transceiver::{PayloadType, fmtp};
use shared::error::{Error, Result};

/// How closely a preference has to match an available codec, tried in this order.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Closeness {
    /// Same format and parameters that do not contradict.
    Exact,
    /// Same format, not counting parameters that only declare what a receiver can do.
    Format,
    /// Same MIME type. Not for what a remote side offered: another format of the same MIME type
    /// is one the preferences exclude.
    MimeType,
}

/// The preferences an application gives as they are kept: each with a payload type of its own, and
/// with only the RTCP feedback that `registered` has too.
///
/// A preference without a payload type (0) gets the registered one, or a free one if another
/// preference has that. `reserved` are payload types not to pick as free. RTX and RED follow the
/// codecs they name by payload type, and an RTX codec whose primary codec is not preferred is left
/// out, as are duplicates. Two codecs given the same payload type are an error.
pub(crate) fn resolve(
    preferences: &[RTCRtpCodecParameters],
    registered: &[RTCRtpCodecParameters],
    reserved: &[PayloadType],
) -> Result<Vec<RTCRtpCodecParameters>> {
    let mut codecs: Vec<RTCRtpCodecParameters> = vec![];
    for preference in preferences {
        if codecs.contains(preference) {
            continue;
        }
        if preference.payload_type != 0
            && codecs
                .iter()
                .any(|codec| codec.payload_type == preference.payload_type)
        {
            return Err(Error::InvalidModificationError);
        }
        codecs.push(preference.clone());
    }

    let matches = find_matches(
        &codecs,
        registered,
        &[Closeness::Exact, Closeness::Format, Closeness::MimeType],
        false,
    );
    // The payload types RTX and RED name the codecs by.
    let names: Vec<Option<PayloadType>> = codecs
        .iter()
        .zip(&matches)
        .map(|(codec, found)| {
            let j = (*found)?;
            Some(match codec.payload_type {
                0 => registered[j].payload_type,
                payload_type => payload_type,
            })
        })
        .collect();

    let mut payload_types: Vec<Option<PayloadType>> = codecs
        .iter()
        .map(|codec| Some(codec.payload_type).filter(|payload_type| *payload_type != 0))
        .collect();
    for i in 0..codecs.len() {
        if payload_types[i].is_some() {
            continue;
        }
        let registered_payload_type = if is_rtx(&codecs[i]) {
            parse_rtx_apt(&codecs[i].rtp_codec.sdp_fmtp_line)
                .and_then(|apt| named(&names, i, apt))
                .and_then(|primary| matches[primary])
                .and_then(|j| find_rtx_payload_type(registered[j].payload_type, registered))
        } else {
            matches[i].map(|j| registered[j].payload_type)
        };
        payload_types[i] = registered_payload_type.and_then(|payload_type| {
            if payload_types.contains(&Some(payload_type)) {
                free_payload_type(|p| reserved.contains(&p) || payload_types.contains(&Some(p)))
            } else {
                Some(payload_type)
            }
        });
    }

    for (codec, found) in codecs.iter_mut().zip(&matches) {
        if let Some(j) = *found {
            codec.rtp_codec.rtcp_feedback = rtcp_feedback_intersection(
                &codec.rtp_codec.rtcp_feedback,
                &registered[j].rtp_codec.rtcp_feedback,
            );
        }
    }
    Ok(renumber(codecs, &names, &payload_types))
}

/// The resolved `preferences`, all of them, for an offer: with the payload types that the codecs
/// already have, which must not change within a session (RFC 3264 section 8.3.2). Those come from
/// `section`, the remote side's codecs of the same media section, or else from `negotiated`, the
/// ones of other sections of this kind.
///
/// Any other codec has the preference's payload type, or a free one if a negotiated codec or one
/// of another kind (`other_kinds`) has that: bundled sections share the payload types. `reserved`
/// are payload types not to pick as free.
pub(crate) fn offer(
    preferences: &[RTCRtpCodecParameters],
    section: &[RTCRtpCodecParameters],
    negotiated: &[RTCRtpCodecParameters],
    other_kinds: &[PayloadType],
    reserved: &[PayloadType],
) -> Vec<RTCRtpCodecParameters> {
    let mut payload_types: Vec<Option<PayloadType>> = vec![None; preferences.len()];
    let assign = |payload_types: &mut Vec<Option<PayloadType>>, i: usize, payload_type| {
        if payload_types[i].is_none() && !payload_types.contains(&Some(payload_type)) {
            payload_types[i] = Some(payload_type);
        }
    };
    for known in [section, negotiated] {
        let matches = find_matches(
            preferences,
            known,
            &[Closeness::Exact, Closeness::Format],
            true,
        );
        for (i, j) in matches.iter().enumerate() {
            if let Some(j) = *j {
                assign(&mut payload_types, i, known[j].payload_type);
            }
        }
    }

    // The payload types RTX and RED name the codecs by.
    let names: Vec<Option<PayloadType>> = preferences
        .iter()
        .map(|codec| (!is_rtx(codec)).then_some(codec.payload_type))
        .collect();
    for (i, preference) in preferences.iter().enumerate() {
        let known_rtx = parse_rtx_apt(&preference.rtp_codec.sdp_fmtp_line)
            .filter(|_| is_rtx(preference))
            .and_then(|apt| named(&names, i, apt))
            .and_then(|primary| payload_types[primary])
            .and_then(|primary| {
                find_rtx_payload_type(primary, section)
                    .or_else(|| find_rtx_payload_type(primary, negotiated))
            });
        if let Some(payload_type) = known_rtx {
            assign(&mut payload_types, i, payload_type);
        }
    }

    let is_used = |payload_types: &[Option<PayloadType>], payload_type| {
        payload_types.contains(&Some(payload_type))
            || other_kinds.contains(&payload_type)
            || section
                .iter()
                .chain(negotiated)
                .any(|codec| codec.payload_type == payload_type)
    };
    for (i, preference) in preferences.iter().enumerate() {
        if payload_types[i].is_some() {
            continue;
        }
        payload_types[i] = if is_used(&payload_types, preference.payload_type) {
            free_payload_type(|p| {
                is_used(&payload_types, p)
                    || reserved.contains(&p)
                    || preferences.iter().any(|codec| codec.payload_type == p)
            })
        } else {
            Some(preference.payload_type)
        };
    }

    renumber(preferences.to_vec(), &names, &payload_types)
}

/// The codecs of a remote description that `registered` has too, with only the RTCP feedback both
/// have, and RTX codecs only with their primary codec.
pub(crate) fn supported(
    remote_codecs: &[RTCRtpCodecParameters],
    registered: &[RTCRtpCodecParameters],
) -> Vec<RTCRtpCodecParameters> {
    let mut codecs = remote_codecs.to_vec();
    codecs.retain_mut(|codec| {
        if is_rtx(codec) {
            return registered.iter().any(is_rtx);
        }
        let (local, match_type) = codec_parameters_fuzzy_search(&codec.rtp_codec, registered);
        codec.rtp_codec.rtcp_feedback = rtcp_feedback_intersection(
            &codec.rtp_codec.rtcp_feedback,
            &local.rtp_codec.rtcp_feedback,
        );
        match_type != CodecMatch::None
    });
    let primaries: Vec<PayloadType> = codecs
        .iter()
        .filter(|codec| !is_rtx(codec))
        .map(|codec| codec.payload_type)
        .collect();
    codecs.retain(|codec| {
        !is_rtx(codec)
            || parse_rtx_apt(&codec.rtp_codec.sdp_fmtp_line)
                .is_some_and(|apt| primaries.contains(&apt))
    });
    codecs
}

/// The `preferences` that `offered` codecs match, for an answer: in the order and with the format
/// parameters the preferences have, with the offer's payload types and the RTCP feedback both
/// have. Nothing is added to them: an application that leaves RTX, RED or FEC out does not get it.
/// An RTX codec whose primary codec is not in the result is left out, and without any media codec
/// the result is empty.
pub(crate) fn answer(
    preferences: &[RTCRtpCodecParameters],
    offered: &[RTCRtpCodecParameters],
) -> Vec<RTCRtpCodecParameters> {
    let matches = find_matches(
        preferences,
        offered,
        &[Closeness::Exact, Closeness::Format],
        true,
    );

    let mut codecs: Vec<RTCRtpCodecParameters> = vec![];
    for (preference, found) in preferences.iter().zip(&matches) {
        if is_rtx(preference) {
            let primary = parse_rtx_apt(&preference.rtp_codec.sdp_fmtp_line).and_then(|apt| {
                preferences
                    .iter()
                    .position(|codec| codec.payload_type == apt)
                    .and_then(|primary| matches[primary])
            });
            // Several can be preferred for one primary codec, but each of the offer's is taken once.
            let rtx = primary.and_then(|j| {
                offered.iter().find(|codec| {
                    is_rtx(codec)
                        && parse_rtx_apt(&codec.rtp_codec.sdp_fmtp_line)
                            == Some(offered[j].payload_type)
                        && !codecs.contains(*codec)
                })
            });
            codecs.extend(rtx.cloned());
            continue;
        }

        let Some(offered) = found.map(|j| &offered[j]) else {
            continue;
        };
        let mut codec = preference.clone();
        codec.payload_type = offered.payload_type;
        codec.rtp_codec.rtcp_feedback = rtcp_feedback_intersection(
            &preference.rtp_codec.rtcp_feedback,
            &offered.rtp_codec.rtcp_feedback,
        );
        // RED's parameters are payload types.
        if subtype(preference) == "red" {
            codec
                .rtp_codec
                .sdp_fmtp_line
                .clone_from(&offered.rtp_codec.sdp_fmtp_line);
        }
        codecs.push(codec);
    }

    if codecs.iter().all(|codec| is_repair_codec(&codec.rtp_codec)) {
        codecs.clear();
    }
    codecs
}

/// The index of the codec in `available` that each preference matches, the closest first. RTX
/// codecs match none: they go with their primary codec. If `once`, one codec is matched by only
/// one preference.
fn find_matches(
    preferences: &[RTCRtpCodecParameters],
    available: &[RTCRtpCodecParameters],
    closenesses: &[Closeness],
    once: bool,
) -> Vec<Option<usize>> {
    let mut matches: Vec<Option<usize>> = vec![None; preferences.len()];
    for closeness in closenesses {
        for i in 0..preferences.len() {
            if matches[i].is_some() || is_rtx(&preferences[i]) {
                continue;
            }
            matches[i] = available.iter().enumerate().position(|(j, codec)| {
                !(once && matches.contains(&Some(j)))
                    && !is_rtx(codec)
                    && is_match(&preferences[i], codec, *closeness)
            });
        }
    }
    matches
}

/// The codec that the RTX or RED codec at `i` names by payload type: if several have that name, the
/// one it follows.
fn named(names: &[Option<PayloadType>], i: usize, name: PayloadType) -> Option<usize> {
    let is_named = |j: &usize| names[*j] == Some(name);
    (0..i)
        .rev()
        .find(is_named)
        .or_else(|| (i + 1..names.len()).find(is_named))
}

/// Gives the codecs their payload types, also where RTX and RED refer to them by `names`. Those
/// without one are left out, and RTX codecs without their primary codec.
fn renumber(
    codecs: Vec<RTCRtpCodecParameters>,
    names: &[Option<PayloadType>],
    payload_types: &[Option<PayloadType>],
) -> Vec<RTCRtpCodecParameters> {
    let mut renumbered = vec![];
    for (i, mut codec) in codecs.into_iter().enumerate() {
        let Some(payload_type) = payload_types[i] else {
            continue;
        };
        codec.payload_type = payload_type;
        let referred = |name| named(names, i, name).and_then(|j| payload_types[j]);
        let fmtp = &mut codec.rtp_codec.sdp_fmtp_line;
        match subtype_of(&codec.rtp_codec.mime_type).as_str() {
            "rtx" => {
                let Some(primary) = parse_rtx_apt(fmtp).and_then(referred) else {
                    continue;
                };
                *fmtp = fmtp
                    .split(';')
                    .map(|parameter| match parameter.split_once('=') {
                        Some((key, _)) if key.trim().eq_ignore_ascii_case("apt") => {
                            format!("apt={primary}")
                        }
                        _ => parameter.to_owned(),
                    })
                    .collect::<Vec<_>>()
                    .join(";");
            }
            "red" => {
                *fmtp = fmtp
                    .split('/')
                    .map(|name| match name.trim().parse().ok().and_then(referred) {
                        Some(payload_type) => payload_type.to_string(),
                        None => name.to_owned(),
                    })
                    .collect::<Vec<_>>()
                    .join("/");
            }
            _ => {}
        }
        renumbered.push(codec);
    }
    renumbered
}

/// A payload type that is not used: a dynamic one, or else one that is not statically assigned nor
/// taken for RTCP by multiplexing (RFC 5761 section 4).
fn free_payload_type(is_used: impl Fn(PayloadType) -> bool) -> Option<PayloadType> {
    (96..=127).chain(35..=63).find(|p| !is_used(*p))
}

fn is_match(
    preference: &RTCRtpCodecParameters,
    available: &RTCRtpCodecParameters,
    closeness: Closeness,
) -> bool {
    let (preference, available) = (&preference.rtp_codec, &available.rtp_codec);
    match closeness {
        Closeness::Exact => {
            let preferred = fmtp::parse(&preference.mime_type, &preference.sdp_fmtp_line);
            let available_fmtp = fmtp::parse(&available.mime_type, &available.sdp_fmtp_line);
            is_same_format(preference, available) && preferred.match_fmtp(&*available_fmtp)
        }
        Closeness::Format => is_same_format(preference, available),
        Closeness::MimeType => preference
            .mime_type
            .eq_ignore_ascii_case(&available.mime_type),
    }
}

/// Whether two codecs are the same media format: the parameters that identify its configuration,
/// which an answer has to keep or else leave the format out, are equal or inferred to be. Others,
/// such as the level of H.264 or Opus' `sprop-stereo`, may differ.
pub(crate) fn is_same_format(a: &RTCRtpCodec, b: &RTCRtpCodec) -> bool {
    if !a.mime_type.eq_ignore_ascii_case(&b.mime_type)
        || (a.clock_rate != b.clock_rate && a.clock_rate != 0 && b.clock_rate != 0)
        || (a.channels != b.channels && a.channels != 0 && b.channels != 0)
    {
        return false;
    }
    // The parameters and the values inferred without them.
    let parameters: &[(&str, &str)] = match a.mime_type.to_lowercase().as_str() {
        // RFC 6184 sections 8.1 and 8.2.2
        "video/h264" => &[("packetization-mode", "0"), ("profile-level-id", "42000a")],
        // RFC 7798 sections 7.1 and 7.2.2
        "video/h265" => &[
            ("profile-space", "0"),
            ("profile-id", "1"),
            ("tier-flag", "0"),
            ("tx-mode", "SRST"),
        ],
        // RFC 9628 section 6
        "video/vp9" => &[("profile-id", "0")],
        // AV1 RTP payload format section 7.2
        "video/av1" => &[("profile", "0")],
        _ => return true,
    };
    let a = fmtp::parse(&a.mime_type, &a.sdp_fmtp_line);
    let b = fmtp::parse(&b.mime_type, &b.sdp_fmtp_line);
    parameters.iter().all(|(key, inferred)| {
        let a = a.parameter(key).map_or(*inferred, |value| value.trim());
        let b = b.parameter(key).map_or(*inferred, |value| value.trim());
        a.eq_ignore_ascii_case(b)
            || (*key == "profile-level-id"
                && h264_profile(a).is_some_and(|profile| h264_profile(b) == Some(profile)))
    })
}

/// The profile of a `profile-level-id`, the same for each combination of profile_idc and
/// profile-iop that represents the same one (RFC 6184 table 5).
fn h264_profile(profile_level_id: &str) -> Option<(u8, u8)> {
    let bytes = hex::decode(profile_level_id).ok()?;
    let [idc, iop, _level] = bytes[..] else {
        return None;
    };
    Some(match (idc, iop) {
        // Constrained Baseline
        (0x42, iop) if iop & 0x4f == 0x40 => (0x42, 0x40),
        (0x4d, iop) if iop & 0x8f == 0x80 => (0x42, 0x40),
        (0x58, iop) if iop & 0xcf == 0xc0 => (0x42, 0x40),
        // Baseline
        (0x42, iop) if iop & 0x4f == 0 => (0x42, 0),
        (0x58, iop) if iop & 0xcf == 0x80 => (0x42, 0),
        // Main and Extended
        (0x4d, iop) if iop & 0xaf == 0 => (0x4d, 0),
        (0x58, iop) if iop & 0xcf == 0 => (0x58, 0),
        other => other,
    })
}

fn subtype(codec: &RTCRtpCodecParameters) -> String {
    subtype_of(&codec.rtp_codec.mime_type)
}

fn subtype_of(mime_type: &str) -> String {
    let mime_type = mime_type.to_lowercase();
    mime_type
        .split_once('/')
        .map_or(mime_type.clone(), |(_, subtype)| subtype.to_owned())
}

pub(crate) fn is_rtx(codec: &RTCRtpCodecParameters) -> bool {
    subtype(codec) == "rtx"
}

#[cfg(test)]
mod codec_preferences_test {
    use super::*;
    use crate::rtp_transceiver::rtp_sender::RTCPFeedback;

    fn codec(mime_type: &str, payload_type: u8, fmtp: &str, fb: &[&str]) -> RTCRtpCodecParameters {
        RTCRtpCodecParameters {
            rtp_codec: RTCRtpCodec {
                mime_type: mime_type.to_owned(),
                clock_rate: 90000,
                channels: 0,
                sdp_fmtp_line: fmtp.to_owned(),
                rtcp_feedback: fb
                    .iter()
                    .map(|typ| RTCPFeedback {
                        typ: (*typ).to_owned(),
                        parameter: String::new(),
                    })
                    .collect(),
            },
            payload_type,
        }
    }

    fn summary(codecs: &[RTCRtpCodecParameters]) -> Vec<(&str, u8, &str)> {
        codecs
            .iter()
            .map(|c| {
                let codec = &c.rtp_codec;
                (
                    codec.mime_type.as_str(),
                    c.payload_type,
                    codec.sdp_fmtp_line.as_str(),
                )
            })
            .collect()
    }

    fn registered() -> Vec<RTCRtpCodecParameters> {
        vec![
            codec("video/VP8", 96, "", &["nack", "transport-cc"]),
            codec("video/rtx", 97, "apt=96", &[]),
            codec("video/VP9", 98, "profile-id=0", &["nack"]),
            codec("video/rtx", 99, "apt=98", &[]),
            codec("video/flexfec-03", 118, "repair-window=10000000", &[]),
        ]
    }

    #[test]
    fn an_offer_has_the_preferences_as_given() {
        let preferences = [
            codec("video/VP9", 0, "profile-id=0;x-custom=1", &[]),
            codec("video/VP8", 100, "", &["transport-cc", "ccm"]),
            codec("video/rtx", 101, "apt=100;rtx-time=3000", &[]),
        ];
        let codecs = resolve(&preferences, &registered(), &[]).unwrap();
        assert_eq!(
            summary(&codecs),
            [
                ("video/VP9", 98, "profile-id=0;x-custom=1"),
                ("video/VP8", 100, ""),
                ("video/rtx", 101, "apt=100;rtx-time=3000"),
            ]
        );
        assert!(codecs[0].rtp_codec.rtcp_feedback.is_empty());
        let feedback = &codecs[1].rtp_codec.rtcp_feedback;
        assert_eq!(feedback.len(), 1, "only what the media engine has");
        assert_eq!(feedback[0].typ, "transport-cc");
    }

    #[test]
    fn rtx_without_its_primary_is_left_out() {
        let preferences = [
            codec("video/VP8", 96, "", &[]),
            codec("video/rtx", 99, "apt=98", &[]),
        ];
        let expected = [("video/VP8", 96, "")];
        let codecs = resolve(&preferences, &registered(), &[]).unwrap();
        assert_eq!(summary(&codecs), expected);
        assert_eq!(summary(&answer(&preferences, &registered())), expected);
    }

    #[test]
    fn an_answer_has_the_offers_payload_types_and_only_its_codecs() {
        let offered = [
            codec("video/VP8", 120, "", &["nack"]),
            codec("video/rtx", 121, "apt=120", &[]),
        ];
        let preferences = [
            codec("video/VP9", 98, "profile-id=0", &[]),
            codec("video/rtx", 99, "apt=98", &[]),
            codec("video/VP8", 96, "x-custom=1", &["nack"]),
            codec("video/rtx", 97, "apt=96", &[]),
            codec("video/flexfec-03", 118, "repair-window=10000000", &[]),
        ];
        assert_eq!(
            summary(&answer(&preferences, &offered)),
            [
                ("video/VP8", 120, "x-custom=1"),
                ("video/rtx", 121, "apt=120"),
            ]
        );
    }

    #[test]
    fn an_answer_takes_each_offered_rtx_once() {
        let preferences = [
            codec("video/VP8", 96, "", &[]),
            codec("video/rtx", 97, "apt=96", &[]),
            codec("video/rtx", 119, "apt=96;rtx-time=200", &[]),
        ];
        let mut offered = vec![
            codec("video/VP8", 120, "", &[]),
            codec("video/rtx", 121, "apt=120", &[]),
        ];
        let expected = [("video/VP8", 120, ""), ("video/rtx", 121, "apt=120")];
        assert_eq!(summary(&answer(&preferences, &offered)), expected);
        // With two in the offer, both are.
        offered.push(codec("video/rtx", 122, "apt=120", &[]));
        assert_eq!(
            summary(&answer(&preferences, &offered)),
            [expected[0], expected[1], ("video/rtx", 122, "apt=120")]
        );
    }

    #[test]
    fn an_answer_does_not_claim_a_profile_that_was_not_offered() {
        let baseline = "packetization-mode=1;profile-level-id=42e01f";
        let high = "packetization-mode=1;profile-level-id=640032";
        let preferences = [
            codec("video/H264", 102, high, &[]),
            codec("video/VP8", 96, "", &[]),
        ];
        let offered = [
            codec("video/H264", 125, baseline, &[]),
            codec("video/VP8", 120, "", &[]),
        ];
        assert_eq!(
            summary(&answer(&preferences, &offered)),
            [("video/VP8", 120, "")]
        );
        // Nor if there is nothing else in common: the section is then rejected.
        assert!(answer(&preferences[..1], &offered).is_empty());
    }

    #[test]
    fn formats_are_the_same_if_what_identifies_them_is() {
        let same = |mime_type, a, b| {
            let (a, b) = (codec(mime_type, 1, a, &[]), codec(mime_type, 2, b, &[]));
            assert_eq!(
                is_same_format(&a.rtp_codec, &b.rtp_codec),
                is_same_format(&b.rtp_codec, &a.rtp_codec)
            );
            is_same_format(&a.rtp_codec, &b.rtp_codec)
        };
        let h264 = |a, b| same("video/H264", a, b);
        assert!(h264(
            "profile-level-id=42e01f",
            "profile-level-id=42e034;packetization-mode=0"
        ));
        assert!(!h264(
            "profile-level-id=42e01f;packetization-mode=1",
            "profile-level-id=42e01f"
        ));
        // Constrained Baseline, as each of the profiles it is a subset of.
        assert!(h264("profile-level-id=42e01f", "profile-level-id=42c01f"));
        assert!(h264("profile-level-id=42e01f", "profile-level-id=4D801F"));
        assert!(h264("profile-level-id=42e01f", "profile-level-id=58c01f"));
        assert!(!h264("profile-level-id=42e01f", "profile-level-id=42001f"));
        assert!(!h264("profile-level-id=4d001f", "profile-level-id=64001f"));
        // Without one it is Baseline.
        assert!(h264("", "profile-level-id=42001f"));
        assert!(!h264("", "profile-level-id=42e01f"));

        assert!(same("video/VP9", "", "profile-id=0"));
        assert!(!same("video/VP9", "", "profile-id=2"));
        assert!(same("video/AV1", "", "profile=0;level-idx=8"));
        assert!(!same("video/AV1", "profile=1", "level-idx=5"));
        assert!(same(
            "video/H265",
            "level-id=93",
            "profile-id=1;level-id=120"
        ));
        assert!(!same("video/H265", "", "tier-flag=1"));
        assert!(same("audio/opus", "sprop-stereo=1", "minptime=20"));

        let events = |clock_rate| RTCRtpCodec {
            clock_rate,
            ..codec("audio/telephone-event", 1, "0-16", &[]).rtp_codec
        };
        assert!(!is_same_format(&events(8000), &events(48000)));
    }

    #[test]
    fn differing_options_do_not_exclude_a_codec() {
        let preferences = [
            codec("audio/opus", 111, "minptime=20;sprop-stereo=1", &[]),
            codec("audio/red", 63, "111/111", &[]),
        ];
        let offered = [
            codec("audio/opus", 109, "minptime=10", &[]),
            codec("audio/red", 64, "109/109", &[]),
        ];
        assert_eq!(
            summary(&answer(&preferences, &offered)),
            [
                ("audio/opus", 109, "minptime=20;sprop-stereo=1"),
                ("audio/red", 64, "109/109"),
            ]
        );
    }

    #[test]
    fn each_preference_has_its_own_payload_type() {
        let numbered = |preferences: &[RTCRtpCodecParameters]| {
            let reserved: Vec<_> = registered().iter().map(|c| c.payload_type).collect();
            let codecs = resolve(preferences, &registered(), &reserved)?;
            Ok::<_, Error>(
                codecs
                    .into_iter()
                    .map(|c| (c.payload_type, c.rtp_codec.sdp_fmtp_line))
                    .collect::<Vec<_>>(),
            )
        };
        let expected = |codecs: &[(u8, &str)]| {
            Ok(codecs
                .iter()
                .map(|(payload_type, fmtp)| (*payload_type, (*fmtp).to_owned()))
                .collect())
        };

        // VP9 is registered as 98 and its RTX as 99, which VP8 and its RTX have here. The RTX
        // codecs, both of "98", go with the codecs they follow.
        let (vp8, vp9) = (
            |payload_type| codec("video/VP8", payload_type, "", &[]),
            |payload_type| codec("video/VP9", payload_type, "profile-id=0", &[]),
        );
        let rtx = |payload_type, fmtp| codec("video/rtx", payload_type, fmtp, &[]);
        assert_eq!(
            numbered(&[
                vp8(98),
                rtx(99, "apt=98"),
                vp9(0),
                rtx(0, "rtx-time=200;apt=98")
            ]),
            expected(&[
                (98, ""),
                (99, "apt=98"),
                (100, "profile-id=0"),
                (101, "rtx-time=200;apt=100"),
            ])
        );
        // Whichever comes first, the one with a payload type keeps it.
        assert_eq!(
            numbered(&[vp9(0), vp8(98)]),
            expected(&[(100, "profile-id=0"), (98, "")])
        );
        // The same codec twice is one, but one payload type cannot be two codecs.
        assert_eq!(numbered(&[vp8(96), vp8(96)]), expected(&[(96, "")]));
        for conflict in [vp9(98), rtx(98, "apt=98")] {
            assert_eq!(
                numbered(&[vp8(98), conflict]),
                Err(Error::InvalidModificationError)
            );
        }
    }

    #[test]
    fn an_offer_keeps_negotiated_payload_types_and_has_every_preference() {
        let preferences = [
            codec("video/VP8", 96, "x-custom=1", &["nack"]),
            codec("video/rtx", 97, "apt=96", &[]),
            codec("video/VP9", 98, "profile-id=0", &[]),
            codec("video/rtx", 99, "apt=98", &[]),
            codec("video/flexfec-03", 118, "repair-window=10000000", &[]),
        ];
        let offer = |section: &[_], negotiated: &[_], other_kinds: &[_]| {
            offer(&preferences, section, negotiated, other_kinds, &[100])
                .into_iter()
                .map(|c| (c.payload_type, c.rtp_codec.sdp_fmtp_line))
                .collect::<Vec<_>>()
        };
        let expected = |payload_types: [u8; 5]| {
            let [vp8, vp8_rtx, vp9, vp9_rtx, fec] = payload_types;
            vec![
                (vp8, "x-custom=1".to_owned()),
                (vp8_rtx, format!("apt={vp8}")),
                (vp9, "profile-id=0".to_owned()),
                (vp9_rtx, format!("apt={vp9}")),
                (fec, "repair-window=10000000".to_owned()),
            ]
        };

        // Nothing negotiated: as preferred.
        assert_eq!(offer(&[], &[], &[111]), expected([96, 97, 98, 99, 118]));
        // The remote side took VP8 without RTX. The others are still offered.
        let vp8 = codec("video/VP8", 96, "", &[]);
        let section = std::slice::from_ref(&vp8);
        assert_eq!(offer(section, &[], &[]), expected([96, 97, 98, 99, 118]));
        // It numbers VP8 as VP9 is preferred, and its RTX as VP9's.
        let section = [
            codec("video/VP8", 98, "", &[]),
            codec("video/rtx", 99, "apt=98", &[]),
        ];
        assert_eq!(offer(&section, &[], &[]), expected([98, 99, 101, 102, 118]));
        // VP9 has a payload type from another section, and an audio codec has that of FlexFEC.
        let negotiated = [
            codec("video/VP8", 120, "", &[]),
            codec("video/VP9", 122, "", &[]),
            codec("video/rtx", 123, "apt=122", &[]),
        ];
        assert_eq!(
            offer(&section, &negotiated, &[118]),
            expected([98, 99, 122, 123, 101])
        );
    }

    #[test]
    fn remote_codecs_are_supported_with_their_primary() {
        let remote = [
            codec("video/VP8", 120, "", &["nack", "goog-remb"]),
            codec("video/rtx", 121, "apt=120", &[]),
            codec("video/unknown", 122, "", &[]),
            codec("video/rtx", 123, "apt=122", &[]),
        ];
        let codecs = supported(&remote, &registered());
        assert_eq!(
            summary(&codecs),
            [("video/VP8", 120, ""), ("video/rtx", 121, "apt=120")]
        );
        assert_eq!(codecs[0].rtp_codec.rtcp_feedback.len(), 1);
    }

    #[test]
    fn red_follows_the_codec_it_names() {
        let registered = [
            codec("audio/opus", 111, "", &[]),
            codec("audio/red", 63, "111/111", &[]),
        ];
        let preferences = [
            codec("audio/red", 111, "111/111", &[]),
            codec("audio/opus", 0, "", &[]),
        ];
        let codecs = resolve(&preferences, &registered, &[111, 63]).unwrap();
        assert_eq!(
            summary(&codecs),
            [("audio/red", 111, "96/96"), ("audio/opus", 96, "")]
        );
    }

    #[test]
    fn repair_codecs_alone_are_nothing() {
        let preferences = [codec(
            "video/flexfec-03",
            118,
            "repair-window=10000000",
            &[],
        )];
        assert!(answer(&preferences, &registered()).is_empty());
    }
}
