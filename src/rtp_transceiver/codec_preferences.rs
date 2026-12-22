//! Applies the codec preferences an application set to the codecs available to a media section.

use crate::rtp_transceiver::rtp_sender::RTCRtpCodecParameters;
use crate::rtp_transceiver::rtp_sender::rtp_codec::{
    is_repair_codec, parse_rtx_apt, rtcp_feedback_intersection,
};
use crate::rtp_transceiver::{PayloadType, fmtp};

/// Which payload types the result has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PayloadTypes {
    /// The preferences', or the available codec's where a preference leaves it 0. For an offer
    /// before the payload types of the codec kind are negotiated.
    Preferred,
    /// The available codecs', which the remote side gave them. A preference that nothing available
    /// matches is left out.
    Available,
}

/// How closely a preference has to match an available codec, tried in this order.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Closeness {
    /// Same format and parameters that do not contradict.
    Exact,
    /// Same format, not counting parameters that only declare what a receiver can do.
    Format,
    /// Same MIME type. Only if nothing matches better, as when negotiating without preferences.
    MimeType,
}

/// The `preferences` that `available` codecs match, in the order and with the format parameters
/// the preferences have, and with the RTCP feedback both have. Nothing is added to them: an
/// application that leaves RTX, RED or FEC out does not get it. An RTX codec whose primary codec
/// is not in the result is left out, and without any media codec the result is empty.
pub(crate) fn apply(
    preferences: &[RTCRtpCodecParameters],
    available: &[RTCRtpCodecParameters],
    payload_types: PayloadTypes,
) -> Vec<RTCRtpCodecParameters> {
    let mut matches: Vec<Option<(usize, Closeness)>> = vec![None; preferences.len()];
    for closeness in [Closeness::Exact, Closeness::Format, Closeness::MimeType] {
        let has_media = preferences
            .iter()
            .zip(&matches)
            .any(|(codec, found)| found.is_some() && !is_repair_codec(&codec.rtp_codec));
        if closeness == Closeness::MimeType && has_media && payload_types == PayloadTypes::Available
        {
            break;
        }
        for i in 0..preferences.len() {
            if matches[i].is_some() || is_rtx(&preferences[i]) {
                continue;
            }
            let found = available.iter().enumerate().position(|(j, codec)| {
                // One payload type stands for one codec.
                let taken = payload_types == PayloadTypes::Available
                    && matches.iter().flatten().any(|(taken, _)| *taken == j);
                !taken && !is_rtx(codec) && is_match(&preferences[i], codec, closeness)
            });
            matches[i] = found.map(|j| (j, closeness));
        }
    }

    // The payload type an RTX preference names its primary codec by.
    let preferred_payload_type =
        |i: usize, available_index: usize| match preferences[i].payload_type {
            0 => available[available_index].payload_type,
            payload_type => payload_type,
        };
    let primary = |apt: PayloadType| {
        matches.iter().enumerate().find_map(|(i, found)| {
            let (j, _) = (*found)?;
            (preferred_payload_type(i, j) == apt).then_some(j)
        })
    };

    let mut codecs = vec![];
    for (i, preference) in preferences.iter().enumerate() {
        if is_rtx(preference) {
            let Some(primary) =
                parse_rtx_apt(&preference.rtp_codec.sdp_fmtp_line).and_then(primary)
            else {
                continue;
            };
            let available_rtx = available.iter().find(|codec| {
                is_rtx(codec)
                    && parse_rtx_apt(&codec.rtp_codec.sdp_fmtp_line)
                        == Some(available[primary].payload_type)
            });
            match (payload_types, available_rtx) {
                (PayloadTypes::Available, Some(rtx)) => codecs.push(rtx.clone()),
                (PayloadTypes::Available, None) => {}
                (PayloadTypes::Preferred, rtx) => {
                    let mut codec = preference.clone();
                    if codec.payload_type == 0 {
                        let Some(rtx) = rtx else { continue };
                        codec.payload_type = rtx.payload_type;
                    }
                    codecs.push(codec);
                }
            }
            continue;
        }

        let Some((j, closeness)) = matches[i] else {
            continue;
        };
        let mut codec = preference.clone();
        codec.rtp_codec.rtcp_feedback = rtcp_feedback_intersection(
            &preference.rtp_codec.rtcp_feedback,
            &available[j].rtp_codec.rtcp_feedback,
        );
        match payload_types {
            PayloadTypes::Preferred => codec.payload_type = preferred_payload_type(i, j),
            PayloadTypes::Available => {
                codec.payload_type = available[j].payload_type;
                // RED's parameters are payload types, and a format that was not offered cannot be
                // claimed in answer.
                if closeness == Closeness::MimeType || subtype(preference) == "red" {
                    codec
                        .rtp_codec
                        .sdp_fmtp_line
                        .clone_from(&available[j].rtp_codec.sdp_fmtp_line);
                }
            }
        }
        codecs.push(codec);
    }

    if codecs.iter().all(|codec| is_repair_codec(&codec.rtp_codec)) {
        codecs.clear();
    }
    codecs
}

fn is_match(
    preference: &RTCRtpCodecParameters,
    available: &RTCRtpCodecParameters,
    closeness: Closeness,
) -> bool {
    let (preference, available) = (&preference.rtp_codec, &available.rtp_codec);
    if !preference
        .mime_type
        .eq_ignore_ascii_case(&available.mime_type)
    {
        return false;
    }
    match closeness {
        Closeness::Exact => {
            let preferred = fmtp::parse(&preference.mime_type, &preference.sdp_fmtp_line);
            let available_fmtp = fmtp::parse(&available.mime_type, &available.sdp_fmtp_line);
            (preference.clock_rate == 0 || preference.clock_rate == available.clock_rate)
                && preferred.match_fmtp(&*available_fmtp)
        }
        // The parameters of these select a profile or a packetization, not just an option.
        Closeness::Format => !["video/h264", "video/h265", "video/vp9", "video/av1"]
            .iter()
            .any(|mime_type| mime_type.eq_ignore_ascii_case(&preference.mime_type)),
        Closeness::MimeType => true,
    }
}

fn subtype(codec: &RTCRtpCodecParameters) -> String {
    let mime_type = codec.rtp_codec.mime_type.to_lowercase();
    mime_type
        .split_once('/')
        .map_or(mime_type.clone(), |(_, subtype)| subtype.to_owned())
}

fn is_rtx(codec: &RTCRtpCodecParameters) -> bool {
    subtype(codec) == "rtx"
}

#[cfg(test)]
mod codec_preferences_test {
    use super::*;
    use crate::rtp_transceiver::rtp_sender::{RTCPFeedback, RTCRtpCodec};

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
        let codecs = apply(&preferences, &registered(), PayloadTypes::Preferred);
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
        for payload_types in [PayloadTypes::Preferred, PayloadTypes::Available] {
            let codecs = apply(&preferences, &registered(), payload_types);
            assert_eq!(summary(&codecs), [("video/VP8", 96, "")]);
        }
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
            summary(&apply(&preferences, &offered, PayloadTypes::Available)),
            [
                ("video/VP8", 120, "x-custom=1"),
                ("video/rtx", 121, "apt=120"),
            ]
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
            summary(&apply(&preferences, &offered, PayloadTypes::Available)),
            [("video/VP8", 120, "")]
        );
        // Nothing else in common: negotiated as it is without preferences, with the offer's format.
        assert_eq!(
            summary(&apply(&preferences[..1], &offered, PayloadTypes::Available)),
            [("video/H264", 125, baseline)]
        );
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
            summary(&apply(&preferences, &offered, PayloadTypes::Available)),
            [
                ("audio/opus", 109, "minptime=20;sprop-stereo=1"),
                ("audio/red", 64, "109/109"),
            ]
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
        assert!(apply(&preferences, &registered(), PayloadTypes::Available).is_empty());
    }
}
