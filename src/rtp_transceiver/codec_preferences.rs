//! Applies the codec preferences an application set to the codecs available to a media section.

use crate::rtp_transceiver::rtp_sender::rtp_codec::{
    CodecMatch, audio_red_covers, can_wrap, codec_parameters_fuzzy_search, find_rtx_payload_type,
    is_audio_red, is_repair_codec, map_red_payload_types, parse_red_payload_types, parse_rtx_apt,
    rtcp_feedback_intersection, same_format_family,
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
    /// Same MIME type, clock rate and channel count. Not for what a remote side offered: another
    /// format of the same family is one the preferences exclude.
    Family,
}

/// The preferences an application gives as they are kept: each with a payload type of its own, and
/// with only the RTCP feedback that `registered` has too.
///
/// A preference without a payload type (0) gets the registered one, or a free one if another
/// preference has that. `reserved` are payload types not to pick as free. RTX and RED follow the
/// codecs they name by payload type, and an RTX codec whose primary codec is not preferred is left
/// out, as are duplicates. Two codecs given the same payload type are an error, and so is one that
/// RTP cannot have.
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
            && (!is_valid_payload_type(preference.payload_type)
                || codecs
                    .iter()
                    .any(|codec| codec.payload_type == preference.payload_type))
        {
            return Err(Error::InvalidModificationError);
        }
        codecs.push(preference.clone());
    }

    let mut matches = find_matches(
        &codecs,
        registered,
        &[Closeness::Exact, Closeness::Format, Closeness::Family],
        false,
        &[],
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

    for i in 0..codecs.len() {
        if is_audio_red(&codecs[i].rtp_codec) {
            matches[i] = map_red_payload_types(&codecs[i].rtp_codec.sdp_fmtp_line, |pt| {
                named(&names, i, pt)
                    .and_then(|p| matches[p])
                    .map(|j| &registered[j])
                    .filter(|primary| can_wrap(&codecs[i].rtp_codec, &primary.rtp_codec))
                    .map(|primary| primary.payload_type)
            })
            .and_then(|local_pts| {
                registered
                    .iter()
                    .position(|c| audio_red_covers(&c.rtp_codec, &codecs[i].rtp_codec, &local_pts))
            });
        }
    }

    let mut payload_types: Vec<Option<PayloadType>> = codecs
        .iter()
        .enumerate()
        .map(|(i, codec)| {
            if is_audio_red(&codec.rtp_codec) && matches[i].is_none() {
                None
            } else {
                Some(codec.payload_type).filter(|payload_type| *payload_type != 0)
            }
        })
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
            if payload_types.contains(&Some(payload_type)) || !is_valid_payload_type(payload_type) {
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

/// What an offer's payload types for one media section have to go with.
#[derive(Default)]
pub(crate) struct OfferContext<'a> {
    /// The remote side's codecs of the same section.
    pub(crate) section: &'a [RTCRtpCodecParameters],
    /// The codecs of earlier offers of the same section, without payload types that the remote side
    /// has for others.
    pub(crate) offered: &'a [RTCRtpCodecParameters],
    /// What this side's last local description of the section said each payload type means,
    /// unfiltered: `offered` leaves out what the remote side has since described, which is
    /// exactly what a re-offer has to keep to.
    pub(crate) said: &'a [RTCRtpCodecParameters],
    /// The negotiated codecs of all sections of this kind.
    pub(crate) negotiated: &'a [RTCRtpCodecParameters],
    /// The codecs of the other sections that have their payload types already.
    pub(crate) other_sections: &'a [RTCRtpCodecParameters],
    /// The payload types that codecs of other kinds are registered or negotiated with.
    pub(crate) other_kinds: &'a [PayloadType],
    /// Payload types not to pick as free ones if there are others.
    pub(crate) reserved: &'a [PayloadType],
}

/// The resolved `preferences`, all of them, for an offer: with the payload types that the codecs
/// already have in this section, which must not become another codec's within a session (RFC 3264
/// section 8.3.2), or else in another one.
///
/// Any other codec has the preference's payload type, or a free one if that stands for another
/// codec. So has one whose payload type another section describes differently: in a BUNDLE group,
/// all sections with a payload type have to describe it identically (RFC 8859 section 4.7).
pub(crate) fn offer(
    preferences: &[RTCRtpCodecParameters],
    context: &OfferContext<'_>,
) -> Vec<RTCRtpCodecParameters> {
    let names = names(preferences);
    let mut payload_types: Vec<Option<PayloadType>> = vec![None; preferences.len()];
    // What gave a payload type its meaning here. The first that has one counts.
    let known = [context.section, context.offered, context.negotiated];

    // Codecs come before the RED codecs that name them, and those before RTX.
    for rank in 0..3 {
        let indices: Vec<usize> = (0..preferences.len())
            .filter(|i| {
                rank == match subtype(&preferences[*i]).as_str() {
                    "rtx" => 2,
                    "red" => 1,
                    _ => 0,
                }
            })
            .collect();

        // Whether the codec at `i` can have a payload type next to the other sections'.
        let fits = |payload_types: &[Option<PayloadType>], i: usize, payload_type: PayloadType| {
            let mut payload_types = payload_types.to_vec();
            payload_types[i] = Some(payload_type);
            let codec = renumber_one(preferences[i].clone(), i, &names, &payload_types);
            codec.is_some_and(|codec| {
                context.other_sections.iter().all(|other| {
                    other.payload_type != payload_type || is_same_description(&codec, other)
                })
            })
        };

        for (k, codecs) in known.iter().enumerate() {
            for closeness in [Closeness::Exact, Closeness::Format] {
                for &i in &indices {
                    if payload_types[i].is_some() {
                        continue;
                    }
                    // RTX and `audio/red` go with their primary codec(s), by the payload types
                    // they have now.
                    let primary = is_rtx(&preferences[i])
                        .then(|| primary(preferences, &names, i))
                        .flatten()
                        .and_then(|primary| payload_types[primary]);
                    let red_primaries = is_audio_red(&preferences[i].rtp_codec)
                        .then(|| {
                            map_red_payload_types(&preferences[i].rtp_codec.sdp_fmtp_line, |pt| {
                                named(&names, i, pt).and_then(|p| payload_types[p])
                            })
                        })
                        .flatten();
                    let is_candidate = |codec: &RTCRtpCodecParameters| {
                        let is_match = if is_rtx(&preferences[i]) {
                            is_rtx(codec)
                                && primary.is_some()
                                && parse_rtx_apt(&codec.rtp_codec.sdp_fmtp_line) == primary
                        } else if is_audio_red(&preferences[i].rtp_codec) {
                            red_primaries.as_ref().is_some_and(|expected| {
                                is_same_format(&preferences[i].rtp_codec, &codec.rtp_codec)
                                    && parse_red_payload_types(&codec.rtp_codec.sdp_fmtp_line)
                                        .is_some_and(|actual| {
                                            distinct(&actual) == distinct(expected)
                                        })
                            })
                        } else {
                            !is_rtx(codec)
                                && !is_audio_red(&codec.rtp_codec)
                                && is_match(&preferences[i], codec, closeness)
                        };
                        is_match
                            && !payload_types.contains(&Some(codec.payload_type))
                            && !has_payload_type(&known[..k], codec.payload_type)
                            && fits(&payload_types, i, codec.payload_type)
                    };
                    // Within the tier, prefer what this side last said the payload type means,
                    // then an equal fmtp line, then a mere match, each first of its kind: the
                    // remote side spells the same formats with fmtp lines of its own, so what
                    // this side's last local description said decides first. A tier stays a tier:
                    // a lower preference can only take what no higher one took at this tier, so a
                    // payload type does not change what it means for a more preferred codec (RFC
                    // 3264 section 8.3.2). RTX and RED are identified by the payload types they
                    // name, not by their fmtp line.
                    let found =
                        if is_rtx(&preferences[i]) || is_audio_red(&preferences[i].rtp_codec) {
                            codecs.iter().find(|codec| is_candidate(codec))
                        } else {
                            pick_within_tier(
                                &preferences[i],
                                codecs
                                    .iter()
                                    .enumerate()
                                    .filter(|(_, codec)| is_candidate(codec)),
                                context.said,
                            )
                            .map(|(_, codec)| codec)
                        };
                    payload_types[i] = found.map(|codec| codec.payload_type);
                }
            }
        }

        for &i in &indices {
            if payload_types[i].is_some() {
                continue;
            }
            let is_used = |payload_type| {
                payload_types.contains(&Some(payload_type))
                    || context.other_kinds.contains(&payload_type)
                    || has_payload_type(&known, payload_type)
            };
            let is_in_others =
                |payload_type| has_payload_type(&[context.other_sections], payload_type);
            let wanted = preferences[i].payload_type;
            // Or else the one that the same codec has in another section.
            let shared = context
                .other_sections
                .iter()
                .map(|codec| codec.payload_type);
            payload_types[i] = std::iter::once(wanted)
                .chain(shared)
                .find(|p| !is_used(*p) && fits(&payload_types, i, *p))
                .or_else(|| {
                    free_payload_type(|p| {
                        is_used(p)
                            || is_in_others(p)
                            || context.reserved.contains(&p)
                            || preferences.iter().any(|codec| codec.payload_type == p)
                    })
                })
                .or_else(|| free_payload_type(|p| is_used(p) || is_in_others(p)));
        }
    }

    renumber(preferences.to_vec(), &names, &payload_types)
}

/// The preferred codecs that `described` ones, earlier offered or last described by the remote side
/// in this section, have the payload types of without any difference. An offer does not have to
/// change these. `said` is what this side's last local description of the section said each
/// payload type means, so that what is kept agrees with what a re-offer keeps.
pub(crate) fn unchanged(
    preferences: &[RTCRtpCodecParameters],
    described: &[RTCRtpCodecParameters],
    said: &[RTCRtpCodecParameters],
) -> Vec<RTCRtpCodecParameters> {
    let context = OfferContext {
        section: described,
        said,
        ..Default::default()
    };
    let mut codecs = offer(preferences, &context);
    codecs.retain(|codec| {
        described.iter().any(|other| {
            other.payload_type == codec.payload_type && is_same_description(codec, other)
        })
    });
    codecs
}

fn has_payload_type(codecs: &[&[RTCRtpCodecParameters]], payload_type: PayloadType) -> bool {
    codecs
        .iter()
        .flat_map(|codecs| codecs.iter())
        .any(|codec| codec.payload_type == payload_type)
}

/// The encodings of a RED codec, the primary one first, without how many redundant copies it
/// recommends: a remote side that recommends another number still means the same codec.
fn distinct(payload_types: &[PayloadType]) -> Vec<PayloadType> {
    let mut distinct = vec![];
    for payload_type in payload_types {
        if !distinct.contains(payload_type) {
            distinct.push(*payload_type);
        }
    }
    distinct
}

/// The payload types RTX and RED name the resolved preferences by.
fn names(preferences: &[RTCRtpCodecParameters]) -> Vec<Option<PayloadType>> {
    preferences
        .iter()
        .map(|codec| {
            (!is_rtx(codec) && !is_audio_red(&codec.rtp_codec)).then_some(codec.payload_type)
        })
        .collect()
}

/// The primary codec of the RTX codec at `i`.
fn primary(
    preferences: &[RTCRtpCodecParameters],
    names: &[Option<PayloadType>],
    i: usize,
) -> Option<usize> {
    parse_rtx_apt(&preferences[i].rtp_codec.sdp_fmtp_line).and_then(|apt| named(names, i, apt))
}

/// The codecs of a remote description that `registered` has too, with only the RTCP feedback both
/// have, and RTX codecs only with their primary codec.
pub(crate) fn supported(
    remote_codecs: &[RTCRtpCodecParameters],
    registered: &[RTCRtpCodecParameters],
) -> Vec<RTCRtpCodecParameters> {
    let mut codecs = remote_codecs.to_vec();
    let mut primaries: Vec<(RTCRtpCodecParameters, PayloadType)> = Vec::new();
    codecs.retain_mut(|codec| {
        if is_rtx(codec) {
            return registered.iter().any(is_rtx);
        }
        if is_audio_red(&codec.rtp_codec) {
            return true;
        }
        let (local, match_type) = codec_parameters_fuzzy_search(&codec.rtp_codec, registered);
        if match_type == CodecMatch::None {
            return false;
        }
        codec.rtp_codec.rtcp_feedback = rtcp_feedback_intersection(
            &codec.rtp_codec.rtcp_feedback,
            &local.rtp_codec.rtcp_feedback,
        );
        primaries.push((codec.clone(), local.payload_type));
        true
    });
    codecs.retain_mut(|codec| {
        if is_audio_red(&codec.rtp_codec) {
            let Some(local_pts) = map_red_payload_types(&codec.rtp_codec.sdp_fmtp_line, |pt| {
                primaries
                    .iter()
                    .find(|(remote, _)| {
                        remote.payload_type == pt && can_wrap(&codec.rtp_codec, &remote.rtp_codec)
                    })
                    .map(|(_, local_pt)| *local_pt)
            }) else {
                return false;
            };
            let Some(local_red) = registered
                .iter()
                .find(|local| audio_red_covers(&local.rtp_codec, &codec.rtp_codec, &local_pts))
            else {
                return false;
            };
            codec.rtp_codec.rtcp_feedback = rtcp_feedback_intersection(
                &codec.rtp_codec.rtcp_feedback,
                &local_red.rtp_codec.rtcp_feedback,
            );
        }
        true
    });
    // RTX goes last, as its primary codec can be RED.
    let rtx_targets: Vec<PayloadType> = codecs
        .iter()
        .filter(|codec| !is_rtx(codec))
        .map(|codec| codec.payload_type)
        .collect();
    codecs.retain(|codec| {
        !is_rtx(codec)
            || parse_rtx_apt(&codec.rtp_codec.sdp_fmtp_line)
                .is_some_and(|apt| rtx_targets.contains(&apt))
    });
    codecs
}

/// The `preferences` that `offered` codecs match, for an answer: in the order and with the format
/// parameters the preferences have, with the offer's payload types and the RTCP feedback both
/// have. Nothing is added to them: an application that leaves RTX, RED or FEC out does not get it.
/// An RTX codec whose primary codec is not in the result is left out, and without any media codec
/// the result is empty. `said` is what this side's last local description of the section said each
/// payload type means, so that answering a re-offer keeps what it said where the remote side
/// spells the same formats differently.
pub(crate) fn answer(
    preferences: &[RTCRtpCodecParameters],
    offered: &[RTCRtpCodecParameters],
    said: &[RTCRtpCodecParameters],
) -> Vec<RTCRtpCodecParameters> {
    let matches = find_matches(
        preferences,
        offered,
        &[Closeness::Exact, Closeness::Format],
        true,
        said,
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

        let offered = if is_audio_red(&preference.rtp_codec) {
            // The codecs it wraps that the answer has. The offered RED may wrap fewer of them.
            let accepted: Vec<PayloadType> =
                parse_red_payload_types(&preference.rtp_codec.sdp_fmtp_line)
                    .unwrap_or_default()
                    .into_iter()
                    .filter_map(|pt| {
                        let primary = preferences.iter().position(|c| c.payload_type == pt)?;
                        matches[primary].map(|j| offered[j].payload_type)
                    })
                    .collect();
            offered.iter().find(|codec| {
                is_same_format(&preference.rtp_codec, &codec.rtp_codec)
                    && !codecs.iter().any(|c| c.payload_type == codec.payload_type)
                    && parse_red_payload_types(&codec.rtp_codec.sdp_fmtp_line)
                        .is_some_and(|pts| pts.iter().all(|pt| accepted.contains(pt)))
            })
        } else {
            found.map(|j| &offered[j])
        };
        let Some(offered) = offered else {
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
        limit_level(&mut codec.rtp_codec, &offered.rtp_codec);
        codecs.push(codec);
    }

    if codecs.iter().all(|codec| is_repair_codec(&codec.rtp_codec)) {
        codecs.clear();
    }
    codecs
}

/// The index of the codec in `available` that each preference matches, the closest first. RTX
/// codecs match none: they go with their primary codec. If `once`, one codec is matched by only
/// one preference. `said` is what this side's last local description said each payload type
/// means, which beats even an equal fmtp line, as it does in an offer.
fn find_matches(
    preferences: &[RTCRtpCodecParameters],
    available: &[RTCRtpCodecParameters],
    closenesses: &[Closeness],
    once: bool,
    said: &[RTCRtpCodecParameters],
) -> Vec<Option<usize>> {
    let mut matches: Vec<Option<usize>> = vec![None; preferences.len()];
    for closeness in closenesses {
        for i in 0..preferences.len() {
            if matches[i].is_some()
                || is_rtx(&preferences[i])
                || is_audio_red(&preferences[i].rtp_codec)
            {
                continue;
            }
            let matches_tier = |j: usize| {
                if once && matches.contains(&Some(j)) {
                    return false;
                }
                let codec = &available[j];
                !is_rtx(codec)
                    && !is_audio_red(&codec.rtp_codec)
                    && is_match(&preferences[i], codec, *closeness)
            };
            matches[i] = pick_within_tier(
                &preferences[i],
                (0..available.len()).filter_map(|j| matches_tier(j).then_some((j, &available[j]))),
                said,
            )
            .map(|(index, _)| index);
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
    codecs
        .into_iter()
        .enumerate()
        .filter_map(|(i, codec)| renumber_one(codec, i, names, payload_types))
        .collect()
}

fn renumber_one(
    mut codec: RTCRtpCodecParameters,
    i: usize,
    names: &[Option<PayloadType>],
    payload_types: &[Option<PayloadType>],
) -> Option<RTCRtpCodecParameters> {
    codec.payload_type = payload_types[i]?;
    let referred = |name| named(names, i, name).and_then(|j| payload_types[j]);
    let subtype = subtype(&codec);
    let audio_red = is_audio_red(&codec.rtp_codec);
    let fmtp = &mut codec.rtp_codec.sdp_fmtp_line;
    if subtype == "rtx" {
        let primary = parse_rtx_apt(fmtp).and_then(referred)?;
        set_parameter(fmtp, "apt", Some(&primary.to_string()));
    } else if audio_red {
        *fmtp = map_red_payload_types(fmtp, referred)?
            .into_iter()
            .map(|pt| pt.to_string())
            .collect::<Vec<_>>()
            .join("/");
    } else if subtype == "red" {
        *fmtp = fmtp
            .split('/')
            .map(|name| match name.trim().parse().ok().and_then(referred) {
                Some(payload_type) => payload_type.to_string(),
                None => name.to_owned(),
            })
            .collect::<Vec<_>>()
            .join("/");
    }
    Some(codec)
}

/// Whether RTP can have a payload type: one of seven bits (RFC 3550 section 5.1), without those that
/// cannot be told from RTCP on the same port (RFC 5761 section 4), as `a=rtcp-mux` is always used.
fn is_valid_payload_type(payload_type: PayloadType) -> bool {
    matches!(payload_type, 0..=63 | 96..=127)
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
            is_same_format(preference, available)
                && fmtp::parse(&preference.mime_type, &preference.sdp_fmtp_line).match_fmtp(
                    &*fmtp::parse(&available.mime_type, &available.sdp_fmtp_line),
                )
        }
        Closeness::Format => is_same_format(preference, available),
        Closeness::Family => same_format_family(preference, available),
    }
}

/// Whether two codecs spell the same format parameters. `Fmtp::equal` compares the parsed
/// parameter maps, with case-sensitive values, so it is stricter than the tiers of [`is_match`],
/// and H.264 parameters that [`is_same_format`] infers make two codecs the same format without
/// being equal. Used as a tie-breaker within a tier, never instead of one.
fn equal_fmtp(a: &RTCRtpCodecParameters, b: &RTCRtpCodecParameters) -> bool {
    let (a, b) = (&a.rtp_codec, &b.rtp_codec);
    // The usual case, without parsing the parameters.
    (a.mime_type == b.mime_type && a.sdp_fmtp_line == b.sdp_fmtp_line)
        || fmtp::parse(&a.mime_type, &a.sdp_fmtp_line)
            .equal(&*fmtp::parse(&b.mime_type, &b.sdp_fmtp_line))
}

/// Whether this side's last local description described the candidate's payload type with the
/// preference's fmtp line.
fn said_equal(
    preference: &RTCRtpCodecParameters,
    candidate: &RTCRtpCodecParameters,
    said: &[RTCRtpCodecParameters],
) -> bool {
    said.iter()
        .find(|codec| codec.payload_type == candidate.payload_type)
        .is_some_and(|said| equal_fmtp(preference, said))
}

/// Within a matching tier, the first candidate that this side last said the payload type means —
/// the last local description described it with the preference's fmtp line — then the first whose
/// fmtp line is equal to the preference's, then the first that merely matches. The pairs carry
/// each candidate's index in the caller's slice; the best one's comes back.
fn pick_within_tier<'a>(
    preference: &RTCRtpCodecParameters,
    candidates: impl Iterator<Item = (usize, &'a RTCRtpCodecParameters)>,
    said: &[RTCRtpCodecParameters],
) -> Option<(usize, &'a RTCRtpCodecParameters)> {
    let mut best: Option<(u8, usize, &'a RTCRtpCodecParameters)> = None;
    for (index, candidate) in candidates {
        let score = if said_equal(preference, candidate, said) {
            0
        } else if equal_fmtp(preference, candidate) {
            1
        } else {
            2
        };
        if best
            .as_ref()
            .map_or(true, |(best_score, _, _)| score < *best_score)
        {
            best = Some((score, index, candidate));
            if score == 0 {
                // No candidate beats one this side said the payload type means.
                break;
            }
        }
    }
    best.map(|(_, index, candidate)| (index, candidate))
}

/// Whether two codecs are the same media format: the parameters that identify its configuration,
/// which an answer has to keep or else leave the format out, are equal or inferred to be. Others,
/// such as the level of H.264 or Opus' `sprop-stereo`, may differ.
pub(crate) fn is_same_format(a: &RTCRtpCodec, b: &RTCRtpCodec) -> bool {
    // The usual case between the sections of a description, without parsing the parameters.
    if a == b {
        return true;
    }
    if !same_format_family(a, b) {
        return false;
    }
    // The parameters and the values inferred without them.
    let parameters: &[(&str, &str)] = match a.mime_type.to_lowercase().as_str() {
        // RFC 6184 sections 8.1 and 8.2.2
        "video/h264" => &[
            ("packetization-mode", "0"),
            ("profile-level-id", H264_DEFAULT_PROFILE_LEVEL_ID),
        ],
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

/// Whether two codecs have the same `a=rtpmap`, `a=fmtp` and `a=rtcp-fb`, as they must for the same
/// payload type in a BUNDLE group (RFC 8859 sections 5.1, 5.2 and 7). Only the case of the MIME
/// type and the order of the feedback do not matter.
fn is_same_description(a: &RTCRtpCodecParameters, b: &RTCRtpCodecParameters) -> bool {
    let (a, b) = (&a.rtp_codec, &b.rtp_codec);
    a.mime_type.eq_ignore_ascii_case(&b.mime_type)
        && a.clock_rate == b.clock_rate
        && a.channels == b.channels
        && a.sdp_fmtp_line.trim() == b.sdp_fmtp_line.trim()
        && a.rtcp_feedback.iter().all(|f| b.rtcp_feedback.contains(f))
        && b.rtcp_feedback.iter().all(|f| a.rtcp_feedback.contains(f))
}

/// Lowers the level of an answer's codec to the offer's, if it is higher and must not be.
///
/// H.264 allows a higher one if both sides have `level-asymmetry-allowed=1` (RFC 6184 section
/// 8.2.2), H.265 never does (RFC 7798 section 7.2.2).
fn limit_level(answer: &mut RTCRtpCodec, offer: &RTCRtpCodec) {
    let is_asymmetric = answer.mime_type.eq_ignore_ascii_case("video/h264")
        && [&*answer, offer].iter().all(|codec| {
            fmtp::parse(&codec.mime_type, &codec.sdp_fmtp_line)
                .parameter("level-asymmetry-allowed")
                .is_some_and(|allowed| allowed.trim() == "1")
        });
    if !is_asymmetric {
        lower_level(answer, offer);
    }
}

/// Lowers the level of H.264 or H.265 to the other's if that is lower.
fn lower_level(codec: &mut RTCRtpCodec, other: &RTCRtpCodec) {
    let ours = fmtp::parse(&codec.mime_type, &codec.sdp_fmtp_line);
    let theirs = fmtp::parse(&other.mime_type, &other.sdp_fmtp_line);
    if codec.mime_type.eq_ignore_ascii_case("video/h264") {
        let [ours, theirs] = [&ours, &theirs].map(|fmtp| {
            fmtp.parameter("profile-level-id")
                .map_or(H264_DEFAULT_PROFILE_LEVEL_ID, |value| value.trim())
        });
        // The other's stands for the same profile.
        if h264_level(ours) > h264_level(theirs) {
            set_parameter(&mut codec.sdp_fmtp_line, "profile-level-id", Some(theirs));
        }
    } else if codec.mime_type.eq_ignore_ascii_case("video/h265") {
        let level = |fmtp: &dyn fmtp::Fmtp, key| {
            fmtp.parameter(key)
                .and_then(|value| value.trim().parse::<u8>().ok())
        };
        // The highest level of a side is max-recv-level-id, or else level-id, inferred to be 93.
        let default = |fmtp| level(fmtp, "level-id").unwrap_or(93);
        let highest = level(&*theirs, "max-recv-level-id").unwrap_or(default(&*theirs));
        let fmtp = &mut codec.sdp_fmtp_line;
        if default(&*ours) > highest {
            set_parameter(fmtp, "level-id", Some(&highest.to_string()));
        }
        if level(&*ours, "max-recv-level-id").is_some_and(|level| level > highest) {
            // Only present if higher than level-id.
            let limited = (highest > default(&*ours)).then(|| highest.to_string());
            set_parameter(fmtp, "max-recv-level-id", limited.as_deref());
        }
    }
}

/// Lowers what `codec` says a receiver can take to what the other's says, if that is less.
fn limit(codec: &mut RTCRtpCodec, other: &RTCRtpCodec) {
    lower_level(codec, other);
    let ours = fmtp::parse(&codec.mime_type, &codec.sdp_fmtp_line);
    let theirs = fmtp::parse(&other.mime_type, &other.sdp_fmtp_line);
    let number = |fmtp: &dyn fmtp::Fmtp, key| {
        fmtp.parameter(key)
            .and_then(|value| value.trim().parse::<u64>().ok())
    };

    // Parameters whose absence means a value, or else (`None`) that there is no limit.
    let limits: &[(&str, Option<u64>)] = match codec.mime_type.to_lowercase().as_str() {
        // RFC 7587 section 6.1.
        "audio/opus" => &[("maxaveragebitrate", None), ("maxplaybackrate", None)],
        // RFC 7741 section 6.1 and RFC 9628 section 6.
        "video/vp8" | "video/vp9" => &[("max-fr", None), ("max-fs", None)],
        // AV1 RTP payload format, section 7.2.
        "video/av1" => &[("level-idx", Some(5)), ("tier", Some(0))],
        // RFC 7798 section 7.1.
        "video/h265" => &[("max-fps", None)],
        _ => &[],
    };
    for (key, default) in limits {
        let Some(limit) = number(&*theirs, key).or(*default) else {
            continue;
        };
        if number(&*ours, key)
            .or(*default)
            .is_none_or(|ours| ours > limit)
        {
            set_parameter(&mut codec.sdp_fmtp_line, key, Some(&limit.to_string()));
        }
    }

    // What extends the level (RFC 6184 section 8.1, RFC 7798 section 7.1) is only there if both
    // have the same.
    let extensions: &[&str] = match codec.mime_type.to_lowercase().as_str() {
        "video/h264" => &[
            "max-mbps",
            "max-smbps",
            "max-fs",
            "max-cpb",
            "max-dpb",
            "max-br",
        ],
        "video/h265" => &[
            "max-lsr", "max-lps", "max-cpb", "max-dpb", "max-br", "max-tr", "max-tc",
        ],
        _ => &[],
    };
    for key in extensions {
        if ours.parameter(key).is_some() && number(&*ours, key) != number(&*theirs, key) {
            set_parameter(&mut codec.sdp_fmtp_line, key, None);
        }
    }
}

/// Makes the sections of a BUNDLE group describe a payload type that several of them have
/// identically, as they have to (RFC 9143 section 9.1.1, RFC 8859 section 4.7), where it cannot be
/// changed because the other side chose it. The sections are in the order in which they count,
/// each with whether it has preferences of the application's.
///
/// The first section's description is taken, but with the lowest limits that sections of its sort
/// have, and with the RTCP feedback that all of them have. Different codecs with one payload type,
/// which only an offer that breaks that rule has, are left alone.
pub(crate) fn unify(sections: &mut [(bool, &mut Vec<RTCRtpCodecParameters>)]) {
    for i in 0..sections.len() {
        for k in 0..sections[i].1.len() {
            let mut codec = sections[i].1[k].clone();
            let shared: Vec<(usize, usize)> = (i + 1..sections.len())
                .filter_map(|j| {
                    let position = sections[j].1.iter().position(|other| {
                        other.payload_type == codec.payload_type
                            && is_same_format(&codec.rtp_codec, &other.rtp_codec)
                            && (!is_audio_red(&codec.rtp_codec)
                                || codec.rtp_codec.sdp_fmtp_line == other.rtp_codec.sdp_fmtp_line)
                    });
                    Some((j, position?))
                })
                .collect();
            if shared
                .iter()
                .all(|(j, l)| is_same_description(&codec, &sections[*j].1[*l]))
            {
                continue;
            }
            for (j, l) in &shared {
                let other = &sections[*j].1[*l].rtp_codec;
                codec.rtp_codec.rtcp_feedback = rtcp_feedback_intersection(
                    &codec.rtp_codec.rtcp_feedback,
                    &other.rtcp_feedback,
                );
                if sections[*j].0 == sections[i].0 {
                    limit(&mut codec.rtp_codec, other);
                }
            }
            for (j, l) in shared {
                sections[j].1[l].clone_from(&codec);
            }
            sections[i].1[k] = codec;
        }
    }
}

/// The level of a `profile-level-id`, for comparison: ten times level_idc, with Level 1b between
/// 1.0 and 1.1 (RFC 6184 section 8.2.2).
fn h264_level(profile_level_id: &str) -> Option<u16> {
    let bytes = hex::decode(profile_level_id).ok()?;
    let [idc, iop, level] = bytes[..] else {
        return None;
    };
    let is_1b = match idc {
        66 | 77 | 88 => level == 11 && iop & 0x10 != 0,
        _ => level == 9,
    };
    Some(if is_1b { 105 } else { u16::from(level) * 10 })
}

/// Sets a parameter of an `a=fmtp` line to a value, or removes it.
fn set_parameter(fmtp: &mut String, key: &str, value: Option<&str>) {
    let mut value = value.map(|value| format!("{key}={value}"));
    let mut parameters: Vec<String> = vec![];
    for parameter in fmtp.split(';').filter(|p| !p.trim().is_empty()) {
        let name = parameter.split('=').next().unwrap_or_default();
        if name.trim().eq_ignore_ascii_case(key) {
            parameters.extend(value.take());
        } else {
            parameters.push(parameter.to_owned());
        }
    }
    parameters.extend(value);
    *fmtp = parameters.join(";");
}

/// What is inferred without a `profile-level-id`: Baseline at Level 1.
const H264_DEFAULT_PROFILE_LEVEL_ID: &str = "42000a";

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
    let mime_type = codec.rtp_codec.mime_type.to_lowercase();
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
        assert_eq!(summary(&answer(&preferences, &registered(), &[])), expected);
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
            summary(&answer(&preferences, &offered, &[])),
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
        assert_eq!(summary(&answer(&preferences, &offered, &[])), expected);
        // With two in the offer, both are.
        offered.push(codec("video/rtx", 122, "apt=120", &[]));
        assert_eq!(
            summary(&answer(&preferences, &offered, &[])),
            [expected[0], expected[1], ("video/rtx", 122, "apt=120")]
        );
    }

    /// An opus codec at 48000 Hz, stereo, with `payload_type` and the fmtp line `fmtp`.
    fn opus(payload_type: u8, fmtp: &str) -> RTCRtpCodecParameters {
        RTCRtpCodecParameters {
            rtp_codec: RTCRtpCodec {
                mime_type: "audio/opus".to_owned(),
                clock_rate: 48000,
                channels: 2,
                sdp_fmtp_line: fmtp.to_owned(),
                rtcp_feedback: vec![],
            },
            payload_type,
        }
    }

    /// A `telephone-event` codec at 8000 Hz, mono, with `payload_type` and the fmtp line `fmtp`.
    /// An fmtp range is a parameter, so an empty line and `0-15` are compatible variants of one
    /// family.
    fn events(payload_type: u8, fmtp: &str) -> RTCRtpCodecParameters {
        RTCRtpCodecParameters {
            rtp_codec: RTCRtpCodec {
                mime_type: "audio/telephone-event".to_owned(),
                clock_rate: 8000,
                channels: 0,
                sdp_fmtp_line: fmtp.to_owned(),
                rtcp_feedback: vec![],
            },
            payload_type,
        }
    }

    #[test]
    fn an_answer_gives_each_compatible_variant_the_payload_type_of_its_equal_format() {
        // Two preferences whose fmtp lines are mutually compatible, offered in the opposite
        // order.
        let preferences = [
            opus(111, "minptime=10;useinbandfec=1"),
            opus(100, "minptime=10"),
        ];
        let offered = [
            opus(100, "minptime=10"),
            opus(111, "minptime=10;useinbandfec=1"),
        ];
        assert_eq!(
            summary(&answer(&preferences, &offered, &[])),
            [
                ("audio/opus", 111, "minptime=10;useinbandfec=1"),
                ("audio/opus", 100, "minptime=10"),
            ]
        );
    }

    #[test]
    fn an_answer_gives_each_dtmf_range_the_payload_type_of_its_equal_format() {
        // One DTMF entry restricted to `0-15` and one to `0-16`, offered in the opposite order to
        // the preferences.
        let preferences = [events(110, "0-15"), events(113, "0-16")];
        let offered = [events(101, "0-16"), events(100, "0-15")];
        assert_eq!(
            summary(&answer(&preferences, &offered, &[])),
            [
                ("audio/telephone-event", 100, "0-15"),
                ("audio/telephone-event", 101, "0-16"),
            ]
        );
    }

    /// A generic codec with a parameter whose value has a case to fold.
    fn generic(payload_type: u8, fmtp: &str) -> RTCRtpCodecParameters {
        RTCRtpCodecParameters {
            rtp_codec: RTCRtpCodec {
                mime_type: "audio/foo".to_owned(),
                clock_rate: 48000,
                channels: 2,
                sdp_fmtp_line: fmtp.to_owned(),
                rtcp_feedback: vec![],
            },
            payload_type,
        }
    }

    #[test]
    fn the_mime_type_case_does_not_block_an_equal_match() {
        // MIME type names are case-insensitive, so an offer that spells the type differently
        // still equal-matches the entry with the same parameters.
        let opus_with_case = |payload_type, fmtp| {
            let mut codec = opus(payload_type, fmtp);
            codec.rtp_codec.mime_type = "audio/OPUS".to_owned();
            codec
        };
        let preferences = [
            opus(111, "minptime=10;useinbandfec=1"),
            opus(100, "minptime=10"),
        ];
        let offered = [
            opus_with_case(100, "minptime=10"),
            opus_with_case(111, "minptime=10;useinbandfec=1"),
        ];
        assert_eq!(
            summary(&answer(&preferences, &offered, &[])),
            [
                ("audio/opus", 111, "minptime=10;useinbandfec=1"),
                ("audio/opus", 100, "minptime=10"),
            ]
        );
    }

    #[test]
    fn a_case_only_value_difference_is_compatible_not_equal() {
        // `Fmtp::equal` compares parameter values as they are spelled, so a case-only difference
        // in a value falls back to the compatible tier: the codec is still answered, with the
        // preference's parameters, on the offered payload type.
        let preferences = [generic(111, "mode=Wideband")];
        let offered = [generic(109, "mode=wideband")];
        assert_eq!(
            summary(&answer(&preferences, &offered, &[])),
            [("audio/foo", 109, "mode=Wideband")]
        );
    }

    #[test]
    fn a_preference_takes_the_payload_type_of_the_entry_with_equal_fmtp() {
        // Two registered opus variants whose fmtp lines are mutually compatible. Each preference
        // must take the payload type of the registered entry that describes the same format —
        // not both the first compatible one's, which would give the second a made-up payload
        // type and the first a meaning it was not registered with.
        let registered = [
            opus(111, "minptime=10;useinbandfec=1"),
            opus(100, "minptime=10"),
        ];
        let preferences = [
            opus(0, "minptime=10"),
            opus(0, "minptime=10;useinbandfec=1"),
        ];
        assert_eq!(
            summary(&resolve(&preferences, &registered, &[]).unwrap()),
            [
                ("audio/opus", 100, "minptime=10"),
                ("audio/opus", 111, "minptime=10;useinbandfec=1"),
            ]
        );
    }

    #[test]
    fn a_reoffer_keeps_each_preferences_payload_type() {
        // Two preferences whose fmtp lines are mutually compatible. The remote section describes
        // both their payload types with one of the two fmtp lines — the remote writes its own
        // fmtp lines into its answer, and a Chrome-style one puts the fec line on every opus
        // payload type — in either order. A payload type must keep its meaning within a session
        // (RFC 3264 section 8.3.2): each preference keeps the payload type that this side's last
        // local description of the section described it with, the fec one 111 and the plain one
        // 100.
        let preferences = [
            opus(111, "minptime=10;useinbandfec=1"),
            opus(100, "minptime=10"),
        ];
        let said = [
            opus(111, "minptime=10;useinbandfec=1"),
            opus(100, "minptime=10"),
        ];
        for section in [
            [opus(111, "minptime=10"), opus(100, "minptime=10")],
            [opus(100, "minptime=10"), opus(111, "minptime=10")],
            [
                opus(111, "minptime=10;useinbandfec=1"),
                opus(100, "minptime=10;useinbandfec=1"),
            ],
            [
                opus(100, "minptime=10;useinbandfec=1"),
                opus(111, "minptime=10;useinbandfec=1"),
            ],
        ] {
            let context = OfferContext {
                section: &section,
                said: &said,
                ..Default::default()
            };
            assert_eq!(
                summary(&offer(&preferences, &context)),
                [
                    ("audio/opus", 111, "minptime=10;useinbandfec=1"),
                    ("audio/opus", 100, "minptime=10"),
                ]
            );
        }
        // The negotiated codecs of the section come from remote descriptions too, so what this
        // side said decides for them as well, where the remote section is silent.
        let context = OfferContext {
            said: &said,
            negotiated: &[
                opus(100, "minptime=10;useinbandfec=1"),
                opus(111, "minptime=10;useinbandfec=1"),
            ],
            ..Default::default()
        };
        assert_eq!(
            summary(&offer(&preferences, &context)),
            [
                ("audio/opus", 111, "minptime=10;useinbandfec=1"),
                ("audio/opus", 100, "minptime=10"),
            ]
        );
    }

    #[test]
    fn an_answer_keeps_the_fmtp_of_the_highest_preference_for_one_offered_variant() {
        // The fec preference is the more preferred one, but only the plain variant is offered, to
        // which both match. An answer's fmtp describes the answerer's own receive capabilities, so
        // the preference's parameters are legitimate on the offered payload type: the highest
        // preference takes it, not the lower one that spells the offered fmtp line identically.
        let preferences = [
            opus(111, "minptime=10;useinbandfec=1"),
            opus(100, "minptime=10"),
        ];
        let offered = [opus(109, "minptime=10")];
        assert_eq!(
            summary(&answer(&preferences, &offered, &[])),
            [("audio/opus", 109, "minptime=10;useinbandfec=1")]
        );
    }

    #[test]
    fn an_answer_keeps_what_the_last_answer_said() {
        // The remote re-offers the two fmtp-compatible variants Chrome-style: the fec line on
        // every opus payload type, 100 listed ahead of 111. The answer keeps what this side's
        // last answer said each payload type means — 111 fec and 100 plain — although the remote
        // section spells fec on both, 100 first.
        let preferences = [
            opus(111, "minptime=10;useinbandfec=1"),
            opus(100, "minptime=10"),
        ];
        let said = [
            opus(111, "minptime=10;useinbandfec=1"),
            opus(100, "minptime=10"),
        ];
        let offered = [
            opus(100, "minptime=10;useinbandfec=1"),
            opus(111, "minptime=10;useinbandfec=1"),
        ];
        assert_eq!(
            summary(&answer(&preferences, &offered, &said)),
            [
                ("audio/opus", 111, "minptime=10;useinbandfec=1"),
                ("audio/opus", 100, "minptime=10"),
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
            summary(&answer(&preferences, &offered, &[])),
            [("video/VP8", 120, "")]
        );
        // Nor if there is nothing else in common: the section is then rejected.
        assert!(answer(&preferences[..1], &offered, &[]).is_empty());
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

        // An audio codec without a channel count has one (RFC 8866 section 6.6), not any.
        let linear = |channels| RTCRtpCodec {
            channels,
            ..codec("audio/L16", 1, "", &[]).rtp_codec
        };
        assert!(is_same_format(&linear(0), &linear(1)));
        assert!(!is_same_format(&linear(0), &linear(2)));
    }

    #[test]
    fn an_answer_does_not_raise_the_level() {
        let answered = |mime_type, preferred: &str, offered: &str| {
            let preferences = [codec(mime_type, 1, preferred, &[])];
            let offered = [codec(mime_type, 2, offered, &[])];
            let codecs = answer(&preferences, &offered, &[]);
            assert_eq!(codecs.len(), 1);
            codecs[0].rtp_codec.sdp_fmtp_line.clone()
        };
        let h264 = |preferred: &str, offered: &str| answered("video/H264", preferred, offered);
        let (low, high) = ("profile-level-id=42e00d", "profile-level-id=42e01f");
        // Never lower than what is preferred, and higher than what is offered only if both allow it.
        assert_eq!(h264(low, high), low);
        assert_eq!(h264(high, low), low);
        for (preferred, offered, expected) in [("1", "1", high), ("1", "0", low), ("0", "1", low)] {
            let with = |fmtp, allowed| format!("level-asymmetry-allowed={allowed};{fmtp}");
            assert_eq!(
                h264(&with(high, preferred), &with(low, offered)),
                with(expected, preferred)
            );
        }
        // The same profile named differently, and Level 1b between 1.0 and 1.1.
        assert_eq!(
            h264(high, "profile-level-id=4d800d"),
            "profile-level-id=4d800d"
        );
        let [level_1, level_1b, level_1_1] =
            ["42e00a", "42f00b", "42e00b"].map(|id| format!("profile-level-id={id}"));
        assert_eq!(h264(&level_1_1, &level_1b), level_1b);
        assert_eq!(h264(&level_1b, &level_1), level_1);
        assert_eq!(h264(&level_1b, &level_1_1), level_1b);
        // Without a profile-level-id it is Level 1.
        assert_eq!(
            h264("profile-level-id=42001f", ""),
            "profile-level-id=42000a"
        );
        assert_eq!(h264("", "profile-level-id=42001f"), "");

        let h265 = |preferred, offered| answered("video/H265", preferred, offered);
        assert_eq!(h265("level-id=120", "level-id=150"), "level-id=120");
        assert_eq!(
            h265("profile-id=1;level-id=120", ""),
            "profile-id=1;level-id=93"
        );
        assert_eq!(h265("", "level-id=60"), "level-id=60");
        assert_eq!(
            h265("level-id=120", "level-id=93;max-recv-level-id=150"),
            "level-id=120"
        );
        assert_eq!(
            h265("level-id=93;max-recv-level-id=150", "level-id=120"),
            "level-id=93;max-recv-level-id=120"
        );
        assert_eq!(
            h265("level-id=93;max-recv-level-id=150", "level-id=90"),
            "level-id=90"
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
            summary(&answer(&preferences, &offered, &[])),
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
            let context = OfferContext {
                section,
                negotiated,
                other_kinds,
                reserved: &[100],
                ..Default::default()
            };
            offer(&preferences, &context)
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

        // Earlier offers count unless the remote side has the payload type for something else.
        let context = OfferContext {
            section: &[codec("video/VP8", 120, "", &[])],
            offered: &[
                codec("video/VP8", 110, "", &[]),
                codec("video/rtx", 111, "apt=120", &[]),
                codec("video/VP9", 112, "", &[]),
                codec("video/AV1", 99, "", &[]),
            ],
            reserved: &[100],
            ..Default::default()
        };
        assert_eq!(
            summary(&super::offer(&preferences, &context)),
            [
                ("video/VP8", 120, "x-custom=1"),
                ("video/rtx", 111, "apt=120"),
                ("video/VP9", 112, "profile-id=0"),
                ("video/rtx", 101, "apt=112"),
                ("video/flexfec-03", 118, "repair-window=10000000"),
            ]
        );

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
    fn an_offer_shares_payload_types_only_for_the_same_codec() {
        let offered = |preferences: &[_], other_sections: &[_]| {
            let context = OfferContext {
                other_sections,
                ..Default::default()
            };
            offer(preferences, &context)
                .into_iter()
                .map(|c| (c.payload_type, c.rtp_codec.sdp_fmtp_line))
                .collect::<Vec<_>>()
        };
        // Everything that describes the codec has to be identical.
        let one = |mime_type, fmtp: &str, other: &str| {
            let preferences = [codec(mime_type, 110, fmtp, &["nack"])];
            offered(&preferences, &[codec(mime_type, 110, other, &["nack"])])[0].0
        };
        assert_eq!(one("audio/opus", "minptime=10", "minptime=10"), 110);
        assert_eq!(one("audio/opus", "sprop-stereo=1", "minptime=10"), 96);
        assert_eq!(one("video/VP9", "profile-id=0", "profile-id=2"), 96);
        assert_eq!(
            one(
                "video/H264",
                "profile-level-id=42e01f",
                "profile-level-id=42e00d"
            ),
            96
        );
        let feedback = |ours: &[_], theirs: &[_]| {
            let preferences = [codec("video/VP8", 110, "", ours)];
            offered(&preferences, &[codec("video/vp8", 110, "", theirs)])[0].0
        };
        assert_eq!(feedback(&["nack", "ccm"], &["ccm", "nack"]), 110);
        assert_eq!(feedback(&["nack"], &["ccm", "nack"]), 96);

        // RTX and RED go along with their codec, wherever they are in the list.
        let preferences = [
            codec("video/rtx", 111, "apt=110", &[]),
            codec("video/VP8", 110, "", &[]),
            codec("video/red", 112, "110/110", &[]),
        ];
        let expected = |payload_types: [u8; 3]| {
            let [rtx, vp8, red] = payload_types;
            vec![
                (rtx, format!("apt={vp8}")),
                (vp8, String::new()),
                (red, format!("{vp8}/{vp8}")),
            ]
        };
        assert_eq!(
            offered(&preferences, &preferences),
            expected([111, 110, 112])
        );
        // If another section has the same codec, it has that payload type.
        let others = [
            codec("video/VP9", 110, "", &[]),
            codec("video/VP8", 98, "", &[]),
        ];
        assert_eq!(offered(&preferences, &others), expected([111, 98, 112]));
        let other = codec("video/VP9", 110, "", &[]);
        assert_eq!(offered(&preferences, &[other]), expected([111, 96, 112]));
        // The same RTX payload type for another codec is not the same RTX codec.
        let others = [
            codec("video/VP9", 110, "", &[]),
            codec("video/rtx", 111, "apt=110", &[]),
        ];
        assert_eq!(offered(&preferences, &others), expected([97, 96, 112]));
    }

    #[test]
    fn negotiated_payload_types_have_to_fit_other_sections_too() {
        let h264 = |payload_type, level: &str| {
            let fmtp = format!("profile-level-id=42e0{level}");
            codec("video/H264", payload_type, &fmtp, &[])
        };
        let preferences = [h264(102, "0d"), codec("video/rtx", 103, "apt=102", &[])];
        let section = [h264(102, "1f"), codec("video/rtx", 103, "apt=102", &[])];
        let offered = |section: &[_], offered: &[_], other_sections: &[_]| {
            let context = OfferContext {
                section,
                offered,
                other_sections,
                ..Default::default()
            };
            let codecs = offer(&preferences, &context);
            codecs.iter().map(|c| c.payload_type).collect::<Vec<_>>()
        };
        // Alone, it keeps them. Next to another level, it moves with its RTX codec.
        assert_eq!(offered(&section, &[], &[]), [102, 103]);
        assert_eq!(offered(&section, &[], &section), [96, 97]);
        // Then those are kept, whether answered or not, as long as they are not in the way.
        let moved = [h264(98, "0d"), codec("video/rtx", 99, "apt=98", &[])];
        assert_eq!(offered(&moved, &section, &section), [98, 99]);
        assert_eq!(offered(&section, &moved, &section), [98, 99]);

        // Only what is described just like that is unchanged.
        assert!(unchanged(&preferences[..1], &section, &[]).is_empty());
        assert_eq!(unchanged(&section, &section, &[]), section);
    }

    #[test]
    fn sections_with_one_payload_type_agree_on_it() {
        let unified = |mime_type, fmtps: &[(bool, &str)]| {
            let mut codecs: Vec<Vec<_>> = fmtps
                .iter()
                .map(|(_, fmtp)| vec![codec(mime_type, 110, fmtp, &["nack"])])
                .collect();
            let mut sections: Vec<_> = fmtps.iter().map(|f| f.0).zip(&mut codecs).collect();
            unify(&mut sections);
            assert!(codecs.iter().all(|codec| *codec == codecs[0]), "{codecs:?}");
            codecs[0][0].rtp_codec.sdp_fmtp_line.clone()
        };
        for (mime_type, first, second, expected) in [
            // The first counts,
            ("audio/opus", "sprop-stereo=1", "", "sprop-stereo=1"),
            ("audio/opus", "", "sprop-stereo=1", ""),
            // but has the lowest limits.
            (
                "audio/opus",
                "stereo=1",
                "maxaveragebitrate=20000",
                "stereo=1;maxaveragebitrate=20000",
            ),
            ("video/VP8", "max-fs=3600", "max-fs=1200", "max-fs=1200"),
            ("video/VP8", "max-fs=1200", "", "max-fs=1200"),
            ("video/AV1", "level-idx=8;tier=1", "", "level-idx=5;tier=0"),
            ("video/AV1", "", "level-idx=4", "level-idx=4"),
            (
                "video/H264",
                "profile-level-id=42e01f;max-fs=8192",
                "profile-level-id=42e00d",
                "profile-level-id=42e00d",
            ),
            (
                "video/H264",
                "profile-level-id=42e00d;max-fs=8192",
                "profile-level-id=42e01f;max-fs=8192",
                "profile-level-id=42e00d;max-fs=8192",
            ),
            ("video/H265", "level-id=120", "level-id=93", "level-id=93"),
        ] {
            assert_eq!(
                unified(mime_type, &[(true, first), (true, second)]),
                expected
            );
        }
        // A section without preferences takes what others have.
        assert_eq!(
            unified(
                "video/H264",
                &[
                    (true, "profile-level-id=42e028"),
                    (false, "profile-level-id=42e00d")
                ]
            ),
            "profile-level-id=42e028"
        );

        // Feedback is what all have.
        let mut first = vec![codec("video/VP8", 110, "", &["nack", "ccm"])];
        let mut second = vec![codec("video/VP8", 110, "", &["ccm", "goog-remb"])];
        unify(&mut [(true, &mut first), (true, &mut second)]);
        assert_eq!(first, [codec("video/VP8", 110, "", &["ccm"])]);
        assert_eq!(first, second);

        // Different codecs and payload types stay.
        let mut first = vec![codec("video/VP8", 110, "", &["nack"])];
        let mut second = vec![
            codec("video/VP9", 110, "", &[]),
            codec("video/VP8", 111, "", &[]),
        ];
        let before = (first.clone(), second.clone());
        unify(&mut [(true, &mut first), (true, &mut second)]);
        assert_eq!((first, second), before);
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
    fn rtx_of_unsupported_audio_red_is_not_supported() {
        let audio = |name: &str, payload_type, fmtp: &str| {
            let mut codec = codec(&format!("audio/{name}"), payload_type, fmtp, &[]);
            codec.rtp_codec.clock_rate = 8000;
            codec
        };
        let registered = [
            audio("PCMU", 0, ""),
            audio("red", 63, "0/0"),
            audio("rtx", 97, "apt=63"),
        ];
        let remote = |red_format| {
            let remote = [
                audio("PCMU", 0, ""),
                audio("red", 62, red_format),
                audio("rtx", 98, "apt=62"),
            ];
            let codecs = supported(&remote, &registered);
            codecs.iter().map(|c| c.payload_type).collect::<Vec<_>>()
        };
        assert_eq!(remote("0/0"), [0, 62, 98]);
        assert_eq!(remote("0/8"), [0]);
    }

    #[test]
    fn payload_types_are_seven_bits_and_not_rtcps() {
        let numbered = |payload_type, registered| {
            let preferences = [codec("video/VP8", payload_type, "", &[])];
            let registered = [codec("video/VP8", registered, "", &[])];
            resolve(&preferences, &registered, &[]).map(|codecs| codecs[0].payload_type)
        };
        for valid in [1, 63, 96, 127] {
            assert_eq!(numbered(valid, 100), Ok(valid));
        }
        for invalid in [64, 72, 95, 128, 255] {
            assert_eq!(
                numbered(invalid, 100),
                Err(Error::InvalidModificationError),
                "{invalid}"
            );
            // Nor from the media engine.
            assert_eq!(numbered(0, invalid), Ok(96));
        }
        assert_eq!(numbered(0, 100), Ok(100));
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
        assert!(answer(&preferences, &registered(), &[]).is_empty());
    }

    #[test]
    fn a_preference_does_not_take_the_payload_type_of_another_clock_rate() {
        let h264 = |clock_rate, payload_type, fmtp| {
            let mut codec = codec("video/H264", payload_type, fmtp, &[]);
            codec.rtp_codec.clock_rate = clock_rate;
            codec
        };
        let registered = [
            h264(45000, 100, "packetization-mode=1"),
            h264(90000, 102, "packetization-mode=1"),
        ];
        // Another packetization mode, so that it is no closer to either.
        let preferences = [h264(90000, 0, "packetization-mode=0")];

        let codecs = resolve(&preferences, &registered, &[]).unwrap();
        assert_eq!(codecs[0].payload_type, 102);
    }
}
