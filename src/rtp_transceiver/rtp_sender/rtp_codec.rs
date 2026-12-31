use crate::peer_connection::configuration::UNSPECIFIED_STR;
use crate::peer_connection::configuration::media_engine::*;
use crate::rtp_transceiver::rtp_sender::rtcp_parameters::RTCPFeedback;
use crate::rtp_transceiver::rtp_sender::rtp_codec_parameters::RTCRtpCodecParameters;
use crate::rtp_transceiver::{PayloadType, fmtp};
use serde::{Deserialize, Serialize};
use shared::error::{Error, Result};
use std::cell::LazyCell;
use std::fmt;

/// Codec kind identifying the media type.
#[derive(Default, Debug, Copy, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum RtpCodecKind {
    /// Unspecified or unknown codec type
    #[default]
    Unspecified = 0,

    /// Audio codec
    #[serde(rename = "audio")]
    Audio = 1,

    /// Video codec
    #[serde(rename = "video")]
    Video = 2,

    /// Non-audio/video RTP-carried application data
    #[serde(rename = "application")]
    Application = 3,
}

impl From<&str> for RtpCodecKind {
    fn from(raw: &str) -> Self {
        match raw {
            "audio" => RtpCodecKind::Audio,
            "video" => RtpCodecKind::Video,
            "application" => RtpCodecKind::Application,
            _ => RtpCodecKind::Unspecified,
        }
    }
}

impl From<u8> for RtpCodecKind {
    fn from(v: u8) -> Self {
        match v {
            1 => RtpCodecKind::Audio,
            2 => RtpCodecKind::Video,
            3 => RtpCodecKind::Application,
            _ => RtpCodecKind::Unspecified,
        }
    }
}

impl fmt::Display for RtpCodecKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match *self {
            RtpCodecKind::Audio => "audio",
            RtpCodecKind::Video => "video",
            RtpCodecKind::Application => "application",
            RtpCodecKind::Unspecified => UNSPECIFIED_STR,
        };
        write!(f, "{s}")
    }
}

/// RTP codec capability providing information about supported codecs.
///
/// ## Specifications
///
/// * [W3C](https://www.w3.org/TR/webrtc/#dictionary-rtcrtpcodec-members)
#[derive(Default, Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RTCRtpCodec {
    /// MIME type of the codec (e.g., "video/VP8", "audio/opus")
    pub mime_type: String,
    /// Codec clock rate in Hz.
    pub clock_rate: u32,
    /// Number of audio channels. `0` if unspecified (e.g. video codecs, or audio using
    /// RFC 8866 default channel count).
    pub channels: u16,
    /// Format-specific parameters as SDP fmtp line
    pub sdp_fmtp_line: String,
    /// RTCP feedback mechanisms supported by this codec (deprecated, will be removed)
    pub rtcp_feedback: Vec<RTCPFeedback>, //TODO: to be removed
}

impl RTCRtpCodec {
    /// Sets [`mime_type`](Self::mime_type).
    pub fn with_mime_type(mut self, mime_type: String) -> Self {
        self.mime_type = mime_type;
        self
    }

    /// Sets [`clock_rate`](Self::clock_rate).
    pub fn with_clock_rate(mut self, clock_rate: u32) -> Self {
        self.clock_rate = clock_rate;
        self
    }

    /// Sets [`channels`](Self::channels).
    pub fn with_channels(mut self, channels: u16) -> Self {
        self.channels = channels;
        self
    }

    /// Sets [`sdp_fmtp_line`](Self::sdp_fmtp_line).
    pub fn with_sdp_fmtp_line(mut self, sdp_fmtp_line: String) -> Self {
        self.sdp_fmtp_line = sdp_fmtp_line;
        self
    }

    /// Sets [`rtcp_feedback`](Self::rtcp_feedback).
    pub fn with_rtcp_feedback(mut self, rtcp_feedback: Vec<RTCPFeedback>) -> Self {
        self.rtcp_feedback = rtcp_feedback;
        self
    }
}

impl RTCRtpCodec {
    /// The channel count this codec describes. An unspecified (`0`) one is one channel for an audio
    /// codec, as in `a=rtpmap`, and `None` for others.
    ///
    /// That includes Opus: its two channels are required to be signaled (RFC 7587 section 7), not
    /// what leaving them out means.
    pub(crate) fn effective_channels(&self) -> Option<u16> {
        if self.channels != 0 {
            Some(self.channels)
        } else if self
            .mime_type
            .get(..AUDIO_PREFIX.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(AUDIO_PREFIX))
        {
            // RFC 8866: "may be omitted if the number of channels is one"
            Some(1)
        } else {
            None
        }
    }

    /// Creates an RTP payloader for this codec.
    ///
    /// Returns a boxed trait object implementing the Payloader interface
    /// for packetizing media frames into RTP packets.
    ///
    /// For `audio/red`, `sdp_fmtp_line` tells the payload type written into each block and how many
    /// redundant copies are sent: `111/111` stands for the primary encoding and one copy. The remote
    /// side may have given the wrapped codec another payload type, or declined RED. So take the codec
    /// from the parameters of the sender after negotiation, not the one the track was made with, and
    /// send the packets with the payload type of that same codec.
    ///
    /// # Errors
    ///
    /// Returns `Error::ErrNoPayloaderForCodec` if the codec is not supported, or if the
    /// `sdp_fmtp_line` of `audio/red` doesn't name one payload type.
    pub fn payloader(&self) -> Result<Box<dyn rtp::packetizer::Payloader>> {
        let mime_type = self.mime_type.to_lowercase();
        if mime_type == MIME_TYPE_H264.to_lowercase() {
            Ok(Box::<rtp::codec::h264::H264Payloader>::default())
        } else if mime_type == MIME_TYPE_HEVC.to_lowercase() {
            Ok(Box::<rtp::codec::h265::HevcPayloader>::default())
        } else if mime_type == MIME_TYPE_VP8.to_lowercase() {
            let mut vp8_payloader = rtp::codec::vp8::Vp8Payloader::default();
            vp8_payloader.enable_picture_id = true;
            Ok(Box::new(vp8_payloader))
        } else if mime_type == MIME_TYPE_VP9.to_lowercase() {
            Ok(Box::<rtp::codec::vp9::Vp9Payloader>::default())
        } else if mime_type == MIME_TYPE_OPUS.to_lowercase() {
            Ok(Box::<rtp::codec::opus::OpusPayloader>::default())
        } else if is_audio_red(self) {
            let (primary_pt, depth) =
                parse_red_primary(&self.sdp_fmtp_line).ok_or(Error::ErrNoPayloaderForCodec)?;
            let payloader = rtp::codec::red::RedPayloader::new(primary_pt)?.with_depth(depth);
            Ok(Box::new(payloader))
        } else if mime_type == MIME_TYPE_G722.to_lowercase()
            || mime_type == MIME_TYPE_PCMU.to_lowercase()
            || mime_type == MIME_TYPE_PCMA.to_lowercase()
            || mime_type == MIME_TYPE_TELEPHONE_EVENT.to_lowercase()
        {
            Ok(Box::<rtp::codec::g7xx::G7xxPayloader>::default())
        } else if mime_type == MIME_TYPE_AV1.to_lowercase() {
            Ok(Box::<rtp::codec::av1::Av1Payloader>::default())
        } else if mime_type == MIME_TYPE_SMPTE336M.to_lowercase() {
            Ok(Box::<rtp::codec::smpte336m::Smpte336mPayloader>::default())
        } else {
            Err(Error::ErrNoPayloaderForCodec)
        }
    }
}

const AUDIO_PREFIX: &str = "audio/";

/// Codec match quality result from fuzzy search.
#[derive(Default, Debug, Copy, Clone, PartialEq)]
pub(crate) enum CodecMatch {
    /// No match found
    #[default]
    None = 0,
    /// Partial match (MIME type, clock rate and channel count match; format parameters differ)
    Partial = 1,
    /// Exact match (MIME type, clock rate, channel count, and format parameters match)
    Exact = 2,
}

/// Whether two codecs agree on the members that identify a media format apart from its format
/// parameters: MIME type, clock rate and channel count (the first three steps of the W3C "codec
/// dictionary match" algorithm).
///
/// Codecs that disagree here are different formats needing distinct payload types, so they must
/// not match at any tier. Only the format parameters may differ for a partial match.
pub(crate) fn same_format_family(a: &RTCRtpCodec, b: &RTCRtpCodec) -> bool {
    a.mime_type.eq_ignore_ascii_case(&b.mime_type)
        && a.clock_rate == b.clock_rate
        && a.effective_channels() == b.effective_channels()
}

/// Performs fuzzy search for a codec in a list of available codecs.
///
/// Only codecs with the same MIME type, clock rate and channel count are candidates (see
/// [`same_format_family`]). Among them, the first candidate whose format parameters are *equal*
/// wins, then the first whose format parameters are merely compatible, then the first candidate
/// at all. Equal is a tie-breaker between the compatible variants of one family — the W3C "codec
/// dictionary match algorithm" compares media formats (here, `is_same_format`), not fmtp lines:
/// by it, opus `useinbandfec=0` and `useinbandfec=1` are one format and DTMF `0-15` and `0-16`
/// are two, while the compatible tier's fmtp_consist judges both the other way. An equal match is
/// reported as [`CodecMatch::Exact`]: callers bucket results into exact versus partial, and what
/// matters to them is which entry matched, not the tier.
///
/// # Parameters
///
/// * `needle_rtp_codec` - The codec to search for
/// * `haystack` - List of available codecs to search in
///
/// # Returns
///
/// A tuple of (matched codec parameters, match quality)
pub(crate) fn codec_parameters_fuzzy_search(
    needle_rtp_codec: &RTCRtpCodec,
    haystack: &[RTCRtpCodecParameters],
) -> (RTCRtpCodecParameters, CodecMatch) {
    if is_audio_red(needle_rtp_codec) {
        let wanted_pts = if needle_rtp_codec.sdp_fmtp_line.trim().is_empty() {
            None
        } else {
            let Some(pts) = parse_red_payload_types(&needle_rtp_codec.sdp_fmtp_line) else {
                return (RTCRtpCodecParameters::default(), CodecMatch::None);
            };
            Some(pts)
        };
        if let Some(found) = haystack.iter().find(|c| match &wanted_pts {
            Some(pts) => audio_red_covers(&c.rtp_codec, needle_rtp_codec, pts),
            None => {
                crate::rtp_transceiver::codec_preferences::is_same_format(
                    &c.rtp_codec,
                    needle_rtp_codec,
                ) && parse_red_payload_types(&c.rtp_codec.sdp_fmtp_line).is_some()
            }
        }) {
            return (found.clone(), CodecMatch::Exact);
        }
        return (RTCRtpCodecParameters::default(), CodecMatch::None);
    }

    let needle_line = &needle_rtp_codec.sdp_fmtp_line;
    let needle_fmtp = LazyCell::new(|| fmtp::parse(&needle_rtp_codec.mime_type, needle_line));

    // The tiers are nested: an equal match is also a compatible one, and a compatible one is
    // also of the same format family. One pass over the haystack records the first entry of
    // each tier, so every candidate's fmtp is parsed once, and the strongest tier that found an
    // entry wins: a codec lands on the entry that spells the format parameters the way the
    // offered codec does, even when a merely compatible one comes first. Note that `Fmtp::equal`
    // compares parameter values case-sensitively, so a case-only difference in a value falls back
    // to the compatible tier.
    let mut equal = None;
    let mut compatible = None;
    let mut same_family = None;
    for (index, c) in haystack.iter().enumerate() {
        if !same_format_family(needle_rtp_codec, &c.rtp_codec) {
            continue;
        }
        if same_family.is_none() {
            same_family = Some(index);
        }
        // The usual case: both sides write most formats the same way.
        if c.rtp_codec.sdp_fmtp_line == *needle_line {
            equal = Some(index);
            break;
        }
        let cfmpt = fmtp::parse(&c.rtp_codec.mime_type, &c.rtp_codec.sdp_fmtp_line);
        if needle_fmtp.equal(&*cfmpt) {
            equal = Some(index);
        } else if compatible.is_none() && needle_fmtp.match_fmtp(&*cfmpt) {
            compatible = Some(index);
        }
        // No entry can beat an equal one, so there is nothing left to look for.
        if equal.is_some() {
            break;
        }
    }

    match equal
        .map(|index| (index, CodecMatch::Exact))
        .or(compatible.map(|index| (index, CodecMatch::Exact)))
        .or(same_family.map(|index| (index, CodecMatch::Partial)))
    {
        Some((index, match_type)) => (haystack[index].clone(), match_type),
        None => (RTCRtpCodecParameters::default(), CodecMatch::None),
    }
}

/// Finds the RTX payload type associated with a given payload type.
///
/// Searches for an RTX codec with the matching APT (Associated Payload Type) parameter.
///
/// # Parameters
///
/// * `needle` - The primary payload type to find RTX for
/// * `haystack` - List of codec parameters to search
///
/// # Returns
///
/// The RTX payload type if found, None otherwise
pub(crate) fn find_rtx_payload_type(
    needle: PayloadType,
    haystack: &[RTCRtpCodecParameters],
) -> Option<PayloadType> {
    for c in haystack {
        // Match on the parsed `apt` value rather than the whole fmtp line, so an
        // RTX codec carrying extra parameters (e.g. `apt=96;rtx-time=3000`, RFC
        // 4588 §8.1) is still associated with its primary.
        if parse_rtx_apt(&c.rtp_codec.sdp_fmtp_line) == Some(needle) {
            return Some(c.payload_type);
        }
    }

    None
}

/// Parses the associated payload type (`apt`) from an RTX codec's fmtp line.
///
/// RFC 4588 §8.1 defines the `apt` parameter, which maps a retransmission
/// payload type to the payload type of the stream it repairs. The fmtp line may
/// carry additional parameters (e.g. `apt=96;rtx-time=3000`), so the value is
/// extracted from the `apt=` token rather than compared against the whole line.
///
/// # Parameters
///
/// * `sdp_fmtp_line` - The RTX codec's fmtp line, e.g. `"apt=96"`
///
/// # Returns
///
/// The associated (primary) payload type if an `apt=` token is present, else None.
pub(crate) fn parse_rtx_apt(sdp_fmtp_line: &str) -> Option<PayloadType> {
    sdp_fmtp_line
        .split(';')
        .filter_map(|param| param.trim().strip_prefix("apt="))
        .find_map(|value| value.trim().parse::<PayloadType>().ok())
}

/// Whether `codec` is RFC 2198 `audio/red` (as opposed to `video/red`, which carries no
/// payload-type list in `sdp_fmtp_line`).
pub(crate) fn is_audio_red(codec: &RTCRtpCodec) -> bool {
    codec.mime_type.eq_ignore_ascii_case(MIME_TYPE_RED)
}

/// Whether RFC 2198 `red` can carry `encoding`: another codec than RED, with the same clock rate. The
/// timestamp of the packet is that of the primary encoding, and the offsets of the redundant ones
/// count in its clock (section 3).
pub(crate) fn can_wrap(red: &RTCRtpCodec, encoding: &RTCRtpCodec) -> bool {
    !is_audio_red(encoding) && encoding.clock_rate == red.clock_rate
}

/// `codec`, or if that is `audio/red` without a format, the registered one it stands for.
pub(crate) fn with_registered_red_format<'a>(
    codec: &'a RTCRtpCodec,
    registered: &'a [RTCRtpCodecParameters],
) -> &'a RTCRtpCodec {
    if !is_audio_red(codec) || !codec.sdp_fmtp_line.trim().is_empty() {
        return codec;
    }
    registered
        .iter()
        .map(|registered| &registered.rtp_codec)
        .find(|registered| {
            crate::rtp_transceiver::codec_preferences::is_same_format(registered, codec)
                && parse_red_payload_types(&registered.sdp_fmtp_line).is_some()
        })
        .unwrap_or(codec)
}

/// Parses a homogeneous RFC 2198 `audio/red` `sdp_fmtp_line` into its payload type and the number of
/// redundant encodings after the primary one (for example `"111/111"` -> `Some((111, 1))`).
/// Returns `None` if the line is empty, malformed, or names more than one distinct payload type.
pub(crate) fn parse_red_primary(sdp_fmtp_line: &str) -> Option<(PayloadType, usize)> {
    let pts = parse_red_payload_types(sdp_fmtp_line)?;
    let first = *pts.first()?;
    pts.iter()
        .all(|&pt| pt == first)
        .then_some((first, pts.len() - 1))
}

/// Parses the ordered 7-bit payload types named in an RFC 2198 `audio/red` `sdp_fmtp_line`
/// (for example, `"111/111"` -> `Some([111, 111])`). Returns `None` if the line is empty or any
/// token is not a valid 7-bit payload type (`0..=127`).
pub(crate) fn parse_red_payload_types(sdp_fmtp_line: &str) -> Option<Vec<PayloadType>> {
    if sdp_fmtp_line.trim().is_empty() {
        return None;
    }
    sdp_fmtp_line
        .split('/')
        .map(|part| {
            let pt = part.trim().parse::<PayloadType>().ok()?;
            (pt <= 0x7F).then_some(pt)
        })
        .collect()
}

/// Maps every payload type in an RFC 2198 `audio/red` `sdp_fmtp_line` through `map_pt`.
/// Returns `None` if `sdp_fmtp_line` is empty/malformed or any payload type fails to map.
pub(crate) fn map_red_payload_types(
    sdp_fmtp_line: &str,
    map_pt: impl Fn(PayloadType) -> Option<PayloadType>,
) -> Option<Vec<PayloadType>> {
    parse_red_payload_types(sdp_fmtp_line)?
        .into_iter()
        .map(map_pt)
        .collect()
}

/// Gives each `audio/red` of a remote media section that came without an fmtp line the format of a
/// registered one, in the payload types of the section.
///
/// The fmtp line is only a recommendation to whoever sends RED: without it "this is all that is
/// required" to receive it (RFC 2198 section 5). RED whose primary codecs the section does not have
/// stays without one, and is declined.
pub(crate) fn infer_red_formats(
    remote_codecs: &mut [RTCRtpCodecParameters],
    registered: &[RTCRtpCodecParameters],
) {
    let primaries: Vec<RTCRtpCodecParameters> = remote_codecs
        .iter()
        .filter(|codec| !is_audio_red(&codec.rtp_codec))
        .cloned()
        .collect();
    for codec in remote_codecs.iter_mut().map(|codec| &mut codec.rtp_codec) {
        if !is_audio_red(codec) || !codec.sdp_fmtp_line.trim().is_empty() {
            continue;
        }
        let payload_types = registered
            .iter()
            .filter(|local| {
                crate::rtp_transceiver::codec_preferences::is_same_format(&local.rtp_codec, codec)
            })
            .find_map(|local| {
                map_red_payload_types(&local.rtp_codec.sdp_fmtp_line, |pt| {
                    let primary = registered
                        .iter()
                        .find(|c| c.payload_type == pt && can_wrap(codec, &c.rtp_codec))?;
                    let (remote, match_type) =
                        codec_parameters_fuzzy_search(&primary.rtp_codec, &primaries);
                    (match_type != CodecMatch::None).then_some(remote.payload_type)
                })
            });
        if let Some(payload_types) = payload_types {
            codec.sdp_fmtp_line = payload_types
                .iter()
                .map(|pt| pt.to_string())
                .collect::<Vec<_>>()
                .join("/");
        }
    }
}

/// Whether `candidate` matches `template`'s `audio/red` format and its fmtp covers all
/// `required_pts`.
pub(crate) fn audio_red_covers(
    candidate: &RTCRtpCodec,
    template: &RTCRtpCodec,
    required_pts: &[PayloadType],
) -> bool {
    crate::rtp_transceiver::codec_preferences::is_same_format(candidate, template)
        && parse_red_payload_types(&candidate.sdp_fmtp_line)
            .is_some_and(|pts| required_pts.iter().all(|pt| pts.contains(pt)))
}

/// Translates an `audio/red` primary payload type from `registered` into `haystack`, falling back
/// to a direct non-RED lookup in `haystack` when `pt` is already in `haystack`'s namespace.
pub(crate) fn resolve_red_primary_in_haystack(
    pt: PayloadType,
    haystack: &[RTCRtpCodecParameters],
    registered: &[RTCRtpCodecParameters],
) -> Option<PayloadType> {
    if let Some(reg_primary) = registered
        .iter()
        .find(|c| c.payload_type == pt && !is_audio_red(&c.rtp_codec))
    {
        let (matched, match_type) = codec_parameters_fuzzy_search(&reg_primary.rtp_codec, haystack);
        if match_type != CodecMatch::None && !is_audio_red(&matched.rtp_codec) {
            return Some(matched.payload_type);
        }
    }
    haystack
        .iter()
        .find(|c| c.payload_type == pt && !is_audio_red(&c.rtp_codec))
        .map(|c| c.payload_type)
}

/// Matches an `audio/red` codec capability against `haystack`, first directly via
/// [`codec_parameters_fuzzy_search`] and then by translating `needle`'s registered primary payload
/// types into `haystack` (for remote-remapped sessions).
pub(crate) fn find_matching_audio_red(
    needle: &RTCRtpCodec,
    haystack: &[RTCRtpCodecParameters],
    registered: &[RTCRtpCodecParameters],
) -> Option<RTCRtpCodecParameters> {
    let (direct, match_type) = codec_parameters_fuzzy_search(needle, haystack);
    if match_type != CodecMatch::None {
        return Some(direct);
    }
    let mapped_pts = map_red_payload_types(&needle.sdp_fmtp_line, |pt| {
        resolve_red_primary_in_haystack(pt, haystack, registered)
    })?;
    haystack
        .iter()
        .find(|c| audio_red_covers(&c.rtp_codec, needle, &mapped_pts))
        .cloned()
}

/// Whether `codec` is a valid `audio/red` entry whose referenced payload types all resolve to
/// codecs in `available` that it can wrap.
pub(crate) fn red_primaries_present(
    codec: &RTCRtpCodec,
    available: &[RTCRtpCodecParameters],
) -> bool {
    parse_red_payload_types(&codec.sdp_fmtp_line).is_some_and(|pts| {
        pts.iter().all(|pt| {
            available
                .iter()
                .any(|c| c.payload_type == *pt && can_wrap(codec, &c.rtp_codec))
        })
    })
}

/// Whether `codec` repairs another stream rather than carrying media of its own.
///
/// Covers retransmission (RTX, RFC 4588) and forward error correction (FlexFEC, ULPFEC, RED).
/// These are not alternative media formats a peer chooses between — they accompany whichever
/// primary codec was chosen. So they come along when a track's encodings narrow the codecs to the
/// one it names, but not when the application's own
/// [codec preferences](https://www.w3.org/TR/webrtc/#dom-rtcrtptransceiver-setcodecpreferences)
/// leave them out: those allow "applications to disable the negotiation of specific codecs
/// (including RTX/RED/FEC)".
pub(crate) fn is_repair_codec(codec: &RTCRtpCodec) -> bool {
    let mime_type = codec.mime_type.to_lowercase();
    let subtype = mime_type
        .split_once('/')
        .map_or(mime_type.as_str(), |(_, subtype)| subtype);

    matches!(subtype, "rtx" | "ulpfec" | "red") || subtype.starts_with("flexfec")
}

// For now, only FlexFEC is supported.
pub(crate) fn find_fec_payload_type(haystack: &[RTCRtpCodecParameters]) -> Option<PayloadType> {
    for c in haystack {
        if c.rtp_codec
            .mime_type
            .to_lowercase()
            .contains(MIME_TYPE_FLEX_FEC)
        {
            return Some(c.payload_type);
        }
    }

    None
}

/// Computes the intersection of two RTCP feedback lists.
///
/// Returns feedback mechanisms that are supported by both lists,
/// matching on both type and parameter fields.
///
/// # Parameters
///
/// * `a` - First feedback list
/// * `b` - Second feedback list
///
/// # Returns
///
/// Vector of common feedback mechanisms
pub(crate) fn rtcp_feedback_intersection(
    a: &[RTCPFeedback],
    b: &[RTCPFeedback],
) -> Vec<RTCPFeedback> {
    let mut out = vec![];
    for a_feedback in a {
        for b_feeback in b {
            if a_feedback.typ == b_feeback.typ && a_feedback.parameter == b_feeback.parameter {
                out.push(a_feedback.clone());
                break;
            }
        }
    }

    out
}

#[cfg(test)]
mod rtx_apt_test {
    use super::{RTCRtpCodec, RTCRtpCodecParameters, find_rtx_payload_type, parse_rtx_apt};

    fn rtx(payload_type: u8, fmtp: &str) -> RTCRtpCodecParameters {
        RTCRtpCodecParameters {
            rtp_codec: RTCRtpCodec {
                mime_type: "video/rtx".to_owned(),
                clock_rate: 90000,
                channels: 0,
                sdp_fmtp_line: fmtp.to_owned(),
                rtcp_feedback: vec![],
            },
            payload_type,
        }
    }

    #[test]
    fn find_rtx_payload_type_tolerates_extra_apt_params() {
        // A remote may append rtx-time to the apt fmtp (RFC 4588 §8.1); the
        // association must still succeed rather than dropping RTX from the answer.
        let haystack = vec![rtx(97, "apt=96;rtx-time=3000"), rtx(99, "apt=98")];
        assert_eq!(find_rtx_payload_type(96, &haystack), Some(97));
        assert_eq!(find_rtx_payload_type(98, &haystack), Some(99));
        assert_eq!(find_rtx_payload_type(100, &haystack), None);
    }

    #[test]
    fn parses_plain_apt() {
        assert_eq!(parse_rtx_apt("apt=96"), Some(96));
        assert_eq!(parse_rtx_apt("apt=127"), Some(127));
        assert_eq!(parse_rtx_apt("apt=0"), Some(0));
    }

    #[test]
    fn parses_apt_with_extra_params() {
        // RFC 4588 §8.1 allows an optional rtx-time parameter alongside apt.
        assert_eq!(parse_rtx_apt("apt=96;rtx-time=3000"), Some(96));
        assert_eq!(parse_rtx_apt("rtx-time=3000;apt=102"), Some(102));
        assert_eq!(parse_rtx_apt("apt=98 ; rtx-time=1000"), Some(98));
    }

    #[test]
    fn returns_none_without_apt() {
        assert_eq!(parse_rtx_apt(""), None);
        assert_eq!(parse_rtx_apt("profile-id=0"), None);
        assert_eq!(parse_rtx_apt("apt="), None);
        assert_eq!(parse_rtx_apt("apt=notanumber"), None);
        // Out of the u8 payload-type range.
        assert_eq!(parse_rtx_apt("apt=300"), None);
    }
}

#[cfg(test)]
mod codec_match_test {
    use super::{CodecMatch, RTCRtpCodec, RTCRtpCodecParameters, codec_parameters_fuzzy_search};

    fn codec(mime: &str, clock_rate: u32, channels: u16, fmtp: &str) -> RTCRtpCodecParameters {
        RTCRtpCodecParameters {
            rtp_codec: RTCRtpCodec {
                mime_type: mime.to_owned(),
                clock_rate,
                channels,
                sdp_fmtp_line: fmtp.to_owned(),
                rtcp_feedback: vec![],
            },
            payload_type: 96,
        }
    }

    fn search(needle: &RTCRtpCodecParameters, haystack: &[RTCRtpCodecParameters]) -> CodecMatch {
        codec_parameters_fuzzy_search(&needle.rtp_codec, haystack).1
    }

    #[test]
    fn clock_rate_is_part_of_a_codec_identity() {
        // W3C "codec dictionary match algorithm": clockRate differences fail the match. Two
        // formats that differ only in clock rate need distinct payload types (e.g.
        // telephone-event/48000 and /8000), so they must not match each other at any tier.
        let haystack = [codec("audio/telephone-event", 48000, 0, "")];
        let needle = codec("audio/telephone-event", 8000, 0, "");
        assert_eq!(search(&needle, &haystack), CodecMatch::None);
    }

    #[test]
    fn same_clock_rate_is_an_exact_match() {
        let haystack = [codec("audio/telephone-event", 48000, 0, "")];
        let needle = codec("audio/telephone-event", 48000, 0, "");
        assert_eq!(search(&needle, &haystack), CodecMatch::Exact);
    }

    #[test]
    fn unspecified_clock_rate_is_not_a_wildcard() {
        // `clockRate` is a required member of the W3C `RTCRtpCodec`: there is no absent case to
        // match. A `0` must not match every clock rate, which would let one entry stand in for
        // several distinct formats (e.g. CN at 8000 and 16000 Hz).
        let unspecified = [codec("audio/cn", 0, 0, "")];
        let needle = codec("audio/cn", 16000, 0, "");
        assert_eq!(search(&needle, &unspecified), CodecMatch::None);

        let haystack = [codec("audio/cn", 16000, 0, "")];
        let unspecified_needle = codec("audio/cn", 0, 0, "");
        assert_eq!(search(&unspecified_needle, &haystack), CodecMatch::None);
    }

    #[test]
    fn channel_count_is_part_of_a_codec_identity() {
        // W3C "codec dictionary match algorithm": mono and stereo are different codecs.
        let haystack = [codec("audio/opus", 48000, 2, "minptime=10")];
        let mono = codec("audio/opus", 48000, 1, "minptime=10");
        assert_eq!(search(&mono, &haystack), CodecMatch::None);

        let stereo = codec("audio/opus", 48000, 2, "minptime=10");
        assert_eq!(search(&stereo, &haystack), CodecMatch::Exact);
    }

    #[test]
    fn unspecified_channel_count_of_an_audio_codec_is_one() {
        // Without a count an audio codec has one channel (RFC 8866 section 6.6). Opus is no
        // exception: it MUST be signaled with two (RFC 7587 section 7), so `opus/48000` is not it.
        let unspecified = [codec("audio/opus", 48000, 0, "")];
        let stereo = codec("audio/opus", 48000, 2, "");
        assert_eq!(search(&stereo, &unspecified), CodecMatch::None);
        assert_eq!(search(&unspecified[0], &[stereo]), CodecMatch::None);

        let unspecified = [codec("audio/PCMU", 8000, 0, "")];
        let needle = codec("audio/PCMU", 8000, 0, "");
        assert_eq!(search(&needle, &unspecified), CodecMatch::Exact);
        let mono = codec("audio/PCMU", 8000, 1, "");
        assert_eq!(search(&mono, &unspecified), CodecMatch::Exact);

        // Including RED, whose WebRTC rtpmap carries an explicit `/2`: a registration that leaves
        // the count unset describes `red/48000` (mono), not what Chrome offers.
        let unspecified = [codec("audio/red", 48000, 0, "")];
        let chrome_red = codec("audio/red", 48000, 2, "");
        assert_eq!(search(&chrome_red, &unspecified), CodecMatch::None);
    }

    #[test]
    fn effective_channels_resolves_the_placeholder() {
        let channels = |mime: &str, channels: u16| {
            codec(mime, 48000, channels, "")
                .rtp_codec
                .effective_channels()
        };
        assert_eq!(channels("audio/opus", 0), Some(1));
        assert_eq!(channels("audio/opus", 2), Some(2));
        assert_eq!(channels("audio/PCMU", 0), Some(1));
        assert_eq!(channels("Audio/PCMU", 0), Some(1));
        assert_eq!(channels("audio/multiopus", 6), Some(6));
        assert_eq!(channels("video/VP8", 0), None);
        assert_eq!(channels("application/foo", 0), None);
    }

    #[test]
    fn video_codecs_have_no_channel_count() {
        // Video rtpmaps never carry an encoding-parameters field, and the W3C `RTCRtpCodec`
        // dictionary has no `channels` member for video: absent matches absent.
        let haystack = [codec("video/VP8", 90000, 0, "")];
        let needle = codec("video/VP8", 90000, 0, "");
        assert_eq!(search(&needle, &haystack), CodecMatch::Exact);
    }

    #[test]
    fn fmtp_still_gates_the_exact_match() {
        let haystack = [
            codec(
                "video/h264",
                90000,
                0,
                "level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42001f",
            ),
            codec(
                "video/h264",
                90000,
                0,
                "level-asymmetry-allowed=1;packetization-mode=0;profile-level-id=42001f",
            ),
        ];
        let needle = codec(
            "video/h264",
            90000,
            0,
            "level-asymmetry-allowed=1;packetization-mode=0;profile-level-id=42001f",
        );
        let (matched, match_type) = codec_parameters_fuzzy_search(&needle.rtp_codec, &haystack);
        assert_eq!(match_type, CodecMatch::Exact);
        assert_eq!(
            matched.rtp_codec.sdp_fmtp_line,
            haystack[1].rtp_codec.sdp_fmtp_line
        );
    }

    #[test]
    fn partial_match_differs_only_in_format_parameters() {
        // Same MIME type, clock rate and channel count but incompatible fmtp: the partial tier.
        let haystack = [codec(
            "video/h264",
            90000,
            0,
            "level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42001f",
        )];
        let needle = codec(
            "video/h264",
            90000,
            0,
            "level-asymmetry-allowed=1;packetization-mode=0;profile-level-id=42001f",
        );
        assert_eq!(search(&needle, &haystack), CodecMatch::Partial);

        // A differing clock rate rules the candidate out even when only fmtp would differ.
        let other_clock_rate = codec(
            "video/h264",
            45000,
            0,
            "level-asymmetry-allowed=1;packetization-mode=0;profile-level-id=42001f",
        );
        assert_eq!(search(&other_clock_rate, &haystack), CodecMatch::None);
    }

    #[test]
    fn partial_match_skips_other_clock_rates() {
        // The partial tier must pick the candidate of the right clock rate, not merely the first
        // entry with the same MIME type.
        let haystack = [
            codec("audio/opus", 48000, 2, "stereo=0"),
            codec("audio/opus", 16000, 2, "stereo=0"),
        ];
        let needle = codec("audio/opus", 16000, 2, "stereo=1");
        let (matched, match_type) = codec_parameters_fuzzy_search(&needle.rtp_codec, &haystack);
        assert_eq!(match_type, CodecMatch::Partial);
        assert_eq!(matched.rtp_codec.clock_rate, 16000);
    }

    #[test]
    fn equal_fmtp_is_preferred_over_merely_compatible_fmtp() {
        // Two mutually compatible opus variants: a codec must land on the entry whose fmtp line
        // is *equal* to its own.
        let haystack = [
            codec("audio/opus", 48000, 2, "minptime=10;useinbandfec=1"),
            codec("audio/opus", 48000, 2, "minptime=10"),
        ];

        let (matched, match_type) = codec_parameters_fuzzy_search(
            &codec("audio/opus", 48000, 2, "minptime=10").rtp_codec,
            &haystack,
        );
        assert_eq!(match_type, CodecMatch::Exact);
        assert_eq!(matched.rtp_codec.sdp_fmtp_line, "minptime=10");

        let (matched, match_type) = codec_parameters_fuzzy_search(
            &codec("audio/opus", 48000, 2, "minptime=10;useinbandfec=1").rtp_codec,
            &haystack,
        );
        assert_eq!(match_type, CodecMatch::Exact);
        assert_eq!(
            matched.rtp_codec.sdp_fmtp_line,
            "minptime=10;useinbandfec=1"
        );
    }

    #[test]
    fn equal_fmtp_is_preferred_for_dtmf_ranges() {
        // An empty fmtp line and a DTMF range are mutually compatible: either matches either.
        // The restricted variant must still resolve to its own entry, which the compatible tier
        // alone does not give it: that one stops at the first entry, the unrestricted one.
        let haystack = [
            codec("audio/telephone-event", 8000, 0, ""),
            codec("audio/telephone-event", 8000, 0, "0-15"),
        ];

        let (matched, match_type) = codec_parameters_fuzzy_search(
            &codec("audio/telephone-event", 8000, 0, "0-15").rtp_codec,
            &haystack,
        );
        assert_eq!(match_type, CodecMatch::Exact);
        assert_eq!(matched.rtp_codec.sdp_fmtp_line, "0-15");

        let (matched, match_type) = codec_parameters_fuzzy_search(
            &codec("audio/telephone-event", 8000, 0, "").rtp_codec,
            &haystack,
        );
        assert_eq!(match_type, CodecMatch::Exact);
        assert_eq!(matched.rtp_codec.sdp_fmtp_line, "");
    }

    #[test]
    fn fmtp_equal_to_no_entry_takes_the_first_compatible_one() {
        let haystack = [
            codec("audio/opus", 48000, 2, "minptime=10;useinbandfec=1"),
            codec("audio/opus", 48000, 2, "minptime=10"),
        ];
        let (matched, match_type) = codec_parameters_fuzzy_search(
            &codec("audio/opus", 48000, 2, "minptime=10;sprop-stereo=1").rtp_codec,
            &haystack,
        );
        assert_eq!(match_type, CodecMatch::Exact);
        assert_eq!(
            matched.rtp_codec.sdp_fmtp_line,
            "minptime=10;useinbandfec=1"
        );
    }

    #[test]
    fn a_case_only_parameter_difference_matches_one_tier_down() {
        // `Fmtp::equal` compares case-sensitively, so a case-only difference is not an equal
        // match. No codec is lost: the compatible tier compares case-insensitively and returns
        // the matched entry.
        let (matched, match_type) = codec_parameters_fuzzy_search(
            &codec(
                "video/h264",
                90000,
                0,
                "level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42E01F",
            )
            .rtp_codec,
            &[codec(
                "video/h264",
                90000,
                0,
                "level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f",
            )],
        );
        assert_eq!(match_type, CodecMatch::Exact);
        assert_eq!(
            matched.rtp_codec.sdp_fmtp_line,
            "level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f"
        );

        let (matched, match_type) = codec_parameters_fuzzy_search(
            &codec("audio/foo", 48000, 2, "mode=Wideband").rtp_codec,
            &[codec("audio/foo", 48000, 2, "mode=wideband")],
        );
        assert_eq!(match_type, CodecMatch::Exact);
        assert_eq!(matched.rtp_codec.sdp_fmtp_line, "mode=wideband");
    }

    #[test]
    fn equal_fmtp_takes_the_case_into_account() {
        // An equal match is strictly equal: the same parameters in another case are only a
        // compatible match, so an entry that spells them like the offer does is preferred.
        let haystack = [
            codec("audio/foo", 48000, 2, "mode=Wideband"),
            codec("audio/foo", 48000, 2, "mode=wideband"),
        ];
        let (matched, match_type) = codec_parameters_fuzzy_search(
            &codec("audio/foo", 48000, 2, "mode=wideband").rtp_codec,
            &haystack,
        );
        assert_eq!(match_type, CodecMatch::Exact);
        assert_eq!(matched.rtp_codec.sdp_fmtp_line, "mode=wideband");
    }

    #[test]
    fn the_matched_codec_is_returned_not_the_needle() {
        let haystack = [codec("audio/telephone-event", 8000, 0, "")];
        let needle = codec("audio/telephone-event", 8000, 0, "");
        let (matched, match_type) = codec_parameters_fuzzy_search(&needle.rtp_codec, &haystack);
        assert_eq!(match_type, CodecMatch::Exact);
        assert_eq!(matched.rtp_codec, haystack[0].rtp_codec);
    }
}

#[cfg(test)]
mod audio_red_test {
    use super::*;

    fn codec(name: &str, payload_type: PayloadType, fmtp: &str) -> RTCRtpCodecParameters {
        RTCRtpCodecParameters {
            rtp_codec: RTCRtpCodec {
                mime_type: format!("audio/{name}"),
                clock_rate: 8000,
                channels: 1,
                sdp_fmtp_line: fmtp.to_owned(),
                rtcp_feedback: vec![],
            },
            payload_type,
        }
    }

    #[test]
    fn red_without_a_format_matches_only_red_with_a_valid_one() {
        let needle = codec("red", 0, "").rtp_codec;
        let find = |fmtps: &[&str]| {
            let haystack: Vec<_> = (60..)
                .zip(fmtps)
                .map(|(payload_type, fmtp)| codec("red", payload_type, fmtp))
                .collect();
            let (found, match_type) = codec_parameters_fuzzy_search(&needle, &haystack);
            (match_type != CodecMatch::None).then_some(found.payload_type)
        };
        assert_eq!(find(&["", "0/x", "0/0"]), Some(62));
        assert_eq!(find(&["", "0/x"]), None);
    }

    #[test]
    fn red_cannot_wrap_red_or_another_clock_rate() {
        let mut available = vec![
            codec("PCMU", 0, ""),
            codec("red", 63, "0/0"),
            codec("opus", 111, ""),
        ];
        available[2].rtp_codec.clock_rate = 48000;
        let present = |fmtp| red_primaries_present(&codec("red", 62, fmtp).rtp_codec, &available);
        assert!(present("0/0"));
        assert!(!present("63/63"));
        assert!(!present("0/63"));
        assert!(!present("111/111"));
    }
}
