use crate::media_stream::MediaStreamTrackId;
use crate::media_stream::track::MediaStreamTrack;
use crate::peer_connection::configuration::interceptor_registry::create_stream_info;
use crate::peer_connection::configuration::media_engine::MediaEngine;
use crate::rtp_transceiver::direction::RTCRtpTransceiverDirection;
use crate::rtp_transceiver::rtp_receiver::rtp_contributing_source::{
    RTCRtpContributingSource, RTCRtpSynchronizationSource,
};
use crate::rtp_transceiver::rtp_sender::rtp_capabilities::RTCRtpCapabilities;
use crate::rtp_transceiver::rtp_sender::rtp_codec::{
    CodecMatch, RtpCodecKind, codec_parameters_fuzzy_search, find_fec_payload_type,
    find_matching_audio_red, find_rtx_payload_type, is_audio_red, is_repair_codec,
    parse_red_payload_types, parse_rtx_apt, red_primaries_present, resolve_red_primary_in_haystack,
};
use crate::rtp_transceiver::rtp_sender::rtp_codec_parameters::RTCRtpCodecParameters;
use crate::rtp_transceiver::rtp_sender::rtp_coding_parameters::RTCRtpCodingParameters;
use crate::rtp_transceiver::rtp_sender::rtp_header_extension_capability::RTCRtpHeaderExtensionCapability;
use crate::rtp_transceiver::rtp_sender::rtp_receiver_parameters::RTCRtpReceiveParameters;
use crate::rtp_transceiver::rtp_sender::{RTCRtpCodec, RTCRtpHeaderExtensionParameters};
use crate::rtp_transceiver::{PayloadType, SSRC};
use interceptor::{Interceptor, StreamInfo};
use shared::error::Result;
use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// RTPReceiver allows an application to inspect the receipt of a TrackRemote
///
/// ## Specifications
///
/// * [MDN]
/// * [W3C]
///
/// [MDN]: https://developer.mozilla.org/en-US/docs/Web/API/RTCRtpReceiver
/// [W3C]: https://www.w3.org/TR/webrtc/#rtcrtpreceiver-interface
#[derive(Default, Debug, Clone)]
pub(crate) struct RTCRtpReceiverInternal {
    kind: RtpCodecKind,
    track: MediaStreamTrack,
    contributing_sources: Vec<RTCRtpContributingSource>,
    synchronization_sources: Vec<RTCRtpSynchronizationSource>,
    jitter_buffer_target: Duration,

    receive_codings: Vec<RTCRtpCodingParameters>,
    receive_codecs: Vec<RTCRtpCodecParameters>,
    /// Whether `receive_codecs` came from the application's preferences, which nothing is added to.
    codecs_as_given: bool,

    last_returned_parameters: Option<RTCRtpReceiveParameters>,

    remote_track: RemoteTrackState,

    learned_stream: LearnedStream,

    /// The streams as the interceptors know them.
    bound_streams: Vec<StreamInfo>,
}

/// The stream of a media section that declares neither SSRC nor RID, learned from RTP.
///
/// Nothing announces that its sender moved to another SSRC, so another stream of the section may
/// be the replacement, or a late packet of the stream it replaced, or a second one sent alongside.
#[derive(Default, Debug, Clone)]
struct LearnedStream {
    /// The receiver's SSRC, if it has one, came from RTP. One the SDP declares is never replaced.
    from_rtp: bool,
    /// The section was negotiated again since the SSRC was learned, so a new one may follow.
    renegotiated: bool,
    /// SSRCs that were replaced, or seen alongside the current one: not new when they show up.
    passed_over: VecDeque<SSRC>,
    /// The one of those that is sending while the current stream is silent.
    returning: Option<ReturningStream>,
}

/// A passed over SSRC on probation: after a pause its packets may just be late ones.
#[derive(Debug, Clone)]
struct ReturningStream {
    ssrc: SSRC,
    /// When the last packet that counted arrived.
    last_counted: Instant,
    /// The newest packet, counted or not.
    last_sequence_number: u16,
    packets: usize,
}

/// A returning SSRC is on probation until it has sent this many packets, each newer than the ones
/// before, as RFC 3550 appendix A.1 has a new source do, ...
const RETURNING_STREAM_PACKETS: usize = 5;
/// ... counting only those at least this long after the last one counted, so that late packets
/// released in a burst count as one, ...
const RETURNING_STREAM_INTERVAL: Duration = Duration::from_millis(50);
/// ... and without a gap this long, so that neither do single late packets.
const RETURNING_STREAM_MAX_GAP: Duration = Duration::from_secs(1);

/// How many SSRCs `LearnedStream::passed_over` remembers.
const MAX_PASSED_OVER_SSRCS: usize = 16;

/// Where the receiver's track is in its life, as the application has been told it.
///
/// Only a track the application has seen open is muted, unmuted or ended, since `OnOpen` is what
/// introduces a track to the application.
#[derive(Default, Debug, Clone, Copy)]
struct RemoteTrackState {
    opened: bool,
    muted: bool,
    ended: bool,
}

impl RTCRtpReceiverInternal {
    pub(crate) fn new(kind: RtpCodecKind, receive_codings: Vec<RTCRtpCodingParameters>) -> Self {
        Self {
            kind,
            track: Default::default(),
            contributing_sources: vec![],
            synchronization_sources: vec![],
            jitter_buffer_target: Default::default(),
            receive_codings,

            receive_codecs: vec![],
            codecs_as_given: false,
            last_returned_parameters: None,
            remote_track: RemoteTrackState::default(),
            learned_stream: LearnedStream::default(),
            bound_streams: vec![],
        }
    }

    pub(crate) fn kind(&self) -> RtpCodecKind {
        self.kind
    }

    pub(crate) fn track(&self) -> &MediaStreamTrack {
        &self.track
    }

    pub(crate) fn track_mut(&mut self) -> &mut MediaStreamTrack {
        &mut self.track
    }

    /// Records that the application was told the track opened.
    pub(crate) fn track_opened(&mut self) {
        self.remote_track.opened = true;
    }

    /// Ends the track (W3C webrtc-pc, "stop sending and receiving"), returning its id if the
    /// application should be told. A track ends once.
    pub(crate) fn end_track(&mut self) -> Option<MediaStreamTrackId> {
        let state = &mut self.remote_track;
        let notify = state.opened && !state.ended;
        state.ended = true;
        notify.then(|| self.track.track_id().clone())
    }

    /// Mutes a live track (W3C webrtc-pc, "process the removal of a remote track", and an RTCP
    /// BYE), returning its id if it was not muted already.
    pub(crate) fn mute_track(&mut self) -> Option<MediaStreamTrackId> {
        let state = &mut self.remote_track;
        if !state.opened || state.ended || state.muted {
            return None;
        }
        state.muted = true;
        Some(self.track.track_id().clone())
    }

    /// Unmutes a muted, live track, returning its id if it was muted.
    pub(crate) fn unmute_track(&mut self) -> Option<MediaStreamTrackId> {
        let state = &mut self.remote_track;
        if !state.muted || state.ended {
            return None;
        }
        state.muted = false;
        Some(self.track.track_id().clone())
    }

    /// Whether the track is muted and not ended.
    pub(crate) fn track_muted(&self) -> bool {
        self.remote_track.muted && !self.remote_track.ended
    }

    pub(crate) fn get_capabilities(
        &self,
        kind: RtpCodecKind,
        media_engine: &MediaEngine,
    ) -> Option<RTCRtpCapabilities> {
        if kind == RtpCodecKind::Unspecified {
            return None;
        }

        let rtp_parameters =
            media_engine.get_rtp_parameters_by_kind(kind, RTCRtpTransceiverDirection::Recvonly);

        Some(RTCRtpCapabilities {
            codecs: media_engine
                .registered_codecs_by_kind(kind)
                .iter()
                .map(|codec| codec.rtp_codec.clone())
                .collect(),
            header_extensions: rtp_parameters
                .header_extensions
                .into_iter()
                .map(|h| RTCRtpHeaderExtensionCapability { uri: h.uri })
                .collect(),
        })
    }

    pub(crate) fn get_parameters(
        &mut self,
        media_engine: &MediaEngine,
    ) -> &RTCRtpReceiveParameters {
        if self.last_returned_parameters.is_none() {
            let mut rtp_parameters = media_engine
                .get_rtp_parameters_by_kind(self.kind(), RTCRtpTransceiverDirection::Recvonly);

            rtp_parameters.codecs = if self.codecs_as_given {
                self.receive_codecs.clone()
            } else {
                RTCRtpReceiverInternal::get_codecs(&self.receive_codecs, self.kind(), media_engine)
            };

            self.last_returned_parameters = Some(RTCRtpReceiveParameters { rtp_parameters });
        }

        self.last_returned_parameters.as_ref().unwrap()
    }

    pub(crate) fn get_contributing_sources(
        &self,
    ) -> impl Iterator<Item = &RTCRtpContributingSource> {
        self.contributing_sources.iter()
    }

    pub(crate) fn get_synchronization_sources(
        &self,
    ) -> impl Iterator<Item = &RTCRtpSynchronizationSource> {
        self.synchronization_sources.iter()
    }

    pub(crate) fn get_codecs(
        codecs: &[RTCRtpCodecParameters],
        kind: RtpCodecKind,
        media_engine: &MediaEngine,
    ) -> Vec<RTCRtpCodecParameters> {
        let media_engine_codecs = media_engine.get_codecs_by_kind(kind);
        if codecs.is_empty() {
            return media_engine_codecs
                .iter()
                .filter(|c| {
                    !is_audio_red(&c.rtp_codec)
                        || red_primaries_present(&c.rtp_codec, &media_engine_codecs)
                })
                .cloned()
                .collect();
        }
        let registered_codecs = media_engine.registered_codecs_by_kind(kind);
        let mut filtered_codecs: Vec<RTCRtpCodecParameters> = vec![];
        for codec in codecs {
            if is_audio_red(&codec.rtp_codec) {
                let codec = &codec.rtp_codec;
                if let Some(red) =
                    find_matching_audio_red(codec, &media_engine_codecs, registered_codecs)
                {
                    // `red` already lives in `media_engine_codecs`'s payload-type namespace; do
                    // not re-translate its fmtp through `registered_codecs`.
                    if red_primaries_present(&red.rtp_codec, &media_engine_codecs)
                        && let Some(pts) = parse_red_payload_types(&red.rtp_codec.sdp_fmtp_line)
                    {
                        if !filtered_codecs
                            .iter()
                            .any(|c| c.payload_type == red.payload_type)
                        {
                            filtered_codecs.push(red);
                        }
                        for pt in pts {
                            if !filtered_codecs.iter().any(|c| c.payload_type == pt)
                                && let Some(primary) =
                                    media_engine_codecs.iter().find(|c| c.payload_type == pt)
                            {
                                filtered_codecs.push(primary.clone());
                            }
                        }
                    }
                } else if let Some(pts) = parse_red_payload_types(&codec.sdp_fmtp_line) {
                    // The peer declined RED in favor of codecs it wraps: keep those that are
                    // negotiated so answers and sender parameters remain valid.
                    for pt in pts.into_iter().filter_map(|pt| {
                        resolve_red_primary_in_haystack(pt, &media_engine_codecs, registered_codecs)
                    }) {
                        if !filtered_codecs.iter().any(|c| c.payload_type == pt)
                            && let Some(primary) =
                                media_engine_codecs.iter().find(|c| c.payload_type == pt)
                        {
                            filtered_codecs.push(primary.clone());
                        }
                    }
                }
                continue;
            }
            let (c, match_type) =
                codec_parameters_fuzzy_search(&codec.rtp_codec, &media_engine_codecs);
            if match_type != CodecMatch::None {
                filtered_codecs.push(c);
            }
        }

        // `codecs` were derived from a track's encodings or from a remote description, not set by
        // the application: `codec_preferences` applies those as they are given.
        //
        // Repair codecs survive the filter. They are not alternative media formats to choose
        // between — they accompany whichever primary was chosen — and a track's encodings do not
        // name them, so dropping them here would produce an offer no peer can act on:
        // an `a=ssrc-group:FEC-FR` naming a repair SSRC with no `a=rtpmap:<pt> flexfec-03/90000`
        // to give it a format, and likewise `a=ssrc-group:FID` with no `rtx` codec.
        for codec in &media_engine_codecs {
            if !is_repair_codec(&codec.rtp_codec)
                || filtered_codecs
                    .iter()
                    .any(|filtered| filtered.payload_type == codec.payload_type)
            {
                continue;
            }

            // An RTX codec repairs one specific primary (RFC 4588 `apt`), so it belongs here only
            // when that primary survived.
            if let Some(apt) = parse_rtx_apt(&codec.rtp_codec.sdp_fmtp_line)
                && !filtered_codecs
                    .iter()
                    .any(|filtered| filtered.payload_type == apt)
            {
                continue;
            }

            // Audio RED names the payload types it wraps in `sdp_fmtp_line` (RFC 2198 §5); keep
            // it only when its fmtp is valid and every referenced codec survived.
            if is_audio_red(&codec.rtp_codec)
                && !red_primaries_present(&codec.rtp_codec, &filtered_codecs)
            {
                continue;
            }

            filtered_codecs.push(codec.clone());
        }

        filtered_codecs
    }

    pub(crate) fn get_coding_parameters(&self) -> &[RTCRtpCodingParameters] {
        &self.receive_codings
    }

    pub(crate) fn get_coding_parameter_mut_by_rid(
        &mut self,
        rid: &str,
    ) -> Option<&mut RTCRtpCodingParameters> {
        self.receive_codings
            .iter_mut()
            .find(|coding| coding.rid.as_deref() == Some(rid))
    }

    pub(crate) fn set_coding_parameters(&mut self, receive_codings: Vec<RTCRtpCodingParameters>) {
        self.receive_codings = receive_codings;
        //TODO: if get_parameters is changed to use receive_codings to return it in RTCRtpReceiveParameters
        // self.last_returned_parameters = None;
    }

    pub(crate) fn get_codec_preferences(&self) -> &[RTCRtpCodecParameters] {
        &self.receive_codecs
    }

    /// Sets the codecs to receive. `as_given` is whether they came from the application's
    /// preferences, so that its parameters list them without the media engine's repair codecs.
    pub(crate) fn set_codecs(&mut self, codecs: Vec<RTCRtpCodecParameters>, as_given: bool) {
        self.receive_codecs = codecs;
        self.codecs_as_given = as_given;
        self.last_returned_parameters = None;
    }

    pub(crate) fn set_track(&mut self, track: MediaStreamTrack) {
        self.track = track;
    }

    /// Records whether the remote description just applied names the section's stream, by SSRC or
    /// RID, or leaves it to be learned from RTP.
    pub(crate) fn set_stream_declared(&mut self, declared: bool) {
        if declared {
            self.learned_stream = LearnedStream::default();
        } else {
            self.learned_stream.from_rtp = true;
            self.learned_stream.renegotiated = self.learned_ssrc().is_some();
        }
    }

    /// The SSRC learned from RTP for a section that declares neither SSRC nor RID.
    pub(crate) fn learned_ssrc(&self) -> Option<SSRC> {
        match self.receive_codings.as_slice() {
            [coding] if self.learned_stream.from_rtp && coding.rid.is_none() => coding.ssrc,
            _ => None,
        }
    }

    /// Whether the packet of `ssrc` lets it replace the learned SSRC. `is_silent` is whether the
    /// current stream has stopped sending: then any new stream may, and otherwise only one first
    /// seen after the section was negotiated again. An SSRC turned down is remembered as not new;
    /// it may only while the current stream is silent, and once it proves to be sending again.
    pub(crate) fn may_replace_learned_ssrc(
        &mut self,
        now: Instant,
        ssrc: SSRC,
        sequence_number: u16,
        is_silent: bool,
    ) -> bool {
        if !is_silent {
            self.learned_stream.returning = None;
        }
        if self.learned_stream.passed_over.contains(&ssrc) {
            return is_silent && self.has_returned(now, ssrc, sequence_number);
        }
        if is_silent {
            return true;
        }
        if !self.learned_stream.renegotiated {
            self.pass_over(ssrc);
        }
        self.learned_stream.renegotiated
    }

    /// Counts a packet of a passed over SSRC. Returns whether its probation is over.
    fn has_returned(&mut self, now: Instant, ssrc: SSRC, sequence_number: u16) -> bool {
        let returning = &mut self.learned_stream.returning;
        if let Some(stream) = returning
            && stream.ssrc == ssrc
            && now.saturating_duration_since(stream.last_counted) < RETURNING_STREAM_MAX_GAP
        {
            let ahead = sequence_number.wrapping_sub(stream.last_sequence_number);
            if ahead != 0 && ahead < 1 << 15 {
                stream.last_sequence_number = sequence_number;
                if now.saturating_duration_since(stream.last_counted) >= RETURNING_STREAM_INTERVAL {
                    stream.last_counted = now;
                    stream.packets += 1;
                }
            }
            return stream.packets >= RETURNING_STREAM_PACKETS;
        }
        *returning = Some(ReturningStream {
            ssrc,
            last_counted: now,
            last_sequence_number: sequence_number,
            packets: 1,
        });
        false
    }

    /// Makes `ssrc` the learned SSRC, in place of the current one if any.
    pub(crate) fn learn_ssrc(&mut self, ssrc: SSRC) {
        if let Some(replaced) = self.learned_ssrc() {
            self.pass_over(replaced);
        }
        self.learned_stream.passed_over.retain(|s| *s != ssrc);
        self.learned_stream.returning = None;
        self.learned_stream.from_rtp = true;
        self.learned_stream.renegotiated = false;
        self.set_coding_parameters(vec![RTCRtpCodingParameters {
            rid: None,
            ssrc: Some(ssrc),
            rtx: None,
            fec: None,
        }]);
    }

    fn pass_over(&mut self, ssrc: SSRC) {
        let passed_over = &mut self.learned_stream.passed_over;
        if passed_over.len() == MAX_PASSED_OVER_SSRCS {
            passed_over.pop_front();
        }
        passed_over.push_back(ssrc);
    }

    pub(crate) fn stop(
        &mut self,
        media_engine: &MediaEngine,
        interceptor: &mut dyn Interceptor,
    ) -> Result<()> {
        self.interceptor_remote_streams_op(media_engine, interceptor, false);

        Ok(())
    }

    /// Binds or unbinds one remote stream, optionally carrying its repair-flow associations.
    ///
    /// RTX ([RFC 4588]) and FEC ([RFC 8888]/FlexFEC) both repair a media stream from a *separate*
    /// SSRC, so both are described the same way: the association travels on the media stream's
    /// `StreamInfo`, telling an interceptor which SSRC carries repair for it. This mirrors what
    /// the sender side already does in `interceptor_local_streams_op`.
    ///
    /// [RFC 4588]: https://datatracker.ietf.org/doc/html/rfc4588
    /// [RFC 8888]: https://datatracker.ietf.org/doc/html/rfc8888
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn interceptor_remote_stream_op(
        interceptor: &mut dyn Interceptor,
        is_binding: bool,
        ssrc: SSRC,
        ssrc_rtx: Option<SSRC>,
        ssrc_fec: Option<SSRC>,
        payload_type: PayloadType,
        payload_type_rtx: Option<PayloadType>,
        payload_type_fec: Option<PayloadType>,
        rtp_codec: &RTCRtpCodec,
        header_extensions: &[RTCRtpHeaderExtensionParameters],
    ) {
        let stream_info = create_stream_info(
            ssrc,
            ssrc_rtx,
            ssrc_fec,
            payload_type,
            payload_type_rtx,
            payload_type_fec,
            rtp_codec,
            header_extensions,
        );

        if is_binding {
            interceptor.bind_remote_stream(&stream_info);
        } else {
            interceptor.unbind_remote_stream(&stream_info);
        }
    }

    pub(crate) fn interceptor_remote_streams_op(
        &mut self,
        media_engine: &MediaEngine,
        interceptor: &mut dyn Interceptor,
        is_binding: bool,
    ) {
        let streams = self.remote_streams(media_engine);
        for stream in &streams {
            if is_binding {
                interceptor.bind_remote_stream(stream);
            } else {
                interceptor.unbind_remote_stream(stream);
            }
        }
        self.bound_streams = if is_binding { streams } else { vec![] };
    }

    /// Records that the streams found so far are bound as the parameters describe them.
    pub(crate) fn set_remote_streams_bound(&mut self, media_engine: &MediaEngine) {
        self.bound_streams = self.remote_streams(media_engine);
    }

    /// Binds the streams again that a negotiation changed, such as their RTCP feedback, and unbinds
    /// repair streams that it left out.
    pub(crate) fn rebind_remote_streams(
        &mut self,
        media_engine: &MediaEngine,
        interceptor: &mut dyn Interceptor,
    ) {
        let streams = self.remote_streams(media_engine);
        for bound in &self.bound_streams {
            if !streams.iter().any(|stream| stream.ssrc == bound.ssrc) {
                interceptor.unbind_remote_stream(bound);
            }
        }
        for stream in &streams {
            if !self.bound_streams.contains(stream) {
                interceptor.bind_remote_stream(stream);
            }
        }
        self.bound_streams = streams;
    }

    /// The streams found so far. A stream whose codec is no longer negotiated is taken to go on with
    /// the first one that is.
    fn remote_streams(&mut self, media_engine: &MediaEngine) -> Vec<StreamInfo> {
        let parameters = self.get_parameters(media_engine).clone();
        let codecs = &parameters.rtp_parameters.codecs;
        let header_extensions = &parameters.rtp_parameters.header_extensions;
        let mut streams = vec![];

        for coding in self.track().codings() {
            let Some(ssrc) = coding.rtp_coding_parameters.ssrc else {
                continue;
            };
            // Not found yet: the first RTP packet names the codec.
            let Some(codec) = &coding.codec else {
                continue;
            };
            let (codec, match_type) = codec_parameters_fuzzy_search(codec, codecs);
            let codec = if match_type != CodecMatch::None {
                codec
            } else if let Some(codec) = codecs.iter().find(|c| !is_repair_codec(&c.rtp_codec)) {
                codec.clone()
            } else {
                continue;
            };

            // Both halves or neither, for each repair flow: a repair SSRC whose payload type
            // was never negotiated is not a usable association, and a half-filled one would
            // open an interceptor's bind gate on a flow it cannot actually demultiplex.
            let rtx = coding.rtp_coding_parameters.rtx.as_ref().and_then(|rtx| {
                find_rtx_payload_type(codec.payload_type, codecs)
                    .map(|payload_type| (rtx.ssrc, payload_type))
            });
            let fec = coding.rtp_coding_parameters.fec.as_ref().and_then(|fec| {
                find_fec_payload_type(codecs).map(|payload_type| (fec.ssrc, payload_type))
            });

            streams.push(create_stream_info(
                ssrc,
                rtx.map(|(ssrc_rtx, _)| ssrc_rtx),
                fec.map(|(ssrc_fec, _)| ssrc_fec),
                codec.payload_type,
                rtx.map(|(_, payload_type_rtx)| payload_type_rtx),
                fec.map(|(_, payload_type_fec)| payload_type_fec),
                &codec.rtp_codec,
                header_extensions,
            ));

            // Each repair flow is also bound in its own right, as it has been: it is a real
            // RTP stream with its own SSRC and sequence-number space, and an interceptor that
            // tracks arrival needs to know it exists. RTX and FEC are treated identically
            // here — they are the same shape of thing.
            for (ssrc, payload_type) in [rtx, fec].into_iter().flatten() {
                streams.push(create_stream_info(
                    ssrc,
                    None,
                    None,
                    payload_type,
                    None,
                    None,
                    &codec.rtp_codec,
                    header_extensions,
                ));
            }
        }
        streams
    }
}

#[cfg(test)]
mod repair_association_test {
    //! Repair-flow associations on remote streams (FEC-PRE-01).
    //!
    //! RTX ([RFC 4588]) and FEC (FlexFEC) both repair a media stream from a **separate SSRC**, so
    //! both are described the same way: the association travels on the media stream's
    //! `StreamInfo`. A receive-side FEC interceptor binds on the media stream and gates on the
    //! FEC SSRC and payload type both being present — so an association that never arrives means
    //! the interceptor silently never binds, which is invisible until recovery quietly does not
    //! happen.
    //!
    //! [RFC 4588]: https://datatracker.ietf.org/doc/html/rfc4588

    // Imported explicitly rather than with `use super::*`: the parent module has
    // `shared::error::Result` in scope, and the interceptor macros generate `Result<_, _>`.
    use super::{RTCRtpReceiverInternal, RtpCodecKind};
    use crate::media_stream::track::MediaStreamTrack;
    use crate::peer_connection::configuration::media_engine::{
        MIME_TYPE_FLEX_FEC03, MIME_TYPE_RTX, MIME_TYPE_VP8, MediaEngine,
    };
    use crate::rtp_transceiver::rtp_sender::rtp_codec_parameters::RTCRtpCodecParameters;
    use crate::rtp_transceiver::rtp_sender::rtp_coding_parameters::RTCRtpCodingParameters;
    use crate::rtp_transceiver::rtp_sender::rtp_encoding_parameters::RTCRtpEncodingParameters;
    use crate::rtp_transceiver::rtp_sender::{
        RTCRtpCodec, RTCRtpFecParameters, RTCRtpRtxParameters,
    };
    use crate::rtp_transceiver::{PayloadType, SSRC};
    use interceptor::{Interceptor, StreamInfo, TaggedInterceptorEvent, TaggedPacket};
    use sansio::Protocol;
    use shared::error::Error;
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};
    use std::time::Instant;

    /// Records every remote stream bound and unbound, so a test can assert what the chain was
    /// told rather than what the caller intended.
    #[derive(Default)]
    struct Recorder {
        bound: Arc<Mutex<Vec<StreamInfo>>>,
        unbound: Arc<Mutex<Vec<StreamInfo>>>,
        read_queue: VecDeque<TaggedPacket>,
        write_queue: VecDeque<TaggedPacket>,
    }

    impl Protocol<TaggedPacket, TaggedPacket, TaggedInterceptorEvent> for Recorder {
        type Rout = TaggedPacket;
        type Wout = TaggedPacket;
        type Eout = TaggedInterceptorEvent;
        type Error = Error;
        type Time = Instant;

        fn handle_read(&mut self, msg: TaggedPacket) -> Result<(), Self::Error> {
            self.read_queue.push_back(msg);
            Ok(())
        }

        fn poll_read(&mut self) -> Option<Self::Rout> {
            self.read_queue.pop_front()
        }

        fn handle_write(&mut self, msg: TaggedPacket) -> Result<(), Self::Error> {
            self.write_queue.push_back(msg);
            Ok(())
        }

        fn poll_write(&mut self) -> Option<Self::Wout> {
            self.write_queue.pop_front()
        }
    }

    impl Interceptor for Recorder {
        fn bind_local_stream(&mut self, _info: &StreamInfo) {}
        fn unbind_local_stream(&mut self, _info: &StreamInfo) {}

        fn bind_remote_stream(&mut self, info: &StreamInfo) {
            self.bound.lock().unwrap().push(info.clone());
        }

        fn unbind_remote_stream(&mut self, info: &StreamInfo) {
            self.unbound.lock().unwrap().push(info.clone());
        }
    }

    fn codec(payload_type: PayloadType, mime_type: &str, fmtp: &str) -> RTCRtpCodecParameters {
        RTCRtpCodecParameters {
            rtp_codec: RTCRtpCodec {
                mime_type: mime_type.to_owned(),
                clock_rate: 90000,
                channels: 0,
                sdp_fmtp_line: fmtp.to_owned(),
                rtcp_feedback: vec![],
            },
            payload_type,
        }
    }

    /// A media engine offering VP8, its RTX form, and FlexFEC-03.
    ///
    /// FlexFEC is registered explicitly rather than relying on defaults: `register_default_codecs`
    /// does not offer it yet (that is P3A-05, gated on recovery actually working), so a test that
    /// assumed the default would be asserting on a codec the engine never had.
    fn media_engine() -> MediaEngine {
        let mut media_engine = MediaEngine::default();
        media_engine
            .register_codec(codec(96, MIME_TYPE_VP8, ""), RtpCodecKind::Video)
            .expect("vp8");
        media_engine
            .register_codec(codec(97, MIME_TYPE_RTX, "apt=96"), RtpCodecKind::Video)
            .expect("rtx");
        media_engine
            .register_codec(codec(98, MIME_TYPE_FLEX_FEC03, ""), RtpCodecKind::Video)
            .expect("flexfec");
        media_engine
    }

    /// A media engine that never negotiated FlexFEC.
    fn media_engine_without_fec() -> MediaEngine {
        let mut media_engine = MediaEngine::default();
        media_engine
            .register_codec(codec(96, MIME_TYPE_VP8, ""), RtpCodecKind::Video)
            .expect("vp8");
        media_engine
    }

    fn encoding(
        rid: &str,
        ssrc: SSRC,
        rtx_ssrc: Option<SSRC>,
        fec_ssrc: Option<SSRC>,
    ) -> RTCRtpEncodingParameters {
        RTCRtpEncodingParameters {
            rtp_coding_parameters: RTCRtpCodingParameters {
                rid: (!rid.is_empty()).then(|| rid.to_owned()),
                ssrc: Some(ssrc),
                rtx: rtx_ssrc.map(|ssrc| RTCRtpRtxParameters { ssrc }),
                fec: fec_ssrc.map(|ssrc| RTCRtpFecParameters { ssrc }),
            },
            codec: Some(RTCRtpCodec {
                mime_type: MIME_TYPE_VP8.to_owned(),
                clock_rate: 90000,
                channels: 0,
                sdp_fmtp_line: String::new(),
                rtcp_feedback: vec![],
            }),
            ..Default::default()
        }
    }

    /// Runs the bind (or unbind) pass and returns what the chain was told.
    fn run(
        media_engine: &MediaEngine,
        encodings: Vec<RTCRtpEncodingParameters>,
        is_binding: bool,
    ) -> Vec<StreamInfo> {
        let bound = Arc::new(Mutex::new(Vec::new()));
        let unbound = Arc::new(Mutex::new(Vec::new()));
        let mut interceptor = Recorder {
            bound: Arc::clone(&bound),
            unbound: Arc::clone(&unbound),
            ..Default::default()
        };

        let codings = encodings
            .iter()
            .map(|e| e.rtp_coding_parameters.clone())
            .collect();
        let mut receiver = RTCRtpReceiverInternal::new(RtpCodecKind::Video, codings);
        receiver.set_track(MediaStreamTrack::new(
            "stream".to_owned(),
            "track".to_owned(),
            "label".to_owned(),
            RtpCodecKind::Video,
            encodings,
        ));

        receiver.interceptor_remote_streams_op(media_engine, &mut interceptor, is_binding);

        let recorded = if is_binding { bound } else { unbound };
        let recorded = recorded.lock().unwrap().clone();
        recorded
    }

    fn primary(streams: &[StreamInfo], ssrc: SSRC) -> &StreamInfo {
        streams
            .iter()
            .find(|info| info.ssrc == ssrc)
            .unwrap_or_else(|| panic!("no stream bound for ssrc {ssrc}; bound: {streams:?}"))
    }

    /// The gap FEC-PRE-01 closes: without this the FEC fields are `None` and a receive-side FEC
    /// interceptor never binds.
    #[test]
    fn the_media_stream_carries_its_fec_association() {
        let streams = run(
            &media_engine(),
            vec![encoding("", 1000, None, Some(3000))],
            true,
        );

        let media = primary(&streams, 1000);
        assert_eq!(
            Some(3000),
            media.ssrc_fec,
            "the media stream must name the SSRC carrying its repair packets"
        );
        assert_eq!(
            Some(98),
            media.payload_type_fec,
            "and the FlexFEC payload type, which is the other half of the interceptor's gate"
        );
    }

    /// RTX and FEC are the same shape of thing — a repair flow on its own SSRC — and are reported
    /// identically. This is the property that keeps the two paths from drifting apart.
    #[test]
    fn rtx_and_fec_associations_are_reported_the_same_way() {
        let streams = run(
            &media_engine(),
            vec![encoding("", 1000, Some(2000), Some(3000))],
            true,
        );

        let media = primary(&streams, 1000);
        assert_eq!(
            (Some(2000), Some(97)),
            (media.ssrc_rtx, media.payload_type_rtx)
        );
        assert_eq!(
            (Some(3000), Some(98)),
            (media.ssrc_fec, media.payload_type_fec)
        );

        // Each repair flow is also bound in its own right, as a real RTP stream with its own
        // sequence-number space — again, both the same way.
        assert!(
            streams.iter().any(|info| info.ssrc == 2000),
            "the RTX flow is bound: {streams:?}"
        );
        assert!(
            streams.iter().any(|info| info.ssrc == 3000),
            "the FEC flow is bound: {streams:?}"
        );
    }

    /// Both halves or neither. A repair SSRC whose payload type was never negotiated is not a
    /// usable association: reporting the SSRC alone would open an interceptor's bind gate on a
    /// flow it cannot demultiplex.
    #[test]
    fn a_repair_ssrc_without_a_negotiated_payload_type_is_not_reported() {
        let streams = run(
            &media_engine_without_fec(),
            vec![encoding("", 1000, None, Some(3000))],
            true,
        );

        let media = primary(&streams, 1000);
        assert_eq!(None, media.ssrc_fec, "no FlexFEC codec was negotiated");
        assert_eq!(None, media.payload_type_fec);
        assert!(
            !streams.iter().any(|info| info.ssrc == 3000),
            "and the unusable repair flow is not bound either: {streams:?}"
        );
    }

    /// Simulcast: every layer has its own repair flow, so the association must be resolved per
    /// coding. Sharing one would point recovery at another layer's packets.
    #[test]
    fn each_simulcast_layer_carries_its_own_repair_flow() {
        let streams = run(
            &media_engine(),
            vec![
                encoding("hi", 1000, Some(2000), Some(3000)),
                encoding("lo", 1001, Some(2001), Some(3001)),
            ],
            true,
        );

        assert_eq!(Some(3000), primary(&streams, 1000).ssrc_fec);
        assert_eq!(Some(3001), primary(&streams, 1001).ssrc_fec);
        assert_eq!(Some(2000), primary(&streams, 1000).ssrc_rtx);
        assert_eq!(Some(2001), primary(&streams, 1001).ssrc_rtx);
    }

    /// Unbinding must describe the same streams binding did, or an interceptor keyed on the
    /// association cannot clean up what it created.
    #[test]
    fn unbinding_reports_the_same_associations() {
        let encodings = vec![encoding("", 1000, Some(2000), Some(3000))];
        let bound = run(&media_engine(), encodings.clone(), true);
        let unbound = run(&media_engine(), encodings, false);

        assert_eq!(
            bound.len(),
            unbound.len(),
            "every bound stream is unbound: bound={bound:?} unbound={unbound:?}"
        );
        let bound_media = primary(&bound, 1000);
        let unbound_media = primary(&unbound, 1000);
        assert_eq!(bound_media.ssrc_fec, unbound_media.ssrc_fec);
        assert_eq!(bound_media.payload_type_fec, unbound_media.payload_type_fec);
        assert_eq!(bound_media.ssrc_rtx, unbound_media.ssrc_rtx);
    }

    /// A stream with no repair flows reports none — the association fields are not filled in
    /// speculatively from whatever the media engine happens to offer.
    #[test]
    fn a_stream_without_repair_flows_reports_no_association() {
        let streams = run(&media_engine(), vec![encoding("", 1000, None, None)], true);

        assert_eq!(
            1,
            streams.len(),
            "only the media stream is bound: {streams:?}"
        );
        let media = primary(&streams, 1000);
        assert_eq!(None, media.ssrc_fec);
        assert_eq!(None, media.payload_type_fec);
        assert_eq!(None, media.ssrc_rtx);
        assert_eq!(None, media.payload_type_rtx);
    }

    #[test]
    fn rebind_keeps_opus_red_clock_rate_when_pcmu_red_precedes_it() {
        use crate::peer_connection::configuration::media_engine::{
            MIME_TYPE_OPUS, MIME_TYPE_PCMU, MIME_TYPE_RED,
        };
        let pcmu_red = RTCRtpCodecParameters {
            rtp_codec: RTCRtpCodec {
                mime_type: MIME_TYPE_RED.to_owned(),
                clock_rate: 8000,
                channels: 1,
                sdp_fmtp_line: "0/0".to_owned(),
                rtcp_feedback: vec![],
            },
            payload_type: 61,
        };
        let pcmu = RTCRtpCodecParameters {
            rtp_codec: RTCRtpCodec {
                mime_type: MIME_TYPE_PCMU.to_owned(),
                clock_rate: 8000,
                channels: 1,
                sdp_fmtp_line: String::new(),
                rtcp_feedback: vec![],
            },
            payload_type: 0,
        };
        let opus_red = RTCRtpCodecParameters {
            rtp_codec: RTCRtpCodec {
                mime_type: MIME_TYPE_RED.to_owned(),
                clock_rate: 48000,
                channels: 2,
                sdp_fmtp_line: "111/111".to_owned(),
                rtcp_feedback: vec![],
            },
            payload_type: 63,
        };
        let opus = RTCRtpCodecParameters {
            rtp_codec: RTCRtpCodec {
                mime_type: MIME_TYPE_OPUS.to_owned(),
                clock_rate: 48000,
                channels: 2,
                sdp_fmtp_line: String::new(),
                rtcp_feedback: vec![],
            },
            payload_type: 111,
        };

        let mut me = MediaEngine::default();
        // PCMU RED (8 kHz) precedes Opus RED (48 kHz).
        me.register_codec(pcmu_red.clone(), RtpCodecKind::Audio)
            .unwrap();
        me.register_codec(pcmu.clone(), RtpCodecKind::Audio)
            .unwrap();
        me.register_codec(opus_red.clone(), RtpCodecKind::Audio)
            .unwrap();
        me.register_codec(opus.clone(), RtpCodecKind::Audio)
            .unwrap();

        let coding = RTCRtpCodingParameters {
            ssrc: Some(4242),
            ..Default::default()
        };
        let track = MediaStreamTrack::new(
            "stream".to_owned(),
            "audio".to_owned(),
            "audio".to_owned(),
            RtpCodecKind::Audio,
            vec![RTCRtpEncodingParameters {
                rtp_coding_parameters: coding.clone(),
                codec: Some(opus_red.rtp_codec.clone()),
                ..Default::default()
            }],
        );
        let mut receiver = RTCRtpReceiverInternal::new(RtpCodecKind::Audio, vec![coding]);
        receiver.set_track(track);
        receiver.set_codecs(vec![pcmu_red, pcmu, opus_red, opus], true);

        let streams = receiver.remote_streams(&me);
        let media = primary(&streams, 4242);
        assert_eq!(media.payload_type, 63);
        assert_eq!(media.clock_rate, 48000);
    }
}

#[cfg(test)]
mod learned_ssrc_tests {
    use super::*;

    const RETIRED: SSRC = 1000;
    const CURRENT: SSRC = 2000;

    /// A receiver whose learned stream was replaced: `RETIRED` by `CURRENT`.
    fn receiver() -> RTCRtpReceiverInternal {
        let mut receiver = RTCRtpReceiverInternal::new(RtpCodecKind::Video, vec![]);
        receiver.learn_ssrc(RETIRED);
        receiver.set_stream_declared(false);
        receiver.learn_ssrc(CURRENT);
        receiver
    }

    /// Feeds (milliseconds, sequence number) packets of `RETIRED` while `CURRENT` is silent.
    /// Returns the index of the packet that lets it return.
    fn returns_at(receiver: &mut RTCRtpReceiverInternal, packets: &[(u64, u16)]) -> Option<usize> {
        let start = Instant::now();
        packets.iter().position(|&(ms, sequence_number)| {
            let now = start + Duration::from_millis(ms);
            receiver.may_replace_learned_ssrc(now, RETIRED, sequence_number, true)
        })
    }

    #[test]
    fn late_packets_do_not_bring_a_retired_ssrc_back() {
        // One, a burst, single ones far apart, duplicates, and a burst with stragglers: an older
        // one, a newer one, and another burst.
        let burst: Vec<(u64, u16)> = (0..50).map(|i| (u64::from(i), i)).collect();
        let apart: Vec<(u64, u16)> = (0..10).map(|i| (u64::from(i) * 1000, i)).collect();
        let same: Vec<(u64, u16)> = (0..50).map(|i| (i * 20, 7)).collect();
        let reordered = [(0, 2), (1, 3), (2, 4), (3, 5), (4, 6), (240, 1)];
        let straggler = [(0, 2), (1, 3), (2, 4), (3, 5), (4, 6), (240, 7)];
        let bursts: Vec<(u64, u16)> = (0..50)
            .map(|i| (u64::from(i / 25) * 240 + u64::from(i), i))
            .collect();
        for packets in [
            &[(0, 7)][..],
            &burst,
            &apart,
            &same,
            &reordered,
            &straggler,
            &bursts,
        ] {
            assert_eq!(returns_at(&mut receiver(), packets), None, "{packets:?}");
        }
    }

    #[test]
    fn a_retired_ssrc_that_sends_again_returns() {
        // Every 20 ms, of which every third counts, across the sequence number's wrap, also with
        // every other packet lost.
        for step in [1, 2] {
            let packets: Vec<(u64, u16)> = (0..20u16)
                .map(|i| (u64::from(i) * 20, 65_530u16.wrapping_add(i * step)))
                .collect();
            assert_eq!(returns_at(&mut receiver(), &packets), Some(12));
        }
    }

    #[test]
    fn a_current_stream_that_resumes_restarts_the_probation() {
        let mut receiver = receiver();
        let packets: Vec<(u64, u16)> = (0..10).map(|i| (u64::from(i) * 20, i)).collect();
        assert_eq!(returns_at(&mut receiver, &packets), None);
        assert!(!receiver.may_replace_learned_ssrc(Instant::now(), RETIRED, 10, false));
        assert_eq!(returns_at(&mut receiver, &packets), None);
    }

    #[test]
    fn a_new_ssrc_needs_no_probation() {
        let mut receiver = receiver();
        assert!(receiver.may_replace_learned_ssrc(Instant::now(), 3000, 1, true));
    }
}

#[cfg(test)]
mod get_codecs_test {
    use super::*;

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

    #[test]
    fn compatible_variants_resolve_to_their_own_entries() {
        // Two registered opus variants whose fmtp lines are mutually compatible (parameters
        // missing on either side count as matching). Codecs derived from a remote description
        // resolve against the media engine: each must land on the entry that describes the same
        // format, not both on the first compatible one, which would describe payload type 111
        // twice.
        let mut media_engine = MediaEngine::default();
        media_engine
            .register_codec(opus(111, "minptime=10;useinbandfec=1"), RtpCodecKind::Audio)
            .expect("register opus with fec");
        media_engine
            .register_codec(opus(100, "minptime=10"), RtpCodecKind::Audio)
            .expect("register plain opus");

        let offered = vec![
            opus(111, "minptime=10;useinbandfec=1"),
            opus(100, "minptime=10"),
        ];
        let resolved =
            RTCRtpReceiverInternal::get_codecs(&offered, RtpCodecKind::Audio, &media_engine);
        assert_eq!(
            resolved
                .iter()
                .map(|codec| (codec.payload_type, codec.rtp_codec.sdp_fmtp_line.as_str()))
                .collect::<Vec<_>>(),
            vec![(111, "minptime=10;useinbandfec=1"), (100, "minptime=10")],
        );
    }
}
