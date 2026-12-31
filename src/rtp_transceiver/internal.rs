use crate::media_stream::MediaStreamTrack;
use crate::peer_connection::configuration::media_engine::MediaEngine;
use crate::peer_connection::sdp::{DescriptionRole, codecs_from_media_description};
use crate::rtp_transceiver::codec_preferences::{self, OfferContext, is_rtx, is_same_format};
use crate::rtp_transceiver::rtp_receiver::internal::RTCRtpReceiverInternal;
use crate::rtp_transceiver::rtp_sender::internal::RTCRtpSenderInternal;
use crate::rtp_transceiver::rtp_sender::rtp_codec::{
    CodecMatch, codec_parameters_fuzzy_search, find_rtx_payload_type, infer_red_formats,
    is_audio_red, is_repair_codec, parse_red_payload_types, resolve_red_primary_in_haystack,
    same_format_family,
};
use crate::rtp_transceiver::rtp_sender::{RTCRtpCodecParameters, RtpCodecKind};
use crate::rtp_transceiver::{PayloadType, RTCRtpTransceiverDirection, RTCRtpTransceiverInit};
use interceptor::Interceptor;
use log::trace;
use sdp::MediaDescription;
use shared::error::{Error, Result};
use std::fmt;

/// A local stop immediately ends media and changes subsequent offers.
/// Answers retain the previous preference until the peer rejects the section.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum StopState {
    #[default]
    Active,
    Stopping,
    Stopped,
    // The final answer committed rejection. Keep the slot to preserve other handle IDs.
    Retired,
}

/// Represents a permanent pairing of an RTP sender and RTP receiver that share a common mid.
/// The transceiver manages the direction of media flow and codec preferences.
///
/// # Specification
///
/// See [RTCRtpTransceiver](https://www.w3.org/TR/webrtc/#dom-rtcrtptransceiver) in the W3C WebRTC specification.
#[derive(Default, Clone)]
pub(crate) struct RTCRtpTransceiverInternal {
    mid: Option<String>,
    kind: RtpCodecKind,
    sender: Option<RTCRtpSenderInternal>,
    receiver: Option<RTCRtpReceiverInternal>,
    direction: RTCRtpTransceiverDirection,
    current_direction: RTCRtpTransceiverDirection,
    /// Whether the last answer lets this side send. `None` before the first one.
    may_send: Option<bool>,
    /// The codecs descriptions are written from: the application's preferences, or else ones
    /// derived from a track's encodings or from the last remote description. If empty, all the
    /// media engine has.
    preferred_codecs: Vec<RTCRtpCodecParameters>,
    /// Whether the application set `preferred_codecs`. They then stay until it sets others
    /// (W3C webrtc-pc `[[PreferredCodecs]]`).
    preferred_by_application: bool,
    /// The codecs of the last remote description of this section, as they are in it.
    remote_codecs: Option<Vec<RTCRtpCodecParameters>>,
    /// The codecs of the local offers of this section, the last of each payload type: those must not
    /// stand for another codec later (RFC 3264 section 8.3.2).
    offered_codecs: Vec<RTCRtpCodecParameters>,
    /// What this side's last local description of the section said each payload type means, as it
    /// is written there: a re-offer keeps those meanings, also where the remote side has since
    /// described the same payload types with fmtp lines of its own.
    said_codecs: Vec<RTCRtpCodecParameters>,
    /// [`said_codecs`](Self::said_codecs) from before the pending local offer, which a rollback
    /// brings back.
    said_before_offer: Option<Vec<RTCRtpCodecParameters>>,
    /// The codecs the sender and the receiver use: as negotiated, or as preferred before that.
    current_codecs: Vec<RTCRtpCodecParameters>,

    /// Whether `preferred_codecs` are what the remote side described in this section, with its
    /// payload types.
    codecs_from_remote: bool,

    /// What a remote offer that has no answer yet replaced, to go back to.
    codecs_before_offer: Option<CodecsBeforeOffer>,
    stop_state: StopState,
    /// Whether this transceiver was implicitly created while applying a remote offer
    /// (as opposed to being created by the application via `add_track`/`add_transceiver_*`).
    /// Used by rollback (RFC 9429, Section 5.7): transceivers created by a remote offer that
    /// is subsequently rolled back must be stopped and removed, unless a track was later
    /// attached to them via `add_track`.
    created_by_remote_description: bool,
    /// W3C webrtc-pc `[[Receptive]]`: whether the last applied description lets this side
    /// receive. Media that arrives while it is false leaves a muted track muted.
    receptive: bool,
    /// W3C webrtc-pc `[[FiredDirection]]`: the direction the remote track was last processed
    /// with, so a move away from receiving mutes the track once.
    fired_direction: RTCRtpTransceiverDirection,
}

impl fmt::Debug for RTCRtpTransceiverInternal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RTCRtpTransceiver")
            .field("mid", &self.mid)
            .field("kind", &self.kind)
            //.field("sender", &self.sender)
            //.field("receiver", &self.receiver)
            .field("direction", &self.direction)
            .field("current_direction", &self.current_direction)
            .field("preferred_codecs", &self.preferred_codecs)
            .field("stop_state", &self.stop_state)
            .finish()
    }
}

impl RTCRtpTransceiverInternal {
    pub(crate) fn new(
        kind: RtpCodecKind,
        track: Option<MediaStreamTrack>,
        init: RTCRtpTransceiverInit,
    ) -> Self {
        Self {
            mid: None,
            kind,
            sender: if let Some(track) = track {
                Some(RTCRtpSenderInternal::new(
                    kind,
                    track,
                    init.streams,
                    init.send_encodings,
                ))
            } else {
                None
            },
            receiver: if init.direction.has_recv() {
                Some(RTCRtpReceiverInternal::new(kind, vec![]))
            } else {
                None
            },
            direction: init.direction,
            current_direction: RTCRtpTransceiverDirection::Unspecified,
            may_send: None,
            preferred_codecs: vec![],
            preferred_by_application: false,
            remote_codecs: None,
            offered_codecs: vec![],
            said_codecs: vec![],
            said_before_offer: None,
            current_codecs: vec![],
            codecs_from_remote: false,
            codecs_before_offer: None,
            stop_state: StopState::Active,
            created_by_remote_description: false,
            receptive: false,
            fired_direction: RTCRtpTransceiverDirection::Unspecified,
        }
    }

    pub(crate) fn receptive(&self) -> bool {
        self.receptive
    }

    pub(crate) fn set_receptive(&mut self, receptive: bool) {
        self.receptive = receptive;
    }

    pub(crate) fn fired_direction(&self) -> RTCRtpTransceiverDirection {
        self.fired_direction
    }

    pub(crate) fn set_fired_direction(&mut self, direction: RTCRtpTransceiverDirection) {
        self.fired_direction = direction;
    }

    /// Returns the media stream identification tag (mid) for this transceiver.
    ///
    /// The mid uniquely identifies the media description in the SDP. When not already set,
    /// this value will be assigned during `create_offer` or `create_answer`.
    ///
    /// # Specification
    ///
    /// See [RTCRtpTransceiver.mid](https://www.w3.org/TR/webrtc/#dom-rtptransceiver-mid).
    pub(crate) fn mid(&self) -> &Option<String> {
        &self.mid
    }

    /// Returns the media kind (audio or video) of this transceiver.
    ///
    /// # Specification
    ///
    /// See [RTCRtpTransceiver.mid](https://www.w3.org/TR/webrtc/#dom-rtptransceiver-mid).
    pub(crate) fn kind(&self) -> RtpCodecKind {
        self.kind
    }

    /// sender returns the RTPTransceiver's RTPSender if it has one
    pub(crate) fn sender(&self) -> &Option<RTCRtpSenderInternal> {
        &self.sender
    }
    /// sender returns the RTPTransceiver's RTPSender if it has one
    pub(crate) fn sender_mut(&mut self) -> &mut Option<RTCRtpSenderInternal> {
        &mut self.sender
    }

    /// receiver returns the RTPTransceiver's RTPReceiver if it has one
    pub(crate) fn receiver(&self) -> &Option<RTCRtpReceiverInternal> {
        &self.receiver
    }

    pub(crate) fn receiver_mut(&mut self) -> &mut Option<RTCRtpReceiverInternal> {
        &mut self.receiver
    }

    /// Returns the preferred direction of the transceiver.
    ///
    /// This indicates the direction that the application prefers for media flow.
    ///
    /// # Specification
    ///
    /// See [RTCRtpTransceiver.direction](https://www.w3.org/TR/webrtc/#dom-rtcrtptransceiver-direction).
    pub(crate) fn direction(&self) -> RTCRtpTransceiverDirection {
        if self.stopped() {
            return RTCRtpTransceiverDirection::Inactive;
        }
        self.direction
    }

    /// WebRTC stop(): a pending local stop does not change a concurrent answer.
    pub(crate) fn answer_direction(&self) -> RTCRtpTransceiverDirection {
        self.direction
    }

    /// Sets the preferred direction of this transceiver.
    ///
    /// Changing the direction may trigger renegotiation to update the session description.
    ///
    /// # Specification
    ///
    /// See [RTCRtpTransceiver.direction](https://www.w3.org/TR/webrtc/#dom-rtcrtptransceiver-direction).
    pub(crate) fn set_direction(&mut self, direction: RTCRtpTransceiverDirection) {
        // The negotiation-needed flag is intentionally not updated here: this internal setter is
        // also invoked while applying a remote/local session description, where triggering
        // renegotiation would be incorrect. The public `RTCRtpTransceiver::set_direction` (which
        // maps to the spec's `direction` setter) performs that step.
        // See https://www.w3.org/TR/webrtc/#dom-rtcrtptransceiver-direction
        if !self.stopped() {
            self.direction = direction;
        }
    }

    /// Returns the negotiated direction of the transceiver.
    ///
    /// This indicates the current direction as established by the most recent session description
    /// exchange. If this transceiver has never been negotiated, this returns
    /// [`RTCRtpTransceiverDirection::Unspecified`], and if it is stopped,
    /// [`RTCRtpTransceiverDirection::Inactive`]: `Stopped` is only for the application.
    ///
    /// # Specification
    ///
    /// See [RTCRtpTransceiver.currentDirection](https://www.w3.org/TR/webrtc/#dom-rtcrtptransceiver-currentdirection).
    pub(crate) fn current_direction(&self) -> RTCRtpTransceiverDirection {
        self.current_direction
    }

    /// Whether the last answer lets this side send media (RFC 9429 section 5.11), or `None` if the
    /// transceiver's section has not been answered.
    pub(crate) fn may_send(&self) -> Option<bool> {
        self.may_send
    }

    pub(crate) fn set_may_send(&mut self, may_send: bool) {
        self.may_send = Some(may_send);
    }

    /// Irreversibly stops the transceiver.
    ///
    /// After calling this method, the transceiver will no longer send or receive media.
    /// This operation cannot be undone.
    ///
    /// # Specification
    ///
    /// See [RTCRtpTransceiver.stop()](https://www.w3.org/TR/webrtc/#dom-rtcrtptransceiver-stop).
    pub(crate) fn stop(
        &mut self,
        media_engine: &MediaEngine,
        interceptor: &mut dyn Interceptor,
    ) -> Result<()> {
        if self.retired() {
            return Ok(());
        }
        self.begin_stop(media_engine, interceptor)?;
        self.stop_state = StopState::Stopped;
        Ok(())
    }

    pub(crate) fn begin_stop(
        &mut self,
        media_engine: &MediaEngine,
        interceptor: &mut dyn Interceptor,
    ) -> Result<()> {
        if self.stopped() {
            return Ok(());
        }

        if let Some(sender) = self.sender_mut() {
            sender.stop(media_engine, interceptor)?;
        }
        if let Some(receiver) = self.receiver_mut() {
            receiver.stop(media_engine, interceptor)?;
        }

        self.stop_state = StopState::Stopping;
        self.current_direction = RTCRtpTransceiverDirection::Inactive;

        Ok(())
    }

    /// Sets the application's preferred codec list for this transceiver.
    ///
    /// This overrides the default codec preferences from the media engine. If an empty list is
    /// provided, the transceiver resets to use the default codecs from the media engine.
    ///
    /// # Errors
    ///
    /// Returns an error if any codec in the list is not supported by the media engine, or if the
    /// list has only repair codecs or different codecs with the same payload type.
    ///
    /// # Specification
    ///
    /// See [RTCRtpTransceiver.setCodecPreferences()](https://www.w3.org/TR/webrtc/#dom-rtcrtptransceiver-setcodecpreferences).
    ///
    /// Preferences are input to negotiation: once the section was negotiated they do not change
    /// what the sender and the receiver use until it is again. `answering` is whether a remote
    /// offer waits for its answer, which they do apply to.
    pub(crate) fn set_codec_preferences(
        &mut self,
        codecs: Vec<RTCRtpCodecParameters>,
        media_engine: &mut MediaEngine,
        answering: bool,
    ) -> Result<()> {
        // All of them can be preferred, also those that were not negotiated so far.
        let registered = media_engine.registered_codecs_by_kind(self.kind());
        for codec in &codecs {
            let supported = if is_audio_red(&codec.rtp_codec) {
                registered
                    .iter()
                    .any(|c| codec_preferences::is_same_format(&c.rtp_codec, &codec.rtp_codec))
            } else {
                codec_parameters_fuzzy_search(&codec.rtp_codec, registered).1 != CodecMatch::None
            };
            if !supported {
                return Err(Error::ErrRTPTransceiverCodecUnsupported);
            }
        }
        if !codecs.is_empty() && codecs.iter().all(|codec| is_repair_codec(&codec.rtp_codec)) {
            return Err(Error::InvalidModificationError);
        }

        self.preferred_codecs =
            codec_preferences::resolve(&codecs, registered, &media_engine.payload_types())?;
        self.preferred_by_application = !codecs.is_empty();
        self.codecs_from_remote = false;

        if self.remote_codecs.is_none() {
            let codecs = if self.preferred_by_application {
                self.get_codecs(media_engine, DescriptionRole::Offer, &[], &[])
            } else {
                vec![]
            };
            self.set_current_codecs(codecs);
        } else if answering {
            self.apply_remote_codecs(media_engine, DescriptionRole::Offer)?;
        }

        Ok(())
    }

    /// Sets the codecs that a track's encodings call for, on a transceiver without preferences of
    /// the application's.
    pub(crate) fn set_derived_codecs(&mut self, codecs: Vec<RTCRtpCodecParameters>) {
        self.codecs_from_remote = false;
        self.preferred_codecs.clone_from(&codecs);
        self.set_current_codecs(codecs);
    }

    fn set_current_codecs(&mut self, codecs: Vec<RTCRtpCodecParameters>) {
        let as_given = self.preferred_by_application || self.codecs_from_remote;
        if let Some(sender) = self.sender_mut() {
            sender.set_codec_preferences(codecs.clone());
        }
        if let Some(receiver) = self.receiver_mut() {
            receiver.set_codecs(codecs.clone(), as_given);
        }
        self.current_codecs = codecs;
    }

    /// The codecs a sender added to this transceiver uses.
    pub(crate) fn current_codecs(&self) -> &[RTCRtpCodecParameters] {
        &self.current_codecs
    }

    pub(crate) fn get_codec_preferences(&self) -> &[RTCRtpCodecParameters] {
        &self.preferred_codecs
    }

    /// The codecs to write into this transceiver's section of a description.
    ///
    /// With preferences of the application's, an answer has those that the section was offered, and
    /// an offer has all of them, whatever was negotiated before (RFC 9429 section 5.2.2).
    /// Without, both have what the remote side last described in this section, if it did.
    /// `other_sections` are the codecs of the offer's other sections and `reserved` payload types
    /// that those have yet to get, see [`codec_preferences::offer`].
    pub(crate) fn get_codecs(
        &self,
        media_engine: &MediaEngine,
        role: DescriptionRole,
        other_sections: &[RTCRtpCodecParameters],
        reserved: &[PayloadType],
    ) -> Vec<RTCRtpCodecParameters> {
        let wanted = self.wanted_codecs(media_engine);
        if !self.chooses_codecs(media_engine) {
            return wanted;
        }
        let section = self.supported_remote_codecs(media_engine);
        match (role, section) {
            (DescriptionRole::Answer, Some(offered)) => {
                codec_preferences::answer(&wanted, &offered, &self.said_codecs)
            }
            (_, section) => codec_preferences::offer(
                &wanted,
                &OfferContext {
                    section: &section.unwrap_or_default(),
                    offered: &self.earlier_offered_codecs(),
                    said: &self.said_codecs,
                    negotiated: media_engine.negotiated_codecs_by_kind(self.kind()),
                    other_sections,
                    other_kinds: &media_engine.payload_types_of_other_kinds(self.kind()),
                    reserved: &[&media_engine.payload_types(), reserved].concat(),
                },
            ),
        }
    }

    /// The codecs for this section, but not yet with the payload types that it has for them if
    /// [`chooses_codecs`](Self::chooses_codecs).
    pub(crate) fn wanted_codecs(&self, media_engine: &MediaEngine) -> Vec<RTCRtpCodecParameters> {
        if self.preferred_by_application || self.codecs_from_remote {
            self.preferred_codecs.clone()
        } else if self.has_new_codecs(media_engine) {
            let registered = media_engine.clone_to();
            RTCRtpReceiverInternal::get_codecs(&self.preferred_codecs, self.kind(), &registered)
        } else {
            RTCRtpReceiverInternal::get_codecs(&self.preferred_codecs, self.kind(), media_engine)
        }
    }

    /// Whether the codecs have to be matched with what the remote side described in this section,
    /// and can have other payload types if it did not describe them: the application's preferences,
    /// or, after it reset those, the media engine's codecs, or a track's new ones.
    pub(crate) fn chooses_codecs(&self, media_engine: &MediaEngine) -> bool {
        self.preferred_by_application
            || (!self.codecs_from_remote && self.remote_codecs.is_some())
            || self.has_new_codecs(media_engine)
    }

    /// Whether a track waits to be offered with a codec that was not negotiated so far. The remote
    /// side can have its payload type for another codec.
    fn has_new_codecs(&self, media_engine: &MediaEngine) -> bool {
        let available = media_engine.available_codecs_by_kind(self.kind());
        let registered = media_engine.registered_codecs_by_kind(self.kind());
        let is_available = |codec: &RTCRtpCodecParameters| {
            let codec = &codec.rtp_codec;
            if is_audio_red(codec) {
                // If RED was declined, the codecs that it wraps are offered without it.
                return parse_red_payload_types(&codec.sdp_fmtp_line)
                    .into_iter()
                    .flatten()
                    .any(|pt| {
                        resolve_red_primary_in_haystack(pt, available, registered).is_some()
                    });
            }
            available
                .iter()
                .any(|other| same_format_family(&other.rtp_codec, codec))
        };
        !self.preferred_by_application
            && !self.codecs_from_remote
            && !self.preferred_codecs.iter().all(is_available)
    }

    /// The codecs that keep their payload types in an offer, so that other sections have to go
    /// around them: all if this one does not choose, or else those that it had before exactly as
    /// they are preferred.
    pub(crate) fn get_fixed_codecs(
        &self,
        media_engine: &MediaEngine,
    ) -> Vec<RTCRtpCodecParameters> {
        let wanted = self.wanted_codecs(media_engine);
        if !self.chooses_codecs(media_engine) {
            return wanted;
        }
        let mut fixed =
            codec_preferences::unchanged(&wanted, &self.offered_codecs, &self.said_codecs);
        if fixed.is_empty() {
            let section = self
                .supported_remote_codecs(media_engine)
                .unwrap_or_default();
            fixed = codec_preferences::unchanged(&wanted, &section, &self.said_codecs);
        }
        fixed
    }

    /// Remembers the codecs of a local offer of this section. One the application edited so that it
    /// cannot be read is left alone.
    pub(crate) fn add_offered_codecs(&mut self, media: &MediaDescription) {
        let Ok(codecs) = codecs_from_media_description(media) else {
            return;
        };
        let before = std::mem::replace(&mut self.said_codecs, codecs.clone());
        // Another offer can replace a pending one: what counts is what was said before the first.
        self.said_before_offer.get_or_insert(before);
        for codec in codecs {
            let payload_type = codec.payload_type;
            self.offered_codecs
                .retain(|offered| offered.payload_type != payload_type);
            self.offered_codecs.push(codec);
        }
    }

    /// Takes over how a local answer describes the codecs in use, on which the sections of a BUNDLE
    /// group had to agree.
    pub(crate) fn apply_answered_codecs(&mut self, media: &MediaDescription) {
        let parsed = codecs_from_media_description(media);
        if let Ok(answered) = &parsed {
            self.said_codecs = answered.clone();
        }
        let answered = parsed.unwrap_or_default();
        let mut current = self.current_codecs.clone();
        for codec in &mut current {
            if let Some(answered) = answered.iter().find(|answered| {
                answered.payload_type == codec.payload_type
                    && is_same_format(&answered.rtp_codec, &codec.rtp_codec)
            }) {
                let answered = &answered.rtp_codec;
                codec
                    .rtp_codec
                    .sdp_fmtp_line
                    .clone_from(&answered.sdp_fmtp_line);
                codec
                    .rtp_codec
                    .rtcp_feedback
                    .clone_from(&answered.rtcp_feedback);
            }
        }
        if current != self.current_codecs {
            self.set_current_codecs(current);
        }
    }

    /// The codecs offered so far, without payload types that the remote side has since described.
    fn earlier_offered_codecs(&self) -> Vec<RTCRtpCodecParameters> {
        let remote_codecs = self.remote_codecs.iter().flatten();
        let is_described = |codec: &&RTCRtpCodecParameters| {
            remote_codecs
                .clone()
                .any(|remote| remote.payload_type == codec.payload_type)
        };
        self.offered_codecs
            .iter()
            .filter(|codec| !is_described(codec))
            .cloned()
            .collect()
    }

    fn supported_remote_codecs(
        &self,
        media_engine: &MediaEngine,
    ) -> Option<Vec<RTCRtpCodecParameters>> {
        let registered = media_engine.registered_codecs_by_kind(self.kind());
        let mut remote_codecs = self.remote_codecs.clone()?;
        // The preferences first: these tell which RED the application wants.
        if self.preferred_by_application {
            infer_red_formats(&mut remote_codecs, &self.preferred_codecs);
        }
        infer_red_formats(&mut remote_codecs, registered);
        Some(codec_preferences::supported(&remote_codecs, registered))
    }

    pub(crate) fn preferred_by_application(&self) -> bool {
        self.preferred_by_application
    }

    /// set_mid sets the RTPTransceiver's mid. If it was already set, will return an error.
    pub(crate) fn set_mid(&mut self, mid: String) -> Result<()> {
        if self.mid.is_some() {
            return Err(Error::ErrRTPTransceiverCannotChangeMid);
        }

        self.mid = Some(mid);
        Ok(())
    }

    pub(crate) fn stopped(&self) -> bool {
        self.stop_state != StopState::Active
    }

    pub(crate) fn retire(&mut self) {
        self.stop_state = StopState::Retired;
        self.sender = None;
        self.receiver = None;
        self.preferred_codecs.clear();
        self.preferred_by_application = false;
        self.remote_codecs = None;
        self.offered_codecs.clear();
        self.said_codecs.clear();
        self.said_before_offer = None;
        self.current_codecs.clear();
        self.codecs_from_remote = false;
        self.codecs_before_offer = None;
    }

    pub(crate) fn retired(&self) -> bool {
        self.stop_state == StopState::Retired
    }

    /// Whether the stop is complete: a negotiation has rejected the section.
    pub(crate) fn stop_completed(&self) -> bool {
        matches!(self.stop_state, StopState::Stopped | StopState::Retired)
    }

    pub(crate) fn stopping(&self) -> bool {
        self.stop_state == StopState::Stopping
    }

    /// Returns whether this transceiver was implicitly created while applying a remote offer.
    /// See [`RTCRtpTransceiverInternal::created_by_remote_description`].
    pub(crate) fn created_by_remote_description(&self) -> bool {
        self.created_by_remote_description
    }

    /// Marks this transceiver as having been implicitly created while applying a remote offer.
    pub(crate) fn set_created_by_remote_description(&mut self, created: bool) {
        self.created_by_remote_description = created;
    }

    /// Disassociates this transceiver from its "m=" section, as required by rollback
    /// (RFC 9429, Section 5.7). The mid is cleared and the negotiated (current) direction is
    /// reset so the transceiver can be re-associated by a subsequent offer/answer exchange.
    pub(crate) fn disassociate(&mut self) {
        self.mid = None;
        self.current_direction = RTCRtpTransceiverDirection::Unspecified;
        self.may_send = None;
        self.remote_codecs = None;
        self.offered_codecs.clear();
        self.said_codecs.clear();
        self.said_before_offer = None;
        self.codecs_before_offer = None;
        if self.preferred_by_application || self.codecs_from_remote {
            self.codecs_from_remote = false;
            self.set_current_codecs(self.preferred_codecs.clone());
        }
    }

    pub(crate) fn set_current_direction(&mut self, d: RTCRtpTransceiverDirection) {
        if self.stopped() {
            return;
        }
        let previous: RTCRtpTransceiverDirection = self.current_direction;
        self.current_direction = d;

        if d != previous {
            trace!("Changing current direction of transceiver from {previous} to {d}",);
        }
    }

    // match codecs from remote description, used when remote is offerer and creating a transceiver
    // from remote description with the aim of keeping order of codecs in remote description.
    // The application's preferences, if it set any, stay as they are.
    pub(crate) fn set_codecs_from_remote_description(
        &mut self,
        media: &MediaDescription,
        media_engine: &mut MediaEngine,
        role: DescriptionRole,
    ) -> Result<()> {
        let remote_codecs = codecs_from_media_description(media)?;
        if role == DescriptionRole::Offer && self.codecs_before_offer.is_none() {
            self.codecs_before_offer = Some(CodecsBeforeOffer {
                remote: self.remote_codecs.clone(),
                derived: match self.preferred_by_application {
                    true => vec![],
                    false => self.preferred_codecs.clone(),
                },
                from_remote: self.codecs_from_remote,
                current: self.current_codecs.clone(),
            });
        }
        self.remote_codecs = Some(remote_codecs);
        self.apply_remote_codecs(media_engine, role)
    }

    /// Ends a local or remote offer: once answered its codecs stay, and a rollback brings those
    /// before it back (RFC 9429 section 4.1.10.2), except for preferences set since.
    pub(crate) fn finish_offer(&mut self, is_rollback: bool) {
        if let Some(before) = self.said_before_offer.take().filter(|_| is_rollback) {
            self.said_codecs = before;
        }
        let Some(before) = self.codecs_before_offer.take().filter(|_| is_rollback) else {
            return;
        };
        self.remote_codecs = before.remote;
        if self.codecs_from_remote {
            self.preferred_codecs = before.derived;
            self.codecs_from_remote = before.from_remote;
        }
        self.set_current_codecs(before.current);
    }

    /// Sets what the sender and the receiver use from the last remote description.
    fn apply_remote_codecs(
        &mut self,
        media_engine: &mut MediaEngine,
        role: DescriptionRole,
    ) -> Result<()> {
        if !self.preferred_by_application {
            let remote_codecs = self.remote_codecs.clone().unwrap_or_default();
            let codecs = media_engine.match_remote_codecs(remote_codecs, self.kind)?;
            self.preferred_codecs = rtx_last(codecs);
            self.codecs_from_remote = true;
            self.set_current_codecs(self.preferred_codecs.clone());
            return Ok(());
        }

        let remote_codecs = self
            .supported_remote_codecs(media_engine)
            .unwrap_or_default();
        // An offer has codecs that were not negotiated before, so this may be the first time.
        media_engine.add_negotiated_codecs(&remote_codecs, self.kind());
        // An answer already is what remains of the preferences that were offered.
        let current = match role {
            DescriptionRole::Offer => {
                codec_preferences::answer(&self.preferred_codecs, &remote_codecs, &self.said_codecs)
            }
            DescriptionRole::Answer => remote_codecs,
        };
        self.set_current_codecs(current);
        Ok(())
    }
}

/// See [`RTCRtpTransceiverInternal::finish_offer`].
#[derive(Clone)]
struct CodecsBeforeOffer {
    remote: Option<Vec<RTCRtpCodecParameters>>,
    /// The preferred codecs if they were not the application's.
    derived: Vec<RTCRtpCodecParameters>,
    from_remote: bool,
    current: Vec<RTCRtpCodecParameters>,
}

/// The codecs in the same order, but with RTX after the others: one for each codec that has it, in
/// the order of those.
fn rtx_last(codecs: Vec<RTCRtpCodecParameters>) -> Vec<RTCRtpCodecParameters> {
    let (rtx, mut codecs): (Vec<_>, Vec<_>) = codecs.into_iter().partition(is_rtx);
    let associated: Vec<_> = codecs
        .iter()
        .filter_map(|codec| find_rtx_payload_type(codec.payload_type, &rtx))
        .filter_map(|payload_type| rtx.iter().find(|rtx| rtx.payload_type == payload_type))
        .cloned()
        .collect();
    codecs.extend(associated);
    codecs
}
