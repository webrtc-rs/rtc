use crate::media_stream::MediaStreamTrack;
use crate::peer_connection::configuration::media_engine::{MIME_TYPE_RTX, MediaEngine};
use crate::peer_connection::sdp::{DescriptionRole, codecs_from_media_description};
use crate::rtp_transceiver::codec_preferences::{self, OfferContext};
use crate::rtp_transceiver::rtp_receiver::internal::RTCRtpReceiverInternal;
use crate::rtp_transceiver::rtp_sender::internal::RTCRtpSenderInternal;
use crate::rtp_transceiver::rtp_sender::rtp_codec::{
    CodecMatch, codec_parameters_fuzzy_search, find_rtx_payload_type, is_repair_codec,
};
use crate::rtp_transceiver::rtp_sender::{RTCRtpCodecParameters, RtpCodecKind};
use crate::rtp_transceiver::{
    PayloadType, RTCRtpTransceiverDirection, RTCRtpTransceiverInit, fmtp,
};
use interceptor::Interceptor;
use log::trace;
use sdp::MediaDescription;
use shared::error::{Error, Result};
use std::fmt;
use unicase::UniCase;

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
    /// The codecs the sender and the receiver use: as negotiated, or as preferred before that.
    current_codecs: Vec<RTCRtpCodecParameters>,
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
            preferred_codecs: vec![],
            preferred_by_application: false,
            remote_codecs: None,
            offered_codecs: vec![],
            current_codecs: vec![],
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
    /// exchange. If this transceiver has never been negotiated or if it's stopped, this returns
    /// [`RTCRtpTransceiverDirection::Unspecified`].
    ///
    /// # Specification
    ///
    /// See [RTCRtpTransceiver.currentDirection](https://www.w3.org/TR/webrtc/#dom-rtcrtptransceiver-currentdirection).
    pub(crate) fn current_direction(&self) -> RTCRtpTransceiverDirection {
        self.current_direction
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
            let (_, match_type) = codec_parameters_fuzzy_search(&codec.rtp_codec, registered);
            if match_type == CodecMatch::None {
                return Err(Error::ErrRTPTransceiverCodecUnsupported);
            }
        }
        if !codecs.is_empty() && codecs.iter().all(|codec| is_repair_codec(&codec.rtp_codec)) {
            return Err(Error::InvalidModificationError);
        }

        self.preferred_codecs =
            codec_preferences::resolve(&codecs, registered, &media_engine.payload_types())?;
        self.preferred_by_application = !codecs.is_empty();

        if self.remote_codecs.is_none() {
            let codecs = if self.preferred_by_application {
                self.get_codecs(media_engine, DescriptionRole::Offer, &[], &[])
            } else {
                vec![]
            };
            self.set_current_codecs(codecs);
        } else if answering {
            self.apply_remote_codecs(media_engine, DescriptionRole::Offer);
        }

        Ok(())
    }

    /// Sets the codecs that a track's encodings or a remote description call for, on a transceiver
    /// without preferences of the application's.
    pub(crate) fn set_derived_codecs(&mut self, codecs: Vec<RTCRtpCodecParameters>) {
        self.preferred_codecs.clone_from(&codecs);
        self.set_current_codecs(codecs);
    }

    fn set_current_codecs(&mut self, codecs: Vec<RTCRtpCodecParameters>) {
        let as_given = self.preferred_by_application;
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
    /// `other_sections` are the codecs of the offer's other sections and `reserved` payload types
    /// that those have yet to get, see [`codec_preferences::offer`].
    pub(crate) fn get_codecs(
        &self,
        media_engine: &MediaEngine,
        role: DescriptionRole,
        other_sections: &[RTCRtpCodecParameters],
        reserved: &[PayloadType],
    ) -> Vec<RTCRtpCodecParameters> {
        if !self.preferred_by_application {
            return RTCRtpReceiverInternal::get_codecs(
                &self.preferred_codecs,
                self.kind(),
                media_engine,
            );
        }
        let section = self.supported_remote_codecs(media_engine);
        match (role, section) {
            (DescriptionRole::Answer, Some(offered)) => {
                codec_preferences::answer(&self.preferred_codecs, &offered)
            }
            (_, section) => codec_preferences::offer(
                &self.preferred_codecs,
                &OfferContext {
                    section: &section.unwrap_or_default(),
                    offered: &self.earlier_offered_codecs(),
                    negotiated: media_engine.negotiated_codecs_by_kind(self.kind()),
                    other_sections,
                    other_kinds: &media_engine.payload_types_of_other_kinds(self.kind()),
                    reserved: &[&media_engine.payload_types(), reserved].concat(),
                },
            ),
        }
    }

    /// The codecs that keep their payload types in an offer, so that other sections have to go
    /// around them: all if the application did not set preferences, or else those that this section
    /// had before exactly as they are preferred.
    pub(crate) fn get_fixed_codecs(
        &self,
        media_engine: &MediaEngine,
    ) -> Vec<RTCRtpCodecParameters> {
        if !self.preferred_by_application {
            return self.get_codecs(media_engine, DescriptionRole::Offer, &[], &[]);
        }
        let mut fixed = codec_preferences::unchanged(&self.preferred_codecs, &self.offered_codecs);
        if fixed.is_empty() {
            let section = self
                .supported_remote_codecs(media_engine)
                .unwrap_or_default();
            fixed = codec_preferences::unchanged(&self.preferred_codecs, &section);
        }
        fixed
    }

    /// Remembers the codecs of a local offer of this section. One the application edited so that it
    /// cannot be read is left alone.
    pub(crate) fn add_offered_codecs(&mut self, media: &MediaDescription) {
        for codec in codecs_from_media_description(media).unwrap_or_default() {
            let payload_type = codec.payload_type;
            self.offered_codecs
                .retain(|offered| offered.payload_type != payload_type);
            self.offered_codecs.push(codec);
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
        let remote_codecs = self.remote_codecs.as_ref()?;
        Some(codec_preferences::supported(remote_codecs, registered))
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
        self.current_codecs.clear();
    }

    pub(crate) fn retired(&self) -> bool {
        self.stop_state == StopState::Retired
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
        self.remote_codecs = None;
        self.offered_codecs.clear();
        if self.preferred_by_application {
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
        self.remote_codecs = Some(codecs_from_media_description(media)?);
        self.apply_remote_codecs(media_engine, role);
        Ok(())
    }

    /// Sets what the sender and the receiver use from the last remote description.
    fn apply_remote_codecs(&mut self, media_engine: &mut MediaEngine, role: DescriptionRole) {
        if !self.preferred_by_application {
            let remote_codecs = self.remote_codecs.clone().unwrap_or_default();
            self.set_derived_codecs(self.match_remote_codecs(remote_codecs, media_engine));
            return;
        }

        let remote_codecs = self
            .supported_remote_codecs(media_engine)
            .unwrap_or_default();
        // An offer has codecs that were not negotiated before, so this may be the first time.
        media_engine.add_negotiated_codecs(&remote_codecs, self.kind());
        // An answer already is what remains of the preferences that were offered.
        let current = match role {
            DescriptionRole::Offer => {
                codec_preferences::answer(&self.preferred_codecs, &remote_codecs)
            }
            DescriptionRole::Answer => remote_codecs,
        };
        self.set_current_codecs(current);
    }

    /// The remote codecs that the media engine has, with its payload types, in the order of the
    /// remote description but with RTX last.
    fn match_remote_codecs(
        &self,
        mut remote_codecs: Vec<RTCRtpCodecParameters>,
        media_engine: &MediaEngine,
    ) -> Vec<RTCRtpCodecParameters> {
        // make a copy as this slice is modified
        let mut left_codecs = media_engine.get_codecs_by_kind(self.kind);

        // find codec matches between what is in remote description and
        // the transceivers codecs and use payload type registered to
        // media engine.
        // For RTX re-mapping later. Ordered, not a map: the RTX pass below walks these in turn
        // and appends a codec per entry, so a `HashMap` would place the answer's rtx formats in
        // a different order on every run. Each pass fills its own list and hands it over, so the
        // whole stays in step with `filtered_codecs`: exact matches first, then partial, each in
        // the offer's order.
        let mut payload_mapping: Vec<(PayloadType, PayloadType)> = vec![];
        let mut filter_by_match = |match_filter: CodecMatch| -> Vec<RTCRtpCodecParameters> {
            let mut filtered_codecs = vec![];
            let mut pass_mapping = vec![];
            for remote_codec_idx in (0..remote_codecs.len()).rev() {
                let remote_codec = &mut remote_codecs[remote_codec_idx];
                if UniCase::new(remote_codec.rtp_codec.mime_type.as_str())
                    == UniCase::new(MIME_TYPE_RTX)
                {
                    continue;
                }

                let (match_codec, match_type) =
                    codec_parameters_fuzzy_search(&remote_codec.rtp_codec, &left_codecs);
                if match_type == match_filter {
                    pass_mapping.insert(0, (remote_codec.payload_type, match_codec.payload_type));

                    remote_codec.payload_type = match_codec.payload_type;
                    // The scan runs backwards so that matched entries can be removed by index,
                    // so prepend to undo it: an answer must keep the offer's codec order (the
                    // offerer reads it back as our preference). Appending here would make the
                    // answer lead with the offer's *last* codec.
                    filtered_codecs.insert(0, remote_codec.clone());

                    // removed matched codec for next round
                    remote_codecs.remove(remote_codec_idx);

                    let needle_fmtp = fmtp::parse(
                        match_codec.rtp_codec.mime_type.as_str(),
                        //match_codec.RTPCodecCapability.ClockRate,
                        //match_codec.RTPCodecCapability.Channels,
                        match_codec.rtp_codec.sdp_fmtp_line.as_str(),
                    );

                    for left_codec_idx in (0..left_codecs.len()).rev() {
                        let left_codec = &left_codecs[left_codec_idx];
                        let left_codec_fmtp = fmtp::parse(
                            left_codec.rtp_codec.mime_type.as_str(),
                            //left_codec.RTPCodecCapability.ClockRate,
                            //left_codec.RTPCodecCapability.Channels,
                            left_codec.rtp_codec.sdp_fmtp_line.as_str(),
                        );

                        if needle_fmtp.match_fmtp(&*left_codec_fmtp) {
                            left_codecs.remove(left_codec_idx);
                            break;
                        }
                    }
                }
            }

            payload_mapping.extend(pass_mapping);
            filtered_codecs
        };

        let mut filtered_codecs = filter_by_match(CodecMatch::Exact);
        filtered_codecs.append(&mut filter_by_match(CodecMatch::Partial));

        // find RTX associations and add those
        for (remote_payload_type, media_engine_payload_type) in payload_mapping {
            let remote_rtx = find_rtx_payload_type(remote_payload_type, &remote_codecs);
            if remote_rtx.is_none() {
                continue;
            }

            if let Some(media_engine_rtx) =
                find_rtx_payload_type(media_engine_payload_type, &left_codecs)
            {
                for rtx_codec in &left_codecs {
                    if rtx_codec.payload_type == media_engine_rtx {
                        filtered_codecs.push(rtx_codec.clone());
                        break;
                    }
                }
            }
        }

        filtered_codecs
    }
}
