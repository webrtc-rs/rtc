use super::*;
use crate::peer_connection::event::{
    RTCPeerConnectionEvent, RTCPeerConnectionIceEvent, RTCTrackEvent,
};
use crate::peer_connection::handler::datachannel::DataChannelHandlerContext;
use crate::peer_connection::handler::demuxer::DemuxerHandlerContext;
use crate::peer_connection::handler::endpoint::EndpointHandlerContext;
use crate::peer_connection::handler::interceptor::InterceptorHandlerContext;
use crate::peer_connection::handler::srtp::SrtpHandlerContext;
use crate::peer_connection::sdp::{
    DescriptionRole, MediaSection, PopulateSdpParams, add_candidates_to_media_descriptions,
    get_bundle_group, get_by_mid, get_peer_direction, get_rids, have_data_channel, ice_ufrags,
    is_ext_map_allow_mixed_set, rtp_extensions_from_media_description, track_details_from_sdp,
    with_one_transport,
};
use crate::peer_connection::state::signaling_state::check_next_signaling_state;
use crate::peer_connection::transport::dtls::client_start::DtlsClientStart;
use crate::peer_connection::transport::dtls::state::RTCDtlsTransportState;
use crate::peer_connection::transport::ice::candidate::{
    RTCIceCandidate, first_advertisement, rtc_ice_candidates_from_ice_candidates,
};
use crate::peer_connection::transport::ice::sped;
use crate::peer_connection::transport::{RTCIceCandidateType, RTCTransportId, TransportKind};
use crate::rtp_transceiver::rtp_receiver::internal::RTCRtpReceiverInternal;
use crate::rtp_transceiver::rtp_sender::RTCRtpCodec;
use crate::rtp_transceiver::rtp_sender::rtp_codec::{find_matching_audio_red, is_audio_red};
use crate::rtp_transceiver::rtp_sender::rtp_coding_parameters::{
    RTCRtpCodingParameters, RTCRtpFecParameters, RTCRtpRtxParameters,
};
use crate::rtp_transceiver::rtp_sender::rtp_encoding_parameters::RTCRtpEncodingParameters;
use crate::rtp_transceiver::{PayloadType, RTCRtpTransceiverDirection, RTCRtpTransceiverId, SSRC};
use ::sdp::description::session::*;
use ::sdp::util::ConnectionRole;
use rand::RngExt;
use std::collections::VecDeque;
use std::collections::{HashMap, HashSet};

// Recycling a rejected slot gives it a fresh MID, which may equal the
// section count normally used for the application section.
fn application_mid(sections: &[MediaSection]) -> String {
    let mut mid = sections.len();
    let used: HashSet<_> = sections.iter().map(|s| s.mid.as_str()).collect();
    while used.contains(mid.to_string().as_str()) {
        mid += 1;
    }
    mid.to_string()
}

impl RTCPeerConnection {
    pub(super) fn new(
        now: Instant,
        mut configuration: RTCConfiguration,
        media_engine: MediaEngine,
        mut setting_engine: SettingEngine,
        interceptor: Box<dyn Interceptor>,
    ) -> Result<Self> {
        configuration.validate()?;

        // The one place in `rtc` that resolves a default crypto provider. The application
        // either supplies one through `SettingEngineBuilder::with_crypto_provider` — which is also how
        // a wrapper crate injects a provider it resolved itself — or gets the feature-selected
        // built-in here, once, at construction. Everything downstream —
        // ICE, DTLS, SRTP, STUN, certificates — receives it explicitly, so no library code
        // reaches for a default behind the caller's back.
        let crypto_provider = match setting_engine.crypto_provider.take() {
            Some(crypto_provider) => crypto_provider,
            None => crypto::default_provider().map_err(|error| {
                Error::Crypto(format!(
                    "peer connection requires a crypto provider: {error}; configure one with SettingEngineBuilder::with_crypto_provider"
                ))
            })?,
        };
        // Record the resolution so `SettingEngine::crypto_provider` reports the provider this
        // connection actually uses, not merely what was requested.
        setting_engine.crypto_provider = Some(crypto_provider.clone());

        let mut candidate_types = vec![];
        if setting_engine.candidates.ice_lite {
            candidate_types.push(ice::candidate::CandidateType::Host);
        } else if configuration.ice_transport_policy == RTCIceTransportPolicy::Relay {
            candidate_types.push(ice::candidate::CandidateType::Relay);
        }

        let mut validated_servers = vec![];
        if !configuration.ice_servers.is_empty() {
            for server in &configuration.ice_servers {
                let url = server.urls()?;
                validated_servers.extend(url);
            }
        }

        let network_types = if setting_engine.candidates.ice_network_types.is_empty() {
            ice::network_type::supported_network_types()
        } else {
            setting_engine.candidates.ice_network_types.clone()
        };

        let mut agent_config = AgentConfig::default()
            .with_lite(setting_engine.candidates.ice_lite)
            .with_urls(validated_servers)
            .with_candidate_types(candidate_types)
            .with_network_types(network_types)
            .with_check_interval(
                setting_engine
                    .timeout
                    .ice_check_interval
                    .unwrap_or(std::time::Duration::from_millis(0)),
            )
            .with_multicast_dns_mode(setting_engine.multicast_dns.mode)
            .with_multicast_dns_local_name(setting_engine.multicast_dns.local_name.clone())
            .with_local_ufrag(setting_engine.candidates.username_fragment.clone())
            .with_local_pwd(setting_engine.candidates.password.clone());
        agent_config.disconnected_timeout = setting_engine.timeout.ice_disconnected_timeout;
        agent_config.failed_timeout = setting_engine.timeout.ice_failed_timeout;
        agent_config.keepalive_interval = setting_engine.timeout.ice_keepalive_interval;
        agent_config.max_binding_requests = setting_engine.timeout.ice_max_binding_requests;
        agent_config.host_acceptance_min_wait = setting_engine.timeout.ice_host_acceptance_min_wait;
        agent_config.srflx_acceptance_min_wait =
            setting_engine.timeout.ice_srflx_acceptance_min_wait;
        agent_config.prflx_acceptance_min_wait =
            setting_engine.timeout.ice_prflx_acceptance_min_wait;
        agent_config.relay_acceptance_min_wait =
            setting_engine.timeout.ice_relay_acceptance_min_wait;
        agent_config.multicast_dns_local_ip = setting_engine.multicast_dns.local_ip;
        agent_config.multicast_dns_query_timeout = setting_engine.multicast_dns.timeout;

        // One random nonce per peer connection, combined with a per-transport discriminator to
        // form the three `RTCTransportId`s. Drawn here rather than from a process-wide counter:
        // a counter is ambient state, and `rtc` may be used many times over in one process.
        // Randomness is what keeps two connections' transports from comparing equal — see
        // `RTCTransportId`.
        let transport_id_nonce: u64 = rand::rng().random();
        let ice_transport_id = RTCTransportId::new(transport_id_nonce, TransportKind::Ice);
        let dtls_transport_id = RTCTransportId::new(transport_id_nonce, TransportKind::Dtls);
        let sctp_transport_id = RTCTransportId::new(transport_id_nonce, TransportKind::Sctp);

        // Create the ICE transport
        let ice_transport = IceTransport::new(
            now,
            agent_config,
            crypto_provider.clone(),
            ice_transport_id,
            setting_engine.ice_sped,
            &setting_engine.candidates.nat_1to1_ips,
            match setting_engine.candidates.nat_1to1_ip_candidate_type {
                RTCIceCandidateType::Host => ice::candidate::CandidateType::Host,
                RTCIceCandidateType::Srflx => ice::candidate::CandidateType::ServerReflexive,
                RTCIceCandidateType::Prflx => ice::candidate::CandidateType::PeerReflexive,
                RTCIceCandidateType::Relay => ice::candidate::CandidateType::Relay,
                RTCIceCandidateType::Unspecified => ice::candidate::CandidateType::Unspecified,
            },
        )?;

        // Create the DTLS transport
        let certificates = std::mem::take(&mut configuration.certificates);
        let dtls_transport = DtlsTransport::new(RTCDtlsTransportConfig {
            id: dtls_transport_id,
            ice_transport_id,
            certificates,
            answering_dtls_role: setting_engine.answering_dtls_role,
            srtp_protection_profiles: setting_engine.srtp_protection_profiles.clone(),
            srtp_profile_selection: setting_engine.srtp_profile_selection,
            dtls_cipher_suites: setting_engine.dtls_cipher_suites.clone(),
            dtls_version_range: setting_engine.dtls_version_range,
            dtls_named_curves: setting_engine.dtls_named_curves.clone(),
            dtls_flight_interval: setting_engine.dtls_flight_interval,
            dtls_maximum_retransmit_number: setting_engine.dtls_maximum_retransmit_number,
            allow_insecure_verification_algorithm: setting_engine
                .allow_insecure_verification_algorithm,
            disable_certificate_fingerprint_verification: setting_engine
                .disable_certificate_fingerprint_verification,
            replay_protection: setting_engine.replay_protection,
            crypto_provider,
        })?;

        // Create the SCTP transport
        let sctp_transport = SctpTransport::new(
            setting_engine.sctp_max_message_size,
            setting_engine.sctp_max_receive_buffer_size,
            setting_engine.sctp_mtu,
            sctp_transport_id,
            dtls_transport_id,
        )
        .with_weighted_fair_queueing(setting_engine.sctp_weighted_fair_queueing)
        .with_rack_tlp(setting_engine.sctp_rack_tlp)
        .with_rto(setting_engine.sctp_rto)
        .with_max_inbound_streams(setting_engine.sctp_max_inbound_streams)
        .with_snap(setting_engine.sctp_snap);

        // Create Pipeline Context
        let ice_handler_context = IceHandlerContext::new(ice_transport);
        let dtls_handler_context = DtlsHandlerContext::new(dtls_transport);
        let sctp_handler_context = SctpHandlerContext::new(now, sctp_transport);

        // Listed in full rather than filled from `Default`: the ICE and DTLS handler contexts
        // own a crypto provider, and deriving `Default` for them would mean resolving one
        // implicitly. The provider is chosen once above and threaded from here.
        let pipeline_context = PipelineContext {
            demuxer_handler_context: DemuxerHandlerContext::default(),
            ice_handler_context,
            dtls_handler_context,
            sctp_handler_context,
            datachannel_handler_context: DataChannelHandlerContext::new(now),
            srtp_handler_context: SrtpHandlerContext::default(),
            interceptor_handler_context: InterceptorHandlerContext::default(),
            endpoint_handler_context: EndpointHandlerContext::default(),
            media_read_outs: VecDeque::new(),
            data_read_outs: VecDeque::new(),
            belt: VecDeque::new(),
            write_outs: VecDeque::new(),
            event_outs: VecDeque::new(),
            stats: RTCStatsAccumulator::default(),
            now,
        };

        Ok(Self {
            configuration,
            media_engine,
            setting_engine,
            interceptor,
            local_description: None,
            current_local_description: None,
            pending_local_description: None,
            remote_description: None,
            current_remote_description: None,
            pending_remote_description: None,
            signaling_state: RTCSignalingState::Stable,
            peer_connection_state: RTCPeerConnectionState::New,
            can_trickle_ice_candidates: None,
            pipeline_context,
            data_channels: DataChannelRegistry::new(),
            data_channel_created: false,
            rtp_transceivers: Vec::new(),
            greater_mid: -1,
            default_remote_stream_id: None,
            sdp_origin: Origin::default(),
            last_offer: String::new(),
            last_answer: String::new(),
            local_ufrags_to_replace: Vec::new(),
            negotiation_needed_state: NegotiationNeededState::Empty,
            is_negotiation_ongoing: false,
        })
    }

    /// generate_unmatched_sdp generates an SDP that doesn't take remote state into account
    /// This is used for the initial call for CreateOffer
    pub(super) fn generate_unmatched_sdp(&mut self) -> Result<SessionDescription> {
        let d = SessionDescription::new_jsep_session_description(false);

        let ice_params = self.ice_transport().get_local_parameters()?;
        let candidates = self.ice_transport().get_local_candidates()?;

        let mut media_sections = vec![];

        for (i, t) in self.rtp_transceivers.iter_mut().enumerate() {
            if t.stopped() {
                // A previous create_offer can have allocated a MID without the
                // offer ever being applied. Only an applied slot needs rejecting.
                if let Some(mid) = t.mid()
                    && let Some(desc) = &self.pending_local_description
                    && let Some(media) = get_by_mid(mid, desc)
                {
                    media_sections.push(MediaSection {
                        mid: mid.clone(),
                        rejected: Some(media.media_name.clone()),
                        ..Default::default()
                    });
                }
                continue;
            }
            if let Some(sender) = t.sender_mut() {
                sender.set_negotiated();
            }

            if let Some(mid) = t.mid().clone() {
                media_sections.push(MediaSection {
                    mid,
                    transceiver_index: i,
                    ..Default::default()
                });
            }
        }

        if self.data_channel_created || !self.data_channels.is_empty() {
            media_sections.push(MediaSection {
                mid: application_mid(&media_sections),
                transceiver_index: usize::MAX,
                data: true,
                ..Default::default()
            });
        }

        let dtls_fingerprints = if let Some(cert) = self.dtls_transport().certificates.first() {
            cert.get_fingerprints(self.dtls_transport().crypto_provider.crypto())?
        } else {
            return Err(Error::ErrNonCertificate);
        };

        let sctp_init = self
            .sctp_transport()
            .snap
            .local_sctp_init(DescriptionRole::Offer);
        let params = PopulateSdpParams {
            media_description_fingerprint: self.setting_engine.sdp_media_level_fingerprints,
            is_ice_lite: self.setting_engine.candidates.ice_lite,
            is_extmap_allow_mixed: true,
            connection_role: DEFAULT_DTLS_ROLE_OFFER.to_connection_role(),
            ice_gathering_state: self.ice_transport().ice_gathering_state,
            match_bundle_group: None,
            sctp_max_message_size: self.setting_engine.sctp_max_message_size.as_usize(),
            sctp_init,
            ignore_rid_pause_for_recv: false,
            write_ssrc_attributes_for_simulcast: self
                .setting_engine
                .write_ssrc_attributes_for_simulcast,
            role: DescriptionRole::Offer,
        };
        RTCPeerConnection::populate_sdp(
            d,
            &dtls_fingerprints,
            &self.media_engine,
            &mut self.rtp_transceivers,
            &candidates,
            &ice_params,
            &media_sections,
            params,
        )
    }

    /// generate_matched_sdp generates a SDP and takes the remote state into account
    /// this is used everytime we have a remote_description
    pub(super) fn generate_matched_sdp(
        &mut self,
        role: DescriptionRole,
        connection_role: ConnectionRole,
        ignore_rid_pause_for_recv: bool,
    ) -> Result<SessionDescription> {
        let mut d = SessionDescription::new_jsep_session_description(false);
        d = d.with_value_attribute(ATTR_KEY_MSID_SEMANTIC.to_owned(), "WMS *".to_owned());

        let ice_params = self.ice_transport().get_local_parameters()?;
        let candidates = self.ice_transport().get_local_candidates()?;

        let mut media_sections = vec![];
        let mut already_have_application_media_section = false;
        let is_extmap_allow_mixed = is_ext_map_allow_mixed_set(self.remote_description());

        // Cloned to avoid borrowing conflicts
        let remote = self.remote_description().and_then(|r| r.parsed.clone());

        let mut reusable = VecDeque::new();
        let has_data_channels = self.data_channel_created || !self.data_channels.is_empty();
        if let Some(remote) = remote {
            for media in &remote.media_descriptions {
                if let Some(mid_value) = get_mid_value(media) {
                    if mid_value.is_empty() {
                        return Err(Error::ErrPeerConnRemoteDescriptionWithoutMidValue);
                    }

                    // Whether the section was rejected before this offer.
                    let is_rejected_slot = role == DescriptionRole::Offer
                        && (media.is_rejected()
                            || self
                                .current_local_description
                                .as_ref()
                                .and_then(|d| get_by_mid(mid_value, d))
                                .is_some_and(MediaDescriptionExt::is_rejected));
                    let unacceptable = Self::is_unacceptable(media, &self.rtp_transceivers);

                    let is_data = media.is_webrtc_datachannel();
                    if is_data
                        && match role {
                            DescriptionRole::Answer => !unacceptable,
                            DescriptionRole::Offer => !is_rejected_slot || has_data_channels,
                        }
                    {
                        media_sections.push(MediaSection {
                            mid: mid_value.to_owned(),
                            transceiver_index: usize::MAX,
                            data: true,
                            ..Default::default()
                        });
                        already_have_application_media_section = true;
                        continue;
                    }

                    let index = RTCPeerConnection::find_by_mid(mid_value, &self.rtp_transceivers);
                    // RFC 3264 §6 requires a corresponding answer section even if there is no
                    // local transceiver for the offered one.
                    if is_data
                        || unacceptable
                        || index.is_some_and(|i| {
                            let t = &self.rtp_transceivers[i];
                            t.stopped() && (role == DescriptionRole::Offer || !t.stopping())
                        })
                    {
                        // Only a previously rejected slot can be recycled. A new
                        // local stop must be signaled to the peer first (RFC 9429 §5.2.2).
                        if is_rejected_slot {
                            reusable.push_back(media_sections.len());
                        }
                        media_sections.push(MediaSection {
                            mid: mid_value.to_owned(),
                            rejected: Some(media.media_name.clone()),
                            ..Default::default()
                        });
                        continue;
                    }

                    if let Some(i) = index {
                        if let Some(sender) = self.rtp_transceivers[i].sender_mut() {
                            sender.set_negotiated();
                        }

                        let extensions = rtp_extensions_from_media_description(media)?;
                        media_sections.push(MediaSection {
                            mid: mid_value.to_owned(),
                            transceiver_index: i,
                            offered_direction: get_peer_direction(&remote, media),
                            match_extensions: extensions,
                            rid_map: get_rids(media),
                            ..Default::default()
                        });
                    } else {
                        return Err(Error::ErrPeerConnTransceiverMidNil);
                    }
                }
            }
        }

        // If we are offering also include unmatched local transceivers
        let match_bundle_group = if role == DescriptionRole::Offer {
            let already_matched: HashSet<String> =
                media_sections.iter().map(|s| s.mid.clone()).collect();

            for (i, t) in self.rtp_transceivers.iter_mut().enumerate() {
                if let Some(mid) = t.mid().clone() {
                    if t.stopped() || already_matched.contains(&mid) {
                        continue;
                    }

                    if let Some(sender) = t.sender_mut() {
                        sender.set_negotiated();
                    }

                    let section = MediaSection {
                        mid,
                        transceiver_index: i,
                        ..Default::default()
                    };
                    if let Some(slot) = reusable.pop_front() {
                        media_sections[slot] = section;
                    } else {
                        media_sections.push(section);
                    }
                }
            }

            if has_data_channels && !already_have_application_media_section {
                media_sections.push(MediaSection {
                    mid: application_mid(&media_sections),
                    transceiver_index: usize::MAX,
                    data: true,
                    ..Default::default()
                });
            }
            None
        } else {
            self.remote_description()
                .as_ref()
                .and_then(|d| d.parsed.as_ref())
                .and_then(get_bundle_group)
                .map(ToOwned::to_owned)
                .or(Some(String::new()))
        };

        let dtls_fingerprints = if let Some(cert) = self.dtls_transport().certificates.first() {
            cert.get_fingerprints(self.dtls_transport().crypto_provider.crypto())?
        } else {
            return Err(Error::ErrNonCertificate);
        };

        let sctp_init = self.sctp_transport().snap.local_sctp_init(role);
        let params = PopulateSdpParams {
            media_description_fingerprint: self.setting_engine.sdp_media_level_fingerprints,
            is_ice_lite: self.setting_engine.candidates.ice_lite,
            is_extmap_allow_mixed,
            connection_role,
            ice_gathering_state: self.ice_transport().ice_gathering_state,
            match_bundle_group,
            sctp_max_message_size: self.setting_engine.sctp_max_message_size.as_usize(),
            sctp_init,
            ignore_rid_pause_for_recv,
            write_ssrc_attributes_for_simulcast: self
                .setting_engine
                .write_ssrc_attributes_for_simulcast,
            role,
        };
        RTCPeerConnection::populate_sdp(
            d,
            &dtls_fingerprints,
            &self.media_engine,
            &mut self.rtp_transceivers,
            &candidates,
            &ice_params,
            &media_sections,
            params,
        )
    }

    pub(super) fn populate_local_candidates(
        &self,
        session_description: Option<&RTCSessionDescription>,
    ) -> Option<RTCSessionDescription> {
        if session_description.is_none() {
            return session_description.cloned();
        }

        if let Some(sd) = session_description {
            let candidates = rtc_ice_candidates_from_ice_candidates(
                self.ice_transport().agent.get_local_candidates(),
            );

            let mut parsed = match sd.unmarshal() {
                Ok(parsed) => parsed,
                Err(_) => return Some(sd.clone()),
            };

            if let Some(index) = parsed
                .media_descriptions
                .iter()
                .position(|m| m.media_name.port.value != 0)
            {
                let mut m = parsed.media_descriptions.remove(index);
                m = match add_candidates_to_media_descriptions(
                    &candidates,
                    m,
                    self.ice_transport().ice_gathering_state,
                ) {
                    Ok(m) => m,
                    Err(_) => return Some(sd.clone()),
                };
                parsed.media_descriptions.insert(index, m);
            }

            Some(RTCSessionDescription {
                sdp_type: sd.sdp_type,
                sdp: parsed.marshal(),
                parsed: Some(parsed),
            })
        } else {
            None
        }
    }

    // 4.4.1.6 Set the SessionDescription
    pub(super) fn set_description(
        &mut self,
        now: Instant,
        sd: &RTCSessionDescription,
        op: StateChangeOp,
    ) -> Result<()> {
        if sd.sdp_type == RTCSdpType::Unspecified {
            return Err(Error::ErrPeerConnSDPTypeInvalidValue);
        }

        fn bundle_tag(desc: &RTCSessionDescription) -> Option<&str> {
            let mut group = desc
                .parsed
                .as_ref()?
                .attribute(ATTR_KEY_GROUP)?
                .split_whitespace();
            if group.next()? != "BUNDLE" {
                return None;
            }
            group.next()
        }

        // Compare final answers. A pending offer can still be rolled back.
        let tag_rejected = sd.sdp_type == RTCSdpType::Answer
            && self
                .current_local_description
                .iter()
                .chain(&self.current_remote_description)
                .find(|d| d.sdp_type == RTCSdpType::Answer)
                .and_then(bundle_tag)
                .zip(bundle_tag(sd))
                .is_some_and(|(old, new)| {
                    old != new && get_by_mid(old, sd).is_some_and(MediaDescriptionExt::is_rejected)
                });

        let next_state = {
            let cur = self.signaling_state;
            let new_sdpdoes_not_match_offer = Error::ErrSDPDoesNotMatchOffer;
            let new_sdpdoes_not_match_answer = Error::ErrSDPDoesNotMatchAnswer;

            match op {
                StateChangeOp::SetLocal => {
                    match sd.sdp_type {
                        // stable->SetLocal(offer)->have-local-offer
                        RTCSdpType::Offer => {
                            if sd.sdp != self.last_offer {
                                Err(new_sdpdoes_not_match_offer)
                            } else {
                                let next_state = check_next_signaling_state(
                                    cur,
                                    RTCSignalingState::HaveLocalOffer,
                                    StateChangeOp::SetLocal,
                                    sd.sdp_type,
                                );
                                if next_state.is_ok() {
                                    self.pending_local_description = Some(sd.clone());
                                }
                                next_state
                            }
                        }
                        // have-remote-offer->SetLocal(answer)->stable
                        // have-local-pranswer->SetLocal(answer)->stable
                        RTCSdpType::Answer => {
                            if sd.sdp != self.last_answer {
                                Err(new_sdpdoes_not_match_answer)
                            } else {
                                let next_state = check_next_signaling_state(
                                    cur,
                                    RTCSignalingState::Stable,
                                    StateChangeOp::SetLocal,
                                    sd.sdp_type,
                                );
                                if next_state.is_ok() {
                                    let pending_remote_description =
                                        self.pending_remote_description.take();
                                    let _pending_local_description =
                                        self.pending_local_description.take();

                                    self.current_local_description = Some(sd.clone());
                                    self.current_remote_description = pending_remote_description;
                                }
                                next_state
                            }
                        }
                        RTCSdpType::Rollback => {
                            let next_state = check_next_signaling_state(
                                cur,
                                RTCSignalingState::Stable,
                                StateChangeOp::SetLocal,
                                sd.sdp_type,
                            );
                            if next_state.is_ok() {
                                self.pending_local_description = None;
                                // Undo the transceiver associations/creations made by the
                                // now-abandoned offer (RFC 9429, Section 5.7).
                                self.rollback_transceivers()?;
                            }
                            next_state
                        }
                        // have-remote-offer->SetLocal(pranswer)->have-local-pranswer
                        RTCSdpType::Pranswer => {
                            if sd.sdp != self.last_answer {
                                Err(new_sdpdoes_not_match_answer)
                            } else {
                                let next_state = check_next_signaling_state(
                                    cur,
                                    RTCSignalingState::HaveLocalPranswer,
                                    StateChangeOp::SetLocal,
                                    sd.sdp_type,
                                );
                                if next_state.is_ok() {
                                    self.pending_local_description = Some(sd.clone());
                                }
                                next_state
                            }
                        }
                        _ => Err(Error::ErrPeerConnStateChangeInvalid),
                    }
                }
                StateChangeOp::SetRemote => {
                    match sd.sdp_type {
                        // stable->SetRemote(offer)->have-remote-offer
                        RTCSdpType::Offer => {
                            let next_state = check_next_signaling_state(
                                cur,
                                RTCSignalingState::HaveRemoteOffer,
                                StateChangeOp::SetRemote,
                                sd.sdp_type,
                            );
                            if next_state.is_ok() {
                                self.pending_remote_description = Some(sd.clone());
                            }
                            next_state
                        }
                        // have-local-offer->SetRemote(answer)->stable
                        // have-remote-pranswer->SetRemote(answer)->stable
                        RTCSdpType::Answer => {
                            let next_state = check_next_signaling_state(
                                cur,
                                RTCSignalingState::Stable,
                                StateChangeOp::SetRemote,
                                sd.sdp_type,
                            );
                            if next_state.is_ok() {
                                let pending_local_description =
                                    self.pending_local_description.take();

                                let _pending_remote_description =
                                    self.pending_remote_description.take();

                                self.current_remote_description = Some(sd.clone());
                                self.current_local_description = pending_local_description;
                            }
                            next_state
                        }
                        RTCSdpType::Rollback => {
                            let next_state = check_next_signaling_state(
                                cur,
                                RTCSignalingState::Stable,
                                StateChangeOp::SetRemote,
                                sd.sdp_type,
                            );
                            if next_state.is_ok() {
                                self.pending_remote_description = None;
                                // Undo the transceiver associations/creations made by the
                                // now-abandoned offer (RFC 9429, Section 5.7).
                                self.rollback_transceivers()?;
                            }
                            next_state
                        }
                        // have-local-offer->SetRemote(pranswer)->have-remote-pranswer
                        RTCSdpType::Pranswer => {
                            let next_state = check_next_signaling_state(
                                cur,
                                RTCSignalingState::HaveRemotePranswer,
                                StateChangeOp::SetRemote,
                                sd.sdp_type,
                            );
                            if next_state.is_ok() {
                                self.pending_remote_description = Some(sd.clone());
                            }
                            next_state
                        }
                        _ => Err(Error::ErrPeerConnStateChangeInvalid),
                    }
                } //_ => Err(Error::ErrPeerConnStateChangeUnhandled.into()),
            }
        };

        match next_state {
            Ok(next_state) => {
                // Apply rejection before checking negotiation-needed, including for a
                // directionless section. Retire the handle only on a final answer.
                if (op == StateChangeOp::SetRemote || sd.sdp_type == RTCSdpType::Answer)
                    && let Some(parsed) = &sd.parsed
                {
                    for media in &parsed.media_descriptions {
                        if media.is_rejected()
                            && let Some(mid) = get_mid_value(media)
                            && let Some(index) = Self::find_by_mid(mid, &self.rtp_transceivers)
                        {
                            let t = &mut self.rtp_transceivers[index];
                            t.stop(&self.media_engine, &mut self.interceptor)?;
                            if sd.sdp_type == RTCSdpType::Answer {
                                t.retire();
                            }
                            self.end_remote_track(now, index);
                        }
                    }
                }
                self.process_remote_track_directions(now, sd, op);
                if tag_rejected {
                    self.pipeline_context
                        .dtls_handler_context
                        .bundle_tag_rejected = Some(now);
                }
                self.signaling_state = next_state;
                let reached_stable = self.signaling_state == RTCSignalingState::Stable;
                if sd.sdp_type == RTCSdpType::Answer
                    && let Some(local) = &self.current_local_description
                    && !ice_ufrags(local).any(|u| self.local_ufrags_to_replace.contains(&u))
                {
                    self.local_ufrags_to_replace.clear();
                }
                if reached_stable {
                    self.is_negotiation_ongoing = false;
                    // Negotiation has committed: any transceiver that was created while applying
                    // a remote offer is now part of the stable state, so clear the
                    // created-by-remote flag. This keeps the flag meaning exactly "created by the
                    // current pending (uncommitted) offer", which is what rollback relies on.
                    for t in &mut self.rtp_transceivers {
                        t.set_created_by_remote_description(false);
                        t.finish_offer(false);
                    }
                }
                self.do_signaling_state_change(next_state);
                if reached_stable {
                    // W3C "update the negotiation-needed flag" is re-run each time the connection
                    // returns to a stable signaling state. A transceiver added while the
                    // connection was mid-negotiation (`negotiation_needed_op` step 2.3 bails out
                    // when not stable) had its negotiation-needed check deferred; re-running it now
                    // fires `OnNegotiationNeededEvent` if anything is still un-negotiated.
                    self.trigger_negotiation_needed();
                }
                Ok(())
            }
            Err(err) => Err(err),
        }
    }

    pub(super) fn do_signaling_state_change(&mut self, new_state: RTCSignalingState) {
        log::info!("signaling state changed to {new_state}");
        self.pipeline_context.event_outs.push_back(
            RTCPeerConnectionEvent::OnSignalingStateChangeEvent(new_state),
        );
    }

    // Chrome can close the old DTLS association and move to a new port on
    // BUNDLE tag rejection. The close_notify and final answer may arrive in
    // either order. Never tear down a live association just because the tag moved.
    pub(super) fn resume_bundle_transport(&mut self, msg: &shared::TaggedBytesMut) -> Result<()> {
        use ::dtls::content::ContentType;
        use ::dtls::handshake::{HandshakeType, handshake_header::HandshakeHeader};
        use ::dtls::record_layer::record_layer_header::RecordLayerHeader;
        let now = msg.now;
        let dtls = &mut self.pipeline_context.dtls_handler_context;
        let recent =
            |t: Instant| now.saturating_duration_since(t) < std::time::Duration::from_secs(30);
        if !dtls.bundle_tag_rejected.is_some_and(recent)
            || !dtls.peer_closed.is_some_and(recent)
            || dtls.close_requested.is_some()
            || dtls.dtls_transport.state != RTCDtlsTransportState::Closed
            || dtls.dtls_transport.role() != RTCDtlsRole::Server
            || dtls
                .dtls_transport
                .disable_certificate_fingerprint_verification
            || self.peer_connection_state == RTCPeerConnectionState::Closed
        {
            return Ok(());
        }
        // A normal peer close must remain terminal. Require a new ClientHello
        // on a path already authenticated by ICE before touching the checklist.
        let mut body = &msg.message[..];
        let Ok(header) = RecordLayerHeader::unmarshal(&mut body) else {
            return Ok(());
        };
        let ice = &mut self.pipeline_context.ice_handler_context;
        let agent = &mut ice.ice_transport.agent;
        let addr = msg.transport.peer_addr;
        if header.epoch != 0
            || header.content_type != ContentType::Handshake
            || usize::from(header.content_len) > body.len()
            || usize::from(header.content_len) < HandshakeHeader::default().size()
            || body.first() != Some(&(HandshakeType::ClientHello as u8))
            || !agent.is_authenticated_remote(addr)
            || agent.has_pending_restart()
        {
            return Ok(());
        }
        if agent
            .get_selected_candidate_pair()
            .is_some_and(|(_, remote)| remote.addr() != addr)
        {
            let Some(remote) = agent.get_remote_credentials().cloned() else {
                return Ok(());
            };
            let Some(candidate) = agent
                .get_remote_candidates()
                .iter()
                .find(|c| c.addr() == addr)
                .cloned()
            else {
                return Ok(());
            };
            // Check and nominate the new transport with the negotiated credentials.
            // Sending the server flight on the retired pair would strand the peer.
            agent.apply_restart(now, true)?;
            ice.held_writes.clear();
            agent.add_remote_candidate(candidate)?;
            agent.start_connectivity_checks(now, agent.role(), remote.ufrag, remote.pwd)?;
        }
        // Endpoint removed the old connection on close_notify and retains
        // the server config, including the negotiated fingerprint check.
        dtls.bundle_tag_rejected = None;
        dtls.peer_closed = None;
        dtls.dtls_transport
            .state_change(RTCDtlsTransportState::Connecting);
        Ok(())
    }

    pub(crate) fn ice_transport(&self) -> &IceTransport {
        &self.pipeline_context.ice_handler_context.ice_transport
    }

    pub(crate) fn ice_transport_mut(&mut self) -> &mut IceTransport {
        &mut self.pipeline_context.ice_handler_context.ice_transport
    }

    pub(crate) fn dtls_transport(&self) -> &DtlsTransport {
        &self.pipeline_context.dtls_handler_context.dtls_transport
    }

    pub(crate) fn dtls_transport_mut(&mut self) -> &mut DtlsTransport {
        &mut self.pipeline_context.dtls_handler_context.dtls_transport
    }

    pub(crate) fn sctp_transport(&self) -> &SctpTransport {
        &self.pipeline_context.sctp_handler_context.sctp_transport
    }

    pub(crate) fn sctp_transport_mut(&mut self) -> &mut SctpTransport {
        &mut self.pipeline_context.sctp_handler_context.sctp_transport
    }

    /// add_rtp_transceiver appends t into rtp_transceivers
    /// and fires onNegotiationNeeded;
    /// caller of this method should hold `self.mu` lock
    pub(super) fn add_rtp_transceiver(
        &mut self,
        t: RTCRtpTransceiverInternal,
    ) -> RTCRtpTransceiverId {
        self.rtp_transceivers.push(t);
        self.trigger_negotiation_needed();
        RTCRtpTransceiverId(self.rtp_transceivers.len() - 1)
    }

    /// Undoes the transceiver changes made by an offer/answer transaction that is being rolled
    /// back, as required by RFC 9429, Section 5.7.
    ///
    /// - Transceivers that were implicitly created by applying the remote offer now being rolled
    ///   back are stopped and retired, unless a track has since been attached to them via
    ///   `add_track` (i.e. they have a sender). The latter are kept but disassociated so a
    ///   subsequent `create_offer` can re-add an "m=" section for the attached track.
    /// - Any remaining transceiver that was associated with an "m=" section solely by the
    ///   rolled-back description — i.e. its mid is not present in the current (last stable)
    ///   local or remote description — is disassociated: its mid is cleared and the "m=" section
    ///   index mapping is discarded. Transceivers associated by a prior, already-negotiated
    ///   exchange keep their mid.
    ///
    /// The effect is identical regardless of whether the rollback was applied via
    /// `set_local_description` or `set_remote_description`, as the spec requires.
    /// Ends the remote track of the transceiver at `index`, telling the application if it saw
    /// the track open (W3C webrtc-pc, "stop sending and receiving": the receiver's track is
    /// ended, which fires an event).
    pub(crate) fn end_remote_track(&mut self, now: Instant, index: usize) {
        let Some(track_id) = self.rtp_transceivers[index]
            .receiver_mut()
            .as_mut()
            .and_then(|receiver| receiver.end_track())
        else {
            return;
        };
        let ctx = &mut self.pipeline_context.interceptor_handler_context;
        ctx.queue_track_event(now, RTCTrackEvent::OnEnded(track_id));
        ctx.refresh_muted_tracks(&self.rtp_transceivers);
    }

    /// Applies the direction each media section of an applied description gives its transceiver
    /// to that transceiver's remote track (W3C webrtc-pc, "set the RTCSessionDescription" and
    /// "process remote tracks").
    ///
    /// A local description sets `[[Receptive]]` from its direction; a remote one clears it when
    /// this side may no longer receive. Either way, an answer or any remote description that
    /// moves the transceiver from receiving to not receiving mutes the track ("process the removal
    /// of a remote track"), and records the direction as `[[FiredDirection]]`. A rejected section
    /// is left to the rejection above, which ends the track instead.
    fn process_remote_track_directions(
        &mut self,
        now: Instant,
        sd: &RTCSessionDescription,
        op: StateChangeOp,
    ) {
        if sd.sdp_type == RTCSdpType::Rollback {
            return;
        }
        let Some(parsed) = &sd.parsed else {
            return;
        };
        let remote = op == StateChangeOp::SetRemote;
        let mut muted = false;
        for media in &parsed.media_descriptions {
            if media.is_webrtc_datachannel() || media.is_rejected() {
                continue;
            }
            let Some(index) =
                get_mid_value(media).and_then(|mid| Self::find_by_mid(mid, &self.rtp_transceivers))
            else {
                continue;
            };
            let t = &mut self.rtp_transceivers[index];
            // An offered section of another type is going to be rejected.
            if t.stopped() || t.kind() != RtpCodecKind::from(media.media_name.media.as_str()) {
                continue;
            }
            let direction = match get_peer_direction(parsed, media) {
                direction if remote => direction.reverse(),
                direction => direction,
            };
            if !remote {
                t.set_receptive(direction.has_recv());
            } else if !direction.has_recv() {
                t.set_receptive(false);
            }
            if remote || matches!(sd.sdp_type, RTCSdpType::Answer | RTCSdpType::Pranswer) {
                if !direction.has_recv()
                    && t.fired_direction().has_recv()
                    && let Some(track_id) = t.receiver_mut().as_mut().and_then(|r| r.mute_track())
                {
                    self.pipeline_context
                        .interceptor_handler_context
                        .queue_track_event(now, RTCTrackEvent::OnMute(track_id));
                    muted = true;
                }
                self.rtp_transceivers[index].set_fired_direction(direction);
            }
        }
        if muted {
            self.pipeline_context
                .interceptor_handler_context
                .has_muted_tracks = true;
        }
    }

    /// Runs every step of applying a remote description that the description can make fail, without
    /// changing anything. A description that is refused has to leave the session as it was
    /// (RFC 9429 section 5.10), and most of the steps cannot be undone.
    ///
    /// Returns what the description comes to: that of an offer with the sections marked as rejected
    /// that are going to be. All the rest goes by it, so that everything has the same transport.
    pub(super) fn check_remote_description(
        &self,
        remote: &RTCSessionDescription,
    ) -> Result<Option<SessionDescription>> {
        let next_state = match remote.sdp_type {
            RTCSdpType::Offer => RTCSignalingState::HaveRemoteOffer,
            RTCSdpType::Pranswer => RTCSignalingState::HaveRemotePranswer,
            RTCSdpType::Answer | RTCSdpType::Rollback => RTCSignalingState::Stable,
            _ => return Err(Error::ErrPeerConnSDPTypeInvalidValue),
        };
        check_next_signaling_state(
            self.signaling_state,
            next_state,
            StateChangeOp::SetRemote,
            remote.sdp_type,
        )?;
        let Some(parsed) = &remote.parsed else {
            return Ok(None);
        };

        let mut media_engine = self.media_engine.clone();
        let mut transceivers = self.rtp_transceivers.clone();
        let mut parsed = parsed.clone();
        if remote.sdp_type == RTCSdpType::Answer {
            media_engine.update_from_remote_description(&parsed)?;
            Self::apply_answered_sections(&parsed, &mut media_engine, &mut transceivers)?;
        } else {
            parsed = Self::acceptable_sections(&parsed, &transceivers);
            media_engine.update_from_remote_description(&parsed)?;
            Self::apply_offered_sections(&parsed, &mut media_engine, &mut transceivers)?;
        }
        if remote.sdp_type == RTCSdpType::Offer {
            // As the answer is going to accept them, see `generate_matched_sdp`.
            parsed = with_one_transport(parsed, |media| {
                media.is_webrtc_datachannel()
                    || get_mid_value(media)
                        .and_then(|mid| Self::find_by_mid(mid, &transceivers))
                        .map(|i| &transceivers[i])
                        .is_some_and(|t| {
                            !t.stopped()
                                && !t
                                    .get_codecs(&media_engine, DescriptionRole::Answer, &[], &[])
                                    .is_empty()
                        })
            });
        }

        if parsed
            .media_descriptions
            .iter()
            .all(MediaDescriptionExt::is_rejected)
        {
            return Ok(Some(parsed));
        }
        let (ufrag, pwd, _) = extract_ice_details(&parsed)?;
        if ufrag.is_empty() {
            return Err(Error::ErrRemoteUfragEmpty);
        }
        if pwd.is_empty() {
            return Err(Error::ErrRemotePwdEmpty);
        }
        if self.ice_transport().state() == transport::RTCIceTransportState::New {
            extract_fingerprints(&parsed)?;
        }
        Ok(Some(parsed))
    }

    /// Associates each section of a remote offer with a transceiver, creating those that are
    /// missing at the end of `transceivers`.
    pub(super) fn apply_offered_sections(
        offer: &SessionDescription,
        media_engine: &mut MediaEngine,
        transceivers: &mut Vec<RTCRtpTransceiverInternal>,
    ) -> Result<()> {
        for media in &offer.media_descriptions {
            let mid = match get_mid_value(media) {
                Some(mid) if !mid.is_empty() => mid,
                _ => return Err(Error::ErrPeerConnRemoteDescriptionWithoutMidValue),
            };
            if media.is_webrtc_datachannel() || media.is_rejected() {
                continue;
            }

            let kind = RtpCodecKind::from(media.media_name.media.as_str());
            let direction = get_peer_direction(offer, media);
            let transceiver = match Self::find_by_mid(mid, transceivers) {
                Some(i) => Some(&mut transceivers[i]),
                None => Self::satisfy_type_and_direction(kind, direction, transceivers),
            };
            if let Some(transceiver) = transceiver {
                transceiver.set_codecs_from_remote_description(
                    media,
                    media_engine,
                    DescriptionRole::Offer,
                )?;
                if transceiver.mid().is_none() {
                    transceiver.set_mid(mid.to_string())?;
                }
                continue;
            }

            // Recvonly whatever is offered (RFC 9429 section 5.10): the offerer may start to send in
            // this section later, and add_track makes it sendrecv.
            let mut transceiver = RTCRtpTransceiverInternal::new(
                kind,
                None,
                RTCRtpTransceiverInit {
                    direction: RTCRtpTransceiverDirection::Recvonly,
                    streams: vec![],
                    send_encodings: vec![],
                },
            );
            transceiver.set_codecs_from_remote_description(
                media,
                media_engine,
                DescriptionRole::Offer,
            )?;
            transceiver.set_mid(mid.to_string())?;
            // Mark as implicitly created by a remote offer so that, if this offer is later rolled
            // back, the transceiver is stopped and removed (RFC 9429, Section 5.7) - unless a track
            // is attached via add_track.
            transceiver.set_created_by_remote_description(true);
            transceivers.push(transceiver);
        }
        Ok(())
    }

    /// Applies each section of a remote answer to the transceiver that was offered in it.
    pub(super) fn apply_answered_sections(
        answer: &SessionDescription,
        media_engine: &mut MediaEngine,
        transceivers: &mut [RTCRtpTransceiverInternal],
    ) -> Result<()> {
        for media in &answer.media_descriptions {
            let mid = match get_mid_value(media) {
                Some(mid) if !mid.is_empty() => mid,
                _ => return Err(Error::ErrPeerConnRemoteDescriptionWithoutMidValue),
            };
            if media.is_webrtc_datachannel()
                || media.is_rejected()
                || RtpCodecKind::from(media.media_name.media.as_str()) == RtpCodecKind::Unspecified
            {
                continue;
            }
            let index =
                Self::find_by_mid(mid, transceivers).ok_or(Error::ErrPeerConnTransceiverMidNil)?;
            let transceiver = &mut transceivers[index];
            let direction = get_peer_direction(answer, media).reverse();
            transceiver.set_current_direction(direction);
            transceiver.set_may_send(direction.has_send());
            transceiver.set_codecs_from_remote_description(
                media,
                media_engine,
                DescriptionRole::Answer,
            )?;
        }
        Ok(())
    }

    pub(super) fn rollback_transceivers(&mut self) -> Result<()> {
        // Mids that were associated by the last stable offer/answer exchange. A transceiver
        // whose mid appears here was not associated by the rolled-back description and must be
        // left untouched.
        let negotiated_mids = self.current_description_mids();

        // Stop and retire transceivers created by the rolled-back remote offer that have no
        // attached track. `created_by_remote_description` is cleared once negotiation reaches
        // stable, so a set flag denotes a transceiver created by the pending, not-yet-committed
        // offer. They stay in the list, as ids are indices into it: removing one would give the
        // transceivers after it other ids.
        for t in &mut self.rtp_transceivers {
            if t.created_by_remote_description() && t.sender().is_none() {
                t.stop(&self.media_engine, &mut self.interceptor)?;
                t.retire();
                t.disassociate();
            }
        }

        // Disassociate any remaining transceiver that was associated with an "m=" section solely
        // by the rolled-back description.
        for t in &mut self.rtp_transceivers {
            let associated_by_rolled_back_desc = t
                .mid()
                .as_ref()
                .is_some_and(|mid| !negotiated_mids.contains(mid));
            if associated_by_rolled_back_desc {
                t.disassociate();
            } else {
                t.finish_offer(true);
            }
        }

        // The created-by-remote flag on any survivors is cleared by the caller once the state
        // machine settles back to `stable` (see `set_description`).

        Ok(())
    }

    /// Collects the set of mids associated by the current (last stable) local and remote
    /// descriptions. Used by rollback to distinguish transceivers associated by a prior,
    /// already-negotiated exchange from those associated only by the description being rolled back.
    fn current_description_mids(&self) -> HashSet<String> {
        let mut mids = HashSet::new();
        for desc in [
            self.current_local_description.as_ref(),
            self.current_remote_description.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            if let Some(parsed) = desc.parsed.as_ref() {
                for media in &parsed.media_descriptions {
                    if let Some(mid) = get_mid_value(media)
                        && !mid.is_empty()
                    {
                        mids.insert(mid.clone());
                    }
                }
            }
        }
        mids
    }

    /// Whether the transceiver at `index` is negotiated to send. A provisional answer lets it.
    pub(crate) fn may_send_media(&self, index: usize) -> bool {
        let transceiver = &self.rtp_transceivers[index];
        !transceiver.stopped()
            && transceiver.mid().is_some()
            && transceiver.may_send().unwrap_or(matches!(
                self.signaling_state,
                RTCSignalingState::HaveLocalPranswer | RTCSignalingState::HaveRemotePranswer
            ))
    }

    fn start_rtp_senders(&mut self) -> Result<()> {
        // Collect SSRCs, kinds, mids, rids, encoding indices, rtx_ssrc, and transceiver_id for outbound stream accumulators
        // We do this in two phases to avoid borrow conflicts
        #[allow(clippy::type_complexity)]
        let mut outbound_streams_to_create: Vec<(
            u32,
            RtpCodecKind,
            String,
            Option<String>,
            u32,
            Option<u32>,
            RTCRtpTransceiverId,
        )> = Vec::new();

        for (transceiver_id, transceiver) in self.rtp_transceivers.iter_mut().enumerate() {
            if transceiver.stopped() {
                continue;
            }
            // Get kind and mid before mutable borrow of sender
            let kind = transceiver.kind();
            let mid = transceiver.mid().clone().unwrap_or_default();

            if let Some(sender) = transceiver.sender_mut()
                && sender.is_negotiated()
                && !sender.track().codings().is_empty()
            {
                if sender.has_sent() {
                    sender.interceptor_local_streams_op(
                        &self.media_engine,
                        &mut self.interceptor,
                        true,
                    );
                    continue;
                }

                // Collect SSRCs for stats accumulator creation
                for (encoding_index, coding) in sender.track().codings().iter().enumerate() {
                    if let Some(ssrc) = coding.rtp_coding_parameters.ssrc {
                        let rid = coding.rtp_coding_parameters.rid.clone();
                        let rtx_ssrc = coding
                            .rtp_coding_parameters
                            .rtx
                            .as_ref()
                            .map(|rtx| rtx.ssrc);
                        outbound_streams_to_create.push((
                            ssrc,
                            kind,
                            mid.clone(),
                            rid,
                            encoding_index as u32,
                            rtx_ssrc,
                            RTCRtpTransceiverId(transceiver_id),
                        ));
                    }
                }

                sender.interceptor_local_streams_op(
                    &self.media_engine,
                    &mut self.interceptor,
                    true,
                );

                sender.set_sent();
            }
        }

        // Create outbound stream accumulators
        for (ssrc, kind, mid, rid, encoding_index, rtx_ssrc, transceiver_id) in
            outbound_streams_to_create
        {
            self.pipeline_context
                .stats
                .get_or_create_outbound_rtp_streams(
                    ssrc,
                    kind,
                    &mid,
                    rid.as_deref(),
                    encoding_index,
                    rtx_ssrc,
                    transceiver_id,
                );
        }

        Ok(())
    }

    pub(super) fn start_rtp(&mut self, remote_desc: RTCSessionDescription) -> Result<()> {
        self.start_rtp_senders()?;

        let mut incoming_tracks = if let Some(parsed) = &remote_desc.parsed {
            track_details_from_sdp(parsed)
        } else {
            vec![]
        };
        for track in &mut incoming_tracks {
            if track.stream_id.is_empty() {
                let default_stream_id = self
                    .default_remote_stream_id
                    .get_or_insert_with(|| math_rand_alpha(16));
                track.stream_id.clone_from(default_stream_id);
            }
        }
        self.assign_remote_track_ids(&mut incoming_tracks);

        for incoming_track in incoming_tracks.into_iter() {
            if let Some(transceiver) = self.rtp_transceivers.iter_mut().find(|transceiver| {
                transceiver.mid().as_ref() == Some(&incoming_track.mid)
                    && incoming_track.kind == transceiver.kind()
                    && transceiver.direction().has_recv()
            }) && let Some(receiver) = transceiver.receiver_mut()
            {
                let is_declared = incoming_track.ssrc.is_some() || !incoming_track.rids.is_empty();
                if is_same_remote_track(receiver, &incoming_track) {
                    // Keep SSRCs and codecs learned from RTP; the sender may no longer attach
                    // the MID/RID header extension needed to learn them again.
                    if receiver.track().stream_id() != &incoming_track.stream_id {
                        receiver.track_mut().set_stream_id(incoming_track.stream_id);
                    }
                    receiver.set_stream_declared(is_declared);
                    receiver.rebind_remote_streams(&self.media_engine, self.interceptor.as_mut());
                    continue;
                }

                let mut receive_codings = vec![];
                if !incoming_track.rids.is_empty() {
                    // for incoming_track with rids, defer adding track until received the first RTP
                    // packet with rtp header extension with "urn:ietf:params:rtp-hdrext:sdes:mid" and
                    // "urn:ietf:params:rtp-hdrext:sdes:rtp-stream-id", so that endpoint handler can
                    // map the unknown ssrc to m= line. Here, we should add a track but with 0 ssrc.
                    // The reason is to provide stream_id and track_id information for later usage
                    // when received the first RTP packet. So, it is placeholder here.
                    //
                    // A layer already found stays as it is when others of the track come or go.
                    let is_same_track = receiver.track().track_id() == &incoming_track.track_id;
                    let mut codings = vec![];
                    for rid in incoming_track.rids {
                        let has_rid = |coding: &RTCRtpCodingParameters| {
                            coding.rid.as_ref() == Some(&rid) && coding.ssrc.is_some()
                        };
                        if is_same_track
                            && let Some(found) =
                                receiver.get_coding_parameters().iter().find(|c| has_rid(c))
                            && let Some(coding) = receiver
                                .track()
                                .codings()
                                .iter()
                                .find(|c| has_rid(&c.rtp_coding_parameters))
                        {
                            receive_codings.push(found.clone());
                            codings.push(coding.clone());
                            continue;
                        }
                        let rtp_coding_parameters = RTCRtpCodingParameters {
                            rid: Some(rid),
                            ssrc: None, // Defer receiver's track's ssrc until received the first RTP packet with mid/rid header extension in endpoint handler
                            rtx: None,
                            fec: None,
                        };
                        receive_codings.push(rtp_coding_parameters.clone());
                        codings.push(RTCRtpEncodingParameters {
                            rtp_coding_parameters,
                            codec: None,
                            ..Default::default()
                        })
                    }

                    receiver.set_track(MediaStreamTrack::new(
                        incoming_track.stream_id.clone(),
                        incoming_track.track_id.clone(),
                        format!("remote-{}-{}", incoming_track.kind, math_rand_alpha(16)), //TODO:// Label
                        incoming_track.kind,
                        codings,
                    ));
                } else if let Some(ssrc) = incoming_track.ssrc {
                    let rtp_coding_parameters = RTCRtpCodingParameters {
                        rid: None,
                        ssrc: Some(ssrc),
                        rtx: incoming_track
                            .rtx_ssrc
                            .map(|rtx_ssrc| RTCRtpRtxParameters { ssrc: rtx_ssrc }),
                        fec: incoming_track
                            .fec_ssrc
                            .map(|fec_ssrc| RTCRtpFecParameters { ssrc: fec_ssrc }),
                    };

                    receive_codings.push(rtp_coding_parameters.clone());

                    receiver.set_track(MediaStreamTrack::new(
                        incoming_track.stream_id,
                        incoming_track.track_id,
                        format!("remote-{}-{}", incoming_track.kind, math_rand_alpha(16)), //TODO:// Label
                        incoming_track.kind,
                        vec![RTCRtpEncodingParameters {
                            rtp_coding_parameters,
                            codec: None, // Defer receiver's track's codec until received the first RTP packet with payload_type in endpoint handler
                            ..Default::default()
                        }],
                    ));

                    // Deliberately no `interceptor_remote_streams_op` here. It bound nothing: that
                    // walks the track's codings and skips any whose codec does not resolve, and the
                    // codec above is `None` — deferred until the first RTP packet
                    // names a payload type. So the call read as "bound", always did nothing, and
                    // the streams stayed unbound for the life of the connection.
                    //
                    // The bind happens once the codec is known, in the endpoint handler's
                    // `find_track_id_by_ssrc`.
                } else {
                    // Neither an SSRC nor a RID is declared. The stream is learned from its first
                    // RTP packet: by the MID header extension it carries (RFC 9143 section 9.2),
                    // or, with a single media section, by there being nowhere else it could go.
                    // So this is a placeholder providing the stream and track ids until then.
                    //
                    // A stream already found for the section stays its stream under the new ids: the
                    // sender may no longer attach the MID needed to find it again. Its codec is
                    // left to the next packet, which opens the track and binds it anew.
                    let mut codings = vec![];
                    if let [coding] = receiver.get_coding_parameters()
                        && coding.rid.is_none()
                        && coding.ssrc.is_some()
                    {
                        receive_codings.push(coding.clone());
                        codings.push(RTCRtpEncodingParameters {
                            rtp_coding_parameters: coding.clone(),
                            ..Default::default()
                        });
                    }
                    receiver.set_track(MediaStreamTrack::new(
                        incoming_track.stream_id,
                        incoming_track.track_id,
                        format!("remote-{}-{}", incoming_track.kind, math_rand_alpha(16)), //TODO:// Label
                        incoming_track.kind,
                        codings, // Defer receiver's track's codec until received the first RTP packet with payload_type in endpoint handler
                    ));
                }

                receiver.set_coding_parameters(receive_codings);
                receiver.set_stream_declared(is_declared);
                // Or NACKs and receiver reports for the replaced streams go on. A stream that stays
                // without its codec is bound again by its next packet.
                receiver.rebind_remote_streams(&self.media_engine, self.interceptor.as_mut());

                // A stream that stays may now be another track's, or have another repair stream.
                let track = receiver.track();
                for coding in track.codings() {
                    let coding = &coding.rtp_coding_parameters;
                    if let Some(ssrc) = coding.ssrc {
                        self.pipeline_context.stats.update_inbound_rtp_stream(
                            ssrc,
                            track.track_id(),
                            coding.rtx.as_ref().map(|rtx| rtx.ssrc),
                            coding.fec.as_ref().map(|fec| fec.ssrc),
                        );
                    }
                }
            }
        }

        self.release_rtp_stats();

        Ok(())
    }

    /// Deletes the stats of the streams that a negotiation removed (W3C webrtc-stats section 8.1).
    ///
    /// Those of a sender that `remove_track` took away stay until another one replaces it or the
    /// transceiver is stopped: its transceiver only became inactive in that direction.
    pub(super) fn release_rtp_stats(&mut self) {
        let transceivers = &self.rtp_transceivers;
        let received: HashSet<SSRC> = transceivers
            .iter()
            .filter_map(|transceiver| transceiver.receiver().as_ref())
            .flat_map(|receiver| receiver.track().ssrcs())
            .collect();
        let sent: HashSet<SSRC> = transceivers
            .iter()
            .filter_map(|transceiver| transceiver.sender().as_ref())
            .flat_map(|sender| sender.track().ssrcs())
            .collect();
        self.pipeline_context.stats.retain_rtp_streams(
            |ssrc| received.contains(&ssrc),
            |id, ssrc| {
                let transceiver = &transceivers[id.0];
                sent.contains(&ssrc) || !transceiver.retired() && transceiver.sender().is_none()
            },
        );
    }

    /// Assigns a track id to every incoming track whose `a=msid` carried only the stream id, or that
    /// has none.
    ///
    /// RFC 8830 section 3 has the receiver assign the id of such a track, and section 3.2.2 creates
    /// it only if no track is associated with the media section yet. So a section keeps the id it
    /// already has across descriptions, including when a later description drops the appdata.
    /// All the tracks a section declares without appdata are one track (RFC 8830 section 3), so
    /// they share the id.
    ///
    /// Two sections never end up with the same id because of this: a new id is unique among the
    /// tracks this peer connection knows, and an id another section now names explicitly, or keeps
    /// itself, is not kept. Of two sections that had the same id, as when a sender moved a track
    /// from one to the other, the one still receiving keeps it.
    fn assign_remote_track_ids(&self, incoming_tracks: &mut [sdp::TrackDetails]) {
        let mut used: HashSet<String> = self
            .rtp_transceivers
            .iter()
            .filter_map(|transceiver| transceiver.receiver().as_ref())
            .map(|receiver| receiver.track().track_id().clone())
            .chain(incoming_tracks.iter().map(|track| track.track_id.clone()))
            .filter(|track_id| !track_id.is_empty())
            .collect();
        // Track id -> the section it belongs to in this description.
        let mut owners: HashMap<String, String> = incoming_tracks
            .iter()
            .filter(|track| !track.track_id.is_empty())
            .map(|track| (track.track_id.clone(), track.mid.clone()))
            .collect();
        let mut assigned: HashMap<String, String> = HashMap::new();

        let mut unnamed: Vec<(&mut sdp::TrackDetails, Option<&RTCRtpReceiverInternal>)> =
            incoming_tracks
                .iter_mut()
                .filter(|track| track.track_id.is_empty())
                .map(|track| {
                    let receiver = self
                        .rtp_transceivers
                        .iter()
                        .find(|transceiver| {
                            transceiver.mid().as_ref() == Some(&track.mid)
                                && transceiver.kind() == track.kind
                        })
                        .and_then(|transceiver| transceiver.receiver().as_ref());
                    (track, receiver)
                })
                .collect();
        unnamed.sort_by_key(|(_, receiver)| receiver.is_some_and(|r| r.track_muted()));

        for (incoming_track, receiver) in unnamed {
            if let Some(track_id) = assigned.get(&incoming_track.mid) {
                incoming_track.track_id.clone_from(track_id);
                continue;
            }
            let associated = receiver
                .map(|receiver| receiver.track().track_id().clone())
                .filter(|track_id| {
                    !track_id.is_empty()
                        && owners
                            .get(track_id)
                            .is_none_or(|mid| mid == &incoming_track.mid)
                });
            let track_id = associated.unwrap_or_else(|| {
                loop {
                    let track_id = math_rand_alpha(16);
                    if used.insert(track_id.clone()) {
                        break track_id;
                    }
                }
            });
            owners.insert(track_id.clone(), incoming_track.mid.clone());
            assigned.insert(incoming_track.mid.clone(), track_id.clone());
            incoming_track.track_id = track_id;
        }
    }

    /// Update the PeerConnectionState given the state of relevant transports
    /// <https://www.w3.org/TR/webrtc/#rtcpeerconnectionstate-enum>
    pub(crate) fn update_connection_state(&mut self, is_closed: bool) {
        // Once closed, the state is terminal — ignore any subsequent transport
        // state changes that would otherwise re-evaluate to e.g. `New`.
        if self.peer_connection_state == RTCPeerConnectionState::Closed && !is_closed {
            return;
        }

        let connection_state =
            // The RTCPeerConnection object's [[IsClosed]] slot is true.
            if is_closed {
                RTCPeerConnectionState::Closed
            } else if self.ice_transport().ice_connection_state == RTCIceConnectionState::Failed || self.dtls_transport().state == RTCDtlsTransportState::Failed {
                // Any of the RTCIceTransports or RTCDtlsTransports are in a "failed" state.
                RTCPeerConnectionState::Failed
            } else if self.ice_transport().ice_connection_state == RTCIceConnectionState::Disconnected {
                // Any of the RTCIceTransports or RTCDtlsTransports are in the "disconnected"
                // state and none of them are in the "failed" or "connecting" or "checking" state.
                RTCPeerConnectionState::Disconnected
            } else if (self.ice_transport().ice_connection_state == RTCIceConnectionState::New || self.ice_transport().ice_connection_state == RTCIceConnectionState::Closed) &&
                (self.dtls_transport().state == RTCDtlsTransportState::New || self.dtls_transport().state == RTCDtlsTransportState::Closed) {
                // None of the previous states apply and all RTCIceTransports are in the "new" or "closed" state,
                // and all RTCDtlsTransports are in the "new" or "closed" state, or there are no transports.
                RTCPeerConnectionState::New
            } else if (self.ice_transport().ice_connection_state == RTCIceConnectionState::New || self.ice_transport().ice_connection_state == RTCIceConnectionState::Checking) ||
                (self.dtls_transport().state == RTCDtlsTransportState::New || self.dtls_transport().state == RTCDtlsTransportState::Connecting) {
                // None of the previous states apply and any IceTransport is in the "new" or "checking" state or
                // any DtlsTransport is in the "new" or "connecting" state.
                RTCPeerConnectionState::Connecting
            } else if (self.ice_transport().ice_connection_state == RTCIceConnectionState::Connected || self.ice_transport().ice_connection_state == RTCIceConnectionState::Completed || self.ice_transport().ice_connection_state == RTCIceConnectionState::Closed) &&
                (self.dtls_transport().state == RTCDtlsTransportState::Connected || self.dtls_transport().state == RTCDtlsTransportState::Closed) {
                // All RTCIceTransports and RTCDtlsTransports are in the "connected", "completed" or "closed"
                // state and all RTCDtlsTransports are in the "connected" or "closed" state.
                RTCPeerConnectionState::Connected
            } else {
                RTCPeerConnectionState::New
            };

        if self.peer_connection_state == connection_state {
            return;
        }

        log::info!("peer connection state changed: {connection_state}");
        self.peer_connection_state = connection_state;

        self.pipeline_context.event_outs.push_back(
            RTCPeerConnectionEvent::OnConnectionStateChangeEvent(connection_state),
        );
    }

    /// A public direction change or stop updates the negotiation-needed flag.
    pub(crate) fn on_transceiver_changed(&mut self) {
        self.trigger_negotiation_needed();
    }

    /// Helper to trigger a negotiation needed.
    pub(super) fn trigger_negotiation_needed(&mut self) {
        if !self.do_negotiation_needed() {
            return;
        }
        let _ = self.negotiation_needed_op();
    }

    fn do_negotiation_needed(&mut self) -> bool {
        // https://www.w3.org/TR/webrtc/#updating-the-negotiation-needed-flag
        // non-canon step 1
        if self.negotiation_needed_state == NegotiationNeededState::Run {
            self.negotiation_needed_state = NegotiationNeededState::Queue;
            false
        } else if self.negotiation_needed_state == NegotiationNeededState::Queue {
            false
        } else {
            self.negotiation_needed_state = NegotiationNeededState::Run;
            true
        }
    }

    fn negotiation_needed_op(&mut self) -> bool {
        // https://www.w3.org/TR/webrtc/#updating-the-negotiation-needed-flag
        // Step 2.1
        if self.peer_connection_state == RTCPeerConnectionState::Closed {
            return false;
        }
        // non-canon step 2.2
        // no need to check ops

        // non-canon, run again if there was a request
        // starting defer(after_do_negotiation_needed(params).await);

        // Step 2.3
        if self.signaling_state != RTCSignalingState::Stable {
            return self.after_negotiation_needed_op();
        }

        // Step 2.4
        if !self.check_negotiation_needed() {
            self.is_negotiation_ongoing = false;
            return self.after_negotiation_needed_op();
        }

        // Step 2.5
        if self.is_negotiation_ongoing {
            return self.after_negotiation_needed_op();
        }

        // Step 2.6
        // set negotiation is in middle of ongoing
        self.is_negotiation_ongoing = true;

        // Step 2.7
        self.pipeline_context
            .event_outs
            .push_back(RTCPeerConnectionEvent::OnNegotiationNeededEvent);

        //TODO: do we need this call with new event-based handling?
        self.after_negotiation_needed_op()
    }

    fn after_negotiation_needed_op(&mut self) -> bool {
        let old_negotiation_needed_state = self.negotiation_needed_state;

        self.negotiation_needed_state = NegotiationNeededState::Empty;

        if old_negotiation_needed_state == NegotiationNeededState::Queue {
            self.do_negotiation_needed()
        } else {
            false
        }
    }

    fn check_negotiation_needed(&self) -> bool {
        // The section was found in the parsed description, so there is one.
        fn direction_in(
            desc: &RTCSessionDescription,
            media: &::sdp::MediaDescription,
        ) -> RTCRtpTransceiverDirection {
            desc.parsed
                .as_ref()
                .map_or(RTCRtpTransceiverDirection::Unspecified, |parsed| {
                    get_peer_direction(parsed, media)
                })
        }

        // To check if negotiation is needed for connection, perform the following checks:
        // Skip step 1
        // Step 2
        if !self.local_ufrags_to_replace.is_empty() {
            return true;
        }

        // Step 3
        if let Some(local_desc) = &self.current_local_description {
            let len_data_channel = self.data_channels.len();

            if len_data_channel != 0 && have_data_channel(local_desc).is_none() {
                return true;
            }

            for transceiver in &self.rtp_transceivers {
                // https://www.w3.org/TR/webrtc/#dfn-update-the-negotiation-needed-flag
                let m = transceiver
                    .mid()
                    .as_ref()
                    .and_then(|mid| get_by_mid(mid.as_str(), local_desc));
                if transceiver.stopped() {
                    // A local stop needs an offer only while its section is live.
                    if transceiver.stopping() && m.is_some_and(|media| !media.is_rejected()) {
                        return true;
                    }
                    continue;
                }
                // Step 5.2
                if m.is_none() {
                    return true;
                }

                if let Some(m) = m {
                    // Step 5.3.1
                    // A transceiver can carry a send direction without a sender: `set_direction`
                    // makes one. There is then no track, so no msid for this step to compare, and
                    // nothing a renegotiation could settle - claiming otherwise re-offers on
                    // every return to a stable signaling state, forever.
                    if transceiver.direction().has_send()
                        && let Some(sender) = transceiver.sender()
                    {
                        let dmsid = match m.attribute(ATTR_KEY_MSID).and_then(|o| o) {
                            Some(msid) => msid,
                            None => return true, // doesn't contain a single a=msid line
                        };

                        if dmsid.split_whitespace().next() != Some(sender.msid_stream_id().as_str())
                        {
                            return true;
                        }
                    }
                    match local_desc.sdp_type {
                        RTCSdpType::Offer => {
                            // Step 5.3.2
                            if let Some(remote_desc) = &self.current_remote_description {
                                if let Some(rm) = transceiver
                                    .mid()
                                    .as_ref()
                                    .and_then(|mid| get_by_mid(mid.as_str(), remote_desc))
                                {
                                    if direction_in(local_desc, m) != transceiver.direction()
                                        && direction_in(remote_desc, rm)
                                            != transceiver.direction().reverse()
                                    {
                                        return true;
                                    }
                                } else {
                                    return true;
                                }
                            }
                        }
                        RTCSdpType::Answer => {
                            let Some(remote_desc) = &self.current_remote_description else {
                                return true;
                            };
                            let Some(remote_media) = transceiver
                                .mid()
                                .as_ref()
                                .and_then(|mid| get_by_mid(mid.as_str(), remote_desc))
                            else {
                                return true;
                            };
                            let offered = direction_in(remote_desc, remote_media);
                            let negotiated = transceiver.direction().intersect(offered.reverse());
                            if direction_in(local_desc, m) != negotiated {
                                return true;
                            }
                        }
                        _ => {}
                    };
                }

                // Step 5.4
            }
            // Step 6
            false
        } else {
            true
        }
    }

    pub(super) fn new_transceiver_from_track(
        &self,
        track: MediaStreamTrack,
        mut init: RTCRtpTransceiverInit,
    ) -> Result<RTCRtpTransceiverInternal> {
        if matches!(
            init.direction,
            RTCRtpTransceiverDirection::Unspecified | RTCRtpTransceiverDirection::Stopped
        ) {
            Err(Error::ErrPeerConnAddTransceiverFromTrackSupport)
        } else {
            if init.send_encodings.is_empty() {
                init.send_encodings = self.send_encodings_from_track(&track);
            }
            Ok(RTCRtpTransceiverInternal::new(
                track.kind(),
                Some(track),
                init,
            ))
        }
    }

    pub(super) fn send_encodings_from_track(
        &self,
        track: &MediaStreamTrack,
    ) -> Vec<RTCRtpEncodingParameters> {
        let (is_rtx_enabled, is_fec_enabled) = (
            self.media_engine
                .is_rtx_enabled(track.kind(), RTCRtpTransceiverDirection::Sendonly),
            self.media_engine
                .is_fec_enabled(track.kind(), RTCRtpTransceiverDirection::Sendonly),
        );

        let is_video = track.kind() == RtpCodecKind::Video;

        track
            .codings()
            .iter()
            .map(|coding| RTCRtpEncodingParameters {
                rtp_coding_parameters: RTCRtpCodingParameters {
                    rid: coding.rtp_coding_parameters.rid.to_owned(),
                    ssrc: coding.rtp_coding_parameters.ssrc.to_owned(),
                    // Whether there is a repair flow at all is the media engine's call: without a
                    // codec registered to carry it, an `a=ssrc-group` naming a repair SSRC has no
                    // `a=rtpmap` to give it a format, and that is an offer no peer can act on.
                    //
                    // Given one, the SSRC follows the same rule as the media SSRC on the line
                    // above: what the application named is what gets used, and one is minted only
                    // when the track left it unset.
                    rtx: is_rtx_enabled.then(|| {
                        coding.rtp_coding_parameters.rtx.clone().unwrap_or_else(|| {
                            RTCRtpRtxParameters {
                                ssrc: rand::random::<u32>(),
                            }
                        })
                    }),
                    fec: is_fec_enabled.then(|| {
                        coding.rtp_coding_parameters.fec.clone().unwrap_or_else(|| {
                            RTCRtpFecParameters {
                                ssrc: rand::random::<u32>(),
                            }
                        })
                    }),
                },
                // Only video has a resolution and a framerate (W3C webrtc-pc, addTransceiver).
                max_framerate: coding.max_framerate.filter(|_| is_video),
                scale_resolution_down_by: coding.scale_resolution_down_by.filter(|_| is_video),
                ..coding.clone()
            })
            .collect()
    }

    pub(crate) fn stats(&self) -> &RTCStatsAccumulator {
        &self.pipeline_context.stats
    }

    pub(crate) fn stats_mut(&mut self) -> &mut RTCStatsAccumulator {
        &mut self.pipeline_context.stats
    }

    /// The credentials for an ICE restart: those of the application, if it provides them. An empty
    /// one is generated when the restart is staged. They are checked here so that a remote offer
    /// can be refused for them before it changes anything.
    pub(super) fn ice_restart_credentials(&self) -> Result<(String, String)> {
        let Some(provide) = &self.setting_engine.ice_restart_credentials else {
            return Ok(Default::default());
        };
        let (ufrag, pwd) = provide();
        // RFC 8839 section 5.4: 4 to 32 and 22 to 256 characters, which have 6 bits each.
        if !ufrag.is_empty() && ufrag.len() < 4 {
            return Err(Error::ErrLocalUfragInsufficientBits);
        }
        if !pwd.is_empty() && pwd.len() < 22 {
            return Err(Error::ErrLocalPwdInsufficientBits);
        }
        let is_ice_char = |b: u8| b.is_ascii_alphanumeric() || b == b'+' || b == b'/';
        if ufrag.len() > 32 || pwd.len() > 256 || !ufrag.bytes().chain(pwd.bytes()).all(is_ice_char)
        {
            return Err(Error::ErrInvalidIceCredentials);
        }
        // RFC 8445 section 9.
        let (current_ufrag, current_pwd) = self.ice_transport().get_local_user_credentials();
        if ufrag == current_ufrag || pwd == current_pwd {
            return Err(Error::ErrIceRestartCredentialsUnchanged);
        }
        Ok((ufrag, pwd))
    }

    /// The credentials for the ICE restart that a checked remote description makes, if it does.
    pub(super) fn implicit_ice_restart(
        &self,
        sdp_type: RTCSdpType,
        checked: Option<&SessionDescription>,
    ) -> Result<Option<(String, String)>> {
        // An answer only follows a restart that our offer has made. Without a session there is
        // none to restart, nor is there if every section is rejected.
        let Some(parsed) = checked.filter(|parsed| {
            sdp_type != RTCSdpType::Answer
                && self.ice_transport().state() != transport::RTCIceTransportState::New
                && !parsed
                    .media_descriptions
                    .iter()
                    .all(MediaDescriptionExt::is_rejected)
        }) else {
            return Ok(None);
        };
        let (ufrag, pwd, _) = extract_ice_details(parsed)?;
        self.ice_transport()
            .have_remote_credentials_change(&ufrag, &pwd)
            .then(|| self.ice_restart_credentials())
            .transpose()
    }

    /// Stages an ICE restart so the next offer advertises fresh credentials.
    ///
    /// The live session is untouched: inbound STUN keeps validating against the current ufrag/pwd
    /// until [`Self::apply_ice_restart`] runs at `set_local_description`. JSEP requires
    /// `createOffer` to be free of side effects, and an offer that is created and then discarded
    /// must leave a working connection working.
    ///
    /// The gathering state does move here, because SDP generation reads it and a restart offer
    /// must not claim end-of-candidates.
    pub(super) fn stage_ice_restart(
        &mut self,
        (local_ufrag, local_pwd): (String, String),
    ) -> Result<()> {
        self.ice_transport_mut()
            .generate_restart_credentials(local_ufrag, local_pwd)?;
        self.ice_transport_mut().ice_gathering_state = RTCIceGatheringState::Gathering;

        // Update stats with the credentials the offer will carry.
        if let Ok(params) = self.ice_transport().get_local_parameters() {
            self.pipeline_context
                .stats
                .transport
                .ice_local_username_fragment = params.username_fragment;
        }

        Ok(())
    }

    /// Applies a staged ICE restart, restarting the agent's timers at `now`.
    ///
    /// A no-op when nothing is staged, so `set_local_description` can call it unconditionally
    /// without tearing down a session that was never asked to restart.
    pub(super) fn apply_ice_restart(&mut self, now: Instant) -> Result<()> {
        let keep_local_candidates = !self
            .setting_engine
            .candidates
            .discard_local_candidates_during_ice_restart;
        let ice = &mut self.pipeline_context.ice_handler_context;
        ice.ice_transport
            .apply_restart(now, keep_local_candidates)?;
        // W3C webrtc-stats: a restart deletes the old generation's pairs, except the current
        // one until a new pair carries the transport, and the candidates no longer in use.
        let (live_local, live_remote) =
            RTCStatsAccumulator::live_candidate_ids(&ice.ice_transport.agent);
        let (local_ufrag, _) = ice.ice_transport.get_local_user_credentials();
        self.pipeline_context.stats.on_ice_restart(
            ice.selected_pair_key.as_deref(),
            &live_local,
            &live_remote,
            local_ufrag,
        );
        // Only an applied restart invalidates writes parked for the old pair.
        // Staging a new offer must leave the current generation untouched.
        ice.held_writes.clear();
        Ok(())
    }

    pub(super) fn start_transports(
        &mut self,
        now: Instant,
        local_ice_role: RTCIceRole,
        remote_ice_parameters: RTCIceParameters,
        remote_dtls_parameters: RTCDtlsParameters,
    ) -> Result<()> {
        // Update ICE role (may change after ICE restart if peer roles swap)
        self.pipeline_context.stats.transport.ice_role = local_ice_role;

        // SPED starts on the agent before any check is built.
        let client_start = sped::start(now, self.ice_transport_mut());

        // Start the ice transport
        self.ice_transport_mut()
            .start(now, local_ice_role, remote_ice_parameters)?;

        // Start the dtls transport
        self.dtls_transport_mut()
            .start(local_ice_role, remote_dtls_parameters, client_start)?;
        match client_start {
            DtlsClientStart::WithIce => sped::start_handshake_with_ice(
                now,
                &mut self.pipeline_context.ice_handler_context,
                &mut self.pipeline_context.dtls_handler_context.dtls_transport,
            )?,
            DtlsClientStart::OnSelectedPair => {}
        }

        self.update_connection_state(false);

        Ok(())
    }

    pub(super) fn add_ice_remote_candidate(&mut self, candidate_value: &str) -> Result<()> {
        let candidate: Candidate = unmarshal_candidate(candidate_value)?;
        let (ufrag, _) = self.ice_transport().get_remote_user_credentials();
        let ufrag = ufrag.to_owned();
        self.add_remote_candidate_to_agent(candidate, &ufrag)?;
        Ok(())
    }

    /// Adds a remote candidate to the ICE agent and, if the agent took it, registers its stats
    /// with `username_fragment`. Returns whether the agent took it.
    pub(super) fn add_remote_candidate_to_agent(
        &mut self,
        candidate: Candidate,
        username_fragment: &str,
    ) -> Result<bool> {
        let rtc_candidate = RTCIceCandidate::from(&candidate);
        let added = self.ice_transport_mut().add_remote_candidate(candidate)?;
        if added {
            self.pipeline_context
                .stats
                .register_remote_candidate(&rtc_candidate, username_fragment);
        }
        Ok(added)
    }

    pub(super) fn add_ice_local_candidate(
        &mut self,
        candidate_value: &str,
        url: Option<&str>,
    ) -> Result<()> {
        let mut candidate: Candidate = unmarshal_candidate(candidate_value)?;
        if candidate.candidate_type() == ice::candidate::CandidateType::Host
            && !self
                .setting_engine
                .ice_candidate_filters()
                .allows_ip(candidate.addr().ip())
        {
            return Ok(());
        }
        let url = match candidate.candidate_type() {
            ice::candidate::CandidateType::ServerReflexive
            | ice::candidate::CandidateType::Relay => url,
            _ => None,
        };
        candidate.set_url(url.map(str::to_owned));
        let count = self.ice_transport().agent.get_local_candidates().len();
        if !self.ice_transport_mut().add_local_candidate(candidate)? {
            return Ok(());
        }

        // The agent may add a 1:1 NAT server reflexive candidate after the one given.
        let candidates = self.ice_transport().agent.get_local_candidates();
        let added: Vec<_> = (count..candidates.len())
            .map(|index| {
                (
                    RTCIceCandidate::from(&candidates[index]),
                    first_advertisement(candidates, index),
                )
            })
            .collect();
        let (ufrag, _) = self
            .pipeline_context
            .ice_handler_context
            .ice_transport
            .get_local_user_credentials();
        for (rtc_candidate, announce) in added {
            self.pipeline_context
                .stats
                .register_local_candidate(&rtc_candidate, ufrag, url);

            if !announce {
                continue;
            }
            // Emit OnIceCandidateEvent
            self.pipeline_context.event_outs.push_back(
                RTCPeerConnectionEvent::OnIceCandidateEvent(RTCPeerConnectionIceEvent {
                    candidate: rtc_candidate,
                    url: url.unwrap_or_default().to_string(),
                }),
            );
        }

        Ok(())
    }

    /// Updates the candidate pair stats from the ICE agent, for every pair it holds.
    ///
    /// Called by `get_stats()`. W3C webrtc-stats reports each candidate pair of the transport,
    /// not only the selected one; state, nomination, connectivity checks and round-trip times
    /// come from the agent. A pair's remote candidate the agent learned from a connectivity
    /// check (peer-reflexive) is registered here, so the pair's `remote_candidate_id` resolves.
    pub(super) fn update_ice_agent_stats(&mut self, now: Instant) {
        let ice_transport = &self.pipeline_context.ice_handler_context.ice_transport;
        let agent = &ice_transport.agent;
        let (remote_ufrag, _) = ice_transport.get_remote_user_credentials();
        let stats = &mut self.pipeline_context.stats;
        for cp_stats in agent.get_candidate_pairs_stats(now) {
            if let Some(remote) = agent
                .get_remote_candidates()
                .iter()
                .find(|c| c.id() == cp_stats.remote_candidate_id)
            {
                stats.register_learned_remote_candidate(
                    &RTCIceCandidate::from(remote),
                    remote_ufrag,
                );
            }
            stats.update_ice_agent_stats(
                &cp_stats.local_candidate_id,
                &cp_stats.remote_candidate_id,
                &cp_stats,
            );
        }
    }

    /// Update codec stats from transceivers to the stats accumulator.
    ///
    /// This is called automatically by `get_stats()` to ensure codec statistics
    /// are registered for all active RTP streams. Per W3C spec, codecs are only
    /// exposed when referenced by an RTP stream.
    pub(super) fn update_codec_stats(&mut self) {
        // Collect codec info from transceivers to avoid borrow conflicts
        let mut inbound_codecs: Vec<(u32, RTCRtpCodec, PayloadType)> = Vec::new();
        let mut outbound_codecs: Vec<(u32, RTCRtpCodec, PayloadType)> = Vec::new();

        for transceiver in &self.rtp_transceivers {
            // Process receivers (inbound streams)
            if let Some(receiver) = transceiver.receiver() {
                let codec_prefs = receiver.get_codec_preferences();
                let track = receiver.track();

                for coding in track.codings() {
                    if let Some(ssrc) = coding.rtp_coding_parameters.ssrc {
                        // Find the codec for this encoding
                        if let Some(codec) = track.codec(ssrc)
                                // Find matching payload type from codec preferences
                                && let Some(codec_params) = codec_prefs.iter().find(|cp| {
                                    cp.rtp_codec.mime_type == codec.mime_type
                                        && (cp.rtp_codec.sdp_fmtp_line.is_empty()
                                            || cp.rtp_codec.sdp_fmtp_line == codec.sdp_fmtp_line)
                                })
                        {
                            inbound_codecs.push((ssrc, codec.clone(), codec_params.payload_type));
                        }
                    }
                }
            }

            // Process senders (outbound streams)
            if let Some(sender) = transceiver.sender()
                && sender.has_sent()
            {
                let track = sender.track();
                let send_codecs = sender.get_send_codecs();
                for coding in track.codings() {
                    let Some(ssrc) = coding.rtp_coding_parameters.ssrc else {
                        continue;
                    };
                    // The packets say which of the negotiated codecs is used. Before the first one it
                    // is the codec of the encoding, if that names one.
                    let sent = self
                        .pipeline_context
                        .stats
                        .outbound_rtp_streams
                        .get(&ssrc)
                        .and_then(|stream| stream.last_payload_type)
                        .and_then(|sent| send_codecs.iter().find(|cp| cp.payload_type == sent))
                        .cloned();
                    let codec = sent.or_else(|| {
                        let (codec, match_type) =
                            codec_parameters_fuzzy_search(coding.codec.as_ref()?, send_codecs);
                        (match_type != CodecMatch::None).then_some(codec)
                    });
                    if let Some(codec) = codec {
                        outbound_codecs.push((ssrc, codec.rtp_codec, codec.payload_type));
                    }
                }
            }
        }

        // Register inbound codecs
        for (ssrc, codec, payload_type) in inbound_codecs {
            self.pipeline_context
                .stats
                .register_inbound_codec(ssrc, &codec, payload_type);
        }

        // Register outbound codecs
        for (ssrc, codec, payload_type) in outbound_codecs {
            self.pipeline_context
                .stats
                .register_outbound_codec(ssrc, &codec, payload_type);
        }

        // Clean up unreferenced codecs
        self.pipeline_context.stats.cleanup_unreferenced_codecs();
    }

    pub(super) fn codec_preferences_from_encodings(
        &self,
        kind: RtpCodecKind,
        encodings: &[RTCRtpEncodingParameters],
    ) -> Result<Vec<RTCRtpCodecParameters>> {
        let available = self.media_engine.available_codecs_by_kind(kind);
        let registered = self.media_engine.registered_codecs_by_kind(kind);
        // One that was not negotiated so far can still be offered.
        Self::codecs_of_encodings(encodings, available, registered)
            .or_else(|_| Self::codecs_of_encodings(encodings, registered, registered))
    }

    /// The codecs of `encodings` as they are in `available`, or an error if one is missing there.
    pub(super) fn codecs_of_encodings(
        encodings: &[RTCRtpEncodingParameters],
        available: &[RTCRtpCodecParameters],
        registered: &[RTCRtpCodecParameters],
    ) -> Result<Vec<RTCRtpCodecParameters>> {
        let mut codec_preferences = vec![];

        for encoding in encodings {
            let Some(codec) = &encoding.codec else {
                continue;
            };

            let codec = if is_audio_red(codec) {
                find_matching_audio_red(codec, available, registered)
                    .ok_or(Error::ErrRTPTransceiverCodecUnsupported)?
            } else {
                let (codec, match_type) = codec_parameters_fuzzy_search(codec, available);
                if match_type == CodecMatch::None {
                    return Err(Error::ErrRTPTransceiverCodecUnsupported);
                }
                codec
            };

            if !codec_preferences
                .iter()
                .any(|preference: &RTCRtpCodecParameters| {
                    preference.payload_type == codec.payload_type
                })
            {
                codec_preferences.push(codec);
            }
        }

        Ok(codec_preferences)
    }

    pub(super) fn normalize_sender_track(
        &self,
        track: MediaStreamTrack,
        mut send_encodings: Vec<RTCRtpEncodingParameters>,
    ) -> Result<(
        MediaStreamTrack,
        Vec<RTCRtpEncodingParameters>,
        Vec<RTCRtpCodecParameters>,
    )> {
        for encoding in &mut send_encodings {
            if encoding.rtp_coding_parameters.ssrc.is_none() {
                encoding.rtp_coding_parameters.ssrc = Some(rand::random::<u32>());
            }
        }

        let codec_preferences =
            self.codec_preferences_from_encodings(track.kind(), &send_encodings)?;
        let rids = || {
            send_encodings
                .iter()
                .map(|encoding| encoding.rtp_coding_parameters.rid.as_deref())
        };
        // An empty RID is not a valid one (RFC 8851 section 10).
        if rids().any(|rid| rid == Some("")) {
            return Err(Error::ErrRTPSenderRidNil);
        }
        let has_rid = rids().any(|rid| rid.is_some());
        let all_have_rid = rids().all(|rid| rid.is_some());
        if send_encodings.len() > 1 && has_rid && !all_have_rid {
            return Err(Error::ErrRTPSenderRidNil);
        }

        let is_simulcast = send_encodings.len() > 1 && all_have_rid;
        if !is_simulcast {
            send_encodings.truncate(1);
        }

        let track = MediaStreamTrack::new(
            track.stream_id().clone(),
            track.track_id().clone(),
            track.label().clone(),
            track.kind(),
            send_encodings.clone(),
        );

        Ok((track, send_encodings, codec_preferences))
    }
}

fn is_same_remote_track(
    receiver: &RTCRtpReceiverInternal,
    incoming_track: &sdp::TrackDetails,
) -> bool {
    // Not the stream id: a track moved to another stream is still the same track.
    if receiver.track().track_id() != &incoming_track.track_id {
        return false;
    }

    let codings = receiver.get_coding_parameters();
    if !incoming_track.rids.is_empty() {
        let mut current: Vec<Option<&str>> = codings.iter().map(|c| c.rid.as_deref()).collect();
        let mut remote: Vec<Option<&str>> = incoming_track
            .rids
            .iter()
            .map(|rid| Some(rid.as_str()))
            .collect();
        current.sort_unstable();
        remote.sort_unstable();
        return current == remote;
    }

    match (codings, incoming_track.ssrc) {
        ([coding], Some(ssrc)) => {
            coding.rid.is_none()
                && coding.ssrc == Some(ssrc)
                && coding.rtx.as_ref().map(|r| r.ssrc) == incoming_track.rtx_ssrc
                && coding.fec.as_ref().map(|f| f.ssrc) == incoming_track.fec_ssrc
        }
        // A section declaring neither SSRC nor RID: whatever stream was learned from RTP for it,
        // if any yet, is still this track's.
        (codings, None) => codings.iter().all(|coding| coding.rid.is_none()),
        _ => false,
    }
}
