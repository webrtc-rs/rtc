use crate::peer_connection::configuration::setting_engine::ReplayProtection;
use crate::peer_connection::event::{RTCEventInternal, TaggedRTCEventInternal};
use crate::peer_connection::message::internal::{
    DTLSMessage, RTCMessageInternal, TaggedRTCMessageInternal,
};
use crate::peer_connection::transport::dtls::DtlsTransport;
use crate::peer_connection::transport::dtls::state::RTCDtlsTransportState;
use crate::statistics::accumulator::{CertificateStatsAccumulator, RTCStatsAccumulator};
use crypto::RTCCryptoProvider;
use dtls::config::DtlsVersion;
use dtls::endpoint::{Endpoint, EndpointEvent};
use dtls::extension::extension_use_srtp::SrtpProtectionProfile;
use dtls::state::State;
use log::{debug, warn};
use shared::TransportContext;
use shared::error::{Error, Result};
use srtp::option::{srtcp_replay_protection, srtp_replay_protection};
use srtp::protection_profile::ProtectionProfile;
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

pub(crate) struct DtlsHandlerContext {
    pub(crate) bundle_tag_rejected: Option<Instant>,
    pub(crate) peer_closed: Option<Instant>,
    pub(crate) dtls_transport: DtlsTransport,

    pub(crate) read_outs: VecDeque<TaggedRTCMessageInternal>,
    pub(crate) write_outs: VecDeque<TaggedRTCMessageInternal>,
    pub(crate) event_outs: VecDeque<TaggedRTCEventInternal>,

    /// Set by [`DtlsHandler::request_close`]: queue a `close_notify`, stamped with this instant,
    /// at the next `poll_write`.
    pub(crate) close_requested: Option<Instant>,
}

impl DtlsHandlerContext {
    pub(crate) fn new(dtls_transport: DtlsTransport) -> Self {
        Self {
            dtls_transport,
            bundle_tag_rejected: None,
            peer_closed: None,
            read_outs: VecDeque::new(),
            write_outs: VecDeque::new(),
            event_outs: VecDeque::new(),
            close_requested: None,
        }
    }
}

/// DtlsHandler implements DTLS Protocol handling
pub(crate) struct DtlsHandler<'a> {
    ctx: &'a mut DtlsHandlerContext,
    stats: &'a mut RTCStatsAccumulator,
}

impl<'a> DtlsHandler<'a> {
    /// Asks for a `close_notify` alert (RFC 5246 §7.2.1) to be sent to the peer, so that closing
    /// the connection tells the peer at once instead of leaving it to notice by timeout
    /// (rtc#255).
    ///
    /// The alert is queued at this handler's next `poll_write`, not here. In a pipeline flush that
    /// is after this handler has taken the writes still coming down from above, so they are
    /// encrypted while the connection exists and go out before the alert, and before the ICE
    /// handler routes them all.
    pub(crate) fn request_close(&mut self, now: Instant) {
        self.ctx.close_requested = Some(now);
    }

    /// Queues the `close_notify` for every connection and closes the endpoint. A no-op before
    /// DTLS has started or once the transport is closed.
    fn queue_close_notify(&mut self, now: Instant) -> Result<()> {
        if self.has_ended() {
            return Ok(());
        }
        let Some(dtls_endpoint) = self.ctx.dtls_transport.dtls_endpoint.as_mut() else {
            return Ok(());
        };
        dtls_endpoint.close(now)?;
        Self::drain_transmits(dtls_endpoint, &mut self.ctx.write_outs);
        Ok(())
    }

    /// Whether nothing more is exchanged on the transport.
    fn has_ended(&self) -> bool {
        matches!(
            self.ctx.dtls_transport.state,
            RTCDtlsTransportState::Closed | RTCDtlsTransportState::Failed
        )
    }

    fn set_state(&mut self, state: RTCDtlsTransportState) {
        self.ctx.dtls_transport.state_change(state);
        self.stats.transport.on_dtls_state_changed(state);
    }

    /// Ends the transport because of an error (W3C webrtc-pc, "RTCDtlsTransport Interface"). The
    /// application learns of it by the state of the connection.
    fn fail(&mut self, now: Instant, err: &Error) {
        if self.has_ended() {
            return;
        }
        warn!("dtls transport failed: {err}");
        self.set_state(RTCDtlsTransportState::Failed);
        self.ctx.event_outs.push_back(TaggedRTCEventInternal {
            now,
            event: RTCEventInternal::DTLSFailed,
        });
    }

    /// Starts the handshake of a client, once ICE has a path for it.
    pub(super) fn start_client(&mut self, now: Instant) {
        if let Err(err) = self.connect(now) {
            self.fail(now, &err);
        }
    }

    fn connect(&mut self, now: Instant) -> Result<()> {
        let transport = &mut self.ctx.dtls_transport;
        if let Some(config) = transport.dtls_handshake_config.take() {
            let endpoint = transport
                .dtls_endpoint
                .as_mut()
                .ok_or(Error::ErrDtlsTransportNotStarted)?;
            // ICE addresses tunneled DTLS datagrams on the selected pair.
            endpoint.connect(now, TransportContext::default().peer_addr, config, None)?;
            Self::drain_transmits(endpoint, &mut self.ctx.write_outs);
        }
        Ok(())
    }

    fn drain_transmits(endpoint: &mut Endpoint, writes: &mut VecDeque<TaggedRTCMessageInternal>) {
        while let Some(transmit) = endpoint.poll_transmit() {
            writes.push_back(TaggedRTCMessageInternal {
                now: transmit.now,
                transport: transmit.transport,
                message: RTCMessageInternal::Dtls(DTLSMessage::Raw(transmit.message)),
            });
        }
    }

    pub(crate) fn new(ctx: &'a mut DtlsHandlerContext, stats: &'a mut RTCStatsAccumulator) -> Self {
        DtlsHandler { ctx, stats }
    }

    pub(crate) fn name(&self) -> &'static str {
        "DtlsHandler"
    }

    /// Update stats when DTLS handshake completes
    fn update_dtls_stats_from_profile(
        &mut self,
        srtp_profile: SrtpProtectionProfile,
        peer_certificates: &[Vec<u8>],
        dtls_cipher: Option<String>,
        version: Option<DtlsVersion>,
    ) -> Result<()> {
        // Update transport DTLS state
        self.stats
            .transport
            .on_dtls_state_changed(RTCDtlsTransportState::Connected);

        // Retain the peer's chain for `DtlsTransport::get_remote_certificates()`. The stats
        // registration below keeps only a fingerprint-derived id, which is not reversible.
        self.ctx.dtls_transport.remote_certificates = peer_certificates.to_vec();

        // Update DTLS role from transport
        self.stats.transport.dtls_role = self.ctx.dtls_transport.dtls_role;

        // Update SRTP cipher from DTLS negotiation
        let srtp_cipher = match srtp_profile {
            SrtpProtectionProfile::Srtp_Aead_Aes_128_Gcm => "SRTP_AEAD_AES_128_GCM",
            SrtpProtectionProfile::Srtp_Aead_Aes_256_Gcm => "SRTP_AEAD_AES_256_GCM",
            SrtpProtectionProfile::Srtp_Aes128_Cm_Hmac_Sha1_80 => "SRTP_AES128_CM_HMAC_SHA1_80",
            SrtpProtectionProfile::Srtp_Aes128_Cm_Hmac_Sha1_32 => "SRTP_AES128_CM_HMAC_SHA1_32",
            SrtpProtectionProfile::Unsupported => "",
            _ => "Unknown",
        };
        self.stats.transport.srtp_cipher = srtp_cipher.to_string();

        // W3C webrtc-stats: the version as four upper case hexadecimal digits.
        self.stats.transport.tls_version = match version {
            Some(DtlsVersion::V1_3) => "FEFC",
            _ => "FEFD",
        }
        .to_owned();

        // Update DTLS cipher from the negotiated cipher suite
        if let Some(cipher) = dtls_cipher {
            self.stats.transport.dtls_cipher = cipher;
        }

        // Register local certificate and set local_certificate_id
        if let Some(local_cert) = self.ctx.dtls_transport.certificates.first() {
            let fingerprints =
                local_cert.get_fingerprints(self.ctx.dtls_transport.crypto_provider.crypto())?;
            if let Some(fp) = fingerprints.first() {
                // Register certificate in accumulator
                // Use hex encoding for certificate (base64 would need additional dependency)
                if let Some(der) = local_cert.dtls_certificate.certificate.first() {
                    self.stats.register_certificate(
                        fp.value.clone(),
                        CertificateStatsAccumulator {
                            fingerprint: fp.value.clone(),
                            fingerprint_algorithm: fp.algorithm.clone(),
                            base64_certificate: hex::encode(der.as_ref()),
                            issuer_certificate_id: String::new(),
                        },
                    );
                }

                // Set local certificate ID in transport stats
                self.stats.transport.local_certificate_id = fp.value.clone();
            }
        }

        // Register remote certificate and set remote_certificate_id
        if let Some(peer_cert_der) = peer_certificates.first() {
            // Compute fingerprint from peer certificate
            let hash = self
                .ctx
                .dtls_transport
                .crypto_provider
                .crypto()
                .hash(crypto::HashAlgorithm::Sha256, peer_cert_der)
                .map_err(|error| Error::Crypto(error.to_string()))?;
            let fingerprint: String = hash
                .iter()
                .map(|b| format!("{:02x}", b))
                .collect::<Vec<_>>()
                .join(":");

            let cert_id = format!("remote-certificate-{}", &fingerprint[..8]);

            // Register remote certificate in accumulator
            self.stats.register_certificate(
                cert_id.clone(),
                CertificateStatsAccumulator {
                    fingerprint,
                    fingerprint_algorithm: "sha-256".to_string(),
                    base64_certificate: hex::encode(peer_cert_der),
                    issuer_certificate_id: String::new(),
                },
            );

            // Set remote certificate ID in transport stats
            self.stats.transport.remote_certificate_id = cert_id;
        }
        Ok(())
    }
}

impl<'a>
    sansio::Protocol<TaggedRTCMessageInternal, TaggedRTCMessageInternal, TaggedRTCEventInternal>
    for DtlsHandler<'a>
{
    type Rout = TaggedRTCMessageInternal;
    type Wout = TaggedRTCMessageInternal;
    type Eout = TaggedRTCEventInternal;
    type Error = Error;
    type Time = Instant;

    fn handle_read(&mut self, msg: TaggedRTCMessageInternal) -> Result<()> {
        if let RTCMessageInternal::Dtls(DTLSMessage::Raw(dtls_message)) = msg.message {
            debug!("recv dtls RAW {:?}", msg.transport.peer_addr);

            // Once the transport has ended, by either side, nothing more is exchanged on it. A
            // late datagram (the peer's close_notify reply, say) must not reach an endpoint whose
            // connection is gone, where a server would take it for a new handshake.
            if self.has_ended() {
                debug!(
                    "drop dtls datagram from {:?} on a transport that has ended",
                    msg.transport.peer_addr
                );
                return Ok(());
            }

            let mut messages = vec![];
            let mut peer_closed = false;
            let mut srtp_contexts = None;
            let mut srtp_profile_for_stats: Option<SrtpProtectionProfile> = None;
            let mut peer_certificates_for_stats: Vec<Vec<u8>> = vec![];
            let mut dtls_cipher_for_stats: Option<String> = None;
            let mut version_for_stats = None;

            let dtls_endpoint = self
                .ctx
                .dtls_transport
                .dtls_endpoint
                .as_mut()
                .ok_or(Error::ErrDtlsTransportNotStarted)?;

            let result = dtls_endpoint.read(
                msg.now,
                msg.transport.peer_addr,
                msg.transport.ecn,
                dtls_message,
            );
            // A read can emit an alert even when it returns an error.
            Self::drain_transmits(dtls_endpoint, &mut self.ctx.write_outs);

            let events = match result {
                Ok(events) => events,
                // The state reports it. Another error is only of this datagram.
                Err(err) if dtls_endpoint.has_failed(msg.transport.peer_addr) => {
                    self.fail(msg.now, &err);
                    return Ok(());
                }
                Err(err) => return Err(err),
            };

            for message in events {
                match message {
                    EndpointEvent::HandshakeComplete => {
                        if let Some(state) =
                            dtls_endpoint.get_connection_state(msg.transport.peer_addr)
                        {
                            debug!("dtls handshake complete");

                            // Save profile for stats update after borrow ends
                            srtp_profile_for_stats = Some(state.srtp_protection_profile());

                            // Save peer certificates for stats
                            peer_certificates_for_stats = state.peer_certificates.clone();

                            // Save DTLS cipher suite for stats
                            dtls_cipher_for_stats =
                                state.cipher_suite_id().map(|id| id.to_string());
                            version_for_stats = state.version();

                            let has_srtp = state.srtp_protection_profile()
                                != SrtpProtectionProfile::Unsupported;
                            let contexts = if has_srtp {
                                DtlsHandler::update_srtp_contexts(
                                    state,
                                    &self.ctx.dtls_transport.replay_protection,
                                    &self.ctx.dtls_transport.crypto_provider,
                                )
                                .map(|(local, remote)| (Some(local), Some(remote)))
                            } else {
                                Ok((None, None))
                            };
                            match contexts {
                                Ok(contexts) => srtp_contexts = Some(contexts),
                                // Without the keys that media needs, the transport is of no use.
                                Err(err) => {
                                    dtls_endpoint.stop(msg.now, msg.transport.peer_addr);
                                    Self::drain_transmits(dtls_endpoint, &mut self.ctx.write_outs);
                                    self.fail(msg.now, &err);
                                    return Ok(());
                                }
                            }
                        } else {
                            warn!(
                                "Unable to find connection state for {}",
                                msg.transport.peer_addr
                            );
                        }
                    }
                    EndpointEvent::ApplicationData(message) => {
                        debug!("recv dtls application RAW {:?}", msg.transport.peer_addr);
                        messages.push(message);
                    }
                    EndpointEvent::PeerClosed => {
                        debug!("dtls closed by peer {:?}", msg.transport.peer_addr);
                        peer_closed = true;
                    }
                    _ => {}
                }
            }

            if let Some((local_srtp_context, remote_srtp_context)) = srtp_contexts {
                self.ctx
                    .dtls_transport
                    .state_change(RTCDtlsTransportState::Connected);

                self.ctx.event_outs.push_back(TaggedRTCEventInternal {
                    now: msg.now,
                    event: RTCEventInternal::DTLSHandshakeComplete(
                        local_srtp_context,
                        remote_srtp_context,
                    ),
                });
            }

            // Update stats after dtls_endpoint borrow ends
            if let Some(srtp_profile) = srtp_profile_for_stats {
                self.update_dtls_stats_from_profile(
                    srtp_profile,
                    &peer_certificates_for_stats,
                    dtls_cipher_for_stats,
                    version_for_stats,
                )?;
            }

            for message in messages {
                debug!("recv dtls application RAW {:?}", msg.transport.peer_addr);
                self.ctx.read_outs.push_back(TaggedRTCMessageInternal {
                    now: msg.now,
                    transport: msg.transport,
                    message: RTCMessageInternal::Dtls(DTLSMessage::Raw(message)),
                });
            }

            // The peer closed the transport (close_notify). Its reply is already queued above.
            // The SCTP association and every data channel run over this transport, so they end
            // with it (rtc#255).
            if peer_closed {
                self.ctx.peer_closed = Some(msg.now);
                self.set_state(RTCDtlsTransportState::Closed);
                self.ctx.event_outs.push_back(TaggedRTCEventInternal {
                    now: msg.now,
                    event: RTCEventInternal::DTLSClosed,
                });
            }
        } else {
            // Bypass
            debug!("bypass dtls read {:?}", msg.transport.peer_addr);
            self.ctx.read_outs.push_back(msg);
        }
        Ok(())
    }

    fn poll_read(&mut self) -> Option<Self::Rout> {
        self.ctx.read_outs.pop_front()
    }

    fn handle_write(&mut self, msg: TaggedRTCMessageInternal) -> Result<()> {
        if let RTCMessageInternal::Dtls(DTLSMessage::Raw(dtls_message)) = msg.message {
            debug!("send dtls RAW {:?}", msg.transport.peer_addr);

            let dtls_endpoint = self
                .ctx
                .dtls_transport
                .dtls_endpoint
                .as_mut()
                .ok_or(Error::ErrDtlsTransportNotStarted)?;

            dtls_endpoint.write(msg.now, msg.transport.peer_addr, &dtls_message)?;
            Self::drain_transmits(dtls_endpoint, &mut self.ctx.write_outs);
        } else {
            // Bypass
            debug!("Bypass dtls write {:?}", msg.transport.peer_addr);
            self.ctx.write_outs.push_back(msg);
        }
        Ok(())
    }

    fn poll_write(&mut self) -> Option<Self::Wout> {
        if let Some(now) = self.ctx.close_requested.take()
            && let Err(err) = self.queue_close_notify(now)
        {
            warn!("failed to queue dtls close_notify: {}", err);
        }
        self.ctx.write_outs.pop_front()
    }

    fn handle_event(&mut self, evt: TaggedRTCEventInternal) -> Result<()> {
        self.ctx.event_outs.push_back(evt);
        Ok(())
    }

    fn poll_event(&mut self) -> Option<Self::Eout> {
        self.ctx.event_outs.pop_front()
    }

    fn handle_timeout(&mut self, now: Instant) -> Result<()> {
        let Some(dtls_endpoint) = self.ctx.dtls_transport.dtls_endpoint.as_mut() else {
            return Ok(());
        };

        let remotes: Vec<SocketAddr> = dtls_endpoint.get_connections_keys().copied().collect();
        let mut result = Ok(());
        let mut failure = None;
        for remote in remotes {
            match dtls_endpoint.handle_timeout(remote, now) {
                Err(err) if dtls_endpoint.has_failed(remote) => failure = Some(err),
                other => result = result.and(other),
            }
        }
        // A timeout can emit an alert even when it returns an error.
        Self::drain_transmits(dtls_endpoint, &mut self.ctx.write_outs);
        // The state reports it. An error here would stop the timers of the other handlers.
        if let Some(err) = failure {
            self.fail(now, &err);
        }
        result
    }

    fn poll_timeout(&mut self) -> Option<Instant> {
        if let Some(dtls_endpoint) = self.ctx.dtls_transport.dtls_endpoint.as_ref() {
            let mut eto = None;

            let remotes = dtls_endpoint.get_connections_keys();
            for remote in remotes {
                if let Some(timeout) = dtls_endpoint.poll_timeout(remote) {
                    eto = Some(eto.map_or(timeout, |e: Instant| e.min(timeout)));
                }
            }

            eto
        } else {
            None
        }
    }

    fn close(&mut self, _now: Instant) -> Result<()> {
        self.ctx.dtls_transport.stop()?;
        self.stats
            .transport
            .on_dtls_state_changed(RTCDtlsTransportState::Closed);
        Ok(())
    }
}

impl<'a> DtlsHandler<'a> {
    const DEFAULT_SESSION_SRTP_REPLAY_PROTECTION_WINDOW: usize = 64;
    const DEFAULT_SESSION_SRTCP_REPLAY_PROTECTION_WINDOW: usize = 64;
    pub(crate) fn update_srtp_contexts(
        state: &State,
        replay_protection: &ReplayProtection,
        crypto_provider: &Arc<dyn RTCCryptoProvider>,
    ) -> Result<(srtp::context::Context, srtp::context::Context)> {
        let profile = match state.srtp_protection_profile() {
            SrtpProtectionProfile::Srtp_Aead_Aes_128_Gcm => ProtectionProfile::AeadAes128Gcm,
            SrtpProtectionProfile::Srtp_Aead_Aes_256_Gcm => ProtectionProfile::AeadAes256Gcm,
            SrtpProtectionProfile::Srtp_Aes128_Cm_Hmac_Sha1_80 => {
                ProtectionProfile::Aes128CmHmacSha1_80
            }
            SrtpProtectionProfile::Srtp_Aes128_Cm_Hmac_Sha1_32 => {
                ProtectionProfile::Aes128CmHmacSha1_32
            }
            _ => return Err(Error::ErrNoSuchSrtpProfile),
        };

        let mut srtp_config = srtp::config::Config::default().with_profile(profile);
        let keying_material = state.export_keying_material(
            srtp::config::LABEL_EXTRACTOR_DTLS_SRTP,
            &[],
            srtp_config.keying_material_len(),
        )?;
        srtp_config
            .set_session_keys_from_keying_material(keying_material.as_ref(), state.is_client())?;

        let local_context = srtp::context::Context::new(
            &srtp_config.keys.local_master_key,
            &srtp_config.keys.local_master_salt,
            srtp_config.profile,
            crypto_provider.crypto(),
        )?;

        let window = |configured, default| if configured != 0 { configured } else { default };
        let remote_context = srtp::context::Context::new(
            &srtp_config.keys.remote_master_key,
            &srtp_config.keys.remote_master_salt,
            srtp_config.profile,
            crypto_provider.crypto(),
        )?
        .with_srtp_replay_protection(srtp_replay_protection(window(
            replay_protection.srtp,
            Self::DEFAULT_SESSION_SRTP_REPLAY_PROTECTION_WINDOW,
        )))
        .with_srtcp_replay_protection(srtcp_replay_protection(window(
            replay_protection.srtcp,
            Self::DEFAULT_SESSION_SRTCP_REPLAY_PROTECTION_WINDOW,
        )));

        Ok((local_context, remote_context))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::peer_connection::transport::dtls::client_start::DtlsClientStart;
    use crate::peer_connection::transport::{
        RTCDtlsParameters, RTCDtlsRole, RTCIceRole, RTCTransportId, TransportKind,
    };
    use ::dtls::config::SrtpPolicy;
    use sansio::Protocol;
    use shared::TransportProtocol;

    /// A fixed nonce keeps test ids deterministic while still distinguishing the kinds.
    fn test_transport_id(kind: TransportKind) -> RTCTransportId {
        RTCTransportId::new(0xabcd_ef01_2345_6789, kind)
    }

    #[test]
    fn timeout_before_dtls_starts_is_a_noop() {
        let provider =
            crypto::default_provider().expect("a built-in crypto provider is enabled for tests");
        let transport = DtlsTransport::new(
            crate::peer_connection::transport::dtls::RTCDtlsTransportConfig {
                id: test_transport_id(TransportKind::Dtls),
                ice_transport_id: test_transport_id(TransportKind::Ice),
                certificates: vec![],
                answering_dtls_role: Default::default(),
                srtp_protection_profiles: vec![],
                srtp_profile_selection: Default::default(),
                dtls_cipher_suites: vec![],
                dtls_version_range: None,
                dtls_named_curves: vec![],
                dtls_flight_interval: None,
                dtls_maximum_retransmit_number: None,
                allow_insecure_verification_algorithm: false,
                disable_certificate_fingerprint_verification: false,
                replay_protection: Default::default(),
                crypto_provider: provider,
            },
        )
        .expect("transport");
        let mut context = DtlsHandlerContext::new(transport);
        let mut stats = RTCStatsAccumulator::default();
        let mut handler = DtlsHandler::new(&mut context, &mut stats);

        sansio::Protocol::handle_timeout(&mut handler, Instant::now()).unwrap();
    }

    // The handshake path is the only writer of `remote_certificates`. A test that assigns the
    // field and reads it back would keep passing if this assignment were deleted, so drive the
    // writer instead.
    #[test]
    fn handshake_completion_retains_the_peer_certificate_chain() -> Result<()> {
        let provider =
            crypto::default_provider().expect("a built-in crypto provider is enabled for tests");
        let transport = DtlsTransport::new(
            crate::peer_connection::transport::dtls::RTCDtlsTransportConfig {
                id: test_transport_id(TransportKind::Dtls),
                ice_transport_id: test_transport_id(TransportKind::Ice),
                certificates: vec![],
                answering_dtls_role: Default::default(),
                srtp_protection_profiles: vec![],
                srtp_profile_selection: Default::default(),
                dtls_cipher_suites: vec![],
                dtls_version_range: None,
                dtls_named_curves: vec![],
                dtls_flight_interval: None,
                dtls_maximum_retransmit_number: None,
                allow_insecure_verification_algorithm: false,
                disable_certificate_fingerprint_verification: false,
                replay_protection: Default::default(),
                crypto_provider: provider,
            },
        )
        .expect("transport");
        let mut context = DtlsHandlerContext::new(transport);
        let mut stats = RTCStatsAccumulator::default();

        assert!(context.dtls_transport.get_remote_certificates().is_empty());

        // The fingerprint is hashed from these bytes, so any content works.
        let peer_chain = vec![vec![0x30u8, 0x82, 0x01, 0x0a], vec![0x30, 0x82, 0x02, 0x0b]];

        DtlsHandler::new(&mut context, &mut stats).update_dtls_stats_from_profile(
            SrtpProtectionProfile::Srtp_Aead_Aes_128_Gcm,
            &peer_chain,
            None,
            Some(DtlsVersion::V1_2),
        )?;

        assert_eq!(
            peer_chain,
            context.dtls_transport.get_remote_certificates(),
            "the whole chain is retained, not just the first entry the stats path consumes"
        );
        // W3C webrtc-stats: the version as four upper case hexadecimal digits.
        assert_eq!(stats.transport.tls_version, "FEFD");
        Ok(())
    }

    #[test]
    fn a_client_without_srtp_fails_only_if_srtp_is_required() -> Result<()> {
        for policy in [SrtpPolicy::Optional, SrtpPolicy::Required] {
            let requires_srtp = policy == SrtpPolicy::Required;
            for version in [DtlsVersion::V1_2, DtlsVersion::V1_3] {
                let provider = crypto::default_provider().expect("test crypto provider");
                let mut transport = DtlsTransport::new(
                    crate::peer_connection::transport::dtls::RTCDtlsTransportConfig {
                        id: test_transport_id(TransportKind::Dtls),
                        ice_transport_id: test_transport_id(TransportKind::Ice),
                        certificates: vec![],
                        answering_dtls_role: Default::default(),
                        srtp_protection_profiles: vec![],
                        srtp_profile_selection: Default::default(),
                        dtls_cipher_suites: vec![],
                        dtls_version_range: Some((version, version)),
                        dtls_named_curves: vec![],
                        dtls_flight_interval: None,
                        dtls_maximum_retransmit_number: None,
                        allow_insecure_verification_algorithm: false,
                        disable_certificate_fingerprint_verification: true,
                        replay_protection: Default::default(),
                        crypto_provider: provider.clone(),
                    },
                )?;
                transport.start(
                    RTCIceRole::Controlling,
                    RTCDtlsParameters {
                        role: RTCDtlsRole::Client,
                        fingerprints: vec![],
                    },
                    DtlsClientStart::OnSelectedPair,
                    policy,
                )?;
                let mut context = DtlsHandlerContext::new(transport);
                let mut stats = RTCStatsAccumulator::default();
                let mut server = DtlsHandler::new(&mut context, &mut stats);

                let now = Instant::now();
                let addr = TransportContext::default().peer_addr;
                let certificate = ::dtls::crypto::Certificate::generate_self_signed(
                    vec!["client".to_owned()],
                    provider.crypto(),
                )?;
                let config = ::dtls::config::ConfigBuilder::default()
                    .with_crypto_provider(provider)
                    .with_version_range(version, version)
                    .with_certificates(vec![certificate])
                    .with_insecure_skip_verify(true)
                    .with_extended_master_secret(::dtls::config::ExtendedMasterSecretType::Require)
                    .build(true, None)?;
                let mut client = Endpoint::new(addr, TransportProtocol::UDP, None);
                client.connect(now, addr, Arc::new(config), None)?;

                const MAX_HANDSHAKE_ROUNDS: usize = 8;
                let mut refused = false;
                for _ in 0..MAX_HANDSHAKE_ROUNDS {
                    while let Some(packet) = client.poll_transmit() {
                        server.handle_read(TaggedRTCMessageInternal {
                            now,
                            transport: TransportContext::default(),
                            message: RTCMessageInternal::Dtls(DTLSMessage::Raw(packet.message)),
                        })?;
                    }
                    while let Some(packet) = server.poll_write() {
                        let RTCMessageInternal::Dtls(DTLSMessage::Raw(message)) = packet.message
                        else {
                            panic!("not a DTLS datagram");
                        };
                        match client.read(now, addr, None, message) {
                            Err(Error::ErrAlertFatalOrClose) if requires_srtp => refused = true,
                            Ok(_) => {}
                            Err(err) => return Err(err),
                        }
                    }
                    if refused
                        || server.ctx.dtls_transport.state() == RTCDtlsTransportState::Connected
                    {
                        break;
                    }
                }

                assert_eq!(refused, requires_srtp, "{version:?}");
                let expected = if requires_srtp {
                    RTCDtlsTransportState::Failed
                } else {
                    RTCDtlsTransportState::Connected
                };
                assert_eq!(server.ctx.dtls_transport.state(), expected, "{version:?}");
                assert!(server.stats.transport.srtp_cipher.is_empty());
                let event = server.poll_event().expect("an event").event;
                match event {
                    RTCEventInternal::DTLSHandshakeComplete(None, None) => assert!(!requires_srtp),
                    RTCEventInternal::DTLSFailed => assert!(requires_srtp),
                    _ => panic!("another event"),
                }
            }
        }
        Ok(())
    }
}
