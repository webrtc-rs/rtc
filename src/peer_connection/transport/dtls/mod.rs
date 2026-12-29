use crate::peer_connection::certificate::RTCCertificate;
use crate::peer_connection::configuration::setting_engine::ReplayProtection;
use crate::peer_connection::transport::RTCTransportId;
use crate::peer_connection::transport::dtls::client_start::DtlsClientStart;
use crate::peer_connection::transport::dtls::parameters::RTCDtlsParameters;
use crate::peer_connection::transport::dtls::role::{DEFAULT_DTLS_ROLE_ANSWER, RTCDtlsRole};
use crate::peer_connection::transport::dtls::state::RTCDtlsTransportState;
use crate::peer_connection::transport::ice::role::RTCIceRole;
use crypto::{HashAlgorithm, RTCCryptoProvider};
use dtls::cipher_suite::CipherSuiteId;
use dtls::config::{
    ClientAuthType, CookieExchange, DtlsVersion, SrtpPolicy, SrtpProfileSelection,
    VerifyPeerCertificateFn,
};
use dtls::crypto::{CertificateDer, CertificateParams};
use dtls::curve::named_curve::NamedCurve;
use dtls::extension::extension_use_srtp::SrtpProtectionProfile;
use shared::error::{Error, Result};
use shared::{TransportContext, TransportProtocol};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

pub(crate) mod client_start;
pub(crate) mod fingerprint;
pub(crate) mod parameters;
pub(crate) mod role;
pub(crate) mod state;

pub(crate) fn default_srtp_protection_profiles() -> Vec<SrtpProtectionProfile> {
    vec![
        SrtpProtectionProfile::Srtp_Aead_Aes_128_Gcm,
        SrtpProtectionProfile::Srtp_Aead_Aes_256_Gcm,
        SrtpProtectionProfile::Srtp_Aes128_Cm_Hmac_Sha1_80,
        SrtpProtectionProfile::Srtp_Aes128_Cm_Hmac_Sha1_32,
    ]
}

/// The lowest and the highest version, unless the application sets others.
const DEFAULT_VERSION_RANGE: (DtlsVersion, DtlsVersion) = (DtlsVersion::V1_2, DtlsVersion::V1_3);

/// The first retransmission timeout if DTLS 1.3 is allowed. RFC 9147 §5.8.2 recommends it for
/// DTLS-SRTP; the default of `rtc-dtls` is the general one of 1 second.
const DTLS13_FLIGHT_INTERVAL: Duration = Duration::from_millis(400);

/// DTLSTransport allows an application access to information about the DTLS
/// transport over which RTP and RTCP packets are sent and received by
/// RTPSender and RTPReceiver, as well other data such as SCTP packets sent
/// and received by data channels.
pub(crate) struct DtlsTransport {
    pub(crate) id: RTCTransportId,
    pub(crate) ice_transport_id: RTCTransportId,

    pub(crate) crypto_provider: Arc<dyn RTCCryptoProvider>,
    pub(crate) dtls_role: RTCDtlsRole,
    pub(crate) dtls_handshake_config: Option<Arc<::dtls::config::HandshakeConfig>>,
    pub(crate) dtls_endpoint: Option<::dtls::endpoint::Endpoint>,

    pub(crate) state: RTCDtlsTransportState,
    pub(crate) certificates: Vec<RTCCertificate>,

    // The peer's certificate chain in DER form, retained at handshake completion so
    // `get_remote_certificates()` has something to return. Previously the bytes reached
    // `update_dtls_stats_from_profile`, were hex-encoded into `RTCCertificateStats`, and then
    // dropped; only the derived fingerprint id survived, which cannot be turned back into a
    // certificate.
    pub(crate) remote_certificates: Vec<Vec<u8>>,

    // From SettingEngine
    pub(crate) answering_dtls_role: RTCDtlsRole,
    pub(crate) srtp_protection_profiles: Vec<SrtpProtectionProfile>,
    pub(crate) srtp_profile_selection: SrtpProfileSelection,
    /// Empty means "use the `dtls` crate's default set" (see
    /// [`SettingEngineBuilder::with_dtls_cipher_suites`](crate::peer_connection::configuration::setting_engine::SettingEngineBuilder::with_dtls_cipher_suites)).
    pub(crate) dtls_cipher_suites: Vec<CipherSuiteId>,
    pub(crate) dtls_version_range: Option<(DtlsVersion, DtlsVersion)>,
    pub(crate) dtls_named_curves: Vec<NamedCurve>,
    pub(crate) dtls_flight_interval: Option<Duration>,
    pub(crate) dtls_maximum_retransmit_number: Option<usize>,
    pub(crate) allow_insecure_verification_algorithm: bool,
    pub(crate) disable_certificate_fingerprint_verification: bool,
    pub(crate) replay_protection: ReplayProtection,
}

pub(crate) struct RTCDtlsTransportConfig {
    pub(crate) id: RTCTransportId,
    pub(crate) ice_transport_id: RTCTransportId,
    pub(crate) certificates: Vec<RTCCertificate>,
    pub(crate) answering_dtls_role: RTCDtlsRole,
    pub(crate) srtp_protection_profiles: Vec<SrtpProtectionProfile>,
    pub(crate) srtp_profile_selection: SrtpProfileSelection,
    pub(crate) dtls_cipher_suites: Vec<CipherSuiteId>,
    pub(crate) dtls_version_range: Option<(DtlsVersion, DtlsVersion)>,
    pub(crate) dtls_named_curves: Vec<NamedCurve>,
    pub(crate) dtls_flight_interval: Option<Duration>,
    pub(crate) dtls_maximum_retransmit_number: Option<usize>,
    pub(crate) allow_insecure_verification_algorithm: bool,
    pub(crate) disable_certificate_fingerprint_verification: bool,
    pub(crate) replay_protection: ReplayProtection,
    pub(crate) crypto_provider: Arc<dyn RTCCryptoProvider>,
}

impl DtlsTransport {
    pub(crate) fn new(config: RTCDtlsTransportConfig) -> Result<Self> {
        let RTCDtlsTransportConfig {
            id,
            ice_transport_id,
            mut certificates,
            answering_dtls_role,
            mut srtp_protection_profiles,
            srtp_profile_selection,
            dtls_cipher_suites,
            dtls_version_range,
            dtls_named_curves,
            dtls_flight_interval,
            dtls_maximum_retransmit_number,
            allow_insecure_verification_algorithm,
            disable_certificate_fingerprint_verification,
            replay_protection,
            crypto_provider,
        } = config;
        if !certificates.is_empty() {
            let now = SystemTime::now(); // Exemption: wall-clock is correct here to check X.509 certificate expiry
            for cert in &certificates {
                cert.expires
                    .duration_since(now)
                    .map_err(|_| Error::ErrCertificateExpired)?;
            }
        } else {
            let params = CertificateParams::new(vec![shared::util::math_rand_alpha(16)])?;
            let cert = RTCCertificate::generate(
                crypto_provider.crypto(),
                crypto::SignatureScheme::EcdsaP256Sha256,
                params,
            )?;
            certificates = vec![cert];
        };

        if srtp_protection_profiles.is_empty() {
            srtp_protection_profiles = default_srtp_protection_profiles();
        }
        srtp_protection_profiles.retain(|profile| {
            srtp_profile(*profile).is_some_and(|profile| {
                profile
                    .ensure_crypto_supported(crypto_provider.crypto())
                    .is_ok()
            })
        });

        Ok(Self {
            id,
            ice_transport_id,
            dtls_role: RTCDtlsRole::Auto,
            dtls_handshake_config: None,
            dtls_endpoint: None,
            state: RTCDtlsTransportState::New,
            certificates,
            remote_certificates: vec![],

            answering_dtls_role,
            srtp_protection_profiles,
            srtp_profile_selection,
            dtls_cipher_suites,
            dtls_version_range,
            dtls_named_curves,
            dtls_flight_interval,
            dtls_maximum_retransmit_number,
            allow_insecure_verification_algorithm,
            disable_certificate_fingerprint_verification,
            replay_protection,
            crypto_provider,
        })
    }

    pub(crate) fn state_change(&mut self, state: RTCDtlsTransportState) {
        self.state = state;
    }

    /// Whether negotiation has brought this transport up — i.e. `start()` has built its
    /// endpoint. The struct itself is constructed with the peer connection, so this is the
    /// closer analogue of "the DTLS transport exists" in the protocol sense.
    pub(crate) fn is_started(&self) -> bool {
        self.dtls_endpoint.is_some()
    }

    /// W3C `DtlsTransport.state`.
    ///
    /// The field has carried this value all along; only the setter (`state_change`) existed.
    pub(crate) fn state(&self) -> RTCDtlsTransportState {
        self.state
    }

    /// W3C `DtlsTransport.getRemoteCertificates()`: the peer's certificate chain, DER-encoded.
    ///
    /// Empty until the DTLS handshake completes. DER is the analogue of the browser's
    /// `sequence<ArrayBuffer>`.
    pub(crate) fn get_remote_certificates(&self) -> &[Vec<u8>] {
        &self.remote_certificates
    }

    fn derive_role(&self, ice_role: RTCIceRole, remote_dtls_role: RTCDtlsRole) -> RTCDtlsRole {
        // If remote has an explicit role use the inverse
        match remote_dtls_role {
            RTCDtlsRole::Client => return RTCDtlsRole::Server,
            RTCDtlsRole::Server => return RTCDtlsRole::Client,
            _ => {}
        };

        // If SettingEngine has an explicit role
        match self.answering_dtls_role {
            RTCDtlsRole::Server => return RTCDtlsRole::Server,
            RTCDtlsRole::Client => return RTCDtlsRole::Client,
            _ => {}
        };

        // Remote was auto and no explicit role was configured via SettingEngine
        if ice_role == RTCIceRole::Controlling {
            return RTCDtlsRole::Server;
        }

        DEFAULT_DTLS_ROLE_ANSWER
    }

    pub(crate) fn prepare_transport(
        &mut self,
        ice_role: RTCIceRole,
        remote_dtls_parameters: RTCDtlsParameters,
        client_start: DtlsClientStart,
        srtp_policy: SrtpPolicy,
    ) -> Result<Arc<::dtls::config::HandshakeConfig>> {
        if self.state != RTCDtlsTransportState::New {
            return Err(Error::ErrInvalidDTLSStart);
        }

        self.dtls_role = self.derive_role(ice_role, remote_dtls_parameters.role);

        let remote_fingerprints = remote_dtls_parameters.fingerprints;
        // Leaving the callback out is what disables the check: `insecure_skip_verify` is
        // already true, so this comparison is the only thing standing between the peer's
        // certificate and acceptance. Dropping it does not accept a peer that presents no
        // certificate at all — `client_auth` is `RequireAnyClientCert`, which the DTLS layer
        // enforces on its own.
        //
        // Protocols where the answerer cannot know the offerer's fingerprint ahead of time
        // need this. libp2p's WebRTC-Direct is the canonical case: the server synthesizes the
        // client's offer locally with a placeholder fingerprint and authenticates the peer
        // afterwards with a Noise handshake over the data channel.
        let verify_peer_certificate: Option<VerifyPeerCertificateFn> =
            if !self.disable_certificate_fingerprint_verification {
                let fingerprint_crypto = self.crypto_provider.clone();
                Some(Arc::new(
                    move |certs: &[Vec<u8>], _chains: &[CertificateDer<'static>]| -> Result<()> {
                        if certs.is_empty() {
                            return Err(Error::ErrNonCertificate);
                        }

                        for fp in &remote_fingerprints {
                            if fp.algorithm != "sha-256" {
                                return Err(Error::ErrUnsupportedFingerprintAlgorithm);
                            }

                            let hashed = fingerprint_crypto
                                .crypto()
                                .hash(HashAlgorithm::Sha256, &certs[0])
                                .map_err(|error| Error::Crypto(error.to_string()))?;
                            let values: Vec<String> =
                                hashed.iter().map(|x| format!("{x:02x}")).collect();
                            let remote_value = values.join(":").to_lowercase();

                            if remote_value == fp.value.to_lowercase() {
                                return Ok(());
                            }
                        }

                        Err(Error::ErrNoMatchingCertificateFingerprint)
                    },
                ))
            } else {
                None
            };

        let certificate = if let Some(cert) = self.certificates.first() {
            cert.dtls_certificate.clone()
        } else {
            return Err(Error::ErrNonCertificate);
        };

        let builder = ::dtls::config::ConfigBuilder::default();
        let builder = match client_start.handshake_mtu() {
            Some(mtu) => builder.with_mtu(mtu),
            None => builder,
        };
        let (min_version, max_version) = self.version_range();
        let builder = match self.flight_interval() {
            Some(interval) => builder.with_flight_interval(interval),
            None => builder,
        };
        let builder = match self.dtls_maximum_retransmit_number {
            Some(max_retransmits) => builder.with_maximum_retransmit_number(max_retransmits),
            None => builder,
        };
        let config = builder
            .with_crypto_provider(self.crypto_provider.clone())
            .with_version_range(min_version, max_version)
            // ICE has verified the peer's address (RFC 9147 §5.1).
            .with_cookie_exchange(CookieExchange::Never)
            .with_certificates(vec![certificate])
            .with_srtp_protection_profiles(self.srtp_protection_profiles.clone())
            .with_srtp_policy(srtp_policy)
            .with_srtp_profile_selection(self.srtp_profile_selection)
            // Empty leaves `dtls`'s default set in place; a non-empty list replaces it.
            .with_cipher_suites(self.dtls_cipher_suites.clone())
            .with_named_curves(self.dtls_named_curves.clone())
            .with_client_auth(ClientAuthType::RequireAnyClientCert)
            .with_insecure_skip_verify(true)
            .with_insecure_verification(self.allow_insecure_verification_algorithm)
            .with_verify_peer_certificate(verify_peer_certificate)
            .with_extended_master_secret(::dtls::config::ExtendedMasterSecretType::Require)
            .with_replay_protection_window(self.replay_protection.dtls)
            .build(self.dtls_role == RTCDtlsRole::Client, None)?;
        self.state_change(RTCDtlsTransportState::Connecting);
        Ok(Arc::new(config))
    }

    fn version_range(&self) -> (DtlsVersion, DtlsVersion) {
        self.dtls_version_range.unwrap_or(DEFAULT_VERSION_RANGE)
    }

    /// The first retransmission timeout; `None` keeps the DTLS default.
    fn flight_interval(&self) -> Option<Duration> {
        let configured = self.dtls_flight_interval.filter(|it| !it.is_zero());
        let allows_dtls13 = self.version_range().1 == DtlsVersion::V1_3;
        configured.or(allows_dtls13.then_some(DTLS13_FLIGHT_INTERVAL))
    }

    /// The version that the handshake has selected.
    pub(crate) fn version(&self) -> Option<DtlsVersion> {
        // ICE tunnels DTLS, so its peer always has the default address.
        self.dtls_endpoint
            .as_ref()?
            .get_connection_state(TransportContext::default().peer_addr)?
            .version()
    }

    pub(crate) fn ensure_srtp_supported(&self) -> Result<()> {
        if self.srtp_protection_profiles.is_empty() {
            return Err(Error::Crypto(format!(
                "crypto provider {} supports none of the configured SRTP protection profiles",
                self.crypto_provider.name()
            )));
        }
        Ok(())
    }

    pub(crate) fn role(&self) -> RTCDtlsRole {
        self.dtls_role
    }

    pub(crate) fn start(
        &mut self,
        local_ice_role: RTCIceRole,
        remote_dtls_parameters: RTCDtlsParameters,
        client_start: DtlsClientStart,
        srtp_policy: SrtpPolicy,
    ) -> Result<()> {
        let dtls_handshake_config = self.prepare_transport(
            local_ice_role,
            remote_dtls_parameters,
            client_start,
            srtp_policy,
        )?;

        if self.dtls_role == RTCDtlsRole::Client {
            self.dtls_endpoint = Some(::dtls::endpoint::Endpoint::new(
                TransportContext::default().local_addr, // placeholder; rewritten per-transmit by the ICE handler
                TransportProtocol::UDP, // placeholder; rewritten per-transmit by the ICE handler
                None,
            ));
            self.dtls_handshake_config = Some(dtls_handshake_config);
        } else {
            self.dtls_endpoint = Some(::dtls::endpoint::Endpoint::new(
                TransportContext::default().local_addr, // placeholder; rewritten per-transmit by the ICE handler
                TransportProtocol::UDP, // placeholder; rewritten per-transmit by the ICE handler
                Some(dtls_handshake_config),
            ));
        }

        Ok(())
    }

    pub(crate) fn stop(&mut self) -> Result<()> {
        self.state_change(RTCDtlsTransportState::Closed);
        Ok(())
    }
}

fn srtp_profile(
    profile: SrtpProtectionProfile,
) -> Option<srtp::protection_profile::ProtectionProfile> {
    use srtp::protection_profile::ProtectionProfile;
    match profile {
        SrtpProtectionProfile::Srtp_Aead_Aes_128_Gcm => Some(ProtectionProfile::AeadAes128Gcm),
        SrtpProtectionProfile::Srtp_Aead_Aes_256_Gcm => Some(ProtectionProfile::AeadAes256Gcm),
        SrtpProtectionProfile::Srtp_Aes128_Cm_Hmac_Sha1_80 => {
            Some(ProtectionProfile::Aes128CmHmacSha1_80)
        }
        SrtpProtectionProfile::Srtp_Aes128_Cm_Hmac_Sha1_32 => {
            Some(ProtectionProfile::Aes128CmHmacSha1_32)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    //! Cipher-suite plumbing for issue #808.
    //!
    //! `HandshakeConfig::local_cipher_suites` is `pub(crate)` to `rtc-dtls`, so these assert
    //! the setting reached the config *behaviourally*: a list that cannot be satisfied is
    //! rejected, which can only happen if it was applied rather than ignored.

    use super::*;
    use crate::peer_connection::configuration::setting_engine::ReplayProtection;
    use crate::peer_connection::transport::{RTCTransportId, TransportKind};

    /// A fixed nonce keeps test ids deterministic while still distinguishing the kinds.
    fn test_transport_id(kind: TransportKind) -> RTCTransportId {
        RTCTransportId::new(0xabcd_ef01_2345_6789, kind)
    }

    use crypto::{AeadAlgorithm, CryptoAlgorithm, RTCCrypto, RTCRandom};

    struct MissingAes128Gcm;

    impl RTCCrypto for MissingAes128Gcm {
        fn supports(&self, algorithm: CryptoAlgorithm) -> bool {
            algorithm != CryptoAlgorithm::Aead(AeadAlgorithm::Aes128Gcm)
        }
    }

    struct ProfileFilteringProvider {
        random_provider: Arc<dyn RTCCryptoProvider>,
        crypto: MissingAes128Gcm,
    }

    impl RTCCryptoProvider for ProfileFilteringProvider {
        fn name(&self) -> &'static str {
            "missing-aes-128-gcm"
        }

        fn crypto(&self) -> &dyn RTCCrypto {
            &self.crypto
        }

        fn random(&self) -> &dyn RTCRandom {
            self.random_provider.random()
        }
    }

    fn transport(dtls_cipher_suites: Vec<CipherSuiteId>) -> DtlsTransport {
        DtlsTransport::new(RTCDtlsTransportConfig {
            id: test_transport_id(TransportKind::Dtls),
            ice_transport_id: test_transport_id(TransportKind::Ice),
            certificates: vec![],
            answering_dtls_role: DEFAULT_DTLS_ROLE_ANSWER,
            srtp_protection_profiles: vec![],
            srtp_profile_selection: SrtpProfileSelection::default(),
            dtls_cipher_suites,
            dtls_version_range: None,
            dtls_named_curves: vec![],
            dtls_flight_interval: None,
            dtls_maximum_retransmit_number: None,
            allow_insecure_verification_algorithm: false,
            disable_certificate_fingerprint_verification: false,
            replay_protection: ReplayProtection::default(),
            crypto_provider: crypto::default_provider().expect("test crypto provider"),
        })
        .expect("a self-signed ECDSA certificate is generated when none is supplied")
    }

    fn remote_params() -> RTCDtlsParameters {
        RTCDtlsParameters {
            role: RTCDtlsRole::Client,
            fingerprints: vec![],
        }
    }

    // W3C `DtlsTransport.state`. Only the setter existed before; the field it writes was
    // never readable from outside the crate's internals.
    #[test]
    fn state_reports_what_state_change_wrote() {
        let mut transport = transport(vec![]);
        assert_eq!(RTCDtlsTransportState::New, transport.state());

        transport.state_change(RTCDtlsTransportState::Connecting);
        assert_eq!(RTCDtlsTransportState::Connecting, transport.state());

        transport.state_change(RTCDtlsTransportState::Connected);
        assert_eq!(RTCDtlsTransportState::Connected, transport.state());
    }

    // W3C `DtlsTransport.getRemoteCertificates()`. The handshake path hands the peer's DER
    // chain to `update_dtls_stats_from_profile`, which hex-encodes it into `RTCCertificateStats`
    // and keeps only a fingerprint-derived id; the bytes themselves now have somewhere to live.
    #[test]
    fn remote_certificates_are_empty_until_the_handshake_supplies_them() {
        let mut transport = transport(vec![]);
        assert!(
            transport.get_remote_certificates().is_empty(),
            "nothing has been negotiated yet"
        );

        // What the handshake path assigns.
        let peer_chain = vec![vec![0x30, 0x82, 0x01, 0x0a], vec![0x30, 0x82, 0x02, 0x0b]];
        transport.remote_certificates = peer_chain.clone();

        assert_eq!(peer_chain, transport.get_remote_certificates());
    }

    #[test]
    fn empty_cipher_suites_keeps_the_dtls_defaults() {
        // The pre-#808 behaviour, and what every existing caller gets.
        assert!(
            transport(vec![])
                .prepare_transport(
                    RTCIceRole::Controlling,
                    remote_params(),
                    DtlsClientStart::OnSelectedPair,
                    SrtpPolicy::Required,
                )
                .is_ok()
        );
    }

    #[test]
    fn ecdsa_only_cipher_suites_are_accepted() {
        // The fix for #808: pin the suites an ECDSA certificate can actually satisfy, so a
        // peer cannot select an ECDHE_RSA suite and stall the handshake.
        assert!(
            transport(vec![
                CipherSuiteId::Tls_Ecdhe_Ecdsa_With_Aes_128_Gcm_Sha256,
                CipherSuiteId::Tls_Ecdhe_Ecdsa_With_Aes_256_Cbc_Sha,
                CipherSuiteId::Tls_Ecdhe_Ecdsa_With_ChaCha20_Poly1305_Sha256,
            ])
            .prepare_transport(
                RTCIceRole::Controlling,
                remote_params(),
                DtlsClientStart::OnSelectedPair,
                SrtpPolicy::Required,
            )
            .is_ok()
        );
    }

    #[test]
    fn unsatisfiable_cipher_suites_are_rejected_rather_than_ignored() {
        // This is the assertion that proves plumbing. PSK suites are filtered out when no
        // PSK is configured, leaving nothing usable. If `set_dtls_cipher_suites` were
        // dropped on the floor, the default set would be used and this would succeed.
        let err = transport(vec![CipherSuiteId::Tls_Psk_With_Aes_128_Ccm])
            .prepare_transport(
                RTCIceRole::Controlling,
                remote_params(),
                DtlsClientStart::OnSelectedPair,
                SrtpPolicy::Required,
            )
            .expect_err("a PSK-only list with no PSK leaves no usable suite");
        assert!(
            err.to_string().contains("CipherSuite"),
            "expected a cipher-suite error, got: {err}"
        );
    }

    #[test]
    fn the_first_timeout_depends_on_the_versions() {
        use DtlsVersion::{V1_2, V1_3};
        let short = Some(DTLS13_FLIGHT_INTERVAL);
        let own = Some(Duration::from_millis(700));
        for (range, configured, expected) in [
            (None, None, short),
            (Some((V1_2, V1_2)), None, None),
            (Some((V1_2, V1_3)), None, short),
            (Some((V1_3, V1_3)), None, short),
            (Some((V1_3, V1_3)), Some(Duration::ZERO), short),
            (Some((V1_3, V1_3)), own, own),
            (None, own, own),
        ] {
            let mut transport = transport(vec![]);
            transport.dtls_version_range = range;
            transport.dtls_flight_interval = configured;
            assert_eq!(transport.flight_interval(), expected, "{range:?}");
        }
    }

    #[test]
    fn a_reversed_version_range_is_an_error() {
        let mut transport = transport(vec![]);
        transport.dtls_version_range = Some((DtlsVersion::V1_3, DtlsVersion::V1_2));
        let result = transport.prepare_transport(
            RTCIceRole::Controlling,
            remote_params(),
            DtlsClientStart::OnSelectedPair,
            SrtpPolicy::Required,
        );
        assert!(result.is_err());
    }

    #[test]
    fn filters_srtp_profiles_by_provider_capabilities() -> Result<()> {
        let default_provider = crypto::default_provider().expect("test crypto provider");
        let certificate = RTCCertificate::generate(
            default_provider.crypto(),
            crypto::SignatureScheme::EcdsaP256Sha256,
            CertificateParams::new(vec!["webrtc.rs".to_owned()])?,
        )?;
        let provider: Arc<dyn RTCCryptoProvider> = Arc::new(ProfileFilteringProvider {
            random_provider: default_provider,
            crypto: MissingAes128Gcm,
        });

        let build = |profiles| {
            DtlsTransport::new(RTCDtlsTransportConfig {
                id: test_transport_id(TransportKind::Dtls),
                ice_transport_id: test_transport_id(TransportKind::Ice),
                certificates: vec![certificate.clone()],
                answering_dtls_role: DEFAULT_DTLS_ROLE_ANSWER,
                srtp_protection_profiles: profiles,
                srtp_profile_selection: SrtpProfileSelection::default(),
                dtls_cipher_suites: vec![],
                dtls_version_range: None,
                dtls_named_curves: vec![],
                dtls_flight_interval: None,
                dtls_maximum_retransmit_number: None,
                allow_insecure_verification_algorithm: false,
                disable_certificate_fingerprint_verification: false,
                replay_protection: ReplayProtection::default(),
                crypto_provider: provider.clone(),
            })
        };

        let mut transport = build(vec![SrtpProtectionProfile::Srtp_Aead_Aes_128_Gcm])?;
        let error = transport
            .ensure_srtp_supported()
            .expect_err("the provider's unsupported profile must not be advertised");
        assert!(error.to_string().contains("supports none"));
        transport.prepare_transport(
            RTCIceRole::Controlling,
            remote_params(),
            DtlsClientStart::OnSelectedPair,
            SrtpPolicy::Optional,
        )?;

        let supported = SrtpProtectionProfile::Srtp_Aes128_Cm_Hmac_Sha1_80;
        let transport = build(vec![
            SrtpProtectionProfile::Srtp_Aead_Aes_128_Gcm,
            supported,
        ])?;
        assert_eq!(transport.srtp_protection_profiles, [supported]);
        Ok(())
    }

    #[test]
    fn dtls_retransmit_settings_propagate_to_handshake_config() -> Result<()> {
        let default_cfg = transport(vec![]).prepare_transport(
            RTCIceRole::Controlling,
            remote_params(),
            DtlsClientStart::OnSelectedPair,
            SrtpPolicy::Required,
        )?;
        assert_eq!(default_cfg.retransmit_interval(), DTLS13_FLIGHT_INTERVAL);
        assert_eq!(default_cfg.maximum_retransmit_number(), 7);

        let mut custom = transport(vec![]);
        custom.dtls_flight_interval = Some(std::time::Duration::from_millis(250));
        custom.dtls_maximum_retransmit_number = Some(15);
        let custom_cfg = custom.prepare_transport(
            RTCIceRole::Controlling,
            remote_params(),
            DtlsClientStart::OnSelectedPair,
            SrtpPolicy::Required,
        )?;
        assert_eq!(
            custom_cfg.retransmit_interval(),
            std::time::Duration::from_millis(250)
        );
        assert_eq!(custom_cfg.maximum_retransmit_number(), 15);
        Ok(())
    }

    #[test]
    fn invalid_flight_interval_does_not_start_the_transport() -> Result<()> {
        let mut dtls = transport(vec![]);
        dtls.dtls_flight_interval = Some(std::time::Duration::MAX);
        assert!(
            dtls.prepare_transport(
                RTCIceRole::Controlling,
                remote_params(),
                DtlsClientStart::OnSelectedPair,
                SrtpPolicy::Required,
            )
            .is_err()
        );
        assert_eq!(dtls.state(), RTCDtlsTransportState::New);
        dtls.dtls_flight_interval = Some(std::time::Duration::ZERO);
        let cfg = dtls.prepare_transport(
            RTCIceRole::Controlling,
            remote_params(),
            DtlsClientStart::OnSelectedPair,
            SrtpPolicy::Required,
        )?;
        assert_eq!(cfg.retransmit_interval(), DTLS13_FLIGHT_INTERVAL);
        Ok(())
    }
}
