//! Advanced configuration engine for WebRTC peer connections.
//!
//! The `SettingEngine` provides low-level control over WebRTC transport behavior,
//! timeouts, security settings, and network configuration. Unlike the standard
//! `RTCConfiguration` which focuses on standards-compliant WebRTC settings, the
//! `SettingEngine` allows for advanced customization and optimization for specific
//! deployment scenarios.
//!
//! # Key Configuration Areas
//!
//! - **ICE Timeouts**: Configure connection health monitoring and keepalive intervals
//! - **NAT Traversal**: Set up 1:1 NAT mappings for cloud deployments (e.g., AWS EC2)
//! - **DTLS Security**: Control certificate verification and DTLS role behavior
//! - **Replay Protection**: Configure anti-replay windows for DTLS, SRTP, and SRTCP
//! - **Network Types**: Restrict candidate gathering to specific network types
//!
//! # Examples
//!
//! ## Configuring ICE timeouts for unstable networks
//!
//! ```
//! use rtc::peer_connection::configuration::setting_engine::SettingEngineBuilder;
//! use std::time::Duration;
//!
//! # fn example() -> Result<(), Box<dyn std::error::Error>> {
//! // Increase timeouts for mobile or unstable networks
//! let setting_engine = SettingEngineBuilder::new()
//!     .with_ice_disconnected_timeout(Some(Duration::from_secs(10))) // default: 5 s
//!     .with_ice_failed_timeout(Some(Duration::from_secs(30)))       // default: 25 s
//!     .with_ice_keepalive_interval(Some(Duration::from_secs(3)))    // default: 2 s
//!     .build();
//!
//! // Use with RTCConfiguration
//! // let mut config = RTCConfiguration::default();
//! // config.setting_engine = Some(setting_engine);
//! # Ok(())
//! # }
//! ```
//!
//! ## Setting up 1:1 NAT for cloud deployments
//!
//! ```
//! use rtc::peer_connection::configuration::setting_engine::SettingEngineBuilder;
//! use rtc::peer_connection::transport::RTCIceCandidateType;
//!
//! # fn example() -> Result<(), Box<dyn std::error::Error>> {
//! // Configure for AWS EC2 instance with Elastic IP
//! // Private IP: 10.0.1.5, Public IP: 54.123.45.67
//! let setting_engine = SettingEngineBuilder::new()
//!     .with_nat_1to1_ips(
//!         vec!["54.123.45.67".to_string()],
//!         RTCIceCandidateType::Host, // Use public IP for host candidates
//!     )
//!     .build();
//!
//! // This tells ICE to advertise the public IP instead of the private one
//! # Ok(())
//! # }
//! ```
//!
//! ## Configuring replay protection for security-critical applications
//!
//! ```
//! use rtc::peer_connection::configuration::setting_engine::SettingEngineBuilder;
//!
//! # fn example() -> Result<(), Box<dyn std::error::Error>> {
//! // Increase replay protection window sizes
//! let setting_engine = SettingEngineBuilder::new()
//!     .with_dtls_replay_protection_window(128)  // DTLS anti-replay
//!     .with_srtp_replay_protection_window(256)  // SRTP anti-replay
//!     .with_srtcp_replay_protection_window(128) // SRTCP anti-replay
//!     .build();
//!
//! // Larger windows protect against more packet reordering but use more memory
//! # Ok(())
//! # }
//! ```
//!
//! ## Restricting network types for controlled environments
//!
//! ```
//! use rtc::peer_connection::configuration::setting_engine::SettingEngineBuilder;
//! use ice::network_type::NetworkType;
//!
//! # fn example() -> Result<(), Box<dyn std::error::Error>> {
//! // Only gather IPv4 UDP candidates (no IPv6, no TCP)
//! let setting_engine = SettingEngineBuilder::new()
//!     .with_network_types(vec![NetworkType::Udp4])
//!     .build();
//!
//! // This reduces candidate gathering time and SDP size
//! # Ok(())
//! # }
//! ```
//!
//! # See Also
//!
//! - [`RTCConfiguration`](crate::peer_connection::configuration::RTCConfiguration) - Standard WebRTC configuration
//! - [`MediaEngine`](crate::peer_connection::configuration::media_engine::MediaEngine) - Codec registration
//! - [RFC 8445 - ICE](https://datatracker.ietf.org/doc/html/rfc8445)
//! - [RFC 8446 - TLS 1.3 (DTLS basis)](https://datatracker.ietf.org/doc/html/rfc8446)

//TODO:#[cfg(test)]
//mod setting_engine_test;

use std::net::IpAddr;
use std::sync::Arc;

use crypto::RTCCryptoProvider;
use dtls::cipher_suite::CipherSuiteId;
use dtls::config::{DtlsVersion, SrtpProfileSelection};
use dtls::curve::named_curve::NamedCurve;
use dtls::extension::extension_use_srtp::SrtpProtectionProfile;
//TODO: use ice::mdns::MulticastDnsMode;
use ice::network_type::NetworkType;
//TODO: use ice::udp_network::UDPNetwork;
use crate::peer_connection::transport::dtls::role::RTCDtlsRole;
use crate::peer_connection::transport::ice::candidate_type::RTCIceCandidateType;
use ice::mdns::MulticastDnsMode;
use std::time::Duration;

/// Equal to UDP MTU
pub(crate) const RECEIVE_MTU: usize = 1460;

/// ICE timeout configuration for connection health monitoring.
///
/// These timeouts control how ICE determines connection state transitions
/// and when to send keepalive packets. Adjust these for different network
/// conditions (mobile, satellite, etc.).
#[derive(Default, Clone)]
pub(crate) struct Timeout {
    /// Duration without network activity before ICE is considered disconnected.
    /// Default: 5 seconds.
    pub ice_disconnected_timeout: Option<Duration>,

    /// Duration without network activity before ICE is considered failed after disconnected.
    /// Default: 25 seconds.
    pub ice_failed_timeout: Option<Duration>,

    /// How often ICE sends keepalive packets when there's no media flow.
    /// Default: 2 seconds. If media is flowing, no keepalives are sent.
    pub ice_keepalive_interval: Option<Duration>,

    /// Controls how often ICE sends binding requests for a candidate pair.
    /// When combined with `ice_max_binding_requests`, controls how long ICE will attempt
    /// to connect a candidate.
    pub ice_check_interval: Option<Duration>,

    /// The max amount of binding requests ICE will send over a candidate pair for validation
    /// or nomination, if after max_binding_requests the candidate is yet to answer a binding
    /// request or a nomination we set the pair as failed.
    /// When combined with `ice_check_interval`, controls how long ICE will attempt
    /// to connect a candidate.
    pub ice_max_binding_requests: Option<u16>,

    /// Minimum wait time before accepting host candidates.
    pub ice_host_acceptance_min_wait: Option<Duration>,

    /// Minimum wait time before accepting server reflexive candidates.
    pub ice_srflx_acceptance_min_wait: Option<Duration>,

    /// Minimum wait time before accepting peer reflexive candidates.
    pub ice_prflx_acceptance_min_wait: Option<Duration>,

    /// Minimum wait time before accepting relay candidates.
    pub ice_relay_acceptance_min_wait: Option<Duration>,

    /// Whether to nominate a relayed pair without its acceptance wait once nothing better can come.
    pub ice_early_relay_nomination: bool,
}

/// Data-channel configuration for in-band channels.
#[derive(Clone)]
pub(crate) struct DataChannel {
    /// Maximum time to wait for a peer's `DATA_CHANNEL_ACK` before failing an
    /// in-band data channel. `None` disables the timeout.
    pub dcep_handshake_timeout: Option<Duration>,
}

impl Default for DataChannel {
    fn default() -> Self {
        Self {
            dcep_handshake_timeout: Some(Duration::from_secs(30)),
        }
    }
}

/// MulticastDNS configuration for mDNS.
#[derive(Clone)]
#[non_exhaustive]
pub struct MulticastDNS {
    /// Duration without network activity before mDNS query is considered failed.
    /// Default: 10 seconds.
    pub timeout: Option<Duration>,
    /// Represents the different Multicast modes that ICE can run.
    pub mode: MulticastDnsMode,
    /// Controls the local name for this agent. If none is specified a random one will be generated.
    pub local_name: String,
    /// Control mDNS local IP address
    pub local_ip: Option<IpAddr>,
}

impl MulticastDNS {
    /// Sets [`timeout`](Self::timeout).
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Sets [`mode`](Self::mode).
    pub fn with_mode(mut self, mode: MulticastDnsMode) -> Self {
        self.mode = mode;
        self
    }

    /// Sets [`local_name`](Self::local_name).
    pub fn with_local_name(mut self, local_name: String) -> Self {
        self.local_name = local_name;
        self
    }

    /// Sets [`local_ip`](Self::local_ip).
    pub fn with_local_ip(mut self, local_ip: IpAddr) -> Self {
        self.local_ip = Some(local_ip);
        self
    }
}

impl Default for MulticastDNS {
    fn default() -> Self {
        Self {
            timeout: Some(Duration::from_secs(10)),
            // Safari and Chrome emit only mDNS ("<uuid>.local") host candidates
            // by default (to avoid leaking private IPs). With Disabled those are
            // silently dropped, leaving no usable remote candidates from such an
            // offer; QueryOnly resolves them via mDNS without publishing our own
            // host IPs as mDNS names. This matches the MulticastDnsMode enum's
            // own #[default].
            mode: MulticastDnsMode::QueryOnly,
            local_name: "".to_string(),
            local_ip: None,
        }
    }
}

type InterfaceFilter = dyn Fn(&str) -> bool + Send + Sync;
type IpFilter = dyn Fn(IpAddr) -> bool + Send + Sync;
type IceRestartCredentials = dyn Fn() -> (String, String) + Send + Sync;

/// Local ICE address policy shared by the peer connection and its socket owner.
///
/// Apply both predicates before binding a socket or gathering on a shared listener.
/// An unset predicate accepts every value. Clones share the same predicates.
#[derive(Clone, Default)]
pub struct IceCandidateFilters {
    interface: Option<Arc<InterfaceFilter>>,
    ip: Option<Arc<IpFilter>>,
    include_loopback: bool,
}

impl IceCandidateFilters {
    /// Whether both predicates are unset.
    pub fn is_empty(&self) -> bool {
        self.ip.is_none() && self.interface.is_none()
    }

    /// Whether the socket owner needs to look up interface names.
    pub fn has_interface_filter(&self) -> bool {
        self.interface.is_some()
    }

    /// Whether the named local network interface is eligible.
    pub fn allows_interface(&self, name: &str) -> bool {
        self.interface.as_ref().is_none_or(|filter| filter(name))
    }

    /// Whether a local IP address is eligible as a base for ICE gathering.
    pub fn allows_ip(&self, ip: IpAddr) -> bool {
        self.ip.as_ref().is_none_or(|filter| filter(ip))
    }

    /// Whether the socket owner should include loopback addresses when it enumerates the local
    /// interfaces, see [`SettingEngineBuilder::with_include_loopback_candidate`].
    pub fn includes_loopback(&self) -> bool {
        self.include_loopback
    }
}

/// ICE candidate gathering and filtering configuration.
///
/// Controls which types of candidates are gathered, NAT mappings,
/// and custom network filtering.
#[derive(Default, Clone)]
pub(crate) struct Candidates {
    /// Enable ICE Lite mode (only respond to connectivity checks, don't initiate).
    pub ice_lite: bool,

    /// Restrict candidate gathering to specific network types (e.g., UDP4, UDP6, TCP4).
    pub ice_network_types: Vec<NetworkType>,

    /// External IP addresses for 1:1 NAT mappings (e.g., AWS Elastic IP).
    pub nat_1to1_ips: Vec<String>,

    /// Candidate type to use for NAT 1:1 IPs (Host or Srflx).
    pub nat_1to1_ip_candidate_type: RTCIceCandidateType,
    /// Static ICE username fragment (ufrag) for reproducible sessions.
    pub username_fragment: String,

    /// Static ICE password for reproducible sessions.
    pub password: String,

    /// Whether to discard local candidates during ICE restart.
    pub discard_local_candidates_during_ice_restart: bool,
}

/// Replay attack protection window sizes.
///
/// Larger windows provide better protection against packet reordering
/// but consume more memory. It cannot be disabled: 0 is the default of 64.
#[derive(Default, Copy, Clone)]
pub(crate) struct ReplayProtection {
    /// DTLS replay protection window size (in packets).
    pub dtls: usize,

    /// SRTP replay protection window size (in packets).
    pub srtp: usize,

    /// SRTCP replay protection window size (in packets).
    pub srtcp: usize,
}

/// Maximum message size for SCTP data channels.
///
/// Controls the maximum size of messages that can be sent through data channels.
/// Per [RFC 8841](https://datatracker.ietf.org/doc/html/rfc8841), the default is 64KB.
#[derive(Copy, Clone)]
#[non_exhaustive]
pub enum SctpMaxMessageSize {
    /// Fixed maximum message size in bytes.
    Bounded(u32),

    /// No practical limit (uses MAX_MESSAGE_SIZE internally).
    Unbounded,
}

impl SctpMaxMessageSize {
    /// Default message size per RFC 8841 (64KB).
    pub const DEFAULT_MESSAGE_SIZE: u32 = 65536;

    /// Maximum message size (256KB).
    pub const MAX_MESSAGE_SIZE: u32 = 262144;

    /// Returns the message size as `usize`.
    pub fn as_usize(&self) -> usize {
        match self {
            Self::Bounded(result) => (*result).min(Self::MAX_MESSAGE_SIZE) as usize,
            Self::Unbounded => Self::MAX_MESSAGE_SIZE as usize,
        }
    }
}

impl Default for SctpMaxMessageSize {
    fn default() -> Self {
        // https://datatracker.ietf.org/doc/html/rfc8841#section-6.1-4
        // > If the SDP "max-message-size" attribute is not present, the default value is 64K.
        Self::Bounded(Self::DEFAULT_MESSAGE_SIZE)
    }
}

/// Whether DTLS handshake packets ride in ICE connectivity checks, so the handshake overlaps
/// ICE instead of following it ([SPED]).
///
/// Which of the two happened is reported by
/// [`RTCDtlsTransport::ice_sped_outcome`](crate::peer_connection::transport::RTCDtlsTransport::ice_sped_outcome).
///
/// [SPED]: https://datatracker.ietf.org/doc/draft-hancke-webrtc-sped/
#[derive(Default, Debug, Copy, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum IceSpedMode {
    /// Neither advertise `a=ice-options:sped` nor send or read the STUN attributes.
    #[default]
    Disabled,

    /// Advertise `sped`, and embed only when the peer's description has it too (draft -01).
    Negotiated,

    /// Non-standard interoperability mode for peers known to support SPED without
    /// signaling it. This can send SPED attributes even when the answer omits `sped`,
    /// contrary to [SPED draft-01 §3.3.2.1]. Use [`Self::Negotiated`] for SDP negotiation.
    /// Without an agreement, the first authenticated check or response after
    /// signaling that lacks both attributes causes fallback while support is unknown.
    ///
    /// [SPED draft-01 §3.3.2.1]: https://www.ietf.org/archive/id/draft-hancke-webrtc-sped-01.html#section-3.3.2.1
    InBand,
}

/// Whether this endpoint exchanges SCTP INIT chunks in SDP, so the data channel transport
/// comes up without the SCTP handshake ([SNAP]).
///
/// The handshake is skipped only when both peers put an `a=sctp-init` attribute in their
/// descriptions; with a peer that does not, the SCTP handshake runs as usual. Which of the
/// two happened is reported by
/// [`RTCSctpTransport::snap_outcome`](crate::peer_connection::transport::RTCSctpTransport::snap_outcome).
///
/// [SNAP]: https://datatracker.ietf.org/doc/draft-hancke-tsvwg-snap/
#[derive(Default, Debug, Copy, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SctpSnapMode {
    /// Neither advertise an INIT nor read the peer's.
    #[default]
    Disabled,

    /// Advertise an INIT in offers, and in answers to offers that carry one, and read the
    /// remote one.
    Enabled,
}

/// Advanced configuration engine for fine-tuning WebRTC behavior.
///
/// `SettingEngine` provides granular control over transport-level settings that
/// are not exposed through the standard WebRTC API. Use this to optimize for
/// specific deployment scenarios, network conditions, or security requirements.
///
/// # Configuration Categories
///
/// - **Timeout**: ICE connection health monitoring and keepalive
/// - **TURN**: Allocation maintenance behavior
/// - **Candidates**: NAT traversal, network filtering, ICE credentials
/// - **Replay Protection**: Anti-replay window sizes for DTLS/SRTP/SRTCP
/// - **DTLS**: Certificate verification and role selection
/// - **Media Engine**: Codec registration behavior
/// - **SCTP**: Data channel message size limits
///
/// # Examples
///
/// ## Basic usage with RTCConfiguration
///
/// ```
/// use rtc::peer_connection::configuration::setting_engine::SettingEngineBuilder;
/// use std::time::Duration;
///
/// # fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let setting_engine = SettingEngineBuilder::new()
///     // Configure timeouts
///     .with_ice_disconnected_timeout(Some(Duration::from_secs(10)))
///     .with_ice_failed_timeout(Some(Duration::from_secs(30)))
///     .with_ice_keepalive_interval(Some(Duration::from_secs(3)))
///     // Enable loopback for testing
///     .with_include_loopback_candidate(true)
///     .build();
///
/// // Use with peer connection configuration
/// // let api = APIBuilder::new().with_setting_engine(setting_engine).build();
/// # Ok(())
/// # }
/// ```
///
/// # See Also
///
/// - [W3C WebRTC Spec](https://www.w3.org/TR/webrtc/)
/// - [RFC 8445 - ICE](https://datatracker.ietf.org/doc/html/rfc8445)
#[derive(Default, Clone)]
pub struct SettingEngine {
    pub(crate) crypto_provider: Option<Arc<dyn RTCCryptoProvider>>,
    pub(crate) timeout: Timeout,
    pub(crate) data_channel: DataChannel,
    pub(crate) turn_allocation_refresh_interval_cap: Option<Duration>,
    pub(crate) turn_tls: Option<turn::tls::TurnTlsConfig>,
    pub(crate) candidates: Candidates,
    candidate_filters: IceCandidateFilters,
    pub(crate) multicast_dns: MulticastDNS,
    pub(crate) replay_protection: ReplayProtection,
    pub(crate) sdp_media_level_fingerprints: bool,
    pub(crate) answering_dtls_role: RTCDtlsRole,
    pub(crate) disable_certificate_fingerprint_verification: bool,
    pub(crate) allow_insecure_verification_algorithm: bool,
    pub(crate) disable_media_engine_copy: bool,
    pub(crate) disable_media_engine_multiple_codecs: bool,
    pub(crate) srtp_protection_profiles: Vec<SrtpProtectionProfile>,
    pub(crate) srtp_profile_selection: SrtpProfileSelection,
    pub(crate) dtls_cipher_suites: Vec<CipherSuiteId>,
    /// The lowest and the highest DTLS version. `None` allows 1.2 and 1.3.
    pub(crate) dtls_version_range: Option<(DtlsVersion, DtlsVersion)>,
    pub(crate) dtls_named_curves: Vec<NamedCurve>,
    /// Initial DTLS handshake retransmission timeout.
    /// `None` (or `Duration::ZERO`) is 1 s, or 400 ms if DTLS 1.3 is allowed.
    pub(crate) dtls_flight_interval: Option<Duration>,
    /// Maximum number of DTLS handshake flight retransmissions before failing.
    /// `None` uses the `rtc-dtls` default (7).
    pub(crate) dtls_maximum_retransmit_number: Option<usize>,
    pub(crate) receive_mtu: usize,
    pub(crate) mid_generator: Option<Arc<dyn Fn(isize) -> String + Send + Sync>>,
    pub(crate) ice_restart_credentials: Option<Arc<IceRestartCredentials>>,
    /// Determines the max size of any message that may be sent through an SCTP transport.
    pub(crate) sctp_max_message_size: SctpMaxMessageSize,
    /// Overrides the SCTP receive-buffer size (the a_rwnd flow-control window), in bytes.
    /// `None` uses the rtc-sctp default (`INITIAL_RECV_BUF_SIZE`, 1 MiB).
    pub(crate) sctp_max_receive_buffer_size: Option<u32>,
    /// Overrides the outbound SCTP DATA-packet budget, converted to a payload
    /// budget via rtc-sctp's `max_payload_size_for_mtu`. `None` uses the rtc-sctp
    /// default (`INITIAL_MTU`, 1191 — the TURN-relayed IPv6 minimum-MTU budget).
    pub(crate) sctp_mtu: Option<u32>,
    /// SCTP streams share the bytes sent by weight (RFC 8260 section 3.6), off by default.
    pub(crate) sctp_weighted_fair_queueing: bool,
    pub(crate) ice_sped: IceSpedMode,
    pub(crate) sctp_snap: SctpSnapMode,
    /// How many inbound SCTP streams, and so data channels the peer can open, to accept.
    /// `None` uses the rtc-sctp default, 65535.
    pub(crate) sctp_max_inbound_streams: Option<u16>,

    /// Time-based SCTP loss detection with the undo of a needless cut (RFC 8985), off by default.
    pub(crate) sctp_rack_tlp: bool,
    /// Bounds of the SCTP retransmission timeout. `None` uses RFC 9260's 1 s, 1 s and 60 s.
    pub(crate) sctp_rto: Option<sctp::RtoConfig>,
    pub(crate) ignore_rid_pause_for_recv: bool,
    pub(crate) write_ssrc_attributes_for_simulcast: bool,
}

impl SettingEngine {
    /// Local ICE filters for the socket owner. Apply these on every bind, including
    /// after an ICE restart. A candidate SDP line does not carry an interface name.
    pub fn ice_candidate_filters(&self) -> &IceCandidateFilters {
        &self.candidate_filters
    }

    /// The network types that [`SettingEngineBuilder::with_network_types`] restricts ICE to, for
    /// the socket owner. Empty if it was not called, which allows all of them.
    pub fn network_types(&self) -> &[NetworkType] {
        &self.candidates.ice_network_types
    }

    /// Whether ICE is lite, for the socket owner. A lite agent sends no connectivity checks, so
    /// there is nothing to open a TCP connection for (RFC 6544 section 4.4).
    pub fn lite(&self) -> bool {
        self.candidates.ice_lite
    }

    /// The crypto provider configured on this engine, if any.
    ///
    /// `None` means no provider has been set, so building a peer connection will resolve the
    /// feature-selected built-in.
    ///
    /// Callers assembling additional components around a peer connection — an async wrapper's
    /// TURN client, for instance — read the provider from here and pass it to
    /// [`with_crypto_provider`](SettingEngineBuilder::with_crypto_provider) before building, so the whole
    /// connection provably shares one provider instead of resolving a second.
    pub fn crypto_provider(&self) -> Option<&Arc<dyn RTCCryptoProvider>> {
        self.crypto_provider.as_ref()
    }

    /// Set crypto provider on this engine.
    #[doc(hidden)]
    pub fn set_crypto_provider(&mut self, crypto_provider: Arc<dyn RTCCryptoProvider>) {
        self.crypto_provider = Some(crypto_provider);
    }

    /// Returns the multicast DNS configuration.
    pub fn multicast_dns(&self) -> &MulticastDNS {
        &self.multicast_dns
    }

    /// Returns the configured maximum interval between TURN allocation Refresh requests.
    ///
    /// `None` preserves the TURN client's default cadence of half the lifetime advertised by
    /// the server.
    pub fn turn_allocation_refresh_interval_cap(&self) -> Option<Duration> {
        self.turn_allocation_refresh_interval_cap
    }

    /// Returns the TLS configuration an I/O layer uses for `turns:` servers.
    ///
    /// `None` means no TLS decision was made.
    pub fn turn_tls(&self) -> Option<&turn::tls::TurnTlsConfig> {
        self.turn_tls.as_ref()
    }

    /// Whether an ICE restart discards the local candidates gathered by the previous generation.
    ///
    /// Set through
    /// [`with_discard_local_candidates_during_ice_restart`](SettingEngineBuilder::with_discard_local_candidates_during_ice_restart),
    /// where the reasoning lives.
    ///
    /// Read by the layer that owns the sockets, because the two decisions are one decision.
    /// Discarding the old candidates is only necessary when the transport under them is being
    /// replaced, and replacing that transport is only safe when the candidates naming it are
    /// discarded — so an async wrapper treats this as "the sockets are replaced on restart" and
    /// rebinds them, rather than exposing a second switch the two halves could disagree on.
    pub fn discard_local_candidates_during_ice_restart(&self) -> bool {
        self.candidates.discard_local_candidates_during_ice_restart
    }

    /// The ICE credentials configured on this engine.
    ///
    /// Both empty (the default) means every peer connection generates fresh random
    /// credentials when its ICE agent is created.
    pub fn ice_credentials(&self) -> (&str, &str) {
        (
            self.candidates.username_fragment.as_str(),
            self.candidates.password.as_str(),
        )
    }

    /// Set ICE credentials on this engine.
    #[deprecated(note = "use `SettingEngineBuilder::with_ice_credentials`")]
    #[doc(hidden)]
    pub fn set_ice_credentials(&mut self, username_fragment: String, password: String) {
        self.candidates.username_fragment = username_fragment;
        self.candidates.password = password;
    }
}

/// Fluent registry for [`SettingEngine`].
///
/// Mirrors [`RTCConfigurationBuilder`](crate::peer_connection::configuration::RTCConfigurationBuilder),
/// so a peer connection is configured in one style throughout rather than switching between a
/// fluent registry and a sequence of `&mut self` setters.
///
/// [`build`](Self::build) is infallible: every setting is either always valid or normalised on
/// the way in, so there is no failure mode to report.
#[derive(Default)]
pub struct SettingEngineBuilder(SettingEngine);

impl SettingEngineBuilder {
    /// A registry with every setting at its default.
    pub fn new() -> Self {
        Self::default()
    }

    /// Selects the cryptographic provider used by peer connections built with this setting engine.
    ///
    /// The provider is resolved once at peer-connection construction and shared with ICE, DTLS,
    /// SRTP, certificate, and fingerprint operations. Different peer connections may select
    /// different providers in the same process.
    pub fn with_crypto_provider(mut self, provider: Arc<dyn RTCCryptoProvider>) -> Self {
        self.0.crypto_provider = Some(provider);
        self
    }

    /// Overrides the default SRTP protection profiles.
    ///
    /// SRTP profiles define the encryption algorithms used for media streams.
    /// Only override this if you need specific security requirements or
    /// compatibility with non-standard implementations.
    ///
    /// # Parameters
    ///
    /// * `profiles` - List of SRTP protection profiles to use
    ///
    /// # Examples
    ///
    /// ```
    /// use rtc::peer_connection::configuration::setting_engine::SettingEngineBuilder;
    /// use dtls::extension::extension_use_srtp::SrtpProtectionProfile;
    ///
    /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// // Use specific SRTP profile
    /// let setting_engine = SettingEngineBuilder::new()
    ///     .with_srtp_protection_profiles(vec![
    ///         SrtpProtectionProfile::Srtp_Aes128_Cm_Hmac_Sha1_80,
    ///     ])
    ///     .build();
    /// # Ok(())
    /// # }
    /// ```
    pub fn with_srtp_protection_profiles(mut self, profiles: Vec<SrtpProtectionProfile>) -> Self {
        self.0.srtp_protection_profiles = profiles;
        self
    }

    /// Declares whose preference order wins when the DTLS server intersects the
    /// client's `use_srtp` offer with the configured protection profiles
    /// (see [`dtls::config::SrtpProfileSelection`]). Only affects the server
    /// side of the handshake; the default is [`SrtpProfileSelection::ClientPreference`]
    /// (historical behavior).
    pub fn with_srtp_profile_selection(
        mut self,
        srtp_profile_selection: SrtpProfileSelection,
    ) -> Self {
        self.0.srtp_profile_selection = srtp_profile_selection;
        self
    }

    /// Restricts the DTLS cipher suites offered during the handshake.
    ///
    /// An empty list (the default) uses the `dtls` crate's built-in set, which offers
    /// **both** ECDHE_ECDSA and ECDHE_RSA suites. That is deliberate — the local
    /// certificate is not known when the list is compiled — but it means a remote peer may
    /// select an ECDHE_RSA suite that an ECDSA certificate cannot satisfy, and the
    /// handshake then stalls with the connection stuck in `Connecting`.
    ///
    /// Certificates generated by this crate are ECDSA (P-256), so an application that does
    /// not supply its own RSA certificate can pin the ECDSA suites and remove that
    /// possibility:
    ///
    /// ```
    /// use dtls::cipher_suite::CipherSuiteId;
    /// use rtc::peer_connection::configuration::setting_engine::SettingEngineBuilder;
    ///
    /// let setting_engine = SettingEngineBuilder::new()
    ///     .with_dtls_cipher_suites(vec![
    ///         CipherSuiteId::Tls_Ecdhe_Ecdsa_With_Aes_128_Gcm_Sha256,
    ///         CipherSuiteId::Tls_Ecdhe_Ecdsa_With_Aes_256_Cbc_Sha,
    ///         CipherSuiteId::Tls_Ecdhe_Ecdsa_With_ChaCha20_Poly1305_Sha256,
    ///     ])
    ///     .build();
    /// ```
    ///
    /// Those three are suites of DTLS 1.2, so with this list a connection uses that version. DTLS 1.3 has
    /// its own, which work with every certificate: `Tls_Aes_128_Gcm_Sha256`, `Tls_Aes_256_Gcm_Sha384`
    /// and `Tls_ChaCha20_Poly1305_Sha256`. If
    /// [`with_dtls_version_range`](Self::with_dtls_version_range) allows both versions, as it does by
    /// default, a list needs suites of both, or the version without any is left out.
    ///
    /// The order is a preference order. Every suite named must be one the `dtls` crate
    /// implements, or building the transport fails with `ErrInvalidCipherSuite`; a list
    /// that filters down to nothing usable fails with `ErrNoAvailableCipherSuites`.
    pub fn with_dtls_cipher_suites(mut self, cipher_suites: Vec<CipherSuiteId>) -> Self {
        self.0.dtls_cipher_suites = cipher_suites;
        self
    }

    /// Sets the lowest and the highest DTLS version. The default allows DTLS 1.2 and 1.3.
    ///
    /// When both are allowed, the connection uses DTLS 1.3 (RFC 9147) if the peer has it too, and
    /// DTLS 1.2 otherwise. [`with_dtls_cipher_suites`](Self::with_dtls_cipher_suites) has to leave a
    /// suite for a version, or that version is left out.
    ///
    /// [`RTCTransportStats::tls_version`](crate::statistics::stats::transport::RTCTransportStats::tls_version)
    /// tells which version a connection uses.
    ///
    /// This allows DTLS 1.2 only:
    ///
    /// ```
    /// use dtls::config::DtlsVersion;
    /// use rtc::peer_connection::configuration::setting_engine::SettingEngineBuilder;
    ///
    /// let setting_engine = SettingEngineBuilder::new()
    ///     .with_dtls_version_range(DtlsVersion::V1_2, DtlsVersion::V1_2)
    ///     .build();
    /// ```
    ///
    /// Creating the transport fails if `min` is higher than `max`.
    pub fn with_dtls_version_range(mut self, min: DtlsVersion, max: DtlsVersion) -> Self {
        self.0.dtls_version_range = Some((min, max));
        self
    }

    /// Sets the groups for the DTLS key exchange, the favourite first.
    ///
    /// An empty list (the default) uses those of the `dtls` crate. For DTLS 1.3 they include
    /// `X25519MLKEM768` (RFC 10024), a hybrid that protects traffic recorded today from quantum
    /// computers of the future. As its keys are big, it is then only used if the peer has sent one
    /// for it. To use it with every peer that has it, put it first:
    ///
    /// ```
    /// use dtls::curve::named_curve::NamedCurve;
    /// use rtc::peer_connection::configuration::setting_engine::SettingEngineBuilder;
    ///
    /// let setting_engine = SettingEngineBuilder::new()
    ///     .with_dtls_named_curves(vec![
    ///         NamedCurve::X25519MlKem768,
    ///         NamedCurve::X25519,
    ///         NamedCurve::P256,
    ///     ])
    ///     .build();
    /// ```
    ///
    /// DTLS 1.2 does not have the hybrid and leaves it out. A list without a usable group makes
    /// building the transport fail with `ErrNoAvailableCipherSuites`.
    pub fn with_dtls_named_curves(mut self, named_curves: Vec<NamedCurve>) -> Self {
        self.0.dtls_named_curves = named_curves;
        self
    }

    /// Sets the initial DTLS handshake retransmission timeout.
    /// Each retry doubles the timeout up to 60 seconds, or the initial value if
    /// higher. A loss-free exchange restores the initial value (RFC 6347 §4.2.4.1, RFC 9147
    /// §5.8.2).
    ///
    /// When unset (or `Duration::ZERO`), it is 400 milliseconds, as RFC 9147 §5.8.2 recommends
    /// for DTLS-SRTP, or 1 second if [`with_dtls_version_range`](Self::with_dtls_version_range)
    /// allows only DTLS 1.2.
    /// Transport preparation rejects intervals larger than `u64::MAX` nanoseconds.
    ///
    /// ```
    /// use std::time::Duration;
    /// use rtc::peer_connection::configuration::setting_engine::SettingEngineBuilder;
    ///
    /// let setting_engine = SettingEngineBuilder::new()
    ///     .with_dtls_flight_interval(Duration::from_millis(500))
    ///     .build();
    /// ```
    pub fn with_dtls_flight_interval(mut self, interval: Duration) -> Self {
        self.0.dtls_flight_interval = Some(interval);
        self
    }

    /// Sets the maximum number of DTLS handshake flight retransmissions before failing.
    ///
    /// When unset, `rtc-dtls` uses its default of 7 retries per flight. Passing `0` disables
    /// retries while awaiting a peer flight. Required final-flight replies after completion
    /// are independent of this limit (RFC 6347 §4.2.4).
    ///
    /// ```
    /// use rtc::peer_connection::configuration::setting_engine::SettingEngineBuilder;
    ///
    /// let setting_engine = SettingEngineBuilder::new()
    ///     .with_dtls_maximum_retransmit_number(15)
    ///     .build();
    /// ```
    pub fn with_dtls_maximum_retransmit_number(mut self, max_retransmits: usize) -> Self {
        self.0.dtls_maximum_retransmit_number = Some(max_retransmits);
        self
    }

    /// Caps the interval between TURN allocation Refresh requests.
    ///
    /// By default, TURN allocations are refreshed at half the lifetime advertised by the server.
    /// A shorter cap can keep an otherwise idle client-to-server NAT mapping active. Values below
    /// one second are rounded up by the TURN client.
    pub fn with_turn_allocation_refresh_interval_cap(mut self, cap: Duration) -> Self {
        self.0.turn_allocation_refresh_interval_cap = Some(cap);
        self
    }

    /// Sets the TLS configuration an I/O layer uses for `turns:` servers.
    pub fn with_turn_tls(mut self, config: turn::tls::TurnTlsConfig) -> Self {
        self.0.turn_tls = Some(config);
        self
    }

    /// Sets how long the peer may be silent before the ICE connection is disconnected.
    ///
    /// Increase it for unstable networks (mobile, satellite), and decrease it to notice a lost
    /// peer earlier.
    ///
    /// # Parameters
    ///
    /// * `timeout` - `None` for the default of 5 seconds. With [`Duration::ZERO`] the connection
    ///   never becomes disconnected.
    ///
    /// # Examples
    ///
    /// ```
    /// use rtc::peer_connection::configuration::setting_engine::SettingEngineBuilder;
    /// use std::time::Duration;
    ///
    /// // Conservative settings for mobile networks
    /// let setting_engine = SettingEngineBuilder::new()
    ///     .with_ice_disconnected_timeout(Some(Duration::from_secs(10)))
    ///     .with_ice_failed_timeout(Some(Duration::from_secs(40)))
    ///     .with_ice_keepalive_interval(Some(Duration::from_secs(5)))
    ///     .build();
    /// ```
    pub fn with_ice_disconnected_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.0.timeout.ice_disconnected_timeout = timeout;
        self
    }

    /// Sets how long the peer may stay silent after the
    /// [disconnected timeout](Self::with_ice_disconnected_timeout) before the ICE connection has
    /// failed.
    ///
    /// # Parameters
    ///
    /// * `timeout` - `None` for the default of 25 seconds. With [`Duration::ZERO`] a connection
    ///   that was established never fails.
    pub fn with_ice_failed_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.0.timeout.ice_failed_timeout = timeout;
        self
    }

    /// Sets how often ICE sends a check on the selected candidate pair, which keeps NAT bindings
    /// open and shows that the peer still consents to receive ([RFC 7675]).
    ///
    /// It has to be shorter than the
    /// [disconnected timeout](Self::with_ice_disconnected_timeout).
    ///
    /// # Parameters
    ///
    /// * `interval` - `None` for the default of 2 seconds. With [`Duration::ZERO`] none are sent.
    ///
    /// [RFC 7675]: https://datatracker.ietf.org/doc/html/rfc7675
    pub fn with_ice_keepalive_interval(mut self, interval: Option<Duration>) -> Self {
        self.0.timeout.ice_keepalive_interval = interval;
        self
    }

    /// Configures the DCEP handshake timeout for in-band data channels.
    ///
    /// # Parameters
    ///
    /// * `timeout` - Maximum time to wait for the peer's `DATA_CHANNEL_ACK`,
    ///   or `None` to disable the timeout.
    pub fn with_dcep_handshake_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.0.data_channel.dcep_handshake_timeout = timeout;
        self
    }

    /// Configures ICE connection attempt behavior, including number of connection attempts
    /// per candidate, and the amount of time between connection attempts.
    ///
    /// The default settings configure ICE to attempt to connect a candidate for up to 1.4 seconds.
    ///
    /// # Parameters
    ///
    /// * `check_interval` - The delay between each connection attempt. `None` is the default of
    ///   200 ms, and so is [`Duration::ZERO`].
    /// * `max_binding_requests` - Maximum number of connection attempts per candidate. `None` is
    ///   the default of 7.
    pub fn with_ice_connection_attempts(
        mut self,
        check_interval: Option<Duration>,
        max_binding_requests: Option<u16>,
    ) -> Self {
        self.0.timeout.ice_check_interval = check_interval;
        self.0.timeout.ice_max_binding_requests = max_binding_requests;
        self
    }

    /// Sets minimum wait time before accepting host candidates.
    ///
    /// # Parameters
    ///
    /// * `t` - Minimum wait duration. `None` is the default, which is no wait.
    pub fn with_host_acceptance_min_wait(mut self, t: Option<Duration>) -> Self {
        self.0.timeout.ice_host_acceptance_min_wait = t;
        self
    }

    /// Sets minimum wait time before accepting server reflexive candidates.
    ///
    /// Server reflexive candidates are discovered through STUN servers.
    ///
    /// # Parameters
    ///
    /// * `t` - Minimum wait duration. `None` is the default of 500 ms, and [`Duration::ZERO`] is no
    ///   wait.
    pub fn with_srflx_acceptance_min_wait(mut self, t: Option<Duration>) -> Self {
        self.0.timeout.ice_srflx_acceptance_min_wait = t;
        self
    }

    /// Sets minimum wait time before accepting peer reflexive candidates.
    ///
    /// Peer reflexive candidates are discovered during connectivity checks.
    ///
    /// # Parameters
    ///
    /// * `t` - Minimum wait duration. `None` is the default of 1 second, and [`Duration::ZERO`] is no
    ///   wait.
    pub fn with_prflx_acceptance_min_wait(mut self, t: Option<Duration>) -> Self {
        self.0.timeout.ice_prflx_acceptance_min_wait = t;
        self
    }

    /// Sets minimum wait time before accepting relay candidates.
    ///
    /// Relay candidates are provided by TURN servers.
    ///
    /// # Parameters
    ///
    /// * `t` - Minimum wait duration. `None` is the default of 2 seconds, and [`Duration::ZERO`] is no
    ///   wait.
    pub fn with_relay_acceptance_min_wait(mut self, t: Option<Duration>) -> Self {
        self.0.timeout.ice_relay_acceptance_min_wait = t;
        self
    }

    /// Nominates a relayed candidate pair without waiting for the relay acceptance time
    /// ([`with_relay_acceptance_min_wait`](Self::with_relay_acceptance_min_wait)) once no better
    /// pair can come, which saves up to that time on a network where only the relay works.
    ///
    /// That is the case when a pair that uses a relay has succeeded, no pair without a relay is
    /// waiting or being checked, no mDNS candidate of the peer is being resolved, and the peer has
    /// said that it has no more candidates: `a=end-of-candidates` in its description, or an empty
    /// candidate given to [`RTCPeerConnection::add_remote_candidate`]. A candidate that the peer
    /// sends afterwards, and an ICE restart, void that.
    ///
    /// It works with any peer and only has an effect on the controlling side. RFC 8445 allows one
    /// nomination, so a direct pair that would have worked after the relayed one is not used until
    /// the next ICE restart. Off by default.
    ///
    /// [`RTCPeerConnection::add_remote_candidate`]: crate::peer_connection::RTCPeerConnection::add_remote_candidate
    pub fn with_early_relay_nomination(mut self, enable: bool) -> Self {
        self.0.timeout.ice_early_relay_nomination = enable;
        self
    }

    /*todo:
    /// set_udp_network allows ICE traffic to come through Ephemeral or UDPMux.
    /// UDPMux drastically simplifying deployments where ports will need to be opened/forwarded.
    /// UDPMux should be started prior to creating PeerConnections.
    pub fn with_udp_network(mut self, udp_network: UDPNetwork) -> Self {
        self.0.udp_network = udp_network;
    }*/

    /// Configures ICE Lite mode.
    ///
    /// In ICE Lite mode, the agent only responds to connectivity checks
    /// but does not initiate them. This is typically used by servers that
    /// have public IP addresses and don't need full ICE functionality.
    ///
    /// # Parameters
    ///
    /// * `lite` - `true` to enable ICE Lite, `false` for full ICE
    ///
    /// # Examples
    ///
    /// ```
    /// use rtc::peer_connection::configuration::setting_engine::SettingEngineBuilder;
    ///
    /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// // Enable ICE Lite for a publicly accessible server
    /// let setting_engine = SettingEngineBuilder::new()
    ///     .with_lite(true)
    ///     .build();
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # See Also
    ///
    /// - [RFC 8445 §2.7 - Lite Implementation](https://datatracker.ietf.org/doc/html/rfc8445#section-2.7)
    pub fn with_lite(mut self, lite: bool) -> Self {
        self.0.candidates.ice_lite = lite;
        self
    }

    /// Restricts candidate gathering to specific network types.
    ///
    /// This reduces the number of candidates gathered, which can speed up
    /// connection establishment and reduce SDP size. Useful when you know
    /// certain network types won't work in your deployment.
    ///
    /// # Parameters
    ///
    /// * `candidate_types` - List of allowed network types (e.g., UDP4, UDP6, TCP4). Without this
    ///   call, or with an empty list, all of them are allowed, TCP included.
    ///
    /// # Examples
    ///
    /// ```
    /// use rtc::peer_connection::configuration::setting_engine::SettingEngineBuilder;
    /// use ice::network_type::NetworkType;
    ///
    /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// // Only use IPv4 UDP (most common case)
    /// let setting_engine = SettingEngineBuilder::new()
    ///     .with_network_types(vec![NetworkType::Udp4])
    ///     .build();
    ///
    /// // Or allow both IPv4 and IPv6 UDP
    /// let setting_engine = SettingEngineBuilder::new()
    ///     .with_network_types(vec![NetworkType::Udp4, NetworkType::Udp6])
    ///     .build();
    /// # Ok(())
    /// # }
    /// ```
    pub fn with_network_types(mut self, candidate_types: Vec<NetworkType>) -> Self {
        self.0.candidates.ice_network_types = candidate_types;
        self
    }

    /// Select local interfaces by OS name. Return `true` to use the interface.
    ///
    /// The socket owner must apply [the filters](SettingEngine::ice_candidate_filters)
    /// while enumerating interfaces, before binding. The Sans-I/O core cannot
    /// recover the interface name from a candidate.
    pub fn with_interface_filter(
        mut self,
        filter: impl Fn(&str) -> bool + Send + Sync + 'static,
    ) -> Self {
        self.0.candidate_filters.interface = Some(Arc::new(filter));
        self
    }

    /// Select local IP addresses for ICE. Return `true` to allow an address.
    ///
    /// Both filters must accept the local address. The socket owner evaluates the
    /// predicates before binding. The core also checks host IPs before registration
    /// and mDNS masking. Remote, reflexive and relayed addresses are outside this
    /// policy. Predicates may run more than once and should be fast and consistent.
    ///
    /// ```
    /// use rtc::peer_connection::configuration::setting_engine::SettingEngineBuilder;
    ///
    /// let settings = SettingEngineBuilder::new()
    ///     .with_interface_filter(|name| !name.starts_with("utun"))
    ///     .with_ip_filter(|ip| !ip.is_loopback())
    ///     .build();
    /// let filters = settings.ice_candidate_filters();
    /// assert!(!filters.allows_interface("utun3"));
    /// assert!(!filters.allows_ip("::1".parse().unwrap()));
    /// ```
    pub fn with_ip_filter(
        mut self,
        filter: impl Fn(IpAddr) -> bool + Send + Sync + 'static,
    ) -> Self {
        self.0.candidate_filters.ip = Some(Arc::new(filter));
        self
    }

    /// Configures 1:1 NAT IP mapping for cloud deployments.
    ///
    /// This is essential for WebRTC servers running on cloud instances (e.g., AWS EC2)
    /// that have a private IP address but are accessible via a public IP through 1:1 NAT.
    ///
    /// # Parameters
    ///
    /// * `ips` - External/public IP addresses. Each entry is either `external`, the one external
    ///   IP of its address family, used for every local IP of that family, or `external/local`,
    ///   mapping one local IP. The two forms cannot be mixed within a family.
    /// * `candidate_type` - How to advertise the public IPs:
    ///   - `RTCIceCandidateType::Host`: Replace private IP with public IP (mDNS disabled)
    ///   - `RTCIceCandidateType::Srflx`: Add public IP as server reflexive candidate, for UDP
    ///     host candidates
    ///
    /// A local IP without an external one keeps its address. The mapping applies to the
    /// candidates passed to `RTCPeerConnection::add_local_candidate`; the server reflexive
    /// candidate it adds is announced with its own `OnIceCandidateEvent`. With `Srflx` type and
    /// `MulticastDnsMode::QueryAndGather`, a server reflexive candidate whose base is the
    /// mDNS-hidden host is signaled with `raddr 0.0.0.0 rport 9` (`::` for IPv6), so the private
    /// IP is not revealed.
    ///
    /// # Examples
    ///
    /// ```
    /// use rtc::peer_connection::configuration::setting_engine::SettingEngineBuilder;
    /// use rtc::peer_connection::transport::RTCIceCandidateType;
    ///
    /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// // AWS EC2: Private IP 10.0.1.5, Elastic IP 54.123.45.67
    /// let setting_engine = SettingEngineBuilder::new()
    ///     .with_nat_1to1_ips(
    ///         vec!["54.123.45.67".to_string()],
    ///         RTCIceCandidateType::Host,
    ///     )
    ///     .build();
    ///
    /// // Or use Srflx to keep private IP available
    /// let setting_engine = SettingEngineBuilder::new()
    ///     .with_nat_1to1_ips(
    ///         vec!["54.123.45.67".to_string()],
    ///         RTCIceCandidateType::Srflx,
    ///     )
    ///     .build();
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Note
    ///
    /// - With `Host` type, the private IP is not advertised to the peer
    /// - With `Srflx` type, both private and public IPs are available
    /// - Building the peer connection fails if a mapping is invalid, if `Host` type is used with
    ///   `MulticastDnsMode::QueryAndGather`, or if the candidate type it advertises is disabled
    ///   (for instance `Srflx` with ICE lite, or either with a relay-only transport policy)
    pub fn with_nat_1to1_ips(
        mut self,
        ips: Vec<String>,
        candidate_type: RTCIceCandidateType,
    ) -> Self {
        self.0.candidates.nat_1to1_ips = ips;
        self.0.candidates.nat_1to1_ip_candidate_type = candidate_type;
        self
    }

    /// Sets the DTLS role to use when answering an offer.
    ///
    /// The DTLS role determines whether this peer acts as a DTLS client
    /// (initiating the handshake) or server (waiting for handshake). Normally
    /// this is negotiated automatically, but you can override it for debugging
    /// or compatibility with non-compliant implementations.
    ///
    /// # Parameters
    ///
    /// * `role` - DTLS role to use:
    ///   - `DTLSRole::Client`: Act as DTLS client, send ClientHello
    ///   - `DTLSRole::Server`: Act as DTLS server, wait for ClientHello
    ///
    /// # Returns
    ///
    /// * `Ok(())` on success
    /// * `Err(Error)` if role is not Client or Server
    ///
    /// # Examples
    ///
    /// ```
    /// use rtc::peer_connection::configuration::setting_engine::SettingEngineBuilder;
    /// use rtc::peer_connection::transport::RTCDtlsRole;
    ///
    /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// // Force this peer to always act as DTLS client when answering
    /// let setting_engine = SettingEngineBuilder::new()
    ///     .with_answering_dtls_role(RTCDtlsRole::Client)
    ///     .build();
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # See Also
    ///
    /// - [RFC 8842 - DTLS for WebRTC](https://datatracker.ietf.org/doc/html/rfc8842)
    pub fn with_answering_dtls_role(mut self, role: RTCDtlsRole) -> Self {
        // Deliberately unvalidated. `Unspecified` and `Auto` are not errors here: both
        // consumers already handle them — `to_connection_role()` maps `Unspecified` to
        // `ConnectionRole::Unspecified`, which the answer path detects and replaces with
        // `DEFAULT_DTLS_ROLE_ANSWER`, and the role-selection `match` falls through to the
        // ICE-derived default. Rejecting them contradicted behaviour that already worked.
        self.0.answering_dtls_role = role;
        self
    }

    /// Sets the timeout for multicast DNS resolution.
    ///
    /// Without this call it is 10 seconds. With `None` a query is repeated until it is answered.
    pub fn with_multicast_dns_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.0.multicast_dns.timeout = timeout;
        self
    }

    /// set_ice_multicast_dns_mode controls if ice queries and generates mDNS ICE Candidates
    pub fn with_multicast_dns_mode(mut self, multicast_dns_mode: MulticastDnsMode) -> Self {
        self.0.multicast_dns.mode = multicast_dns_mode;
        self
    }

    /// set_ice_multicast_dns_host_name sets a static HostName to be used by ice instead of generating one on startup
    /// This should only be used for a single PeerConnection. Having multiple PeerConnections with the same HostName will cause
    /// undefined behavior
    pub fn with_multicast_dns_local_name(mut self, local_name: String) -> Self {
        self.0.multicast_dns.local_name = local_name;
        self
    }

    /// Sets the local IP address to use for multicast DNS.
    ///
    /// It is the address that queries for the own name are answered with, so only
    /// [`MulticastDnsMode::QueryAndGather`] uses it. `None` is the default of 127.0.0.1, which only a
    /// peer on the same host can reach.
    pub fn with_multicast_dns_local_ip(mut self, local_ip: Option<IpAddr>) -> Self {
        self.0.multicast_dns.local_ip = local_ip;
        self
    }

    /// Sets static ICE credentials for reproducible sessions.
    ///
    /// By default, ICE generates random credentials (ufrag/password) for each
    /// session. Setting static credentials allows for signalless WebRTC or
    /// reproducible testing environments.
    ///
    /// They are in effect until ICE restarts, which has to change both (RFC 8445 section 9). See
    /// [`with_ice_restart_credentials`](Self::with_ice_restart_credentials) for those after that.
    ///
    /// # Parameters
    ///
    /// * `username_fragment` - ICE username fragment (ufrag)
    /// * `password` - ICE password
    ///
    /// # Examples
    ///
    /// ```
    /// use rtc::peer_connection::configuration::setting_engine::SettingEngineBuilder;
    ///
    /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// // Set static credentials for reproducible testing
    /// let setting_engine = SettingEngineBuilder::new()
    ///     .with_ice_credentials(
    ///         "test_ufrag".to_string(),
    ///         "test_password".to_string(),
    ///     )
    ///     .build();
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Security Note
    ///
    /// Only use static credentials in controlled environments. Random credentials
    /// provide better security for production deployments.
    pub fn with_ice_credentials(mut self, username_fragment: String, password: String) -> Self {
        self.0.candidates.username_fragment = username_fragment;
        self.0.candidates.password = password;
        self
    }

    /// Sets a function that provides the ICE credentials for each ICE restart.
    ///
    /// By default, a restart generates random credentials, also if the first ones were set with
    /// [`with_ice_credentials`](Self::with_ice_credentials).
    ///
    /// # Parameters
    ///
    /// * `f` - Function that returns the username fragment (ufrag) and the password. One that is
    ///   empty is generated.
    ///
    /// It is called when `create_offer` makes an offer that restarts ICE, and when
    /// `set_remote_description` gets one. Both must differ from the current ones
    /// (RFC 8445 section 9). The username fragment has 4 to 32 characters and the password 22 to
    /// 256, all of them letters, digits, `+` or `/` (RFC 8839 section 5.4). Otherwise that call
    /// fails, and the connection stays as it is.
    ///
    /// # Examples
    ///
    /// ```
    /// use rtc::peer_connection::configuration::setting_engine::SettingEngineBuilder;
    /// use std::sync::atomic::{AtomicUsize, Ordering};
    ///
    /// // Reproducible, for testing only.
    /// let restarts = AtomicUsize::new(0);
    /// let setting_engine = SettingEngineBuilder::new()
    ///     .with_ice_credentials("ufrag0".to_string(), "passwordForTestingOnly0".to_string())
    ///     .with_ice_restart_credentials(move || {
    ///         let n = restarts.fetch_add(1, Ordering::Relaxed) + 1;
    ///         (format!("ufrag{n}"), format!("passwordForTestingOnly{n}"))
    ///     })
    ///     .build();
    /// ```
    ///
    /// # Security Note
    ///
    /// Only the form is checked. Outside of tests the credentials must be chosen randomly for each
    /// restart, the username fragment with at least 24 bits of randomness and the password with at
    /// least 128 (RFC 8445 section 5.3).
    ///
    /// # Note
    ///
    /// Peer connections built from clones of one setting engine share the function. Where they also
    /// share a socket, each needs a username fragment of its own, and one that was replaced is not
    /// free again at once.
    pub fn with_ice_restart_credentials(
        mut self,
        f: impl Fn() -> (String, String) + Send + Sync + 'static,
    ) -> Self {
        self.0.ice_restart_credentials = Some(Arc::new(f));
        self
    }

    /// Disables DTLS certificate fingerprint verification.
    ///
    /// **Warning**: Disabling fingerprint verification removes a critical
    /// security check and should only be used for testing or debugging.
    ///
    /// # Parameters
    ///
    /// * `is_disabled` - `true` to disable verification, `false` to enable
    ///
    /// # Examples
    ///
    /// ```
    /// use rtc::peer_connection::configuration::setting_engine::SettingEngineBuilder;
    ///
    /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// // Only for testing/debugging!
    /// let setting_engine = SettingEngineBuilder::new()
    ///     .with_disable_certificate_fingerprint_verification(true)
    ///     .build();
    /// # Ok(())
    /// # }
    /// ```
    pub fn with_disable_certificate_fingerprint_verification(mut self, is_disabled: bool) -> Self {
        self.0.disable_certificate_fingerprint_verification = is_disabled;
        self
    }

    /// Allows insecure signature verification algorithms.
    ///
    /// Some signature algorithms are known to be vulnerable or deprecated.
    /// This setting allows their use for compatibility with legacy systems.
    ///
    /// **Warning**: Only enable this if absolutely necessary for compatibility.
    ///
    /// # Parameters
    ///
    /// * `is_allowed` - `true` to allow insecure algorithms, `false` to disallow
    pub fn with_allow_insecure_verification_algorithm(mut self, is_allowed: bool) -> Self {
        self.0.allow_insecure_verification_algorithm = is_allowed;
        self
    }

    /// Sets the DTLS replay protection window size.
    ///
    /// The replay protection window prevents attackers from re-sending captured
    /// packets. Larger windows protect against more packet reordering but use
    /// more memory.
    ///
    /// # Parameters
    ///
    /// * `n` - Window size in packets (default: 64, which 0 also means)
    ///
    /// # Examples
    ///
    /// ```
    /// use rtc::peer_connection::configuration::setting_engine::SettingEngineBuilder;
    ///
    /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// // Increase window for high-latency or reordering networks
    /// let setting_engine = SettingEngineBuilder::new()
    ///     .with_dtls_replay_protection_window(128)
    ///     .build();
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # See Also
    ///
    /// - [RFC 6347 §4.1.2.6 - Anti-Replay](https://datatracker.ietf.org/doc/html/rfc6347#section-4.1.2.6)
    /// - [RFC 9147 §4.5.1 - Anti-Replay](https://datatracker.ietf.org/doc/html/rfc9147#section-4.5.1), for DTLS 1.3
    pub fn with_dtls_replay_protection_window(mut self, n: usize) -> Self {
        self.0.replay_protection.dtls = n;
        self
    }

    /// Sets the SRTP replay protection window size.
    ///
    /// SRTP replay protection prevents replay attacks on encrypted media packets.
    /// Adjust the window size based on expected packet reordering in your network.
    ///
    /// # Parameters
    ///
    /// * `n` - Window size in packets (default: 64, which 0 also means)
    ///
    /// # Examples
    ///
    /// ```
    /// use rtc::peer_connection::configuration::setting_engine::SettingEngineBuilder;
    ///
    /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// // Standard size for most applications
    /// let setting_engine = SettingEngineBuilder::new()
    ///     .with_srtp_replay_protection_window(256)
    ///     .build();
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # See Also
    ///
    /// - [RFC 3711 §3.3.2 - Replay Protection](https://datatracker.ietf.org/doc/html/rfc3711#section-3.3.2)
    pub fn with_srtp_replay_protection_window(mut self, n: usize) -> Self {
        self.0.replay_protection.srtp = n;
        self
    }

    /// Sets the SRTCP replay protection window size.
    ///
    /// SRTCP replay protection applies to RTCP control packets. Usually
    /// a smaller window is sufficient since RTCP packets are less frequent.
    ///
    /// # Parameters
    ///
    /// * `n` - Window size in packets (default: 64, which 0 also means)
    ///
    /// # Examples
    ///
    /// ```
    /// use rtc::peer_connection::configuration::setting_engine::SettingEngineBuilder;
    ///
    /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// // Smaller window sufficient for RTCP
    /// let setting_engine = SettingEngineBuilder::new()
    ///     .with_srtcp_replay_protection_window(64)
    ///     .build();
    /// # Ok(())
    /// # }
    /// ```
    pub fn with_srtcp_replay_protection_window(mut self, n: usize) -> Self {
        self.0.replay_protection.srtcp = n;
        self
    }

    /// Allows gathering of loopback candidates.
    ///
    /// By default, loopback candidates (127.x.x.x, ::1) are not gathered per
    /// RFC 8445. However, some VM configurations map public IPs to the loopback
    /// interface, making this necessary.
    ///
    /// The Sans-I/O core does not enumerate interfaces. The socket owner reads this from
    /// [the filters](SettingEngine::ice_candidate_filters) while doing so. A loopback address
    /// that is bound explicitly does not need it.
    ///
    /// # Parameters
    ///
    /// * `allow_loopback` - `true` to gather loopback candidates, `false` to skip
    ///
    /// # Examples
    ///
    /// ```
    /// use rtc::peer_connection::configuration::setting_engine::SettingEngineBuilder;
    ///
    /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// // Enable for certain VM configurations
    /// let setting_engine = SettingEngineBuilder::new()
    ///     .with_include_loopback_candidate(true)
    ///     .build();
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Note
    ///
    /// This is non-standard behavior per [RFC 8445 §5.1.1.1](https://datatracker.ietf.org/doc/html/rfc8445#section-5.1.1.1).
    /// Use with caution.
    pub fn with_include_loopback_candidate(mut self, allow_loopback: bool) -> Self {
        self.0.candidate_filters.include_loopback = allow_loopback;
        self
    }

    /// Discards previously gathered local candidates when an ICE restart is applied.
    ///
    /// By default the restarted generation keeps its local candidates, which avoids re-gathering
    /// addresses that are usually still valid. [RFC 8445 §9] describes a restart as flushing all
    /// state except the roles and gathering anew, so keeping them is an optimisation rather than
    /// the specified behaviour — it is sound only while the underlying sockets outlive the
    /// restart.
    ///
    /// Set this when they do not. If the transport rebinds its sockets as part of recovery — for
    /// example an application that replaces its UDP sockets after the platform invalidated them —
    /// the retained candidates name addresses nothing is bound to any more. Connectivity checks
    /// are then written for a local address with no socket behind it and silently go nowhere, so
    /// the restarted generation exchanges credentials successfully and never leaves `Checking`.
    ///
    /// # Parameters
    ///
    /// * `discard` - `true` to drop local candidates on restart, `false` (default) to keep them
    ///
    /// # Examples
    ///
    /// ```
    /// use rtc::peer_connection::configuration::setting_engine::SettingEngineBuilder;
    ///
    /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// // Pairs with a transport that rebinds its sockets during ICE restart.
    /// let setting_engine = SettingEngineBuilder::new()
    ///     .with_discard_local_candidates_during_ice_restart(true)
    ///     .build();
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # See Also
    ///
    /// - [RFC 8445 §9 - ICE Restarts](https://datatracker.ietf.org/doc/html/rfc8445#section-9)
    ///
    /// [RFC 8445 §9]: https://datatracker.ietf.org/doc/html/rfc8445#section-9
    pub fn with_discard_local_candidates_during_ice_restart(mut self, discard: bool) -> Self {
        self.0
            .candidates
            .discard_local_candidates_during_ice_restart = discard;
        self
    }

    /// Controls where DTLS fingerprints are placed in SDP.
    ///
    /// By default, fingerprints are placed at the session level. Setting this
    /// to `true` places them at the media level instead, which improves
    /// compatibility with some WebRTC implementations.
    ///
    /// # Parameters
    ///
    /// * `sdp_media_level_fingerprints` - `true` for media-level, `false` for session-level
    ///
    /// # Examples
    ///
    /// ```
    /// use rtc::peer_connection::configuration::setting_engine::SettingEngineBuilder;
    ///
    /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// // Use media-level fingerprints for better compatibility
    /// let setting_engine = SettingEngineBuilder::new()
    ///     .with_sdp_media_level_fingerprints(true)
    ///     .build();
    /// # Ok(())
    /// # }
    /// ```
    pub fn with_sdp_media_level_fingerprints(mut self, sdp_media_level_fingerprints: bool) -> Self {
        self.0.sdp_media_level_fingerprints = sdp_media_level_fingerprints;
        self
    }

    // SetICETCPMux enables ICE-TCP when set to a non-nil value. Make sure that
    // NetworkTypeTCP4 or NetworkTypeTCP6 is enabled as well.
    //pub fn SetICETCPMux(&mut self, tcpMux ice.TCPMux) {
    //    self.0.iceTCPMux = tcpMux
    //}

    // SetICEProxyDialer sets the proxy dialer interface based on golang.org/x/net/proxy.
    //pub fn SetICEProxyDialer(&mut self, d proxy.Dialer) {
    //    self.0.iceProxyDialer = d
    //}

    /// Prevents the MediaEngine from being copied for each PeerConnection.
    ///
    /// By default, each PeerConnection gets a copy of the MediaEngine, allowing
    /// independent codec configurations. Disabling this allows sharing a single
    /// MediaEngine and modifying it after PeerConnection creation.
    ///
    /// # Parameters
    ///
    /// * `is_disabled` - `true` to share MediaEngine, `false` to copy (default)
    ///
    /// # Examples
    ///
    /// ```
    /// use rtc::peer_connection::configuration::setting_engine::SettingEngineBuilder;
    ///
    /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// // Share MediaEngine across connections
    /// let setting_engine = SettingEngineBuilder::new()
    ///     .with_disable_media_engine_copy(true)
    ///     .build();
    ///
    /// // Warning: Don't share MediaEngine between multiple PeerConnections
    /// // unless you understand the implications
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Warning
    ///
    /// When disabled, ensure you don't share the same MediaEngine between
    /// multiple PeerConnections unless you specifically intend to do so.
    pub fn with_disable_media_engine_copy(mut self, is_disabled: bool) -> Self {
        self.0.disable_media_engine_copy = is_disabled;
        self
    }

    /// Disables negotiating different codecs for different media sections.
    ///
    /// By default, each media section in the SDP can negotiate different codecs,
    /// which is the spec-compliant behavior. This setting forces all media
    /// sections to use the same codecs.
    ///
    /// # Parameters
    ///
    /// * `is_disabled` - `true` to use single codec set, `false` for per-section (default)
    ///
    /// # Examples
    ///
    /// ```
    /// use rtc::peer_connection::configuration::setting_engine::SettingEngineBuilder;
    ///
    /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// // Force same codecs for all media sections
    /// let setting_engine = SettingEngineBuilder::new()
    ///     .with_disable_media_engine_multiple_codecs(true)
    ///     .build();
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Deprecation Note
    ///
    /// This setting is targeted for removal in a future release (4.2.0 or later).
    pub fn with_disable_media_engine_multiple_codecs(mut self, is_disabled: bool) -> Self {
        self.0.disable_media_engine_multiple_codecs = is_disabled;
        self
    }

    /// Sets the MTU size for the receive buffer.
    ///
    /// This controls the maximum size of packets that can be received. Leave
    /// at 0 to use the default MTU (1460 bytes, equal to UDP MTU).
    ///
    /// # Parameters
    ///
    /// * `receive_mtu` - MTU size in bytes, or 0 for default
    ///
    /// # Examples
    ///
    /// ```
    /// use rtc::peer_connection::configuration::setting_engine::SettingEngineBuilder;
    ///
    /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// // Use larger MTU for jumbo frames
    /// let setting_engine = SettingEngineBuilder::new()
    ///     .with_receive_mtu(9000)
    ///     .build();
    ///
    /// // Or use default
    /// let setting_engine = SettingEngineBuilder::new()
    ///     .with_receive_mtu(0)
    ///     .build();
    /// # Ok(())
    /// # }
    /// ```
    pub fn with_receive_mtu(mut self, receive_mtu: usize) -> Self {
        self.0.receive_mtu = receive_mtu;
        self
    }

    /// Sets a custom MID (media stream ID) generator function.
    ///
    /// By default, MIDs are generated automatically. This allows you to provide
    /// a custom generation scheme, useful for reducing complexity when handling
    /// SDP offer/answer collisions.
    ///
    /// # Parameters
    ///
    /// * `f` - Function that takes the highest seen numeric MID and returns a new MID string
    ///
    /// # Examples
    ///
    /// ```
    /// use rtc::peer_connection::configuration::setting_engine::SettingEngineBuilder;
    ///
    /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// // Generate MIDs with a custom prefix
    /// let setting_engine = SettingEngineBuilder::new()
    ///     .with_mid_generator(|max_mid| format!("custom_{}", max_mid + 1))
    ///     .build();
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Note
    ///
    /// - MIDs should be generated without leaking user information (e.g., randomly)
    /// - MIDs should be 3 bytes or less for efficient RTP header extension encoding
    /// - The `isize` argument is the greatest seen _numeric_ MID (doesn't include non-numeric MIDs)
    ///
    /// # See Also
    ///
    /// - [RFC 8843 - MID](https://datatracker.ietf.org/doc/html/rfc8843)
    pub fn with_mid_generator(
        mut self,
        f: impl Fn(isize) -> String + Send + Sync + 'static,
    ) -> Self {
        self.0.mid_generator = Some(Arc::new(f));
        self
    }

    /// Sets the maximum message size for SCTP data channels.
    ///
    /// This controls the largest message that can be sent through a data channel.
    /// Larger messages will be fragmented or rejected depending on the configuration.
    ///
    /// # Parameters
    ///
    /// * `max_message_size` - Maximum size (Bounded or Unbounded)
    ///
    /// # Examples
    ///
    /// ```
    /// use rtc::peer_connection::configuration::setting_engine::{
    ///     SctpMaxMessageSize, SettingEngineBuilder,
    /// };
    ///
    /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// // Use default 64KB
    /// let setting_engine = SettingEngineBuilder::new()
    ///     .with_sctp_max_message_size(SctpMaxMessageSize::Bounded(
    ///         SctpMaxMessageSize::DEFAULT_MESSAGE_SIZE,
    ///     ))
    ///     .build();
    ///
    /// // Or allow larger messages
    /// let setting_engine = SettingEngineBuilder::new()
    ///     .with_sctp_max_message_size(SctpMaxMessageSize::Bounded(256 * 1024)) // 256KB
    ///     .build();
    ///
    /// // Or unbounded (uses MAX_MESSAGE_SIZE internally)
    /// let setting_engine = SettingEngineBuilder::new()
    ///     .with_sctp_max_message_size(SctpMaxMessageSize::Unbounded)
    ///     .build();
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # See Also
    ///
    /// - [RFC 8841 §6.1 - max-message-size](https://datatracker.ietf.org/doc/html/rfc8841#section-6.1)
    pub fn with_sctp_max_message_size(mut self, max_message_size: SctpMaxMessageSize) -> Self {
        self.0.sctp_max_message_size = max_message_size;
        self
    }

    /// Overrides the SCTP receive-buffer size (the a_rwnd flow-control window), in bytes.
    ///
    /// This bounds how much unacknowledged data a peer may have in flight toward this
    /// endpoint — a bandwidth-delay-product ceiling. Lowering it reduces per-connection
    /// memory (the buffer fills only under load), which matters for servers holding many
    /// connections; but a smaller window can throttle throughput on high-latency,
    /// high-bandwidth paths, where more data must be in flight to keep the pipe full.
    ///
    /// **Bounds.** RFC 9260 §3.3.2 requires an advertised initial a_rwnd of at least **1500
    /// bytes**; smaller values (including `0`) are raised to that floor here, because a
    /// sub-1500 window makes the peer reject this endpoint's INIT/INIT-ACK and the SCTP
    /// association never establishes. The window should also be **≥ the largest SCTP
    /// message this endpoint will receive** ([`SettingEngineBuilder::with_sctp_max_message_size`], default
    /// 64 KiB): a buffer smaller than one message cannot hold it for reassembly, so a
    /// full-size inbound message would stall that receive direction. `0` here is *not*
    /// "unbounded" (unlike some other knobs) — to keep the default window, leave this
    /// unset (the default is `INITIAL_RECV_BUF_SIZE`, 1 MiB).
    pub fn with_sctp_max_receive_buffer_size(mut self, size: u32) -> Self {
        // RFC 9260 §3.3.2 (INIT) and §3.3.3 (INIT ACK) forbid advertising an initial a_rwnd
        // below 1500 bytes ("The Advertised Receiver Window Credit MUST NOT be smaller than
        // 1500. A receiver of an INIT chunk with the a_rwnd value set to a value smaller than
        // 1500 MUST discard the packet [and] SHOULD send [...] an ABORT chunk."). This crate
        // enforces it in `ChunkInit::check()` (ErrInitAdvertisedReceiver1500), so a
        // sub-1500 (or 0) value would silently break the handshake. Clamp up to that floor.
        const MIN_SCTP_RECEIVE_BUFFER_SIZE: u32 = 1500;
        if size < MIN_SCTP_RECEIVE_BUFFER_SIZE {
            log::warn!(
                "sctp receive buffer size {size} is below the RFC 9260 minimum; raising to \
                 {MIN_SCTP_RECEIVE_BUFFER_SIZE} bytes"
            );
        }

        self.0.sctp_max_receive_buffer_size = Some(size.max(MIN_SCTP_RECEIVE_BUFFER_SIZE));
        self
    }

    /// Overrides the SCTP MTU: the size budget, in bytes, for each outbound DATA packet
    /// (common header plus bundled DATA chunks) this endpoint emits. A SACK keeps within it
    /// too, carrying the gap blocks and duplicate TSNs that fit. Other control packets
    /// (INIT, INIT ACK, RECONFIG, FORWARD TSN, shutdown) marshal without consulting this value.
    ///
    /// Each SCTP packet becomes one DTLS record carried in one UDP datagram, so the wire
    /// size is roughly this value + ~37 bytes of DTLS record overhead + IP/UDP headers
    /// (+ 4 bytes of TURN ChannelData framing when relayed). The default (1191) is the
    /// TURN-relayed IPv6 minimum-MTU budget of `1280 - 40 IPv6 - 8 UDP - 4 TURN
    /// ChannelData - 37 DTLS` (webrtc-rs/rtc#178). Set this only for paths with a known
    /// different budget: raise it where the path genuinely carries more (fewer, larger
    /// packets cut per-packet overhead), lower it for tunnels with an even smaller MTU.
    ///
    /// The per-chunk payload budget is derived from this value by the inverse of the
    /// default derivation (minus the 12-byte common header and 16-byte DATA chunk header,
    /// rounded down to the SCTP 4-byte chunk-padding boundary), so a single maximum-size
    /// DATA chunk always marshals within this budget. Values below 32 — the smallest
    /// representable padded DATA packet — are raised to 32 with a warning. To keep the
    /// default, leave this unset.
    pub fn with_sctp_mtu(mut self, mtu: u32) -> Self {
        self.0.sctp_mtu = Some(mtu);
        self
    }

    /// Has SCTP send from its data channels by weighted fair queueing (RFC 8260 section 3.6,
    /// RFC 8831 section 6.4), each channel's share of the bytes in proportion to its weight.
    pub fn with_sctp_weighted_fair_queueing(mut self, enabled: bool) -> Self {
        self.0.sctp_weighted_fair_queueing = enabled;
        self
    }

    /// Chooses whether DTLS handshake packets ride in ICE connectivity checks. See
    /// [`IceSpedMode`]. The default is [`IceSpedMode::Disabled`]. Use
    /// [`IceSpedMode::Negotiated`] for the draft procedure. [`IceSpedMode::InBand`]
    /// explicitly opts into non-standard probing without SDP agreement.
    ///
    /// # Examples
    ///
    /// ```
    /// use rtc::peer_connection::configuration::setting_engine::{
    ///     IceSpedMode, SettingEngineBuilder,
    /// };
    ///
    /// let setting_engine = SettingEngineBuilder::new()
    ///     .with_ice_sped(IceSpedMode::Negotiated)
    ///     .build();
    /// ```
    pub fn with_ice_sped(mut self, mode: IceSpedMode) -> Self {
        self.0.ice_sped = mode;
        self
    }

    /// Chooses whether SCTP INIT chunks are exchanged in SDP so the SCTP handshake can be
    /// skipped. See [`SctpSnapMode`]; the default is [`SctpSnapMode::Disabled`].
    ///
    /// # Examples
    ///
    /// ```
    /// use rtc::peer_connection::configuration::setting_engine::{
    ///     SctpSnapMode, SettingEngineBuilder,
    /// };
    ///
    /// let setting_engine = SettingEngineBuilder::new()
    ///     .with_sctp_snap(SctpSnapMode::Enabled)
    ///     .build();
    /// ```
    pub fn with_sctp_snap(mut self, mode: SctpSnapMode) -> Self {
        self.0.sctp_snap = mode;
        self
    }

    /// Limits how many inbound SCTP streams this endpoint accepts, advertised as the Number of
    /// Inbound Streams in its INIT or INIT ACK (RFC 9260 section 3.3.2). Each data channel uses
    /// one stream in each direction (RFC 8831 section 6.4), so this bounds the stream ids the peer
    /// can send on and the channels it can open: `maxChannels` is at most this. The peer's
    /// streams are held per association, so a server that expects few channels can keep a peer
    /// from making it hold many. At least 1; the default is 65535.
    ///
    /// The cap is in the INIT whether it is exchanged in SDP or on the wire (see
    /// [`with_sctp_snap`](Self::with_sctp_snap)). RFC 8831 section 6.2 says an association
    /// SHOULD negotiate 65535 streams; set this only when the application knows how many
    /// channels it uses.
    pub fn with_sctp_max_inbound_streams(mut self, streams: u16) -> Self {
        self.0.sctp_max_inbound_streams = Some(streams.max(1));
        self
    }

    /// Has SCTP detect loss by time as well as by gap reports (RFC 8985 RACK-TLP), and restore
    /// a congestion window cut once the peer's duplicate reports prove the resends needless.
    pub fn with_sctp_rack_tlp(mut self, enabled: bool) -> Self {
        self.0.sctp_rack_tlp = enabled;
        self
    }

    /// Sets the bounds of the SCTP retransmission timeout (RTO): the value it starts from before
    /// a round trip is measured, and the lowest and highest it may take, backoff included.
    ///
    /// The default is RFC 9260's recommendation: 1 s initial, 1 s minimum and 60 s maximum. A
    /// data channel that sends small, sparse messages rarely has enough in flight for fast
    /// retransmit, so a lost message waits for the RTO, and repeated losses double it up to the
    /// maximum. The example below caps both the measured RTO and timer backoff at 3 s.
    /// For comparison, libwebrtc uses a 500 ms initial RTO, a 400 ms minimum and a 60 s
    /// maximum, with a separate 3 s cap on timer backoff.
    ///
    /// RFC 9260 says the minimum SHOULD be 1 s, because a low one causes needless
    /// retransmissions. Keep it above the peer's delayed acknowledgement, 200 ms by default.
    /// The bounds are kept consistent: `min` is at least 1 ms, `max` at least `min`, and
    /// `initial` between the two.
    ///
    /// ```
    /// # use std::time::Duration;
    /// # use rtc::peer_connection::configuration::setting_engine::SettingEngineBuilder;
    /// let engine = SettingEngineBuilder::default()
    ///     .with_sctp_rto(
    ///         Duration::from_millis(500),
    ///         Duration::from_millis(400),
    ///         Duration::from_secs(3),
    ///     )
    ///     .build();
    /// # let _ = engine;
    /// ```
    pub fn with_sctp_rto(mut self, initial: Duration, min: Duration, max: Duration) -> Self {
        self.0.sctp_rto = Some(sctp::RtoConfig::new(initial, min, max));
        self
    }

    /// Controls whether to ignore RID pause signals for receiving transceivers.
    ///
    /// RID (RTP Stream Identifier) can signal pause/resume for individual streams
    /// in simulcast scenarios. This setting controls whether to honor those signals.
    ///
    /// # Parameters
    ///
    /// * `ignore_rid_pause_for_recv` - `true` to ignore pause signals, `false` to honor them
    pub fn with_ignore_rid_pause_for_recv(mut self, ignore_rid_pause_for_recv: bool) -> Self {
        self.0.ignore_rid_pause_for_recv = ignore_rid_pause_for_recv;
        self
    }

    /// Controls whether to ignore SSRC attribute in SDP's sendonly or sendrecv for simulcast
    ///
    /// # Parameters
    ///
    /// * `write_ssrc_attributes_for_simulcast` - `true` to write, `false` to ignore
    pub fn with_write_ssrc_attributes_for_simulcast(
        mut self,
        write_ssrc_attributes_for_simulcast: bool,
    ) -> Self {
        self.0.write_ssrc_attributes_for_simulcast = write_ssrc_attributes_for_simulcast;
        self
    }

    /// Finalises the settings.
    pub fn build(self) -> SettingEngine {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_socket_owner_can_read_what_ice_may_use() {
        let default = SettingEngine::default();
        assert!(default.network_types().is_empty());
        assert!(!default.lite());

        let set = SettingEngineBuilder::new()
            .with_network_types(vec![NetworkType::Tcp4])
            .with_lite(true)
            .build();
        assert_eq!(set.network_types(), [NetworkType::Tcp4]);
        assert!(set.lite());
    }

    #[test]
    fn each_ice_timeout_has_its_own_setter() {
        let seconds = |seconds| Some(Duration::from_secs(seconds));
        let timeout = SettingEngineBuilder::new()
            .with_ice_disconnected_timeout(seconds(1))
            .with_ice_failed_timeout(seconds(2))
            .with_ice_keepalive_interval(seconds(3))
            .build()
            .timeout;
        assert_eq!(timeout.ice_disconnected_timeout, seconds(1));
        assert_eq!(timeout.ice_failed_timeout, seconds(2));
        assert_eq!(timeout.ice_keepalive_interval, seconds(3));
    }

    // Regression guard for the Safari mDNS interop fix. Safari (and Chrome)
    // emit only mDNS "<uuid>.local" host candidates by default; a default
    // SettingEngine must accept and resolve them (QueryOnly), not silently
    // discard them (Disabled).
    #[test]
    fn test_default_multicast_dns_mode_is_query_only() {
        assert_eq!(MulticastDNS::default().mode, MulticastDnsMode::QueryOnly);
        assert_eq!(
            SettingEngine::default().multicast_dns.mode,
            MulticastDnsMode::QueryOnly
        );
    }

    #[test]
    fn test_turn_allocation_refresh_interval_cap() {
        assert_eq!(
            SettingEngine::default().turn_allocation_refresh_interval_cap(),
            None
        );

        let cap = Duration::from_secs(30);
        let setting_engine = SettingEngineBuilder::new()
            .with_turn_allocation_refresh_interval_cap(cap)
            .build();

        assert_eq!(
            setting_engine.turn_allocation_refresh_interval_cap(),
            Some(cap)
        );
    }

    #[cfg(any(feature = "crypto-ring", feature = "crypto-aws-lc-rs"))]
    #[test]
    fn test_turn_tls() {
        use turn::tls::{TurnTlsConfig, TurnTlsTrust};

        assert!(SettingEngine::default().turn_tls().is_none());
        let authority = rcgen::generate_simple_self_signed(vec![]).unwrap().cert;
        let roots = vec![authority.der().clone()];
        let config = TurnTlsConfig::new(TurnTlsTrust::Roots(roots)).unwrap();
        let setting_engine = SettingEngineBuilder::new().with_turn_tls(config).build();
        assert!(setting_engine.turn_tls().is_some());
    }

    #[test]
    #[allow(deprecated)]
    fn test_ice_credentials_roundtrip() {
        let setting_engine = SettingEngine::default();
        assert_eq!(setting_engine.ice_credentials(), ("", ""));

        let setting_engine = SettingEngineBuilder::new()
            .with_ice_credentials("ufrag".to_owned(), "password".to_owned())
            .build();
        assert_eq!(setting_engine.ice_credentials(), ("ufrag", "password"));

        let mut setting_engine = SettingEngine::default();
        setting_engine.set_ice_credentials("other_ufrag".to_owned(), "other_password".to_owned());
        assert_eq!(
            setting_engine.ice_credentials(),
            ("other_ufrag", "other_password")
        );
    }
}
