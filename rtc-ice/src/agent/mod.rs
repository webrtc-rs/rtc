//! The Sans-I/O ICE agent.
//!
//! An [`Agent`] is given local and remote candidates and inbound datagrams; it produces the
//! connectivity checks to send, the state transitions to report, and eventually a selected
//! candidate pair. It owns no sockets and no clock — the caller drives time with
//! `handle_timeout`.
//!
//! Two roles exist: the controlling agent nominates the pair that will carry media, the
//! controlled agent accepts that choice. Which side controls is decided by which offered, and the
//! two must not agree — see [`Credentials`] and [`Agent::set_role`].
#[cfg(test)]
mod agent_test;

/// Configuration for a new [`Agent`]: servers, timeouts and role.
pub mod agent_config;
mod agent_proto;
/// Pair selection and nomination — which candidate pair becomes the selected one.
pub mod agent_selector;
mod agent_sped;
/// Snapshot statistics for an agent's candidates and pairs.
pub mod agent_stats;
mod early_checks;

use agent_config::*;
use bytes::BytesMut;
use crypto::{RTCCrypto, RTCCryptoProvider};
use log::{debug, error, info, trace, warn};
use mdns::{Mdns, QueryId};
use sansio::Protocol;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use stun::attributes::*;
use stun::fingerprint::*;
use stun::integrity::*;
use stun::message::*;
use stun::textattrs::*;
use stun::xoraddr::*;

use crate::attributes::priority::PriorityAttr;
use crate::candidate::candidate_peer_reflexive::CandidatePeerReflexiveConfig;
use crate::candidate::candidate_server_reflexive::CandidateServerReflexiveConfig;
use crate::candidate::{candidate_pair::*, *};
use crate::external_ip_mapper::ExternalIpMapper;
use crate::mdns::{MulticastDnsMode, create_multicast_dns, generate_multicast_dns_name};
use crate::network_type::NetworkType;
use crate::rand::*;
use crate::state::*;
use crate::tcp_type::TcpType;
use crate::url::*;
use agent_sped::{AgentSped, ResponseTiming};
use shared::error::*;
use shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use stun::dtls_in_stun::DtlsPacket;

const ZERO_DURATION: Duration = Duration::from_secs(0);

#[derive(Debug, Clone)]
pub(crate) struct BindingRequest {
    pub(crate) timestamp: Instant,
    pub(crate) wire_len: usize,
    pub(crate) transaction_id: TransactionId,
    pub(crate) destination: SocketAddr,
    pub(crate) is_use_candidate: bool,
    /// Whether the peer had nominated the pair that this checks: the nomination applies if the check
    /// succeeds (RFC 8445 Section 7.2.5.3.4).
    pub(crate) for_nomination: bool,
}

#[derive(Default, Clone)]
/// The ICE credentials for one side of a session, exchanged in SDP.
#[non_exhaustive]
pub struct Credentials {
    /// The username fragment, echoed in every STUN check so a receiver can demultiplex.
    pub ufrag: String,
    /// The password, used as the `MESSAGE-INTEGRITY` key.
    pub pwd: String,
}

#[derive(Default, Clone)]
pub(crate) struct UfragPwd {
    pub(crate) local_credentials: Credentials,
    pub(crate) remote_credentials: Option<Credentials>,
    /// Credentials generated for an ICE restart that has not been applied yet.
    ///
    /// JSEP requires `createOffer` to be free of side effects, so the offer advertises these
    /// while the live session keeps authenticating with `local_credentials`. They are installed
    /// by [`Agent::apply_restart`] when the local description is set. If the offer is discarded,
    /// they are simply dropped and the existing session is undisturbed.
    pub(crate) pending_local_credentials: Option<Credentials>,
}

/// Most remote candidates an agent holds. Browsers signal a few dozen at most, and each is paired
/// with every local candidate.
pub(crate) const MAX_REMOTE_CANDIDATES: usize = 256;

/// Most remote `.local` candidates waiting to be resolved at once. Each is a multicast query,
/// repeated for as long as it stays unanswered.
pub(crate) const MAX_PENDING_MDNS_QUERIES: usize = 64;

fn assert_inbound_username(m: &Message, expected_username: &str) -> Result<()> {
    let mut username = Username::new(ATTR_USERNAME, String::new());
    username.get_from(m)?;

    if username.to_string() != expected_username {
        return Err(Error::Other(format!(
            "{:?} expected({}) actual({})",
            Error::ErrMismatchUsername,
            expected_username,
            username,
        )));
    }

    Ok(())
}

/// Checks `m`'s MESSAGE-INTEGRITY, and drops the attributes that follow it.
///
/// The integrity does not cover what comes after it, so RFC 8489 §14.5 has those attributes
/// ignored: otherwise a captured check could be replayed with any attribute appended.
fn assert_inbound_message_integrity(
    m: &mut Message,
    key: &[u8],
    crypto: &dyn RTCCrypto,
) -> Result<()> {
    MessageIntegrity::check(m, key, crypto)?;

    let attributes = &mut m.attributes.0;
    if let Some(index) = attributes
        .iter()
        .position(|a| a.typ == ATTR_MESSAGE_INTEGRITY)
    {
        attributes.truncate(index + 1);
    }
    Ok(())
}

/// Which of the two agents chooses the pair that is used (RFC 8445 section 6.1.1).
#[derive(Default, Debug, Copy, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Role {
    /// The agent nominates the pair.
    Controlling,
    /// The agent waits for the other one to nominate the pair.
    #[default]
    Controlled,
}

impl Role {
    fn from_controlling(is_controlling: bool) -> Self {
        if is_controlling {
            Self::Controlling
        } else {
            Self::Controlled
        }
    }
}

/// What the agent reports to its caller.
#[non_exhaustive]
pub enum Event {
    /// The agent's connection state changed.
    ConnectionStateChange(ConnectionState),
    /// A new pair was selected, carrying the local and remote candidates.
    ///
    /// Media should be sent on this pair from now on.
    SelectedCandidatePairChange(Box<Candidate>, Box<Candidate>),
    /// Emitted when the ICE role switches due to a role conflict (RFC 8445 §7.3.1.1).
    /// It carries the new role of this agent.
    RoleChange(Role),
    /// A DTLS packet arrived embedded in an authenticated connectivity check
    /// (see [`crate::sped`]).
    ///
    /// If it arrived in a request, the success response to that request is withheld until
    /// this event is taken; hand the reply flight to [`Agent::send_handshake_flight`] before
    /// the next `poll_write`, so that the response carries it.
    #[doc(hidden)]
    EmbeddedDtlsPacket(DtlsPacket),
}

/// An [`Event`] together with the instant its condition was observed at.
///
/// The agent's events are produced inside `handle_read` / `handle_timeout` / `close`, all of
/// which know the time, but they are consumed from `poll_event`, which does not. Carrying the
/// instant in the payload means the consumer is *told* when the condition happened rather than
/// having to retain an instant of its own and guess — the same channel `TaggedBytesMut` already
/// provides on the read path.
#[non_exhaustive]
pub struct TaggedEvent {
    /// When the condition this event reports was observed.
    pub now: Instant,
    /// The event itself.
    pub event: Event,
}

impl TaggedEvent {
    /// Creates one from its parts.
    pub fn new(now: Instant, event: Event) -> Self {
        Self { now, event }
    }
}

/// Only Binding traffic is authenticated with ICE generation credentials.
/// Record the source when queuing instead of guessing it from wire bytes.
enum WriteKind {
    Binding,
    DirectDtls,
    Mdns,
}

struct QueuedWrite {
    kind: WriteKind,
    datagram: TaggedBytesMut,
}

/// Represents the ICE agent.
pub struct Agent {
    pub(crate) crypto_provider: Arc<dyn RTCCryptoProvider>,
    pub(crate) tie_breaker: u64,
    pub(crate) is_controlling: bool,
    pub(crate) lite: bool,
    /// Whether the remote agent is an ICE-lite implementation. See [`Agent::set_remote_lite`].
    pub(crate) remote_lite: bool,

    pub(crate) start_time: Instant,

    pub(crate) connection_state: ConnectionState,
    pub(crate) last_connection_state: ConnectionState,

    //pub(crate) started_ch_tx: Mutex<Option<broadcast::Sender<()>>>,
    pub(crate) ufrag_pwd: UfragPwd,

    pub(crate) local_candidates: Vec<Candidate>,
    pub(crate) remote_candidates: Vec<Candidate>,
    pub(crate) candidate_pairs: Vec<CandidatePair>,
    pub(crate) nominated_pair: Option<usize>,
    pub(crate) selected_pair: Option<usize>,

    // LRU of outbound Binding request Transaction IDs
    pub(crate) pending_binding_requests: Vec<BindingRequest>,

    // the following variables won't be changed after init_with_defaults()
    pub(crate) insecure_skip_verify: bool,
    pub(crate) max_binding_requests: u16,
    pub(crate) host_acceptance_min_wait: Duration,
    pub(crate) srflx_acceptance_min_wait: Duration,
    pub(crate) prflx_acceptance_min_wait: Duration,
    pub(crate) relay_acceptance_min_wait: Duration,
    // How long connectivity checks can fail before the ICE Agent
    // goes to disconnected
    pub(crate) disconnected_timeout: Duration,
    // How long connectivity checks can fail before the ICE Agent
    // goes to failed
    pub(crate) failed_timeout: Duration,
    // How often should we send keepalive packets?
    // 0 means never
    pub(crate) keepalive_interval: Duration,
    // When the last STUN consent ping was sent.
    pub(crate) last_consent_sent: Instant,
    // How often should we run our internal taskLoop to check for state changes when connecting
    pub(crate) check_interval: Duration,
    pub(crate) checking_duration: Instant,
    pub(crate) last_checking_time: Instant,
    // When set, a connectivity check has been requested and must be run on the next
    // `handle_timeout`. Checks are deferred (rather than run inline) so that adding a
    // candidate can never re-enter `contact()` and mutate agent state - e.g. transition
    // to `Failed` and drop candidates - while a caller still holds indices into the
    // candidate vectors. See issue #88.
    pub(crate) force_candidate_contact: bool,

    pub(crate) mdns: Option<Mdns>,
    pub(crate) mdns_queries: HashMap<QueryId, Candidate>,

    pub(crate) mdns_mode: MulticastDnsMode,
    pub(crate) mdns_local_name: String,
    pub(crate) mdns_local_ip: Option<IpAddr>,

    ext_ip_mapper: Option<ExternalIpMapper>,

    pub(crate) candidate_types: Vec<CandidateType>,
    pub(crate) network_types: Vec<NetworkType>,
    pub(crate) urls: Vec<Url>,

    write_outs: VecDeque<QueuedWrite>,
    pub(crate) event_outs: VecDeque<TaggedEvent>,
    pub(crate) sped: AgentSped,
    early_checks: early_checks::EarlyChecks,
}

impl Agent {
    /// Creates a new Agent.
    ///
    /// The crypto provider is supplied by the caller; this crate never resolves a default.
    /// Builds an agent whose clock starts at `now`.
    ///
    /// `now` is a constructor argument rather than an `AgentConfig` field because it is a value
    /// consumed once at construction, not a setting that persists for the agent's lifetime — and
    /// because `Instant` has no `Default`, so a config field would force `AgentConfig` to drop
    /// `#[derive(Default)]` and break every `..Default::default()` in its 31 call sites.
    pub fn new(
        now: Instant,
        config: Arc<AgentConfig>,
        crypto_provider: Arc<dyn RTCCryptoProvider>,
    ) -> Result<Self> {
        Self::new_with_nat_1to1_ips(
            now,
            config,
            crypto_provider,
            &[],
            CandidateType::Unspecified,
        )
    }

    /// Builds an agent with 1:1 NAT mappings without changing the public
    /// [`AgentConfig`] literal. Each entry is an external IP or an
    /// `external/local` pair. Do not mix forms within an address family.
    /// Host (the default) replaces the advertised address. ServerReflexive
    /// adds a mapped candidate for each eligible UDP base.
    pub fn new_with_nat_1to1_ips(
        now: Instant,
        config: Arc<AgentConfig>,
        crypto_provider: Arc<dyn RTCCryptoProvider>,
        ips: &[String],
        candidate_type: CandidateType,
    ) -> Result<Self> {
        let tie_breaker = generate_tie_breaker(crypto_provider.random())?;

        let mut mdns_local_name = config.multicast_dns_local_name.clone();
        if mdns_local_name.is_empty() {
            mdns_local_name = generate_multicast_dns_name();
        }

        if !mdns_local_name.ends_with(".local") || mdns_local_name.split('.').count() != 2 {
            return Err(Error::ErrInvalidMulticastDnshostName);
        }

        let mdns_mode = config.multicast_dns_mode;
        let mdns = create_multicast_dns(
            now,
            mdns_mode,
            &mdns_local_name,
            &config.multicast_dns_local_ip,
            &config.multicast_dns_query_timeout,
        )
        .unwrap_or_else(|err| {
            // Opportunistic mDNS: If we can't open the connection, that's ok: we
            // can continue without it.
            warn!("Failed to initialize mDNS {mdns_local_name}: {err}");
            None
        });

        let candidate_types = if config.candidate_types.is_empty() {
            default_candidate_types()
        } else {
            config.candidate_types.clone()
        };

        if config.lite && (candidate_types.len() != 1 || candidate_types[0] != CandidateType::Host)
        {
            return Err(Error::ErrLiteUsingNonHostCandidates);
        }

        if !config.urls.is_empty()
            && !contains_candidate_type(CandidateType::ServerReflexive, &candidate_types)
            && !contains_candidate_type(CandidateType::Relay, &candidate_types)
        {
            return Err(Error::ErrUselessUrlsProvided);
        }

        let ext_ip_mapper = ExternalIpMapper::new(candidate_type, ips)?;
        if let Some(mapper) = &ext_ip_mapper {
            if mapper.candidate_type == CandidateType::Host {
                if mdns_mode == MulticastDnsMode::QueryAndGather {
                    return Err(Error::ErrMulticastDnsWithNat1to1IpMapping);
                }
                if !contains_candidate_type(CandidateType::Host, &candidate_types) {
                    return Err(Error::ErrIneffectiveNat1to1IpMappingHost);
                }
            } else if !contains_candidate_type(CandidateType::ServerReflexive, &candidate_types) {
                return Err(Error::ErrIneffectiveNat1to1IpMappingSrflx);
            }
        }

        let mut agent = Self {
            crypto_provider,
            tie_breaker,
            is_controlling: config.role == Role::Controlling,
            lite: config.lite,
            remote_lite: false,

            start_time: now,

            nominated_pair: None,
            selected_pair: None,
            candidate_pairs: vec![],

            connection_state: ConnectionState::New,

            insecure_skip_verify: config.insecure_skip_verify,

            //started_ch_tx: MuteSome(started_ch_tx)),

            //won't change after init_with_defaults()
            max_binding_requests: if let Some(max_binding_requests) = config.max_binding_requests {
                max_binding_requests
            } else {
                DEFAULT_MAX_BINDING_REQUESTS
            },
            host_acceptance_min_wait: if let Some(host_acceptance_min_wait) =
                config.host_acceptance_min_wait
            {
                host_acceptance_min_wait
            } else {
                DEFAULT_HOST_ACCEPTANCE_MIN_WAIT
            },
            srflx_acceptance_min_wait: if let Some(srflx_acceptance_min_wait) =
                config.srflx_acceptance_min_wait
            {
                srflx_acceptance_min_wait
            } else {
                DEFAULT_SRFLX_ACCEPTANCE_MIN_WAIT
            },
            prflx_acceptance_min_wait: if let Some(prflx_acceptance_min_wait) =
                config.prflx_acceptance_min_wait
            {
                prflx_acceptance_min_wait
            } else {
                DEFAULT_PRFLX_ACCEPTANCE_MIN_WAIT
            },
            relay_acceptance_min_wait: if let Some(relay_acceptance_min_wait) =
                config.relay_acceptance_min_wait
            {
                relay_acceptance_min_wait
            } else {
                DEFAULT_RELAY_ACCEPTANCE_MIN_WAIT
            },

            // How long connectivity checks can fail before the ICE Agent
            // goes to disconnected
            disconnected_timeout: if let Some(disconnected_timeout) = config.disconnected_timeout {
                disconnected_timeout
            } else {
                DEFAULT_DISCONNECTED_TIMEOUT
            },

            // How long connectivity checks can fail before the ICE Agent
            // goes to failed
            failed_timeout: if let Some(failed_timeout) = config.failed_timeout {
                failed_timeout
            } else {
                DEFAULT_FAILED_TIMEOUT
            },

            // How often should we send keepalive packets?
            // 0 means never
            keepalive_interval: if let Some(keepalive_interval) = config.keepalive_interval {
                keepalive_interval
            } else {
                DEFAULT_KEEPALIVE_INTERVAL
            },

            // How often should we run our internal taskLoop to check for state changes when connecting
            check_interval: if config.check_interval == Duration::from_secs(0) {
                DEFAULT_CHECK_INTERVAL
            } else {
                config.check_interval
            },
            last_consent_sent: now,
            checking_duration: now,
            last_checking_time: now,
            force_candidate_contact: false,
            last_connection_state: ConnectionState::Unspecified,

            mdns,
            mdns_queries: HashMap::new(),

            mdns_mode,
            mdns_local_name,
            mdns_local_ip: config.multicast_dns_local_ip,

            ext_ip_mapper,

            ufrag_pwd: UfragPwd::default(),

            local_candidates: vec![],
            remote_candidates: vec![],

            // LRU of outbound Binding request Transaction IDs
            pending_binding_requests: vec![],

            candidate_types,
            network_types: config.network_types.clone(),
            urls: config.urls.clone(),

            write_outs: VecDeque::new(),
            event_outs: VecDeque::new(),
            sped: AgentSped::default(),
            early_checks: Default::default(),
        };

        // Restart is also used to initialize the agent for the first time
        if let Err(err) = agent.restart(
            now,
            config.local_ufrag.clone(),
            config.local_pwd.clone(),
            false,
        ) {
            let _ = agent.close(now);
            return Err(err);
        }

        Ok(agent)
    }

    /// Adds a new local candidate.
    ///
    /// With 1:1 NAT IPs configured, a host candidate is advertised at its external IP
    /// ([`CandidateType::Host`] mapping), or a UDP host candidate is followed by a server
    /// reflexive candidate at its external IP ([`CandidateType::ServerReflexive`] mapping). Either
    /// way the candidate keeps its local address as the one it sends from and receives on.
    ///
    /// Returns whether any candidate was added; [`get_local_candidates`](Self::get_local_candidates)
    /// lists them last.
    pub fn add_local_candidate(&mut self, mut c: Candidate) -> Result<bool> {
        // Filter by network type if network_types is configured
        if !self.network_types.is_empty() {
            let candidate_network_type = c.network_type();
            if !self.network_types.contains(&candidate_network_type) {
                debug!(
                    "Ignoring local candidate with network type {:?} (not in configured network types: {:?})",
                    candidate_network_type, self.network_types
                );
                return Ok(false);
            }
        }

        let mut mapped_srflx = None;
        if c.candidate_type() == CandidateType::Host
            && let Some(mapper) = &self.ext_ip_mapper
        {
            match mapper.find_external_ip(c.addr().ip()) {
                Some(ext_ip) if mapper.candidate_type == CandidateType::Host => {
                    trace!("1:1 NAT advertises local ip {} as {}", c.address, ext_ip);
                    c.address = ext_ip.to_string();
                }
                Some(ext_ip) if c.network_type().is_udp() => {
                    mapped_srflx = Some(
                        CandidateServerReflexiveConfig {
                            base_config: CandidateConfig {
                                network: c.network_type().network_short(),
                                address: ext_ip.to_string(),
                                port: c.port(),
                                component: c.component(),
                                ..Default::default()
                            },
                            rel_addr: c.addr().ip().to_string(),
                            rel_port: c.port(),
                            url: None,
                        }
                        .new_candidate_server_reflexive()?,
                    );
                }
                Some(_) => {}
                None => warn!(
                    "1:1 NAT mapping is enabled but no external IP is found for {}",
                    c.addr().ip()
                ),
            }
        }

        if c.candidate_type() == CandidateType::Host && self.mdns_hides_base(&c) {
            // only one .local mDNS host candidate per IPv4 is supported
            // when registered local ip matches, use mdns_local_name to hide local host ip
            trace!(
                "mDNS hides local ip {} with local name {}",
                c.address, self.mdns_local_name
            );
            c.address = self.mdns_local_name.clone();
        }

        // Candidate-type policy controls what we advertise. A hidden host
        // can still supply the transport base for a permitted 1:1 mapping.
        let mut added = false;
        for candidate in std::iter::once(c).chain(mapped_srflx) {
            if self.candidate_types.is_empty()
                || self.candidate_types.contains(&candidate.candidate_type())
            {
                added |= self.push_local_candidate(candidate);
            }
        }
        if !added {
            return Ok(false);
        }

        self.request_connectivity_check();

        Ok(true)
    }

    /// Whether the address that `c` is sent from is known to the peer by its mDNS name only.
    ///
    /// An active TCP candidate counts too: it names the interface, although nobody connects to it.
    /// A passive one keeps its address, which the peer needs to connect.
    fn mdns_hides_base(&self, c: &Candidate) -> bool {
        self.mdns_mode == MulticastDnsMode::QueryAndGather
            && (c.network_type == NetworkType::Udp4
                || (c.network_type == NetworkType::Tcp4 && c.tcp_type() == TcpType::Active))
            && self.mdns_local_ip == Some(c.base_addr().ip())
    }

    /// Records a local candidate and pairs it with every remote one, unless it is a duplicate.
    fn push_local_candidate(&mut self, mut c: Candidate) -> bool {
        // Apply this to both mapped and STUN-derived candidates, in either arrival order.
        if c.candidate_type() == CandidateType::ServerReflexive && self.mdns_hides_base(&c) {
            c.conceal_related_address = true;
        }
        for cand in &self.local_candidates {
            // RFC 8445 §5.1.3: identical advertised addresses can have distinct
            // bases, e.g. a wildcard mux behind a single external address.
            if cand.equal(&c) && cand.base_addr() == c.base_addr() {
                return false;
            }
        }

        let host = c.candidate_type() == CandidateType::Host;
        self.local_candidates.push(c);
        let local_index = self.local_candidates.len() - 1;

        // A STUN result can precede its host. Preserve pair state and indices
        // (including nomination) when that host arrives.
        if host && !self.candidate_pairs.is_empty() {
            for i in 0..local_index {
                if self.local_check_base(i) == local_index {
                    for pair in &mut self.candidate_pairs {
                        if pair.local_index == i {
                            pair.local_index = local_index;
                            pair.local_priority = self.local_candidates[local_index].priority();
                        }
                    }
                    return true;
                }
            }
        }

        for remote_index in 0..self.remote_candidates.len() {
            if self.local_candidates[local_index]
                .can_pair_with(&self.remote_candidates[remote_index])
            {
                self.add_pair(local_index, remote_index);
            }
        }
        true
    }

    /// Adds a new remote candidate.
    pub fn add_remote_candidate(&mut self, c: Candidate) -> Result<bool> {
        // Filter by network type if network_types is configured
        if !self.network_types.is_empty() {
            let candidate_network_type = c.network_type();
            if !self.network_types.contains(&candidate_network_type) {
                debug!(
                    "Ignoring remote candidate with network type {:?} (not in configured network types: {:?})",
                    candidate_network_type, self.network_types
                );
                return Ok(false);
            }
        }

        // TCP active candidates don't have a listening port - they initiate connections.
        // The remote active side will probe our passive candidates, so we don't need
        // to do anything with remote active candidates.
        if c.tcp_type() == TcpType::Active {
            debug!(
                "Ignoring remote candidate with tcptype active: {}",
                c.address()
            );
            return Ok(false);
        }

        // If we have a mDNS Candidate lets fully resolve it before adding it locally
        if c.candidate_type() == CandidateType::Host && c.address().ends_with(".local") {
            if self.mdns_mode == MulticastDnsMode::Disabled {
                warn!(
                    "remote mDNS candidate added, but mDNS is disabled: ({})",
                    c.address()
                );
                return Ok(false);
            }

            if c.candidate_type() != CandidateType::Host {
                return Err(Error::ErrAddressParseFailed);
            }

            // The same candidate arrives again with every renegotiation.
            if self
                .mdns_queries
                .values()
                .chain(&self.remote_candidates)
                .any(|cand| cand.equal(&c))
            {
                return Ok(false);
            }

            if self.mdns_queries.len() >= MAX_PENDING_MDNS_QUERIES {
                warn!(
                    "[{}]: ignoring remote mDNS candidate {}: {} are already being resolved",
                    self.get_name(),
                    c.address(),
                    MAX_PENDING_MDNS_QUERIES
                );
                return Ok(false);
            }

            if let Some(mdns_conn) = &mut self.mdns {
                let query_id = mdns_conn.schedule_query(c.address());
                self.mdns_queries.insert(query_id, c);
            }

            return Ok(false);
        }

        Ok(self.trigger_request_connectivity_check(vec![c]))
    }

    /// Adds the candidates, pairing each with the local ones. Returns `false` if there was no room
    /// for some of them.
    fn trigger_request_connectivity_check(&mut self, remote_candidates: Vec<Candidate>) -> bool {
        let mut all_added = true;
        for c in remote_candidates {
            if let Some(remote_index) = self.find_learned_candidate(&c) {
                self.replace_learned_candidate(remote_index, c);
                self.request_connectivity_check();
            } else if !self.remote_candidates.iter().any(|cand| cand.equal(&c)) {
                if self.remote_candidates.len() >= MAX_REMOTE_CANDIDATES {
                    warn!(
                        "[{}]: ignoring remote candidate {}: already holding {}",
                        self.get_name(),
                        c,
                        MAX_REMOTE_CANDIDATES
                    );
                    all_added = false;
                    continue;
                }

                self.remote_candidates.push(c);
                let remote_index = self.remote_candidates.len() - 1;

                for local_index in 0..self.local_candidates.len() {
                    if self.local_candidates[local_index]
                        .can_pair_with(&self.remote_candidates[remote_index])
                    {
                        self.add_pair(local_index, remote_index);
                    }
                }

                self.request_connectivity_check();
            }
        }
        all_added
    }

    /// The peer-reflexive remote candidate that `signaled` turns out to be: a check came from its
    /// address before it was signaled. `None` if that one is in the selected pair, which has no
    /// wait ahead of it, and which statistics and events have named already.
    fn find_learned_candidate(&self, signaled: &Candidate) -> Option<usize> {
        if signaled.candidate_type() == CandidateType::PeerReflexive {
            return None;
        }
        let remote_index = self.remote_candidates.iter().position(|c| {
            c.candidate_type() == CandidateType::PeerReflexive
                && c.network_type() == signaled.network_type()
                && c.addr() == signaled.addr()
        })?;
        let selected = self
            .get_selected_pair()
            .map(|pair_index| self.candidate_pairs[pair_index].remote_index);
        (selected != Some(remote_index)).then_some(remote_index)
    }

    /// Puts the signaled candidate in the place of the peer-reflexive one with the same address.
    ///
    /// As a second candidate it would never get a valid pair, since what arrives from the address
    /// counts for the first one, and that one is nominated only after the longer wait for
    /// peer-reflexive candidates. The pairs stay as they are, with their checks and nominations.
    fn replace_learned_candidate(&mut self, remote_index: usize, mut signaled: Candidate) {
        let learned = &self.remote_candidates[remote_index];
        signaled.last_sent = learned.last_sent;
        signaled.last_received = learned.last_received;
        signaled.last_authenticated = learned.last_authenticated;
        let priority = signaled.priority();
        self.remote_candidates[remote_index] = signaled;
        for pair in &mut self.candidate_pairs {
            if pair.remote_index == remote_index {
                pair.remote_priority = priority;
            }
        }
    }

    /// Sets the credentials of the remote agent.
    pub fn set_remote_credentials(
        &mut self,
        remote_ufrag: String,
        remote_pwd: String,
    ) -> Result<()> {
        if remote_ufrag.is_empty() {
            return Err(Error::ErrRemoteUfragEmpty);
        } else if remote_pwd.is_empty() {
            return Err(Error::ErrRemotePwdEmpty);
        }

        self.ufrag_pwd.remote_credentials = Some(Credentials {
            ufrag: remote_ufrag,
            pwd: remote_pwd,
        });

        Ok(())
    }

    /// Returns the remote credentials.
    pub fn get_remote_credentials(&self) -> Option<&Credentials> {
        self.ufrag_pwd.remote_credentials.as_ref()
    }

    /// Returns the local credentials.
    /// The credentials to advertise, which is what SDP generation wants.
    ///
    /// Returns credentials staged by [`Agent::generate_restart_credentials`] when an ICE restart
    /// is pending, so an offer carries the new ufrag/pwd. Inbound STUN validation deliberately
    /// does *not* go through here — it reads `local_credentials` directly, so the live session
    /// keeps working until [`Agent::apply_restart`] installs the new pair.
    pub fn get_local_credentials(&self) -> &Credentials {
        self.ufrag_pwd
            .pending_local_credentials
            .as_ref()
            .unwrap_or(&self.ufrag_pwd.local_credentials)
    }

    /// The role of this agent, which decides nomination.
    pub fn role(&self) -> Role {
        Role::from_controlling(self.is_controlling)
    }

    /// Sets the role.
    ///
    /// Determined by which side offered; the two agents must not agree, or nomination stalls.
    pub fn set_role(&mut self, role: Role) {
        self.is_controlling = role == Role::Controlling;
    }

    /// The agent's current connection state.
    pub fn state(&self) -> ConnectionState {
        self.connection_state
    }

    /// Whether a non-STUN datagram on `transport` should be accepted as media.
    ///
    /// Guards against accepting media from an address that has not passed a connectivity check:
    /// see [`Agent::is_authenticated_remote`]. Accepting it does not refresh consent.
    pub fn is_valid_non_stun_traffic(&mut self, now: Instant, transport: TransportContext) -> bool {
        self.find_local_candidate(transport.local_addr, transport.transport_protocol)
            .is_some()
            && self.validate_non_stun_traffic(now, transport.peer_addr)
    }

    /// Whether `addr` is a remote address that has completed an authenticated STUN exchange with
    /// this agent since the last ICE restart, and so may send media.
    ///
    /// This is deliberately not limited to the selected pair. Both agents may be using different
    /// pairs while nomination settles, and a peer whose NAT mapping changes sends from the new
    /// address as soon as its next check has arrived from there.
    pub fn is_authenticated_remote(&self, addr: SocketAddr) -> bool {
        self.remote_candidates
            .iter()
            .any(|c| c.last_authenticated.is_some() && c.addr() == addr)
    }

    /// How many remote candidates the agent holds, counting those still being resolved over mDNS.
    pub fn remote_candidate_count(&self) -> usize {
        self.remote_candidates.len() + self.mdns_queries.len()
    }

    fn get_timeout_interval(&self) -> Duration {
        let (check_interval, keepalive_interval, disconnected_timeout, failed_timeout) = (
            self.check_interval,
            self.keepalive_interval,
            self.disconnected_timeout,
            self.failed_timeout,
        );
        let mut interval = ZERO_DURATION;

        let mut update_interval = |x: Duration| {
            if x != ZERO_DURATION && (interval == ZERO_DURATION || interval > x) {
                interval = x;
            }
        };

        match self.last_connection_state {
            ConnectionState::New | ConnectionState::Checking => {
                // While connecting, check candidates more frequently
                update_interval(check_interval);
            }
            _ if self.candidate_pairs.iter().any(|p| p.nomination_pending) => {
                update_interval(check_interval);
            }
            ConnectionState::Connected | ConnectionState::Disconnected => {
                update_interval(keepalive_interval);
            }
            _ => {}
        };
        // Ensure we run our task loop as quickly as the minimum of our various configured timeouts
        update_interval(disconnected_timeout);
        update_interval(failed_timeout);
        if interval == ZERO_DURATION {
            DEFAULT_CHECK_INTERVAL
        } else {
            interval
        }
    }

    /// Returns the selected pair (local_candidate, remote_candidate) or none
    pub fn get_selected_candidate_pair(&self) -> Option<(&Candidate, &Candidate)> {
        if let Some(pair_index) = self.get_selected_pair() {
            let candidate_pair = &self.candidate_pairs[pair_index];
            Some((
                &self.local_candidates[candidate_pair.local_index],
                &self.remote_candidates[candidate_pair.remote_index],
            ))
        } else {
            None
        }
    }

    /// The highest-priority pair that is still usable, whether or not it has been nominated.
    pub fn get_best_available_candidate_pair(&self) -> Option<(&Candidate, &Candidate)> {
        if let Some(pair_index) = self.get_best_available_pair() {
            let candidate_pair = &self.candidate_pairs[pair_index];
            Some((
                &self.local_candidates[candidate_pair.local_index],
                &self.remote_candidates[candidate_pair.remote_index],
            ))
        } else {
            None
        }
    }

    /// Tells the agent whether the remote agent is an ICE-lite implementation (`a=ice-lite`).
    ///
    /// A lite agent learns where its peer is only from nominations. So a controlling agent with a
    /// lite remote repeats the nomination of its selected pair: every check it sends on that pair,
    /// keepalives included, carries USE-CANDIDATE. If the controlling agent's address changes
    /// after the selection (a NAT rebinding, a new network), its next check then moves the lite
    /// agent to the new address. This nominates no other pair, which RFC 8445 Section 8.1.1
    /// forbids; it is the same pair, nominated again.
    ///
    /// Call it before [`Agent::start_connectivity_checks`]. It defaults to `false`, and it has no
    /// effect on a controlled agent.
    pub fn set_remote_lite(&mut self, remote_lite: bool) {
        self.remote_lite = remote_lite;
    }

    /// Whether the agent was told its remote is an ICE-lite implementation.
    pub fn remote_lite(&self) -> bool {
        self.remote_lite
    }

    /// start connectivity checks
    pub fn start_connectivity_checks(
        &mut self,
        now: Instant,
        role: Role,
        remote_ufrag: String,
        remote_pwd: String,
    ) -> Result<()> {
        debug!(
            "Started agent: role: {:?}, remoteUfrag: {}",
            role, remote_ufrag
        );
        self.set_remote_credentials(remote_ufrag, remote_pwd)?;
        self.set_role(role);
        self.start(now);

        self.update_connection_state(now, ConnectionState::Checking);
        self.request_connectivity_check();

        Ok(())
    }

    /// Restarts the ICE Agent with the provided ufrag/pwd
    /// If no ufrag/pwd is provided the Agent will generate one itself.
    /// Stages new local credentials for an ICE restart, without disturbing the live session.
    ///
    /// This is the half of an ICE restart that an offerer needs *before* generating SDP: the offer
    /// must carry the new ufrag/pwd. It deliberately does not touch `local_credentials`,
    /// candidate pairs, or connection state, because JSEP requires `createOffer` to be free of
    /// side effects — and because inbound STUN is still being validated against the current
    /// credentials until the local description is applied.
    ///
    /// Empty `ufrag` / `pwd` are filled from the crypto provider's RNG. Call
    /// [`Agent::apply_restart`] to install them.
    pub fn generate_restart_credentials(
        &mut self,
        mut ufrag: String,
        mut pwd: String,
    ) -> Result<()> {
        if ufrag.is_empty() {
            ufrag = generate_ufrag_with_random(self.crypto_provider.random())?;
        }
        if pwd.is_empty() {
            pwd = generate_pwd_with_random(self.crypto_provider.random())?;
        }

        if ufrag.len() * 8 < 24 {
            return Err(Error::ErrLocalUfragInsufficientBits);
        }
        if pwd.len() * 8 < 128 {
            return Err(Error::ErrLocalPwdInsufficientBits);
        }

        self.ufrag_pwd.pending_local_credentials = Some(Credentials { ufrag, pwd });

        Ok(())
    }

    /// Whether [`Agent::generate_restart_credentials`] has staged a restart that is not yet applied.
    pub fn has_pending_restart(&self) -> bool {
        self.ufrag_pwd.pending_local_credentials.is_some()
    }

    /// Applies a staged ICE restart, tearing down the old session and starting a new one at `now`.
    ///
    /// Installs the credentials staged by [`Agent::generate_restart_credentials`], if any, then
    /// discards the remote credentials, pending binding requests, candidate pairs and selected
    /// pair, and restarts the agent's timers. With nothing staged, the current credentials are
    /// kept and only the session is restarted.
    pub fn apply_restart(&mut self, now: Instant, keep_local_candidates: bool) -> Result<()> {
        if let Some(credentials) = self.ufrag_pwd.pending_local_credentials.take() {
            self.ufrag_pwd.local_credentials = credentials;
        }
        self.ufrag_pwd.remote_credentials = None;

        self.pending_binding_requests = vec![];
        self.sped_restart();

        self.candidate_pairs = vec![];

        self.set_selected_pair(now, None);
        self.delete_all_candidates(keep_local_candidates);
        self.start(now);

        // Restart is used by NewAgent. Accept/Connect should be used to move to checking
        // for new Agents
        if self.connection_state != ConnectionState::New {
            self.update_connection_state(now, ConnectionState::Checking);
        }

        Ok(())
    }

    /// Generates and immediately applies an ICE restart.
    ///
    /// Equivalent to [`Agent::generate_restart_credentials`] followed by
    /// [`Agent::apply_restart`]. A JSEP-conformant offerer wants the two halves separately —
    /// credentials at `createOffer`, application at `setLocalDescription` — but this remains the
    /// right call for anything that restarts in one step.
    pub fn restart(
        &mut self,
        now: Instant,
        ufrag: String,
        pwd: String,
        keep_local_candidates: bool,
    ) -> Result<()> {
        self.generate_restart_credentials(ufrag, pwd)?;
        self.apply_restart(now, keep_local_candidates)
    }

    /// Returns the local candidates.
    pub fn get_local_candidates(&self) -> &[Candidate] {
        &self.local_candidates
    }

    /// The remote candidates this agent has been given, in the order they were added.
    pub fn get_remote_candidates(&self) -> &[Candidate] {
        &self.remote_candidates
    }

    fn contact(&mut self, now: Instant) {
        // Consume any pending deferred-check request now that we are running one.
        // Reset before the early returns below so a failed/settled agent does not
        // keep asking `poll_timeout` for an immediate wake-up.
        self.force_candidate_contact = false;

        if self.connection_state == ConnectionState::Failed {
            // The connection is currently failed so don't send any checks
            // In the future it may be restarted though
            self.last_connection_state = self.connection_state;
            return;
        }
        if self.connection_state == ConnectionState::Checking {
            // We have just entered checking for the first time so update our checking timer
            if self.last_connection_state != self.connection_state {
                self.checking_duration = now;
            }

            // We have been in checking longer then Disconnect+Failed timeout, set the connection to Failed
            if self.failed_timeout != ZERO_DURATION
                && now
                    .checked_duration_since(self.checking_duration)
                    .unwrap_or_else(|| Duration::from_secs(0))
                    > self.disconnected_timeout + self.failed_timeout
            {
                self.update_connection_state(now, ConnectionState::Failed);
                self.last_connection_state = self.connection_state;
                return;
            }
        }

        self.contact_candidates(now);

        self.last_connection_state = self.connection_state;
        self.last_checking_time = now;
    }

    pub(crate) fn update_connection_state(&mut self, now: Instant, new_state: ConnectionState) {
        if self.connection_state != new_state {
            // Connection has gone to failed, release all gathered candidates
            if new_state == ConnectionState::Failed {
                self.set_selected_pair(now, None);
                self.delete_all_candidates(false);
            }

            info!(
                "[{}]: Setting new connection state: {}",
                self.get_name(),
                new_state
            );
            self.connection_state = new_state;
            self.event_outs.push_back(TaggedEvent {
                now,
                event: Event::ConnectionStateChange(new_state),
            });
        }
    }

    /// Applies an accepted nomination of `pair_index` on a full controlled agent.
    ///
    /// https://tools.ietf.org/html/rfc8445#section-8.1.1: a controlling agent should nominate
    /// once, but if it nominates several pairs and the controlled agent accepts them, the agents
    /// MUST use the one with the highest priority. So a later nomination moves the selection only
    /// to a strictly better pair; a worse or equal one is answered but ignored, whatever the
    /// arrival order. While the selected pair is silent any nomination moves it, as the address of
    /// the peer has probably changed.
    pub(crate) fn select_nominated_pair(&mut self, now: Instant, pair_index: usize) {
        let pair = &mut self.candidate_pairs[pair_index];
        pair.nomination_pending = false;
        pair.nominated = true;
        if self.get_selected_pair() == Some(pair_index) {
            // A renewed nomination confirms connectivity without changing the selected pair.
            if self.connection_state == ConnectionState::Disconnected {
                self.update_connection_state(now, ConnectionState::Connected);
            }
            return;
        }
        let should_select = self.get_selected_pair().is_none_or(|selected| {
            // The selected pair may have recovered since the last timeout updated the state.
            self.candidate_pairs[pair_index].priority() > self.candidate_pairs[selected].priority()
                || (self.connection_state == ConnectionState::Disconnected
                    && self.pair_silence(now, selected) > self.disconnected_timeout)
        });
        if should_select {
            self.set_selected_pair(now, Some(pair_index));
        }
    }

    pub(crate) fn set_selected_pair(&mut self, now: Instant, selected_pair: Option<usize>) {
        if let Some(pair_index) = selected_pair {
            trace!(
                "[{}]: Set selected candidate pair: {:?}",
                self.get_name(),
                self.candidate_pairs[pair_index]
            );

            self.candidate_pairs[pair_index].nominated = true;
            self.selected_pair = Some(pair_index);

            // Notify when the selected pair changes, before the state: W3C webrtc-pc fires
            // `selectedcandidatepairchange` ahead of the state changes that come with it.
            let candidate_pair = &self.candidate_pairs[pair_index];
            self.event_outs.push_back(TaggedEvent {
                now,
                event: Event::SelectedCandidatePairChange(
                    Box::new(self.local_candidates[candidate_pair.local_index].clone()),
                    Box::new(self.remote_candidates[candidate_pair.remote_index].clone()),
                ),
            });
            self.update_connection_state(now, ConnectionState::Connected);
            self.sped_pair_selected(now);
        } else {
            self.selected_pair = None;
        }
    }

    pub(crate) fn ping_all_candidates(&mut self, now: Instant) {
        if self.candidate_pairs.is_empty() {
            warn!(
                "[{}]: pingAllCandidates called with no candidate pairs. Connection is not possible yet.",
                self.get_name(),
            );
        }
        self.ping_candidates(now, |_| true);
    }

    /// Checks the pairs that the peer has nominated and that are not valid yet. Its nomination was
    /// answered, so it does not come again if a check of this agent is lost.
    pub(crate) fn ping_nominated_candidates(&mut self, now: Instant) {
        self.ping_candidates(now, |p| p.nomination_pending);
    }

    /// Checks the pairs that `filter` accepts, or marks them as failed after too many checks.
    fn ping_candidates(&mut self, now: Instant, filter: impl Fn(&CandidatePair) -> bool) {
        let mut pairs: Vec<(usize, usize)> = vec![];

        let name = self.get_name().to_string();
        for p in self.candidate_pairs.iter_mut().filter(|p| filter(p)) {
            if p.state == CandidatePairState::Waiting {
                p.state = CandidatePairState::InProgress;
            } else if p.state != CandidatePairState::InProgress {
                continue;
            }

            if p.binding_request_count > self.max_binding_requests {
                trace!(
                    "[{}]: max requests reached for pair {} (local_addr {} <-> remote_addr {}), marking it as failed",
                    name,
                    *p,
                    self.local_candidates[p.local_index].addr(),
                    self.remote_candidates[p.remote_index].addr()
                );
                p.state = CandidatePairState::Failed;
                // RFC 8445 Section 7.3.1.5: a nomination needs a check that succeeds. A check that
                // is still under way knows that it is for one.
                p.nomination_pending = false;
            } else {
                p.binding_request_count += 1;
                let local = p.local_index;
                let remote = p.remote_index;
                pairs.push((local, remote));
            }
        }

        if !pairs.is_empty() {
            trace!(
                "[{}]: pinging all {} candidates",
                self.get_name(),
                pairs.len()
            );
        }

        for (local, remote) in pairs {
            self.ping_candidate(now, local, remote);
        }
    }

    // RFC 8445 §6.1.2.4: a reflexive address is advertised, but checks
    // originate from its base. Never combine distinct interfaces or TURN paths.
    fn local_check_base(&self, index: usize) -> usize {
        let local = &self.local_candidates[index];
        if !matches!(
            local.candidate_type(),
            CandidateType::ServerReflexive | CandidateType::PeerReflexive
        ) {
            return index;
        }
        let base = local.base_addr();
        let mut best = index;
        for (i, candidate) in self.local_candidates.iter().enumerate() {
            if candidate.network_type() != local.network_type()
                || candidate.component() != local.component()
                || candidate.tcp_type() != local.tcp_type()
                || candidate.base_addr() != base
            {
                continue;
            }
            match candidate.candidate_type() {
                CandidateType::Host => return i,
                CandidateType::ServerReflexive | CandidateType::PeerReflexive => {
                    // With no host candidate, keep one representative per base.
                    best = best.min(i);
                }
                _ => {}
            }
        }
        best
    }

    pub(crate) fn add_pair(&mut self, local_index: usize, remote_index: usize) {
        if self.local_check_base(local_index) != local_index {
            return;
        }
        let p = CandidatePair::new(
            local_index,
            remote_index,
            self.local_candidates[local_index].priority(),
            self.remote_candidates[remote_index].priority(),
            self.is_controlling,
        );
        self.candidate_pairs.push(p);
    }

    pub(crate) fn find_pair(&self, local_index: usize, remote_index: usize) -> Option<usize> {
        let local_index = self.local_check_base(local_index);
        for (index, p) in self.candidate_pairs.iter().enumerate() {
            if p.local_index == local_index && p.remote_index == remote_index {
                return Some(index);
            }
        }
        None
    }

    /// Only authenticated STUN traffic from the remote candidate establishes liveness.
    fn pair_silence(&self, now: Instant, pair_index: usize) -> Duration {
        let remote_index = self.candidate_pairs[pair_index].remote_index;
        let last_authenticated = self.remote_candidates[remote_index]
            .last_authenticated
            .unwrap_or(self.start_time);
        now.saturating_duration_since(last_authenticated)
    }

    /// Checks if the selected pair is (still) valid.
    /// Note: the caller should hold the agent lock.
    /// Re-evaluates the selected pair's liveness as of `now`.
    ///
    /// `now` comes from the caller so that this decision and the keepalive decision below are
    /// made against the same instant as the `contact(now)` that reached them.
    pub(crate) fn validate_selected_pair(&mut self, now: Instant) -> bool {
        let (valid, disconnected_time) = {
            self.selected_pair.as_ref().map_or_else(
                || (false, Duration::from_secs(0)),
                |&pair_index| (true, self.pair_silence(now, pair_index)),
            )
        };

        if valid {
            // Only allow transitions to fail if a.failedTimeout is non-zero
            let mut total_time_to_failure = self.failed_timeout;
            if total_time_to_failure != Duration::from_secs(0) {
                total_time_to_failure += self.disconnected_timeout;
            }

            if total_time_to_failure != Duration::from_secs(0)
                && disconnected_time > total_time_to_failure
            {
                self.update_connection_state(now, ConnectionState::Failed);
            } else if self.disconnected_timeout != Duration::from_secs(0)
                && disconnected_time > self.disconnected_timeout
            {
                self.update_connection_state(now, ConnectionState::Disconnected);
            } else {
                self.update_connection_state(now, ConnectionState::Connected);
            }
        }

        valid
    }

    /// Sends STUN Binding Requests to the selected pair at `keepalive_interval` to
    /// maintain consent freshness (RFC 7675).
    pub(crate) fn check_keepalive(&mut self, now: Instant) {
        let (local_index, remote_index, pair_index) = {
            self.selected_pair
                .as_ref()
                .map_or((None, None, None), |&pair_index| {
                    let p = &self.candidate_pairs[pair_index];
                    (Some(p.local_index), Some(p.remote_index), Some(pair_index))
                })
        };

        if let (Some(local_index), Some(remote_index), Some(pair_index)) =
            (local_index, remote_index, pair_index)
            && self.keepalive_interval != Duration::from_secs(0)
            && now.saturating_duration_since(self.last_consent_sent) >= self.keepalive_interval
        {
            self.last_consent_sent = now;
            self.candidate_pairs[pair_index].on_consent_request_sent();
            self.ping_candidate(now, local_index, remote_index);
        }
    }

    fn request_connectivity_check(&mut self) {
        // Defer the connectivity check to `handle_timeout` instead of running it
        // inline. Running `contact()` here is re-entrant: it can advance the state
        // to `Failed`, which calls `delete_all_candidates()` and wipes the candidate
        // and pair vectors while a caller still holds indices into them (for example
        // `handle_inbound` while adding a peer-reflexive candidate). See issue #88.
        self.force_candidate_contact = true;
    }

    /// Remove all candidates.
    /// This closes any listening sockets and removes both the local and remote candidate lists.
    ///
    /// This is used for restarts, failures and on close.
    pub(crate) fn delete_all_candidates(&mut self, keep_local_candidates: bool) {
        if !keep_local_candidates {
            self.local_candidates.clear();
        }
        self.remote_candidates.clear();

        // Candidates still being resolved belong to the session that is ending too.
        for (query_id, _) in self.mdns_queries.drain() {
            if let Some(mdns_conn) = &mut self.mdns {
                mdns_conn.cancel_query(query_id);
            }
        }

        // Candidate pairs reference candidates by index, so once the candidates are
        // removed every pair - and the `selected_pair`/`nominated_pair` indices into
        // the pair list - is dangling and must be dropped to avoid out-of-bounds
        // access. `remote_candidates` is always cleared here, so no pair can remain
        // valid even when the local candidates are kept. See issue #88.
        self.candidate_pairs.clear();
        self.selected_pair = None;
        self.nominated_pair = None;
    }

    pub(crate) fn find_remote_candidate(&self, addr: SocketAddr) -> Option<usize> {
        for (index, c) in self.remote_candidates.iter().enumerate() {
            if c.addr() == addr {
                return Some(index);
            }
        }
        None
    }

    pub(crate) fn find_local_candidate(
        &self,
        addr: SocketAddr,
        transport_protocol: TransportProtocol,
    ) -> Option<usize> {
        for (index, c) in self.local_candidates.iter().enumerate() {
            if c.network_type().to_protocol() != transport_protocol {
                continue;
            }

            // For TCP active candidates, match by IP only (ignore port).
            // TCP active candidates use port 9 as placeholder in signaling,
            // but the actual connection uses an ephemeral port.
            if c.tcp_type() == TcpType::Active && transport_protocol == TransportProtocol::TCP {
                if c.addr().ip() == addr.ip() {
                    return Some(index);
                }
            } else if c.addr() == addr {
                return Some(self.local_check_base(index));
            } else if let Some(related_address) = &c.related_address
                && related_address.address == addr.ip().to_string()
                && related_address.port == addr.port()
            {
                return Some(self.local_check_base(index));
            }
        }
        None
    }

    pub(crate) fn send_binding_request(
        &mut self,
        now: Instant,
        m: &Message,
        local_index: usize,
        remote_index: usize,
    ) {
        trace!(
            "[{}]: ping STUN from {} to {}",
            self.get_name(),
            self.local_candidates[local_index],
            self.remote_candidates[remote_index],
        );

        self.invalidate_pending_binding_requests(now);

        let pair_index = self.find_pair(local_index, remote_index);
        self.pending_binding_requests.push(BindingRequest {
            timestamp: now,
            wire_len: m.raw.len(),
            transaction_id: m.transaction_id,
            destination: self.remote_candidates[remote_index].addr(),
            is_use_candidate: m.contains(ATTR_USE_CANDIDATE),
            for_nomination: pair_index.is_some_and(|i| self.candidate_pairs[i].nomination_pending),
        });

        // Track request sent on the candidate pair
        if let Some(pair_index) = pair_index {
            self.candidate_pairs[pair_index].on_request_sent();
        }

        self.send_stun(now, m, local_index, remote_index);
    }

    pub(crate) fn send_binding_success(
        &mut self,
        now: Instant,
        m: &Message,
        local_index: usize,
        remote_index: usize,
    ) {
        if self.early_checks.resuming {
            return;
        }
        match self.sped_response_timing(now, m, local_index, remote_index) {
            ResponseTiming::Now => self.build_binding_success(now, m, local_index, remote_index),
            ResponseTiming::Held => {}
        }
    }

    /// Builds and queues the success response to the Binding request `m`.
    pub(crate) fn build_binding_success(
        &mut self,
        now: Instant,
        m: &Message,
        local_index: usize,
        remote_index: usize,
    ) {
        let addr = self.remote_candidates[remote_index].addr();
        let (ip, port) = (addr.ip(), addr.port());
        let local_pwd = self.ufrag_pwd.local_credentials.pwd.clone();

        let (out, result) = {
            let mut out = Message::new();
            let result = out.build(&[
                Box::new(m.clone()),
                Box::new(BINDING_SUCCESS),
                Box::new(XorMappedAddress::default().with_ip(ip).with_port(port)),
                Box::new(
                    self.sped
                        .next_attributes(now, &self.pending_binding_requests),
                ),
                Box::new(MessageIntegrity::new_short_term_integrity_with_provider(
                    local_pwd,
                    self.crypto_provider.crypto(),
                )),
                Box::new(FINGERPRINT),
            ]);
            (out, result)
        };

        if let Err(err) = result {
            warn!(
                "[{}]: Failed to handle inbound ICE from: {} to: {} error: {}",
                self.get_name(),
                self.local_candidates[local_index],
                self.remote_candidates[remote_index],
                err
            );
        } else {
            // Track response sent on the candidate pair
            if let Some(pair_index) = self.find_pair(local_index, remote_index) {
                self.candidate_pairs[pair_index].on_response_sent();
            }
            self.send_stun(now, &out, local_index, remote_index);
        }
    }

    /// Sends a 487 (Role Conflict) error response.
    /// RFC 8445 Section 7.3.1.1
    pub(crate) fn send_role_conflict_error(
        &mut self,
        now: Instant,
        m: &Message,
        local_index: usize,
        remote_index: usize,
    ) {
        use stun::error_code::*;

        let local_pwd = self.ufrag_pwd.local_credentials.pwd.clone();

        let (out, result) = {
            let mut out = Message::new();
            let result = out.build(&[
                Box::new(m.clone()),
                Box::new(stun::message::BINDING_ERROR),
                Box::new(CODE_ROLE_CONFLICT),
                Box::new(MessageIntegrity::new_short_term_integrity_with_provider(
                    local_pwd,
                    self.crypto_provider.crypto(),
                )),
                Box::new(FINGERPRINT),
            ]);
            (out, result)
        };

        if let Err(err) = result {
            warn!(
                "[{}]: Failed to send role conflict error from: {} to: {} error: {}",
                self.get_name(),
                self.local_candidates[local_index],
                self.remote_candidates[remote_index],
                err
            );
        } else {
            debug!(
                "[{}]: Sent 487 Role Conflict error from {} to {}",
                self.get_name(),
                self.local_candidates[local_index],
                self.remote_candidates[remote_index]
            );
            self.send_stun(now, &out, local_index, remote_index);
        }
    }

    /// Switches the ICE agent role and recomputes all candidate pair priorities.
    /// RFC 8445 Section 7.3.1.1
    pub(crate) fn switch_role(&mut self, now: Instant) {
        self.is_controlling = !self.is_controlling;

        // Recompute priorities for all candidate pairs
        // The priority calculation depends on ice_role_controlling
        for pair in &mut self.candidate_pairs {
            pair.ice_role_controlling = self.is_controlling;
            pair.nomination_pending = false;
        }
        for request in &mut self.pending_binding_requests {
            request.for_nomination = false;
        }

        // Clear nominated pair when switching roles
        self.nominated_pair = None;

        info!(
            "[{}]: Role switched, recomputed {} candidate pair priorities",
            self.get_name(),
            self.candidate_pairs.len()
        );

        self.event_outs.push_back(TaggedEvent {
            now,
            event: Event::RoleChange(self.role()),
        });
    }

    /// Removes pending binding requests that are over `maxBindingRequestTimeout` old Let HTO be the
    /// transaction timeout, which SHOULD be 2*RTT if RTT is known or 500 ms otherwise.
    ///
    /// reference: (IETF ref-8445)[https://tools.ietf.org/html/rfc8445#appendix-B.1].
    pub(crate) fn invalidate_pending_binding_requests(&mut self, filter_time: Instant) {
        let pending_binding_requests = &mut self.pending_binding_requests;
        let initial_size = pending_binding_requests.len();

        let mut temp = vec![];
        for binding_request in pending_binding_requests.drain(..) {
            if filter_time
                .checked_duration_since(binding_request.timestamp)
                .map(|duration| duration < MAX_BINDING_REQUEST_TIMEOUT)
                .unwrap_or(true)
            {
                temp.push(binding_request);
            }
        }

        *pending_binding_requests = temp;
        let bind_requests_remaining = pending_binding_requests.len();
        let bind_requests_removed = initial_size - bind_requests_remaining;
        if bind_requests_removed > 0 {
            trace!(
                "[{}]: Discarded {} binding requests because they expired, still {} remaining",
                self.get_name(),
                bind_requests_removed,
                bind_requests_remaining,
            );
        }
    }

    /// Assert that the passed `TransactionID` is in our `pendingBindingRequests` and returns the
    /// destination, If the bindingRequest was valid remove it from our pending cache.
    pub(crate) fn handle_inbound_binding_success(
        &mut self,
        now: Instant,
        id: TransactionId,
    ) -> Option<BindingRequest> {
        self.invalidate_pending_binding_requests(now);

        let pending_binding_requests = &mut self.pending_binding_requests;
        for i in 0..pending_binding_requests.len() {
            if pending_binding_requests[i].transaction_id == id {
                let valid_binding_request = pending_binding_requests.remove(i);
                return Some(valid_binding_request);
            }
        }
        None
    }

    /// RFC 8445 Section 7.3.1.1 - Detecting and Repairing Role Conflicts.
    ///
    /// `m` is a Binding request that has passed the username and MESSAGE-INTEGRITY checks: a
    /// conflict changes our role and drops the nomination, so nobody else may declare one.
    fn handle_role_conflict(
        &mut self,
        now: Instant,
        m: &Message,
        local_index: usize,
        remote_addr: SocketAddr,
    ) -> Result<()> {
        if self.is_controlling {
            if m.contains(ATTR_ICE_CONTROLLING) {
                // Both agents are controlling - role conflict detected
                let mut remote_controlling = crate::attributes::control::AttrControlling::default();
                if let Err(err) = remote_controlling.get_from(m) {
                    warn!(
                        "[{}]: Failed to get remote ICE-CONTROLLING attribute: {}",
                        self.get_name(),
                        err
                    );
                    return Err(err);
                }

                debug!(
                    "[{}]: Role conflict detected (both controlling), local tiebreaker: {}, remote tiebreaker: {}",
                    self.get_name(),
                    self.tie_breaker,
                    remote_controlling.0
                );

                // Send 487 Role Conflict error
                if let Some(remote_index) = self.find_remote_candidate(remote_addr) {
                    self.send_role_conflict_error(now, m, local_index, remote_index);
                }

                // Compare tiebreakers - if ours is smaller, we switch to controlled
                if self.tie_breaker < remote_controlling.0 {
                    info!(
                        "[{}]: Switching from controlling to controlled due to role conflict (smaller tiebreaker)",
                        self.get_name()
                    );
                    self.switch_role(now);
                }
                // Continue processing the message after handling role conflict
            } else if m.contains(ATTR_USE_CANDIDATE) {
                // USE-CANDIDATE only has meaning on the controlled side (RFC 8445 7.3.1.5), and
                // role conflicts are decided by ICE-CONTROLLING/ICE-CONTROLLED alone. Like
                // libwebrtc, ignore it and answer the check.
                debug!(
                    "[{}]: USE-CANDIDATE without ICE-CONTROLLING while controlling; ignoring USE-CANDIDATE and answering the check",
                    self.get_name(),
                );
            }
        } else if m.contains(ATTR_ICE_CONTROLLED) {
            // Both agents are controlled - role conflict detected
            let mut remote_controlled = crate::attributes::control::AttrControlled::default();
            if let Err(err) = remote_controlled.get_from(m) {
                warn!(
                    "[{}]: Failed to get remote ICE-CONTROLLED attribute: {}",
                    self.get_name(),
                    err
                );
                return Err(err);
            }

            debug!(
                "[{}]: Role conflict detected (both controlled), local tiebreaker: {}, remote tiebreaker: {}",
                self.get_name(),
                self.tie_breaker,
                remote_controlled.0
            );

            // Send 487 Role Conflict error
            if let Some(remote_index) = self.find_remote_candidate(remote_addr) {
                self.send_role_conflict_error(now, m, local_index, remote_index);
            }

            // Compare tiebreakers - if ours is larger, we switch to controlling
            if self.tie_breaker > remote_controlled.0 {
                info!(
                    "[{}]: Switching from controlled to controlling due to role conflict (larger tiebreaker)",
                    self.get_name()
                );
                self.switch_role(now);
            }
            // Continue processing the message after handling role conflict
        }

        Ok(())
    }

    /// Processes STUN traffic from a remote candidate.
    pub(crate) fn handle_inbound(
        &mut self,
        now: Instant,
        m: &mut Message,
        local_index: usize,
        remote_addr: SocketAddr,
    ) -> Result<()> {
        if m.typ.method != METHOD_BINDING
            || !(m.typ.class == CLASS_SUCCESS_RESPONSE
                || m.typ.class == CLASS_REQUEST
                || m.typ.class == CLASS_INDICATION)
        {
            trace!(
                "[{}]: unhandled STUN from {} to {} class({}) method({})",
                self.get_name(),
                remote_addr,
                self.local_candidates[local_index],
                m.typ.class,
                m.typ.method
            );
            return Err(Error::ErrUnhandledStunpacket);
        }

        if m.typ.class == CLASS_REQUEST
            && self.ufrag_pwd.remote_credentials.is_none()
            && self.early_checks.pending.is_some()
        {
            return self.answer_early_check(now, m, local_index, remote_addr);
        }
        let Some(remote_credentials) = &self.ufrag_pwd.remote_credentials else {
            debug!(
                "[{}]: ufrag_pwd.remote_credentials.is_none",
                self.get_name(),
            );
            return Err(Error::ErrPasswordEmpty);
        };

        let mut remote_candidate_index = self.find_remote_candidate(remote_addr);
        let mut authenticated = false;
        if m.typ.class == CLASS_SUCCESS_RESPONSE {
            if let Err(err) = assert_inbound_message_integrity(
                m,
                remote_credentials.pwd.as_bytes(),
                self.crypto_provider.crypto(),
            ) {
                warn!(
                    "[{}]: discard message from ({}), {}",
                    self.get_name(),
                    remote_addr,
                    err
                );
                return Err(err);
            }

            if let Some(remote_index) = &remote_candidate_index {
                // Signed is not enough for a response: it must also answer a request of ours, or
                // an old one could be replayed.
                authenticated =
                    self.handle_success_response(now, m, local_index, *remote_index, remote_addr);
            } else {
                warn!(
                    "[{}]: discard success message from ({}), no such remote",
                    self.get_name(),
                    remote_addr
                );
                return Err(Error::ErrUnhandledStunpacket);
            }
        } else if m.typ.class == CLASS_REQUEST {
            {
                let username = self.ufrag_pwd.local_credentials.ufrag.clone()
                    + ":"
                    + remote_credentials.ufrag.as_str();
                if let Err(err) = assert_inbound_username(m, &username) {
                    warn!(
                        "[{}]: discard message from ({}), {}",
                        self.get_name(),
                        remote_addr,
                        err
                    );
                    return Err(err);
                } else if let Err(err) = assert_inbound_message_integrity(
                    m,
                    self.ufrag_pwd.local_credentials.pwd.as_bytes(),
                    self.crypto_provider.crypto(),
                ) {
                    warn!(
                        "[{}]: discard message from ({}), {}",
                        self.get_name(),
                        remote_addr,
                        err
                    );
                    return Err(err);
                }
            }

            self.handle_role_conflict(now, m, local_index, remote_addr)?;

            if remote_candidate_index.is_none() {
                // Use the local candidate's network type for the peer-reflexive candidate
                let network_type = self.local_candidates[local_index].network_type();
                let (ip, port) = (remote_addr.ip(), remote_addr.port());
                // RFC 8445 Section 7.3.1.3: the peer says which priority the candidate has. Only
                // then both agents agree on which pair is the best one.
                let mut priority = PriorityAttr::default();
                if let Err(err) = priority.get_from(m) {
                    debug!("[{}]: check without priority: {}", self.get_name(), err);
                }

                let prflx_candidate_config = CandidatePeerReflexiveConfig {
                    base_config: CandidateConfig {
                        network: network_type.to_string(),
                        address: ip.to_string(),
                        port,
                        component: self.local_candidates[local_index].component(),
                        priority: priority.0,
                        ..CandidateConfig::default()
                    },
                    rel_addr: "".to_owned(),
                    rel_port: 0,
                };

                match prflx_candidate_config.new_candidate_peer_reflexive() {
                    Ok(prflx_candidate) => {
                        if let Ok(added) = self.add_remote_candidate(prflx_candidate)
                            && added
                        {
                            // Look the candidate up by address rather than assuming it
                            // is the last element: `add_remote_candidate` may not have
                            // appended it (e.g. a duplicate), and this stays correct if
                            // the vector is ever mutated underneath us. See issue #88.
                            remote_candidate_index = self.find_remote_candidate(remote_addr);
                        }
                    }
                    Err(err) => {
                        error!(
                            "[{}]: Failed to create new remote prflx candidate ({})",
                            self.get_name(),
                            err
                        );
                        return Err(err);
                    }
                };

                debug!(
                    "[{}]: adding a new peer-reflexive candidate: {} ",
                    self.get_name(),
                    remote_addr
                );
            }

            trace!(
                "[{}]: inbound STUN (Request) from {} to {}",
                self.get_name(),
                remote_addr,
                self.local_candidates[local_index]
            );

            if let Some(remote_index) = &remote_candidate_index {
                // An early check was already answered. Its lack of SPED attributes
                // cannot decide InBand fallback (draft -01 §3.3.2.2).
                if !self.early_checks.resuming
                    || m.contains(ATTR_DTLS_IN_STUN)
                    || m.contains(ATTR_DTLS_IN_STUN_ACK)
                {
                    self.receive_sped(now, m);
                }
                self.handle_binding_request(now, m, local_index, *remote_index);
                authenticated = true;
            }
        }

        if let Some(remote_index) = remote_candidate_index {
            let remote_candidate = &mut self.remote_candidates[remote_index];
            remote_candidate.seen(now, false);
            if authenticated {
                remote_candidate.last_authenticated = Some(now);
            }
        }

        Ok(())
    }

    // Processes non STUN traffic from a remote candidate, and returns true if it is an actual
    // remote candidate that has authenticated itself.
    pub(crate) fn validate_non_stun_traffic(
        &mut self,
        now: Instant,
        remote_addr: SocketAddr,
    ) -> bool {
        if !self.is_authenticated_remote(remote_addr) {
            return false;
        }
        if let Some(remote_index) = self.find_remote_candidate(remote_addr) {
            self.remote_candidates[remote_index].seen(now, false);
        }
        true
    }

    pub(crate) fn send_stun(
        &mut self,
        now: Instant,
        msg: &Message,
        local_index: usize,
        remote_index: usize,
    ) {
        let peer_addr = self.remote_candidates[remote_index].addr();
        self.send_to_addr(now, &msg.raw, local_index, peer_addr, WriteKind::Binding);
    }

    fn send_to_addr(
        &mut self,
        now: Instant,
        datagram: &[u8],
        local_index: usize,
        peer_addr: SocketAddr,
        kind: WriteKind,
    ) {
        // RFC 8445 §6.1.2: checks for a (server/peer-)reflexive candidate must
        // be sent from its base, the bound local socket the candidate was
        // derived from; the mapped address is not a local socket.
        let local_addr = self.local_candidates[local_index].base_addr();
        let transport_protocol = if self.local_candidates[local_index].network_type().is_tcp() {
            TransportProtocol::TCP
        } else {
            TransportProtocol::UDP
        };

        self.write_outs.push_back(QueuedWrite {
            kind,
            datagram: TaggedBytesMut::new(
                now,
                TransportContext::new(local_addr, peer_addr, transport_protocol),
                BytesMut::from(datagram),
            ),
        });

        self.local_candidates[local_index].seen(now, true);
    }

    fn handle_inbound_candidate_msg(
        &mut self,
        local_index: usize,
        msg: TaggedBytesMut,
    ) -> Result<()> {
        if is_stun_message(&msg.message) {
            let mut m = Message::default().with_raw(msg.message.to_vec());

            if let Err(err) = m.decode() {
                warn!(
                    "[{}]: Failed to handle decode ICE from {} to {}: {}",
                    self.get_name(),
                    msg.transport.local_addr,
                    msg.transport.peer_addr,
                    err
                );
                Err(err)
            } else {
                self.handle_inbound(msg.now, &mut m, local_index, msg.transport.peer_addr)
            }
        } else {
            if !self.validate_non_stun_traffic(msg.now, msg.transport.peer_addr) {
                warn!(
                    "[{}]: Discarded message, not a valid remote candidate from {}",
                    self.get_name(),
                    msg.transport.peer_addr,
                );
            } else {
                warn!(
                    "[{}]: non-STUN traffic message from a valid remote candidate from {}",
                    self.get_name(),
                    msg.transport.peer_addr
                );
            }
            Err(Error::ErrNonStunmessage)
        }
    }

    pub(crate) fn get_name(&self) -> &str {
        if self.is_controlling {
            "controlling"
        } else {
            "controlled"
        }
    }

    pub(crate) fn get_selected_pair(&self) -> Option<usize> {
        self.selected_pair
    }

    pub(crate) fn get_best_available_pair(&self) -> Option<usize> {
        let mut best_pair_index: Option<usize> = None;

        for (index, p) in self.candidate_pairs.iter().enumerate() {
            if p.state == CandidatePairState::Failed {
                continue;
            }

            if let Some(pair_index) = &mut best_pair_index {
                let b = &self.candidate_pairs[*pair_index];
                if b.priority() < p.priority() {
                    *pair_index = index;
                }
            } else {
                best_pair_index = Some(index);
            }
        }

        best_pair_index
    }

    pub(crate) fn get_best_valid_candidate_pair(&self) -> Option<usize> {
        let mut best_pair_index: Option<usize> = None;

        for (index, p) in self.candidate_pairs.iter().enumerate() {
            if p.state != CandidatePairState::Succeeded {
                continue;
            }

            if let Some(pair_index) = &mut best_pair_index {
                let b = &self.candidate_pairs[*pair_index];
                if b.priority() < p.priority() {
                    *pair_index = index;
                }
            } else {
                best_pair_index = Some(index);
            }
        }

        best_pair_index
    }
}
