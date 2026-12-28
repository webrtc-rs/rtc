use std::net::IpAddr;
use std::time::Duration;

use super::*;
use crate::mdns::*;
use crate::network_type::NetworkType;
use crate::url::*;

/// The interval at which the agent performs candidate checks in the connecting phase.
pub(crate) const DEFAULT_CHECK_INTERVAL: Duration = Duration::from_millis(200);

/// The interval used to keep candidates alive.
pub(crate) const DEFAULT_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(2);

/// The default time till an Agent transitions disconnected.
pub(crate) const DEFAULT_DISCONNECTED_TIMEOUT: Duration = Duration::from_secs(5);

/// The default time till an Agent transitions to failed after disconnected.
pub(crate) const DEFAULT_FAILED_TIMEOUT: Duration = Duration::from_secs(25);

/// Wait time before nominating a host candidate.
pub(crate) const DEFAULT_HOST_ACCEPTANCE_MIN_WAIT: Duration = Duration::from_secs(0);

/// Wait time before nominating a srflx candidate.
pub(crate) const DEFAULT_SRFLX_ACCEPTANCE_MIN_WAIT: Duration = Duration::from_millis(500);

/// Wait time before nominating a prflx candidate.
pub(crate) const DEFAULT_PRFLX_ACCEPTANCE_MIN_WAIT: Duration = Duration::from_millis(1000);

/// Wait time before nominating a relay candidate.
pub(crate) const DEFAULT_RELAY_ACCEPTANCE_MIN_WAIT: Duration = Duration::from_millis(2000);

/// Max binding request before considering a pair failed.
pub(crate) const DEFAULT_MAX_BINDING_REQUESTS: u16 = 7;

/// The number of bytes that can be buffered before we start to error.
pub(crate) const MAX_BUFFER_SIZE: usize = 1000 * 1000; // 1MB

/// Wait time before binding requests can be deleted.
pub(crate) const MAX_BINDING_REQUEST_TIMEOUT: Duration = Duration::from_millis(4000);

pub(crate) fn default_candidate_types() -> Vec<CandidateType> {
    vec![
        CandidateType::Host,
        CandidateType::ServerReflexive,
        CandidateType::Relay,
    ]
}

/// Collects the arguments to `ice::Agent` construction into a single structure, for
/// future-proofness of the interface.
#[derive(Default)]
#[non_exhaustive]
pub struct AgentConfig {
    /// The STUN and TURN servers to gather reflexive and relay candidates from.
    pub urls: Vec<Url>,

    /// It is used to perform connectivity checks. The values MUST be unguessable, with at least
    /// 128 bits of random number generator output used to generate the password, and at least 24
    /// bits of output to generate the username fragment.
    pub local_ufrag: String,
    /// It is used to perform connectivity checks. The values MUST be unguessable, with at least
    /// 128 bits of random number generator output used to generate the password, and at least 24
    /// bits of output to generate the username fragment.
    pub local_pwd: String,

    /// How long an mDNS query may take. With `None` it is repeated until it is answered.
    pub multicast_dns_query_timeout: Option<Duration>,

    /// Controls mDNS behavior for the ICE agent.
    pub multicast_dns_mode: MulticastDnsMode,

    /// Controls the local name for this agent. If none is specified a random one will be generated.
    pub multicast_dns_local_name: String,

    /// Control mDNS local IP address
    pub multicast_dns_local_ip: Option<IpAddr>,

    /// Defaults to 5 seconds when this property is nil.
    /// If the duration is 0, the ICE Agent will never go to disconnected.
    pub disconnected_timeout: Option<Duration>,

    /// Defaults to 25 seconds when this property is nil.
    /// If the duration is 0, we will never go to failed.
    pub failed_timeout: Option<Duration>,

    /// How often the agent sends ICE keepalives. It should be less than
    /// [`disconnected_timeout`](Self::disconnected_timeout). `None` is the default of 2 seconds, and
    /// with 0 the agent never sends keepalives.
    pub keepalive_interval: Option<Duration>,

    /// An optional configuration for disabling or enabling support for specific candidate types.
    pub candidate_types: Vec<CandidateType>,

    /// An optional configuration for disabling or enabling support for specific network types.
    /// If empty, all network types are supported.
    pub network_types: Vec<NetworkType>,

    /// Controls how often our internal task loop runs when in the connecting state.
    /// Only useful for testing.
    pub check_interval: Duration,

    /// The max amount of binding requests the agent will send over a candidate pair for validation
    /// or nomination, if after max_binding_requests the candidate is yet to answer a binding
    /// request or a nomination we set the pair as failed.
    pub max_binding_requests: Option<u16>,

    /// The role this agent starts with.
    pub role: Role,

    /// lite agents do not perform connectivity check and only provide host candidates.
    pub lite: bool,

    /// Specify a minimum wait time before selecting host candidates.
    pub host_acceptance_min_wait: Option<Duration>,
    /// Specify a minimum wait time before selecting srflx candidates.
    pub srflx_acceptance_min_wait: Option<Duration>,
    /// Specify a minimum wait time before selecting prflx candidates.
    pub prflx_acceptance_min_wait: Option<Duration>,
    /// Specify a minimum wait time before selecting relay candidates.
    pub relay_acceptance_min_wait: Option<Duration>,

    /// Nominate a relayed pair without waiting for [`relay_acceptance_min_wait`](Self::relay_acceptance_min_wait)
    /// once no direct pair can still come.
    ///
    /// The acceptance wait gives better pairs the time to be checked. It is spent in vain when the
    /// pair that works uses a relay and nothing better is on the way: no pair without a relayed
    /// candidate is waiting or being checked, no remote candidate is being resolved, and the peer
    /// has said that it has no more candidates (end-of-candidates, RFC 8838 Section 14, see
    /// [`Agent::set_remote_end_of_candidates`](crate::agent::Agent::set_remote_end_of_candidates)).
    ///
    /// Off by default. This works with any peer, but the controlling agent only: RFC 8445 allows
    /// one nomination per session, so a direct pair that shows up later, from a peer-reflexive
    /// candidate for instance, is not used.
    pub early_relay_nomination: bool,

    /// Controls if self-signed certificates are accepted when connecting to TURN servers via TLS or
    /// DTLS.
    pub insecure_skip_verify: bool,
}

impl AgentConfig {
    /// Sets [`urls`](Self::urls).
    pub fn with_urls(mut self, urls: Vec<Url>) -> Self {
        self.urls = urls;
        self
    }

    /// Sets [`local_ufrag`](Self::local_ufrag).
    pub fn with_local_ufrag(mut self, local_ufrag: String) -> Self {
        self.local_ufrag = local_ufrag;
        self
    }

    /// Sets [`local_pwd`](Self::local_pwd).
    pub fn with_local_pwd(mut self, local_pwd: String) -> Self {
        self.local_pwd = local_pwd;
        self
    }

    /// Sets [`multicast_dns_query_timeout`](Self::multicast_dns_query_timeout).
    pub fn with_multicast_dns_query_timeout(
        mut self,
        multicast_dns_query_timeout: Duration,
    ) -> Self {
        self.multicast_dns_query_timeout = Some(multicast_dns_query_timeout);
        self
    }

    /// Sets [`multicast_dns_mode`](Self::multicast_dns_mode).
    pub fn with_multicast_dns_mode(mut self, multicast_dns_mode: MulticastDnsMode) -> Self {
        self.multicast_dns_mode = multicast_dns_mode;
        self
    }

    /// Sets [`multicast_dns_local_name`](Self::multicast_dns_local_name).
    pub fn with_multicast_dns_local_name(mut self, multicast_dns_local_name: String) -> Self {
        self.multicast_dns_local_name = multicast_dns_local_name;
        self
    }

    /// Sets [`multicast_dns_local_ip`](Self::multicast_dns_local_ip).
    pub fn with_multicast_dns_local_ip(mut self, multicast_dns_local_ip: IpAddr) -> Self {
        self.multicast_dns_local_ip = Some(multicast_dns_local_ip);
        self
    }

    /// Sets [`disconnected_timeout`](Self::disconnected_timeout).
    pub fn with_disconnected_timeout(mut self, disconnected_timeout: Duration) -> Self {
        self.disconnected_timeout = Some(disconnected_timeout);
        self
    }

    /// Sets [`failed_timeout`](Self::failed_timeout).
    pub fn with_failed_timeout(mut self, failed_timeout: Duration) -> Self {
        self.failed_timeout = Some(failed_timeout);
        self
    }

    /// Sets [`keepalive_interval`](Self::keepalive_interval).
    pub fn with_keepalive_interval(mut self, keepalive_interval: Duration) -> Self {
        self.keepalive_interval = Some(keepalive_interval);
        self
    }

    /// Sets [`candidate_types`](Self::candidate_types).
    pub fn with_candidate_types(mut self, candidate_types: Vec<CandidateType>) -> Self {
        self.candidate_types = candidate_types;
        self
    }

    /// Sets [`network_types`](Self::network_types).
    pub fn with_network_types(mut self, network_types: Vec<NetworkType>) -> Self {
        self.network_types = network_types;
        self
    }

    /// Sets [`check_interval`](Self::check_interval).
    pub fn with_check_interval(mut self, check_interval: Duration) -> Self {
        self.check_interval = check_interval;
        self
    }

    /// Sets [`max_binding_requests`](Self::max_binding_requests).
    pub fn with_max_binding_requests(mut self, max_binding_requests: u16) -> Self {
        self.max_binding_requests = Some(max_binding_requests);
        self
    }

    /// Sets [`role`](Self::role).
    pub fn with_role(mut self, role: Role) -> Self {
        self.role = role;
        self
    }

    /// Sets [`lite`](Self::lite).
    pub fn with_lite(mut self, lite: bool) -> Self {
        self.lite = lite;
        self
    }

    /// Sets [`host_acceptance_min_wait`](Self::host_acceptance_min_wait).
    pub fn with_host_acceptance_min_wait(mut self, host_acceptance_min_wait: Duration) -> Self {
        self.host_acceptance_min_wait = Some(host_acceptance_min_wait);
        self
    }

    /// Sets [`srflx_acceptance_min_wait`](Self::srflx_acceptance_min_wait).
    pub fn with_srflx_acceptance_min_wait(mut self, srflx_acceptance_min_wait: Duration) -> Self {
        self.srflx_acceptance_min_wait = Some(srflx_acceptance_min_wait);
        self
    }

    /// Sets [`prflx_acceptance_min_wait`](Self::prflx_acceptance_min_wait).
    pub fn with_prflx_acceptance_min_wait(mut self, prflx_acceptance_min_wait: Duration) -> Self {
        self.prflx_acceptance_min_wait = Some(prflx_acceptance_min_wait);
        self
    }

    /// Sets [`relay_acceptance_min_wait`](Self::relay_acceptance_min_wait).
    pub fn with_relay_acceptance_min_wait(mut self, relay_acceptance_min_wait: Duration) -> Self {
        self.relay_acceptance_min_wait = Some(relay_acceptance_min_wait);
        self
    }

    /// Sets [`early_relay_nomination`](Self::early_relay_nomination).
    pub fn with_early_relay_nomination(mut self, early_relay_nomination: bool) -> Self {
        self.early_relay_nomination = early_relay_nomination;
        self
    }

    /// Sets [`insecure_skip_verify`](Self::insecure_skip_verify).
    pub fn with_insecure_skip_verify(mut self, insecure_skip_verify: bool) -> Self {
        self.insecure_skip_verify = insecure_skip_verify;
        self
    }
}
