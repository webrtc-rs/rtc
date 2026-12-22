//! Downstream crates can still construct the original public struct exhaustively.
use rtc_ice::AgentConfig;

#[test]
fn original_agent_config_literal_compiles() {
    let _ = AgentConfig {
        urls: Default::default(),
        local_ufrag: Default::default(),
        local_pwd: Default::default(),
        multicast_dns_query_timeout: Default::default(),
        multicast_dns_mode: Default::default(),
        multicast_dns_local_name: Default::default(),
        multicast_dns_local_ip: Default::default(),
        disconnected_timeout: Default::default(),
        failed_timeout: Default::default(),
        keepalive_interval: Default::default(),
        candidate_types: Default::default(),
        network_types: Default::default(),
        check_interval: Default::default(),
        max_binding_requests: Default::default(),
        is_controlling: Default::default(),
        lite: Default::default(),
        host_acceptance_min_wait: Default::default(),
        srflx_acceptance_min_wait: Default::default(),
        prflx_acceptance_min_wait: Default::default(),
        relay_acceptance_min_wait: Default::default(),
        insecure_skip_verify: Default::default(),
    };
}
