//! Downstream crates can still construct the original public struct exhaustively.
use rtc_ice::AgentConfig;

#[test]
fn original_agent_config_literal_compiles() {
    let _ = AgentConfig::default();
}
