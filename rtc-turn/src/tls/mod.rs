#[cfg(test)]
mod tls_test;

mod config;
mod server_name;

pub use config::{TurnTlsConfig, TurnTlsConfigError, TurnTlsTrust};
pub use server_name::{InvalidTurnTlsServerName, TurnTlsServerName};

/// The rustls API.
///
/// Re-exported so a caller can name the root store and verifier types this module takes without
/// adding, and version-matching, a direct `rustls` dependency.
pub use rustls;
