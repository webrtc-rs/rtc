#[cfg(test)]
mod tls_test;
#[cfg(all(test, any(feature = "crypto-ring", feature = "crypto-aws-lc-rs")))]
#[path = "../../tests/support/tls.rs"]
mod tls_test_support;

mod config;
#[cfg(any(feature = "crypto-ring", feature = "crypto-aws-lc-rs"))]
mod provider;
mod server_name;
mod session;

pub use config::{STUN_TURN_ALPN, TurnTlsConfig, TurnTlsConfigError, TurnTlsTrust};
#[cfg(any(feature = "crypto-ring", feature = "crypto-aws-lc-rs"))]
pub use provider::default_provider;
pub use server_name::{InvalidTurnTlsServerName, TurnTlsServerName};
pub use session::{
    HandshakeProgress, TurnTlsClosed, TurnTlsHandshake, TurnTlsHandshakeFailed, TurnTlsStartError,
    TurnTlsStream,
};

/// A certificate in DER, as [`TurnTlsTrust::Roots`] takes it, and the trait that reads one from PEM. Both
/// are of the `rustls-pki-types` crate.
pub use rustls::pki_types::{CertificateDer, pem::PemObject};

/// The rustls API.
///
/// Re-exported so a caller can name the verifier and provider types this module takes without
/// adding, and version-matching, a direct `rustls` dependency. These types are not covered by the
/// semver promise of this crate: a minor release may move to a new version of rustls.
///
/// It is compiled without a crypto backend of its own, unless another crate enables one. Use
/// [`default_provider`] where rustls wants a provider.
pub use rustls;
