use super::*;
use std::sync::Arc;

#[test]
fn a_dns_host_is_a_dns_server_name() {
    let name = TurnTlsServerName::parse("turn.example.com").unwrap();
    assert!(!name.is_ip_address());
}

#[test]
fn ip_literals_are_ip_server_names() {
    assert!(
        TurnTlsServerName::parse("192.0.2.7")
            .unwrap()
            .is_ip_address()
    );
    assert!(
        TurnTlsServerName::parse("2001:db8::1")
            .unwrap()
            .is_ip_address()
    );
    assert_eq!(
        TurnTlsServerName::parse("[2001:db8::1]").unwrap(),
        TurnTlsServerName::parse("2001:db8::1").unwrap(),
    );
}

#[test]
fn hosts_that_are_not_names_are_rejected() {
    assert!(TurnTlsServerName::parse("").is_err());
    assert!(TurnTlsServerName::parse("bad host").is_err());
}

#[test]
fn trust_debug_names_only_the_variant() {
    let trust = TurnTlsTrust::Roots(Arc::new(rustls::RootCertStore::empty()));
    assert_eq!(format!("{trust:?}"), "Roots");
}

#[cfg(any(feature = "crypto-ring", feature = "crypto-aws-lc-rs"))]
#[test]
fn an_empty_root_store_is_refused() {
    let trust = TurnTlsTrust::Roots(Arc::new(rustls::RootCertStore::empty()));
    assert!(matches!(
        TurnTlsConfig::new(trust),
        Err(TurnTlsConfigError::NoTrustAnchors)
    ));
}

#[test]
fn brackets_around_a_dns_name_are_rejected() {
    assert!(TurnTlsServerName::parse("[turn.example.com]").is_err());
}

#[test]
fn a_rustls_config_error_names_its_source_only_once() {
    let err = TurnTlsConfigError::Rustls(rustls::Error::General("inner detail".into()));
    assert!(!err.to_string().contains("inner detail"));
    let source = std::error::Error::source(&err).unwrap();
    assert!(source.to_string().contains("inner detail"));
}
