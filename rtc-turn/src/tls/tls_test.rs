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

#[cfg(all(
    feature = "tls-test-support",
    any(feature = "crypto-ring", feature = "crypto-aws-lc-rs")
))]
mod with_test_server {
    use super::super::config::built_in_provider;
    use super::super::test_support::{CORRUPT_APPLICATION_DATA_RECORD, TestCa, TestTlsServer};
    use super::*;

    fn start(config: &TurnTlsConfig, name: &str) -> TurnTlsHandshake {
        TurnTlsHandshake::start(config, &TurnTlsServerName::parse(name).unwrap()).unwrap()
    }

    fn handshake(
        config: &TurnTlsConfig,
        name: &str,
        server: &mut TestTlsServer,
    ) -> Result<TurnTlsStream, TurnTlsClosed> {
        let mut handshake = start(config, name);
        loop {
            server.receive(&handshake.take_outgoing());
            match handshake.advance(&server.take_outgoing())? {
                HandshakeProgress::Pending(next) => handshake = next,
                HandshakeProgress::Established(mut stream) => {
                    server.receive(&stream.take_outgoing());
                    return Ok(stream);
                }
            }
        }
    }

    #[test]
    fn a_trusted_server_with_the_right_name_is_established() {
        let ca = TestCa::generate();
        let mut server = ca.server(&["turn.example.com"]);
        let stream = handshake(&ca.config(), "turn.example.com", &mut server).unwrap();
        assert!(stream.protocol_version().is_some());
        assert!(stream.cipher_suite().is_some());
    }

    #[test]
    fn a_certificate_for_another_name_is_rejected() {
        let ca = TestCa::generate();
        let mut server = ca.server(&["other.example.com"]);
        let closed = handshake(&ca.config(), "turn.example.com", &mut server).unwrap_err();
        assert!(matches!(closed, TurnTlsClosed::CertificateRejected(_)));
    }

    #[test]
    fn a_certificate_from_an_untrusted_ca_is_rejected() {
        let mut server = TestCa::generate().server(&["turn.example.com"]);
        let closed = handshake(
            &TestCa::generate().config(),
            "turn.example.com",
            &mut server,
        )
        .unwrap_err();
        assert!(matches!(closed, TurnTlsClosed::CertificateRejected(_)));
    }

    /// Answers every client with a signing key and an empty certificate chain.
    #[derive(Debug)]
    struct NoCertificate(Arc<rustls::sign::CertifiedKey>);

    impl rustls::server::ResolvesServerCert for NoCertificate {
        fn resolve(
            &self,
            _: rustls::server::ClientHello<'_>,
        ) -> Option<Arc<rustls::sign::CertifiedKey>> {
            Some(self.0.clone())
        }
    }

    #[test]
    fn a_server_that_presents_no_certificate_is_rejected() {
        let key = rcgen::KeyPair::generate().unwrap();
        let signing_key = built_in_provider()
            .key_provider
            .load_private_key(rustls::pki_types::PrivateKeyDer::Pkcs8(
                key.serialize_der().into(),
            ))
            .unwrap();
        let config = rustls::ServerConfig::builder_with_provider(built_in_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(NoCertificate(Arc::new(
                rustls::sign::CertifiedKey::new(Vec::new(), signing_key),
            ))));
        let mut server = rustls::ServerConnection::new(Arc::new(config)).unwrap();
        let mut handshake = start(&TestCa::generate().config(), "turn.example.com");
        let closed = loop {
            let client_flight = handshake.take_outgoing();
            let mut unread = client_flight.as_slice();
            while !unread.is_empty() {
                server.read_tls(&mut unread).unwrap();
                server.process_new_packets().unwrap();
            }
            let mut server_flight = Vec::new();
            while server.wants_write() {
                server.write_tls(&mut server_flight).unwrap();
            }
            match handshake.advance(&server_flight) {
                Ok(HandshakeProgress::Pending(next)) => handshake = next,
                Ok(HandshakeProgress::Established(_)) => panic!("no certificate was verified"),
                Err(closed) => break closed,
            }
        };
        assert!(
            matches!(
                closed,
                TurnTlsClosed::CertificateRejected(rustls::Error::NoCertificatesPresented)
            ),
            "{closed:?}"
        );
    }

    #[test]
    fn an_ip_literal_host_is_checked_against_the_ip_san() {
        let ca = TestCa::generate();
        assert!(handshake(&ca.config(), "192.0.2.7", &mut ca.server(&["192.0.2.7"])).is_ok());
        assert!(handshake(&ca.config(), "192.0.2.8", &mut ca.server(&["192.0.2.7"])).is_err());
    }

    #[test]
    fn a_verifier_can_replace_the_root_store() {
        let ca = TestCa::generate();
        let TurnTlsTrust::Roots(roots) = ca.trust() else {
            panic!("the test CA trusts by root store");
        };
        let verifier =
            rustls::client::WebPkiServerVerifier::builder_with_provider(roots, built_in_provider())
                .build()
                .unwrap();
        let config = TurnTlsConfig::new(TurnTlsTrust::Verifier(verifier)).unwrap();
        let mut server = ca.server(&["turn.example.com"]);
        assert!(handshake(&config, "turn.example.com", &mut server).is_ok());
    }

    #[test]
    fn a_tls_1_2_server_is_established() {
        let ca = TestCa::generate();
        let mut server = ca.tls12_server(&["turn.example.com"]);
        let stream = handshake(&ca.config(), "turn.example.com", &mut server).unwrap();
        assert_eq!(
            stream.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_2)
        );
    }

    #[test]
    fn records_split_across_reads_still_decode() {
        let ca = TestCa::generate();
        let mut server = ca.server(&["turn.example.com"]);
        let mut stream = handshake(&ca.config(), "turn.example.com", &mut server).unwrap();
        server.send(b"abc");
        let mut plaintext = Vec::new();
        for byte in server.take_outgoing() {
            plaintext.extend(stream.decrypt(&[byte]).unwrap());
        }
        assert_eq!(plaintext, b"abc");
    }

    #[test]
    fn several_records_in_one_read_all_decode() {
        let ca = TestCa::generate();
        let mut server = ca.server(&["turn.example.com"]);
        let mut stream = handshake(&ca.config(), "turn.example.com", &mut server).unwrap();
        server.send(b"one");
        server.send(b"two");
        assert_eq!(stream.decrypt(&server.take_outgoing()).unwrap(), b"onetwo");
    }

    #[test]
    fn a_message_larger_than_one_record_round_trips() {
        let ca = TestCa::generate();
        let mut server = ca.server(&["turn.example.com"]);
        let mut stream = handshake(&ca.config(), "turn.example.com", &mut server).unwrap();
        stream.encrypt(&[7u8; 65_535]).unwrap();
        assert_eq!(server.receive(&stream.take_outgoing()), [7u8; 65_535]);
    }

    #[test]
    fn a_write_beyond_the_rustls_send_buffer_limit_is_accepted() {
        let ca = TestCa::generate();
        let mut server = ca.server(&["turn.example.com"]);
        let mut stream = handshake(&ca.config(), "turn.example.com", &mut server).unwrap();
        stream.encrypt(&[7u8; 100_000]).unwrap();
        assert_eq!(server.receive(&stream.take_outgoing()), [7u8; 100_000]);
    }

    #[test]
    fn data_sent_with_the_last_handshake_bytes_is_not_lost() {
        let ca = TestCa::generate();
        let mut server = ca.server(&["turn.example.com"]);
        let mut handshake = start(&ca.config(), "turn.example.com");
        server.receive(&handshake.take_outgoing());
        server.send(b"early");
        let HandshakeProgress::Established(mut stream) =
            handshake.advance(&server.take_outgoing()).unwrap()
        else {
            panic!("the server's first flight completes a TLS 1.3 handshake");
        };
        assert_eq!(stream.decrypt(&[]).unwrap(), b"early");
    }

    #[test]
    fn a_stream_debug_shows_how_much_plaintext_is_buffered_but_not_the_bytes() {
        let ca = TestCa::generate();
        let mut server = ca.server(&["turn.example.com"]);
        let mut handshake = start(&ca.config(), "turn.example.com");
        server.receive(&handshake.take_outgoing());
        server.send(b"secret");
        let HandshakeProgress::Established(stream) =
            handshake.advance(&server.take_outgoing()).unwrap()
        else {
            panic!("the server's first flight completes a TLS 1.3 handshake");
        };
        let debug = format!("{stream:?}");
        assert!(debug.contains("buffered_plaintext: 6"), "{debug}");
        assert!(
            !debug.contains(&format!("{:?}", b"secret".to_vec())),
            "{debug}"
        );
    }

    #[test]
    fn a_failure_after_the_last_handshake_bytes_is_reported_after_their_data() {
        let ca = TestCa::generate();
        let mut server = ca.server(&["turn.example.com"]);
        let mut handshake = start(&ca.config(), "turn.example.com");
        server.receive(&handshake.take_outgoing());
        server.send(b"early");
        server.send_fatal_alert();
        let HandshakeProgress::Established(mut stream) =
            handshake.advance(&server.take_outgoing()).unwrap()
        else {
            panic!("the server's first flight completes a TLS 1.3 handshake");
        };
        assert_eq!(stream.decrypt(&[]).unwrap(), b"early");
        assert!(matches!(
            stream.decrypt(&[]),
            Err(TurnTlsClosed::Protocol(rustls::Error::AlertReceived(_)))
        ));
    }

    #[test]
    fn decrypting_nothing_on_an_idle_stream_returns_no_plaintext() {
        let ca = TestCa::generate();
        let mut server = ca.server(&["turn.example.com"]);
        let mut stream = handshake(&ca.config(), "turn.example.com", &mut server).unwrap();
        assert!(stream.decrypt(&[]).unwrap().is_empty());
    }

    #[test]
    fn a_key_update_from_the_server_keeps_the_stream_working() {
        let ca = TestCa::generate();
        let mut server = ca.server(&["turn.example.com"]);
        let mut stream = handshake(&ca.config(), "turn.example.com", &mut server).unwrap();
        server.request_key_update();
        server.send(b"down");
        assert_eq!(stream.decrypt(&server.take_outgoing()).unwrap(), b"down");
        stream.encrypt(b"up").unwrap();
        assert_eq!(server.receive(&stream.take_outgoing()), b"up");
        server.send(b"again");
        assert_eq!(stream.decrypt(&server.take_outgoing()).unwrap(), b"again");
    }

    #[test]
    fn a_close_in_the_middle_of_the_stream_reports_peer_closed() {
        let ca = TestCa::generate();
        let mut server = ca.server(&["turn.example.com"]);
        let mut stream = handshake(&ca.config(), "turn.example.com", &mut server).unwrap();
        server.close();
        assert!(matches!(
            stream.decrypt(&server.take_outgoing()),
            Err(TurnTlsClosed::PeerClosed)
        ));
    }

    #[test]
    fn bytes_after_a_close_are_ignored() {
        let ca = TestCa::generate();
        let mut server = ca.server(&["turn.example.com"]);
        let mut stream = handshake(&ca.config(), "turn.example.com", &mut server).unwrap();
        server.close();
        let mut received = server.take_outgoing();
        received.extend_from_slice(b"not tls");
        assert!(matches!(
            stream.decrypt(&received),
            Err(TurnTlsClosed::PeerClosed)
        ));
        assert!(matches!(
            stream.decrypt(b"not tls"),
            Err(TurnTlsClosed::PeerClosed)
        ));
    }

    #[test]
    fn plaintext_before_a_fatal_alert_is_returned_before_the_failure() {
        let ca = TestCa::generate();
        let mut server = ca.server(&["turn.example.com"]);
        let mut stream = handshake(&ca.config(), "turn.example.com", &mut server).unwrap();
        server.send(b"last");
        server.send_fatal_alert();
        assert_eq!(stream.decrypt(&server.take_outgoing()).unwrap(), b"last");
        assert!(matches!(
            stream.decrypt(&[]),
            Err(TurnTlsClosed::Protocol(rustls::Error::AlertReceived(_)))
        ));
    }

    #[test]
    fn plaintext_before_a_corrupt_record_is_returned_before_the_failure() {
        let ca = TestCa::generate();
        let mut server = ca.server(&["turn.example.com"]);
        let mut stream = handshake(&ca.config(), "turn.example.com", &mut server).unwrap();
        server.send(b"last");
        let mut received = server.take_outgoing();
        received.extend_from_slice(&CORRUPT_APPLICATION_DATA_RECORD);
        assert_eq!(stream.decrypt(&received).unwrap(), b"last");
        let failure = stream.decrypt(&[]);
        assert!(
            matches!(failure, Err(TurnTlsClosed::Protocol(_))),
            "{failure:?}"
        );
        assert!(matches!(
            stream.decrypt(&[]),
            Err(TurnTlsClosed::Protocol(_))
        ));
    }

    #[test]
    fn plaintext_before_a_close_is_returned_before_peer_closed() {
        let ca = TestCa::generate();
        let mut server = ca.server(&["turn.example.com"]);
        let mut stream = handshake(&ca.config(), "turn.example.com", &mut server).unwrap();
        server.send(b"last");
        server.close();
        assert_eq!(stream.decrypt(&server.take_outgoing()).unwrap(), b"last");
        assert!(matches!(
            stream.decrypt(&[]),
            Err(TurnTlsClosed::PeerClosed)
        ));
    }

    #[test]
    fn advancing_with_no_bytes_leaves_the_handshake_pending() {
        let ca = TestCa::generate();
        let progress = start(&ca.config(), "turn.example.com").advance(&[]);
        assert!(matches!(progress, Ok(HandshakeProgress::Pending(_))));
    }

    #[test]
    fn a_fatal_alert_during_the_handshake_is_a_protocol_error() {
        let ca = TestCa::generate();
        let handshake_failure_alert = [21, 3, 3, 0, 2, 2, 40];
        let closed = start(&ca.config(), "turn.example.com").advance(&handshake_failure_alert);
        assert!(matches!(
            closed,
            Err(TurnTlsClosed::Protocol(rustls::Error::AlertReceived(
                rustls::AlertDescription::HandshakeFailure
            )))
        ));
    }

    #[test]
    fn bytes_that_are_not_tls_are_a_protocol_error() {
        let ca = TestCa::generate();
        let closed =
            start(&ca.config(), "turn.example.com").advance(b"HTTP/1.1 400 Bad Request\r\n\r\n");
        assert!(matches!(closed, Err(TurnTlsClosed::Protocol(_))));
    }

    /// A session ticket whose `NewSessionTicket` fits rustls's handshake message limit while its
    /// records, with their headers and tags, overflow the buffer rustls joins them in, so
    /// `read_tls` fails.
    const OVERSIZED_TICKET_LEN: usize = 65_450;

    #[test]
    fn a_read_failure_is_reported_on_every_later_call() {
        let ca = TestCa::generate();
        let mut server = ca.ticket_issuing_server(&["turn.example.com"], OVERSIZED_TICKET_LEN);
        let mut stream = handshake(&ca.config(), "turn.example.com", &mut server).unwrap();
        let failure = stream.decrypt(&server.take_outgoing()).unwrap_err();
        assert!(matches!(
            failure,
            TurnTlsClosed::Protocol(rustls::Error::General(_))
        ));
        let later = stream.decrypt(&[]).unwrap_err();
        assert_eq!(format!("{later:?}"), format!("{failure:?}"));
        let sending = stream.encrypt(b"after").unwrap_err();
        assert_eq!(format!("{sending:?}"), format!("{failure:?}"));
    }

    #[test]
    fn plaintext_received_before_a_read_failure_is_returned_first() {
        let ca = TestCa::generate();
        let mut server = ca.ticket_issuing_server(&["turn.example.com"], OVERSIZED_TICKET_LEN);
        server.send(b"half-rtt");
        let mut stream = handshake(&ca.config(), "turn.example.com", &mut server).unwrap();
        assert_eq!(
            stream.decrypt(&server.take_outgoing()).unwrap(),
            b"half-rtt"
        );
        assert!(matches!(
            stream.decrypt(&[]),
            Err(TurnTlsClosed::Protocol(_))
        ));
        assert!(matches!(
            stream.decrypt(&[]),
            Err(TurnTlsClosed::Protocol(_))
        ));
    }
}
