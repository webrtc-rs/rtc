//! An in-memory certificate authority and TLS server for testing TURN over TLS clients.

use super::config::built_in_provider;
use super::{TurnTlsConfig, TurnTlsTrust};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::io::{Read, Write};
use std::sync::Arc;

/// A TLS 1.2 or 1.3 application data record too short to hold an authentication tag.
pub(crate) const CORRUPT_APPLICATION_DATA_RECORD: [u8; 6] = [23, 3, 3, 0, 1, 0];

/// A freshly generated certificate authority that issues server certificates for tests.
pub struct TestCa {
    certificate: CertificateDer<'static>,
    issuer: Issuer<'static, KeyPair>,
}

/// The server side of a TLS connection, driven in memory by a test.
pub struct TestTlsServer {
    connection: rustls::ServerConnection,
}

impl TestCa {
    /// Generates a new self-signed certificate authority.
    pub fn generate() -> Self {
        let key = KeyPair::generate().expect("generate CA key");
        let mut params = CertificateParams::new(Vec::new()).expect("CA parameters");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let certificate = params
            .self_signed(&key)
            .expect("self-sign CA")
            .der()
            .clone();
        Self {
            certificate,
            issuer: Issuer::new(params, key),
        }
    }

    /// Returns a trust setting whose only anchor is this authority.
    pub fn trust(&self) -> TurnTlsTrust {
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(self.certificate.clone())
            .expect("add CA certificate");
        TurnTlsTrust::Roots(Arc::new(roots))
    }

    /// Returns a client configuration that trusts only this authority.
    pub fn config(&self) -> TurnTlsConfig {
        TurnTlsConfig::new(self.trust()).expect("build TLS config")
    }

    /// Returns a server offering TLS 1.3 and 1.2, presenting a certificate from this authority for
    /// the given DNS names and IP literals.
    pub fn server(&self, subject_alt_names: &[&str]) -> TestTlsServer {
        self.server_with_versions(
            subject_alt_names,
            &[&rustls::version::TLS13, &rustls::version::TLS12],
        )
    }

    /// Returns a server offering only TLS 1.2, presenting a certificate from this authority for
    /// the given DNS names and IP literals.
    pub fn tls12_server(&self, subject_alt_names: &[&str]) -> TestTlsServer {
        self.server_with_versions(subject_alt_names, &[&rustls::version::TLS12])
    }

    /// Returns a TLS 1.3 server, presenting a certificate from this authority for the given DNS
    /// names and IP literals, that issues one session ticket of `ticket_len` bytes once the
    /// client's handshake finishes.
    pub fn ticket_issuing_server(
        &self,
        subject_alt_names: &[&str],
        ticket_len: usize,
    ) -> TestTlsServer {
        let mut config = self.server_config(subject_alt_names, &[&rustls::version::TLS13]);
        config.ticketer = Arc::new(FixedLengthTicketer(ticket_len));
        config.send_tls13_tickets = 1;
        TestTlsServer::new(config)
    }

    fn server_with_versions(
        &self,
        subject_alt_names: &[&str],
        versions: &[&'static rustls::SupportedProtocolVersion],
    ) -> TestTlsServer {
        TestTlsServer::new(self.server_config(subject_alt_names, versions))
    }

    fn server_config(
        &self,
        subject_alt_names: &[&str],
        versions: &[&'static rustls::SupportedProtocolVersion],
    ) -> rustls::ServerConfig {
        let names: Vec<String> = subject_alt_names.iter().map(|&n| n.to_owned()).collect();
        let key = KeyPair::generate().expect("generate server key");
        let certificate = CertificateParams::new(names)
            .expect("server certificate parameters")
            .signed_by(&key, &self.issuer)
            .expect("issue server certificate");
        let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        let mut config = rustls::ServerConfig::builder_with_provider(built_in_provider())
            .with_protocol_versions(versions)
            .expect("server protocol versions")
            .with_no_client_auth()
            .with_single_cert(vec![certificate.der().clone()], private_key)
            .expect("server certificate");
        config.send_half_rtt_data = true;
        config
    }
}

/// Issues session tickets of a fixed length that never decrypt.
#[derive(Debug)]
struct FixedLengthTicketer(usize);

impl rustls::server::ProducesTickets for FixedLengthTicketer {
    fn enabled(&self) -> bool {
        true
    }

    fn lifetime(&self) -> u32 {
        3600
    }

    fn encrypt(&self, _: &[u8]) -> Option<Vec<u8>> {
        Some(vec![0; self.0])
    }

    fn decrypt(&self, _: &[u8]) -> Option<Vec<u8>> {
        None
    }
}

impl TestTlsServer {
    fn new(config: rustls::ServerConfig) -> Self {
        Self {
            connection: rustls::ServerConnection::new(Arc::new(config)).expect("server connection"),
        }
    }

    /// Processes TLS bytes from the client and returns the plaintext they carried.
    ///
    /// Panics if the client's bytes are not valid TLS.
    pub fn receive(&mut self, mut tls_bytes: &[u8]) -> Vec<u8> {
        let mut plaintext = Vec::new();
        while !tls_bytes.is_empty() {
            self.connection
                .read_tls(&mut tls_bytes)
                .expect("server read_tls");
            let state = self
                .connection
                .process_new_packets()
                .expect("server process_new_packets");
            let start = plaintext.len();
            plaintext.resize(start + state.plaintext_bytes_to_read(), 0);
            self.connection
                .reader()
                .read_exact(&mut plaintext[start..])
                .expect("server read plaintext");
        }
        plaintext
    }

    /// Queues plaintext for the client, sent once the handshake allows it.
    ///
    /// Under TLS 1.3 the server sends plaintext queued before its handshake flight together with
    /// that flight, without waiting for the client's `Finished`.
    pub fn send(&mut self, plaintext: &[u8]) {
        self.connection
            .writer()
            .write_all(plaintext)
            .expect("server write");
    }

    /// Returns the TLS bytes the server has produced since the last call.
    pub fn take_outgoing(&mut self) -> Vec<u8> {
        let mut outgoing = Vec::new();
        while self.connection.wants_write() {
            self.connection
                .write_tls(&mut outgoing)
                .expect("server write_tls");
        }
        outgoing
    }

    /// Queues a TLS 1.3 key update that asks the client to update its keys too.
    pub fn request_key_update(&mut self) {
        self.connection
            .refresh_traffic_keys()
            .expect("server key update");
    }

    /// Queues an encrypted fatal alert by making the server process a corrupt record.
    pub fn send_fatal_alert(&mut self) {
        let mut corrupt_record: &[u8] = &CORRUPT_APPLICATION_DATA_RECORD;
        self.connection
            .read_tls(&mut corrupt_record)
            .expect("server read_tls");
        assert!(self.connection.process_new_packets().is_err());
    }

    /// Queues a `close_notify` alert.
    pub fn close(&mut self) {
        self.connection.send_close_notify();
    }
}
