//! Which DTLS version and key exchange two peers use, by `SettingEngineBuilder::with_dtls_*`, and
//! what they report when the handshake fails.
//!
//! The peers exchange datagrams in memory, on a virtual clock.

use anyhow::Result;
use rtc::crypto::{self, SignatureScheme};
use rtc::data_channel::RTCDataChannelInit;
use rtc::dtls::cipher_suite::CipherSuiteId;
use rtc::dtls::config::DtlsVersion::{self, V1_2, V1_3};
use rtc::dtls::curve::named_curve::NamedCurve::{self, X25519, X25519MlKem768};
use rtc::peer_connection::certificate::{CertificateParams, RTCCertificate};
use rtc::peer_connection::configuration::RTCConfigurationBuilder;
use rtc::peer_connection::configuration::setting_engine::{IceSpedMode, SettingEngineBuilder};
use rtc::peer_connection::event::{
    RTCDataChannelEvent, RTCErrorDetailType, RTCPeerConnectionEvent,
};
use rtc::peer_connection::message::RTCMessage;
use rtc::peer_connection::sdp::{RTCSdpType, RTCSessionDescription};
use rtc::peer_connection::state::RTCPeerConnectionState;
use rtc::peer_connection::transport::{
    CandidateConfig, CandidateHostConfig, RTCDtlsRole, RTCDtlsTransportState, RTCIceCandidate,
    RTCIceSpedOutcome,
};
use rtc::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtc::sansio::Protocol;
use rtc::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use rtc::statistics::StatsSelector;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

type Range = Option<(DtlsVersion, DtlsVersion)>;
const DEFAULT: Range = None;
const ONLY_12: Range = Some((V1_2, V1_2));
const ONLY_13: Range = Some((V1_3, V1_3));
const BOTH: Range = Some((V1_2, V1_3));

const RSA_KEY: &str = include_str!("testdata/rsa_2048_offerer_key.pem");
/// The first byte of a plaintext alert of DTLS.
const ALERT: u8 = 21;

struct Peer {
    pc: RTCPeerConnection,
    addr: SocketAddr,
    opened: bool,
    received: Vec<Vec<u8>>,
    states: Vec<(Instant, RTCPeerConnectionState)>,
    /// What ended the data channel.
    channel_ends: Vec<&'static str>,
}

impl Peer {
    fn new(index: u16, role: RTCDtlsRole, range: Range, options: &Options) -> Result<Self> {
        let now = options.start;
        let port = 50000 + index;
        let groups = options.groups[usize::from(index)].clone();
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        let mut settings = SettingEngineBuilder::new()
            .with_answering_dtls_role(role)
            .with_dtls_cipher_suites(options.suites.clone())
            .with_dtls_named_curves(groups);
        if options.sped {
            settings = settings.with_ice_sped(IceSpedMode::Negotiated);
        }
        if let Some((min, max)) = range {
            settings = settings.with_dtls_version_range(min, max);
        }
        let mut configuration = RTCConfigurationBuilder::new();
        if options.rsa {
            configuration = configuration.with_certificates(vec![rsa_certificate()?]);
        }
        let mut pc = RTCPeerConnectionBuilder::new()
            .with_configuration(configuration.build())
            .with_setting_engine(settings.build())
            .build(now)?;
        let host = CandidateHostConfig::default()
            .with_base_config(
                CandidateConfig::default()
                    .with_network("udp".to_owned())
                    .with_address(addr.ip().to_string())
                    .with_port(addr.port())
                    .with_component(1),
            )
            .new_candidate_host()?;
        pc.add_local_candidate(RTCIceCandidate::from(&host).to_json()?)?;
        pc.create_data_channel(
            "data",
            Some(RTCDataChannelInit::default().with_negotiated(0)),
        )?;
        Ok(Self {
            pc,
            addr,
            opened: false,
            received: vec![],
            states: vec![],
            channel_ends: vec![],
        })
    }

    fn poll(&mut self, now: Instant) -> Result<Vec<TaggedBytesMut>> {
        while let Some(event) = self.pc.poll_event() {
            match event {
                RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnOpen(id)) => {
                    self.opened = true;
                    let mut channel = self.pc.data_channel(id).expect("it is open");
                    channel.send_text(now, self.addr.port().to_string())?;
                }
                RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnError(event)) => {
                    // The transport of the channel was closed with an error.
                    assert_eq!(event.error.error_detail, RTCErrorDetailType::SctpFailure);
                    assert!(!event.error.message.is_empty());
                    self.channel_ends.push("error");
                }
                RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnClose(_)) => {
                    self.channel_ends.push("close");
                }
                RTCPeerConnectionEvent::OnConnectionStateChangeEvent(state) => {
                    self.states.push((now, state));
                }
                _ => {}
            }
        }
        while let Some(read) = self.pc.poll_read() {
            if let RTCMessage::DataChannelMessage(_, message) = read.message {
                self.received.push(message.data.to_vec());
            }
        }
        Ok(std::iter::from_fn(|| self.pc.poll_write()).collect())
    }

    fn sped_outcome(&self) -> RTCIceSpedOutcome {
        let sctp = self.pc.sctp().expect("there is a data channel");
        sctp.transport().ice_sped_outcome()
    }

    /// Checks that the DTLS transport has failed, and that everything says so. Gives when.
    fn assert_failed(&mut self, now: Instant, case: &str) -> Instant {
        let sctp = self.pc.sctp().expect("there is a data channel");
        let state = sctp.transport().state();
        assert_eq!(state, RTCDtlsTransportState::Failed, "{case}");
        let report = self.pc.get_stats(now, StatsSelector::None);
        let transport = report.transport().expect("transport statistics");
        assert_eq!(transport.dtls_state, state, "{case}");
        assert_eq!(self.channel_ends, ["error", "close"], "{case}");
        let &(when, state) = self.states.last().expect("a state");
        assert_eq!(state, RTCPeerConnectionState::Failed, "{case}");
        when
    }

    /// The version and the cipher suite in the statistics.
    fn dtls(&mut self, now: Instant) -> (String, String) {
        let report = self.pc.get_stats(now, StatsSelector::None);
        let transport = report.transport().expect("transport statistics");
        (
            transport.tls_version.clone().unwrap_or_default(),
            transport.dtls_cipher.clone().unwrap_or_default(),
        )
    }
}

fn rsa_certificate() -> Result<RTCCertificate> {
    let provider = crypto::default_provider()?;
    let der = pem::parse(RSA_KEY)?.into_contents();
    let scheme = SignatureScheme::RsaPkcs1Sha256;
    let key = provider.crypto().import_signing_key(scheme, &der)?;
    let params = CertificateParams::new(vec!["webrtc.rs".to_owned()])?;
    Ok(RTCCertificate::generate_from_signing_key(
        params, scheme, key,
    )?)
}

fn with_wrong_fingerprint(description: RTCSessionDescription) -> Result<RTCSessionDescription> {
    let (before, fingerprint) = description.sdp.split_once("sha-256 ").expect("one");
    let other = if fingerprint.starts_with("00") {
        "11"
    } else {
        "00"
    };
    let sdp = format!("{before}sha-256 {other}{}", &fingerprint[2..]);
    assert!(!fingerprint.contains("sha-256 "), "there is only one");
    Ok(match description.sdp_type {
        RTCSdpType::Offer => RTCSessionDescription::offer(sdp)?,
        _ => RTCSessionDescription::answer(sdp)?,
    })
}

struct Options {
    start: Instant,
    rsa: bool,
    /// Empty for the default ones.
    suites: Vec<CipherSuiteId>,
    /// The groups for the key exchange of the offerer and of the answerer, empty for the default.
    groups: [Vec<NamedCurve>; 2],
    /// Whether both carry the handshake in connectivity checks.
    sped: bool,
    /// The peer whose certificate does not match the fingerprint that the other one gets.
    wrong_fingerprint_of: Option<usize>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            start: Instant::now(),
            rsa: false,
            suites: vec![],
            groups: [vec![], vec![]],
            sped: false,
            wrong_fingerprint_of: None,
        }
    }
}

struct Call {
    peers: [Peer; 2],
    start: Instant,
    now: Instant,
    /// The alerts in plaintext that each peer has sent, and when.
    alerts: [Vec<(Instant, Vec<u8>)>; 2],
    /// Whether a datagram from this peer gets lost.
    loses: fn(usize, &[u8]) -> bool,
}

impl Call {
    fn new(ranges: [Range; 2], answerer_role: RTCDtlsRole, options: Options) -> Result<Self> {
        let now = options.start;
        let signal = |from: usize, description: RTCSessionDescription| {
            if options.wrong_fingerprint_of == Some(from) {
                with_wrong_fingerprint(description)
            } else {
                Ok(description)
            }
        };
        let mut offerer = Peer::new(0, RTCDtlsRole::Auto, ranges[0], &options)?;
        let mut answerer = Peer::new(1, answerer_role, ranges[1], &options)?;
        let offer = offerer.pc.create_offer(None)?;
        offerer.pc.set_local_description(now, offer.clone())?;
        answerer.pc.set_remote_description(now, signal(0, offer)?)?;
        let answer = answerer.pc.create_answer(None)?;
        answerer.pc.set_local_description(now, answer.clone())?;
        offerer.pc.set_remote_description(now, signal(1, answer)?)?;
        Ok(Self {
            peers: [offerer, answerer],
            start: now,
            now,
            alerts: [vec![], vec![]],
            loses: |_, _| false,
        })
    }

    /// Runs until both have the data of the other, or for this long.
    fn run(&mut self, limit: Duration) -> Result<bool> {
        let end = self.start + limit;
        while self.now < end {
            let mut is_quiet = true;
            for from in 0..2 {
                let source = self.peers[from].addr;
                for datagram in self.peers[from].poll(self.now)? {
                    is_quiet = false;
                    if datagram.message[0] == ALERT {
                        self.alerts[from].push((self.now, datagram.message.to_vec()));
                    }
                    if (self.loses)(from, &datagram.message) {
                        continue;
                    }
                    let to = &mut self.peers[1 - from];
                    let transport = TransportContext::new(to.addr, source, TransportProtocol::UDP);
                    let datagram = TaggedBytesMut::new(self.now, transport, datagram.message);
                    to.pc.handle_read(datagram)?;
                }
            }
            if self.peers.iter().all(|peer| !peer.received.is_empty()) {
                return Ok(true);
            }
            if is_quiet {
                let timeouts = self.peers.iter_mut().map(|peer| peer.pc.poll_timeout());
                let Some(next) = timeouts.flatten().min() else {
                    break;
                };
                self.now = self.now.max(next);
                for peer in &mut self.peers {
                    peer.pc.handle_timeout(self.now)?;
                }
            }
        }
        Ok(false)
    }

    /// Checks that data gets through, and what the statistics of both say.
    fn assert_uses(&mut self, version: &str, case: &str) -> Result<()> {
        assert!(self.run(Duration::from_secs(20))?, "{case}: no data");
        let now = self.now;
        let [offerer, answerer] = &mut self.peers;
        assert!(offerer.opened && answerer.opened, "{case}");
        assert_eq!(offerer.received, [b"50001"], "{case}");
        assert_eq!(answerer.received, [b"50000"], "{case}");
        let (ours, suite) = offerer.dtls(now);
        assert_eq!(ours, version, "{case}");
        assert_eq!(answerer.dtls(now), (ours, suite.clone()), "{case}");
        assert_eq!(suite.contains("_WITH_"), version == "FEFD", "{suite}");
        Ok(())
    }
}

const ROLES: [RTCDtlsRole; 2] = [RTCDtlsRole::Client, RTCDtlsRole::Server];

#[test]
fn the_highest_version_in_common_is_used() -> Result<()> {
    for (ranges, version) in [
        ([DEFAULT, DEFAULT], "FEFC"),
        ([DEFAULT, ONLY_12], "FEFD"),
        ([ONLY_12, DEFAULT], "FEFD"),
        ([ONLY_12, BOTH], "FEFD"),
        ([BOTH, ONLY_12], "FEFD"),
        ([BOTH, BOTH], "FEFC"),
        ([BOTH, ONLY_13], "FEFC"),
        ([ONLY_13, BOTH], "FEFC"),
        ([ONLY_13, ONLY_13], "FEFC"),
        ([ONLY_12, ONLY_12], "FEFD"),
    ] {
        for role in ROLES {
            for rsa in [false, true] {
                let options = Options {
                    rsa,
                    ..Options::default()
                };
                let case = format!("{ranges:?}, answerer is {role}, RSA {rsa}");
                Call::new(ranges, role, options)?.assert_uses(version, &case)?;
            }
        }
    }
    Ok(())
}

/// The list of suites decides as well: without one for DTLS 1.3, that version is left out.
#[test]
fn a_version_without_a_suite_is_left_out() -> Result<()> {
    let suite12 = CipherSuiteId::Tls_Ecdhe_Ecdsa_With_Aes_128_Gcm_Sha256;
    let suite13 = CipherSuiteId::Tls_Aes_256_Gcm_Sha384;
    for (suites, version) in [
        (vec![suite12], "FEFD"),
        (vec![suite13], "FEFC"),
        (vec![suite12, suite13], "FEFC"),
    ] {
        let case = format!("{suites:?}");
        let options = Options {
            suites,
            ..Options::default()
        };
        Call::new([BOTH, BOTH], RTCDtlsRole::Client, options)?.assert_uses(version, &case)?;
    }
    Ok(())
}

/// A peer with only the hybrid group cannot connect with another one. The keys take more than one
/// datagram, also in connectivity checks.
#[test]
fn the_hybrid_key_exchange_works_with_dtls13() -> Result<()> {
    let only = || vec![X25519MlKem768];
    for sped in [false, true] {
        for role in ROLES {
            for groups in [[only(), vec![]], [vec![], only()], [only(), only()]] {
                let case = format!("{groups:?}, answerer is {role}, SPED {sped}");
                let options = Options {
                    groups,
                    sped,
                    ..Options::default()
                };
                let mut call = Call::new([BOTH, BOTH], role, options)?;
                call.assert_uses("FEFC", &case)?;
                for peer in &call.peers {
                    let is_embedded = peer.sped_outcome() == RTCIceSpedOutcome::Embedded;
                    assert_eq!(is_embedded, sped, "{case}");
                }
            }
        }
    }
    Ok(())
}

/// DTLS 1.2 does not have the hybrid. A peer that puts it first still connects with that version.
#[test]
fn the_hybrid_key_exchange_does_not_prevent_dtls12() -> Result<()> {
    let first = || vec![X25519MlKem768, X25519];
    for ranges in [[BOTH, ONLY_12], [ONLY_12, BOTH]] {
        for role in ROLES {
            let options = Options {
                groups: [first(), first()],
                ..Options::default()
            };
            let case = format!("{ranges:?}, answerer is {role}");
            Call::new(ranges, role, options)?.assert_uses("FEFD", &case)?;
        }
    }
    Ok(())
}

#[test]
fn peers_without_a_common_version_fail_with_an_alert() -> Result<()> {
    for (ranges, only_13) in [([ONLY_12, ONLY_13], 1), ([ONLY_13, ONLY_12], 0)] {
        for role in ROLES {
            let mut call = Call::new(ranges, role, Options::default())?;
            assert!(!call.run(Duration::from_secs(3))?);
            // The server tells the client why. For one with DTLS 1.2 only, there is no suite it knows.
            let server = usize::from(role == RTCDtlsRole::Server);
            let (_, alert) = call.alerts[server].first().expect("an alert");
            let description = if server == only_13 { 70 } else { 71 };
            assert_eq!(
                alert[13..],
                [2, description],
                "{ranges:?}, answerer is {role}"
            );
            for peer in &mut call.peers {
                peer.assert_failed(call.now, &format!("{ranges:?}, answerer is {role}"));
            }
        }
    }
    Ok(())
}

/// The peer that refuses the certificate sends an alert. In DTLS 1.3, a client is connected by then
/// if it is the server that refuses.
#[test]
fn a_wrong_fingerprint_fails_both_peers() -> Result<()> {
    for range in [ONLY_12, BOTH] {
        for role in ROLES {
            for wrong in 0..2 {
                for sped in [false, true] {
                    let case = format!("{range:?}, answerer is {role}, {wrong}, SPED {sped}");
                    let options = Options {
                        sped,
                        wrong_fingerprint_of: Some(wrong),
                        ..Options::default()
                    };
                    let mut call = Call::new([range, range], role, options)?;
                    assert!(!call.run(Duration::from_secs(3))?, "{case}");
                    for peer in &mut call.peers {
                        let when = peer.assert_failed(call.now, &case);
                        assert!(when - call.start < Duration::from_secs(2), "{case}");
                    }
                    let refusing = &call.peers[1 - wrong];
                    let was_connected = |peer: &Peer| {
                        let mut states = peer.states.iter();
                        states.any(|(_, state)| *state == RTCPeerConnectionState::Connected)
                    };
                    assert!(!was_connected(refusing), "{case}");
                }
            }
        }
    }
    Ok(())
}

/// A DTLS 1.3 handshake does not begin with a round trip for a cookie, because ICE has verified the
/// address. And a lost ClientHello is repeated after 400 ms (RFC 9147 §5.8.2).
#[test]
fn a_dtls13_handshake_starts_quickly() -> Result<()> {
    use std::sync::Mutex;
    static HELLOS: Mutex<usize> = Mutex::new(0);
    let options = Options::default();
    let mut call = Call::new([ONLY_13, ONLY_13], RTCDtlsRole::Client, options)?;
    call.loses = |from, datagram| {
        // A plaintext handshake record with a ClientHello.
        if from != 1 || datagram[0] != 22 || datagram[13] != 1 {
            return false;
        }
        let mut hellos = HELLOS.lock().unwrap();
        *hellos += 1;
        *hellos == 1
    };
    call.assert_uses("FEFC", "lost ClientHello")?;
    // One that is lost and one that is answered: no third with a cookie.
    assert_eq!(*HELLOS.lock().unwrap(), 2);
    let elapsed = call.now - call.start;
    assert!(elapsed < Duration::from_secs(1), "{elapsed:?}");
    Ok(())
}

/// The timeout that ends a handshake is not an error of the call, which would keep the caller from
/// getting the state. The alert for the peer goes out with it.
#[test]
fn a_handshake_that_times_out_ends_with_an_alert() -> Result<()> {
    let options = Options::default();
    let mut call = Call::new([ONLY_13, ONLY_13], RTCDtlsRole::Client, options)?;
    // All DTLS of the offerer, which is the server.
    call.loses = |from, datagram| from == 0 && (20..64).contains(&datagram[0]);
    assert!(!call.run(Duration::from_secs(150))?);
    let handshake_failure = [2, 40];
    let [(sent, alert)] = call.alerts[1].as_slice() else {
        panic!("{:?}", call.alerts[1]);
    };
    assert_eq!(alert[13..], handshake_failure);
    // Not only with the next packet or timeout of ICE.
    let when = call.peers[1].assert_failed(call.now, "timeout");
    assert_eq!(when, *sent);
    Ok(())
}

#[test]
fn a_dtls12_handshake_without_an_answer_fails() -> Result<()> {
    let options = Options::default();
    let mut call = Call::new([ONLY_12, ONLY_12], RTCDtlsRole::Client, options)?;
    call.loses = |from, datagram| from == 0 && (20..64).contains(&datagram[0]);
    assert!(!call.run(Duration::from_secs(400))?);
    call.peers[1].assert_failed(call.now, "timeout");
    Ok(())
}
