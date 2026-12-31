//! Handshakes without an SRTP profile, which `ConfigBuilder::with_srtp_policy` allows.
//!
//! RFC 5764 §4.1.1: a server without a profile in common with the client leaves out `use_srtp`. The
//! two then either go on with DTLS alone, or end the handshake if they cannot do without SRTP.

use crypto::default_provider;
use rtc_dtls::{
    config::{
        ClientAuthType, ConfigBuilder,
        DtlsVersion::{self, V1_2, V1_3},
        SrtpPolicy::{self, Optional, Required},
    },
    crypto::Certificate,
    endpoint::{Endpoint, EndpointEvent},
    extension::extension_use_srtp::SrtpProtectionProfile::{
        self, Srtp_Aead_Aes_128_Gcm as GCM, Srtp_Aes128_Cm_Hmac_Sha1_80 as SHA1_80, Unsupported,
    },
};
use shared::{TransportProtocol, error::Error};
use std::{net::SocketAddr, sync::Arc, time::Instant};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const MAX_HANDSHAKE_ROUNDS: usize = 8;

/// The SRTP profiles of a peer, and whether it can do without.
type Srtp = (&'static [SrtpProtectionProfile], SrtpPolicy);

fn config(version: DtlsVersion, (profiles, policy): Srtp) -> TestResult<ConfigBuilder> {
    let provider = default_provider()?;
    let certificate = Certificate::generate_self_signed(vec!["test".into()], provider.crypto())?;
    Ok(ConfigBuilder::default()
        .with_crypto_provider(provider)
        .with_version_range(version, version)
        .with_certificates(vec![certificate])
        .with_insecure_skip_verify(true)
        .with_client_auth(ClientAuthType::RequireAnyClientCert)
        .with_srtp_protection_profiles(profiles.to_vec())
        .with_srtp_policy(policy))
}

/// Runs a handshake. Gives the profile that both sides have, or the first error.
fn handshake(
    version: DtlsVersion,
    client: Srtp,
    server: Srtp,
) -> TestResult<Result<SrtpProtectionProfile, Error>> {
    let addrs: [SocketAddr; 2] = ["127.0.0.1:44005".parse()?, "127.0.0.1:44006".parse()?];
    let now = Instant::now();
    let server = Arc::new(config(version, server)?.build(false, None)?);
    let mut peers = [
        Endpoint::new(addrs[0], TransportProtocol::UDP, None),
        Endpoint::new(addrs[1], TransportProtocol::UDP, Some(server)),
    ];
    let client = Arc::new(config(version, client)?.build(true, None)?);
    peers[0].connect(now, addrs[1], client, None)?;

    let mut is_complete = [false; 2];
    for _ in 0..MAX_HANDSHAKE_ROUNDS {
        let mut sent = false;
        for from in 0..2 {
            let to = 1 - from;
            while let Some(packet) = peers[from].poll_transmit() {
                sent = true;
                let events = peers[to].read(now, addrs[from], packet.transport.ecn, packet.message);
                match events {
                    Ok(events) => {
                        is_complete[to] |= events
                            .iter()
                            .any(|event| matches!(event, EndpointEvent::HandshakeComplete));
                    }
                    Err(err) => return Ok(Err(err)),
                }
            }
        }
        if !sent {
            break;
        }
    }
    assert_eq!(is_complete, [true; 2]);
    let profile = |peer: usize| {
        let state = peers[peer].get_connection_state(addrs[1 - peer]);
        state.expect("a connection").srtp_protection_profile()
    };
    assert_eq!(profile(0), profile(1));
    Ok(Ok(profile(0)))
}

#[test]
fn optional_srtp_allows_a_handshake_without_a_profile() -> TestResult {
    for version in [V1_2, V1_3] {
        for (client, server, expected) in [
            // No profile in common.
            (
                (&[GCM][..], Optional),
                (&[SHA1_80][..], Optional),
                Unsupported,
            ),
            // The peer does not have SRTP at all.
            ((&[GCM], Optional), (&[], Required), Unsupported),
            ((&[], Required), (&[GCM], Optional), Unsupported),
            // A profile in common is still used.
            ((&[GCM, SHA1_80], Optional), (&[SHA1_80], Optional), SHA1_80),
        ] {
            let profile = handshake(version, client, server)?;
            assert_eq!(profile, Ok(expected), "{version:?} {client:?} {server:?}");
        }
    }
    Ok(())
}

#[test]
fn one_side_that_needs_srtp_ends_the_handshake() -> TestResult {
    for version in [V1_2, V1_3] {
        for (client_policy, server_policy, expected) in [
            (Optional, Required, Error::ErrServerNoMatchingSrtpProfile),
            (Required, Optional, Error::ErrRequestedButNoSrtpExtension),
        ] {
            let result = handshake(
                version,
                (&[GCM], client_policy),
                (&[SHA1_80], server_policy),
            )?;
            assert_eq!(result, Err(expected), "{version:?}");
        }
    }
    Ok(())
}
