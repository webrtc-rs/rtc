#![no_main]
use libfuzzer_sys::fuzz_target;
use rtc_dtls::config::{ConfigBuilder, DtlsVersion, HandshakeConfig};
use rtc_dtls::crypto::Certificate;
use rtc_dtls::crypto_provider::default_provider;
use rtc_dtls::endpoint::Endpoint;
use shared::TransportProtocol;
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

fn configs() -> &'static [Arc<HandshakeConfig>; 2] {
    static CONFIGS: OnceLock<[Arc<HandshakeConfig>; 2]> = OnceLock::new();
    CONFIGS.get_or_init(|| {
        [true, false].map(|is_client| {
            let provider = default_provider().expect("a built-in crypto provider");
            let names = vec!["localhost".to_owned()];
            let certificate = Certificate::generate_self_signed(names, provider.crypto());
            let config = ConfigBuilder::default()
                .with_crypto_provider(provider)
                .with_version_range(DtlsVersion::V1_2, DtlsVersion::V1_3)
                .with_certificates(vec![certificate.expect("a certificate")])
                .with_insecure_skip_verify(true)
                .build(is_client, None);
            Arc::new(config.expect("a valid configuration"))
        })
    })
}

// A handshake between two endpoints that allow both versions. The first byte says how many datagrams
// arrive as they are. The input comes before the next one, and then the handshake goes on.
fuzz_target!(|data: &[u8]| {
    let Some((&intact, forged)) = data.split_first() else {
        return;
    };
    let addresses = [5001, 5002].map(|port| SocketAddr::from(([127, 0, 0, 1], port)));
    let [client, server] = configs();
    let mut now = Instant::now();
    let mut endpoints = [
        Endpoint::new(addresses[0], TransportProtocol::UDP, None),
        Endpoint::new(addresses[1], TransportProtocol::UDP, Some(server.clone())),
    ];
    let _ = endpoints[0].connect(now, addresses[1], client.clone(), None);

    let mut count = 0;
    for _ in 0..20 {
        for from in 0..2 {
            let to = 1 - from;
            while let Some(packet) = endpoints[from].poll_transmit() {
                if count == usize::from(intact % 16) {
                    let _ = endpoints[to].read(now, addresses[from], None, forged.into());
                }
                count += 1;
                let _ = endpoints[to].read(now, addresses[from], None, packet.message);
            }
        }
        now += Duration::from_secs(1);
        for from in 0..2 {
            let _ = endpoints[from].handle_timeout(addresses[1 - from], now);
        }
    }
});
