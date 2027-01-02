//! The secrets of a handshake with a pre-shared key are zeroized before their memory is freed.

use crypto::{HmacAlgorithm, SecretVec, default_provider};
use rtc_dtls::{
    cipher_suite::CipherSuiteId,
    config::{ConfigBuilder, ExtendedMasterSecretType},
    endpoint::{Endpoint, EndpointEvent},
};
use shared::TransportProtocol;
use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::{Cell, RefCell},
    net::SocketAddr,
    sync::Arc,
    time::Instant,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const PSK: [u8; 16] = *b"a pre-shared key";

thread_local! {
    static IS_KEEPING: Cell<bool> = const { Cell::new(false) };
    static FREED: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
}

/// Keeps what is in each block that this thread frees while `IS_KEEPING`.
struct KeepFreed;

// SAFETY: `System` does the work. `realloc` is the default one, which frees the old block here.
unsafe impl GlobalAlloc for KeepFreed {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: as the caller promises. Zeroed, so that the whole block can be read later.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        // Not for the blocks that keeping itself frees.
        if IS_KEEPING.try_with(|keeping| keeping.replace(false)) == Ok(true) {
            // SAFETY: the block has this size, and `alloc` has initialized it.
            let freed = unsafe { std::slice::from_raw_parts(block, layout.size()) }.to_vec();
            FREED.with_borrow_mut(|blocks| blocks.push(freed));
            IS_KEEPING.set(true);
        }
        // SAFETY: as the caller promises.
        unsafe { System.dealloc(block, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: KeepFreed = KeepFreed;

/// What is in the blocks that `call` frees.
fn freed_by<T>(call: impl FnOnce() -> T) -> (T, Vec<Vec<u8>>) {
    IS_KEEPING.set(true);
    let result = call();
    IS_KEEPING.set(false);
    (result, FREED.take())
}

fn count(blocks: &[Vec<u8>], secret: &[u8]) -> usize {
    let has_secret = |block: &&Vec<u8>| block.windows(secret.len()).any(|part| part == secret);
    blocks.iter().filter(has_secret).count()
}

/// The random value of a ClientHello or ServerHello, which are not encrypted.
fn random(datagram: &[u8], hello: u8) -> Option<Vec<u8>> {
    const RECORD_HEADER: usize = 13;
    const HANDSHAKE_HEADER: usize = 12;
    let start = RECORD_HEADER + HANDSHAKE_HEADER + 2;
    (datagram[0] == 22 && datagram[RECORD_HEADER] == hello)
        .then(|| datagram[start..start + 32].to_vec())
}

#[test]
fn a_freed_secret_is_noticed() {
    let ((), freed) = freed_by(|| drop(PSK.to_vec()));
    assert_eq!(1, count(&freed, &PSK));
    let ((), freed) = freed_by(|| drop(SecretVec::new(PSK.to_vec())));
    assert_eq!((1, 0), (freed.len(), count(&freed, &PSK)));
}

#[test]
fn secrets_of_a_psk_handshake_are_zeroized() -> TestResult {
    let provider = default_provider()?;
    // Without the extended master secret, the two random values are enough to compute the secrets.
    let configuration = ConfigBuilder::default()
        .with_crypto_provider(provider.clone())
        .with_cipher_suites(vec![CipherSuiteId::Tls_Psk_With_Aes_128_Gcm_Sha256])
        .with_extended_master_secret(ExtendedMasterSecretType::Disable)
        .with_psk(Some(Arc::new(|_| Ok(PSK.to_vec()))))
        .with_psk_identity_hint(Some(b"rtc-dtls-test".to_vec()));
    let client_addr: SocketAddr = "127.0.0.1:44031".parse()?;
    let server_addr: SocketAddr = "127.0.0.1:44032".parse()?;
    let mut client = Endpoint::new(client_addr, TransportProtocol::UDP, None);
    let mut server = Endpoint::new(
        server_addr,
        TransportProtocol::UDP,
        Some(Arc::new(configuration.clone().build(false, None)?)),
    );
    let client_configuration = Arc::new(configuration.build(true, None)?);
    let now = Instant::now();

    let (mut client_random, mut server_random) = (vec![], vec![]);
    let (completed, mut freed) = freed_by(|| -> Result<_, Box<dyn std::error::Error>> {
        let mut completed = (false, false);
        let is_complete = |event: &EndpointEvent| matches!(event, EndpointEvent::HandshakeComplete);
        client.connect(now, server_addr, client_configuration, None)?;
        for _ in 0..8 {
            while let Some(packet) = client.poll_transmit() {
                if let Some(random) = random(&packet.message, 1) {
                    client_random = random;
                }
                let events = server.read(now, client_addr, None, packet.message)?;
                completed.1 |= events.iter().any(is_complete);
            }
            while let Some(packet) = server.poll_transmit() {
                if let Some(random) = random(&packet.message, 2) {
                    server_random = random;
                }
                let events = client.read(now, server_addr, None, packet.message)?;
                completed.0 |= events.iter().any(is_complete);
            }
        }
        Ok(completed)
    });
    assert_eq!((true, true), completed?);

    // RFC 4279 section 2, and RFC 5246 sections 8.1 and 6.3.
    let pre_master_secret = [&[0, 16][..], &[0; 16], &[0, 16], &PSK].concat();
    let prf = |secret: &[u8], label: &[u8], seed: &[&[u8]], length| {
        let crypto = provider.crypto();
        crypto.tls12_prf(HmacAlgorithm::Sha256, secret, label, seed, length)
    };
    let seed = [&client_random[..], &server_random];
    let master_secret = prf(&pre_master_secret, b"master secret", &seed, 48)?;
    let seed = [&server_random[..], &client_random];
    let keys = prf(master_secret.as_ref(), b"key expansion", &seed, 40)?;
    // These are in use until the connection ends, in the crypto library.
    assert_eq!(0, count(&freed, &keys.as_ref()[..16]), "client write key");
    assert_eq!(0, count(&freed, &keys.as_ref()[16..32]), "server write key");

    let (_, freed_at_the_end) = freed_by(|| drop((client, server)));
    freed.extend(freed_at_the_end);
    assert_eq!(0, count(&freed, &PSK), "pre-shared key");
    assert_eq!(0, count(&freed, master_secret.as_ref()), "master secret");
    Ok(())
}
