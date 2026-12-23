# rtc-crypto

`rtc-crypto` provides the provider-neutral cryptographic operations used by the webrtc-rs RTC stack. Applications can use a built-in Ring or AWS-LC-RS provider, or implement the public provider traits without registration or sealing.

The crate owns primitives and opaque keyed state. DTLS, SRTP, STUN, certificate policy, and wire-format composition remain in their protocol crates.

Enable `test-support` to run the reusable provider conformance suite from a downstream provider's tests.

```rust
#[test]
fn provider_conforms() {
    let provider = MyProvider::new();
    rtc_crypto::conformance::assert_provider(&provider);
}
```

A provider needs only the algorithms that its application uses, and `RTCCrypto::supports` tells which those are. DTLS 1.3 needs more than DTLS 1.2:

| For DTLS 1.3 | Without it |
|---|---|
| `new_record_number_mask` for the cipher of a suite | That suite is not offered |
| SHA-384 and HMAC-SHA-384 | `TLS_AES_256_GCM_SHA384` is not offered |
| RSA-PSS signatures | An RSA certificate cannot be used |
| `KeyExchangeAlgorithm::X25519MlKem768` with `respond_key_exchange` | The hybrid key exchange is not offered |

HKDF, the TLS 1.2 PRF and the CBC record protection of TLS 1.2 have default implementations on top of the provider's HMAC and CBC. The Ring provider takes ML-KEM from the `ml-kem` crate, which has not been audited. It is only used together with X25519 from Ring.

Partial providers can invoke the public operation-family helpers that match their advertised capabilities. The feature adds no built-in backend, so a downstream provider can test with `default-features = false, features = ["test-support"]`.

The `ring` and `aws-lc-rs` features are additive. Ring is the default when enabled, including builds that enable both backends. With neither backend enabled, applications construct their own `Arc<dyn RTCCryptoProvider>` and `default_provider()` returns `CryptoError::NoDefaultProvider`.
