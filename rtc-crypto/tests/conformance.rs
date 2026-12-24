#![cfg(any(feature = "crypto-ring", feature = "crypto-aws-lc-rs"))]

#[allow(dead_code)]
#[path = "support/conformance.rs"]
mod conformance;

#[cfg(feature = "crypto-ring")]
#[test]
fn ring_provider_conforms() {
    conformance::assert_provider(&rtc_crypto::providers::RingProvider::new());
}

#[cfg(feature = "crypto-aws-lc-rs")]
#[test]
fn aws_lc_rs_provider_conforms() {
    conformance::assert_provider(&rtc_crypto::providers::AwsLcRsProvider::new());
}

/// P-384 signing keys are optional in the conformance suite, but the built-in providers must
/// support them: `rtc-dtls` imports P-384 certificate keys through them.
#[cfg(any(feature = "crypto-ring", feature = "crypto-aws-lc-rs"))]
fn assert_p384_signing_keys(crypto: &dyn rtc_crypto::RTCCrypto) {
    use rtc_crypto::{CryptoAlgorithm, SignatureScheme};
    let p384 = SignatureScheme::EcdsaP384Sha384;
    assert!(crypto.supports(CryptoAlgorithm::SigningKeyGeneration(p384)));
    assert!(crypto.supports(CryptoAlgorithm::SigningKeyImport(p384)));
    let key = crypto.generate_signing_key(p384).unwrap();
    assert!(key.supports(p384));
    assert!(!key.supports(SignatureScheme::EcdsaP256Sha256));
    // A SEC1 uncompressed P-384 point is 1 + 48 + 48 bytes.
    assert_eq!(key.public_key().bytes.len(), 97);
}

#[cfg(feature = "crypto-ring")]
#[test]
fn ring_provider_holds_p384_signing_keys() {
    use rtc_crypto::RTCCryptoProvider;
    assert_p384_signing_keys(rtc_crypto::providers::RingProvider::new().crypto());
}

#[cfg(feature = "crypto-aws-lc-rs")]
#[test]
fn aws_lc_rs_provider_holds_p384_signing_keys() {
    use rtc_crypto::RTCCryptoProvider;
    assert_p384_signing_keys(rtc_crypto::providers::AwsLcRsProvider::new().crypto());
}

/// Verifying ECDSA P-256 with SHA-384 is optional in the conformance suite, but the built-in
/// providers must support it: `rtc-dtls` verifies a P-256 peer certificate that signs with
/// SHA-384 through them.
#[cfg(any(feature = "crypto-ring", feature = "crypto-aws-lc-rs"))]
fn assert_p256_sha384_verification(crypto: &dyn rtc_crypto::RTCCrypto) {
    use rtc_crypto::{CryptoAlgorithm, SignatureScheme};
    assert!(crypto.supports(CryptoAlgorithm::Signature(SignatureScheme::EcdsaP256Sha384)));
}

#[cfg(feature = "crypto-ring")]
#[test]
fn ring_provider_verifies_ecdsa_p256_sha384() {
    use rtc_crypto::RTCCryptoProvider;
    assert_p256_sha384_verification(rtc_crypto::providers::RingProvider::new().crypto());
}

#[cfg(feature = "crypto-aws-lc-rs")]
#[test]
fn aws_lc_rs_provider_verifies_ecdsa_p256_sha384() {
    use rtc_crypto::RTCCryptoProvider;
    assert_p256_sha384_verification(rtc_crypto::providers::AwsLcRsProvider::new().crypto());
}

/// What DTLS 1.3 uses beyond DTLS 1.2 is optional in the conformance suite, but the built-in
/// providers must support all of it.
#[cfg(any(feature = "crypto-ring", feature = "crypto-aws-lc-rs"))]
fn assert_dtls13_algorithms(crypto: &dyn rtc_crypto::RTCCrypto) {
    use rtc_crypto::{
        CryptoAlgorithm, HashAlgorithm, HmacAlgorithm, RecordNumberMaskAlgorithm, SignatureScheme,
    };
    for algorithm in [
        CryptoAlgorithm::Hash(HashAlgorithm::Sha384),
        CryptoAlgorithm::Hmac(HmacAlgorithm::Sha384),
        CryptoAlgorithm::RecordNumberMask(RecordNumberMaskAlgorithm::Aes128),
        CryptoAlgorithm::RecordNumberMask(RecordNumberMaskAlgorithm::Aes256),
        CryptoAlgorithm::RecordNumberMask(RecordNumberMaskAlgorithm::ChaCha20),
        CryptoAlgorithm::Signature(SignatureScheme::RsaPssRsaeSha256),
        CryptoAlgorithm::Signature(SignatureScheme::RsaPssRsaeSha384),
        CryptoAlgorithm::Signature(SignatureScheme::RsaPssRsaeSha512),
        CryptoAlgorithm::SigningKeyImport(SignatureScheme::RsaPssRsaeSha256),
        CryptoAlgorithm::SigningKeyImport(SignatureScheme::RsaPssRsaeSha384),
        CryptoAlgorithm::SigningKeyImport(SignatureScheme::RsaPssRsaeSha512),
    ] {
        assert!(crypto.supports(algorithm), "missing {algorithm:?}");
    }
}

#[cfg(feature = "crypto-ring")]
#[test]
fn ring_provider_supports_dtls13() {
    use rtc_crypto::RTCCryptoProvider;
    assert_dtls13_algorithms(rtc_crypto::providers::RingProvider::new().crypto());
}

#[cfg(feature = "crypto-aws-lc-rs")]
#[test]
fn aws_lc_rs_provider_supports_dtls13() {
    use rtc_crypto::RTCCryptoProvider;
    assert_dtls13_algorithms(rtc_crypto::providers::AwsLcRsProvider::new().crypto());
}
