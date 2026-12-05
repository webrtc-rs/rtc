#![cfg(feature = "test-support")]

#[cfg(feature = "crypto-ring")]
#[test]
fn ring_provider_conforms() {
    rtc_crypto::conformance::assert_provider(&rtc_crypto::providers::RingProvider::new());
}

#[cfg(feature = "crypto-aws-lc-rs")]
#[test]
fn aws_lc_rs_provider_conforms() {
    rtc_crypto::conformance::assert_provider(&rtc_crypto::providers::AwsLcRsProvider::new());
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
