#![cfg(any(feature = "crypto-ring", feature = "crypto-aws-lc-rs"))]

use rtc_crypto::{RTCCryptoProvider, SignatureScheme};

#[cfg(feature = "crypto-ring")]
#[test]
fn ring_imports_and_uses_rsa_pkcs8() {
    assert_rsa_import(&rtc_crypto::providers::RingProvider::new());
}

#[cfg(feature = "crypto-aws-lc-rs")]
#[test]
fn aws_lc_rs_imports_and_uses_rsa_pkcs8() {
    assert_rsa_import(&rtc_crypto::providers::AwsLcRsProvider::new());
}

fn assert_rsa_import(provider: &dyn RTCCryptoProvider) {
    let pkcs8 = pem::parse(include_str!("data/rsa-2048.pkcs8.pem"))
        .unwrap()
        .into_contents();
    const SCHEMES: [SignatureScheme; 4] = [
        SignatureScheme::RsaPkcs1Sha256,
        SignatureScheme::RsaPssRsaeSha256,
        SignatureScheme::RsaPssRsaeSha384,
        SignatureScheme::RsaPssRsaeSha512,
    ];
    // Whichever scheme the key was imported for, it signs with all of them.
    for imported_for in SCHEMES {
        let key = provider
            .crypto()
            .import_signing_key(imported_for, &pkcs8)
            .unwrap();
        let message = b"RSA PKCS#8 import conformance";
        for scheme in SCHEMES {
            assert!(key.supports(scheme));
            let signature = key.sign(scheme, message).unwrap();
            for verified_as in SCHEMES {
                let verified = provider.crypto().verify_signature(
                    verified_as,
                    key.public_key(),
                    message,
                    &signature,
                );
                assert_eq!(verified.is_ok(), verified_as == scheme);
            }
        }
        assert!(!key.supports(SignatureScheme::RsaPkcs1Sha1));
        assert!(!key.supports(SignatureScheme::EcdsaP256Sha256));
        assert_eq!(
            key.to_pkcs8_der().unwrap().unwrap().as_ref(),
            pkcs8.as_slice()
        );
    }
}
