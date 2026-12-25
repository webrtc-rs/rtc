//! Conformance assertions for the built-in crypto providers, and for one of an application.
//!
//! The file uses only the public API of `rtc-crypto`. An author of a provider copies it into their own tests,
//! includes it as a module, and calls [`assert_provider`]. Cargo builds no test of its own from it, as it is in a
//! subfolder of `tests`.

use rtc_crypto::{
    AeadAlgorithm, BlockCipherAlgorithm, CbcAlgorithm, CryptoAlgorithm, CryptoError, HashAlgorithm,
    HmacAlgorithm, KeyExchangeAlgorithm, Mac, PublicKey, PublicKeyEncoding, RTCCrypto,
    RTCCryptoProvider, RTCRandom, RecordNumberMaskAlgorithm, SignatureScheme,
    StreamCipherAlgorithm,
};

/// The key derivation that `RTCCrypto` provides on top of the HMAC of a provider, for a comparison with the
/// provider's own.
struct ProvidedKeyDerivation<'a>(&'a dyn RTCCrypto);

impl RTCCrypto for ProvidedKeyDerivation<'_> {
    fn supports(&self, algorithm: CryptoAlgorithm) -> bool {
        self.0.supports(algorithm)
    }

    fn new_hmac(&self, algorithm: HmacAlgorithm, key: &[u8]) -> Result<Box<dyn Mac>, CryptoError> {
        self.0.new_hmac(algorithm, key)
    }
}

/// Exercises the complete initial RTC crypto contract implemented by the built-in providers.
///
/// This helper panics on a contract violation so provider authors can call it directly from a
/// normal `#[test]` function.
pub fn assert_provider(provider: &dyn RTCCryptoProvider) {
    assert_basic_capabilities(provider.crypto());
    assert_hashes_and_hmac(provider.crypto());
    assert_key_derivation(provider.crypto());
    assert_block_and_stream_ciphers(provider.crypto());
    assert_cbc(provider.crypto());
    assert_tls12_cbc(provider.crypto());
    assert_aead(provider.crypto());
    assert_record_number_mask(provider.crypto());
    assert_key_exchange(provider.crypto());
    assert_signatures(provider.crypto());
    assert_random(provider);
}

fn assert_basic_capabilities(crypto: &dyn RTCCrypto) {
    let capabilities = [
        CryptoAlgorithm::Hash(HashAlgorithm::Md5),
        CryptoAlgorithm::Hash(HashAlgorithm::Sha256),
        CryptoAlgorithm::Hmac(HmacAlgorithm::Sha1),
        CryptoAlgorithm::Hmac(HmacAlgorithm::Sha256),
        CryptoAlgorithm::BlockCipher(BlockCipherAlgorithm::Aes128),
        CryptoAlgorithm::BlockCipher(BlockCipherAlgorithm::Aes256),
        CryptoAlgorithm::StreamCipher(StreamCipherAlgorithm::Aes128Ctr),
        CryptoAlgorithm::StreamCipher(StreamCipherAlgorithm::Aes256Ctr),
        CryptoAlgorithm::Cbc(CbcAlgorithm::Aes256Cbc),
        CryptoAlgorithm::Aead(AeadAlgorithm::Aes128Gcm),
        CryptoAlgorithm::Aead(AeadAlgorithm::Aes256Gcm),
        CryptoAlgorithm::Aead(AeadAlgorithm::Aes128Ccm),
        CryptoAlgorithm::Aead(AeadAlgorithm::Aes128Ccm8),
        CryptoAlgorithm::Aead(AeadAlgorithm::ChaCha20Poly1305),
        CryptoAlgorithm::KeyExchange(KeyExchangeAlgorithm::P256),
        CryptoAlgorithm::KeyExchange(KeyExchangeAlgorithm::P384),
        CryptoAlgorithm::KeyExchange(KeyExchangeAlgorithm::X25519),
        CryptoAlgorithm::Signature(SignatureScheme::Ed25519),
        CryptoAlgorithm::Signature(SignatureScheme::EcdsaP256Sha256),
        CryptoAlgorithm::Signature(SignatureScheme::EcdsaP384Sha256),
        CryptoAlgorithm::Signature(SignatureScheme::EcdsaP384Sha384),
        CryptoAlgorithm::Signature(SignatureScheme::RsaPkcs1Sha1),
        CryptoAlgorithm::Signature(SignatureScheme::RsaPkcs1Sha256),
        CryptoAlgorithm::Signature(SignatureScheme::RsaPkcs1Sha384),
        CryptoAlgorithm::Signature(SignatureScheme::RsaPkcs1Sha512),
        CryptoAlgorithm::SigningKeyGeneration(SignatureScheme::Ed25519),
        CryptoAlgorithm::SigningKeyGeneration(SignatureScheme::EcdsaP256Sha256),
        CryptoAlgorithm::SigningKeyImport(SignatureScheme::Ed25519),
        CryptoAlgorithm::SigningKeyImport(SignatureScheme::EcdsaP256Sha256),
        CryptoAlgorithm::SigningKeyImport(SignatureScheme::RsaPkcs1Sha256),
    ];
    for capability in capabilities {
        assert!(
            crypto.supports(capability),
            "missing capability: {capability:?}"
        );
    }
    assert!(!crypto.supports(CryptoAlgorithm::SigningKeyGeneration(
        SignatureScheme::RsaPkcs1Sha256
    )));
    assert!(matches!(
        crypto.generate_signing_key(SignatureScheme::RsaPkcs1Sha256),
        Err(CryptoError::UnsupportedAlgorithm(_))
    ));
    for scheme in [
        SignatureScheme::Ed25519,
        SignatureScheme::EcdsaP256Sha256,
        SignatureScheme::RsaPkcs1Sha256,
    ] {
        assert!(matches!(
            crypto.import_signing_key(scheme, b"not a PKCS#8 key"),
            Err(CryptoError::InvalidPrivateKey)
        ));
    }
}

/// Checks hash and HMAC known-answer vectors and their error contract.
pub fn assert_hashes_and_hmac(crypto: &dyn RTCCrypto) {
    // RFC 1321, FIPS 180-4, RFC 2202, and RFC 4231 known-answer vectors.
    assert_eq!(
        crypto.hash(HashAlgorithm::Md5, b"abc").unwrap(),
        bytes("900150983cd24fb0d6963f7d28e17f72")
    );
    assert_eq!(
        crypto.hash(HashAlgorithm::Sha256, b"abc").unwrap(),
        bytes("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    );

    let key = [0x0b; 20];
    let mut sha1 = [0; 20];
    let mut sha1_mac = crypto.new_hmac(HmacAlgorithm::Sha1, &key).unwrap();
    assert_eq!(sha1_mac.output_len(), 20);
    sha1_mac.sign(&[b"Hi ", b"There"], &mut sha1).unwrap();
    assert_eq!(
        sha1.as_slice(),
        bytes("b617318655057264e28bc0b6fb378c8ef146be00")
    );

    // A keyed MAC is reusable: the second message must not be affected by the first.
    let mut repeat = [0; 20];
    sha1_mac.sign(&[b"Hi ", b"There"], &mut repeat).unwrap();
    assert_eq!(repeat, sha1, "a Mac must produce the same tag when reused");

    let mut sha256 = [0; 32];
    let mut sha256_mac = crypto.new_hmac(HmacAlgorithm::Sha256, &key).unwrap();
    sha256_mac.sign(&[b"Hi ", b"There"], &mut sha256).unwrap();
    assert_eq!(
        sha256.as_slice(),
        bytes("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
    );

    // Splitting the input across slices must not change the tag.
    let mut joined = [0; 32];
    sha256_mac.sign(&[b"Hi There"], &mut joined).unwrap();
    assert_eq!(joined, sha256, "slice boundaries must not affect the tag");

    sha256_mac.verify(&[b"Hi There"], &sha256).unwrap();
    let mut bad_tag = sha256;
    bad_tag[0] ^= 1;
    assert_eq!(
        sha256_mac.verify(&[b"Hi There"], &bad_tag),
        Err(CryptoError::AuthenticationFailed)
    );
    assert!(matches!(
        sha256_mac.sign(&[b"x"], &mut [0; 31]),
        Err(CryptoError::InvalidTagLength { .. })
    ));

    // Optional: only the SHA-384 cipher suites of TLS need it.
    if crypto.supports(CryptoAlgorithm::Hash(HashAlgorithm::Sha384)) {
        assert_eq!(
            crypto.hash(HashAlgorithm::Sha384, b"abc").unwrap(),
            bytes(concat!(
                "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed",
                "8086072ba1e7cc2358baeca134c825a7"
            ))
        );
    }
    if crypto.supports(CryptoAlgorithm::Hmac(HmacAlgorithm::Sha384)) {
        let mut sha384 = [0; 48];
        let mut sha384_mac = crypto.new_hmac(HmacAlgorithm::Sha384, &key).unwrap();
        assert_eq!(sha384_mac.output_len(), HmacAlgorithm::Sha384.output_len());
        sha384_mac.sign(&[b"Hi ", b"There"], &mut sha384).unwrap();
        assert_eq!(
            sha384.as_slice(),
            bytes(concat!(
                "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59c",
                "faea9ea9076ede7f4af152e8b2fa9cb6"
            ))
        );
        sha384_mac.verify(&[b"Hi There"], &sha384).unwrap();
    }
}

/// Checks the HKDF and TLS 1.2 PRF known-answer vectors, and that a provider with its own
/// implementation gets the same as the one built on its HMAC.
pub fn assert_key_derivation(crypto: &dyn RTCCrypto) {
    let provided = ProvidedKeyDerivation(crypto);
    let sha256 = HmacAlgorithm::Sha256;

    // RFC 5869 A.1 and A.3.
    let ikm = [0x0b; 22];
    let prk = crypto
        .hkdf_extract(sha256, &bytes("000102030405060708090a0b0c"), &ikm)
        .unwrap();
    assert_eq!(
        prk.as_ref(),
        bytes("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
    );
    let okm = crypto
        .hkdf_expand(sha256, prk.as_ref(), &bytes("f0f1f2f3f4f5f6f7f8f9"), 42)
        .unwrap();
    assert_eq!(
        okm.as_ref(),
        bytes(concat!(
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf",
            "34007208d5b887185865"
        ))
    );
    let prk = crypto.hkdf_extract(sha256, &[], &ikm).unwrap();
    let okm = crypto.hkdf_expand(sha256, prk.as_ref(), &[], 42).unwrap();
    assert_eq!(
        okm.as_ref(),
        bytes(concat!(
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d",
            "9d201395faa4b61a96c8"
        ))
    );

    // RFC 8448 §3: the server's handshake traffic secret.
    let handshake_secret =
        bytes("1dc826e93606aa6fdc0aadc12f741b01046aa6b99f691ed221a9f0ca043fbeac");
    let transcript = bytes("860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8");
    let expand_label = |prefix: &[u8], label: &[u8], context: &[u8], len| {
        crypto.hkdf_expand_label(sha256, &handshake_secret, prefix, label, context, len)
    };
    assert_eq!(
        expand_label(b"tls13 ", b"s hs traffic", &transcript, 32)
            .unwrap()
            .as_ref(),
        bytes("b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38")
    );
    // The prefix of DTLS 1.3 has no space (RFC 9147 §5.9). Made by OpenSSL.
    assert_eq!(
        expand_label(b"dtls13", b"sn", &[], 16).unwrap().as_ref(),
        bytes("659b70727b840b79cbb651e1d0ebf69d")
    );

    // The vector that TLS implementations share for P_SHA256, checked with OpenSSL.
    let output = crypto
        .tls12_prf(
            sha256,
            &bytes("9bbe436ba940f017b17652849a71db35"),
            b"test label",
            &[&bytes("a0ba9f936cda311827a6f796ffd5198c")],
            100,
        )
        .unwrap();
    assert_eq!(
        output.as_ref(),
        bytes(concat!(
            "e3f229ba727be17b8d122620557cd453c2aab21d07c3d495329b52d4e61edb5a",
            "6b301791e90d35c9c9a46b4e14baf9af0fa022f7077def17abfd3797c0564bab",
            "4fbc91666e9def9b97fce34f796789baa48082d122ee42c5a72e5a5110fff701",
            "87347b66"
        ))
    );

    // Too long an output, label or context.
    for error in [
        crypto.hkdf_expand(sha256, &[1; 32], &[], 255 * 32 + 1),
        expand_label(b"dtls13", &[b'a'; 250], &[], 16),
        expand_label(b"dtls13", b"sn", &[0; 256], 16),
    ] {
        assert!(matches!(error, Err(CryptoError::LengthOutOfRange { .. })));
    }
    crypto.hkdf_expand(sha256, &[1; 32], &[], 255 * 32).unwrap();

    if crypto.supports(CryptoAlgorithm::Hmac(HmacAlgorithm::Sha384)) {
        // Made by OpenSSL from the inputs of RFC 5869 A.1.
        let sha384 = HmacAlgorithm::Sha384;
        let prk = crypto
            .hkdf_extract(sha384, &bytes("000102030405060708090a0b0c"), &ikm)
            .unwrap();
        let okm = crypto
            .hkdf_expand(sha384, prk.as_ref(), &bytes("f0f1f2f3f4f5f6f7f8f9"), 42)
            .unwrap();
        assert_eq!(
            okm.as_ref(),
            bytes(concat!(
                "9b5097a86038b805309076a44b3a9f38063e25b516dcbf369f394cfab43685f7",
                "48b6457763e4f0204fc5"
            ))
        );
        // The vector that TLS implementations share for P_SHA384, checked with OpenSSL.
        let output = crypto
            .tls12_prf(
                sha384,
                &bytes("b80b733d6ceefcdc71566ea48e5567df"),
                b"test label",
                &[&bytes("cd665cf6a8447dd6ff8b27555edb7465")],
                148,
            )
            .unwrap();
        assert_eq!(
            output.as_ref(),
            bytes(concat!(
                "7b0c18e9ced410ed1804f2cfa34a336a1c14dffb4900bb5fd7942107e81c83cd",
                "e9ca0faa60be9fe34f82b1233c9146a0e534cb400fed2700884f9dc236f80edd",
                "8bfa961144c9e8d792eca722a7b32fc3d416d473ebc2c5fd4abfdad05d918425",
                "9b5bf8cd4d90fa0d31e2dec479e4f1a26066f2eea9a69236a3e52655c9e9aee6",
                "91c8f3a26854308d5eaa3be85e0990703d73e56f"
            ))
        );
    }

    for hash in [
        HmacAlgorithm::Sha1,
        HmacAlgorithm::Sha256,
        HmacAlgorithm::Sha384,
    ] {
        if !crypto.supports(CryptoAlgorithm::Hmac(hash)) {
            continue;
        }
        for secret_len in [0, 1, 32, 48, 65, 200] {
            let secret = vec![0x5c; secret_len];
            for len in [0, 1, 20, 32, 47, 48, 49, 300] {
                assert_eq!(
                    crypto
                        .hkdf_expand(hash, &secret, b"info", len)
                        .unwrap()
                        .as_ref(),
                    provided
                        .hkdf_expand(hash, &secret, b"info", len)
                        .unwrap()
                        .as_ref()
                );
                let seed: [&[u8]; 3] = [b"client", b"", b"server"];
                assert_eq!(
                    crypto
                        .tls12_prf(hash, &secret, b"label", &seed, len)
                        .unwrap()
                        .as_ref(),
                    provided
                        .tls12_prf(hash, &secret, b"label", &seed, len)
                        .unwrap()
                        .as_ref()
                );
            }
            assert_eq!(
                crypto
                    .hkdf_extract(hash, &secret, b"secret")
                    .unwrap()
                    .as_ref(),
                provided
                    .hkdf_extract(hash, &secret, b"secret")
                    .unwrap()
                    .as_ref()
            );
        }
    }
}

/// Checks AES block and stream-cipher known-answer vectors and malformed inputs.
pub fn assert_block_and_stream_ciphers(crypto: &dyn RTCCrypto) {
    // FIPS 197 and NIST SP 800-38A known-answer vectors.
    let mut block = bytes("00112233445566778899aabbccddeeff");
    crypto
        .block_encrypt(
            BlockCipherAlgorithm::Aes128,
            &bytes("000102030405060708090a0b0c0d0e0f"),
            &mut block,
        )
        .unwrap();
    assert_eq!(block, bytes("69c4e0d86a7b0430d8cdb78070b4c55a"));

    let mut block = bytes("00112233445566778899aabbccddeeff");
    crypto
        .block_encrypt(
            BlockCipherAlgorithm::Aes256,
            &bytes("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"),
            &mut block,
        )
        .unwrap();
    assert_eq!(block, bytes("8ea2b7ca516745bfeafc49904b496089"));

    let key = bytes("2b7e151628aed2a6abf7158809cf4f3c");
    let iv = bytes("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
    let plaintext = bytes("6bc1bee22e409f96e93d7e117393172a");
    let mut encrypted = plaintext.clone();
    crypto
        .new_stream_cipher(StreamCipherAlgorithm::Aes128Ctr, &key)
        .unwrap()
        .apply_keystream(&iv, &mut encrypted)
        .unwrap();
    assert_eq!(encrypted, bytes("874d6191b620e3261bef6864990db6ce"));
    crypto
        .new_stream_cipher(StreamCipherAlgorithm::Aes128Ctr, &key)
        .unwrap()
        .apply_keystream(&iv, &mut encrypted)
        .unwrap();
    assert_eq!(encrypted, plaintext);

    let key = bytes("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4");
    let mut encrypted = plaintext.clone();
    crypto
        .new_stream_cipher(StreamCipherAlgorithm::Aes256Ctr, &key)
        .unwrap()
        .apply_keystream(&iv, &mut encrypted)
        .unwrap();
    assert_eq!(encrypted, bytes("601ec313775789a5b7a7f504bbf3d228"));

    assert!(matches!(
        crypto.block_encrypt(BlockCipherAlgorithm::Aes128, &[0; 15], &mut [0; 16]),
        Err(CryptoError::InvalidKeyLength { .. })
    ));
    assert!(matches!(
        crypto.block_encrypt(BlockCipherAlgorithm::Aes128, &[0; 16], &mut [0; 15]),
        Err(CryptoError::OutputTooSmall { .. })
    ));
    assert!(matches!(
        crypto.new_stream_cipher(StreamCipherAlgorithm::Aes128Ctr, &[0; 15]),
        Err(CryptoError::InvalidKeyLength { .. })
    ));
    let mut stream = crypto
        .new_stream_cipher(StreamCipherAlgorithm::Aes128Ctr, &[0; 16])
        .unwrap();
    assert!(matches!(
        stream.apply_keystream(&[0; 15], &mut [0; 1]),
        Err(CryptoError::InvalidNonceLength { .. })
    ));
}

/// Checks AES-CBC known-answer vectors and malformed inputs.
pub fn assert_cbc(crypto: &dyn RTCCrypto) {
    // NIST SP 800-38A F.2.5.
    let key = bytes("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4");
    let iv = bytes("000102030405060708090a0b0c0d0e0f");
    let plaintext = bytes("6bc1bee22e409f96e93d7e117393172a");
    let mut blocks = plaintext.clone();
    let mut cipher = crypto.new_cbc(CbcAlgorithm::Aes256Cbc, &key).unwrap();
    assert_eq!(cipher.block_len(), 16);
    cipher.encrypt_blocks(&iv, &mut blocks).unwrap();
    assert_eq!(blocks, bytes("f58c4c04d6e5f1ba779eabfb5f7bfbd6"));
    cipher.decrypt_blocks(&iv, &mut blocks).unwrap();
    assert_eq!(blocks, plaintext);

    assert!(matches!(
        crypto.new_cbc(CbcAlgorithm::Aes256Cbc, &[0; 31]),
        Err(CryptoError::InvalidKeyLength { .. })
    ));
    assert!(matches!(
        cipher.encrypt_blocks(&[0; 15], &mut [0; 16]),
        Err(CryptoError::InvalidNonceLength { .. })
    ));
    assert!(matches!(
        cipher.encrypt_blocks(&[0; 16], &mut []),
        Err(CryptoError::OutputTooSmall { .. })
    ));
    assert!(matches!(
        cipher.decrypt_blocks(&[0; 16], &mut [0; 15]),
        Err(CryptoError::OutputTooSmall { .. })
    ));
}

/// Checks the TLS 1.2 CBC record protection: a known-answer vector, every length of padding, and
/// that all that is wrong with a record gives the same error.
pub fn assert_tls12_cbc(crypto: &dyn RTCCrypto) {
    let key = bytes("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4");
    let mac_key = [0x0b; 20];
    let iv = bytes("000102030405060708090a0b0c0d0e0f");
    // Epoch 1, sequence number 7, application data, DTLS 1.2.
    let header: [u8; 11] = bytes("000100000000000717fefd").try_into().unwrap();
    let mut cipher = crypto
        .new_tls12_cbc(CbcAlgorithm::Aes256Cbc, HmacAlgorithm::Sha1, &key, &mac_key)
        .unwrap();

    // Made by OpenSSL from its HMAC and AES-256-CBC.
    let mut data = b"CBC record payload".to_vec();
    cipher.seal(&iv, &header, &mut data).unwrap();
    assert_eq!(
        data,
        bytes(concat!(
            "cf2341bce77bd596b1cd56a5e410faeae9e8bcf5fe03b68e10912b28ef36f68a",
            "9de8b9c1081563f8fb294a76af363ed9"
        ))
    );
    let sealed = data.clone();
    cipher.open(&iv, &header, &mut data).unwrap();
    assert_eq!(data, b"CBC record payload");

    for len in 0..64 {
        let content = vec![0x61; len];
        let mut data = content.clone();
        cipher.seal(&iv, &header, &mut data).unwrap();
        // The least padding that fills the last block.
        assert_eq!(data.len(), (len + 20 + 1).next_multiple_of(16));
        cipher.open(&iv, &header, &mut data).unwrap();
        assert_eq!(data, content);
    }

    // What a peer can encrypt, of which `seal` makes only a part.
    let encrypt = |mut plaintext: Vec<u8>| {
        crypto
            .new_cbc(CbcAlgorithm::Aes256Cbc, &key)
            .unwrap()
            .encrypt_blocks(&iv, &mut plaintext)
            .unwrap();
        plaintext
    };
    let mac_of = |content: &[u8]| {
        let mut mac = vec![0; 20];
        let len = (content.len() as u16).to_be_bytes();
        crypto
            .new_hmac(HmacAlgorithm::Sha1, &mac_key)
            .unwrap()
            .sign(&[&header, &len, content], &mut mac)
            .unwrap();
        mac
    };
    let mut assert_rejected = |mut record: Vec<u8>| {
        assert_eq!(
            cipher.open(&iv, &header, &mut record),
            Err(CryptoError::AuthenticationFailed)
        );
    };

    // Padding may be longer than necessary, up to 255 bytes and the byte with its length, and
    // each of these bytes has to be right.
    for value in 0..=u8::MAX {
        let padding_len = usize::from(value) + 1;
        let content = vec![0x62; (20 + padding_len).next_multiple_of(16) - 20 - padding_len];
        let mut plaintext = content.clone();
        plaintext.extend_from_slice(&mac_of(&content));
        let padding_start = plaintext.len();
        plaintext.resize(padding_start + padding_len, value);

        let mut record = encrypt(plaintext.clone());
        let mut opener = crypto
            .new_tls12_cbc(CbcAlgorithm::Aes256Cbc, HmacAlgorithm::Sha1, &key, &mac_key)
            .unwrap();
        opener.open(&iv, &header, &mut record).unwrap();
        assert_eq!(record, content);

        for wrong in padding_start..plaintext.len() - 1 {
            let mut plaintext = plaintext.clone();
            plaintext[wrong] ^= 0x80;
            assert_rejected(encrypt(plaintext));
        }
    }

    // Padding that leaves no room for the MAC, or is longer than the record.
    for value in [12, 27, 31, 32, 255] {
        assert_rejected(encrypt(vec![value; 32]));
    }
    // A record as if without padding, whose length byte is wrong but whose MAC is right.
    let mut plaintext = vec![0x63; 11];
    plaintext.extend_from_slice(&mac_of(&plaintext));
    plaintext.push(1);
    assert_rejected(encrypt(plaintext));
    // Too short for a MAC, empty, and not a whole number of blocks.
    assert_rejected(encrypt(vec![0; 16]));
    assert_rejected(Vec::new());
    assert_rejected(sealed[..47].to_vec());
    // A changed ciphertext and a changed header.
    let mut changed = sealed.clone();
    changed[0] ^= 1;
    assert_rejected(changed);
    let mut other_header = header;
    other_header[7] ^= 1;
    assert_eq!(
        cipher.open(&iv, &other_header, &mut sealed.clone()),
        Err(CryptoError::AuthenticationFailed)
    );

    assert!(matches!(
        cipher.seal(&iv, &header, &mut vec![0; 1 << 16]),
        Err(CryptoError::LengthOutOfRange { .. })
    ));
    assert!(matches!(
        cipher.seal(&iv[1..], &header, &mut Vec::new()),
        Err(CryptoError::InvalidNonceLength { .. })
    ));
    assert!(matches!(
        crypto.new_tls12_cbc(
            CbcAlgorithm::Aes256Cbc,
            HmacAlgorithm::Sha1,
            &key[1..],
            &mac_key
        ),
        Err(CryptoError::InvalidKeyLength { .. })
    ));
}

/// Checks AEAD known-answer vectors, round trips, authentication failures, and malformed sizes.
pub fn assert_aead(crypto: &dyn RTCCrypto) {
    // NIST SP 800-38D, NIST SP 800-38C, and RFC 8439 known-answer vectors.
    let mut gcm = crypto.new_aead(AeadAlgorithm::Aes128Gcm, &[0; 16]).unwrap();
    let mut block = vec![0; 16];
    let mut tag = vec![0; gcm.tag_len()];
    gcm.seal_in_place(&[0; 12], &[], &mut block, &mut tag)
        .unwrap();
    assert_eq!(block, bytes("0388dace60b6a392f328c2b971b2fe78"));
    assert_eq!(tag, bytes("ab6e47d42cec13bdf53a67b21257bddf"));
    gcm.open_in_place(&[0; 12], &[], &mut block, &tag).unwrap();
    assert_eq!(block, vec![0; 16]);

    let mut gcm = crypto.new_aead(AeadAlgorithm::Aes256Gcm, &[0; 32]).unwrap();
    let mut block = vec![0; 16];
    let mut tag = vec![0; gcm.tag_len()];
    gcm.seal_in_place(&[0; 12], &[], &mut block, &mut tag)
        .unwrap();
    assert_eq!(block, bytes("cea7403d4d606b6e074ec5d3baf39d18"));
    assert_eq!(tag, bytes("d0d1c8a799996bf0265b98b5d48ab919"));

    let mut ccm8 = crypto
        .new_aead(
            AeadAlgorithm::Aes128Ccm8,
            &bytes("404142434445464748494a4b4c4d4e4f"),
        )
        .unwrap();
    let mut ccm8_buffer = bytes("202122232425262728292a2b2c2d2e2f3031323334353637");
    let mut ccm8_tag = vec![0; ccm8.tag_len()];
    ccm8.seal_in_place(
        &bytes("101112131415161718191a1b"),
        &bytes("000102030405060708090a0b0c0d0e0f10111213"),
        &mut ccm8_buffer,
        &mut ccm8_tag,
    )
    .unwrap();
    assert_eq!(
        ccm8_buffer,
        bytes("e3b201a9f5b71a7a9b1ceaeccd97e70b6176aad9a4428aa5")
    );
    assert_eq!(ccm8_tag, bytes("484392fbc1b09951"));

    let mut chacha = crypto
        .new_aead(
            AeadAlgorithm::ChaCha20Poly1305,
            &bytes("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"),
        )
        .unwrap();
    let mut chacha_buffer = bytes(concat!(
        "4c616469657320616e642047656e746c656d656e206f662074686520636c617373206f66202739393",
        "a204966204920636f756c64206f6666657220796f75206f6e6c79206f6e652074697020666f722074",
        "6865206675747572652c2073756e73637265656e20776f756c642062652069742e"
    ));
    let mut chacha_tag = vec![0; chacha.tag_len()];
    chacha
        .seal_in_place(
            &bytes("070000004041424344454647"),
            &bytes("50515253c0c1c2c3c4c5c6c7"),
            &mut chacha_buffer,
            &mut chacha_tag,
        )
        .unwrap();
    assert_eq!(
        chacha_buffer,
        bytes(concat!(
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca967128",
            "2fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fa",
            "b324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116"
        ))
    );
    assert_eq!(chacha_tag, bytes("1ae10b594f09e26a7e902ecbd0600691"));
    assert!(matches!(
        crypto.new_aead(AeadAlgorithm::Aes128Gcm, &[0; 15]),
        Err(CryptoError::InvalidKeyLength { .. })
    ));
    assert!(matches!(
        gcm.seal_in_place(&[0; 11], &[], &mut [], &mut [0; 16]),
        Err(CryptoError::InvalidNonceLength { .. })
    ));
    assert!(matches!(
        gcm.seal_in_place(&[0; 12], &[], &mut [], &mut [0; 15]),
        Err(CryptoError::InvalidTagLength { .. })
    ));

    let cases = [
        (AeadAlgorithm::Aes256Gcm, 32),
        (AeadAlgorithm::Aes128Ccm, 16),
        (AeadAlgorithm::Aes128Ccm8, 16),
        (AeadAlgorithm::ChaCha20Poly1305, 32),
    ];
    for (algorithm, key_len) in cases {
        let mut cipher = crypto.new_aead(algorithm, &vec![7; key_len]).unwrap();
        let plaintext = b"provider conformance".to_vec();
        let mut encrypted = plaintext.clone();
        let mut tag = vec![0; cipher.tag_len()];
        cipher
            .seal_in_place(&[3; 12], b"aad", &mut encrypted, &mut tag)
            .unwrap();
        assert_ne!(encrypted, plaintext);
        cipher
            .open_in_place(&[3; 12], b"aad", &mut encrypted, &tag)
            .unwrap();
        assert_eq!(encrypted, plaintext);

        let mut ciphertext = plaintext.clone();
        let mut valid_tag = vec![0; cipher.tag_len()];
        cipher
            .seal_in_place(&[3; 12], b"aad", &mut ciphertext, &mut valid_tag)
            .unwrap();

        let mut tampered = ciphertext.clone();
        tag[0] ^= 1;
        assert_eq!(
            cipher.open_in_place(&[3; 12], b"aad", &mut tampered, &tag),
            Err(CryptoError::AuthenticationFailed)
        );

        let mut wrong_aad = ciphertext.clone();
        assert_eq!(
            cipher.open_in_place(&[3; 12], b"bad", &mut wrong_aad, &valid_tag),
            Err(CryptoError::AuthenticationFailed)
        );

        let mut changed_ciphertext = ciphertext.clone();
        changed_ciphertext[0] ^= 1;
        assert_eq!(
            cipher.open_in_place(&[3; 12], b"aad", &mut changed_ciphertext, &valid_tag),
            Err(CryptoError::AuthenticationFailed)
        );

        let mut wrong_key_cipher = crypto.new_aead(algorithm, &vec![8; key_len]).unwrap();
        assert_eq!(
            wrong_key_cipher.open_in_place(&[3; 12], b"aad", &mut ciphertext, &valid_tag),
            Err(CryptoError::AuthenticationFailed)
        );
    }
}

/// Checks the DTLS 1.3 record number mask, for the algorithms the provider supports.
///
/// Optional: only DTLS 1.3 needs it.
pub fn assert_record_number_mask(crypto: &dyn RTCCrypto) {
    // RFC 9001 A.2 and A.5, whose header protection makes the same mask; AES-256 made by OpenSSL.
    for (algorithm, key, sample, mask) in [
        (
            RecordNumberMaskAlgorithm::Aes128,
            "9f50449e04a0e810283a1e9933adedd2",
            "d1b1c98dd7689fb8ec11d242b123dc9b",
            "437b",
        ),
        (
            RecordNumberMaskAlgorithm::Aes256,
            "25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4",
            "d1b1c98dd7689fb8ec11d242b123dc9b",
            "2c13",
        ),
        (
            RecordNumberMaskAlgorithm::ChaCha20,
            "25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4",
            "5e5cd55c41f69080575d7999c25a5bfb",
            "aefe",
        ),
    ] {
        if !crypto.supports(CryptoAlgorithm::RecordNumberMask(algorithm)) {
            continue;
        }
        let key = bytes(key);
        let sample: [u8; 16] = bytes(sample).try_into().unwrap();
        let mask = bytes(mask);
        let mut cipher = crypto.new_record_number_mask(algorithm, &key).unwrap();

        let mut number = [0; 2];
        cipher.apply(&sample, &mut number).unwrap();
        assert_eq!(number.as_slice(), mask);
        cipher.apply(&sample, &mut number).unwrap();
        assert_eq!(number, [0; 2], "applying the mask twice must undo it");

        let mut short = [0x5a];
        cipher.apply(&sample, &mut short).unwrap();
        assert_eq!(short, [0x5a ^ mask[0]]);

        for number in [&mut [][..], &mut [0; 3][..]] {
            assert!(matches!(
                cipher.apply(&sample, number),
                Err(CryptoError::LengthOutOfRange { .. })
            ));
        }
        assert!(matches!(
            crypto.new_record_number_mask(algorithm, &key[1..]),
            Err(CryptoError::InvalidKeyLength { .. })
        ));
    }
}

/// Checks every supported one-shot key exchange and malformed peer keys.
pub fn assert_key_exchange(crypto: &dyn RTCCrypto) {
    for algorithm in [
        KeyExchangeAlgorithm::P256,
        KeyExchangeAlgorithm::P384,
        KeyExchangeAlgorithm::X25519,
    ] {
        let left = crypto.start_key_exchange(algorithm).unwrap();
        let right = crypto.start_key_exchange(algorithm).unwrap();
        assert_eq!(left.algorithm(), algorithm);
        let left_public = left.public_key().to_vec();
        let right_public = right.public_key().to_vec();
        let left_secret = left.complete(&right_public).unwrap();
        let right_secret = right.complete(&left_public).unwrap();
        assert_eq!(left_secret.as_ref(), right_secret.as_ref());
        assert!(!left_secret.is_empty());

        let invalid = crypto.start_key_exchange(algorithm).unwrap();
        assert!(matches!(
            invalid.complete(&[0; 1]),
            Err(CryptoError::InvalidPublicKey)
        ));

        // The other side can also answer in one step.
        let client = crypto.start_key_exchange(algorithm).unwrap();
        let (public_key, secret) = crypto
            .respond_key_exchange(algorithm, client.public_key())
            .unwrap();
        let client_secret = client.complete(&public_key).unwrap();
        assert_eq!(client_secret.as_ref(), secret.as_ref());
        assert!(matches!(
            crypto.respond_key_exchange(algorithm, &[0; 1]),
            Err(CryptoError::InvalidPublicKey)
        ));
    }

    // A provider need not have the hybrid, but then it has to say so.
    let hybrid = KeyExchangeAlgorithm::X25519MlKem768;
    if crypto.supports(CryptoAlgorithm::KeyExchange(hybrid)) {
        assert_hybrid_key_exchange(crypto);
    } else {
        assert!(matches!(
            crypto.start_key_exchange(hybrid),
            Err(CryptoError::UnsupportedAlgorithm(_))
        ));
    }

    // A public key of small order gives an all-zero secret, whatever the private key. That must be
    // refused (RFC 9846 §7.4.2, RFC 8422 §5.11).
    for small_order in [[0; 32], {
        let mut one = [0; 32];
        one[0] = 1;
        one
    }] {
        let x25519 = crypto
            .start_key_exchange(KeyExchangeAlgorithm::X25519)
            .unwrap();
        assert!(matches!(
            x25519.complete(&small_order),
            Err(CryptoError::InvalidPublicKey)
        ));
    }
}

/// Checks X25519MLKEM768 (RFC 10024): the sizes of its parts, and malformed public values.
pub fn assert_hybrid_key_exchange(crypto: &dyn RTCCrypto) {
    const ENCAPSULATION_KEY: usize = 1184;
    const CIPHERTEXT: usize = 1088;
    let hybrid = KeyExchangeAlgorithm::X25519MlKem768;
    let start = || crypto.start_key_exchange(hybrid).unwrap();

    let client = start();
    assert_eq!(client.algorithm(), hybrid);
    let client_public = client.public_key().to_vec();
    assert_eq!(client_public.len(), ENCAPSULATION_KEY + 32);
    let (server_public, server_secret) =
        crypto.respond_key_exchange(hybrid, &client_public).unwrap();
    assert_eq!(server_public.len(), CIPHERTEXT + 32);
    let client_secret = client.complete(&server_public).unwrap();
    assert_eq!(client_secret.len(), 64);
    assert_eq!(client_secret.as_ref(), server_secret.as_ref());

    // Keys and secrets are new every time.
    assert_ne!(start().public_key(), client_public);
    let (_, other_secret) = crypto.respond_key_exchange(hybrid, &client_public).unwrap();
    assert_ne!(other_secret.as_ref(), server_secret.as_ref());

    let refuses_client = |public_key: &[u8]| {
        assert!(matches!(
            crypto.respond_key_exchange(hybrid, public_key),
            Err(CryptoError::InvalidPublicKey)
        ));
    };
    let refuses_server = |public_key: &[u8]| {
        assert!(matches!(
            start().complete(public_key),
            Err(CryptoError::InvalidPublicKey)
        ));
    };
    // The wrong length, also that of only one part.
    for len in [0, 32, ENCAPSULATION_KEY, ENCAPSULATION_KEY + 31] {
        refuses_client(&client_public[..len]);
    }
    refuses_client(&[client_public.as_slice(), &[0]].concat());
    for len in [0, 32, CIPHERTEXT, CIPHERTEXT + 31] {
        refuses_server(&server_public[..len]);
    }
    refuses_server(&[server_public.as_slice(), &[0]].concat());

    // Numbers in the ML-KEM key that are too big (FIPS 203 section 7.2). Each has 12 bits.
    for index in [0, ENCAPSULATION_KEY - 32 - 3] {
        let mut public_key = client_public.clone();
        public_key[index..index + 3].fill(0xff);
        refuses_client(&public_key);
    }
    // An X25519 key that gives an all-zero secret (RFC 9846 section 7.4.2).
    let mut public_key = client_public;
    public_key[ENCAPSULATION_KEY..].fill(0);
    refuses_client(&public_key);
    let mut public_key = server_public.clone();
    public_key[CIPHERTEXT..].fill(0);
    refuses_server(&public_key);

    // Another ciphertext of the right length gives another secret, but no error.
    let client = start();
    let (mut server_public, server_secret) = crypto
        .respond_key_exchange(hybrid, client.public_key())
        .unwrap();
    server_public[0] ^= 1;
    let client_secret = client.complete(&server_public).unwrap();
    assert_ne!(client_secret.as_ref(), server_secret.as_ref());
    // Only the part of ML-KEM, which comes first, is different.
    assert_ne!(client_secret.as_ref()[..32], server_secret.as_ref()[..32]);
    assert_eq!(client_secret.as_ref()[32..], server_secret.as_ref()[32..]);
}

/// Checks signing, verification, key import/export, and invalid signatures and encodings.
pub fn assert_signatures(crypto: &dyn RTCCrypto) {
    for scheme in [SignatureScheme::Ed25519, SignatureScheme::EcdsaP256Sha256] {
        assert_signing_key_round_trip(crypto, scheme);
    }
    // Optional: providers are not required to hold P-384 signing keys, but one that advertises
    // them must generate, sign, export and re-import them correctly.
    let p384 = SignatureScheme::EcdsaP384Sha384;
    if crypto.supports(CryptoAlgorithm::SigningKeyGeneration(p384))
        && crypto.supports(CryptoAlgorithm::SigningKeyImport(p384))
    {
        assert_signing_key_round_trip(crypto, p384);
    }

    assert_eq!(
        crypto.verify_signature(
            SignatureScheme::Ed25519,
            PublicKey::new(PublicKeyEncoding::SubjectPublicKeyInfoDer, &[0; 32]),
            b"message",
            &[0; 64],
        ),
        Err(CryptoError::InvalidPublicKey)
    );

    assert_verification_only_schemes(crypto);
}

fn assert_signing_key_round_trip(crypto: &dyn RTCCrypto, scheme: SignatureScheme) {
    let key = crypto.generate_signing_key(scheme).unwrap();
    let message = b"rtc-crypto provider conformance";
    let signature = key.sign(scheme, message).unwrap();
    crypto
        .verify_signature(scheme, key.public_key(), message, &signature)
        .unwrap();
    assert_eq!(
        crypto.verify_signature(scheme, key.public_key(), b"changed", &signature),
        Err(CryptoError::InvalidSignature)
    );

    let exported = key.to_pkcs8_der().unwrap().unwrap();
    let imported = crypto
        .import_signing_key(scheme, exported.as_ref())
        .unwrap();
    let imported_signature = imported.sign(scheme, message).unwrap();
    crypto
        .verify_signature(scheme, imported.public_key(), message, &imported_signature)
        .unwrap();
    assert!(matches!(
        imported.sign(SignatureScheme::RsaPkcs1Sha256, message),
        Err(CryptoError::UnsupportedAlgorithm(_))
    ));
}

fn assert_verification_only_schemes(crypto: &dyn RTCCrypto) {
    let message = b"rtc-crypto verification vector";
    let p384_public_key = bytes(concat!(
        "04c298b589fdd33f544610d13c277e0c703b2e3a72c0dfa2a81725e761614bd8c4",
        "cb80ecf40bba853f37aec2f4e13c7b5d05e7be9231d651bd1dc2848050bcd19858",
        "e448d27bf2418b350626a1f241c4914795c404aa35afab97e15e202296244a"
    ));
    let p384_signature = bytes(concat!(
        "306502302c6f36a6a01282982213b037f73ec8f935e1fcf4dc63035824c2bcb6",
        "aaa378f716d15f63df23e85d60f7d5e46c028ad1023100877055a3a8849e179",
        "ad94da98dc5125f1e78852cf9017795087b90751b99985b989786d2a537f84b08cdf7243820c313"
    ));
    crypto
        .verify_signature(
            SignatureScheme::EcdsaP384Sha384,
            PublicKey::new(PublicKeyEncoding::EcUncompressedPoint, &p384_public_key),
            message,
            &p384_signature,
        )
        .unwrap();

    let p384_sha256_public_key = bytes(
        "041e88f40d0a7fc21dc01d89951ea8598ce35f9f37bc163f102a633079ceeaa99a9298aad6e5c46100f37e915132e5df9f9cedf3e140f789934113e0f8b280e4bd0904b6f1ec10479f759b5d5f01ae1e4058ece51a073fe089680b9eee7e4d1f9e",
    );
    let p384_sha256_signature = bytes(
        "3065023100b3ede985a4270f3fe8a0177040f17b417c12d132f2f27dc3290ba14a9fcbe08b82189d4c2f82dc5f649f1d49bcbc726002306825847e994ecd3f2924e7468e285af7647825692a83fd995c749e536eff946451b3e253d706a9b848d7170761d06323",
    );
    crypto
        .verify_signature(
            SignatureScheme::EcdsaP384Sha256,
            PublicKey::new(
                PublicKeyEncoding::EcUncompressedPoint,
                &p384_sha256_public_key,
            ),
            message,
            &p384_sha256_signature,
        )
        .unwrap();

    // Optional: providers are not required to verify ECDSA P-256 with SHA-384, but one that
    // advertises it must verify it correctly.
    let p256_sha384 = SignatureScheme::EcdsaP256Sha384;
    if crypto.supports(CryptoAlgorithm::Signature(p256_sha384)) {
        let p256_sha384_public_key = bytes(concat!(
            "0460e142e0d524e7ff9ef428626cacaab8de898d8aaadfb917708d04baa2c5ea61",
            "c57e6c2decdcd4674a379b6254675e694c04e755694b0e4e8cb7a04933ffd080"
        ));
        let p256_sha384_signature = bytes(concat!(
            "304402206e25f6d1fca9b86dad25af373d88ace32b5ec9933ea9d8714dd7f22a714d6fc9",
            "0220083f03f9439ad77f69401fdce2bb7e0e4bf557f5f90e3bce65d143aefa9e4f95"
        ));
        crypto
            .verify_signature(
                p256_sha384,
                PublicKey::new(
                    PublicKeyEncoding::EcUncompressedPoint,
                    &p256_sha384_public_key,
                ),
                message,
                &p256_sha384_signature,
            )
            .unwrap();
    }

    let rsa_public_key = bytes(
        "3082010a0282010100b0f8c4868ce9bcd4d11632162c0376bb09dce2facadaa27a6d4ad01b217c0a29e036b1bfd0052254ec3d349383019d8fd2d5c895ac6790bcc6c4dfca7c26bbcf570ee3bdff70826f80e8254776d8e73b431e2bece3d7d515edd23ada88e2c7136ac796685df8a40ed38ce59eaefc2509e1b277a0363938eb8e998a3f9fd6f2ed011b969e48d89d76508904961f8d83756466eff0f1fd5e4621e8ff083fd0d6aa87b31e560c185a1862059ba0fa95f8125ac96bfc7e051c3996587dc1271bb3ebf49303314ee888ccc8441de13a59b0646d9375dfbcbd66c1435398e164bc4672fd63a2eef162a7c1ac7ddb3e9cdb68cfeacff01f036a557477b45172593727f50203010001",
    );
    let rsa_vectors = [
        (
            SignatureScheme::RsaPkcs1Sha1,
            "967636ce08cc1923f2b6fa792d2a7cd6521f4a793adb4a0f94cfc6543e483d5383a6b36dbcef3a5cfd5cc12c333ebc6a22f2d452cac61a352111247e26f5e13595f0b78a9e94be1ff7eb4ab60ef48fff3a0e8c1a70ea041f63413c7dc4a5219d2ddb8349058ce1b7d2c02eb98f285d589f858a18f6473a1d3af47de653d520ceba6825e1a1bd5a0065ef0e4d9ac5929bc1cc3ffab014081224db7e7787c67f1580913fb98a870c1355c86a33770d17f654f24dccd781f3bf8a7de29e00198a99dd2bf1a1298630da433982ae63cbf71c265abebdd003c1c2ee870f7f8ea96c465dedb158a1e2e5048763d308a69eefc91424ad0795e8320fa0e753673f657a45",
        ),
        (
            SignatureScheme::RsaPkcs1Sha256,
            "19b21fd70c4dacec4c3cc6f6aac961e4ea0fb9b5d0ee3862cc35b60849388f2f461ab4697c59c25abb251f88b1de312ced6861ed90152c911356dff768cc4eafdadaa2f8d6b5d70c630d2739f1178fe5cbaff62cee343a20bb38404d35c58d247befa486dd5a3c69affdad5bdecaab876799dd297bd9cc4700e099b92d18d8ad78b64f570e4a398b0b8e9baf9a1b01aaa873b23b7c381917f3383482b7780e0e11e734409fc18daacb0428082789f791af2c4a79d5c75cde45c201e46ae347ab7624e0137940945e174dfab59888892c25b8e10abee1a72f2f31fb3f0e8840db490ba752e1df966979f267756767c88ea0d7909145f379811412f68465e08fd2",
        ),
        (
            SignatureScheme::RsaPkcs1Sha384,
            "0095d1ef58850cbf09dd1219a8678d7fa3f8c490a4a35feb19f50d85991caf659131dc90c52f14466c429a099a53e1d5f321a49065e85f250b85e08158ee46328515acee03bd215d610ec2335e1cbd1525058b950fb8ecb5d073f9fc474613c830c1111868efc3554c2ec62d9efd4694db281a6b3e48ed68d934278f5ba9a6fb19e8d648baa6b5f48d126def83986166ed05d710d5cdccd457092649b08d5e54c5ccfe42786852c98113b78291e3e2ced51ff3ed51ddef8cb81d311a2983cc6c93f0bb583537c067c6afc63e8e4a9d15635882b14d189a217d9588a469ac1899e3adeafdd276150b1023d7b64fea94b50a9ba22cc47c0d8d6ca4faf6b23f76d0",
        ),
        (
            SignatureScheme::RsaPkcs1Sha512,
            "7373b3eaf66ba56bda1ae85a466c2f0321d15c37ce293642f6b69fddbea0e6f4dfa76dd0ba274afaabf71ba9d85198c0e75af95af6c64cb9bb304ea1ea3c04e653649891af78145b823d3ed1179fdbdc4edbedcf1eb3201b44a9a40930bf005da1bbe138dfac2d272364a991fcadcfba9093e889fa03f153771fdd51525ffae16cb2155eac8f6da49b602ae8fb34a5a131693459cacbc5adbc9b6002473732a7e205c2150bd25afe850c29845054e17d56a028d81f293b1dc634ba11a6790aa478f0f36bcc64787e356384ae90ef83c5226183afca64c9ac28c83ca803e01ff801f1ee12c806005d9f5d3562afae08e358722ca606d46d500d43901256625fc4",
        ),
    ];
    for (scheme, signature) in rsa_vectors {
        crypto
            .verify_signature(
                scheme,
                PublicKey::new(PublicKeyEncoding::RsaPkcs1Der, &rsa_public_key),
                message,
                &bytes(signature),
            )
            .unwrap();
    }

    // Optional: DTLS 1.3 needs RSASSA-PSS, DTLS 1.2 does not. Made by OpenSSL with the same key.
    let rsa_pss_vectors = [
        (
            SignatureScheme::RsaPssRsaeSha256,
            "9cc006245a5de961835f961ae47b3c4988e0c342f47b855764ede687fc8a990d20eb266fc39f851fd88264f2cdb16deaf28060488bb690765956fb7652c9b5be9261337d1f61f5398763056fca1ed1771262732c340b7361dd46da8da4dac042c4329e843638963bbfa1092760031c3f6a4d7063d32967ee765530b07efa7d3245abbbd8cf7dd5319ab728f02263e814411c2036aca84c324f4117bc980d45ece2a2b24f19453f1ef87e4b88ea521220ceda0a537b0ee063e79eb5eae0384feeaa857fdcd8fda048e82112b00a186b6a7762ea6e7ae0e8a7f3662b59646d67cdf4a8baf1e4038827f5cea9a07acd6655b57657807deb5661f8d0605562aad9f4",
        ),
        (
            SignatureScheme::RsaPssRsaeSha384,
            "882e01c5e77144718d2af4f014974cf2198bda71bc5d66a995911704a61903d59bb5ad39d2773dc7eed009cf5e44f5e034d0beb2c4168467b83b8c15c166ffc0677c3d640d7928406cebf120fae2e4e618e5c6c53c221aaf7b765f53d2053dc36e1d2a83a3e368fb534802962f8df99b3b9975f75ea1c6aadefcf6f054f4d032e020edd10143c2f037715aa9eb922c9eac10b48191e6dd9a6136c610c87fe446bf2e86bc6f18b3df2779bfdde0f1582c03702490cf585678711a06e6bfb83a653bb97479bf9db62fe9177e5fd9843c8dc075198641dee343bf79cfe5adaaf5d8f760b154838855a01fee7f4c7ab9240401ed9341ca8fa6db92669a74b6335052",
        ),
        (
            SignatureScheme::RsaPssRsaeSha512,
            "15759bc1d12ecc7ad05d1078bbd748fbc9f58629b801f3eb4f75e93c3fb65e90ca7c841dd99d4a6965bc6912669826af8c245c52a08d6554a6ccdb56f9f293faed6e4bd985c1360865085aa6074646aaf2f78a6d1dd9f05a5b28d2867f9ef60e237050baa73b5933ab1a728c5b3d9fe487117f94a919185318795c71fde19abf16187b8fd793ff751823c3157928222ca2ad5c68346412f54a0b5bce88eb7ebd126294d7d2392e77bbefe7538bd6ad0718c24d03c86796129906d35f608dc750413418cb68b5db074953eb9d547b707e374d40a91ef24601bd9a1b91fa6261686cf43b1821a76af8297b6d26e7579296944c6607c84e9dd041bca9553be9b15a",
        ),
    ];
    for (scheme, signature) in rsa_pss_vectors {
        if !crypto.supports(CryptoAlgorithm::Signature(scheme)) {
            continue;
        }
        let public_key = PublicKey::new(PublicKeyEncoding::RsaPkcs1Der, &rsa_public_key);
        crypto
            .verify_signature(scheme, public_key, message, &bytes(signature))
            .unwrap();
        // The same key and hash with the other padding is a different scheme.
        assert_eq!(
            crypto.verify_signature(scheme, public_key, message, &bytes(rsa_vectors[1].1)),
            Err(CryptoError::InvalidSignature)
        );
    }
}

/// Checks that a provider's secure random source returns fresh output.
pub fn assert_random(provider: &dyn RTCCryptoProvider) {
    let mut first = [0; 32];
    let mut second = [0; 32];
    provider.random().fill(&mut first).unwrap();
    provider.random().fill(&mut second).unwrap();
    assert_ne!(first, second);
}

/// Checks the default unsupported-operation behavior required for partial providers.
pub fn assert_unsupported_hash(crypto: &dyn RTCCrypto) {
    assert!(!crypto.supports(CryptoAlgorithm::Hash(HashAlgorithm::Sha256)));
    assert_eq!(
        crypto.hash(HashAlgorithm::Sha256, b"input"),
        Err(CryptoError::UnsupportedAlgorithm(CryptoAlgorithm::Hash(
            HashAlgorithm::Sha256
        )))
    );
}

/// Checks the provider-neutral failure returned by a deliberately failing random source.
pub fn assert_random_failure(random: &dyn RTCRandom) {
    assert_eq!(random.fill(&mut [0; 1]), Err(CryptoError::RandomnessFailed));
}

fn bytes(hex: &str) -> Vec<u8> {
    assert!(hex.len().is_multiple_of(2));
    hex.as_bytes()
        .chunks_exact(2)
        .map(|pair| (nibble(pair[0]) << 4) | nibble(pair[1]))
        .collect()
}

fn nibble(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        _ => panic!("invalid hexadecimal test vector"),
    }
}
