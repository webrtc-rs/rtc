use std::sync::Arc;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{self, KeyPair};
use aws_lc_rs::{aead, agreement, digest, hkdf, hmac, kem, tls_prf};

use crate::common;
use crate::hybrid;
use crate::kdf;
use crate::{
    ActiveKeyExchange, AeadAlgorithm, AeadCipher, BlockCipherAlgorithm, CbcAlgorithm, CbcCipher,
    CryptoAlgorithm, CryptoError, HashAlgorithm, HmacAlgorithm, KeyExchangeAlgorithm, Mac,
    PublicKey, PublicKeyEncoding, RTCCrypto, RTCCryptoProvider, RTCRandom, RecordNumberMask,
    RecordNumberMaskAlgorithm, SecretVec, SignatureScheme, SigningKey, StreamCipher,
    StreamCipherAlgorithm, constant_time_eq,
};

/// The built-in AWS-LC-RS provider bundle.
#[derive(Default)]
pub struct AwsLcRsProvider {
    crypto: AwsLcRsCrypto,
    random: AwsLcRsRandom,
}

impl AwsLcRsProvider {
    /// Creates an AWS-LC-RS provider.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            crypto: AwsLcRsCrypto,
            random: AwsLcRsRandom,
        }
    }
}

impl RTCCryptoProvider for AwsLcRsProvider {
    fn name(&self) -> &'static str {
        "aws-lc-rs"
    }

    fn crypto(&self) -> &dyn RTCCrypto {
        &self.crypto
    }

    fn random(&self) -> &dyn RTCRandom {
        &self.random
    }
}

/// AWS-LC-RS-backed operations, with RustCrypto fallbacks for primitives that are not exposed by
/// its stable high-level API: MD5, AES block/CTR/CBC, and AES-CCM.
#[derive(Default)]
#[non_exhaustive]
pub struct AwsLcRsCrypto;

/// AWS-LC-RS's operating-system-backed secure random source.
#[derive(Default)]
#[non_exhaustive]
pub struct AwsLcRsRandom;

impl RTCRandom for AwsLcRsRandom {
    fn fill(&self, output: &mut [u8]) -> Result<(), CryptoError> {
        common::fill_random(output)
    }
}

impl RTCCrypto for AwsLcRsCrypto {
    fn supports(&self, algorithm: CryptoAlgorithm) -> bool {
        matches!(
            algorithm,
            CryptoAlgorithm::Hash(
                HashAlgorithm::Md5 | HashAlgorithm::Sha256 | HashAlgorithm::Sha384
            ) | CryptoAlgorithm::Hmac(
                HmacAlgorithm::Sha1 | HmacAlgorithm::Sha256 | HmacAlgorithm::Sha384
            ) | CryptoAlgorithm::Aead(
                AeadAlgorithm::Aes128Gcm
                    | AeadAlgorithm::Aes256Gcm
                    | AeadAlgorithm::Aes128Ccm
                    | AeadAlgorithm::Aes128Ccm8
                    | AeadAlgorithm::ChaCha20Poly1305,
            ) | CryptoAlgorithm::StreamCipher(
                StreamCipherAlgorithm::Aes128Ctr | StreamCipherAlgorithm::Aes256Ctr,
            ) | CryptoAlgorithm::BlockCipher(
                BlockCipherAlgorithm::Aes128 | BlockCipherAlgorithm::Aes256,
            ) | CryptoAlgorithm::Cbc(CbcAlgorithm::Aes256Cbc)
                | CryptoAlgorithm::RecordNumberMask(
                    RecordNumberMaskAlgorithm::Aes128
                        | RecordNumberMaskAlgorithm::Aes256
                        | RecordNumberMaskAlgorithm::ChaCha20,
                )
                | CryptoAlgorithm::KeyExchange(
                    KeyExchangeAlgorithm::P256
                        | KeyExchangeAlgorithm::P384
                        | KeyExchangeAlgorithm::X25519
                        | KeyExchangeAlgorithm::X25519MlKem768,
                )
                | CryptoAlgorithm::Signature(
                    SignatureScheme::Ed25519
                        | SignatureScheme::EcdsaP256Sha256
                        | SignatureScheme::EcdsaP256Sha384
                        | SignatureScheme::EcdsaP384Sha256
                        | SignatureScheme::EcdsaP384Sha384
                        | SignatureScheme::RsaPkcs1Sha1
                        | SignatureScheme::RsaPkcs1Sha256
                        | SignatureScheme::RsaPkcs1Sha384
                        | SignatureScheme::RsaPkcs1Sha512
                        | SignatureScheme::RsaPssRsaeSha256
                        | SignatureScheme::RsaPssRsaeSha384
                        | SignatureScheme::RsaPssRsaeSha512,
                )
                | CryptoAlgorithm::SigningKeyGeneration(
                    SignatureScheme::Ed25519
                        | SignatureScheme::EcdsaP256Sha256
                        | SignatureScheme::EcdsaP384Sha384,
                )
                | CryptoAlgorithm::SigningKeyImport(
                    SignatureScheme::Ed25519
                        | SignatureScheme::EcdsaP256Sha256
                        | SignatureScheme::EcdsaP384Sha384
                        | SignatureScheme::RsaPkcs1Sha256
                        | SignatureScheme::RsaPssRsaeSha256
                        | SignatureScheme::RsaPssRsaeSha384
                        | SignatureScheme::RsaPssRsaeSha512,
                )
        )
    }

    fn hash(&self, algorithm: HashAlgorithm, data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        match algorithm {
            HashAlgorithm::Md5 => Ok(common::md5(data)),
            HashAlgorithm::Sha256 => Ok(digest::digest(&digest::SHA256, data).as_ref().to_vec()),
            HashAlgorithm::Sha384 => Ok(digest::digest(&digest::SHA384, data).as_ref().to_vec()),
        }
    }

    fn new_hmac(&self, algorithm: HmacAlgorithm, key: &[u8]) -> Result<Box<dyn Mac>, CryptoError> {
        Ok(Box::new(AwsLcRsHmac {
            key: hmac::Key::new(hmac_algorithm(algorithm), key),
            output_len: algorithm.output_len(),
        }))
    }

    fn hkdf_expand(
        &self,
        hash: HmacAlgorithm,
        secret: &[u8],
        info: &[u8],
        len: usize,
    ) -> Result<SecretVec, CryptoError> {
        let algorithm = hkdf_algorithm(hash);
        // The backend panics on a key longer than its longest hash, and takes no empty output.
        if secret.len() > MAX_HKDF_KEY_LEN || len == 0 {
            return kdf::hkdf_expand(self, hash, secret, info, len);
        }
        let mut output = SecretVec::new(vec![0; len]);
        hkdf::Prk::new_less_safe(algorithm, secret)
            .expand(&[info], HkdfLen(len))
            .and_then(|okm| okm.fill(output.as_mut()))
            .map_err(|_| CryptoError::LengthOutOfRange {
                maximum: 255 * hash.output_len(),
                actual: len,
            })?;
        Ok(output)
    }

    fn tls12_prf(
        &self,
        hash: HmacAlgorithm,
        secret: &[u8],
        label: &[u8],
        seed: &[&[u8]],
        len: usize,
    ) -> Result<SecretVec, CryptoError> {
        let algorithm = match hash {
            HmacAlgorithm::Sha256 => &tls_prf::P_SHA256,
            HmacAlgorithm::Sha384 => &tls_prf::P_SHA384,
            _ => return kdf::tls12_prf(self, hash, secret, label, seed, len),
        };
        // The backend takes neither an empty secret nor an empty output.
        if secret.is_empty() || len == 0 {
            return kdf::tls12_prf(self, hash, secret, label, seed, len);
        }
        tls_prf::Secret::new(algorithm, secret)
            .and_then(|secret| secret.derive(label, &seed.concat(), len))
            .map(|output| SecretVec::new(output.as_ref().to_vec()))
            .map_err(|_| CryptoError::Provider("TLS 1.2 key derivation failed".into()))
    }

    fn block_encrypt(
        &self,
        algorithm: BlockCipherAlgorithm,
        key: &[u8],
        block: &mut [u8],
    ) -> Result<(), CryptoError> {
        common::block_encrypt(algorithm, key, block)
    }

    fn new_stream_cipher(
        &self,
        algorithm: StreamCipherAlgorithm,
        key: &[u8],
    ) -> Result<Box<dyn StreamCipher>, CryptoError> {
        common::new_stream_cipher(algorithm, key)
    }

    fn new_aead(
        &self,
        algorithm: AeadAlgorithm,
        key: &[u8],
    ) -> Result<Box<dyn AeadCipher>, CryptoError> {
        match algorithm {
            AeadAlgorithm::Aes128Ccm | AeadAlgorithm::Aes128Ccm8 => common::new_ccm(algorithm, key),
            AeadAlgorithm::Aes128Gcm => AwsLcRsAead::create(&aead::AES_128_GCM, key),
            AeadAlgorithm::Aes256Gcm => AwsLcRsAead::create(&aead::AES_256_GCM, key),
            AeadAlgorithm::ChaCha20Poly1305 => AwsLcRsAead::create(&aead::CHACHA20_POLY1305, key),
        }
    }

    fn new_cbc(
        &self,
        algorithm: CbcAlgorithm,
        key: &[u8],
    ) -> Result<Box<dyn CbcCipher>, CryptoError> {
        common::new_cbc(algorithm, key)
    }

    fn new_record_number_mask(
        &self,
        algorithm: RecordNumberMaskAlgorithm,
        key: &[u8],
    ) -> Result<Box<dyn RecordNumberMask>, CryptoError> {
        let algorithm = match algorithm {
            RecordNumberMaskAlgorithm::Aes128 => &aead::quic::AES_128,
            RecordNumberMaskAlgorithm::Aes256 => &aead::quic::AES_256,
            RecordNumberMaskAlgorithm::ChaCha20 => &aead::quic::CHACHA20,
        };
        common::check_key_len(algorithm.key_len(), key.len())?;
        let key = aead::quic::HeaderProtectionKey::new(algorithm, key)
            .map_err(|_| CryptoError::InvalidPrivateKey)?;
        Ok(Box::new(AwsLcRsRecordNumberMask { key }))
    }

    fn start_key_exchange(
        &self,
        algorithm: KeyExchangeAlgorithm,
    ) -> Result<Box<dyn ActiveKeyExchange>, CryptoError> {
        if algorithm == KeyExchangeAlgorithm::X25519MlKem768 {
            let x25519 = AwsLcRsKeyExchange::start(KeyExchangeAlgorithm::X25519)?;
            return start_hybrid(x25519);
        }
        AwsLcRsKeyExchange::start(algorithm)
    }

    fn respond_key_exchange(
        &self,
        algorithm: KeyExchangeAlgorithm,
        peer_public_key: &[u8],
    ) -> Result<(Vec<u8>, SecretVec), CryptoError> {
        if algorithm == KeyExchangeAlgorithm::X25519MlKem768 {
            let x25519 = AwsLcRsKeyExchange::start(KeyExchangeAlgorithm::X25519)?;
            return hybrid::respond(peer_public_key, encapsulate, x25519);
        }
        let exchange = AwsLcRsKeyExchange::start(algorithm)?;
        let public_key = exchange.public_key().to_vec();
        Ok((public_key, exchange.complete(peer_public_key)?))
    }

    fn generate_signing_key(
        &self,
        scheme: SignatureScheme,
    ) -> Result<Arc<dyn SigningKey>, CryptoError> {
        AwsLcRsSigningKey::generate(scheme)
    }

    fn import_signing_key(
        &self,
        scheme: SignatureScheme,
        pkcs8_der: &[u8],
    ) -> Result<Arc<dyn SigningKey>, CryptoError> {
        AwsLcRsSigningKey::import(scheme, pkcs8_der)
    }

    fn verify_signature(
        &self,
        scheme: SignatureScheme,
        public_key: PublicKey<'_>,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        verify_public_key_encoding(scheme, public_key.encoding)?;
        signature::UnparsedPublicKey::new(verification_algorithm(scheme), public_key.bytes)
            .verify(message, signature)
            .map_err(|_| CryptoError::InvalidSignature)
    }
}

/// A keyed HMAC holding an `aws_lc_rs::hmac::Key`.
///
/// `Key::new` performs the ipad/opad derivation; `Context::with_key` only clones the resulting
/// state. Keeping the key here is what moves that derivation off the per-packet path.
struct AwsLcRsHmac {
    key: hmac::Key,
    output_len: usize,
}

impl Mac for AwsLcRsHmac {
    fn output_len(&self) -> usize {
        self.output_len
    }

    fn sign(&mut self, input: &[&[u8]], output: &mut [u8]) -> Result<(), CryptoError> {
        common::check_tag_len(self.output_len, output.len())?;
        let mut context = hmac::Context::with_key(&self.key);
        for part in input {
            context.update(part);
        }
        output.copy_from_slice(context.sign().as_ref());
        Ok(())
    }

    fn verify(&mut self, input: &[&[u8]], expected: &[u8]) -> Result<(), CryptoError> {
        common::check_tag_len(self.output_len, expected.len())?;
        let mut actual = vec![0; self.output_len];
        self.sign(input, &mut actual)?;
        if constant_time_eq(&actual, expected) {
            Ok(())
        } else {
            Err(CryptoError::AuthenticationFailed)
        }
    }
}

fn hmac_algorithm(algorithm: HmacAlgorithm) -> hmac::Algorithm {
    match algorithm {
        HmacAlgorithm::Sha1 => hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
        HmacAlgorithm::Sha256 => hmac::HMAC_SHA256,
        HmacAlgorithm::Sha384 => hmac::HMAC_SHA384,
    }
}

/// The longest key [`hkdf::Prk::new_less_safe`] accepts: the output length of SHA-512.
const MAX_HKDF_KEY_LEN: usize = 64;

fn hkdf_algorithm(algorithm: HmacAlgorithm) -> hkdf::Algorithm {
    match algorithm {
        HmacAlgorithm::Sha1 => hkdf::HKDF_SHA1_FOR_LEGACY_USE_ONLY,
        HmacAlgorithm::Sha256 => hkdf::HKDF_SHA256,
        HmacAlgorithm::Sha384 => hkdf::HKDF_SHA384,
    }
}

/// An HKDF output length, which the backend takes as a type of its own.
struct HkdfLen(usize);

impl hkdf::KeyType for HkdfLen {
    fn len(&self) -> usize {
        self.0
    }
}

struct AwsLcRsAead {
    key: aead::LessSafeKey,
}

impl AwsLcRsAead {
    fn create(
        algorithm: &'static aead::Algorithm,
        key: &[u8],
    ) -> Result<Box<dyn AeadCipher>, CryptoError> {
        common::check_key_len(algorithm.key_len(), key.len())?;
        let key = aead::UnboundKey::new(algorithm, key)
            .map(aead::LessSafeKey::new)
            .map_err(|_| CryptoError::InvalidPrivateKey)?;
        Ok(Box::new(Self { key }))
    }
}

impl AeadCipher for AwsLcRsAead {
    fn tag_len(&self) -> usize {
        16
    }

    fn seal_in_place(
        &mut self,
        nonce: &[u8],
        aad: &[u8],
        plaintext_and_ciphertext: &mut [u8],
        tag_out: &mut [u8],
    ) -> Result<(), CryptoError> {
        common::check_nonce_len(12, nonce.len())?;
        common::check_tag_len(self.tag_len(), tag_out.len())?;
        let nonce = aead::Nonce::try_assume_unique_for_key(nonce).map_err(|_| {
            CryptoError::InvalidNonceLength {
                expected: 12,
                actual: nonce.len(),
            }
        })?;
        let tag = self
            .key
            .seal_in_place_separate_tag(nonce, aead::Aad::from(aad), plaintext_and_ciphertext)
            .map_err(|_| CryptoError::AuthenticationFailed)?;
        tag_out.copy_from_slice(tag.as_ref());
        Ok(())
    }

    fn open_in_place(
        &mut self,
        nonce: &[u8],
        aad: &[u8],
        ciphertext_and_plaintext: &mut [u8],
        tag: &[u8],
    ) -> Result<(), CryptoError> {
        common::check_nonce_len(12, nonce.len())?;
        common::check_tag_len(self.tag_len(), tag.len())?;
        let nonce = aead::Nonce::try_assume_unique_for_key(nonce).map_err(|_| {
            CryptoError::InvalidNonceLength {
                expected: 12,
                actual: nonce.len(),
            }
        })?;
        self.key
            .open_in_place_separate_tag(nonce, aead::Aad::from(aad), tag, ciphertext_and_plaintext)
            .map(|_| ())
            .map_err(|_| CryptoError::AuthenticationFailed)
    }
}

/// The mask of a DTLS 1.3 record number is made as QUIC makes that of a packet number: AES-ECB of
/// the sample, or ChaCha20 with the sample as counter and nonce (RFC 9147 §4.2.3, RFC 9001 §5.4).
struct AwsLcRsRecordNumberMask {
    key: aead::quic::HeaderProtectionKey,
}

impl RecordNumberMask for AwsLcRsRecordNumberMask {
    fn apply(&mut self, sample: &[u8; 16], number: &mut [u8]) -> Result<(), CryptoError> {
        let mask = self
            .key
            .new_mask(sample)
            .map_err(|_| CryptoError::Provider("record number mask failed".into()))?;
        common::mask_record_number(&mask, number)
    }
}

struct AwsLcRsKeyExchange {
    algorithm: KeyExchangeAlgorithm,
    backend_algorithm: &'static agreement::Algorithm,
    private_key: agreement::PrivateKey,
    public_key: Vec<u8>,
}

impl AwsLcRsKeyExchange {
    fn start(algorithm: KeyExchangeAlgorithm) -> Result<Box<dyn ActiveKeyExchange>, CryptoError> {
        let backend_algorithm = agreement_algorithm(algorithm);
        let private_key = agreement::PrivateKey::generate(backend_algorithm)
            .map_err(|_| CryptoError::RandomnessFailed)?;
        let public_key = private_key
            .compute_public_key()
            .map_err(|_| CryptoError::Provider("key exchange public-key generation failed".into()))?
            .as_ref()
            .to_vec();
        Ok(Box::new(Self {
            algorithm,
            backend_algorithm,
            private_key,
            public_key,
        }))
    }
}

impl ActiveKeyExchange for AwsLcRsKeyExchange {
    fn algorithm(&self) -> KeyExchangeAlgorithm {
        self.algorithm
    }

    fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    fn complete(self: Box<Self>, peer_public_key: &[u8]) -> Result<SecretVec, CryptoError> {
        let peer = agreement::UnparsedPublicKey::new(self.backend_algorithm, peer_public_key);
        agreement::agree(
            &self.private_key,
            peer,
            CryptoError::InvalidPublicKey,
            |secret| Ok(SecretVec::new(secret.to_vec())),
        )
    }
}

/// Starts X25519MLKEM768 on the side of the client.
fn start_hybrid(
    x25519: Box<dyn ActiveKeyExchange>,
) -> Result<Box<dyn ActiveKeyExchange>, CryptoError> {
    let failed = |_| CryptoError::Provider("ML-KEM key generation failed".into());
    let key = kem::DecapsulationKey::generate(&kem::ML_KEM_768).map_err(failed)?;
    let encapsulation_key = key.encapsulation_key().map_err(failed)?;
    let encapsulation_key = encapsulation_key.key_bytes().map_err(failed)?;
    Ok(hybrid::start(
        encapsulation_key.as_ref(),
        Box::new(key),
        x25519,
    ))
}

impl hybrid::Decapsulate for kem::DecapsulationKey {
    fn decapsulate(&self, ciphertext: &[u8]) -> Result<SecretVec, CryptoError> {
        kem::DecapsulationKey::decapsulate(self, ciphertext.into())
            .map(|secret| SecretVec::new(secret.as_ref().to_vec()))
            .map_err(|_| CryptoError::Provider("ML-KEM decapsulation failed".into()))
    }
}

/// Makes a secret for `key`. AWS-LC checks the key (FIPS 203 section 7.2) only here, so an error is
/// one of the key.
fn encapsulate(key: &[u8]) -> Result<(Vec<u8>, SecretVec), CryptoError> {
    let key = kem::EncapsulationKey::new(&kem::ML_KEM_768, key)
        .map_err(|_| CryptoError::InvalidPublicKey)?;
    let (ciphertext, secret) = key
        .encapsulate()
        .map_err(|_| CryptoError::InvalidPublicKey)?;
    Ok((
        ciphertext.as_ref().to_vec(),
        SecretVec::new(secret.as_ref().to_vec()),
    ))
}

/// The ECDSA signing algorithm for `scheme`; callers pass only ECDSA signing schemes.
fn ecdsa_signing_algorithm(scheme: SignatureScheme) -> &'static signature::EcdsaSigningAlgorithm {
    match scheme {
        SignatureScheme::EcdsaP384Sha384 => &signature::ECDSA_P384_SHA384_ASN1_SIGNING,
        _ => &signature::ECDSA_P256_SHA256_ASN1_SIGNING,
    }
}

/// The padding and hash an RSA key signs with under `scheme`, or `None` if it cannot.
fn rsa_signing_encoding(scheme: SignatureScheme) -> Option<&'static dyn signature::RsaEncoding> {
    match scheme {
        SignatureScheme::RsaPkcs1Sha256 => Some(&signature::RSA_PKCS1_SHA256),
        SignatureScheme::RsaPssRsaeSha256 => Some(&signature::RSA_PSS_SHA256),
        SignatureScheme::RsaPssRsaeSha384 => Some(&signature::RSA_PSS_SHA384),
        SignatureScheme::RsaPssRsaeSha512 => Some(&signature::RSA_PSS_SHA512),
        _ => None,
    }
}

enum AwsLcRsSigningKeyKind {
    Ed25519(signature::Ed25519KeyPair),
    Ecdsa(signature::EcdsaKeyPair),
    Rsa(signature::RsaKeyPair),
}

struct AwsLcRsSigningKey {
    scheme: SignatureScheme,
    kind: AwsLcRsSigningKeyKind,
    public_key: Vec<u8>,
    public_key_encoding: PublicKeyEncoding,
    pkcs8_der: SecretVec,
}

impl AwsLcRsSigningKey {
    fn generate(scheme: SignatureScheme) -> Result<Arc<dyn SigningKey>, CryptoError> {
        let rng = SystemRandom::new();
        let pkcs8 = match scheme {
            SignatureScheme::Ed25519 => signature::Ed25519KeyPair::generate_pkcs8(&rng),
            SignatureScheme::EcdsaP256Sha256 | SignatureScheme::EcdsaP384Sha384 => {
                signature::EcdsaKeyPair::generate_pkcs8(ecdsa_signing_algorithm(scheme), &rng)
            }
            _ => {
                return Err(CryptoError::UnsupportedAlgorithm(
                    CryptoAlgorithm::SigningKeyGeneration(scheme),
                ));
            }
        }
        .map_err(|_| CryptoError::RandomnessFailed)?;
        Self::import(scheme, pkcs8.as_ref())
    }

    fn import(
        scheme: SignatureScheme,
        pkcs8_der: &[u8],
    ) -> Result<Arc<dyn SigningKey>, CryptoError> {
        let (kind, public_key, public_key_encoding) = match scheme {
            SignatureScheme::Ed25519 => {
                let key = signature::Ed25519KeyPair::from_pkcs8_maybe_unchecked(pkcs8_der)
                    .map_err(|_| CryptoError::InvalidPrivateKey)?;
                let public = key.public_key().as_ref().to_vec();
                (
                    AwsLcRsSigningKeyKind::Ed25519(key),
                    public,
                    PublicKeyEncoding::Ed25519Raw,
                )
            }
            SignatureScheme::EcdsaP256Sha256 | SignatureScheme::EcdsaP384Sha384 => {
                let key =
                    signature::EcdsaKeyPair::from_pkcs8(ecdsa_signing_algorithm(scheme), pkcs8_der)
                        .map_err(|_| CryptoError::InvalidPrivateKey)?;
                let public = key.public_key().as_ref().to_vec();
                (
                    AwsLcRsSigningKeyKind::Ecdsa(key),
                    public,
                    PublicKeyEncoding::EcUncompressedPoint,
                )
            }
            // One RSA key signs with either padding, whichever scheme it was imported for.
            _ if rsa_signing_encoding(scheme).is_some() => {
                let key = signature::RsaKeyPair::from_pkcs8(pkcs8_der)
                    .map_err(|_| CryptoError::InvalidPrivateKey)?;
                let public = key.public_key().as_ref().to_vec();
                (
                    AwsLcRsSigningKeyKind::Rsa(key),
                    public,
                    PublicKeyEncoding::RsaPkcs1Der,
                )
            }
            _ => {
                return Err(CryptoError::UnsupportedAlgorithm(
                    CryptoAlgorithm::SigningKeyImport(scheme),
                ));
            }
        };
        Ok(Arc::new(Self {
            scheme,
            kind,
            public_key,
            public_key_encoding,
            pkcs8_der: SecretVec::new(pkcs8_der.to_vec()),
        }))
    }
}

impl SigningKey for AwsLcRsSigningKey {
    fn supports(&self, scheme: SignatureScheme) -> bool {
        match self.kind {
            AwsLcRsSigningKeyKind::Rsa(_) => rsa_signing_encoding(scheme).is_some(),
            _ => self.scheme == scheme,
        }
    }

    fn public_key(&self) -> PublicKey<'_> {
        PublicKey {
            encoding: self.public_key_encoding,
            bytes: &self.public_key,
        }
    }

    fn sign(&self, scheme: SignatureScheme, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if !self.supports(scheme) {
            return Err(CryptoError::UnsupportedAlgorithm(
                CryptoAlgorithm::Signature(scheme),
            ));
        }
        match &self.kind {
            AwsLcRsSigningKeyKind::Ed25519(key) => Ok(key.sign(message).as_ref().to_vec()),
            AwsLcRsSigningKeyKind::Ecdsa(key) => key
                .sign(&SystemRandom::new(), message)
                .map(|signature| signature.as_ref().to_vec())
                .map_err(|_| CryptoError::Provider("signature generation failed".into())),
            AwsLcRsSigningKeyKind::Rsa(key) => {
                let encoding = rsa_signing_encoding(scheme).ok_or(
                    CryptoError::UnsupportedAlgorithm(CryptoAlgorithm::Signature(scheme)),
                )?;
                let mut signature = vec![0; key.public_modulus_len()];
                key.sign(encoding, &SystemRandom::new(), message, &mut signature)
                    .map_err(|_| CryptoError::Provider("signature generation failed".into()))?;
                Ok(signature)
            }
        }
    }

    fn to_pkcs8_der(&self) -> Result<Option<SecretVec>, CryptoError> {
        Ok(Some(self.pkcs8_der.clone()))
    }
}

fn agreement_algorithm(algorithm: KeyExchangeAlgorithm) -> &'static agreement::Algorithm {
    match algorithm {
        KeyExchangeAlgorithm::P256 => &agreement::ECDH_P256,
        KeyExchangeAlgorithm::P384 => &agreement::ECDH_P384,
        // Of the hybrid, this is the part that is an agreement.
        KeyExchangeAlgorithm::X25519 | KeyExchangeAlgorithm::X25519MlKem768 => &agreement::X25519,
    }
}

fn verification_algorithm(
    scheme: SignatureScheme,
) -> &'static dyn signature::VerificationAlgorithm {
    match scheme {
        SignatureScheme::Ed25519 => &signature::ED25519,
        SignatureScheme::EcdsaP256Sha256 => &signature::ECDSA_P256_SHA256_ASN1,
        SignatureScheme::EcdsaP256Sha384 => &signature::ECDSA_P256_SHA384_ASN1,
        SignatureScheme::EcdsaP384Sha256 => &signature::ECDSA_P384_SHA256_ASN1,
        SignatureScheme::EcdsaP384Sha384 => &signature::ECDSA_P384_SHA384_ASN1,
        SignatureScheme::RsaPkcs1Sha1 => &signature::RSA_PKCS1_1024_8192_SHA1_FOR_LEGACY_USE_ONLY,
        SignatureScheme::RsaPkcs1Sha256 => {
            &signature::RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY
        }
        SignatureScheme::RsaPkcs1Sha384 => &signature::RSA_PKCS1_2048_8192_SHA384,
        SignatureScheme::RsaPkcs1Sha512 => {
            &signature::RSA_PKCS1_1024_8192_SHA512_FOR_LEGACY_USE_ONLY
        }
        SignatureScheme::RsaPssRsaeSha256 => &signature::RSA_PSS_2048_8192_SHA256,
        SignatureScheme::RsaPssRsaeSha384 => &signature::RSA_PSS_2048_8192_SHA384,
        SignatureScheme::RsaPssRsaeSha512 => &signature::RSA_PSS_2048_8192_SHA512,
    }
}

fn verify_public_key_encoding(
    scheme: SignatureScheme,
    encoding: PublicKeyEncoding,
) -> Result<(), CryptoError> {
    let valid = matches!(
        (scheme, encoding),
        (SignatureScheme::Ed25519, PublicKeyEncoding::Ed25519Raw)
            | (
                SignatureScheme::EcdsaP256Sha256
                    | SignatureScheme::EcdsaP256Sha384
                    | SignatureScheme::EcdsaP384Sha256
                    | SignatureScheme::EcdsaP384Sha384,
                PublicKeyEncoding::EcUncompressedPoint
            )
            | (
                SignatureScheme::RsaPkcs1Sha1
                    | SignatureScheme::RsaPkcs1Sha256
                    | SignatureScheme::RsaPkcs1Sha384
                    | SignatureScheme::RsaPkcs1Sha512
                    | SignatureScheme::RsaPssRsaeSha256
                    | SignatureScheme::RsaPssRsaeSha384
                    | SignatureScheme::RsaPssRsaeSha512,
                PublicKeyEncoding::RsaPkcs1Der
            )
    );
    if valid {
        Ok(())
    } else {
        Err(CryptoError::InvalidPublicKey)
    }
}
