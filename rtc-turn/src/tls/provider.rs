//! The built-in crypto providers of `rtc-crypto` as a [`CryptoProvider`] of rustls.
//!
//! No feature that compiles a backend of rustls itself is enabled. Cargo adds up the features of all
//! dependents, and rustls can't choose its process-wide provider when it has two backends. So an
//! application that uses rustls with another one would panic, because of a crate that it only uses
//! for WebRTC.
//!
//! The cryptography is that of `rtc-crypto`. This only connects its interface to that of rustls, for
//! a client: there is no way to load a private key.

use crypto::{
    AeadAlgorithm, AeadCipher, CryptoAlgorithm, CryptoError, HashAlgorithm, HmacAlgorithm,
    KeyExchangeAlgorithm, Mac, PublicKey, PublicKeyEncoding, RTCCryptoProvider, SecretVec,
    SignatureScheme as Scheme,
};
use rustls::crypto::cipher::{
    AeadKey, InboundOpaqueMessage, InboundPlainMessage, Iv, KeyBlockShape, MessageDecrypter,
    MessageEncrypter, NONCE_LEN, Nonce, OutboundOpaqueMessage, OutboundPlainMessage,
    PrefixedPayload, Tls12AeadAlgorithm, Tls13AeadAlgorithm, UnsupportedOperationError,
    make_tls12_aad, make_tls13_aad,
};
use rustls::crypto::tls12::PrfUsingHmac;
use rustls::crypto::tls13::HkdfUsingHmac;
use rustls::crypto::{
    ActiveKeyExchange, CipherSuiteCommon, CompletedKeyExchange, CryptoProvider, GetRandomFailed,
    KeyExchangeAlgorithm as Tls12KeyExchange, KeyProvider, SecureRandom, SharedSecret,
    SupportedKxGroup, WebPkiSupportedAlgorithms, hash, hmac,
};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::pki_types::{
    AlgorithmIdentifier, InvalidSignature, PrivateKeyDer, SignatureVerificationAlgorithm, alg_id,
};
use rustls::{
    CipherSuite, ConnectionTrafficSecrets, ContentType, Error, NamedGroup, PeerMisbehaved,
    ProtocolVersion, SignatureScheme, SupportedCipherSuite, Tls12CipherSuite, Tls13CipherSuite,
};
use std::fmt;
use std::sync::{Arc, LazyLock, Mutex, PoisonError};

/// The provider all parts of the adapter call.
type Provider = &'static dyn RTCCryptoProvider;

/// Returns the crypto provider that [`TurnTlsConfig::new`](super::TurnTlsConfig::new) uses, as rustls
/// takes it: that of `ring` if the feature `crypto-ring` is on, and that of `aws-lc-rs` if only
/// `crypto-aws-lc-rs` is.
///
/// This is for a certificate verifier of rustls, which needs one, such as
/// [`WebPkiServerVerifier`](rustls::client::WebPkiServerVerifier). It is for clients only: it can't
/// load the private key of a server.
///
/// The key exchange X25519MLKEM768 (RFC 10024) is preferred, with TLS 1.3.
pub fn default_provider() -> Arc<CryptoProvider> {
    static PROVIDER: LazyLock<Arc<CryptoProvider>> = LazyLock::new(|| {
        #[cfg(feature = "crypto-ring")]
        let provider = crypto::providers::RingProvider::new();
        #[cfg(not(feature = "crypto-ring"))]
        let provider = crypto::providers::AwsLcRsProvider::new();
        Arc::new(adapt(provider))
    });
    PROVIDER.clone()
}

/// Makes `provider` available to rustls, which wants references that live forever. So this leaks a
/// little memory, and is called once for each provider.
pub(super) fn adapt(provider: impl RTCCryptoProvider + 'static) -> CryptoProvider {
    let provider: Provider = Box::leak(Box::new(provider));
    CryptoProvider {
        cipher_suites: cipher_suites(provider),
        // rustls sends a key share for the first group and for the first classical one. X25519 is the
        // one that OpenSSL prefers, so a server without the first group needs no second round trip.
        kx_groups: [
            KeyExchangeAlgorithm::X25519MlKem768,
            KeyExchangeAlgorithm::X25519,
            KeyExchangeAlgorithm::P256,
            KeyExchangeAlgorithm::P384,
        ]
        .into_iter()
        .filter(|&algorithm| supports(provider, CryptoAlgorithm::KeyExchange(algorithm)))
        .map(|algorithm| leak(KxGroup(provider, algorithm)) as &dyn SupportedKxGroup)
        .collect(),
        signature_verification_algorithms: signature_algorithms(provider),
        secure_random: leak(Random(provider)),
        key_provider: &NoKeys,
    }
}

fn leak<T>(value: T) -> &'static T {
    Box::leak(Box::new(value))
}

fn supports(provider: Provider, algorithm: CryptoAlgorithm) -> bool {
    provider.crypto().supports(algorithm)
}

fn to_rustls(error: CryptoError) -> Error {
    match error {
        CryptoError::InvalidPublicKey => PeerMisbehaved::InvalidKeyShare.into(),
        error => Error::General(error.to_string()),
    }
}

// Random numbers and private keys

struct Random(Provider);

impl fmt::Debug for Random {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0.name())
    }
}

impl SecureRandom for Random {
    fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
        self.0.random().fill(buf).map_err(|_| GetRandomFailed)
    }
}

#[derive(Debug)]
struct NoKeys;

impl KeyProvider for NoKeys {
    fn load_private_key(
        &self,
        _: PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn rustls::sign::SigningKey>, Error> {
        Err(Error::General(
            "the provider of rtc-turn is for clients without a certificate".into(),
        ))
    }
}

// Cipher suites

/// The suites of rustls's own backends, in the same order.
fn cipher_suites(provider: Provider) -> Vec<SupportedCipherSuite> {
    use AeadAlgorithm::{Aes128Gcm, Aes256Gcm, ChaCha20Poly1305};
    use CipherSuite as Suite;

    let sha256 = Hashes::new(provider, HashAlgorithm::Sha256, HmacAlgorithm::Sha256);
    let sha384 = Hashes::new(provider, HashAlgorithm::Sha384, HmacAlgorithm::Sha384);

    let tls13 = [
        (Suite::TLS13_AES_256_GCM_SHA384, Aes256Gcm, sha384),
        (Suite::TLS13_AES_128_GCM_SHA256, Aes128Gcm, sha256),
        (
            Suite::TLS13_CHACHA20_POLY1305_SHA256,
            ChaCha20Poly1305,
            sha256,
        ),
    ];
    let tls12 = [
        (
            Suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            Aes256Gcm,
            sha384,
            ECDSA_SCHEMES,
        ),
        (
            Suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            Aes128Gcm,
            sha256,
            ECDSA_SCHEMES,
        ),
        (
            Suite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            ChaCha20Poly1305,
            sha256,
            ECDSA_SCHEMES,
        ),
        (
            Suite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            Aes256Gcm,
            sha384,
            RSA_SCHEMES,
        ),
        (
            Suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            Aes128Gcm,
            sha256,
            RSA_SCHEMES,
        ),
        (
            Suite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
            ChaCha20Poly1305,
            sha256,
            RSA_SCHEMES,
        ),
    ];

    let common = |suite, aead, hashes: &Hashes| CipherSuiteCommon {
        suite,
        hash_provider: hashes.hash,
        // RFC 9846 section 5.5: 2^24.5 full-size records for AES-GCM. ChaCha20-Poly1305 has no limit
        // that a record number could reach.
        confidentiality_limit: match aead {
            ChaCha20Poly1305 => u64::MAX,
            _ => 1 << 24,
        },
    };
    let usable = |aead| supports(provider, CryptoAlgorithm::Aead(aead));

    let tls13 =
        tls13
            .into_iter()
            .filter(|&(_, aead, _)| usable(aead))
            .map(|(suite, aead, hashes)| {
                SupportedCipherSuite::Tls13(leak(Tls13CipherSuite {
                    common: common(suite, aead, &hashes),
                    hkdf_provider: leak(HkdfUsingHmac(hashes.hmac)),
                    aead_alg: leak(Aead(provider, aead)),
                    quic: None,
                }))
            });
    let tls12 = tls12
        .into_iter()
        .filter(|&(_, aead, _, _)| usable(aead))
        .map(|(suite, aead, hashes, sign)| {
            SupportedCipherSuite::Tls12(leak(Tls12CipherSuite {
                common: common(suite, aead, &hashes),
                prf_provider: leak(PrfUsingHmac(hashes.hmac)),
                kx: Tls12KeyExchange::ECDHE,
                sign,
                aead_alg: leak(Aead(provider, aead)),
            }))
        });
    tls13.chain(tls12).collect()
}

static ECDSA_SCHEMES: &[SignatureScheme] = &[
    SignatureScheme::ED25519,
    SignatureScheme::ECDSA_NISTP384_SHA384,
    SignatureScheme::ECDSA_NISTP256_SHA256,
];

static RSA_SCHEMES: &[SignatureScheme] = &[
    SignatureScheme::RSA_PSS_SHA512,
    SignatureScheme::RSA_PSS_SHA384,
    SignatureScheme::RSA_PSS_SHA256,
    SignatureScheme::RSA_PKCS1_SHA512,
    SignatureScheme::RSA_PKCS1_SHA384,
    SignatureScheme::RSA_PKCS1_SHA256,
];

// Hash and HMAC. rustls builds HKDF and the PRF of TLS 1.2 on them.

/// The hash function of a cipher suite, in its two uses.
#[derive(Clone, Copy)]
struct Hashes {
    hash: &'static Hash,
    hmac: &'static Hmac,
}

impl Hashes {
    fn new(provider: Provider, hash: HashAlgorithm, hmac: HmacAlgorithm) -> Self {
        Self {
            hash: leak(Hash(provider, hash, hmac.output_len())),
            hmac: leak(Hmac(provider, hmac)),
        }
    }
}

#[derive(Clone, Copy)]
struct Hash(Provider, HashAlgorithm, usize);

impl hash::Hash for Hash {
    fn start(&self) -> Box<dyn hash::Context> {
        Box::new(Transcript(*self, Vec::new()))
    }

    fn hash(&self, data: &[u8]) -> hash::Output {
        let digest = self.0.crypto().hash(self.1, data);
        hash::Output::new(&digest.expect("a built-in provider has SHA-256 and SHA-384"))
    }

    fn output_len(&self) -> usize {
        self.2
    }

    fn algorithm(&self) -> hash::HashAlgorithm {
        match self.1 {
            HashAlgorithm::Sha384 => hash::HashAlgorithm::SHA384,
            _ => hash::HashAlgorithm::SHA256,
        }
    }
}

/// The handshake messages so far. The provider hashes only complete input, and a handshake is small.
struct Transcript(Hash, Vec<u8>);

impl hash::Context for Transcript {
    fn fork_finish(&self) -> hash::Output {
        hash::Hash::hash(&self.0, &self.1)
    }

    fn fork(&self) -> Box<dyn hash::Context> {
        Box::new(Self(self.0, self.1.clone()))
    }

    fn finish(self: Box<Self>) -> hash::Output {
        self.fork_finish()
    }

    fn update(&mut self, data: &[u8]) {
        self.1.extend_from_slice(data);
    }
}

struct Hmac(Provider, HmacAlgorithm);

impl hmac::Hmac for Hmac {
    fn with_key(&self, key: &[u8]) -> Box<dyn hmac::Key> {
        let mac = self.0.crypto().new_hmac(self.1, key);
        Box::new(HmacKey {
            mac: Mutex::new(mac.expect("a built-in provider has HMAC with keys of any length")),
            tag_len: self.1.output_len(),
        })
    }

    fn hash_output_len(&self) -> usize {
        self.1.output_len()
    }
}

struct HmacKey {
    /// rustls asks for `Sync`, which a `Mac` isn't.
    mac: Mutex<Box<dyn Mac>>,
    tag_len: usize,
}

impl hmac::Key for HmacKey {
    fn sign_concat(&self, first: &[u8], middle: &[&[u8]], last: &[u8]) -> hmac::Tag {
        let input: Vec<&[u8]> = [first]
            .into_iter()
            .chain(middle.iter().copied())
            .chain([last])
            .collect();
        let mut tag = SecretVec::new(vec![0; self.tag_len]);
        let mut mac = self.mac.lock().unwrap_or_else(PoisonError::into_inner);
        mac.sign(&input, tag.as_mut())
            .expect("the output has the length of the tag");
        hmac::Tag::new(tag.as_ref())
    }

    fn tag_len(&self) -> usize {
        self.tag_len
    }
}

// Record protection

const TAG_LEN: usize = 16;

/// The length of the part of the nonce that a TLS 1.2 record with AES-GCM carries (RFC 5288 section 3).
const EXPLICIT_NONCE_LEN: usize = 8;

/// The longest content of a record (RFC 9846 section 5.1, RFC 5246 section 6.2.1).
const MAX_CONTENT_LEN: usize = 1 << 14;

/// The AEAD of a cipher suite.
struct Aead(Provider, AeadAlgorithm);

impl Aead {
    fn key_len(&self) -> usize {
        match self.1 {
            AeadAlgorithm::Aes128Gcm => 16,
            _ => 32,
        }
    }

    /// The length of the nonce part that is sent with each record of TLS 1.2. ChaCha20-Poly1305 has
    /// none there (RFC 7905 section 2).
    fn explicit_nonce_len(&self) -> usize {
        match self.1 {
            AeadAlgorithm::ChaCha20Poly1305 => 0,
            _ => EXPLICIT_NONCE_LEN,
        }
    }

    fn cipher(&self, key: &AeadKey, iv: Iv) -> RecordCipher {
        RecordCipher {
            aead: Mutex::new(self.0.crypto().new_aead(self.1, key.as_ref())),
            iv,
        }
    }
}

/// The keyed AEAD of one direction.
struct RecordCipher {
    /// rustls asks for `Sync`, which an `AeadCipher` isn't. Nothing locks this. rustls also has no way
    /// to report that there is no cipher before it is used.
    aead: Mutex<Result<Box<dyn AeadCipher>, CryptoError>>,
    iv: Iv,
}

impl RecordCipher {
    fn aead(&mut self) -> Option<&mut Box<dyn AeadCipher>> {
        let aead = self.aead.get_mut().unwrap_or_else(PoisonError::into_inner);
        aead.as_mut().ok()
    }

    /// Encrypts what `payload` holds from `start` on, and appends the tag.
    fn seal(
        &mut self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        payload: &mut PrefixedPayload,
        start: usize,
    ) -> Result<(), Error> {
        let mut tag = [0; TAG_LEN];
        self.aead()
            .ok_or(Error::EncryptError)?
            .seal_in_place(nonce, aad, &mut payload.as_mut()[start..], &mut tag)
            .map_err(|_| Error::EncryptError)?;
        payload.extend_from_slice(&tag);
        Ok(())
    }

    /// Decrypts `ciphertext`, which ends with the tag, in place. Returns the length of the plaintext.
    fn open(
        &mut self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        ciphertext: &mut [u8],
    ) -> Result<usize, Error> {
        let (ciphertext, tag) = ciphertext
            .split_last_chunk_mut::<TAG_LEN>()
            .ok_or(Error::DecryptError)?;
        self.aead()
            .ok_or(Error::DecryptError)?
            .open_in_place(nonce, aad, ciphertext, tag)
            .map_err(|_| Error::DecryptError)?;
        Ok(ciphertext.len())
    }
}

/// The record protection of TLS 1.3 (RFC 9846 section 5.2).
struct Tls13Record(RecordCipher);

impl Tls13AeadAlgorithm for Aead {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
        Box::new(Tls13Record(self.cipher(&key, iv)))
    }

    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
        Box::new(Tls13Record(self.cipher(&key, iv)))
    }

    fn key_len(&self) -> usize {
        self.key_len()
    }

    /// For TLS in the kernel, which a TURN client doesn't use.
    fn extract_keys(
        &self,
        _: AeadKey,
        _: Iv,
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Err(UnsupportedOperationError)
    }
}

impl MessageEncrypter for Tls13Record {
    fn encrypt(
        &mut self,
        msg: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, Error> {
        let len = self.encrypted_payload_len(msg.payload.len());
        let mut payload = PrefixedPayload::with_capacity(len);
        payload.extend_from_chunks(&msg.payload);
        payload.extend_from_slice(&[msg.typ.into()]);
        let nonce = Nonce::new(&self.0.iv, seq).0;
        self.0.seal(&nonce, &make_tls13_aad(len), &mut payload, 0)?;
        Ok(OutboundOpaqueMessage::new(
            ContentType::ApplicationData,
            // RFC 9846 section 5.2: the version in the record header stays that of TLS 1.2.
            ProtocolVersion::TLSv1_2,
            payload,
        ))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + 1 + TAG_LEN
    }
}

impl MessageDecrypter for Tls13Record {
    fn decrypt<'a>(
        &mut self,
        mut msg: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, Error> {
        let nonce = Nonce::new(&self.0.iv, seq).0;
        let aad = make_tls13_aad(msg.payload.len());
        let len = self.0.open(&nonce, &aad, &mut msg.payload)?;
        msg.payload.truncate(len);
        // This also refuses content that is too long.
        msg.into_tls13_unpadded_message()
    }
}

/// The record protection of TLS 1.2 with an AEAD (RFC 5246 section 6.2.3.3).
struct Tls12Record {
    cipher: RecordCipher,
    explicit_nonce_len: usize,
}

impl Tls12AeadAlgorithm for Aead {
    fn encrypter(&self, key: AeadKey, iv: &[u8], explicit: &[u8]) -> Box<dyn MessageEncrypter> {
        // Together they have the length of a nonce, see `key_block_shape`. RFC 5288 section 3 lets the
        // sender choose the explicit part, if it is different for each record: this is the XOR of its
        // first value and the record number.
        let mut nonce = [0; NONCE_LEN];
        nonce[..iv.len()].copy_from_slice(iv);
        nonce[iv.len()..].copy_from_slice(explicit);
        Box::new(Tls12Record {
            cipher: self.cipher(&key, Iv::new(nonce)),
            explicit_nonce_len: self.explicit_nonce_len(),
        })
    }

    fn decrypter(&self, key: AeadKey, iv: &[u8]) -> Box<dyn MessageDecrypter> {
        let mut nonce = [0; NONCE_LEN];
        nonce[..iv.len()].copy_from_slice(iv);
        Box::new(Tls12Record {
            cipher: self.cipher(&key, Iv::new(nonce)),
            explicit_nonce_len: self.explicit_nonce_len(),
        })
    }

    fn key_block_shape(&self) -> KeyBlockShape {
        let explicit_nonce_len = self.explicit_nonce_len();
        KeyBlockShape {
            enc_key_len: self.key_len(),
            fixed_iv_len: NONCE_LEN - explicit_nonce_len,
            explicit_nonce_len,
        }
    }

    /// For TLS in the kernel, which a TURN client doesn't use.
    fn extract_keys(
        &self,
        _: AeadKey,
        _: &[u8],
        _: &[u8],
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Err(UnsupportedOperationError)
    }
}

impl MessageEncrypter for Tls12Record {
    fn encrypt(
        &mut self,
        msg: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, Error> {
        let nonce = Nonce::new(&self.cipher.iv, seq).0;
        let mut payload =
            PrefixedPayload::with_capacity(self.encrypted_payload_len(msg.payload.len()));
        payload.extend_from_slice(&nonce[NONCE_LEN - self.explicit_nonce_len..]);
        payload.extend_from_chunks(&msg.payload);
        let aad = make_tls12_aad(seq, msg.typ, msg.version, msg.payload.len());
        self.cipher
            .seal(&nonce, &aad, &mut payload, self.explicit_nonce_len)?;
        Ok(OutboundOpaqueMessage::new(msg.typ, msg.version, payload))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        self.explicit_nonce_len + payload_len + TAG_LEN
    }
}

impl MessageDecrypter for Tls12Record {
    fn decrypt<'a>(
        &mut self,
        mut msg: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, Error> {
        let start = self.explicit_nonce_len;
        let content_len = msg
            .payload
            .len()
            .checked_sub(start + TAG_LEN)
            .ok_or(Error::DecryptError)?;
        let mut nonce = Nonce::new(&self.cipher.iv, seq).0;
        if start > 0 {
            nonce[NONCE_LEN - start..].copy_from_slice(&msg.payload[..start]);
        }
        let aad = make_tls12_aad(seq, msg.typ, msg.version, content_len);
        self.cipher.open(&nonce, &aad, &mut msg.payload[start..])?;
        if content_len > MAX_CONTENT_LEN {
            return Err(Error::PeerSentOversizedRecord);
        }
        Ok(msg.into_plain_message_range(start..start + content_len))
    }
}

// Key exchange

struct KxGroup(Provider, KeyExchangeAlgorithm);

impl fmt::Debug for KxGroup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.1.fmt(f)
    }
}

impl SupportedKxGroup for KxGroup {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let exchange = self
            .0
            .crypto()
            .start_key_exchange(self.1)
            .map_err(to_rustls)?;
        Ok(Box::new(ClientKeyExchange {
            group: self.name(),
            public_key: exchange.public_key().to_vec(),
            exchange: Mutex::new(exchange),
        }))
    }

    /// The side of the server. With X25519MLKEM768 its answer depends on the key of the client, so it
    /// can't start first.
    fn start_and_complete(&self, peer_pub_key: &[u8]) -> Result<CompletedKeyExchange, Error> {
        let (pub_key, secret) = self
            .0
            .crypto()
            .respond_key_exchange(self.1, peer_pub_key)
            .map_err(to_rustls)?;
        Ok(CompletedKeyExchange {
            group: self.name(),
            pub_key,
            secret: SharedSecret::from(secret.as_ref()),
        })
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        match self.1 {
            KeyExchangeAlgorithm::P256 => NamedGroup::secp256r1,
            KeyExchangeAlgorithm::P384 => NamedGroup::secp384r1,
            KeyExchangeAlgorithm::X25519 => NamedGroup::X25519,
            KeyExchangeAlgorithm::X25519MlKem768 => NamedGroup::X25519MLKEM768,
            _ => unreachable!("`adapt` lists the groups"),
        }
    }

    /// RFC 10024 defines X25519MLKEM768 for TLS 1.3 only.
    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        self.1 != KeyExchangeAlgorithm::X25519MlKem768 || version == ProtocolVersion::TLSv1_3
    }
}

struct ClientKeyExchange {
    group: NamedGroup,
    public_key: Vec<u8>,
    /// rustls asks for `Sync`, which the exchange isn't. Nothing locks this: it is only taken out.
    exchange: Mutex<Box<dyn crypto::ActiveKeyExchange>>,
}

impl ActiveKeyExchange for ClientKeyExchange {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        let exchange = self
            .exchange
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner);
        let secret = exchange.complete(peer_pub_key).map_err(to_rustls)?;
        Ok(SharedSecret::from(secret.as_ref()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.public_key
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        self.group
    }
}

// Signatures of certificates and handshakes

/// How certificates name a signature scheme of the provider.
struct Signature {
    provider: Provider,
    scheme: Scheme,
    key: AlgorithmIdentifier,
    key_encoding: PublicKeyEncoding,
    signature: AlgorithmIdentifier,
}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.scheme.fmt(f)
    }
}

impl SignatureVerificationAlgorithm for Signature {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        let public_key = PublicKey::new(self.key_encoding, public_key);
        self.provider
            .crypto()
            .verify_signature(self.scheme, public_key, message, signature)
            .map_err(|_| InvalidSignature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        self.key
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.signature
    }
}

/// The object identifiers of PKCS #1 v1.5 with SHA-256, SHA-384 and SHA-512 (1.2.840.113549.1.1.11 to
/// 13) without the NULL parameters. RFC 4055 section 5 wants them there, and has them accepted when
/// they are absent.
const RSA_PKCS1_ABSENT_PARAMS: [&[u8]; 3] = [
    &[
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b,
    ],
    &[
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c,
    ],
    &[
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d,
    ],
];

/// The signature schemes for certificate chains and for handshakes, the same as with DTLS. SHA-1 is
/// not among them.
fn signature_algorithms(provider: Provider) -> WebPkiSupportedAlgorithms {
    type Algorithm = &'static dyn SignatureVerificationAlgorithm;

    let new = |scheme, key, key_encoding, signature| -> Option<Algorithm> {
        supports(provider, CryptoAlgorithm::Signature(scheme)).then(|| {
            leak(Signature {
                provider,
                scheme,
                key,
                key_encoding,
                signature,
            }) as Algorithm
        })
    };
    let ecdsa = |scheme, curve, signature| {
        new(
            scheme,
            curve,
            PublicKeyEncoding::EcUncompressedPoint,
            signature,
        )
    };
    let rsa = |scheme, signature| {
        new(
            scheme,
            alg_id::RSA_ENCRYPTION,
            PublicKeyEncoding::RsaPkcs1Der,
            signature,
        )
    };

    let p256_sha256 = ecdsa(
        Scheme::EcdsaP256Sha256,
        alg_id::ECDSA_P256,
        alg_id::ECDSA_SHA256,
    );
    let p256_sha384 = ecdsa(
        Scheme::EcdsaP256Sha384,
        alg_id::ECDSA_P256,
        alg_id::ECDSA_SHA384,
    );
    let p384_sha256 = ecdsa(
        Scheme::EcdsaP384Sha256,
        alg_id::ECDSA_P384,
        alg_id::ECDSA_SHA256,
    );
    let p384_sha384 = ecdsa(
        Scheme::EcdsaP384Sha384,
        alg_id::ECDSA_P384,
        alg_id::ECDSA_SHA384,
    );
    let ed25519 = new(
        Scheme::Ed25519,
        alg_id::ED25519,
        PublicKeyEncoding::Ed25519Raw,
        alg_id::ED25519,
    );
    let pss_sha256 = rsa(Scheme::RsaPssRsaeSha256, alg_id::RSA_PSS_SHA256);
    let pss_sha384 = rsa(Scheme::RsaPssRsaeSha384, alg_id::RSA_PSS_SHA384);
    let pss_sha512 = rsa(Scheme::RsaPssRsaeSha512, alg_id::RSA_PSS_SHA512);
    let pkcs1_sha256 = rsa(Scheme::RsaPkcs1Sha256, alg_id::RSA_PKCS1_SHA256);
    let pkcs1_sha384 = rsa(Scheme::RsaPkcs1Sha384, alg_id::RSA_PKCS1_SHA384);
    let pkcs1_sha512 = rsa(Scheme::RsaPkcs1Sha512, alg_id::RSA_PKCS1_SHA512);
    let [absent_sha256, absent_sha384, absent_sha512] =
        RSA_PKCS1_ABSENT_PARAMS.map(AlgorithmIdentifier::from_slice);

    // The order is the one of rustls's own backends. In TLS 1.3 the scheme fixes the curve, and rustls
    // then uses only the first algorithm. In TLS 1.2 it doesn't, and rustls tries them all.
    let mapping = [
        (
            SignatureScheme::ECDSA_NISTP384_SHA384,
            vec![p384_sha384, p256_sha384],
        ),
        (
            SignatureScheme::ECDSA_NISTP256_SHA256,
            vec![p256_sha256, p384_sha256],
        ),
        (SignatureScheme::ED25519, vec![ed25519]),
        (SignatureScheme::RSA_PSS_SHA512, vec![pss_sha512]),
        (SignatureScheme::RSA_PSS_SHA384, vec![pss_sha384]),
        (SignatureScheme::RSA_PSS_SHA256, vec![pss_sha256]),
        (SignatureScheme::RSA_PKCS1_SHA512, vec![pkcs1_sha512]),
        (SignatureScheme::RSA_PKCS1_SHA384, vec![pkcs1_sha384]),
        (SignatureScheme::RSA_PKCS1_SHA256, vec![pkcs1_sha256]),
    ];
    // A certificate can also have the identifiers without the parameters. A handshake names a scheme.
    let absent_params = [
        rsa(Scheme::RsaPkcs1Sha256, absent_sha256),
        rsa(Scheme::RsaPkcs1Sha384, absent_sha384),
        rsa(Scheme::RsaPkcs1Sha512, absent_sha512),
    ];

    let all: Vec<Algorithm> = mapping
        .iter()
        .flat_map(|(_, algorithms)| algorithms)
        .chain(&absent_params)
        .copied()
        .flatten()
        .collect();
    let mapping: Vec<(SignatureScheme, &'static [Algorithm])> = mapping
        .into_iter()
        // Without its first algorithm, a scheme would mean another curve in TLS 1.3.
        .filter(|(_, algorithms)| algorithms[0].is_some())
        .map(|(scheme, algorithms)| {
            let algorithms: Vec<Algorithm> = algorithms.into_iter().flatten().collect();
            (scheme, &*algorithms.leak())
        })
        .collect();
    WebPkiSupportedAlgorithms {
        all: all.leak(),
        mapping: mapping.leak(),
    }
}
