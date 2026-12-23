use std::sync::Arc;

use crate::{
    AeadAlgorithm, BlockCipherAlgorithm, CbcAlgorithm, CryptoAlgorithm, CryptoError, HashAlgorithm,
    HmacAlgorithm, KeyExchangeAlgorithm, PublicKey, RecordNumberMaskAlgorithm, SecretVec,
    SignatureScheme, StreamCipherAlgorithm, kdf, tls12_cbc,
};

/// A bundle of cryptographic operations and cryptographically secure randomness.
pub trait RTCCryptoProvider: Send + Sync {
    /// Returns a non-secret diagnostic name.
    fn name(&self) -> &'static str;

    /// Returns the cryptographic operations implementation.
    fn crypto(&self) -> &dyn RTCCrypto;

    /// Returns the cryptographically secure random source.
    fn random(&self) -> &dyn RTCRandom;
}

/// A cryptographically secure random byte generator.
pub trait RTCRandom: Send + Sync {
    /// Fills all of `output` with random bytes.
    fn fill(&self, output: &mut [u8]) -> Result<(), CryptoError>;
}

/// Provider-neutral cryptographic operations.
pub trait RTCCrypto: Send + Sync {
    /// Reports whether an operation is implemented.
    ///
    /// The method for every algorithm reported here has to work. A provider that wraps another one and
    /// passes on its answer must therefore pass on all methods, also those with a default.
    fn supports(&self, algorithm: CryptoAlgorithm) -> bool;

    /// Hashes `data`.
    fn hash(&self, algorithm: HashAlgorithm, _data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        Err(CryptoError::UnsupportedAlgorithm(CryptoAlgorithm::Hash(
            algorithm,
        )))
    }

    /// Encrypts exactly one block in place.
    fn block_encrypt(
        &self,
        algorithm: BlockCipherAlgorithm,
        _key: &[u8],
        _block: &mut [u8],
    ) -> Result<(), CryptoError> {
        Err(CryptoError::UnsupportedAlgorithm(
            CryptoAlgorithm::BlockCipher(algorithm),
        ))
    }

    /// Creates a keyed MAC.
    ///
    /// This is the only HMAC entry point. Deriving the key schedule is the expensive part, so it
    /// happens here rather than per message; a caller that authenticates many messages with one
    /// key holds the returned [`Mac`]. One-shot callers simply drop it after a single `sign` or
    /// `verify`.
    fn new_hmac(&self, algorithm: HmacAlgorithm, _key: &[u8]) -> Result<Box<dyn Mac>, CryptoError> {
        Err(CryptoError::UnsupportedAlgorithm(CryptoAlgorithm::Hmac(
            algorithm,
        )))
    }

    /// HKDF-Extract (RFC 5869 §2.2): mixes `secret`, the input keying material, into `salt`.
    ///
    /// The provided implementation is built on [`new_hmac`](Self::new_hmac), as are the other key
    /// derivation functions, so a provider needs its own only to use a faster or validated one.
    fn hkdf_extract(
        &self,
        hash: HmacAlgorithm,
        salt: &[u8],
        secret: &[u8],
    ) -> Result<SecretVec, CryptoError> {
        kdf::hkdf_extract(self, hash, salt, secret)
    }

    /// HKDF-Expand (RFC 5869 §2.3): derives `len` bytes, at most 255 times the hash length.
    fn hkdf_expand(
        &self,
        hash: HmacAlgorithm,
        secret: &[u8],
        info: &[u8],
        len: usize,
    ) -> Result<SecretVec, CryptoError> {
        kdf::hkdf_expand(self, hash, secret, info, len)
    }

    /// HKDF-Expand-Label (RFC 9846 §7.1): [`hkdf_expand`](Self::hkdf_expand) with the output
    /// length, the label and `context` as its info.
    ///
    /// `prefix` comes before `label`: `tls13 ` for TLS 1.3, `dtls13` for DTLS 1.3 (RFC 9147 §5.9).
    fn hkdf_expand_label(
        &self,
        hash: HmacAlgorithm,
        secret: &[u8],
        prefix: &[u8],
        label: &[u8],
        context: &[u8],
        len: usize,
    ) -> Result<SecretVec, CryptoError> {
        kdf::hkdf_expand_label(self, hash, secret, prefix, label, context, len)
    }

    /// The TLS 1.2 PRF (RFC 5246 §5). The parts of `seed` are joined.
    fn tls12_prf(
        &self,
        hash: HmacAlgorithm,
        secret: &[u8],
        label: &[u8],
        seed: &[&[u8]],
        len: usize,
    ) -> Result<SecretVec, CryptoError> {
        kdf::tls12_prf(self, hash, secret, label, seed, len)
    }

    /// Creates a keyed stream cipher.
    fn new_stream_cipher(
        &self,
        algorithm: StreamCipherAlgorithm,
        _key: &[u8],
    ) -> Result<Box<dyn StreamCipher>, CryptoError> {
        Err(CryptoError::UnsupportedAlgorithm(
            CryptoAlgorithm::StreamCipher(algorithm),
        ))
    }

    /// Creates a keyed AEAD cipher.
    fn new_aead(
        &self,
        algorithm: AeadAlgorithm,
        _key: &[u8],
    ) -> Result<Box<dyn AeadCipher>, CryptoError> {
        Err(CryptoError::UnsupportedAlgorithm(CryptoAlgorithm::Aead(
            algorithm,
        )))
    }

    /// Creates a keyed CBC cipher.
    fn new_cbc(
        &self,
        algorithm: CbcAlgorithm,
        _key: &[u8],
    ) -> Result<Box<dyn CbcCipher>, CryptoError> {
        Err(CryptoError::UnsupportedAlgorithm(CryptoAlgorithm::Cbc(
            algorithm,
        )))
    }

    /// Creates the keyed record protection of a TLS 1.2 CBC cipher suite.
    ///
    /// The provided implementation is built on [`new_cbc`](Self::new_cbc) and
    /// [`new_hmac`](Self::new_hmac).
    fn new_tls12_cbc(
        &self,
        cipher: CbcAlgorithm,
        mac: HmacAlgorithm,
        key: &[u8],
        mac_key: &[u8],
    ) -> Result<Box<dyn Tls12CbcCipher>, CryptoError> {
        tls12_cbc::new_tls12_cbc(self, cipher, mac, key, mac_key)
    }

    /// Creates a keyed record number mask.
    fn new_record_number_mask(
        &self,
        algorithm: RecordNumberMaskAlgorithm,
        _key: &[u8],
    ) -> Result<Box<dyn RecordNumberMask>, CryptoError> {
        Err(CryptoError::UnsupportedAlgorithm(
            CryptoAlgorithm::RecordNumberMask(algorithm),
        ))
    }

    /// Starts a one-shot ephemeral key exchange.
    fn start_key_exchange(
        &self,
        algorithm: KeyExchangeAlgorithm,
    ) -> Result<Box<dyn ActiveKeyExchange>, CryptoError> {
        Err(CryptoError::UnsupportedAlgorithm(
            CryptoAlgorithm::KeyExchange(algorithm),
        ))
    }

    /// Answers the public key of a peer that has started a key exchange: returns the public value
    /// to send to it, and the shared secret.
    ///
    /// The default starts an exchange of our own and completes it. That is right for Diffie-Hellman,
    /// but not for [`KeyExchangeAlgorithm::X25519MlKem768`], whose answer depends on the key of the
    /// peer. A provider with that algorithm has to implement this method.
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidPublicKey`] if the key of the peer is malformed.
    fn respond_key_exchange(
        &self,
        algorithm: KeyExchangeAlgorithm,
        peer_public_key: &[u8],
    ) -> Result<(Vec<u8>, SecretVec), CryptoError> {
        if algorithm == KeyExchangeAlgorithm::X25519MlKem768 {
            return Err(CryptoError::UnsupportedAlgorithm(
                CryptoAlgorithm::KeyExchange(algorithm),
            ));
        }
        let exchange = self.start_key_exchange(algorithm)?;
        let public_key = exchange.public_key().to_vec();
        Ok((public_key, exchange.complete(peer_public_key)?))
    }

    /// Generates an exportable signing key.
    fn generate_signing_key(
        &self,
        scheme: SignatureScheme,
    ) -> Result<Arc<dyn SigningKey>, CryptoError> {
        Err(CryptoError::UnsupportedAlgorithm(
            CryptoAlgorithm::SigningKeyGeneration(scheme),
        ))
    }

    /// Imports an exportable PKCS#8 signing key.
    fn import_signing_key(
        &self,
        scheme: SignatureScheme,
        _pkcs8_der: &[u8],
    ) -> Result<Arc<dyn SigningKey>, CryptoError> {
        Err(CryptoError::UnsupportedAlgorithm(
            CryptoAlgorithm::SigningKeyImport(scheme),
        ))
    }

    /// Verifies a signature.
    fn verify_signature(
        &self,
        scheme: SignatureScheme,
        _public_key: PublicKey<'_>,
        _message: &[u8],
        _signature: &[u8],
    ) -> Result<(), CryptoError> {
        Err(CryptoError::UnsupportedAlgorithm(
            CryptoAlgorithm::Signature(scheme),
        ))
    }
}

/// A keyed message authentication code with a reusable key schedule.
///
/// Created once per key by [`RTCCrypto::new_hmac`] and used for every message authenticated with
/// that key, so the ipad/opad derivation is paid once rather than per packet.
///
/// `Send` and mutable, like the keyed cipher traits, and for the same reason: `&mut self` lets an
/// implementation carry per-message state — a reused streaming context, a hardware session
/// handle — without interior mutability, and does not impose `Sync` on implementors that cannot
/// offer it. A caller whose own signature is fixed to `&self`, such as STUN's `Setter::add_to`,
/// can still create a local `Mac` per message and use it mutably.
pub trait Mac: Send {
    /// Returns the untruncated tag length in bytes.
    fn output_len(&self) -> usize;

    /// Writes the tag over the concatenation of `input` into `output`.
    ///
    /// `output` must be exactly [`output_len`](Self::output_len) bytes. Protocols that transmit a
    /// truncated tag — SRTP sends 80 or 32 bits of an SHA-1 tag — truncate the result themselves.
    fn sign(&mut self, input: &[&[u8]], output: &mut [u8]) -> Result<(), CryptoError>;

    /// Verifies a complete untruncated tag in constant time.
    fn verify(&mut self, input: &[&[u8]], expected: &[u8]) -> Result<(), CryptoError>;
}

/// A keyed stream cipher with a reusable expanded key.
pub trait StreamCipher: Send {
    /// Applies the keystream in place with a fresh IV.
    fn apply_keystream(&mut self, iv: &[u8], data: &mut [u8]) -> Result<(), CryptoError>;
}

/// A keyed authenticated cipher with detached tags.
pub trait AeadCipher: Send {
    /// Returns the detached tag length in bytes.
    fn tag_len(&self) -> usize;

    /// Encrypts and authenticates a caller-owned buffer.
    fn seal_in_place(
        &mut self,
        nonce: &[u8],
        aad: &[u8],
        plaintext_and_ciphertext: &mut [u8],
        tag_out: &mut [u8],
    ) -> Result<(), CryptoError>;

    /// Authenticates and decrypts a caller-owned buffer.
    fn open_in_place(
        &mut self,
        nonce: &[u8],
        aad: &[u8],
        ciphertext_and_plaintext: &mut [u8],
        tag: &[u8],
    ) -> Result<(), CryptoError>;
}

/// A keyed CBC block cipher with a reusable expanded key.
pub trait CbcCipher: Send {
    /// Returns the block and IV length in bytes.
    fn block_len(&self) -> usize;

    /// Encrypts whole blocks in place without applying padding.
    fn encrypt_blocks(&mut self, iv: &[u8], blocks: &mut [u8]) -> Result<(), CryptoError>;

    /// Decrypts whole blocks in place without removing padding.
    fn decrypt_blocks(&mut self, iv: &[u8], blocks: &mut [u8]) -> Result<(), CryptoError>;
}

/// The record protection of a TLS 1.2 CBC cipher suite: HMAC, padding and encryption as one
/// operation (RFC 5246 §6.2.3.2), for one direction.
///
/// It is one operation because a caller that did the steps itself could tell a sender whether the
/// padding or the MAC was wrong, by its error or by its timing, which is enough to decrypt records.
///
/// `header_prefix` is what the MAC covers before the length of the content: the record number,
/// which for DTLS is the epoch and the 48-bit sequence number, the content type and the protocol
/// version. The implementation adds the length.
pub trait Tls12CbcCipher: Send {
    /// Adds the MAC and the padding to the content in `data` and encrypts it. `iv` must be
    /// unpredictable.
    fn seal(
        &mut self,
        iv: &[u8],
        header_prefix: &[u8; 11],
        data: &mut Vec<u8>,
    ) -> Result<(), CryptoError>;

    /// Decrypts `data`, checks the padding and the MAC, and leaves the content in it.
    ///
    /// A wrong length, wrong padding and a wrong MAC all give
    /// [`CryptoError::AuthenticationFailed`]. The padding must be checked in constant time, and the
    /// MAC must be computed whether or not the padding is valid.
    fn open(
        &mut self,
        iv: &[u8],
        header_prefix: &[u8; 11],
        data: &mut Vec<u8>,
    ) -> Result<(), CryptoError>;
}

/// Hides and reveals the record numbers of DTLS 1.3 (RFC 9147 §4.2.3) with a reusable key.
pub trait RecordNumberMask: Send {
    /// XORs `number`, the sequence number as it is in the record header, with the mask made from
    /// `sample`, the first 16 bytes of the ciphertext. Doing it again undoes it.
    ///
    /// `number` is 1 or 2 bytes, the two lengths a DTLS 1.3 record header has.
    fn apply(&mut self, sample: &[u8; 16], number: &mut [u8]) -> Result<(), CryptoError>;
}

/// Provider-owned one-shot ephemeral key exchange.
pub trait ActiveKeyExchange: Send {
    /// Returns the key-exchange algorithm.
    fn algorithm(&self) -> KeyExchangeAlgorithm;

    /// Returns the encoded wire public key.
    fn public_key(&self) -> &[u8];

    /// Consumes the private key and derives the shared secret.
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidPublicKey`] if the public value of the peer is malformed, and another
    /// error if anything else fails.
    fn complete(self: Box<Self>, peer_public_key: &[u8]) -> Result<SecretVec, CryptoError>;
}

/// A provider-owned signing key, including external or non-exportable keys.
pub trait SigningKey: Send + Sync {
    /// Reports whether this key can sign with `scheme`.
    fn supports(&self, scheme: SignatureScheme) -> bool;

    /// Returns the public key with explicit encoding.
    fn public_key(&self) -> PublicKey<'_>;

    /// Signs `message`.
    fn sign(&self, scheme: SignatureScheme, message: &[u8]) -> Result<Vec<u8>, CryptoError>;

    /// Exports PKCS#8 when supported. `Ok(None)` means the key is non-exportable.
    fn to_pkcs8_der(&self) -> Result<Option<SecretVec>, CryptoError> {
        Ok(None)
    }
}
