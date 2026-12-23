//! X25519MLKEM768 (RFC 10024): ML-KEM-768 and X25519 joined to one key exchange.
//!
//! The parts are only put one after the other, with that of ML-KEM first. A provider brings the two
//! algorithms.

use crate::{ActiveKeyExchange, CryptoError, KeyExchangeAlgorithm, SecretVec};

const X25519_LEN: usize = 32;
const ML_KEM_CIPHERTEXT_LEN: usize = 1088;
const ML_KEM_ENCAPSULATION_KEY_LEN: usize = 1184;

/// The private key of the client for ML-KEM-768.
pub(crate) trait Decapsulate: Send {
    /// The secret in `ciphertext`, which has the right length.
    fn decapsulate(&self, ciphertext: &[u8]) -> Result<SecretVec, CryptoError>;
}

/// The side that sends its public keys first, which is the client.
struct HybridKeyExchange {
    ml_kem: Box<dyn Decapsulate>,
    x25519: Box<dyn ActiveKeyExchange>,
    public_key: Vec<u8>,
}

/// Starts the exchange of the client with new keys for both algorithms.
pub(crate) fn start(
    encapsulation_key: &[u8],
    ml_kem: Box<dyn Decapsulate>,
    x25519: Box<dyn ActiveKeyExchange>,
) -> Box<dyn ActiveKeyExchange> {
    debug_assert_eq!(encapsulation_key.len(), ML_KEM_ENCAPSULATION_KEY_LEN);
    Box::new(HybridKeyExchange {
        ml_kem,
        public_key: [encapsulation_key, x25519.public_key()].concat(),
        x25519,
    })
}

impl ActiveKeyExchange for HybridKeyExchange {
    fn algorithm(&self) -> KeyExchangeAlgorithm {
        KeyExchangeAlgorithm::X25519MlKem768
    }

    fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    fn complete(self: Box<Self>, peer_public_key: &[u8]) -> Result<SecretVec, CryptoError> {
        let (ciphertext, peer_x25519) = split(peer_public_key, ML_KEM_CIPHERTEXT_LEN)?;
        let x25519_secret = self.x25519.complete(peer_x25519)?;
        let ml_kem_secret = self.ml_kem.decapsulate(ciphertext)?;
        Ok(join(&ml_kem_secret, &x25519_secret))
    }
}

/// Answers the public keys of the client: the public value to send, and the shared secret.
///
/// `encapsulate` makes a secret for an ML-KEM key of the right length, and returns the ciphertext
/// and the secret.
pub(crate) fn respond(
    peer_public_key: &[u8],
    encapsulate: impl FnOnce(&[u8]) -> Result<(Vec<u8>, SecretVec), CryptoError>,
    x25519: Box<dyn ActiveKeyExchange>,
) -> Result<(Vec<u8>, SecretVec), CryptoError> {
    let (encapsulation_key, peer_x25519) = split(peer_public_key, ML_KEM_ENCAPSULATION_KEY_LEN)?;
    let (mut public_key, ml_kem_secret) = encapsulate(encapsulation_key)?;
    public_key.extend_from_slice(x25519.public_key());
    let x25519_secret = x25519.complete(peer_x25519)?;
    Ok((public_key, join(&ml_kem_secret, &x25519_secret)))
}

/// The ML-KEM and the X25519 part of a public value.
fn split(public_key: &[u8], ml_kem_len: usize) -> Result<(&[u8], &[u8]), CryptoError> {
    if public_key.len() == ml_kem_len + X25519_LEN {
        Ok(public_key.split_at(ml_kem_len))
    } else {
        Err(CryptoError::InvalidPublicKey)
    }
}

/// The secret of ML-KEM comes first (RFC 10024 section 4.3).
fn join(ml_kem: &SecretVec, x25519: &SecretVec) -> SecretVec {
    SecretVec::new([ml_kem.as_ref(), x25519.as_ref()].concat())
}
