//! Key derivation built on a provider's HMAC: what the provided methods of [`RTCCrypto`] do.

use crate::{CryptoError, HmacAlgorithm, RTCCrypto, SecretVec};

/// HKDF-Extract (RFC 5869 §2.2).
pub(crate) fn hkdf_extract<C: RTCCrypto + ?Sized>(
    crypto: &C,
    hash: HmacAlgorithm,
    salt: &[u8],
    secret: &[u8],
) -> Result<SecretVec, CryptoError> {
    let mut mac = crypto.new_hmac(hash, salt)?;
    let mut prk = SecretVec::new(vec![0; mac.output_len()]);
    mac.sign(&[secret], prk.as_mut())?;
    Ok(prk)
}

/// HKDF-Expand (RFC 5869 §2.3).
pub(crate) fn hkdf_expand<C: RTCCrypto + ?Sized>(
    crypto: &C,
    hash: HmacAlgorithm,
    secret: &[u8],
    info: &[u8],
    len: usize,
) -> Result<SecretVec, CryptoError> {
    let mut mac = crypto.new_hmac(hash, secret)?;
    let hash_len = mac.output_len();
    check_max_len(255 * hash_len, len)?;

    let mut output = SecretVec::new(vec![0; len]);
    let mut block = SecretVec::new(vec![0; hash_len]);
    for (index, chunk) in output.as_mut().chunks_mut(hash_len).enumerate() {
        // T(n) = HMAC(PRK, T(n-1) | info | n), where T(0) is empty.
        let counter = [index as u8 + 1];
        let previous = block.clone();
        let previous = if index == 0 { &[] } else { previous.as_ref() };
        mac.sign(&[previous, info, &counter], block.as_mut())?;
        chunk.copy_from_slice(&block.as_ref()[..chunk.len()]);
    }
    Ok(output)
}

/// HKDF-Expand-Label (RFC 9846 §7.1, with the prefix of RFC 9147 §5.9 for DTLS 1.3).
pub(crate) fn hkdf_expand_label<C: RTCCrypto + ?Sized>(
    crypto: &C,
    hash: HmacAlgorithm,
    secret: &[u8],
    prefix: &[u8],
    label: &[u8],
    context: &[u8],
    len: usize,
) -> Result<SecretVec, CryptoError> {
    check_max_len(usize::from(u16::MAX), len)?;
    check_max_len(usize::from(u8::MAX), prefix.len() + label.len())?;
    check_max_len(usize::from(u8::MAX), context.len())?;

    let mut info = Vec::with_capacity(4 + prefix.len() + label.len() + context.len());
    info.extend_from_slice(&(len as u16).to_be_bytes());
    info.push((prefix.len() + label.len()) as u8);
    info.extend_from_slice(prefix);
    info.extend_from_slice(label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    crypto.hkdf_expand(hash, secret, &info, len)
}

/// The TLS 1.2 PRF, which is `P_hash` over the label and the seed (RFC 5246 §5).
pub(crate) fn tls12_prf<C: RTCCrypto + ?Sized>(
    crypto: &C,
    hash: HmacAlgorithm,
    secret: &[u8],
    label: &[u8],
    seed: &[&[u8]],
    len: usize,
) -> Result<SecretVec, CryptoError> {
    let mut mac = crypto.new_hmac(hash, secret)?;
    let hash_len = mac.output_len();
    let mut label_and_seed = vec![label];
    label_and_seed.extend_from_slice(seed);

    // A(1) = HMAC(secret, label | seed)
    let mut a = SecretVec::new(vec![0; hash_len]);
    mac.sign(&label_and_seed, a.as_mut())?;

    let mut output = SecretVec::new(vec![0; len]);
    let mut block = SecretVec::new(vec![0; hash_len]);
    for chunk in output.as_mut().chunks_mut(hash_len) {
        let previous = a.clone();
        let mut input = vec![previous.as_ref()];
        input.extend_from_slice(&label_and_seed);
        mac.sign(&input, block.as_mut())?;
        chunk.copy_from_slice(&block.as_ref()[..chunk.len()]);
        // A(n+1) = HMAC(secret, A(n))
        mac.sign(&[previous.as_ref()], a.as_mut())?;
    }
    Ok(output)
}

fn check_max_len(maximum: usize, actual: usize) -> Result<(), CryptoError> {
    if actual <= maximum {
        Ok(())
    } else {
        Err(CryptoError::LengthOutOfRange { maximum, actual })
    }
}
