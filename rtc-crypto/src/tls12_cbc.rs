//! The record protection of the TLS 1.2 CBC cipher suites, built on a provider's CBC and HMAC.

use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, ConstantTimeGreater};

use crate::{
    CbcAlgorithm, CbcCipher, CryptoError, HmacAlgorithm, Mac, RTCCrypto, SecretVec, Tls12CbcCipher,
};

/// The longest padding, with the byte that holds its length.
const MAX_PADDING_LEN: usize = 256;

pub(crate) fn new_tls12_cbc<C: RTCCrypto + ?Sized>(
    crypto: &C,
    cipher: CbcAlgorithm,
    mac: HmacAlgorithm,
    key: &[u8],
    mac_key: &[u8],
) -> Result<Box<dyn Tls12CbcCipher>, CryptoError> {
    let cipher = crypto.new_cbc(cipher, key)?;
    let mac = crypto.new_hmac(mac, mac_key)?;
    let tag = SecretVec::new(vec![0; mac.output_len()]);
    Ok(Box::new(MacThenEncrypt { cipher, mac, tag }))
}

/// HMAC, then padding, then CBC (RFC 5246 §6.2.3.2).
struct MacThenEncrypt {
    cipher: Box<dyn CbcCipher>,
    mac: Box<dyn Mac>,
    /// Where the MAC of a record is computed, kept to save an allocation for each record.
    tag: SecretVec,
}

impl MacThenEncrypt {
    /// Computes the MAC of a record (RFC 5246 §6.2.3.1) into `self.tag`.
    fn compute_mac(&mut self, header_prefix: &[u8; 11], content: &[u8]) -> Result<(), CryptoError> {
        let len = u16::try_from(content.len()).map_err(|_| CryptoError::LengthOutOfRange {
            maximum: usize::from(u16::MAX),
            actual: content.len(),
        })?;
        self.mac.sign(
            &[header_prefix, &len.to_be_bytes(), content],
            self.tag.as_mut(),
        )
    }
}

impl Tls12CbcCipher for MacThenEncrypt {
    fn seal(
        &mut self,
        iv: &[u8],
        header_prefix: &[u8; 11],
        data: &mut Vec<u8>,
    ) -> Result<(), CryptoError> {
        self.compute_mac(header_prefix, data)?;
        data.extend_from_slice(self.tag.as_ref());

        let block_len = self.cipher.block_len();
        let padding_len = block_len - data.len() % block_len;
        data.resize(data.len() + padding_len, (padding_len - 1) as u8);
        self.cipher.encrypt_blocks(iv, data)
    }

    fn open(
        &mut self,
        iv: &[u8],
        header_prefix: &[u8; 11],
        data: &mut Vec<u8>,
    ) -> Result<(), CryptoError> {
        // The length of the record is public, so this check may return early.
        let mac_len = self.tag.len();
        if data.len() <= mac_len || !data.len().is_multiple_of(self.cipher.block_len()) {
            return Err(CryptoError::AuthenticationFailed);
        }
        self.cipher.decrypt_blocks(iv, data)?;

        let (padding_valid, padding_len) = check_padding(data, mac_len);
        let content_len = data.len() - padding_len - mac_len;
        self.compute_mac(header_prefix, &data[..content_len])?;
        let mac_valid = data[content_len..content_len + mac_len].ct_eq(self.tag.as_ref());

        if bool::from(padding_valid & mac_valid) {
            data.truncate(content_len);
            Ok(())
        } else {
            data.clear();
            Err(CryptoError::AuthenticationFailed)
        }
    }
}

/// Checks the padding of a decrypted record that is longer than its MAC, without a branch or an
/// early exit that depends on its content.
///
/// Returns whether the padding is valid and its length with the length byte. For invalid padding
/// that is 1, so that the caller computes a MAC in any case, as if there were no padding
/// (RFC 5246 §6.2.3.2, implementation note).
fn check_padding(data: &[u8], mac_len: usize) -> (Choice, usize) {
    let value = data[data.len() - 1];
    // The padding, its length byte and the MAC have to fit in the record.
    let room = (data.len() - mac_len - 1).min(MAX_PADDING_LEN - 1) as u16;

    // Every one of the last 256 bytes is looked at, and those before the padding are masked out.
    // This is arithmetic rather than `Choice`, whose optimization barrier for each byte would cost
    // more than the decryption; the one in the `ct_eq` below covers the result.
    let mut difference = 0;
    for (index, byte) in data.iter().rev().take(MAX_PADDING_LEN).enumerate() {
        // The top bit is set if `index <= value`: the difference is then negative.
        let in_padding = (index as u16).wrapping_sub(u16::from(value) + 1) >> 15;
        difference |= (byte ^ value) & (in_padding as u8).wrapping_neg();
    }
    let valid = !u16::from(value).ct_gt(&room) & difference.ct_eq(&0);

    let len = u16::conditional_select(&1, &(u16::from(value) + 1), valid);
    (valid, usize::from(len))
}
