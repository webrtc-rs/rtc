//! The parts of TLS record protection that are the same for every provider.

/// Combines the write IV with a record number into the nonce of that record.
///
/// The record number is encoded big-endian, padded on the left with zeros to the length of the IV
/// and XORed with it. TLS 1.3 and DTLS 1.3 do this for every cipher suite (RFC 9846 §5.3), and
/// TLS 1.2 and DTLS 1.2 do it for ChaCha20-Poly1305 (RFC 7905 §2), where the record number of DTLS
/// is the epoch and the 48-bit sequence number.
#[must_use]
pub fn record_nonce(iv: &[u8; 12], record_number: u64) -> [u8; 12] {
    let mut nonce = *iv;
    for (byte, number) in nonce[4..].iter_mut().zip(record_number.to_be_bytes()) {
        *byte ^= number;
    }
    nonce
}

#[cfg(test)]
mod tests {
    use super::record_nonce;

    #[test]
    fn record_nonce_xors_the_last_eight_bytes() {
        // RFC 9001 A.5: the IV and the nonce of packet number 654360564.
        let iv = [
            0xe0, 0x45, 0x9b, 0x34, 0x74, 0xbd, 0xd0, 0xe4, 0x4a, 0x41, 0xc1, 0x44,
        ];
        let nonce = [
            0xe0, 0x45, 0x9b, 0x34, 0x74, 0xbd, 0xd0, 0xe4, 0x6d, 0x41, 0x7e, 0xb0,
        ];
        assert_eq!(record_nonce(&iv, 654_360_564), nonce);
        assert_eq!(record_nonce(&iv, 0), iv);
        assert_eq!(
            record_nonce(&[0; 12], u64::MAX),
            [0, 0, 0, 0, 255, 255, 255, 255, 255, 255, 255, 255]
        );
    }
}
