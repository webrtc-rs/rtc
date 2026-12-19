pub mod cipher_aead_aes_gcm;
pub mod cipher_aes_cm_hmac_sha1;

use crate::key_derivation::SRTCP_INDEX_SIZE;
use bytes::BytesMut;
use crypto::{CryptoError, RTCCrypto};

use shared::error::{Error, Result};

type Kdf = fn(&dyn RTCCrypto, u8, &[u8], &[u8], usize, usize) -> Result<Vec<u8>>;

pub(crate) fn crypto_error(error: CryptoError) -> Error {
    Error::Crypto(error.to_string())
}

///NOTE: Auth tag and AEAD auth tag are placed at the different position in SRTCP
///
///In non-AEAD cipher, the authentication tag is placed *after* the ESRTCP word
///(Encrypted-flag and SRTCP index).
///
///> AES_128_CM_HMAC_SHA1_80
///> | RTCP Header | Encrypted payload |E| SRTCP Index | Auth tag |
///>                                   ^               |----------|
///>                                   |                ^
///>                                   |                authTagLen=10
///>                                   aeadAuthTagLen=0
///
///In AEAD cipher, the AEAD authentication tag is embedded in the ciphertext.
///It is *before* the ESRTCP word (Encrypted-flag and SRTCP index).
///
///> AEAD_AES_128_GCM
///> | RTCP Header | Encrypted payload | AEAD auth tag |E| SRTCP Index |
///>                                   |---------------|               ^
///>                                    ^                              authTagLen=0
///>                                    aeadAuthTagLen=16
///
///See https://tools.ietf.org/html/rfc7714 for the full specifications.
///
/// Cipher represents a implementation of one
/// of the SRTP Specific ciphers.
pub(crate) trait Cipher: Send {
    /// Get RTP authenticated tag length.
    fn rtp_auth_tag_len(&self) -> usize;

    /// Get RTCP authenticated tag length.
    fn rtcp_auth_tag_len(&self) -> usize;

    /// Get AEAD auth key length of the cipher.
    fn aead_auth_tag_len(&self) -> usize;

    /// Retrieved RTCP index.
    fn get_rtcp_index(&self, input: &[u8]) -> usize;

    /// Encrypt RTP payload in place: `packet` holds the full plaintext RTP packet (header +
    /// payload). On return the payload region is encrypted and the auth tag appended, so
    /// `packet` holds the full protected packet.
    ///
    /// The buffer must have spare capacity for the tag (`rtp_auth_tag_len` bytes for
    /// AES_CM_HMAC_SHA1 profiles, `aead_auth_tag_len` for AEAD); reserve it beforehand to keep
    /// the call allocation-free. On error the contents of `packet` are unspecified.
    fn encrypt_rtp_in_place(
        &mut self,
        packet: &mut BytesMut,
        header: &rtp::Header,
        roc: u32,
    ) -> Result<()>;

    /// Encrypt RTP payload. The default implementation copies `payload` into a fresh buffer
    /// and delegates to [`encrypt_rtp_in_place`](Self::encrypt_rtp_in_place); implementors
    /// only need the in-place primitive.
    fn encrypt_rtp(&mut self, payload: &[u8], header: &rtp::Header, roc: u32) -> Result<BytesMut> {
        let mut packet = BytesMut::with_capacity(payload.len() + self.rtp_auth_tag_len());
        packet.extend_from_slice(payload);
        self.encrypt_rtp_in_place(&mut packet, header, roc)?;
        Ok(packet)
    }

    /// Decrypt RTP payload in place: `packet` holds the full protected packet (header +
    /// encrypted payload + auth tag). On return the payload region is decrypted and the auth
    /// tag removed, so `packet` holds the header and the plaintext payload.
    ///
    /// On error the contents of `packet` are unspecified: an AEAD backend may already have
    /// overwritten the payload when authentication fails. Implementations must not leave
    /// unauthenticated plaintext there, and callers must discard the packet (RFC 3711 §3.3).
    fn decrypt_rtp_in_place(
        &mut self,
        packet: &mut BytesMut,
        header: &rtp::Header,
        roc: u32,
    ) -> Result<()>;

    /// Decrypt RTP payload. The default implementation copies `payload` into a fresh buffer
    /// and delegates to [`decrypt_rtp_in_place`](Self::decrypt_rtp_in_place); the tag is
    /// verified before the payload is decrypted, as in all variants.
    fn decrypt_rtp(&mut self, payload: &[u8], header: &rtp::Header, roc: u32) -> Result<BytesMut> {
        let mut packet = BytesMut::with_capacity(payload.len());
        packet.extend_from_slice(payload);
        self.decrypt_rtp_in_place(&mut packet, header, roc)?;
        Ok(packet)
    }

    /// Encrypt RTCP payload in place: `packet` holds the full plaintext RTCP packet. On return
    /// the packet holds the full protected SRTCP packet (encrypted payload + auth tag + the
    /// E-flag/index trailer, per the profile's layout).
    ///
    /// The buffer must have spare capacity for the trailer (`rtcp_auth_tag_len` +
    /// `SRTCP_INDEX_SIZE`); reserve it beforehand to keep the call allocation-free. On error the
    /// contents of `packet` are unspecified.
    fn encrypt_rtcp_in_place(
        &mut self,
        packet: &mut BytesMut,
        srtcp_index: usize,
        ssrc: u32,
    ) -> Result<()>;

    /// Encrypt RTCP payload. The default implementation copies `payload` into a fresh buffer
    /// and delegates to [`encrypt_rtcp_in_place`](Self::encrypt_rtcp_in_place).
    fn encrypt_rtcp(&mut self, payload: &[u8], srtcp_index: usize, ssrc: u32) -> Result<BytesMut> {
        let mut packet =
            BytesMut::with_capacity(payload.len() + SRTCP_INDEX_SIZE + self.rtcp_auth_tag_len());
        packet.extend_from_slice(payload);
        self.encrypt_rtcp_in_place(&mut packet, srtcp_index, ssrc)?;
        Ok(packet)
    }

    /// Decrypt RTCP payload in place: `packet` holds the full protected SRTCP packet. On return
    /// the packet holds the plaintext RTCP packet (the auth tag and the E-flag/index trailer
    /// removed).
    ///
    /// On error the contents of `packet` are unspecified, as for
    /// [`decrypt_rtp_in_place`](Self::decrypt_rtp_in_place).
    fn decrypt_rtcp_in_place(
        &mut self,
        packet: &mut BytesMut,
        srtcp_index: usize,
        ssrc: u32,
    ) -> Result<()>;

    /// Decrypt RTCP payload. The default implementation copies `payload` into a fresh buffer
    /// and delegates to [`decrypt_rtcp_in_place`](Self::decrypt_rtcp_in_place); the tag is
    /// verified before the payload is decrypted, as in all variants.
    fn decrypt_rtcp(&mut self, payload: &[u8], srtcp_index: usize, ssrc: u32) -> Result<BytesMut> {
        let mut packet = BytesMut::with_capacity(payload.len());
        packet.extend_from_slice(payload);
        self.decrypt_rtcp_in_place(&mut packet, srtcp_index, ssrc)?;
        Ok(packet)
    }
}
