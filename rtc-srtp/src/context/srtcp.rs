use super::*;
use crate::key_derivation::SRTCP_INDEX_SIZE;
use shared::{error::Result, marshal::Unmarshal};

use bytes::BytesMut;

impl Context {
    /// DecryptRTCP decrypts a RTCP packet with an encrypted payload
    pub fn decrypt_rtcp(&mut self, encrypted: &[u8]) -> Result<BytesMut> {
        // A received SRTCP packet must be at least the minimum valid size for the
        // negotiated profile: the RTCP header through the SSRC (read at bytes
        // 4..8), the trailing SRTCP index, and the auth tag that `get_rtcp_index`
        // and the cipher read from the end (the HMAC tag for AES-CM, the AEAD tag
        // for GCM). A shorter packet from the network would otherwise index out
        // of bounds and panic (a remotely triggerable DoS). This is self-
        // contained: it does not rely on the individual ciphers' own guards.
        let min_len = 8
            + SRTCP_INDEX_SIZE
            + self.cipher.rtcp_auth_tag_len()
            + self.cipher.aead_auth_tag_len();
        if encrypted.len() < min_len {
            return Err(Error::ErrTooShortRtcp);
        }

        let mut buf = encrypted;
        rtcp::Header::unmarshal(&mut buf)?;

        let index = self.cipher.get_rtcp_index(encrypted);
        let ssrc = u32::from_be_bytes([encrypted[4], encrypted[5], encrypted[6], encrypted[7]]);

        // Until the packet authenticates, anyone may have sent it, so it must not create state for
        // its SSRC, nor change what is there.
        let known = self.srtcp_ssrc_states.get_mut(&ssrc);
        let is_known = known.is_some();
        if let Some(state) = known
            && let Some(replay_detector) = &mut state.replay_detector
            && !replay_detector.check(index as u64)
        {
            return Err(Error::SrtcpSsrcDuplicated(ssrc, index));
        }

        let dst = self.cipher.decrypt_rtcp(encrypted, index, ssrc)?;

        if let Some(replay_detector) = &mut self.get_srtcp_ssrc_state(ssrc).replay_detector {
            if !is_known && !replay_detector.check(index as u64) {
                return Err(Error::SrtcpSsrcDuplicated(ssrc, index));
            }
            replay_detector.accept();
        }

        Ok(dst)
    }

    /// EncryptRTCP marshals and encrypts an RTCP packet, writing to the dst buffer provided.
    /// If the dst buffer does not have the capacity to hold `len(plaintext) + 14` bytes, a new one will be allocated and returned.
    pub fn encrypt_rtcp(&mut self, decrypted: &[u8]) -> Result<BytesMut> {
        if decrypted.len() < 8 {
            return Err(Error::ErrTooShortRtcp);
        }

        let mut buf = decrypted;
        rtcp::Header::unmarshal(&mut buf)?;

        let ssrc = u32::from_be_bytes([decrypted[4], decrypted[5], decrypted[6], decrypted[7]]);

        let index = {
            let state = self.get_srtcp_ssrc_state(ssrc);
            state.srtcp_index += 1;
            if state.srtcp_index > MAX_SRTCP_INDEX {
                state.srtcp_index = 0;
            }
            state.srtcp_index
        };

        self.cipher.encrypt_rtcp(decrypted, index, ssrc)
    }

    /// Encrypts an RTCP packet in place: `packet` holds the full plaintext RTCP packet; on
    /// return it holds the full protected SRTCP packet (encrypted payload + auth tag + the
    /// E-flag/index trailer).
    ///
    /// Unlike [`encrypt_rtcp`](Self::encrypt_rtcp) this never allocates or copies, provided the
    /// buffer has spare capacity for the trailer (`rtcp_auth_tag_len` + `SRTCP_INDEX_SIZE`;
    /// the buffer still grows correctly if not). The SRTCP index is maintained per SSRC by
    /// the context, exactly as in the allocating variant.
    ///
    /// # Errors
    ///
    /// Fails if the RTCP packet is too short to hold the RTCP header.
    ///
    /// On error the contents of `packet` are unspecified.
    pub fn encrypt_rtcp_in_place(&mut self, packet: &mut BytesMut) -> Result<()> {
        if packet.len() < 8 {
            return Err(Error::ErrTooShortRtcp);
        }

        let mut buf = &packet[..];
        rtcp::Header::unmarshal(&mut buf)?;

        let ssrc = u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]);

        let index = {
            let state = self.get_srtcp_ssrc_state(ssrc);
            state.srtcp_index += 1;
            if state.srtcp_index > MAX_SRTCP_INDEX {
                state.srtcp_index = 0;
            }
            state.srtcp_index
        };

        self.cipher.encrypt_rtcp_in_place(packet, index, ssrc)
    }

    /// Decrypts an SRTCP packet in place: `packet` holds the full protected SRTCP packet; on
    /// return it holds the plaintext RTCP packet (the auth tag and the E-flag/index trailer
    /// removed). Replay and rollover state semantics are identical to the allocating variant.
    ///
    /// # Errors
    ///
    /// Fails if authentication fails, if the packet is a replay, or if it is too short.
    ///
    /// On error the contents of `packet` are unspecified and the packet must be discarded
    /// (RFC 3711 §3.3): with an AEAD profile a failed authentication may already have
    /// overwritten the payload, and a replay recognised after authentication leaves it
    /// decrypted. Do not forward or reuse the bytes as if they were still the received packet.
    pub fn decrypt_rtcp_in_place(&mut self, packet: &mut BytesMut) -> Result<()> {
        let min_len = 8
            + SRTCP_INDEX_SIZE
            + self.cipher.rtcp_auth_tag_len()
            + self.cipher.aead_auth_tag_len();
        if packet.len() < min_len {
            return Err(Error::ErrTooShortRtcp);
        }

        let mut buf = &packet[..];
        rtcp::Header::unmarshal(&mut buf)?;

        let index = self.cipher.get_rtcp_index(packet);
        let ssrc = u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]);

        // Until the packet authenticates, anyone may have sent it, so it must not create state for
        // its SSRC, nor change what is there.
        let known = self.srtcp_ssrc_states.get_mut(&ssrc);
        let is_known = known.is_some();
        if let Some(state) = known
            && let Some(replay_detector) = &mut state.replay_detector
            && !replay_detector.check(index as u64)
        {
            return Err(Error::SrtcpSsrcDuplicated(ssrc, index));
        }

        self.cipher.decrypt_rtcp_in_place(packet, index, ssrc)?;

        if let Some(replay_detector) = &mut self.get_srtcp_ssrc_state(ssrc).replay_detector {
            if !is_known && !replay_detector.check(index as u64) {
                return Err(Error::SrtcpSsrcDuplicated(ssrc, index));
            }
            replay_detector.accept();
        }

        Ok(())
    }
}
