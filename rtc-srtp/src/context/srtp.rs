use super::*;
use shared::{
    error::{Error, Result},
    marshal::{MarshalSize, Unmarshal},
};

use bytes::BytesMut;

impl Context {
    /// Decrypts an SRTP packet whose header has already been parsed.
    ///
    /// Saves re-parsing when the caller needed the header to route the packet. The header must
    /// be the one belonging to `encrypted`.
    ///
    /// # Errors
    ///
    /// Fails if authentication fails, if the packet is a replay, or if it is too short to hold
    /// the profile's auth tag.
    pub fn decrypt_rtp_with_header(
        &mut self,
        encrypted: &[u8],
        header: &rtp::Header,
    ) -> Result<BytesMut> {
        let auth_tag_len = self.cipher.rtp_auth_tag_len();
        if encrypted.len() < header.marshal_size() + auth_tag_len {
            return Err(Error::ErrTooShortRtp);
        }

        let (roc, diff, is_known) = self.pre_check_rtp_decrypt(header)?;

        let dst = self.cipher.decrypt_rtp(encrypted, header, roc)?;

        self.commit_rtp_decrypt(header, diff, is_known)?;

        Ok(dst)
    }

    /// The replay/rollover pre-check shared by the decrypt variants: for a known SSRC the replay
    /// detector rejects the sequence up front; for an unknown one nothing is recorded yet.
    /// Returns the rollover count, its delta and whether the SSRC had state.
    fn pre_check_rtp_decrypt(&mut self, header: &rtp::Header) -> Result<(u32, i32, bool)> {
        // Until the packet authenticates, anyone may have sent it, so it must not create state for
        // its SSRC, nor change what is there.
        let replayed = Error::SrtpSsrcDuplicated(header.ssrc, header.sequence_number);
        let known = self.srtp_ssrc_states.get_mut(&header.ssrc);
        let is_known = known.is_some();
        let (roc, diff, _) = match known {
            Some(state) => {
                if let Some(replay_detector) = &mut state.replay_detector
                    && !replay_detector.check(header.sequence_number as u64)
                {
                    return Err(replayed);
                }
                state.next_rollover_count(header.sequence_number)
            }
            None => SrtpSsrcState::default().next_rollover_count(header.sequence_number),
        };
        Ok((roc, diff, is_known))
    }

    /// The replay/rollover commit shared by the decrypt variants: runs after the cipher accepted
    /// the packet. Rejects the packet a second time when the SSRC was unknown and its first
    /// appearance turned out to be a replay.
    fn commit_rtp_decrypt(
        &mut self,
        header: &rtp::Header,
        diff: i32,
        is_known: bool,
    ) -> Result<()> {
        let replayed = Error::SrtpSsrcDuplicated(header.ssrc, header.sequence_number);
        let state = self.get_srtp_ssrc_state(header.ssrc);
        if let Some(replay_detector) = &mut state.replay_detector {
            if !is_known && !replay_detector.check(header.sequence_number as u64) {
                return Err(replayed);
            }
            replay_detector.accept();
        }
        state.update_rollover_count(header.sequence_number, diff);
        Ok(())
    }

    /// DecryptRTP decrypts a RTP packet with an encrypted payload
    pub fn decrypt_rtp(&mut self, encrypted: &[u8]) -> Result<BytesMut> {
        let mut buf = encrypted;
        let header = rtp::Header::unmarshal(&mut buf)?;
        self.decrypt_rtp_with_header(encrypted, &header)
    }

    /// Encrypts an RTP payload, using an already-parsed header.
    ///
    /// Saves re-parsing when the caller has just built the header. Returns the full protected
    /// packet, header included.
    ///
    /// # Errors
    ///
    /// Fails if the SRTP context has no key for this SSRC or the cipher rejects the input.
    pub fn encrypt_rtp_with_header(
        &mut self,
        plaintext: &[u8],
        header: &rtp::Header,
    ) -> Result<BytesMut> {
        let (roc, diff, ovf) = self
            .get_srtp_ssrc_state(header.ssrc)
            .next_rollover_count(header.sequence_number);
        if ovf {
            // ... when 2^48 SRTP packets or 2^31 SRTCP packets have been secured with the same key
            // (whichever occurs before), the key management MUST be called to provide new master key(s)
            // (previously stored and used keys MUST NOT be used again), or the session MUST be terminated.
            // https://www.rfc-editor.org/rfc/rfc3711#section-9.2
            return Err(Error::ErrExceededMaxPackets);
        }

        let dst = self.cipher.encrypt_rtp(plaintext, header, roc)?;

        self.get_srtp_ssrc_state(header.ssrc)
            .update_rollover_count(header.sequence_number, diff);

        Ok(dst)
    }

    /// EncryptRTP marshals and encrypts an RTP packet, writing to the dst buffer provided.
    /// If the dst buffer does not have the capacity to hold `len(plaintext) + 10` bytes, a new one will be allocated and returned.
    pub fn encrypt_rtp(&mut self, plaintext: &[u8]) -> Result<BytesMut> {
        let mut buf = plaintext;
        let header = rtp::Header::unmarshal(&mut buf)?;
        self.encrypt_rtp_with_header(plaintext, &header)
    }

    /// Encrypts an RTP packet in place: `packet` holds the full plaintext RTP packet (header +
    /// payload); on return the payload region is encrypted and the auth tag appended, so `packet`
    /// holds the full protected packet.
    ///
    /// Unlike [`encrypt_rtp`](Self::encrypt_rtp) this never allocates or copies, provided the
    /// buffer has spare capacity for the auth tag (reserve `rtp_auth_tag_len` /
    /// `aead_auth_tag_len` bytes beforehand; the buffer still grows correctly if not).
    ///
    /// # Errors
    ///
    /// Fails if the SRTP context has no key for this SSRC or the cipher rejects the input.
    ///
    /// On error the contents of `packet` are unspecified.
    pub fn encrypt_rtp_in_place(&mut self, packet: &mut BytesMut) -> Result<()> {
        let mut buf = &packet[..];
        let header = rtp::Header::unmarshal(&mut buf)?;
        self.encrypt_rtp_with_header_in_place(packet, &header)
    }

    /// In-place variant of [`encrypt_rtp_with_header`](Self::encrypt_rtp_with_header): the parsed
    /// header must belong to `packet`.
    pub fn encrypt_rtp_with_header_in_place(
        &mut self,
        packet: &mut BytesMut,
        header: &rtp::Header,
    ) -> Result<()> {
        let (roc, diff, ovf) = self
            .get_srtp_ssrc_state(header.ssrc)
            .next_rollover_count(header.sequence_number);
        if ovf {
            // ... when 2^48 SRTP packets or 2^31 SRTCP packets have been secured with the same key
            // (whichever occurs before), the key management MUST be called to provide new master key(s)
            // (previously stored and used keys MUST NOT be used again), or the session MUST be terminated.
            // https://www.rfc-editor.org/rfc/rfc3711#section-9.2
            return Err(Error::ErrExceededMaxPackets);
        }

        self.cipher.encrypt_rtp_in_place(packet, header, roc)?;

        self.get_srtp_ssrc_state(header.ssrc)
            .update_rollover_count(header.sequence_number, diff);

        Ok(())
    }

    /// Decrypts an SRTP packet in place: `packet` holds the full protected packet (header +
    /// encrypted payload + auth tag); on return the payload region is decrypted and the auth tag
    /// removed, so `packet` holds the header and the plaintext payload.
    ///
    /// Unlike [`decrypt_rtp`](Self::decrypt_rtp) this never allocates or copies. Replay and
    /// rollover state semantics are identical to the allocating variants.
    ///
    /// # Errors
    ///
    /// Fails if authentication fails, if the packet is a replay, or if it is too short to hold
    /// the profile's auth tag.
    ///
    /// On error the contents of `packet` are unspecified and the packet must be discarded
    /// (RFC 3711 §3.3): with an AEAD profile a failed authentication may already have
    /// overwritten the payload, and a replay recognised after authentication leaves it
    /// decrypted. Do not forward or reuse the bytes as if they were still the received packet.
    pub fn decrypt_rtp_in_place(&mut self, packet: &mut BytesMut) -> Result<()> {
        let mut buf = &packet[..];
        let header = rtp::Header::unmarshal(&mut buf)?;
        self.decrypt_rtp_with_header_in_place(packet, &header)
    }

    /// In-place variant of [`decrypt_rtp_with_header`](Self::decrypt_rtp_with_header): the parsed
    /// header must belong to `packet`. Errors leave `packet` as
    /// [`decrypt_rtp_in_place`](Self::decrypt_rtp_in_place) describes.
    pub fn decrypt_rtp_with_header_in_place(
        &mut self,
        packet: &mut BytesMut,
        header: &rtp::Header,
    ) -> Result<()> {
        let auth_tag_len = self.cipher.rtp_auth_tag_len();
        if packet.len() < header.marshal_size() + auth_tag_len {
            return Err(Error::ErrTooShortRtp);
        }

        let (roc, diff, is_known) = self.pre_check_rtp_decrypt(header)?;

        self.cipher.decrypt_rtp_in_place(packet, header, roc)?;

        self.commit_rtp_decrypt(header, diff, is_known)?;

        Ok(())
    }
}
