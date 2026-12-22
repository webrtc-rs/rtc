#[cfg(test)]
mod dtls_in_stun_test;

use crate::attributes::{ATTR_DTLS_IN_STUN, ATTR_DTLS_IN_STUN_ACK};
use crate::fingerprint::CRC_32;
use crate::message::{Message, Setter};
use bytes::Bytes;
use shared::error::{Error, Result};
use shared::util::match_dtls;
use std::collections::VecDeque;

const DTLS_RECORD_HEADER_LEN: usize = 13;
const DIGEST_LEN: usize = 4;

/// One whole DTLS datagram, as carried in `DTLS-IN-STUN`.
///
/// Holds at least a DTLS record header, and starts with a DTLS content type (20..=63, the
/// RFC 9443 demultiplexing range); anything else is not a packet. The content type is not
/// narrowed to handshake records: a DTLS 1.2 flight includes ChangeCipherSpec and DTLS 1.3
/// encrypts most handshake records, so alerts and application data are packets too. Handing
/// over only handshake flights is the caller's job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DtlsPacket(Bytes);

impl DtlsPacket {
    /// Validates `datagram` as a DTLS packet.
    ///
    /// # Errors
    ///
    /// [`Error::ErrDtlspacketInvalidLength`] below a record header,
    /// [`Error::ErrInvalidContentType`] if the first byte is not a DTLS content type.
    pub fn new(datagram: Bytes) -> Result<Self> {
        if datagram.len() < DTLS_RECORD_HEADER_LEN {
            return Err(Error::ErrDtlspacketInvalidLength);
        }
        if !match_dtls(&datagram) {
            return Err(Error::ErrInvalidContentType);
        }
        Ok(Self(datagram))
    }

    /// The datagram's bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The digest a peer acknowledges this packet with.
    pub fn digest(&self) -> PacketDigest {
        PacketDigest(CRC_32.checksum(&self.0))
    }
}

impl Setter for DtlsPacket {
    /// Adds this packet as the `DTLS-IN-STUN` attribute.
    fn add_to(&self, m: &mut Message) -> Result<()> {
        m.add(ATTR_DTLS_IN_STUN, &self.0);
        Ok(())
    }
}

/// The CRC-32 (ISO-HDLC, as `FINGERPRINT` before its XOR) of one DTLS packet.
///
/// Obtained only from a [`DtlsPacket`] or by decoding a received [`EmbeddedAck`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketDigest(u32);

/// Distinct packet digests, oldest first. Received lists retain every digest.
/// Only the newest four are sent (SPED draft-01 §§3.3.3.2 and 4.3).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AckList(VecDeque<PacketDigest>);

impl AckList {
    /// The most digests we send (the cap draft-hancke-webrtc-sped recommends).
    const CAPACITY: usize = 4;

    /// Records `digest` unless already listed, dropping the oldest digest when full.
    pub fn record(&mut self, digest: PacketDigest) {
        if self.0.contains(&digest) {
            return;
        }
        while self.0.len() >= Self::CAPACITY {
            self.0.pop_front();
        }
        self.0.push_back(digest);
    }

    /// The listed digests, oldest first.
    pub fn iter(&self) -> impl Iterator<Item = PacketDigest> + '_ {
        self.0.iter().copied()
    }
}

impl Setter for AckList {
    /// Adds this list as the `DTLS-IN-STUN-ACK` attribute, empty if the list is.
    fn add_to(&self, m: &mut Message) -> Result<()> {
        let value: Vec<u8> = self
            .iter()
            .skip(self.0.len().saturating_sub(Self::CAPACITY))
            .flat_map(|d| d.0.to_be_bytes())
            .collect();
        m.add(ATTR_DTLS_IN_STUN_ACK, &value);
        Ok(())
    }
}

/// What a received message's `DTLS-IN-STUN-ACK` attribute said.
///
/// Exhaustive: the attribute is absent, unreadable, or a list, by construction.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum EmbeddedAck {
    /// The message has no `DTLS-IN-STUN-ACK` attribute.
    Absent,
    /// The attribute is present, but its length is not a multiple of four bytes.
    Malformed,
    /// The attribute lists these digests, possibly none; a repeated digest is listed once.
    List(AckList),
}

impl EmbeddedAck {
    /// Reads `m`'s `DTLS-IN-STUN-ACK` attribute.
    pub fn from_message(m: &Message) -> Self {
        let Ok(value) = m.get(ATTR_DTLS_IN_STUN_ACK) else {
            return Self::Absent;
        };
        let (digests, rest) = value.as_chunks::<DIGEST_LEN>();
        if !rest.is_empty() {
            return Self::Malformed;
        }
        let mut acks = AckList::default();
        // Keep the small common case allocation-free beyond the deque.
        if digests.len() <= AckList::CAPACITY {
            for digest in digests {
                acks.record(PacketDigest(u32::from_be_bytes(*digest)));
            }
        } else {
            let mut seen = std::collections::HashSet::new();
            for digest in digests {
                let value = u32::from_be_bytes(*digest);
                if seen.insert(value) {
                    acks.0.push_back(PacketDigest(value));
                }
            }
        }
        Self::List(acks)
    }
}

/// What a received message's `DTLS-IN-STUN` attribute said.
///
/// Exhaustive: the attribute is absent, empty, not a packet, or a packet, by construction.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum EmbeddedDtls {
    /// The message has no `DTLS-IN-STUN` attribute.
    Absent,
    /// The attribute is present with an empty value.
    Empty,
    /// The attribute's value is not a DTLS packet; the draft has it silently discarded.
    Malformed,
    /// The attribute carries this packet.
    Packet(DtlsPacket),
}

impl EmbeddedDtls {
    /// Reads `m`'s `DTLS-IN-STUN` attribute.
    pub fn from_message(m: &Message) -> Self {
        match m.get(ATTR_DTLS_IN_STUN) {
            Err(_) => Self::Absent,
            Ok(value) if value.is_empty() => Self::Empty,
            Ok(value) => DtlsPacket::new(Bytes::from(value)).map_or(Self::Malformed, Self::Packet),
        }
    }
}
