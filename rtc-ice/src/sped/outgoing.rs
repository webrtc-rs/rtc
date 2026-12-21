use shared::error::Result;
use stun::dtls_in_stun::{AckList, DtlsPacket};
use stun::fingerprint::FINGERPRINT_SIZE;
use stun::integrity::MESSAGE_INTEGRITY_SIZE;
use stun::message::{ATTRIBUTE_HEADER_SIZE, Message, Setter};

/// The largest Binding message SPED lets an embedded packet grow, MESSAGE-INTEGRITY and
/// FINGERPRINT included.
const MAX_MESSAGE_LEN: usize = 1200;
const INTEGRITY_AND_FINGERPRINT_LEN: usize =
    ATTRIBUTE_HEADER_SIZE + MESSAGE_INTEGRITY_SIZE + ATTRIBUTE_HEADER_SIZE + FINGERPRINT_SIZE;

/// The SPED attributes one outgoing Binding message carries, written just before
/// MESSAGE-INTEGRITY: the acknowledgements first, then at most one packet.
pub(crate) enum SpedAttributes {
    /// SPED is not active: the message is what it would be without SPED.
    Nothing,
    /// Acknowledge only (possibly an empty list, which tells the peer SPED is active).
    Acknowledge(AckList),
    /// Acknowledge, then embed the first candidate that keeps the message within 1200 bytes;
    /// one that does not fit is skipped, never truncated.
    Embed {
        acks: AckList,
        candidates: Vec<DtlsPacket>,
        budget: usize,
    },
}

impl Setter for SpedAttributes {
    fn add_to(&self, m: &mut Message) -> Result<()> {
        match self {
            Self::Nothing => Ok(()),
            Self::Acknowledge(acks) => acks.add_to(m),
            Self::Embed {
                acks,
                candidates,
                budget,
            } => {
                acks.add_to(m)?;
                let room = MAX_MESSAGE_LEN
                    .min(*budget)
                    .saturating_sub(m.raw.len() + INTEGRITY_AND_FINGERPRINT_LEN);
                candidates
                    .iter()
                    .find(|packet| {
                        ATTRIBUTE_HEADER_SIZE + packet.as_bytes().len().next_multiple_of(4) <= room
                    })
                    .map_or(Ok(()), |packet| packet.add_to(m))
            }
        }
    }
}
