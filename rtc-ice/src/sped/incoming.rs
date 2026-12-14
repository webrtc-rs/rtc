use stun::dtls_in_stun::{AckList, EmbeddedAck, EmbeddedDtls};
use stun::message::Message;

/// What one authenticated Binding message said about SPED.
#[derive(Debug)]
pub(crate) enum Received {
    /// Neither SPED attribute.
    Nothing,
    /// At least one SPED attribute; an absent acknowledgement reads as an empty one.
    Sped { acks: AckList, data: EmbeddedDtls },
}

impl Received {
    /// Reads `m`'s SPED attributes, in either order. A malformed acknowledgement is read as
    /// an empty one: the attribute still shows the peer speaks SPED, and its DATA is still
    /// taken, so the acknowledgement our response then carries is true.
    pub(crate) fn read(m: &Message) -> Self {
        match (EmbeddedAck::from_message(m), EmbeddedDtls::from_message(m)) {
            (EmbeddedAck::Absent, EmbeddedDtls::Absent) => Self::Nothing,
            (EmbeddedAck::List(acks), data) => Self::Sped { acks, data },
            (EmbeddedAck::Absent, data) => Self::Sped {
                acks: AckList::default(),
                data,
            },
            (EmbeddedAck::Malformed, data) => {
                log::debug!("reading a malformed DTLS-in-STUN acknowledgement as an empty one");
                Self::Sped {
                    acks: AckList::default(),
                    data,
                }
            }
        }
    }
}
