#[cfg(test)]
mod packet_test;

use crate::header::*;
use shared::{
    error::{Error, Result},
    marshal::{Marshal, MarshalSize, Unmarshal},
};

use bytes::{Buf, BufMut, Bytes};
use std::fmt;

/// Packet represents an RTP Packet
/// NOTE: Raw is populated by Marshal/Unmarshal and should not be modified
#[derive(Debug, Eq, PartialEq, Default, Clone)]
#[non_exhaustive]
pub struct Packet {
    /// The packet header.
    pub header: Header,
    /// The media payload, in whatever format the payload type implies.
    pub payload: Bytes,
}

impl Packet {
    /// Creates a packet from its header and payload.
    pub fn new(header: Header, payload: Bytes) -> Self {
        Self { header, payload }
    }
}

impl fmt::Display for Packet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut out = "RTP PACKET:\n".to_string();

        out += format!("\tVersion: {}\n", self.header.version).as_str();
        out += format!("\tMarker: {}\n", self.header.marker).as_str();
        out += format!("\tPayload Type: {}\n", self.header.payload_type).as_str();
        out += format!("\tSequence Number: {}\n", self.header.sequence_number).as_str();
        out += format!("\tTimestamp: {}\n", self.header.timestamp).as_str();
        out += format!("\tSSRC: {} ({:x})\n", self.header.ssrc, self.header.ssrc).as_str();
        out += format!("\tPayload Length: {}\n", self.payload.len()).as_str();

        write!(f, "{out}")
    }
}

impl Unmarshal for Packet {
    /// Unmarshal parses the passed byte slice and stores the result in the Header this method is called upon
    fn unmarshal<B>(raw_packet: &mut B) -> Result<Self>
    where
        Self: Sized,
        B: Buf,
    {
        let mut header = Header::unmarshal(raw_packet)?;
        let payload_len = raw_packet.remaining();
        let mut payload = raw_packet.copy_to_bytes(payload_len);
        if header.padding {
            let padding_size = *payload.last().ok_or(Error::ErrShortPacket)?;
            // RFC 3550 section 5.1: the count includes the octet that holds it.
            if padding_size == 0 {
                return Err(Error::WrongPadding);
            }
            let media_len = payload_len
                .checked_sub(padding_size as usize)
                .ok_or(Error::ErrShortPacket)?;
            payload.truncate(media_len);
            header.padding_size = padding_size;
        }
        Ok(Packet { header, payload })
    }
}

impl Packet {
    /// The number of padding octets the packet is marshaled with, see [`Header::padding_size`].
    fn padding_len(&self) -> usize {
        if !self.header.padding {
            0
        } else if self.header.padding_size != 0 {
            self.header.padding_size as usize
        } else {
            4 - self.payload.len() % 4
        }
    }
}

impl MarshalSize for Packet {
    /// MarshalSize returns the size of the packet once marshaled.
    fn marshal_size(&self) -> usize {
        self.header.marshal_size() + self.payload.len() + self.padding_len()
    }
}

impl Marshal for Packet {
    /// MarshalTo serializes the packet and writes to the buffer.
    fn marshal_to(&self, mut buf: &mut [u8]) -> Result<usize> {
        if buf.remaining_mut() < self.marshal_size() {
            return Err(Error::ErrBufferTooSmall);
        }

        let n = self.header.marshal_to(buf)?;
        buf = &mut buf[n..];
        buf.put(&*self.payload);
        let padding_len = self.padding_len();
        if padding_len > 0 {
            buf.put_bytes(0, padding_len - 1);
            buf.put_u8(padding_len as u8);
        }

        Ok(n + self.payload.len() + padding_len)
    }
}
