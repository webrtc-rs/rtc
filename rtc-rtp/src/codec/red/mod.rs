//! RFC 2198 Redundant Audio Data (RED) payload format.
//!
//! Each RED RTP packet carries the current primary audio frame preceded by zero or more copies of
//! earlier frames from the same stream, encoded with 14-bit RTP timestamp offsets and 10-bit
//! lengths ([RFC 2198 section 3](https://datatracker.ietf.org/doc/html/rfc2198#section-3)).
//! Because lost frames are recovered directly from later packets without a round trip, RED is
//! commonly paired with Opus (`audio/red`, `a=fmtp:63 111/111`).
//!
//! # Sending
//!
//! Use [`RedPayloader`] with [`Packetizer`](crate::packetizer::Packetizer) (which supplies the
//! RTP timestamp on each frame, including across [`skip_samples`](crate::packetizer::Packetizer::skip_samples))
//! or call [`RedPayloader::payload_at`] directly when managing timestamps yourself.
//!
//! # Receiving
//!
//! Call [`depacketize_packet`] (or [`depacketize`]) to unpack every [`RedBlock`] in chronological
//! order, and deduplicate by `(payload_type, timestamp)` in your audio jitter buffer or decoder.

#[cfg(test)]
mod red_test;

use crate::packet::Packet;
use crate::packetizer::{Frame, Payloader};
use bytes::{BufMut, Bytes, BytesMut};
use shared::error::{Error, Result};
use std::collections::VecDeque;

/// Maximum 14-bit timestamp offset representable in an RFC 2198 redundant block header (16,383
/// RTP clock ticks, ~341 ms at 48 kHz).
pub const MAX_TIMESTAMP_OFFSET: u32 = (1 << 14) - 1;

/// Maximum 10-bit byte length representable in an RFC 2198 redundant block header (1,023 bytes).
///
/// Primary frames larger than this limit are still sent as the primary block (whose header has no
/// length field), but are not cached as redundant blocks for subsequent packets.
pub const MAX_BLOCK_LENGTH: usize = (1 << 10) - 1;

/// Default number of redundant copies prepended to each primary frame.
pub const DEFAULT_REDUNDANCY_DEPTH: usize = 1;

const REDUNDANT_HEADER_LEN: usize = 4;
const PRIMARY_HEADER_LEN: usize = 1;

/// One encoded audio block extracted from an RFC 2198 RED payload.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RedBlock {
    /// 7-bit RTP payload type of the inner encoding (for example, Opus).
    pub payload_type: u8,
    /// RTP timestamp of this block.
    ///
    /// For redundant blocks this is `packet_timestamp.wrapping_sub(timestamp_offset)`; for the
    /// primary block it equals `packet_timestamp`.
    pub timestamp: u32,
    /// Zero-copy slice of the encoded audio payload.
    pub payload: Bytes,
    /// `true` for the final primary block in the RED packet, `false` for earlier redundant blocks.
    pub is_primary: bool,
}

#[derive(Debug, Clone)]
struct StoredFrame {
    payload: Bytes,
    timestamp: u32,
}

/// RFC 2198 RED payloader for a single primary audio payload type (such as Opus).
///
/// Prepends up to [`depth`](Self::depth) recent primary frames as redundant blocks, selecting
/// newest-first to fit within `mtu` and serializing oldest-first on the wire as required by
/// RFC 2198 section 3.
#[derive(Debug, Clone)]
pub struct RedPayloader {
    payload_type: u8,
    depth: usize,
    history: VecDeque<StoredFrame>,
}

impl RedPayloader {
    /// Creates a new RED payloader wrapping frames of `payload_type` with
    /// [`DEFAULT_REDUNDANCY_DEPTH`] redundant copies per packet.
    ///
    /// # Errors
    ///
    /// Returns an error if `payload_type` exceeds the 7-bit RTP payload type range (`0..=127`).
    pub fn new(payload_type: u8) -> Result<Self> {
        if payload_type > 0x7F {
            return Err(Error::Other(format!(
                "RED primary payload type {payload_type} exceeds 7-bit range"
            )));
        }
        Ok(Self {
            payload_type,
            depth: DEFAULT_REDUNDANCY_DEPTH,
            history: VecDeque::new(),
        })
    }

    /// Configures how many previous frames are prepended as redundant blocks (`0` sends primary
    /// blocks only).
    pub fn with_depth(mut self, depth: usize) -> Self {
        self.depth = depth;
        while self.history.len() > depth {
            self.history.pop_front();
        }
        self
    }

    /// The 7-bit RTP payload type written into each inner block header.
    pub fn payload_type(&self) -> u8 {
        self.payload_type
    }

    /// The maximum number of redundant copies prepended to each primary frame.
    pub fn depth(&self) -> usize {
        self.depth
    }

    /// Clears stored redundancy history (for example after a discontinuity or track switch).
    pub fn reset(&mut self) {
        self.history.clear();
    }

    /// Encodes `payload` at RTP `timestamp` into a single RFC 2198 RED payload no larger than
    /// `mtu`.
    ///
    /// Returns an empty [`Bytes`] if `payload` is empty. Fails without mutating history if `mtu`
    /// cannot fit the primary block or if `timestamp` duplicates the immediately preceding stored
    /// frame while `depth > 0`.
    ///
    /// # Errors
    ///
    /// Returns an error if `mtu` is too small for the primary block (1-byte header + `payload`) or
    /// if `timestamp` repeats the last stored frame's timestamp while redundancy is enabled.
    pub fn payload_at(&mut self, mtu: usize, timestamp: u32, payload: &Bytes) -> Result<Bytes> {
        if payload.is_empty() {
            return Ok(Bytes::new());
        }

        let primary_total = PRIMARY_HEADER_LEN + payload.len();
        if mtu < primary_total {
            return Err(Error::Other(format!(
                "MTU {mtu} too small for RED primary block ({primary_total} bytes)"
            )));
        }

        if self.depth > 0
            && self
                .history
                .back()
                .is_some_and(|last| last.timestamp == timestamp)
        {
            return Err(Error::Other(format!(
                "RED frame repeats previous RTP timestamp {timestamp}"
            )));
        }

        // Select newest redundant frames that fit within `mtu` and RFC 2198's 14-bit offset window.
        let mut used = primary_total;
        let mut take = 0usize;
        for entry in self.history.iter().rev().take(self.depth) {
            let offset = timestamp.wrapping_sub(entry.timestamp);
            if offset == 0 || offset > MAX_TIMESTAMP_OFFSET {
                break;
            }
            let block_cost = REDUNDANT_HEADER_LEN + entry.payload.len();
            if used + block_cost > mtu {
                break;
            }
            used += block_cost;
            take += 1;
        }

        let start = self.history.len() - take;
        let mut out = BytesMut::with_capacity(used);

        // Emit redundant block headers oldest-first (F=1).
        for entry in self.history.iter().skip(start) {
            let offset = timestamp.wrapping_sub(entry.timestamp);
            let len = entry.payload.len();
            out.put_u8(0x80 | self.payload_type);
            out.put_u8((offset >> 6) as u8);
            out.put_u8((((offset & 0x3F) << 2) as u8) | ((len >> 8) as u8));
            out.put_u8((len & 0xFF) as u8);
        }

        // Primary block header (F=0).
        out.put_u8(self.payload_type);

        // Redundant block data oldest-first, followed by primary data.
        for entry in self.history.iter().skip(start) {
            out.put_slice(&entry.payload);
        }
        out.put_slice(payload);

        // Commit history only after validation and serialization succeed.
        while self
            .history
            .front()
            .is_some_and(|f| timestamp.wrapping_sub(f.timestamp) > MAX_TIMESTAMP_OFFSET)
        {
            self.history.pop_front();
        }
        if self.depth > 0 && payload.len() <= MAX_BLOCK_LENGTH {
            self.history.push_back(StoredFrame {
                payload: payload.clone(),
                timestamp,
            });
            while self.history.len() > self.depth {
                self.history.pop_front();
            }
        }

        Ok(out.freeze())
    }
}

impl Payloader for RedPayloader {
    fn payload(&mut self, mtu: usize, payload: &Bytes) -> Result<Vec<Bytes>> {
        if self.depth > 0 {
            return Err(Error::Other(
                "RedPayloader with redundancy requires RTP timestamps; use Packetizer or RedPayloader::payload_at"
                    .to_owned(),
            ));
        }
        if payload.is_empty() {
            return Ok(vec![]);
        }
        Ok(vec![self.payload_at(mtu, 0, payload)?])
    }

    fn payload_frames_at(
        &mut self,
        mtu: usize,
        timestamp: u32,
        frames: &[Frame],
    ) -> Result<(usize, Vec<Bytes>)> {
        let Some(frame) = frames.first() else {
            return Ok((0, vec![]));
        };
        if frame.data.is_empty() {
            return Ok((1, vec![]));
        }
        Ok((1, vec![self.payload_at(mtu, timestamp, &frame.data)?]))
    }

    fn clone_to(&self) -> Box<dyn Payloader> {
        Box::new(self.clone())
    }
}

/// Unpacks an RFC 2198 RED payload into its constituent blocks in chronological (oldest-first)
/// order, with the primary block last.
///
/// Block payloads are zero-copy slices of `payload`.
///
/// # Errors
///
/// Returns [`Error::ErrShortPacket`] if `payload` is empty or truncated before all headers and
/// declared block lengths are read.
pub fn depacketize(timestamp: u32, payload: &Bytes) -> Result<Vec<RedBlock>> {
    if payload.is_empty() {
        return Err(Error::ErrShortPacket);
    }

    let mut headers: Vec<(u8, u32, usize)> = Vec::new();
    let mut cursor = 0usize;
    let mut redundant_data_len = 0usize;

    loop {
        if cursor >= payload.len() {
            return Err(Error::ErrShortPacket);
        }
        let first = payload[cursor];
        let pt = first & 0x7F;
        if first & 0x80 == 0 {
            cursor += PRIMARY_HEADER_LEN;
            if cursor
                .checked_add(redundant_data_len)
                .is_none_or(|end| end > payload.len())
            {
                return Err(Error::ErrShortPacket);
            }

            let mut blocks = Vec::with_capacity(headers.len() + 1);
            let mut data_offset = cursor;
            for (block_pt, ts_offset, block_len) in headers {
                let end = data_offset + block_len;
                blocks.push(RedBlock {
                    payload_type: block_pt,
                    timestamp: timestamp.wrapping_sub(ts_offset),
                    payload: payload.slice(data_offset..end),
                    is_primary: false,
                });
                data_offset = end;
            }
            blocks.push(RedBlock {
                payload_type: pt,
                timestamp,
                payload: payload.slice(data_offset..),
                is_primary: true,
            });
            return Ok(blocks);
        }

        if cursor + REDUNDANT_HEADER_LEN > payload.len() {
            return Err(Error::ErrShortPacket);
        }
        let b1 = payload[cursor + 1];
        let b2 = payload[cursor + 2];
        let b3 = payload[cursor + 3];
        let ts_offset = (u32::from(b1) << 6) | (u32::from(b2) >> 2);
        let block_len = ((usize::from(b2) & 0x03) << 8) | usize::from(b3);
        redundant_data_len = redundant_data_len
            .checked_add(block_len)
            .ok_or(Error::ErrShortPacket)?;
        headers.push((pt, ts_offset, block_len));
        cursor += REDUNDANT_HEADER_LEN;
    }
}

/// Unpacks an RFC 2198 RED RTP [`Packet`] into its constituent [`RedBlock`]s in chronological
/// order.
///
/// Returns an empty `Vec` for RFC 3550 padding-only RTP packets (`packet.header.padding &&
/// packet.payload.is_empty()`), which peers such as Chrome transmit on the audio RED payload type
/// for bandwidth probing.
///
/// # Errors
///
/// Returns [`Error::ErrShortPacket`] if a non-padding packet has an empty or truncated RED payload.
pub fn depacketize_packet(packet: &Packet) -> Result<Vec<RedBlock>> {
    if packet.header.padding && packet.payload.is_empty() {
        return Ok(Vec::new());
    }
    depacketize(packet.header.timestamp, &packet.payload)
}
