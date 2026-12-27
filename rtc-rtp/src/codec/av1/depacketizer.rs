//! AV1 RTP Depacketizer
//!
//! Reads AV1 RTP packets and outputs AV1 low overhead bitstream format.
//! Based on <https://aomediacodec.github.io/av1-rtp-spec/>

use bytes::{BufMut, Bytes, BytesMut};

use crate::codec::MAX_REASSEMBLED_UNIT_SIZE;
use crate::codec::av1::leb128::read_leb128;
use crate::codec::av1::obu::{
    OBU_HAS_EXTENSION_BIT, OBU_HAS_SIZE_BIT, OBU_TYPE_MASK, OBU_TYPE_TEMPORAL_DELIMITER,
    OBU_TYPE_TILE_LIST,
};
use crate::packetizer::Depacketizer;
use shared::error::{Error, Result};

// AV1 Aggregation Header bit masks
const AV1_Z_MASK: u8 = 0b1000_0000;
const AV1_Y_MASK: u8 = 0b0100_0000;
const AV1_W_MASK: u8 = 0b0011_0000;
const AV1_N_MASK: u8 = 0b0000_1000;

/// AV1 RTP Depacketizer
///
/// Depacketizes AV1 RTP packets into low overhead bitstream format with obu_size fields.
#[derive(Default, Debug, Clone)]
pub struct Av1Depacketizer {
    /// Buffer for fragmented OBU from previous packet
    buffer: BytesMut,
    /// Whether the OBU in `buffer` continues in the next packet. What there is of it may be empty.
    fragment_open: bool,
    /// Whether an OBU of this sample was given up without its last fragment.
    fragment_lost: bool,
    /// Z flag from aggregation header - first OBU is continuation
    pub z: bool,
    /// Y flag from aggregation header - last OBU will continue
    pub y: bool,
    /// N flag from aggregation header - new coded video sequence
    pub n: bool,
}

impl Av1Depacketizer {
    /// An AV1 depacketizer with no buffered fragments.
    pub fn new() -> Self {
        Self::default()
    }
}

impl Depacketizer for Av1Depacketizer {
    /// Depacketize parses an AV1 RTP payload into OBU stream with obu_size_field.
    ///
    /// Reference: <https://aomediacodec.github.io/av1-rtp-spec/>
    fn depacketize(&mut self, payload: &Bytes) -> Result<Bytes> {
        if payload.len() <= 1 {
            return Err(Error::ErrShortPacket);
        }

        // Parse aggregation header
        // |Z|Y| W |N|-|-|-|
        let obu_z = (payload[0] & AV1_Z_MASK) != 0;
        let obu_y = (payload[0] & AV1_Y_MASK) != 0;
        let obu_count = (payload[0] & AV1_W_MASK) >> 4;
        let obu_n = (payload[0] & AV1_N_MASK) != 0;

        self.z = obu_z;
        self.y = obu_y;
        self.n = obu_n;

        // A fragment that has to continue in this packet (Y flag of the one before) does not if a new
        // coded video sequence starts, or if the Z flag is not set.
        if (obu_n || !obu_z) && self.fragment_open {
            self.buffer.clear();
            self.fragment_open = false;
            self.fragment_lost = true;
        }

        let mut result = BytesMut::new();
        let mut offset = 1; // Skip aggregation header
        let mut obu_offset = 0;

        // The last element has no length field if W is set, so an empty one takes no space. That still
        // matters if it continues in the next packet.
        while offset < payload.len()
            || (obu_y && obu_count != 0 && obu_offset + 1 == obu_count as usize)
        {
            let is_first = obu_offset == 0;
            let is_last = obu_count != 0 && obu_offset == (obu_count - 1) as usize;

            // Read OBU element length
            let (length_field, is_last) = if obu_count == 0 || !is_last {
                // W=0 or not last element: length field present
                let payload_slice = payload.slice(offset..);
                let (len, n) = read_leb128(&payload_slice);
                if n == 0 {
                    return Err(Error::ErrShortPacket);
                }
                offset += n;

                // Check if this is actually the last element when W=0
                let is_last_w0 = obu_count == 0 && len as usize == payload.len() - offset;
                (len as usize, is_last || is_last_w0)
            } else {
                // Last element when W != 0: no length field
                (payload.len() - offset, true)
            };

            if length_field > payload.len() - offset {
                return Err(Error::ErrShortPacket);
            }

            let element = payload.slice(offset..offset + length_field);
            offset += length_field;

            // Whether this is a continuation of previous packet's OBU. Only then is anything
            // buffered.
            let is_continuation = is_first && obu_z;
            if is_continuation && !self.fragment_open {
                // Lost first fragment, skip this OBU
                if is_last {
                    break;
                }
                obu_offset += 1;
                continue;
            }

            if self.buffer.len() + element.len() > MAX_REASSEMBLED_UNIT_SIZE {
                self.buffer = BytesMut::new();
                self.fragment_open = false;
                return Err(Error::ErrReassembledUnitTooLarge);
            }

            // If this is the last OBU and Y flag is set, buffer it for next packet. Appending in
            // place keeps reassembly linear in the number of fragments.
            if is_last && obu_y {
                self.buffer.extend_from_slice(&element);
                self.fragment_open = true;
                break;
            }

            // Build OBU buffer
            let obu_buffer = if is_continuation {
                // Combine buffered data with current fragment
                self.fragment_open = false;
                let mut combined = std::mem::take(&mut self.buffer);
                combined.extend_from_slice(&element);
                combined.freeze()
            } else {
                element
            };

            // Skip empty OBUs
            if obu_buffer.is_empty() {
                if is_last {
                    break;
                }
                obu_offset += 1;
                continue;
            }

            // Parse OBU header to check type
            let obu_type = (obu_buffer[0] & OBU_TYPE_MASK) >> 3;

            // Skip temporal delimiter and tile list OBUs
            if obu_type == OBU_TYPE_TEMPORAL_DELIMITER || obu_type == OBU_TYPE_TILE_LIST {
                if is_last {
                    break;
                }
                obu_offset += 1;
                continue;
            }

            // Check if OBU has size field
            let has_size_field = (obu_buffer[0] & OBU_HAS_SIZE_BIT) != 0;
            let has_extension = (obu_buffer[0] & OBU_HAS_EXTENSION_BIT) != 0;
            let header_size = if has_extension { 2 } else { 1 };
            if obu_buffer.len() < header_size {
                return Err(Error::ErrPayloadTooSmallForObuExtensionHeader);
            }

            if has_size_field {
                // OBU already has size field, validate it
                let payload_slice = obu_buffer.slice(header_size..);
                let (obu_size, leb_size) = read_leb128(&payload_slice);
                if leb_size == 0 {
                    return Err(Error::ErrShortPacket);
                }
                // Of the complete OBU, which is longer than this packet's element if it was
                // reassembled from multiple RTP packets.
                let actual_size = obu_buffer.len() - header_size - leb_size;
                if actual_size != obu_size as usize {
                    return Err(Error::ErrShortPacket);
                }
                result.extend_from_slice(&obu_buffer);
            } else {
                // Add size field to OBU
                // Set obu_has_size_field bit
                result.put_u8(obu_buffer[0] | OBU_HAS_SIZE_BIT);

                // Copy extension header if present
                if has_extension {
                    result.put_u8(obu_buffer[1]);
                }

                // Write payload size as LEB128
                let payload_size = obu_buffer.len() - header_size;
                write_leb128(&mut result, payload_size as u32);

                // Copy OBU payload
                if header_size < obu_buffer.len() {
                    result.extend_from_slice(&obu_buffer[header_size..]);
                }
            }

            if is_last {
                break;
            }
            obu_offset += 1;
        }

        // Validate OBU count if W field was set
        if obu_count != 0 && obu_offset != (obu_count - 1) as usize && !self.y {
            return Err(Error::ErrShortPacket);
        }

        Ok(result.freeze())
    }

    fn finish_sample(&mut self) -> Result<()> {
        self.buffer = BytesMut::new();
        let open = std::mem::take(&mut self.fragment_open);
        let lost = std::mem::take(&mut self.fragment_lost);
        if open || lost {
            Err(Error::ErrUnfinishedFragment)
        } else {
            Ok(())
        }
    }

    /// Returns true if Z flag is not set (first OBU is not a continuation)
    fn is_partition_head(&self, payload: &Bytes) -> bool {
        if payload.is_empty() {
            return false;
        }
        (payload[0] & AV1_Z_MASK) == 0
    }

    /// Returns true if marker bit is set (end of frame)
    fn is_partition_tail(&self, marker: bool, _payload: &Bytes) -> bool {
        marker
    }
}

/// Write LEB128 encoded value to buffer
fn write_leb128(buf: &mut BytesMut, mut value: u32) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        buf.put_u8(byte);
        if value == 0 {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_depacketizer_basic() {
        let mut depacketizer = Av1Depacketizer::new();

        // Simple packet with one OBU element (W=1)
        // Aggregation header: W=1, no Z, no Y, no N = 0x10
        // OBU header: type=6 (Frame), no extension, no size = 0x30
        // Total: aggregation header + OBU header + payload
        let payload = Bytes::from(vec![
            0x10, // Aggregation header: W=1
            0x30, // OBU header: type=6 (Frame), no ext, no size
            0x01, 0x02, 0x03, // OBU payload
        ]);

        let result = depacketizer.depacketize(&payload).unwrap();
        assert!(!result.is_empty());
        // Should have size field added (OBU_HAS_SIZE_BIT = 0x02)
        assert_eq!(result[0] & OBU_HAS_SIZE_BIT, OBU_HAS_SIZE_BIT);
        // Size should be 3 (payload bytes)
        assert_eq!(result[1], 3);
        // Payload should follow
        assert_eq!(&result[2..], &[0x01, 0x02, 0x03]);
    }

    #[test]
    fn test_depacketizer_with_w_zero() {
        let mut depacketizer = Av1Depacketizer::new();

        // Packet with W=0 means each OBU has length prefix
        // Aggregation header: W=0
        // Length field (LEB128): 4 bytes
        // OBU: header + payload
        let payload = Bytes::from(vec![
            0x00, // Aggregation header: W=0
            0x04, // Length field: 4 bytes
            0x30, // OBU header: type=6 (Frame), no ext, no size
            0x01, 0x02, 0x03, // OBU payload (3 bytes, total OBU = 4)
        ]);

        let result = depacketizer.depacketize(&payload).unwrap();
        assert!(!result.is_empty());
        // Should have size field added
        assert_eq!(result[0] & OBU_HAS_SIZE_BIT, OBU_HAS_SIZE_BIT);
    }

    #[test]
    fn test_is_partition_head() {
        let depacketizer = Av1Depacketizer::new();

        // Z=0 means partition head
        let payload = Bytes::from(vec![0x10, 0x30]);
        assert!(depacketizer.is_partition_head(&payload));

        // Z=1 means continuation
        let payload = Bytes::from(vec![0x90, 0x30]);
        assert!(!depacketizer.is_partition_head(&payload));
    }

    #[test]
    fn test_write_leb128() {
        let mut buf = BytesMut::new();

        // Test small values
        write_leb128(&mut buf, 0);
        assert_eq!(buf.as_ref(), &[0x00]);

        buf.clear();
        write_leb128(&mut buf, 127);
        assert_eq!(buf.as_ref(), &[0x7f]);

        buf.clear();
        write_leb128(&mut buf, 128);
        assert_eq!(buf.as_ref(), &[0x80, 0x01]);

        buf.clear();
        write_leb128(&mut buf, 16383);
        assert_eq!(buf.as_ref(), &[0xff, 0x7f]);
    }

    #[test]
    fn test_skip_temporal_delimiter() {
        let mut depacketizer = Av1Depacketizer::new();

        // Packet with temporal delimiter OBU (type=2) which should be skipped
        let payload = Bytes::from(vec![
            0x10, // Aggregation header: W=1
            0x12, // OBU header: type=2 (Temporal Delimiter), no ext, with size
            0x00, // Size = 0
        ]);

        let result = depacketizer.depacketize(&payload).unwrap();
        // Should be empty since temporal delimiter is skipped
        assert!(result.is_empty());
    }

    #[test]
    fn test_fragmented_obu_with_size_field() {
        let mut depacketizer = Av1Depacketizer::new();

        // Build a Frame OBU that already carries a low-overhead size field.
        let mut obu = BytesMut::new();
        obu.put_u8(0x32); // Frame OBU, no extension, has size field
        let payload = vec![0xAB; 500];
        write_leb128(&mut obu, payload.len() as u32);
        obu.extend_from_slice(&payload);
        let obu = obu.freeze();

        let first_fragment_size = 400;
        let p1 = Bytes::from_iter(
            std::iter::once(0x50) // Z=0, Y=1, W=1
                .chain(obu[..first_fragment_size].iter().copied()),
        );
        let p2 = Bytes::from_iter(
            std::iter::once(0x90) // Z=1, Y=0, W=1
                .chain(obu[first_fragment_size..].iter().copied()),
        );

        assert!(depacketizer.depacketize(&p1).unwrap().is_empty());
        let result = depacketizer.depacketize(&p2).unwrap();
        assert_eq!(result, obu);
    }

    #[test]
    fn fragment_chain_is_bounded() {
        let packet = |aggregation_header: u8, data: &[u8]| {
            Bytes::from([&[aggregation_header], data].concat())
        };
        let chunk = vec![0xab; 60_000];
        let mut first = vec![0x30]; // Frame OBU
        first.extend_from_slice(&chunk);

        // The last fragment overruns the limit, and so does one that is to be continued.
        for (last, n) in [(0x90, 0x00), (0xd0, 0x00)] {
            let mut depacketizer = Av1Depacketizer::new();
            assert!(
                depacketizer
                    .depacketize(&packet(0x50 | n, &first))
                    .unwrap()
                    .is_empty()
            );
            let mut buffered = first.len();
            while buffered + chunk.len() <= MAX_REASSEMBLED_UNIT_SIZE {
                assert!(
                    depacketizer
                        .depacketize(&packet(0xd0, &chunk))
                        .unwrap()
                        .is_empty()
                );
                buffered += chunk.len();
                assert_eq!(depacketizer.buffer.len(), buffered);
            }
            assert_eq!(
                depacketizer.depacketize(&packet(last, &chunk)),
                Err(Error::ErrReassembledUnitTooLarge)
            );
            // The rest is skipped, as if the first fragment had been lost.
            for _ in 0..100 {
                assert_eq!(
                    depacketizer.depacketize(&packet(0xd0, &chunk)),
                    Ok(Bytes::new())
                );
                assert!(depacketizer.buffer.is_empty());
            }
            assert_eq!(
                depacketizer.depacketize(&packet(0x10, &[0x30, 1, 2])),
                Ok(Bytes::from_static(&[0x32, 2, 1, 2]))
            );
        }
    }

    /// Continuing an OBU appends to what is buffered; it used to copy all of it twice per packet.
    #[test]
    fn fragments_are_appended_in_place() {
        let mut depacketizer = Av1Depacketizer::new();
        let mut fragment = vec![0xab; 1200];
        fragment[0] = 0x50;
        fragment[1] = 0x30;
        depacketizer
            .depacketize(&Bytes::from(fragment.clone()))
            .unwrap();
        fragment[0] = 0xd0;
        let fragment = Bytes::from(fragment);
        let mut moves = 0;
        for _ in 0..3000 {
            let before = depacketizer.buffer.as_ptr();
            depacketizer.depacketize(&fragment).unwrap();
            moves += usize::from(depacketizer.buffer.as_ptr() != before);
        }
        assert!(moves <= 16, "the buffer was reallocated {moves} times");
    }

    #[test]
    fn finish_sample_needs_the_last_fragment() {
        let mut depacketizer = Av1Depacketizer::new();
        let start = Bytes::from_static(&[0x50, 0x30, 1]);
        let end = Bytes::from_static(&[0x90, 2]);
        assert_eq!(depacketizer.finish_sample(), Ok(()));

        depacketizer.depacketize(&start).unwrap();
        assert!(!depacketizer.depacketize(&end).unwrap().is_empty());
        assert_eq!(depacketizer.finish_sample(), Ok(()));

        depacketizer.depacketize(&start).unwrap();
        assert_eq!(
            depacketizer.finish_sample(),
            Err(Error::ErrUnfinishedFragment)
        );
        assert!(depacketizer.depacketize(&end).unwrap().is_empty());
        assert_eq!(depacketizer.finish_sample(), Ok(()));
    }

    /// The next packet has to continue a fragment. One that does not is no end for it.
    #[test]
    fn finish_sample_reports_a_fragment_that_does_not_continue() {
        const START: &[u8] = &[0x50, 0x30, 1];
        const END: &[u8] = &[0x90, 2];
        const WHOLE: &[u8] = &[0x10, 0x30, 1];
        const NEW_SEQUENCE: &[u8] = &[0x18, 0x08, 1];
        // The start of the fragmented OBU is empty, with a length field and without one.
        const EMPTY_START: &[u8] = &[0x40, 2, 0x30, 1, 0];
        const EMPTY_START_NO_LENGTH: &[u8] = &[0x60, 2, 0x30, 1];
        const ALL_IN_END: &[u8] = &[0x90, 0x30, 2];

        let tests: [(&[&[u8]], bool); 9] = [
            (&[START, END, WHOLE], true),
            (&[START, WHOLE], false),
            (&[START, NEW_SEQUENCE], false),
            (&[START, START, END], false),
            (&[START, WHOLE, START, END], false),
            (&[EMPTY_START], false),
            (&[EMPTY_START_NO_LENGTH], false),
            (&[EMPTY_START, ALL_IN_END], true),
            (&[EMPTY_START_NO_LENGTH, ALL_IN_END], true),
        ];
        let mut depacketizer = Av1Depacketizer::new();
        for (payloads, finished) in tests {
            let mut last = Bytes::new();
            for payload in payloads {
                last = depacketizer
                    .depacketize(&Bytes::from_static(payload))
                    .unwrap();
            }
            if payloads.last() == Some(&ALL_IN_END) {
                assert_eq!(last, Bytes::from_static(&[0x32, 1, 2]));
            }
            if payloads.contains(&NEW_SEQUENCE) {
                let end = depacketizer.depacketize(&Bytes::from_static(END));
                assert_eq!(end, Ok(Bytes::new()), "nothing is left to continue");
            }
            let expected = if finished {
                Ok(())
            } else {
                Err(Error::ErrUnfinishedFragment)
            };
            assert_eq!(depacketizer.finish_sample(), expected, "{payloads:x?}");
            assert_eq!(depacketizer.finish_sample(), Ok(()), "{payloads:x?}");
        }
    }

    /// Fragmenting in the middle of every kind of element gives back what was sent.
    #[test]
    fn fragments_are_reassembled() {
        let mut depacketizer = Av1Depacketizer::new();
        // [tile OBU] [start of frame OBU], [middle], [end of frame OBU] [another OBU]
        let mut out = vec![];
        for packet in [
            &[0x60, 3, 0x20, 1, 2, 0x30, 3][..],
            &[0xd0, 4, 5],
            &[0xa0, 1, 6, 0x28, 7],
        ] {
            out.extend(
                depacketizer
                    .depacketize(&Bytes::copy_from_slice(packet))
                    .unwrap(),
            );
        }
        assert_eq!(out, [0x22, 2, 1, 2, 0x32, 4, 3, 4, 5, 6, 0x2a, 1, 7]);
    }

    /// An OBU too short for the extension header it announces used to panic.
    #[test]
    fn obu_without_its_extension_header_is_an_error() {
        for packet in [
            &[0x10, 0x34][..],               // no size field
            &[0x10, 0x36],                   // size field
            &[0x00, 0x01, 0x34],             // W=0
            &[0x00, 0x01, 0x36],             // W=0, size field
            &[0x20, 0x01, 0x36, 0x30, 0x01], // not the last element
        ] {
            assert_eq!(
                Av1Depacketizer::new().depacketize(&Bytes::copy_from_slice(packet)),
                Err(Error::ErrPayloadTooSmallForObuExtensionHeader),
                "{packet:x?}"
            );
        }
        // Reassembled from fragments, one of which is empty.
        let mut depacketizer = Av1Depacketizer::new();
        depacketizer
            .depacketize(&Bytes::from_static(&[0x50, 0x36]))
            .unwrap();
        assert!(
            depacketizer
                .depacketize(&Bytes::from_static(&[0x80, 0x00]))
                .is_err()
        );
    }

    /// A size field has to agree with the size of the element.
    #[test]
    fn obu_size_field_must_match() {
        for (size, ok) in [(0, false), (1, false), (2, true), (3, false), (0x7f, false)] {
            for packet in [&[0x10, 0x32, size, 1, 2][..], &[0x10, 0x36, 0, size, 1, 2]] {
                let result = Av1Depacketizer::new().depacketize(&Bytes::copy_from_slice(packet));
                assert_eq!(result.is_ok(), ok, "{packet:x?}");
            }
        }
    }

    /// Whatever arrives, the depacketizer doesn't panic, and holds no more than what arrived.
    #[test]
    fn arbitrary_packets_do_not_panic() {
        let mut seed = 1u32;
        let mut random = || {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (seed >> 24) as u8
        };
        let mut depacketizer = Av1Depacketizer::new();
        let mut total = 0;
        for _ in 0..200_000 {
            let len = random() as usize % 12;
            let packet: Vec<u8> = (0..len)
                .map(|_| {
                    if random() % 2 == 0 {
                        random() % 8
                    } else {
                        random()
                    }
                })
                .collect();
            total += len;
            let _ = depacketizer.depacketize(&Bytes::from(packet));
            assert!(depacketizer.buffer.len() <= total);
        }
    }
}
