use super::*;
use crate::header::Header;
use crate::packetizer::{Frame, Packetizer, Payloader, new_packetizer};
use crate::sequence::new_fixed_sequencer;
use std::time::Instant;

const OPUS_PT: u8 = 111;
const RED_PT: u8 = 63;
const OPUS_RATE: u32 = 48_000;
const OPUS_20MS: u32 = 960;

#[test]
fn new_rejects_payload_type_above_7_bits() {
    assert!(RedPayloader::new(0).is_ok());
    assert!(RedPayloader::new(127).is_ok());
    assert!(RedPayloader::new(128).is_err());
    assert!(RedPayloader::new(255).is_err());
}

#[test]
fn bit_level_rfc2198_wire_format_and_roundtrip() {
    let mut payloader = RedPayloader::new(OPUS_PT).unwrap().with_depth(2);

    let f0 = Bytes::from_static(&[0xA0, 0xA1]);
    let f1 = Bytes::from_static(&[0xB0, 0xB1, 0xB2]);
    let f2 = Bytes::from_static(&[0xC0]);

    let p0 = payloader.payload_at(1200, 1000, &f0).unwrap();
    assert_eq!(p0.as_ref(), &[OPUS_PT, 0xA0, 0xA1]);

    let p1 = payloader.payload_at(1200, 1960, &f1).unwrap();
    // 1 redundant header (F=1, PT=111, offset=960=0x03C0, len=2) + primary header (F=0, PT=111)
    // offset >> 6 = 0x0F, ((offset & 0x3F) << 2) | (len >> 8) = 0x00, len & 0xFF = 0x02
    assert_eq!(
        p1.as_ref(),
        &[
            0x80 | OPUS_PT,
            0x0F,
            0x00,
            0x02,
            OPUS_PT,
            0xA0,
            0xA1,
            0xB0,
            0xB1,
            0xB2,
        ]
    );

    let p2 = payloader.payload_at(1200, 2920, &f2).unwrap();
    // Oldest-first: f0 (offset=1920=0x0780, len=2), f1 (offset=960=0x03C0, len=3), primary f2.
    assert_eq!(
        p2.as_ref(),
        &[
            0x80 | OPUS_PT,
            0x1E,
            0x00,
            0x02,
            0x80 | OPUS_PT,
            0x0F,
            0x00,
            0x03,
            OPUS_PT,
            0xA0,
            0xA1,
            0xB0,
            0xB1,
            0xB2,
            0xC0,
        ]
    );

    let blocks = depacketize(2920, &p2).unwrap();
    assert_eq!(blocks.len(), 3);
    assert_eq!(
        (
            blocks[0].payload_type,
            blocks[0].timestamp,
            blocks[0].is_primary,
            &blocks[0].payload
        ),
        (OPUS_PT, 1000, false, &f0)
    );
    assert_eq!(
        (
            blocks[1].payload_type,
            blocks[1].timestamp,
            blocks[1].is_primary,
            &blocks[1].payload
        ),
        (OPUS_PT, 1960, false, &f1)
    );
    assert_eq!(
        (
            blocks[2].payload_type,
            blocks[2].timestamp,
            blocks[2].is_primary,
            &blocks[2].payload
        ),
        (OPUS_PT, 2920, true, &f2)
    );
}

#[test]
fn max_offset_and_max_block_length_boundaries() {
    // 14-bit max offset (16383) and 10-bit max length (1023) round-trip cleanly.
    let mut payloader = RedPayloader::new(OPUS_PT).unwrap();
    let max_frame = Bytes::from(vec![0x5A; MAX_BLOCK_LENGTH]);
    let next_frame = Bytes::from_static(&[0x77, 0x88]);

    payloader.payload_at(1200, 100, &max_frame).unwrap();
    let p_at_max = payloader
        .payload_at(1200, 100 + MAX_TIMESTAMP_OFFSET, &next_frame)
        .unwrap();
    let blocks = depacketize(100 + MAX_TIMESTAMP_OFFSET, &p_at_max).unwrap();
    assert_eq!(blocks.len(), 2);
    assert_eq!(blocks[0].timestamp, 100);
    assert_eq!(blocks[0].payload.len(), MAX_BLOCK_LENGTH);
    assert_eq!(blocks[1].payload, next_frame);

    // Offset MAX_TIMESTAMP_OFFSET + 1 exceeds 14 bits and must be dropped.
    let mut payloader2 = RedPayloader::new(OPUS_PT).unwrap();
    payloader2.payload_at(1200, 100, &next_frame).unwrap();
    let p_over_max = payloader2
        .payload_at(1200, 100 + MAX_TIMESTAMP_OFFSET + 1, &next_frame)
        .unwrap();
    let blocks = depacketize(100 + MAX_TIMESTAMP_OFFSET + 1, &p_over_max).unwrap();
    assert_eq!(blocks.len(), 1);
    assert!(blocks[0].is_primary);

    // Primary frame > MAX_BLOCK_LENGTH (1024 bytes) is sent as primary but not cached as redundant.
    let mut payloader3 = RedPayloader::new(OPUS_PT).unwrap();
    let oversized = Bytes::from(vec![0x99; MAX_BLOCK_LENGTH + 1]);
    let p_big = payloader3.payload_at(1500, 0, &oversized).unwrap();
    let blocks = depacketize(0, &p_big).unwrap();
    assert_eq!(blocks.len(), 1);
    assert_eq!(blocks[0].payload.len(), MAX_BLOCK_LENGTH + 1);

    let p_after = payloader3.payload_at(1500, OPUS_20MS, &next_frame).unwrap();
    let blocks_after = depacketize(OPUS_20MS, &p_after).unwrap();
    assert_eq!(blocks_after.len(), 1);
    assert_eq!(blocks_after[0].payload, next_frame);
}

#[test]
fn mtu_trims_oldest_redundant_blocks_first_and_preserves_history_on_error() {
    let mut payloader = RedPayloader::new(OPUS_PT).unwrap().with_depth(2);
    let f0 = Bytes::from(vec![0x10; 200]);
    let f1 = Bytes::from(vec![0x20; 100]);
    let f2 = Bytes::from(vec![0x30; 50]);

    payloader.payload_at(1200, 0, &f0).unwrap();
    payloader.payload_at(1200, 960, &f1).unwrap();

    // Primary (1 + 50 = 51) + f1 (4 + 100 = 104) = 155 fits in MTU 200, but adding f0 (4 + 200)
    // would exceed 200, so f1 (newest) is kept and f0 (oldest) is dropped.
    let pkt = payloader.payload_at(200, 1920, &f2).unwrap();
    let blocks = depacketize(1920, &pkt).unwrap();
    assert_eq!(blocks.len(), 2);
    assert_eq!(blocks[0].timestamp, 960);
    assert_eq!(blocks[0].payload, f1);
    assert_eq!(blocks[1].timestamp, 1920);
    assert_eq!(blocks[1].payload, f2);

    // MTU too small for primary fails without mutating history.
    let f3 = Bytes::from(vec![0x40; 60]);
    assert!(payloader.payload_at(60, 2880, &f3).is_err());

    // Retrying with a larger MTU at the same timestamp succeeds cleanly with f1 & f2 intact.
    let pkt3 = payloader.payload_at(1200, 2880, &f3).unwrap();
    let blocks3 = depacketize(2880, &pkt3).unwrap();
    assert_eq!(blocks3.len(), 3);
    assert_eq!(blocks3[0].timestamp, 960);
    assert_eq!(blocks3[1].timestamp, 1920);
    assert_eq!(blocks3[2].timestamp, 2880);
}

#[test]
fn packetizer_skip_samples_and_wraparound_align_red_offsets() {
    let now = Instant::now();
    let mut packetizer = new_packetizer(
        now,
        1200,
        RED_PT,
        0x1234_5678,
        Box::new(RedPayloader::new(OPUS_PT).unwrap().with_depth(2)),
        Box::new(new_fixed_sequencer(1)),
        OPUS_RATE,
    );

    let f0 = Bytes::from_static(&[1, 2, 3]);
    let f1 = Bytes::from_static(&[4, 5, 6]);
    let f2 = Bytes::from_static(&[7, 8, 9]);

    let p0 = packetizer.packetize(now, &f0, OPUS_20MS).unwrap();
    let ts0 = p0[0].header.timestamp;

    // Skip two 20ms silent frames (1920 samples) via Packetizer::skip_samples.
    packetizer.skip_samples(OPUS_20MS * 2);

    let p1 = packetizer.packetize(now, &f1, OPUS_20MS).unwrap();
    let ts1 = p1[0].header.timestamp;
    assert_eq!(ts1.wrapping_sub(ts0), OPUS_20MS * 3);
    let blocks1 = depacketize_packet(&p1[0]).unwrap();
    assert_eq!(blocks1.len(), 2);
    assert_eq!(blocks1[0].timestamp, ts0);
    assert_eq!(blocks1[0].payload, f0);
    assert_eq!(blocks1[1].timestamp, ts1);
    assert_eq!(blocks1[1].payload, f1);

    // Skip past MAX_TIMESTAMP_OFFSET: old history is expired automatically.
    packetizer.skip_samples(MAX_TIMESTAMP_OFFSET + 100);
    let p2 = packetizer.packetize(now, &f2, OPUS_20MS).unwrap();
    let blocks2 = depacketize_packet(&p2[0]).unwrap();
    assert_eq!(blocks2.len(), 1);
    assert_eq!(blocks2[0].payload, f2);

    // Direct u32::MAX wraparound test.
    let mut wrap_payloader = RedPayloader::new(OPUS_PT).unwrap();
    let t_before = u32::MAX - 400;
    let t_after = t_before.wrapping_add(OPUS_20MS);
    wrap_payloader.payload_at(1200, t_before, &f0).unwrap();
    let p_wrap = wrap_payloader.payload_at(1200, t_after, &f1).unwrap();
    let wrap_blocks = depacketize(t_after, &p_wrap).unwrap();
    assert_eq!(wrap_blocks.len(), 2);
    assert_eq!(wrap_blocks[0].timestamp, t_before);
    assert_eq!(wrap_blocks[1].timestamp, t_after);
}

#[test]
fn packetize_frames_batch_error_rolls_back_payloader_history() {
    let now = Instant::now();
    // Packetizer payload budget = mtu - 12 = 100 bytes.
    let mut packetizer = new_packetizer(
        now,
        112,
        RED_PT,
        0x1111_2222,
        Box::new(RedPayloader::new(OPUS_PT).unwrap().with_depth(2)),
        Box::new(new_fixed_sequencer(10)),
        OPUS_RATE,
    );

    let f0 = Bytes::from_static(&[0xAA, 0xBB]);
    let p0 = packetizer.packetize(now, &f0, OPUS_20MS).unwrap();
    let ts0 = p0[0].header.timestamp;
    assert_eq!(p0[0].header.sequence_number, 10);

    // Frame 1 fits, frame 2 exceeds the 100-byte payload budget -> entire batch must fail
    // without advancing timestamp, sequence number, or mutating RedPayloader history.
    let bad_batch = [
        Frame::new(Bytes::from_static(&[0xCC, 0xDD]), OPUS_20MS),
        Frame::new(Bytes::from(vec![0xEE; 120]), OPUS_20MS),
    ];
    assert!(packetizer.packetize_frames(now, &bad_batch).is_err());

    // Subsequent valid frame must pick up right after f0 (seq=11, ts=ts0+960, only f0 in RED).
    let f_next = Bytes::from_static(&[0x11, 0x22]);
    let p_next = packetizer.packetize(now, &f_next, OPUS_20MS).unwrap();
    assert_eq!(p_next[0].header.sequence_number, 11);
    assert_eq!(p_next[0].header.timestamp, ts0.wrapping_add(OPUS_20MS));
    let blocks = depacketize_packet(&p_next[0]).unwrap();
    assert_eq!(blocks.len(), 2);
    assert_eq!(blocks[0].payload, f0);
    assert_eq!(blocks[1].payload, f_next);
}

#[test]
fn untimed_payload_and_duplicate_timestamps_are_rejected_when_redundant() {
    let mut redundant = RedPayloader::new(OPUS_PT).unwrap();
    assert!(
        redundant
            .payload(1200, &Bytes::from_static(&[1, 2]))
            .is_err()
    );
    assert!(
        redundant
            .payload_frames(1200, &[Frame::new(Bytes::from_static(&[1, 2]), OPUS_20MS)])
            .is_err()
    );

    // Depth 0 (primary-only) allows untimed payload() calls.
    let mut primary_only = RedPayloader::new(OPUS_PT).unwrap().with_depth(0);
    let out = primary_only
        .payload(1200, &Bytes::from_static(&[1, 2]))
        .unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].as_ref(), &[OPUS_PT, 1, 2]);

    // Duplicate consecutive timestamp is rejected when depth > 0, while a final frame with
    // samples == 0 succeeds as long as its own timestamp advanced from the previous frame.
    let now = Instant::now();
    let mut packetizer = new_packetizer(
        now,
        1200,
        RED_PT,
        1,
        Box::new(RedPayloader::new(OPUS_PT).unwrap()),
        Box::new(new_fixed_sequencer(1)),
        OPUS_RATE,
    );
    packetizer
        .packetize(now, &Bytes::from_static(&[1]), OPUS_20MS)
        .unwrap();
    // Final frame with samples == 0 has ts = ts0 + 960 != ts0 -> valid.
    packetizer
        .packetize(now, &Bytes::from_static(&[2]), 0)
        .unwrap();
    // Another frame at the same timestamp (ts0 + 960) -> rejected.
    assert!(
        packetizer
            .packetize(now, &Bytes::from_static(&[3]), OPUS_20MS)
            .is_err()
    );
}

#[test]
fn depacketize_rejects_malformed_and_handles_padding_only_packets() {
    assert_eq!(
        depacketize(0, &Bytes::new()).unwrap_err(),
        Error::ErrShortPacket
    );
    // Redundant header truncated (< 4 bytes).
    assert_eq!(
        depacketize(0, &Bytes::from_static(&[0x80 | OPUS_PT, 0x00, 0x00])).unwrap_err(),
        Error::ErrShortPacket
    );
    // Redundant header with no following primary header.
    assert_eq!(
        depacketize(0, &Bytes::from_static(&[0x80 | OPUS_PT, 0x00, 0x00, 0x00])).unwrap_err(),
        Error::ErrShortPacket
    );
    // Declared redundant length (4 bytes) exceeds remaining payload (2 bytes).
    assert_eq!(
        depacketize(
            0,
            &Bytes::from_static(&[0x80 | OPUS_PT, 0x00, 0x00, 0x04, OPUS_PT, 0xAA, 0xBB])
        )
        .unwrap_err(),
        Error::ErrShortPacket
    );

    // RTP padding-only packet (e.g. Chrome BWE probe on the audio RED PT) returns empty Vec.
    let padding_pkt = Packet {
        header: Header {
            version: 2,
            padding: true,
            payload_type: RED_PT,
            timestamp: 960,
            ..Default::default()
        },
        payload: Bytes::new(),
    };
    assert!(depacketize_packet(&padding_pkt).unwrap().is_empty());

    // Non-padding empty payload is still ErrShortPacket.
    let empty_pkt = Packet {
        header: Header {
            version: 2,
            padding: false,
            payload_type: RED_PT,
            timestamp: 960,
            ..Default::default()
        },
        payload: Bytes::new(),
    };
    assert_eq!(
        depacketize_packet(&empty_pkt).unwrap_err(),
        Error::ErrShortPacket
    );
}

#[test]
fn reset_and_depth_shrinking_clear_redundant_history() {
    let mut payloader = RedPayloader::new(OPUS_PT).unwrap().with_depth(3);
    for i in 0..3u32 {
        payloader
            .payload_at(1200, i * OPUS_20MS, &Bytes::from(vec![i as u8]))
            .unwrap();
    }
    let mut payloader = payloader.with_depth(1);
    assert_eq!(payloader.depth(), 1);
    let pkt = payloader
        .payload_at(1200, 3 * OPUS_20MS, &Bytes::from_static(&[3]))
        .unwrap();
    assert_eq!(depacketize(3 * OPUS_20MS, &pkt).unwrap().len(), 2);

    payloader.reset();
    let pkt_after_reset = payloader
        .payload_at(1200, 4 * OPUS_20MS, &Bytes::from_static(&[4]))
        .unwrap();
    assert_eq!(
        depacketize(4 * OPUS_20MS, &pkt_after_reset).unwrap().len(),
        1
    );
}

#[test]
fn mtu_counts_the_headers_of_redundant_blocks() {
    let frame = Bytes::from_static(&[1, 2, 3]);
    // The primary block with its header, and the redundant one with its header.
    let full = (1 + frame.len()) + (4 + frame.len());
    for (mtu, blocks) in [(full, 2), (full - 1, 1)] {
        let mut payloader = RedPayloader::new(OPUS_PT).unwrap();
        payloader.payload_at(mtu, 0, &frame).unwrap();
        let payload = payloader.payload_at(mtu, OPUS_20MS, &frame).unwrap();
        assert!(payload.len() <= mtu);
        assert_eq!(depacketize(OPUS_20MS, &payload).unwrap().len(), blocks);
    }
}

#[test]
fn frames_of_one_batch_have_their_own_timestamps() {
    let now = Instant::now();
    let mut packetizer = new_packetizer(
        now,
        1200,
        RED_PT,
        1,
        Box::new(RedPayloader::new(OPUS_PT).unwrap()),
        Box::new(new_fixed_sequencer(1)),
        OPUS_RATE,
    );
    let frames = [1u8, 2, 3].map(|n| Frame::new(Bytes::from(vec![n]), OPUS_20MS));
    let packets = packetizer.packetize_frames(now, &frames).unwrap();
    assert_eq!(packets.len(), 3);
    for (i, pair) in packets.windows(2).enumerate() {
        let blocks = depacketize_packet(&pair[1]).unwrap();
        assert_eq!(blocks.len(), 2);
        assert_eq!(blocks[0].timestamp, pair[0].header.timestamp);
        assert_eq!(blocks[0].payload, frames[i].data);
    }
}
