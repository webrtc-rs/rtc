use super::*;
use bytes::Bytes;
use rtp::{
    Header,
    codec::h264::H264Packet,
    header::EXTENSION_PROFILE_ONE_BYTE,
    packetizer::{Depacketizer, Frame},
};
use shared::error::Result;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

fn assert_accounting_invariants<T: Depacketizer, M, F>(builder: &SampleBuilder<T, M, F>) {
    let mut actual_packets = 0usize;
    let mut actual_bytes = 0usize;
    let mut actual_timestamps: Vec<(u32, usize)> = Vec::new();

    for (idx, slot) in builder.buffer.iter().enumerate() {
        if let Some(packet) = slot {
            assert_eq!(
                builder.filled.compare(idx as u16),
                Comparison::Inside,
                "occupied slot {idx} must lie inside filled {:?}",
                builder.filled
            );
            actual_packets += 1;
            actual_bytes += packet.payload.len();
            if !is_padding(packet) {
                if let Some(entry) = actual_timestamps
                    .iter_mut()
                    .find(|(ts, _)| *ts == packet.header.timestamp)
                {
                    entry.1 += 1;
                } else {
                    actual_timestamps.push((packet.header.timestamp, 1));
                }
            }
        }
    }

    assert_eq!(builder.buffered_packets, actual_packets);
    assert_eq!(builder.buffered_payload_bytes, actual_bytes);
    assert_eq!(builder.in_flight.len(), actual_timestamps.len());
    for (ts, count) in actual_timestamps {
        let entry = builder
            .in_flight
            .iter()
            .find(|e| e.timestamp == ts)
            .expect("buffered timestamp tracked in in_flight");
        assert_eq!(entry.packets, count);
    }
}

fn h264_packet(ssrc: u32, seq: u16, ts: u32, marker: bool, payload: &[u8]) -> Packet {
    Packet::new(
        Header::default()
            .with_version(2)
            .with_ssrc(ssrc)
            .with_sequence_number(seq)
            .with_timestamp(ts)
            .with_marker(marker),
        Bytes::copy_from_slice(payload),
    )
}

#[derive(Debug)]
struct CountingDepacketizer {
    calls: Arc<AtomicUsize>,
    finishes: Arc<AtomicUsize>,
}

impl Depacketizer for CountingDepacketizer {
    fn depacketize(&mut self, b: &Bytes) -> Result<Bytes> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(b.clone())
    }

    fn depacketize_frames(&mut self, b: &Bytes) -> Result<Vec<Frame>> {
        Ok(vec![Frame::new(self.depacketize(b)?, 0)])
    }

    fn finish_sample(&mut self) -> Result<()> {
        self.finishes.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn is_partition_head(&self, payload: &Bytes) -> bool {
        !payload.is_empty()
    }

    fn is_partition_tail(&self, marker: bool, _payload: &Bytes) -> bool {
        marker
    }
}

#[test]
fn ssrc_filter_ignores_foreign_packets_without_allocating_or_disturbing_stream() {
    let base = Instant::now();
    let mut builder = SampleBuilder::new(16, H264Packet::default(), 90_000)
        .with_complete_samples()
        .with_ssrc(0x1111_2222)
        .with_max_buffered_bytes(4096);

    builder.push(
        base,
        h264_packet(0x1111_2222, 10, 3_000, false, &[0x7c, 0x85, 0xaa]),
    );
    assert_accounting_invariants(&builder);

    // Foreign SSRC colliding with the next sequence number and carrying a shared backing buffer.
    let shared_slab: Arc<[u8]> = Arc::from(vec![0xef_u8; 32_768]);
    let foreign_payload = Bytes::from_owner(Arc::clone(&shared_slab)).slice(0..120);
    let foreign = Packet::new(
        Header::default()
            .with_ssrc(0x9999_8888)
            .with_sequence_number(11)
            .with_timestamp(3_000)
            .with_marker(true),
        foreign_payload,
    );
    builder.push(base, foreign);
    assert_eq!(
        Arc::strong_count(&shared_slab),
        1,
        "foreign SSRC packet must not be retained or copied"
    );
    assert_eq!(builder.buffered_packets, 1);
    assert_eq!(builder.dropped_packets, 0);
    assert!(builder.pop(base).is_none());
    assert_accounting_invariants(&builder);

    // Valid SSRC finishes the fragmented NAL undisturbed.
    builder.push(
        base,
        h264_packet(0x1111_2222, 11, 3_000, true, &[0x7c, 0x45, 0xbb]),
    );
    let sample = builder.pop(base).expect("admitted SSRC sample completes");
    assert_eq!(sample.data.as_ref(), &[0, 0, 0, 1, 0x65, 0xaa, 0xbb]);
    assert_eq!(sample.prev_dropped_packets, 0);
    assert_accounting_invariants(&builder);

    // Negative control: without `with_ssrc`, the colliding sequence number overwrites slot 11.
    let mut unfiltered =
        SampleBuilder::new(16, H264Packet::default(), 90_000).with_complete_samples();
    unfiltered.push(
        base,
        h264_packet(0x1111_2222, 10, 3_000, false, &[0x7c, 0x85, 0xaa]),
    );
    unfiltered.push(
        base,
        h264_packet(0x9999_8888, 11, 3_000, true, &[0x7c, 0x45, 0xcc]),
    );
    let mixed = unfiltered.pop(base).unwrap();
    assert_eq!(mixed.data.as_ref(), &[0, 0, 0, 1, 0x65, 0xaa, 0xcc]);
}

#[test]
fn max_buffered_packets_caps_occupied_slots_within_wider_sequence_span() {
    let base = Instant::now();
    // `max_late` allows a 100-sequence span, while `with_max_buffered_packets(3)` caps occupied slots.
    let mut builder = SampleBuilder::new(100, H264Packet::default(), 90_000)
        .with_complete_samples()
        .with_max_buffered_packets(3);

    // Push three incomplete fragments across non-adjacent sequence numbers: 10, 20, 30.
    builder.push(base, h264_packet(1, 10, 1_000, false, &[0x7c, 0x85, 0x01]));
    builder.push(base, h264_packet(1, 20, 2_000, false, &[0x7c, 0x85, 0x02]));
    builder.push(base, h264_packet(1, 30, 3_000, false, &[0x7c, 0x85, 0x03]));
    assert_eq!(builder.buffered_packets, 3);
    assert_accounting_invariants(&builder);

    // A fourth packet (complete frame at seq 40) forces retirement of the oldest buffered packet (seq 10)
    // and its trailing holes up to seq 20.
    builder.push(base, h264_packet(1, 40, 4_000, true, &[0x41, 0x10, 0x20]));
    assert!(builder.buffered_packets <= 3);
    assert!(builder.buffer[10].is_none());
    assert_accounting_invariants(&builder);

    // Duplicate of an occupied slot does not inflate `buffered_packets`.
    builder.push(base, h264_packet(1, 20, 2_000, false, &[0x7c, 0x85, 0x02]));
    assert_eq!(builder.buffered_packets, 3);
    assert_accounting_invariants(&builder);

    // Zero capacity drops incoming packets without buffering.
    let mut zero = SampleBuilder::new(16, H264Packet::default(), 90_000)
        .with_complete_samples()
        .with_max_buffered_packets(0);
    zero.push(base, h264_packet(1, 1, 1_000, true, &[0x41, 1, 2]));
    assert_eq!(zero.buffered_packets, 0);
    assert!(zero.pop(base).is_none());
    assert_accounting_invariants(&zero);
}

#[test]
fn max_buffered_bytes_detaches_shared_slabs_and_evicts_or_rejects_over_budget() {
    let base = Instant::now();
    let mut builder = SampleBuilder::new(32, H264Packet::default(), 90_000)
        .with_complete_samples()
        .with_max_buffered_bytes(20);

    // Slice a 10-byte payload and a 4-byte extension out of a 64 KiB shared receive buffer.
    let receive_slab: Arc<[u8]> = Arc::from(vec![0x41_u8; 65_536]);
    let payload_slice = Bytes::from_owner(Arc::clone(&receive_slab)).slice(0..10);
    let ext_slice = Bytes::from_owner(Arc::clone(&receive_slab)).slice(100..104);
    let mut header = Header::default()
        .with_sequence_number(1)
        .with_timestamp(1_000)
        .with_marker(false);
    header.extension_profile = EXTENSION_PROFILE_ONE_BYTE;
    header.set_extension(1, ext_slice).unwrap();

    builder.push(base, Packet::new(header, payload_slice));
    assert_eq!(
        Arc::strong_count(&receive_slab),
        1,
        "compact copy must release the 64 KiB backing slab immediately"
    );
    assert_eq!(builder.buffered_payload_bytes, 10);
    assert_accounting_invariants(&builder);

    // Second 10-byte incomplete packet hits exact budget (20 bytes).
    builder.push(
        base,
        h264_packet(0, 2, 2_000, false, &[0x7c, 0x85, 1, 2, 3, 4, 5, 6, 7, 8]),
    );
    assert_eq!(builder.buffered_payload_bytes, 20);
    assert_accounting_invariants(&builder);

    // Single packet larger than `max_buffered_bytes` (25 > 20) is dropped without copying or evicting.
    let huge_slab: Arc<[u8]> = Arc::from(vec![0x41_u8; 1024]);
    let huge_payload = Bytes::from_owner(Arc::clone(&huge_slab)).slice(0..25);
    builder.push(
        base,
        Packet::new(
            Header::default()
                .with_sequence_number(3)
                .with_timestamp(3_000)
                .with_marker(true),
            huge_payload,
        ),
    );
    assert_eq!(Arc::strong_count(&huge_slab), 1);
    assert_eq!(builder.buffered_packets, 2);
    assert_eq!(builder.buffered_payload_bytes, 20);
    assert_accounting_invariants(&builder);

    // Valid 8-byte complete packet (20 + 8 = 28 > 20) evicts seq 1 (10 bytes), leaving 18 <= 20 bytes.
    builder.push(
        base,
        h264_packet(0, 4, 4_000, true, &[0x41, 1, 2, 3, 4, 5, 6, 7]),
    );
    assert!(builder.buffered_payload_bytes <= 20);
    assert!(builder.buffer[1].is_none());
    assert_accounting_invariants(&builder);

    // Oversized first slice at an empty committed head discards the trailing slice of the same picture.
    let mut slice_guard = SampleBuilder::new(32, H264Packet::default(), 90_000)
        .with_complete_samples()
        .with_max_buffered_bytes(10);
    slice_guard.push(base, h264_packet(0, 1, 1_000, true, &[0x41, 1, 2]));
    assert_eq!(slice_guard.pop(base).unwrap().packet_timestamp, 1_000);
    // Slice 1 of ts=2_000 is 12 bytes (> 10), slice 2 is 4 bytes (<= 10, marker=true standalone NAL).
    slice_guard.push(
        base,
        h264_packet(
            0,
            2,
            2_000,
            false,
            &[0x41, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11],
        ),
    );
    slice_guard.push(base, h264_packet(0, 3, 2_000, true, &[0x41, 9, 9, 9]));
    assert!(
        slice_guard.pop(base).is_none(),
        "trailing slice of a frame whose first slice exceeded budget must not emit a partial frame"
    );
    slice_guard.push(base, h264_packet(0, 4, 3_000, true, &[0x41, 7, 7, 7]));
    let recovered = slice_guard
        .pop(base)
        .expect("next complete frame emits immediately");
    assert_eq!(recovered.packet_timestamp, 3_000);
    assert_eq!(recovered.prev_dropped_packets, 2);
    assert_accounting_invariants(&slice_guard);
}

#[test]
fn max_sample_payload_bytes_rejects_before_calling_depacketizer_or_head_handler() {
    let base = Instant::now();
    let calls = Arc::new(AtomicUsize::new(0));
    let finishes = Arc::new(AtomicUsize::new(0));
    let head_calls = Arc::new(AtomicUsize::new(0));

    let depacketizer = CountingDepacketizer {
        calls: Arc::clone(&calls),
        finishes: Arc::clone(&finishes),
    };
    let head_calls_ref = Arc::clone(&head_calls);
    let mut builder =
        SampleBuilder::new_with_packet_head_handler(32, depacketizer, 90_000, move |_, pkt| {
            head_calls_ref.fetch_add(1, Ordering::SeqCst);
            pkt.header.sequence_number
        })
        .with_complete_samples()
        .with_max_sample_payload_bytes(10);

    // Multi-packet sample with 6 + 5 = 11 payload bytes (> 10): rejected BEFORE depacketizing.
    builder.push(base, h264_packet(1, 1, 1_000, false, &[1, 2, 3, 4, 5, 6]));
    builder.push(base, h264_packet(1, 2, 1_000, true, &[7, 8, 9, 10, 11]));
    assert!(builder.pop_with_metadata(base).is_none());
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "depacketizer must not be called when sample payload bytes exceed limit"
    );
    assert_eq!(
        head_calls.load(Ordering::SeqCst),
        0,
        "packet head handler must not run on pre-depacketize rejection"
    );
    assert_eq!(finishes.load(Ordering::SeqCst), 1);
    assert_accounting_invariants(&builder);

    // Single-packet sample with 11 payload bytes (> 10): also rejected BEFORE depacketizing.
    builder.push(
        base,
        h264_packet(1, 3, 2_000, true, &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]),
    );
    assert!(builder.pop_with_metadata(base).is_none());
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(head_calls.load(Ordering::SeqCst), 0);
    assert_accounting_invariants(&builder);

    // Exact boundary (6 + 4 = 10 payload bytes, plus interleaved 0-byte padding): succeeds!
    builder.push(base, h264_packet(1, 4, 3_000, false, &[1, 2, 3, 4, 5, 6]));
    builder.push(
        base,
        Packet::new(
            Header::default()
                .with_ssrc(1)
                .with_sequence_number(5)
                .with_timestamp(3_000)
                .with_padding(true),
            Bytes::new(),
        ),
    );
    builder.push(base, h264_packet(1, 6, 3_000, true, &[7, 8, 9, 10]));
    let (sample, meta) = builder
        .pop_with_metadata(base)
        .expect("exact-budget sample must assemble");
    assert_eq!(sample.data.as_ref(), &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
    assert_eq!(sample.packet_timestamp, 3_000);
    assert_eq!(sample.prev_dropped_packets, 3);
    assert_eq!(meta, Some(4));
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(head_calls.load(Ordering::SeqCst), 1);
    assert_accounting_invariants(&builder);
}

#[test]
fn max_timestamps_caps_distinct_in_flight_timestamps_and_ignores_padding_timestamps() {
    let base = Instant::now();
    let mut builder = SampleBuilder::new(32, H264Packet::default(), 90_000)
        .with_complete_samples()
        .with_max_timestamps(2);

    // Two fragments of ts=1_000 + padding packet with ts=0 count as ONE media timestamp.
    builder.push(base, h264_packet(1, 1, 1_000, false, &[0x7c, 0x85, 0x11]));
    builder.push(
        base,
        Packet::new(
            Header::default()
                .with_ssrc(1)
                .with_sequence_number(2)
                .with_timestamp(0)
                .with_padding(true),
            Bytes::new(),
        ),
    );
    builder.push(base, h264_packet(1, 3, 1_000, false, &[0x7c, 0x05, 0x22]));
    assert_eq!(builder.in_flight.len(), 1);
    assert_accounting_invariants(&builder);

    // Second timestamp ts=2_000 (incomplete): still within cap of 2.
    builder.push(base, h264_packet(1, 5, 2_000, false, &[0x7c, 0x85, 0x33]));
    assert_eq!(builder.in_flight.len(), 2);
    assert_accounting_invariants(&builder);

    // Third timestamp ts=3_000 (complete): evicts oldest timestamp ts=1_000 so in-flight stays <= 2.
    builder.push(base, h264_packet(1, 7, 3_000, true, &[0x41, 0x44, 0x55]));
    assert!(builder.in_flight.len() <= 2);
    assert!(!builder.in_flight.iter().any(|e| e.timestamp == 1_000));
    assert_accounting_invariants(&builder);

    // Zero timestamp cap rejects media packets while leaving accounting empty.
    let mut zero = SampleBuilder::new(16, H264Packet::default(), 90_000)
        .with_complete_samples()
        .with_max_timestamps(0);
    zero.push(base, h264_packet(1, 1, 1_000, true, &[0x41, 1, 2]));
    assert_eq!(zero.buffered_packets, 0);
    assert!(zero.in_flight.is_empty());
    assert!(zero.pop(base).is_none());
    assert_accounting_invariants(&zero);
}

#[test]
fn max_prepared_samples_keeps_newest_samples_and_carries_drop_counts() {
    let base = Instant::now();
    // `max_late = 1` forces `push` to build and prepare earlier complete frames before `pop`.
    let mut builder = SampleBuilder::new(1, H264Packet::default(), 90_000)
        .with_complete_samples()
        .with_max_prepared_samples(2);

    // Seq 1 is incomplete and dropped when seq 3 arrives (`prev_dropped_packets = 2` on ts=2_000).
    builder.push(base, h264_packet(1, 1, 1_000, false, &[0x7c, 0x85, 0x01]));
    for (seq, ts, byte) in [(3, 2_000, 2), (4, 3_000, 3), (5, 4_000, 4), (6, 5_000, 5)] {
        builder.push(base, h264_packet(1, seq, ts, true, &[0x41, byte, 0x80]));
        assert!(usize::from(builder.prepared.count()) <= 2);
    }

    let mut popped = Vec::new();
    while let Some(sample) = builder.pop(base) {
        popped.push((sample.packet_timestamp, sample.prev_dropped_packets));
    }
    // `push` prepared 2_000, 3_000, 4_000 (keeping the two newest prepared: 3_000 and 4_000),
    // and `pop` then built the buffered 5_000. The 2 dropped packets from before 2_000 carry onto 3_000.
    assert_eq!(popped, vec![(3_000, 2), (4_000, 0), (5_000, 0)]);
    assert_accounting_invariants(&builder);

    // `max_prepared_samples(1)` transfers drop counts directly onto the incoming sample.
    let mut single = SampleBuilder::new(1, H264Packet::default(), 90_000)
        .with_complete_samples()
        .with_max_prepared_samples(1);
    single.push(base, h264_packet(1, 1, 1_000, false, &[0x7c, 0x85, 0x01]));
    for (seq, ts, byte) in [(3, 2_000, 2), (4, 3_000, 3), (5, 4_000, 4)] {
        single.push(base, h264_packet(1, seq, ts, true, &[0x41, byte, 0x80]));
        assert!(usize::from(single.prepared.count()) <= 1);
    }
    assert_eq!(
        (
            single
                .pop(base)
                .map(|s| (s.packet_timestamp, s.prev_dropped_packets)),
            single
                .pop(base)
                .map(|s| (s.packet_timestamp, s.prev_dropped_packets)),
            single.pop(base),
        ),
        (Some((3_000, 2)), Some((4_000, 0)), None)
    );

    // `max_prepared_samples(0)` retains no prepared samples at all.
    let mut none = SampleBuilder::new(1, H264Packet::default(), 90_000)
        .with_complete_samples()
        .with_max_prepared_samples(0);
    none.push(base, h264_packet(1, 1, 1_000, true, &[0x41, 1, 0x80]));
    none.push(base, h264_packet(1, 2, 2_000, true, &[0x41, 2, 0x80]));
    assert!(none.prepared.empty());
    assert!(none.pop(base).is_none());
}

#[test]
fn max_sample_age_expires_strictly_from_caller_instant_without_emitting_partials() {
    let base = Instant::now();
    let at = |ms| base + Duration::from_millis(ms);

    // Even WITHOUT `with_complete_samples`, age expiry drops incomplete frames rather than emitting partials.
    for complete in [false, true] {
        let mut builder = SampleBuilder::new(32, H264Packet::default(), 90_000)
            .with_max_sample_age(Duration::from_millis(100));
        if complete {
            builder = builder.with_complete_samples();
        }

        // First fragment arrives at t=0ms.
        builder.push(at(0), h264_packet(1, 1, 1_000, false, &[0x7c, 0x85, 0xaa]));
        // Duplicate at t=80ms and second fragment at t=90ms MUST NOT extend the t=100ms deadline.
        builder.push(at(80), h264_packet(1, 1, 1_000, false, &[0x7c, 0x85, 0xaa]));
        builder.push(at(90), h264_packet(1, 2, 1_000, false, &[0x7c, 0x05, 0xbb]));
        assert!(builder.pop(at(99)).is_none());
        assert_eq!(builder.buffered_packets, 2);

        // At t=100ms (with NO new packet pushed), `pop` expires and drops the incomplete sample.
        assert!(builder.pop(at(100)).is_none());
        assert_eq!(builder.buffered_packets, 0);
        assert_eq!(builder.buffered_payload_bytes, 0);
        assert!(builder.in_flight.is_empty());
        assert_accounting_invariants(&builder);

        // Late trailing fragment of the already-expired timestamp at t=120ms is also discarded.
        builder.push(at(120), h264_packet(1, 3, 1_000, true, &[0x7c, 0x45, 0xcc]));
        assert!(builder.pop(at(120)).is_none());
        assert_eq!(builder.buffered_packets, 0);
        assert_accounting_invariants(&builder);

        // Next complete frame recovers cleanly and reports all 3 dropped packets of ts=1_000.
        builder.push(at(130), h264_packet(1, 4, 4_000, true, &[0x41, 0x11, 0x22]));
        if !complete {
            builder.push(at(163), h264_packet(1, 5, 7_000, true, &[0x41, 0x33, 0x44]));
        }
        let sample = builder
            .pop(at(163))
            .expect("stream recovers after age expiry");
        assert_eq!(sample.packet_timestamp, 4_000);
        assert_eq!(sample.data.as_ref(), &[0, 0, 0, 1, 0x41, 0x11, 0x22]);
        assert_eq!(sample.prev_dropped_packets, 3);
        assert_accounting_invariants(&builder);
    }
}

#[test]
fn max_sample_age_preserves_reordering_after_idle_silence_and_unblocks_newer_frames() {
    let base = Instant::now();
    let at = |ms| base + Duration::from_millis(ms);

    let mut builder = SampleBuilder::new(32, H264Packet::default(), 90_000)
        .with_complete_samples()
        .with_max_sample_age(Duration::from_millis(100));

    // Frame 1 completes at t=0ms.
    builder.push(at(0), h264_packet(1, 1, 1_000, true, &[0x41, 0x01, 0x02]));
    assert_eq!(builder.pop(at(0)).unwrap().packet_timestamp, 1_000);

    // 5 seconds of idle silence, then Frame 2 arrives 5ms out of order (seq 3 at 5000ms, seq 2 at 5005ms).
    builder.push(
        at(5_000),
        h264_packet(1, 3, 2_000, true, &[0x7c, 0x45, 0xbb]),
    );
    assert!(builder.pop(at(5_000)).is_none());
    builder.push(
        at(5_005),
        h264_packet(1, 2, 2_000, false, &[0x7c, 0x85, 0xaa]),
    );
    let frame2 = builder
        .pop(at(5_005))
        .expect("reordered fragment within max_sample_age after silence must succeed");
    assert_eq!(frame2.data.as_ref(), &[0, 0, 0, 1, 0x65, 0xaa, 0xbb]);
    assert_eq!(frame2.prev_dropped_packets, 0);

    // Now Frame 3 (seq 4, missing seq 5) arrives at t=6000ms, and complete Frame 4 (seq 6) arrives at t=6050ms.
    builder.push(
        at(6_000),
        h264_packet(1, 4, 3_000, false, &[0x7c, 0x85, 0xcc]),
    );
    builder.push(
        at(6_050),
        h264_packet(1, 6, 4_000, true, &[0x41, 0xdd, 0xee]),
    );
    assert!(builder.pop(at(6_099)).is_none());

    // At t=6100ms, Frame 3 (and missing hole seq 5) expires while Frame 4 (50ms old < 100ms) pops immediately!
    let frame4 = builder
        .pop(at(6_100))
        .expect("expiring older frame and gap unblocks younger complete frame");
    assert_eq!(frame4.packet_timestamp, 4_000);
    assert_eq!(frame4.data.as_ref(), &[0, 0, 0, 1, 0x41, 0xdd, 0xee]);
    assert_eq!(frame4.prev_dropped_packets, 2);
    assert_accounting_invariants(&builder);
}

#[test]
fn combined_limits_work_across_sequence_and_timestamp_wraparound() {
    let base = Instant::now();
    let at = |ms| base + Duration::from_millis(ms);

    let mut builder = SampleBuilder::new(512, H264Packet::default(), 90_000)
        .with_complete_samples()
        .with_ssrc(0xCAFE_BABE)
        .with_max_buffered_packets(8)
        .with_max_buffered_bytes(128)
        .with_max_sample_payload_bytes(32)
        .with_max_timestamps(4)
        .with_max_prepared_samples(2)
        .with_max_sample_age(Duration::from_millis(100));

    // Reassemble a fragmented frame across RTP sequence wraparound (65535 -> 0) and u32 timestamp wraparound.
    let ts_wrap = u32::MAX - 1_000;
    builder.push(
        at(0),
        h264_packet(
            0xCAFE_BABE,
            65_535,
            ts_wrap,
            false,
            &[0x7c, 0x85, 0x10, 0x20],
        ),
    );
    builder.push(
        at(5),
        h264_packet(0xCAFE_BABE, 0, ts_wrap, true, &[0x7c, 0x45, 0x30, 0x40]),
    );
    let sample = builder.pop(at(5)).expect("wrapped frame completes");
    assert_eq!(sample.packet_timestamp, ts_wrap);
    assert_eq!(
        sample.data.as_ref(),
        &[0, 0, 0, 1, 0x65, 0x10, 0x20, 0x30, 0x40]
    );
    assert_accounting_invariants(&builder);

    // Late duplicate from before the retired wrap point is ignored.
    builder.push(
        at(10),
        h264_packet(
            0xCAFE_BABE,
            65_535,
            ts_wrap,
            false,
            &[0x7c, 0x85, 0x10, 0x20],
        ),
    );
    assert_eq!(builder.buffered_packets, 0);
    assert_accounting_invariants(&builder);

    // Next timestamp wraps past u32::MAX.
    let ts_next = ts_wrap.wrapping_add(3_000);
    builder.push(
        at(33),
        h264_packet(0xCAFE_BABE, 1, ts_next, true, &[0x41, 0x55, 0x66]),
    );
    let next = builder.pop(at(33)).expect("wrapped timestamp completes");
    assert_eq!(next.packet_timestamp, ts_next);
    assert_eq!(next.prev_dropped_packets, 0);
    assert_accounting_invariants(&builder);
}
