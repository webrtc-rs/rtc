use bytes::Bytes;
use rtc_media::io::sample_builder::SampleBuilder;
use rtp::{Header, Packet, codec::h264::H264Packet};
use shared::marshal::{Marshal, Unmarshal};
use std::time::{Duration, Instant};

#[test]
fn complete_h264_consumes_padding_between_fragments() {
    let now = Instant::now();
    let mut builder = SampleBuilder::new(16, H264Packet::default(), 90_000).with_complete_samples();
    let packet = |sequence_number, marker, padding, payload: &[u8]| {
        Packet::new(
            Header::default()
                .with_version(2)
                .with_payload_type(96)
                .with_ssrc(1)
                .with_timestamp(90_000)
                .with_sequence_number(sequence_number)
                .with_marker(marker)
                .with_padding(padding),
            Bytes::copy_from_slice(payload),
        )
    };
    builder.push(now, packet(1, false, false, &[0x7c, 0x85, 0x11]));
    assert!(builder.pop(now).is_none());
    // Use the actual RTP wire codec: padding bytes are stripped, but its
    // sequence number and the P bit remain available to the assembler.
    let mut wire = packet(2, false, true, &[]).marshal().unwrap();
    let padding = Packet::unmarshal(&mut wire).unwrap();
    assert!(padding.header.padding && padding.payload.is_empty());
    builder.push(now, padding);
    assert!(builder.pop(now).is_none());
    builder.push(now, packet(3, true, false, &[0x7c, 0x45, 0x22]));
    let sample = builder
        .pop(now)
        .expect("complete FU with contiguous padding");
    assert_eq!(sample.data.as_ref(), &[0, 0, 0, 1, 0x65, 0x11, 0x22]);
    assert_eq!(sample.packet_timestamp, 90_000);
    assert_eq!(sample.prev_dropped_packets, 0);
    assert!(builder.pop(now).is_none());
    // Padding can arrive before the preceding FU start without becoming a gap.
    let mut builder = SampleBuilder::new(16, H264Packet::default(), 90_000).with_complete_samples();
    let mut wire = packet(5, false, true, &[]).marshal().unwrap();
    builder.push(now, Packet::unmarshal(&mut wire).unwrap());
    assert!(builder.pop(now).is_none());
    builder.push(now, packet(4, false, false, &[0x7c, 0x85, 0x11]));
    builder.push(now, packet(6, true, false, &[0x7c, 0x45, 0x22]));
    assert_eq!(
        builder.pop(now).unwrap().data.as_ref(),
        &[0, 0, 0, 1, 0x65, 0x11, 0x22]
    );
}

#[test]
fn complete_h264_consumes_leading_padding_before_each_au() {
    let now = Instant::now();
    let mut builder = SampleBuilder::new(16, H264Packet::default(), 90_000).with_complete_samples();
    for index in 0..2 {
        let timestamp = 90_000 + index * 3_000;
        for (offset, marker, padding, payload) in [
            (0, false, true, &[][..]),
            (1, false, false, &[0x7c, 0x85, 0x11][..]),
            (2, true, false, &[0x7c, 0x45, 0x22][..]),
        ] {
            let packet = Packet::new(
                Header::default()
                    .with_version(2)
                    .with_payload_type(96)
                    .with_ssrc(1)
                    .with_timestamp(if padding {
                        timestamp - 3_000
                    } else {
                        timestamp
                    })
                    .with_sequence_number(index as u16 * 3 + offset)
                    .with_marker(marker)
                    .with_padding(padding),
                Bytes::copy_from_slice(payload),
            );
            let mut wire = packet.marshal().unwrap();
            builder.push(now, Packet::unmarshal(&mut wire).unwrap());
        }
    }
    // Buffer both AUs before consuming: the second padding is at the active
    // cursor, rather than only at the initially filled window's head.
    for timestamp in [90_000, 93_000] {
        let sample = builder
            .pop(now)
            .expect("leading padding must not block an AU");
        assert_eq!(sample.packet_timestamp, timestamp);
        assert_eq!(sample.data.as_ref(), &[0, 0, 0, 1, 0x65, 0x11, 0x22]);
        assert_eq!(sample.prev_dropped_packets, 0);
        assert_eq!(
            sample.duration,
            if timestamp == 90_000 {
                Duration::from_secs_f64(3_000.0 / 90_000.0)
            } else {
                Duration::ZERO
            }
        );
    }
    assert!(builder.pop(now).is_none());

    let mut builder = SampleBuilder::new(16, H264Packet::default(), 90_000).with_complete_samples();
    let packet = |sequence_number, timestamp, padding: bool| {
        Packet::new(
            Header::default()
                .with_version(2)
                .with_payload_type(96)
                .with_ssrc(1)
                .with_sequence_number(sequence_number)
                .with_timestamp(timestamp)
                .with_marker(!padding)
                .with_padding(padding),
            if padding {
                Bytes::new()
            } else {
                Bytes::from_static(&[0x65, 0x11, 0x22])
            },
        )
    };
    for packet in [packet(0, 100, false), packet(1, 100, true)] {
        let mut wire = packet.marshal().unwrap();
        builder.push(now, Packet::unmarshal(&mut wire).unwrap());
    }
    assert_eq!(builder.pop(now).unwrap().packet_timestamp, 100);
    assert!(builder.pop(now).is_none());
    // A later static AU must be released on this pop, not a future wake-up.
    builder.push(now, packet(2, 200, false));
    assert_eq!(
        builder
            .pop(now)
            .expect("new AU extends the padding cursor")
            .packet_timestamp,
        200
    );
    assert!(builder.pop(now).is_none());

    // Prefix retirement can itself bring the window back within max_late.
    let mut builder = SampleBuilder::new(2, H264Packet::default(), 90_000).with_complete_samples();
    for seq in [0, 1] {
        let mut wire = packet(seq, 100, true).marshal().unwrap();
        builder.push(now, Packet::unmarshal(&mut wire).unwrap());
    }
    let mut start = packet(2, 200, false);
    start.header.marker = false;
    start.payload = Bytes::from_static(&[0x7c, 0x85, 0x11]);
    builder.push(now, start);
    let mut end = packet(3, 200, false);
    end.payload = Bytes::from_static(&[0x7c, 0x45, 0x22]);
    builder.push(now, end);
    assert_eq!(
        builder
            .pop(now)
            .expect("prefix removal retains the pending FU")
            .data
            .as_ref(),
        &[0, 0, 0, 1, 0x65, 0x11, 0x22]
    );
}

fn wire_packet(sequence_number: u16, timestamp: u32, marker: bool, payload: &[u8]) -> Packet {
    let packet = Packet::new(
        Header::default()
            .with_version(2)
            .with_ssrc(1)
            .with_payload_type(96)
            .with_sequence_number(sequence_number)
            .with_timestamp(timestamp)
            .with_marker(marker)
            .with_padding(payload.is_empty()),
        Bytes::copy_from_slice(payload),
    );
    Packet::unmarshal(&mut packet.marshal().unwrap()).unwrap()
}

#[test]
fn complete_duration_across_wrap() {
    let now = Instant::now();
    let mut b = SampleBuilder::new(16, H264Packet::default(), 90000).with_complete_samples();
    b.push(now, wire_packet(65534, 3000, true, &[0x61, 1, 0x80]));
    b.push(now, wire_packet(65535, 6000, true, &[0x61, 2, 0x80]));
    assert_eq!(
        b.pop(now).unwrap().duration,
        Duration::from_secs_f64(1. / 30.)
    );
}

#[test]
fn default_padding_is_not_lookahead() {
    let now = Instant::now();
    let mut b = SampleBuilder::new(16, H264Packet::default(), 90000);
    b.push(now, wire_packet(1, 3000, true, &[0x61, 1, 0x80]));
    b.push(now, wire_packet(2, 3000, false, &[]));
    assert!(b.pop(now).is_none());
    b.push(now, wire_packet(3, 6000, true, &[0x61, 2, 0x80]));
    assert_eq!(
        b.pop(now).unwrap().duration,
        Duration::from_secs_f64(1. / 30.)
    );
}

#[test]
fn default_fu_padding() {
    let now = Instant::now();
    let mut b = SampleBuilder::new(16, H264Packet::default(), 90000);
    for p in [
        wire_packet(1, 3000, false, &[0x7c, 0x85, 1]),
        wire_packet(2, 0, false, &[]),
        wire_packet(3, 3000, true, &[0x7c, 0x45, 2]),
        wire_packet(4, 6000, true, &[0x61, 3, 0x80]),
    ] {
        b.push(now, p);
    }
    assert_eq!(b.pop(now).unwrap().data.as_ref(), &[0, 0, 0, 1, 0x65, 1, 2]);
}

#[test]
fn default_same_timestamp_leading_padding() {
    let now = Instant::now();
    let mut b = SampleBuilder::new(16, H264Packet::default(), 90000);
    b.push(now, wire_packet(1, 3000, false, &[]));
    b.push(now, wire_packet(2, 3000, true, &[0x61, 1, 0x80]));
    b.push(now, wire_packet(3, 6000, true, &[0x61, 2, 0x80]));
    b.push(now, wire_packet(4, 9000, true, &[0x61, 3, 0x80]));
    let first = (0..4).find_map(|_| b.pop(now)).unwrap();
    assert_eq!(first.packet_timestamp, 3000);
}

#[test]
fn complete_failed_sample_does_not_block_next() {
    let now = Instant::now();
    let mut b = SampleBuilder::new(16, H264Packet::default(), 90000).with_complete_samples();
    b.push(now, wire_packet(1, 3000, false, &[0x61, 1, 0x80]));
    b.push(now, wire_packet(2, 3000, true, &[0x61]));
    assert!(b.pop(now).is_none());
    b.push(now, wire_packet(3, 6000, true, &[0x61, 3, 0x80]));
    assert_eq!(b.pop(now).map(|s| s.packet_timestamp), Some(6000));
}

#[test]
fn complete_failed_sample_is_retired_once() {
    let mut calls = 0;
    let now = Instant::now();
    let mut b =
        SampleBuilder::new_with_packet_head_handler(16, H264Packet::default(), 90000, |_, _| {
            calls += 1;
        })
        .with_complete_samples();
    b.push(now, wire_packet(1, 3000, false, &[0x61, 1, 0x80]));
    b.push(now, wire_packet(2, 3000, true, &[0x61]));
    for _ in 0..3 {
        assert!(b.pop(now).is_none());
    }
    assert_eq!(calls, 1);
}

#[test]
fn complete_duplicate_after_pop() {
    let now = Instant::now();
    let mut b = SampleBuilder::new(16, H264Packet::default(), 90000).with_complete_samples();
    for i in 0..2 {
        b.push(now, wire_packet(1, 3000, true, &[0x61, 1, 0x80]));
        assert_eq!(b.pop(now).is_some(), i == 0);
    }
}

#[test]
fn complete_duplicate_before_wrap_does_not_reopen_window() {
    let now = Instant::now();
    let mut b = SampleBuilder::new(16, H264Packet::default(), 90000).with_complete_samples();
    for seq in [65535, 0] {
        b.push(now, wire_packet(seq, 3000, true, &[0x61, 1, 0x80]));
        assert!(b.pop(now).is_some());
    }
    b.push(now, wire_packet(65535, 3000, true, &[0x61, 1, 0x80]));
    assert!(b.pop(now).is_none());
}

#[test]
fn complete_reordered_second_slice() {
    let now = Instant::now();
    let mut b = SampleBuilder::new(16, H264Packet::default(), 90000).with_complete_samples();
    b.push(now, wire_packet(1, 3000, true, &[0x61, 1, 0x80]));
    b.pop(now).unwrap();
    b.push(now, wire_packet(3, 6000, true, &[0x61, 3, 0x80]));
    assert!(b.pop(now).is_none());
    b.push(now, wire_packet(2, 6000, false, &[0x61, 2, 0x80]));
    assert_eq!(
        b.pop(now).unwrap().data.as_ref(),
        &[0, 0, 0, 1, 0x61, 2, 0x80, 0, 0, 0, 1, 0x61, 3, 0x80]
    );
}

#[test]
fn complete_gap_after_wrap_expires_by_count_or_timestamp() {
    let now = Instant::now();
    for by_time in [false, true] {
        let mut b = SampleBuilder::new(if by_time { 16 } else { 1 }, H264Packet::default(), 90000)
            .with_complete_samples();
        if by_time {
            b = b.with_max_time_delay(Duration::from_millis(20));
        }
        b.push(now, wire_packet(65534, 3000, true, &[0x61, 1, 0x80]));
        b.pop(now).unwrap();
        b.push(now, wire_packet(0, 6000, true, &[0x61, 3, 0x80]));
        let sample = b.pop(now).unwrap();
        assert_eq!(sample.packet_timestamp, 6000);
        assert_eq!(sample.prev_dropped_packets, 1);
    }
}

#[test]
fn complete_expiry_discards_remaining_slices_before_assembly() {
    let now = Instant::now();
    for by_time in [false, true] {
        for pop_between_pushes in [false, true] {
            let mut heads = Vec::new();
            let mut b = SampleBuilder::new_with_packet_head_handler(
                if by_time { 16 } else { 2 },
                H264Packet::default(),
                90_000,
                |_, packet| heads.push(packet.header.sequence_number),
            )
            .with_complete_samples();
            if by_time {
                b = b.with_max_time_delay(Duration::from_millis(20));
            }
            // The middle slice (2) is lost. Slice 3 is a standalone NAL with
            // the marker set, but cannot be a complete picture by itself.
            for (seq, marker) in [(1, false), (3, true)] {
                b.push(
                    now,
                    wire_packet(seq, 3000, marker, &[0x61, seq as u8, 0x80]),
                );
                if pop_between_pushes {
                    assert!(b.pop(now).is_none());
                }
            }
            b.push(now, wire_packet(4, 6000, true, &[0x61, 4, 0x80]));
            let sample = b.pop(now).unwrap();
            assert_eq!(sample.packet_timestamp, 6000);
            assert_eq!(sample.prev_dropped_packets, 3);
            assert!(b.pop(now).is_none());
            assert_eq!(heads, [4]);
        }
    }
}

#[test]
fn expired_picture_stays_discarded_across_padding_and_late_slices() {
    let now = Instant::now();
    let mut b = SampleBuilder::new(1, H264Packet::default(), 90_000).with_complete_samples();
    b.push(now, wire_packet(65534, 3000, false, &[0x61, 1, 0x80]));
    b.push(now, wire_packet(65535, 0, false, &[]));
    b.push(now, wire_packet(0, 3000, false, &[0x61, 2, 0x80]));
    b.push(now, wire_packet(1, 3000, true, &[0x61, 3, 0x80]));
    assert!(b.pop(now).is_none());
    b.push(now, wire_packet(2, 6000, true, &[0x61, 4, 0x80]));
    let sample = b.pop(now).unwrap();
    assert_eq!(sample.packet_timestamp, 6000);
    assert_eq!(sample.prev_dropped_packets, 3);
}
