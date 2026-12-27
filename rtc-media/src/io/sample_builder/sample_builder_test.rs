use bytes::Bytes;
use rtp::Header;
use rtp::Packet;
use rtp::packetizer::Depacketizer;
use shared::error::Result;

use super::*;

fn fragmented_h264(now: Instant) -> (Bytes, Vec<Packet>) {
    use rtp::{
        codec::h264::H264Payloader,
        packetizer::{Packetizer, new_packetizer},
        sequence::new_fixed_sequencer,
    };
    let mut frame = vec![0, 0, 0, 1, 0x65];
    frame.extend((0..700).map(|n| (n % 251 + 1) as u8));
    let frame = Bytes::from(frame);
    let mut packetizer = new_packetizer(
        now,
        200,
        96,
        1,
        Box::<H264Payloader>::default(),
        Box::new(new_fixed_sequencer(1)),
        90_000,
    );
    let packets = packetizer.packetize(now, &frame, 3_000).unwrap();
    assert!(packets.len() > 2);
    (frame, packets)
}

#[test]
fn complete_h264_keyframe_does_not_require_a_later_frame() {
    use rtp::codec::h264::H264Packet;
    let now = Instant::now();
    let (frame, packets) = fragmented_h264(now);
    let mut timed = SampleBuilder::new(16, H264Packet::default(), 90_000);
    let mut complete =
        SampleBuilder::new(16, H264Packet::default(), 90_000).with_complete_samples();
    let timestamp = packets[0].header.timestamp;
    for packet in packets {
        timed.push(now, packet.clone());
        complete.push(now, packet);
    }
    assert!(
        timed.pop(now).is_none(),
        "duration-oriented API remains unchanged"
    );
    let sample = complete
        .pop(now)
        .expect("a complete static keyframe is ready");
    assert_eq!(sample.data, frame);
    assert_eq!(sample.packet_timestamp, timestamp);
    assert_eq!(sample.duration, Duration::ZERO);
    assert_eq!(sample.prev_dropped_packets, 0);
    assert!(complete.pop(now).is_none());
}

#[test]
fn complete_h264_continuous_aus_keep_parameter_sets_and_consumed_cursor() {
    use rtp::{
        codec::h264::{H264Packet, H264Payloader},
        packetizer::{Packetizer, new_packetizer},
        sequence::new_fixed_sequencer,
    };
    let now = Instant::now();
    let mut packetizer = new_packetizer(
        now,
        200,
        96,
        1,
        Box::<H264Payloader>::default(),
        Box::new(new_fixed_sequencer(1)),
        90_000,
    );
    let mut builder = SampleBuilder::new(4096, H264Packet::default(), 90_000)
        .with_complete_samples()
        .with_max_time_delay(Duration::from_secs(1));
    let mut samples = Vec::new();
    for index in 0..3 {
        let frame = Bytes::from(
            [
                vec![
                    0, 0, 0, 1, 0x67, 0x42, 0xc0, 0x1e, 0x11, 0, 0, 0, 1, 0x68, 0x22, 0x33, 0, 0,
                    0, 1, 0x65,
                ],
                vec![0x44 + index; 700],
            ]
            .concat(),
        );
        for packet in packetizer.packetize(now, &frame, 3000).unwrap() {
            builder.push(now, packet);
            while let Some(sample) = builder.pop(now) {
                samples.push(sample);
            }
        }
        assert_eq!(
            samples.len(),
            index as usize + 1,
            "exactly one AU without a later timestamp"
        );
        assert_eq!(samples.last().unwrap().data, frame);
        assert_eq!(samples.last().unwrap().prev_dropped_packets, 0);
    }
}

#[test]
fn complete_h264_waits_for_missing_fragments_without_flushing_them() {
    use rtp::codec::h264::H264Packet;
    let now = Instant::now();
    let (frame, mut packets) = fragmented_h264(now);
    let mut builder = SampleBuilder::new(16, H264Packet::default(), 90_000).with_complete_samples();
    // The marker arrives first. It cannot advance or purge the unfinished AU.
    builder.push(now, packets.pop().unwrap());
    assert!(builder.pop(now).is_none());
    let missing = packets.remove(1);
    for packet in packets {
        builder.push(now, packet);
    }
    assert!(builder.pop(now).is_none());
    builder.push(now, missing);
    let sample = builder
        .pop(now)
        .expect("late middle fragment completes the same AU");
    assert_eq!(sample.data, frame);
    assert_eq!(sample.prev_dropped_packets, 0);
    assert!(builder.pop(now).is_none());
}

#[test]
fn complete_h264_recovers_after_missing_tail_is_purged() {
    use rtp::{
        codec::h264::{H264Packet, H264Payloader},
        packetizer::{Packetizer, new_packetizer},
        sequence::new_fixed_sequencer,
    };
    let now = Instant::now();
    let mut packetizer = new_packetizer(
        now,
        200,
        96,
        1,
        Box::<H264Payloader>::default(),
        Box::new(new_fixed_sequencer(1)),
        90_000,
    );
    let old = Bytes::from([vec![0, 0, 0, 1, 0x65], vec![0x11; 700]].concat());
    let next = Bytes::from([vec![0, 0, 0, 1, 0x65], vec![0x22; 700]].concat());
    let old_packets = packetizer.packetize(now, &old, 3_000).unwrap();
    let next_packets = packetizer
        .packetize(now + Duration::from_millis(33), &next, 3_000)
        .unwrap();
    assert!(old_packets.len() > 2 && next_packets.len() > 2);
    for time_limited in [false, true] {
        let mut builder = SampleBuilder::new(
            if time_limited {
                16
            } else {
                old_packets.len() as u16
            },
            H264Packet::default(),
            90_000,
        )
        .with_complete_samples();
        if time_limited {
            builder = builder.with_max_time_delay(Duration::from_millis(20));
        }
        for packet in &old_packets[..old_packets.len() - 1] {
            builder.push(now, packet.clone());
        }
        assert!(builder.pop(now).is_none());
        for packet in &next_packets {
            builder.push(now + Duration::from_millis(33), packet.clone());
        }
        assert!(
            old_packets
                .iter()
                .all(|packet| builder.buffer[packet.header.sequence_number as usize].is_none()),
            "the configured lateness policy must actually retire the damaged frame"
        );
        let sample = builder
            .pop(now + Duration::from_millis(33))
            .expect("the next complete IDR remains available after purge");
        assert_eq!(
            sample.packet_timestamp, next_packets[0].header.timestamp,
            "complete-sample mode must not expose a purged frame without its marker"
        );
        assert_eq!(sample.data.len(), next.len());
        assert_eq!(sample.data, next);
        assert!(builder.pop(now + Duration::from_millis(33)).is_none());
    }
}

#[test]
fn complete_policy_also_applies_to_expiry_before_pop() {
    use rtp::codec::h264::H264Packet;
    let now = Instant::now();
    // The observed Browser stream ended this 24-packet FU-A prefix without
    // an end bit or marker, then moved to the next timestamp. Expiry must
    // not turn the unfinished NAL into a prepared "complete" empty sample.
    for complete in [false, true] {
        let mut builder = SampleBuilder::new(4096, H264Packet::default(), 90_000)
            .with_max_time_delay(Duration::from_secs(1));
        if complete {
            builder = builder.with_complete_samples();
        }
        let timestamp = 3_690_138_921;
        for n in 0..24 {
            builder.push(
                now,
                Packet::new(
                    Header::default()
                        .with_sequence_number(18793 + n)
                        .with_timestamp(timestamp),
                    Bytes::from(vec![0x7c, if n == 0 { 0x81 } else { 0x01 }, 0x11]),
                ),
            );
        }
        assert!(builder.pop(now).is_none());
        for (seq, ticks) in [(18817, 4500), (18818, 90_001)] {
            builder.push(
                now,
                Packet::new(
                    Header::default()
                        .with_sequence_number(seq)
                        .with_timestamp(timestamp + ticks)
                        .with_marker(true),
                    Bytes::from_static(&[0x65, 0x22, 0x33]),
                ),
            );
        }
        let sample = builder
            .pop(now)
            .expect("a prepared sample remains available");
        if complete {
            assert_eq!(sample.packet_timestamp, timestamp + 4500);
            assert_eq!(sample.data.as_ref(), &[0, 0, 0, 1, 0x65, 0x22, 0x33]);
            assert_eq!(sample.prev_dropped_packets, 24);
        } else {
            // Preserve the upstream duration-oriented default contract.
            assert_eq!(sample.packet_timestamp, timestamp);
            assert!(sample.data.is_empty());
        }
    }
}

// Turns u8 integers into Bytes Array
macro_rules! bytes {
    ($($item:expr),*) => ({
        static STATIC_SLICE: &'static [u8] = &[$($item), *];
        Bytes::from_static(STATIC_SLICE)
    });
}
#[derive(Default)]
pub struct SampleBuilderTest {
    message: String,
    packets: Vec<Packet>,
    with_head_checker: bool,
    head_bytes: Vec<bytes::Bytes>,
    samples: Vec<Sample>,
    max_late: u16,
    max_late_timestamp: Duration,
    extra_pop_attempts: usize,
}

#[derive(Debug)]
pub struct FakeDepacketizer {
    head_checker: bool,
    head_bytes: Vec<bytes::Bytes>,
}

impl FakeDepacketizer {
    fn new() -> Self {
        Self {
            head_checker: false,
            head_bytes: vec![],
        }
    }
}

impl Depacketizer for FakeDepacketizer {
    fn depacketize(&mut self, b: &Bytes) -> Result<bytes::Bytes> {
        Ok(b.clone())
    }

    /// Checks if the packet is at the beginning of a partition.  This
    /// should return false if the result could not be determined, in
    /// which case the caller will detect timestamp discontinuities.
    fn is_partition_head(&self, payload: &Bytes) -> bool {
        if !self.head_checker {
            // from .go: simulates a bug in 3.0 version, the tests should not assume the bug
            return true;
        }

        for b in &self.head_bytes {
            if *payload == b {
                return true;
            }
        }
        false
    }

    /// Checks if the packet is at the end of a partition.  This should
    /// return false if the result could not be determined.
    fn is_partition_tail(&self, marker: bool, _payload: &Bytes) -> bool {
        marker
    }
}

#[test]
pub fn test_sample_builder() {
    #![allow(clippy::needless_update)]
    let now = Instant::now();
    let test_data: Vec<SampleBuilderTest> = vec![
        SampleBuilderTest {
            #[rustfmt::skip]
            message: "Sample builder shouldn't emit anything if only one RTP packet has been pushed".into(),
            packets: vec![Packet::new(
                Header::default()
                    .with_sequence_number(5000)
                    .with_timestamp(5),
                bytes!(1),
            )],
            samples: vec![],
            max_late: 50,
            max_late_timestamp: Duration::from_secs(0),
            ..Default::default()
        },
        SampleBuilderTest {
            #[rustfmt::skip]
            message: "Sample builder shouldn't emit anything if only one RTP packet has been pushed even if the marker bit is set".into(),
            packets: vec![Packet::new(
                Header::default()
                    .with_sequence_number(5000)
                    .with_timestamp(5)
                    .with_marker(true),
                bytes!(1),
            )],
            samples: vec![],
            max_late: 50,
            max_late_timestamp: Duration::from_secs(0),
            ..Default::default()
        },
        SampleBuilderTest {
            #[rustfmt::skip]
            message: "Sample builder should emit two packets, we had three packets with unique timestamps".into(),
            packets: vec![
                Packet::new(
                    // First packet
                    Header::default()
                        .with_sequence_number(5000)
                        .with_timestamp(5),
                    bytes!(1),
                ),
                Packet::new(
                    // Second packet
                    Header::default()
                        .with_sequence_number(5001)
                        .with_timestamp(6),
                    bytes!(2),
                ),
                Packet::new(
                    // Third packet
                    Header::default()
                        .with_sequence_number(5002)
                        .with_timestamp(7),
                    bytes!(3),
                ),
            ],
            samples: vec![
                Sample {
                    // First sample
                    data: bytes!(1),
                    duration: Duration::from_secs(1), // technically this is the default value, but since it was in .go source....
                    packet_timestamp: 5,
                    ..Sample::new(now)
                },
                Sample {
                    // Second sample
                    data: bytes!(2),
                    duration: Duration::from_secs(1),
                    packet_timestamp: 6,
                    ..Sample::new(now)
                },
            ],
            max_late: 50,
            max_late_timestamp: Duration::from_secs(0),
            ..Default::default()
        },
        SampleBuilderTest {
            #[rustfmt::skip]
            message: "Sample builder should emit one packet, we had a packet end of sequence marker and run out of space".into(),
            packets: vec![
                Packet::new(
                    // First packet
                    Header::default()
                        .with_sequence_number(5000)
                        .with_timestamp(5)
                        .with_marker(true),
                    bytes!(1),
                ),
                Packet::new(
                    // Second packet
                    Header::default()
                        .with_sequence_number(5002)
                        .with_timestamp(7),
                    bytes!(2),
                ),
                Packet::new(
                    // Third packet
                    Header::default()
                        .with_sequence_number(5004)
                        .with_timestamp(9),
                    bytes!(3),
                ),
                Packet::new(
                    // Fourth packet
                    Header::default()
                        .with_sequence_number(5006)
                        .with_timestamp(11),
                    bytes!(4),
                ),
                Packet::new(
                    // Fifth packet
                    Header::default()
                        .with_sequence_number(5008)
                        .with_timestamp(13),
                    bytes!(5),
                ),
                Packet::new(
                    // Sixth packet
                    Header::default()
                        .with_sequence_number(5010)
                        .with_timestamp(15),
                    bytes!(6),
                ),
                Packet::new(
                    // Seventh packet
                    Header::default()
                        .with_sequence_number(5012)
                        .with_timestamp(17),
                    bytes!(7),
                ),
            ],
            samples: vec![Sample {
                // First sample
                data: bytes!(1),
                duration: Duration::from_secs(2),
                packet_timestamp: 5,
                ..Sample::new(now)
            }],
            max_late: 5,
            max_late_timestamp: Duration::from_secs(0),
            ..Default::default()
        },
        SampleBuilderTest {
            #[rustfmt::skip]
            message: "Sample builder shouldn't emit any packet, we do not have a valid end of sequence and run out of space".into(),
            packets: vec![
                Packet::new(
                    // First packet
                    Header::default()
                        .with_sequence_number(5000)
                        .with_timestamp(5),
                    bytes!(1),
                ),
                Packet::new(
                    // Second packet
                    Header::default()
                        .with_sequence_number(5002)
                        .with_timestamp(7),
                    bytes!(2),
                ),
                Packet::new(
                    // Third packet
                    Header::default()
                        .with_sequence_number(5004)
                        .with_timestamp(9),
                    bytes!(3),
                ),
                Packet::new(
                    // Fourth packet
                    Header::default()
                        .with_sequence_number(5006)
                        .with_timestamp(11),
                    bytes!(4),
                ),
                Packet::new(
                    // Fifth packet
                    Header::default()
                        .with_sequence_number(5008)
                        .with_timestamp(13),
                    bytes!(5),
                ),
                Packet::new(
                    // Sixth packet
                    Header::default()
                        .with_sequence_number(5010)
                        .with_timestamp(15),
                    bytes!(6),
                ),
                Packet::new(
                    // Seventh packet
                    Header::default()
                        .with_sequence_number(5012)
                        .with_timestamp(17),
                    bytes!(7),
                ),
            ],
            samples: vec![],
            max_late: 5,
            max_late_timestamp: Duration::from_secs(0),
            ..Default::default()
        },
        SampleBuilderTest {
            #[rustfmt::skip]
            message: "Sample builder should emit one packet, we had a packet end of sequence marker and run out of space".into(),
            packets: vec![
                Packet::new(
                    // First packet
                    Header::default()
                        .with_sequence_number(5000)
                        .with_timestamp(5)
                        .with_marker(true),
                    bytes!(1),
                ),
                Packet::new(
                    // Second packet
                    Header::default()
                        .with_sequence_number(5002)
                        .with_timestamp(7)
                        .with_marker(true),
                    bytes!(2),
                ),
                Packet::new(
                    // Third packet
                    Header::default()
                        .with_sequence_number(5004)
                        .with_timestamp(9),
                    bytes!(3),
                ),
                Packet::new(
                    // Fourth packet
                    Header::default()
                        .with_sequence_number(5006)
                        .with_timestamp(11),
                    bytes!(4),
                ),
                Packet::new(
                    // Fifth packet
                    Header::default()
                        .with_sequence_number(5008)
                        .with_timestamp(13),
                    bytes!(5),
                ),
                Packet::new(
                    // Sixth packet
                    Header::default()
                        .with_sequence_number(5010)
                        .with_timestamp(15),
                    bytes!(6),
                ),
                Packet::new(
                    // Seventh packet
                    Header::default()
                        .with_sequence_number(5012)
                        .with_timestamp(17),
                    bytes!(7),
                ),
            ],
            samples: vec![
                Sample {
                    // First (dropped) sample
                    data: bytes!(1),
                    duration: Duration::from_secs(2),
                    packet_timestamp: 5,
                    ..Sample::new(now)
                },
                Sample {
                    // First correct sample
                    data: bytes!(2),
                    duration: Duration::from_secs(2),
                    packet_timestamp: 7,
                    prev_dropped_packets: 1,
                    ..Sample::new(now)
                },
            ],
            max_late: 5,
            max_late_timestamp: Duration::from_secs(0),
            ..Default::default()
        },
        SampleBuilderTest {
            #[rustfmt::skip]
            message: "Sample builder should emit one packet, we had two packets but with duplicate timestamps".into(),
            packets: vec![
                Packet::new(
                    // First packet
                    Header::default()
                        .with_sequence_number(5000)
                        .with_timestamp(5),
                    bytes!(1),
                ),
                Packet::new(
                    // Second packet
                    Header::default()
                        .with_sequence_number(5001)
                        .with_timestamp(6),
                    bytes!(2),
                ),
                Packet::new(
                    // Third packet
                    Header::default()
                        .with_sequence_number(5002)
                        .with_timestamp(6),
                    bytes!(3),
                ),
                Packet::new(
                    // Fourth packet
                    Header::default()
                        .with_sequence_number(5003)
                        .with_timestamp(7),
                    bytes!(4),
                ),
            ],
            samples: vec![
                Sample {
                    // First sample
                    data: bytes!(1),
                    duration: Duration::from_secs(1),
                    packet_timestamp: 5,
                    ..Sample::new(now)
                },
                Sample {
                    // Second (duplicate) correct sample
                    data: bytes!(2, 3),
                    duration: Duration::from_secs(1),
                    packet_timestamp: 6,
                    ..Sample::new(now)
                },
            ],
            max_late: 50,
            max_late_timestamp: Duration::from_secs(0),
            ..Default::default()
        },
        SampleBuilderTest {
            #[rustfmt::skip]
            message: "Sample builder shouldn't emit a packet because we have a gap before a valid one".into(),
            packets: vec![
                Packet::new(
                    // First packet
                    Header::default()
                        .with_sequence_number(5000)
                        .with_timestamp(5)
                        .with_marker(true),
                    bytes!(1),
                ),
                Packet::new(
                    // Second packet
                    Header::default()
                        .with_sequence_number(5007)
                        .with_timestamp(6)
                        .with_marker(true),
                    bytes!(2),
                ),
                Packet::new(
                    // Third packet
                    Header::default()
                        .with_sequence_number(5008)
                        .with_timestamp(7),
                    bytes!(3),
                ),
            ],
            samples: vec![],
            max_late: 50,
            max_late_timestamp: Duration::from_secs(0),
            ..Default::default()
        },
        SampleBuilderTest {
            #[rustfmt::skip]
            message: "Sample builder shouldn't emit a packet after a gap as there are gaps and have not reached maxLate yet".into(),
            packets: vec![
                Packet::new(
                    // First packet
                    Header::default()
                        .with_sequence_number(5000)
                        .with_timestamp(5)
                        .with_marker(true),
                    bytes!(1),
                ),
                Packet::new(
                    // Second packet
                    Header::default()
                        .with_sequence_number(5007)
                        .with_timestamp(6)
                        .with_marker(true),
                    bytes!(2),
                ),
                Packet::new(
                    // Third packet
                    Header::default()
                        .with_sequence_number(5008)
                        .with_timestamp(7),
                    bytes!(3),
                ),
            ],
            with_head_checker: true,
            head_bytes: vec![bytes!(2)],
            samples: vec![],
            max_late: 50,
            max_late_timestamp: Duration::from_secs(0),
            ..Default::default()
        },
        SampleBuilderTest {
            #[rustfmt::skip]
            message: "Sample builder shouldn't emit a packet after a gap if PartitionHeadChecker doesn't assume it head".into(),
            packets: vec![
                Packet::new(
                    // First packet
                    Header::default()
                        .with_sequence_number(5000)
                        .with_timestamp(5)
                        .with_marker(true),
                    bytes!(1),
                ),
                Packet::new(
                    // Second packet
                    Header::default()
                        .with_sequence_number(5007)
                        .with_timestamp(6)
                        .with_marker(true),
                    bytes!(2),
                ),
                Packet::new(
                    // Third packet
                    Header::default()
                        .with_sequence_number(5008)
                        .with_timestamp(7),
                    bytes!(3),
                ),
            ],
            with_head_checker: true,
            head_bytes: vec![],
            samples: vec![],
            max_late: 50,
            max_late_timestamp: Duration::from_secs(0),
            ..Default::default()
        },
        SampleBuilderTest {
            #[rustfmt::skip]
            message: "Sample builder should emit multiple valid packets".into(),
            packets: vec![
                Packet::new(
                    // First packet
                    Header::default()
                        .with_sequence_number(5000)
                        .with_timestamp(1),
                    bytes!(1),
                ),
                Packet::new(
                    // Second packet
                    Header::default()
                        .with_sequence_number(5001)
                        .with_timestamp(2),
                    bytes!(2),
                ),
                Packet::new(
                    // Third packet
                    Header::default()
                        .with_sequence_number(5002)
                        .with_timestamp(3),
                    bytes!(3),
                ),
                Packet::new(
                    // Fourth packet
                    Header::default()
                        .with_sequence_number(5003)
                        .with_timestamp(4),
                    bytes!(4),
                ),
                Packet::new(
                    // Fifth packet
                    Header::default()
                        .with_sequence_number(5004)
                        .with_timestamp(5),
                    bytes!(5),
                ),
                Packet::new(
                    // Sixth packet
                    Header::default()
                        .with_sequence_number(5005)
                        .with_timestamp(6),
                    bytes!(6),
                ),
            ],
            samples: vec![
                Sample {
                    // First sample
                    data: bytes!(1),
                    duration: Duration::from_secs(1),
                    packet_timestamp: 1,
                    ..Sample::new(now)
                },
                Sample {
                    // Second sample
                    data: bytes!(2),
                    duration: Duration::from_secs(1),
                    packet_timestamp: 2,
                    ..Sample::new(now)
                },
                Sample {
                    // Third sample
                    data: bytes!(3),
                    duration: Duration::from_secs(1),
                    packet_timestamp: 3,
                    ..Sample::new(now)
                },
                Sample {
                    // Fourth sample
                    data: bytes!(4),
                    duration: Duration::from_secs(1),
                    packet_timestamp: 4,
                    ..Sample::new(now)
                },
                Sample {
                    // Fifth sample
                    data: bytes!(5),
                    duration: Duration::from_secs(1),
                    packet_timestamp: 5,
                    ..Sample::new(now)
                },
            ],
            max_late: 50,
            max_late_timestamp: Duration::from_secs(0),
            ..Default::default()
        },
        SampleBuilderTest {
            #[rustfmt::skip]
            message: "Sample builder should skip timestamps too old".into(),
            packets: vec![
                Packet::new(
                    // First packet
                    Header::default()
                        .with_sequence_number(5000)
                        .with_timestamp(1),
                    bytes!(1),
                ),
                Packet::new(
                    // Second packet
                    Header::default()
                        .with_sequence_number(5001)
                        .with_timestamp(2),
                    bytes!(2),
                ),
                Packet::new(
                    // Third packet
                    Header::default()
                        .with_sequence_number(5002)
                        .with_timestamp(3),
                    bytes!(3),
                ),
                Packet::new(
                    // Fourth packet
                    Header::default()
                        .with_sequence_number(5013)
                        .with_timestamp(4000),
                    bytes!(4),
                ),
                Packet::new(
                    // Fifth packet
                    Header::default()
                        .with_sequence_number(5014)
                        .with_timestamp(4000),
                    bytes!(5),
                ),
                Packet::new(
                    // Sixth packet
                    Header::default()
                        .with_sequence_number(5015)
                        .with_timestamp(4002),
                    bytes!(6),
                ),
                Packet::new(
                    // Seventh packet
                    Header::default()
                        .with_sequence_number(5016)
                        .with_timestamp(7000),
                    bytes!(4),
                ),
                Packet::new(
                    // Eighth packet
                    Header::default()
                        .with_sequence_number(5017)
                        .with_timestamp(7001),
                    bytes!(5),
                ),
            ],
            samples: vec![Sample {
                // First sample
                data: bytes!(4, 5),
                duration: Duration::from_secs(2),
                packet_timestamp: 4000,
                prev_dropped_packets: 12,
                ..Sample::new(now)
            }],
            with_head_checker: true,
            head_bytes: vec![bytes!(4)],
            max_late: 50,
            max_late_timestamp: Duration::from_secs(2000),
            ..Default::default()
        },
        // This test is based on observed RTP packet streams from Chrome. libWebRTC inserts padding
        // packets to keep send rates steady, these are not important for sample building but we
        // should identify them as padding packets to differentiate them from lost packets.
        SampleBuilderTest {
            #[rustfmt::skip]
            message: "Sample builder should recognise padding packets".into(),
            packets: vec![
                Packet::new(
                    // First packet
                    Header::default()
                        .with_sequence_number(5000)
                        .with_timestamp(1),
                    bytes!(1),
                ),
                Packet::new(
                    // Second packet
                    Header::default()
                        .with_sequence_number(5001)
                        .with_timestamp(1),
                    bytes!(2),
                ),
                Packet::new(
                    // Third packet
                    Header::default()
                        .with_sequence_number(5002)
                        .with_timestamp(1)
                        .with_marker(true),
                    bytes!(3),
                ),
                Packet::new(
                    // Padding packet 1
                    Header::default()
                        .with_sequence_number(5003)
                        .with_timestamp(1),
                    Bytes::from_static(&[]),
                ),
                Packet::new(
                    // Padding packet 2
                    Header::default()
                        .with_sequence_number(5004)
                        .with_timestamp(1),
                    Bytes::from_static(&[]),
                ),
                Packet::new(
                    // Sixth packet
                    Header::default()
                        .with_sequence_number(5005)
                        .with_timestamp(2),
                    bytes!(1),
                ),
                Packet::new(
                    // Seventh packet
                    Header::default()
                        .with_sequence_number(5006)
                        .with_timestamp(2)
                        .with_marker(true),
                    bytes!(7),
                ),
                Packet::new(
                    // Seventh packet
                    Header::default()
                        .with_sequence_number(5007)
                        .with_timestamp(3),
                    bytes!(1),
                ),
            ],
            samples: vec![
                Sample {
                    // First sample
                    data: bytes!(1, 2, 3),
                    duration: Duration::from_secs(0),
                    packet_timestamp: 1,
                    prev_dropped_packets: 0,
                    ..Sample::new(now)
                },
                Sample {
                    // Second sample
                    data: bytes!(1, 7),
                    duration: Duration::from_secs(1),
                    packet_timestamp: 2,
                    prev_dropped_packets: 2,
                    prev_padding_packets: 2,
                    ..Sample::new(now)
                },
            ],
            with_head_checker: true,
            head_bytes: vec![bytes!(1)],
            max_late: 50,
            max_late_timestamp: Duration::from_secs(2000),
            extra_pop_attempts: 1,
            ..Default::default()
        },
        // This test is based on observed RTP packet streams when screen sharing in Chrome.
        SampleBuilderTest {
            #[rustfmt::skip]
            message: "Sample builder should recognise padding packets when combined with max_late_timestamp".into(),
            packets: vec![
                Packet::new(
                    // First packet
                    Header::default()
                        .with_sequence_number(5000)
                        .with_timestamp(1),
                    bytes!(1),
                ),
                Packet::new(
                    // Second packet
                    Header::default()
                        .with_sequence_number(5001)
                        .with_timestamp(1),
                    bytes!(2),
                ),
                Packet::new(
                    // Third packet
                    Header::default()
                        .with_sequence_number(5002)
                        .with_timestamp(1)
                        .with_marker(true),
                    bytes!(3),
                ),
                Packet::new(
                    // Padding packet 1
                    Header::default()
                        .with_sequence_number(5003)
                        .with_timestamp(1),
                    Bytes::from_static(&[]),
                ),
                Packet::new(
                    // Padding packet 2
                    Header::default()
                        .with_sequence_number(5004)
                        .with_timestamp(1),
                    Bytes::from_static(&[]),
                ),
                Packet::new(
                    // Sixth packet
                    Header::default()
                        .with_sequence_number(5005)
                        .with_timestamp(3),
                    bytes!(1),
                ),
                Packet::new(
                    // Seventh packet
                    Header::default()
                        .with_sequence_number(5006)
                        .with_timestamp(3)
                        .with_marker(true),
                    bytes!(7),
                ),
                Packet::new(
                    // Seventh packet
                    Header::default()
                        .with_sequence_number(5007)
                        .with_timestamp(4),
                    bytes!(1),
                ),
            ],
            samples: vec![
                Sample {
                    // First sample
                    data: bytes!(1, 2, 3),
                    duration: Duration::from_secs(0),
                    packet_timestamp: 1,
                    prev_dropped_packets: 0,
                    ..Sample::new(now)
                },
                Sample {
                    // Second sample
                    data: bytes!(1, 7),
                    duration: Duration::from_secs(1),
                    packet_timestamp: 3,
                    prev_dropped_packets: 2,
                    prev_padding_packets: 2,
                    ..Sample::new(now)
                },
            ],
            with_head_checker: true,
            head_bytes: vec![bytes!(1)],
            max_late: 50,
            max_late_timestamp: Duration::from_millis(1050),
            extra_pop_attempts: 1,
            ..Default::default()
        },
        // This test is based on observed RTP packet streams when screen sharing in Chrome.
        SampleBuilderTest {
            #[rustfmt::skip]
            message: "Sample builder should build a sample out of a packet that's both start and end".into(),
            packets: vec![
                Packet::new(
                    Header::default()
                        .with_sequence_number(5000)
                        .with_timestamp(1)
                        .with_marker(true),
                    bytes!(1),
                ),
                Packet::new(
                    Header::default()
                        .with_sequence_number(5001)
                        .with_timestamp(2),
                    bytes!(1),
                ),
            ],
            samples: vec![Sample {
                // First sample
                data: bytes!(1),
                duration: Duration::from_secs(1),
                packet_timestamp: 1,
                prev_dropped_packets: 0,
                ..Sample::new(now)
            }],
            with_head_checker: true,
            head_bytes: vec![bytes!(1)],
            max_late: 50,
            max_late_timestamp: Duration::from_millis(1050),
            ..Default::default()
        },
        // This test is based on observed RTP packet streams when screen sharing in Chrome. In
        // particular the scenario used involved no movement on screen which causes Chrome to
        // generate padding packets.
        SampleBuilderTest {
            #[rustfmt::skip]
            message: "Sample builder should build a sample out of a packet that's both start and end following a run of padding packets".into(),
            packets: vec![
                // First valid packet
                Packet::new(
                    Header::default()
                        .with_sequence_number(5000)
                        .with_timestamp(1),
                    bytes!(1),
                ),
                // Second valid packet
                Packet::new(
                    Header::default()
                        .with_sequence_number(5001)
                        .with_timestamp(1)
                        .with_marker(true),
                    bytes!(2),
                ),
                // Padding packet 1
                Packet::new(
                    Header::default()
                        .with_sequence_number(5002)
                        .with_timestamp(1),
                    Bytes::default(),
                ),
                // Padding packet 2
                Packet::new(
                    Header::default()
                        .with_sequence_number(5003)
                        .with_timestamp(1),
                    Bytes::default(),
                ),
                // Third valid packet
                Packet::new(
                    Header::default()
                        .with_sequence_number(5004)
                        .with_timestamp(2)
                        .with_marker(true),
                    bytes!(1),
                ),
                // Fourth valid packet, start of next sample
                Packet::new(
                    Header::default()
                        .with_sequence_number(5005)
                        .with_timestamp(3),
                    bytes!(1),
                ),
            ],
            samples: vec![
                Sample {
                    // First sample
                    data: bytes!(1, 2),
                    duration: Duration::from_secs(0),
                    packet_timestamp: 1,
                    prev_dropped_packets: 0,
                    ..Sample::new(now)
                },
                Sample {
                    // Second sample
                    data: bytes!(1),
                    duration: Duration::from_secs(1),
                    packet_timestamp: 2,
                    prev_dropped_packets: 2,
                    prev_padding_packets: 2,
                    ..Sample::new(now)
                },
            ],
            with_head_checker: true,
            head_bytes: vec![bytes!(1)],
            extra_pop_attempts: 1,
            max_late: 50,
            ..Default::default()
        },
    ];

    for t in test_data {
        let d = FakeDepacketizer {
            head_checker: t.with_head_checker,
            head_bytes: t.head_bytes,
        };

        let mut s = {
            let sample_builder = SampleBuilder::new(t.max_late, d, 1);
            if t.max_late_timestamp != Duration::from_secs(0) {
                sample_builder.with_max_time_delay(t.max_late_timestamp)
            } else {
                sample_builder
            }
        };

        let mut samples = Vec::<Sample>::new();
        for p in t.packets {
            s.push(now, p)
        }

        while let Some(sample) = s.pop(now) {
            samples.push(sample)
        }

        for _ in 0..t.extra_pop_attempts {
            // Pop some more
            while let Some(sample) = s.pop(now) {
                samples.push(sample)
            }
        }

        // Compare samples field-by-field, ignoring timestamp (which varies with wall clock time)
        assert_eq!(
            t.samples.len(),
            samples.len(),
            "{}: Sample count mismatch",
            t.message
        );

        for (i, (expected, actual)) in t.samples.iter().zip(samples.iter()).enumerate() {
            assert_eq!(
                expected.data, actual.data,
                "{}: Sample {} data mismatch",
                t.message, i
            );
            assert_eq!(
                expected.duration, actual.duration,
                "{}: Sample {} duration mismatch",
                t.message, i
            );
            assert_eq!(
                expected.packet_timestamp, actual.packet_timestamp,
                "{}: Sample {} packet_timestamp mismatch",
                t.message, i
            );
            assert_eq!(
                expected.prev_dropped_packets, actual.prev_dropped_packets,
                "{}: Sample {} prev_dropped_packets mismatch",
                t.message, i
            );
            assert_eq!(
                expected.prev_padding_packets, actual.prev_padding_packets,
                "{}: Sample {} prev_padding_packets mismatch",
                t.message, i
            );
            // Note: We skip comparing 'timestamp' field as it contains wall-clock time
            // which varies between test runs, causing flakiness
        }
    }
}

// SampleBuilder should respect maxLate if we popped successfully but then have a gap larger then maxLate
#[test]
fn test_sample_builder_max_late() {
    let now = Instant::now();
    let mut s = SampleBuilder::new(50, FakeDepacketizer::new(), 1);

    s.push(
        now,
        Packet::new(
            Header::default().with_sequence_number(0).with_timestamp(1),
            bytes!(0x01),
        ),
    );
    s.push(
        now,
        Packet::new(
            Header::default().with_sequence_number(1).with_timestamp(2),
            bytes!(0x01),
        ),
    );
    s.push(
        now,
        Packet::new(
            Header::default().with_sequence_number(2).with_timestamp(3),
            bytes!(0x01),
        ),
    );
    assert_eq!(
        s.pop(now),
        Some(Sample {
            data: bytes!(0x01),
            duration: Duration::from_secs(1),
            packet_timestamp: 1,
            ..Sample::new(now)
        }),
        "Failed to build samples before gap"
    );

    s.push(
        now,
        Packet::new(
            Header::default()
                .with_sequence_number(5000)
                .with_timestamp(500),
            bytes!(0x02),
        ),
    );
    s.push(
        now,
        Packet::new(
            Header::default()
                .with_sequence_number(5001)
                .with_timestamp(501),
            bytes!(0x02),
        ),
    );
    s.push(
        now,
        Packet::new(
            Header::default()
                .with_sequence_number(5002)
                .with_timestamp(502),
            bytes!(0x02),
        ),
    );

    assert_eq!(
        s.pop(now),
        Some(Sample {
            data: bytes!(0x01),
            duration: Duration::from_secs(1),
            packet_timestamp: 2,
            ..Sample::new(now)
        }),
        "Failed to build samples after large gap"
    );
    assert_eq!(None, s.pop(now), "Failed to build samples after large gap");

    s.push(
        now,
        Packet::new(
            Header::default()
                .with_sequence_number(6000)
                .with_timestamp(600),
            bytes!(0x03),
        ),
    );
    assert_eq!(
        s.pop(now),
        Some(Sample {
            data: bytes!(0x02),
            duration: Duration::from_secs(1),
            packet_timestamp: 500,
            prev_dropped_packets: 4998,
            ..Sample::new(now)
        }),
        "Failed to build samples after large gap"
    );
    assert_eq!(
        s.pop(now),
        Some(Sample {
            data: bytes!(0x02),
            duration: Duration::from_secs(1),
            packet_timestamp: 501,
            ..Sample::new(now)
        }),
        "Failed to build samples after large gap"
    );
}

#[test]
fn test_seqnum_distance() {
    struct TestData {
        x: u16,
        y: u16,
        d: u16,
    }
    let test_data = vec![
        TestData {
            x: 0x0001,
            y: 0x0003,
            d: 0x0002,
        },
        TestData {
            x: 0x0003,
            y: 0x0001,
            d: 0x0002,
        },
        TestData {
            x: 0xFFF3,
            y: 0xFFF1,
            d: 0x0002,
        },
        TestData {
            x: 0xFFF1,
            y: 0xFFF3,
            d: 0x0002,
        },
        TestData {
            x: 0xFFFF,
            y: 0x0001,
            d: 0x0002,
        },
        TestData {
            x: 0x0001,
            y: 0xFFFF,
            d: 0x0002,
        },
    ];

    for data in test_data {
        assert_eq!(
            seqnum_distance(data.x, data.y),
            data.d,
            "seqnum_distance({}, {}) returned {} which must be {}",
            data.x,
            data.y,
            seqnum_distance(data.x, data.y),
            data.d
        );
    }
}

#[test]
fn test_sample_builder_clean_reference() {
    let now = Instant::now();
    for seq_start in [0_u16, 0xfff8, 0xfffe] {
        let mut s = SampleBuilder::new(10, FakeDepacketizer::new(), 1);
        s.push(
            now,
            Packet::new(
                Header::default()
                    .with_sequence_number(seq_start)
                    .with_timestamp(0),
                bytes!(0x01),
            ),
        );
        s.push(
            now,
            Packet::new(
                Header::default()
                    .with_sequence_number(seq_start.wrapping_add(1))
                    .with_timestamp(0),
                bytes!(0x02),
            ),
        );
        s.push(
            now,
            Packet::new(
                Header::default()
                    .with_sequence_number(seq_start.wrapping_add(2))
                    .with_timestamp(0),
                bytes!(0x03),
            ),
        );
        let pkt4 = Packet::new(
            Header::default()
                .with_sequence_number(seq_start.wrapping_add(14))
                .with_timestamp(120),
            bytes!(0x04),
        );
        s.push(now, pkt4.clone());
        let pkt5 = Packet::new(
            Header::default()
                .with_sequence_number(seq_start.wrapping_add(12))
                .with_timestamp(120),
            bytes!(0x05),
        );
        s.push(now, pkt5.clone());

        for i in 0..3 {
            assert_eq!(
                s.buffer[seq_start.wrapping_add(i) as usize],
                None,
                "Old packet ({i}) is not unreferenced (seq_start: {seq_start}, max_late: 10, pushed: 12)"
            );
        }
        assert_eq!(s.buffer[seq_start.wrapping_add(14) as usize], Some(pkt4));
        assert_eq!(s.buffer[seq_start.wrapping_add(12) as usize], Some(pkt5));
    }
}

#[test]
fn test_sample_builder_push_max_zero() {
    let now = Instant::now();
    let pkt = Packet::new(
        Header::default()
            .with_sequence_number(0)
            .with_timestamp(0)
            .with_marker(true),
        bytes!(0x01),
    );
    let d = FakeDepacketizer {
        head_checker: true,
        head_bytes: vec![bytes!(0x01)],
    };
    let mut s = SampleBuilder::new(0, d, 1);
    s.push(now, pkt);
    assert!(s.pop(now).is_some(), "Should expect a popped sample.")
}

#[test]
fn test_pop_with_timestamp() {
    let now = Instant::now();
    let mut s = SampleBuilder::new(0, FakeDepacketizer::new(), 1);
    assert_eq!(s.pop_with_timestamp(now), None);
}

#[test]
fn test_too_old_timestamp_wrapping() {
    let now = Instant::now();
    // Create a SampleBuilder with 1ms max late duration (sample rate 48000 = 48 samples per 1ms)
    let mut s = SampleBuilder::new(10, FakeDepacketizer::new(), 48000)
        .with_max_time_delay(Duration::from_millis(1));

    // Push packet with very high timestamp that would wrap around
    s.push(
        now,
        Packet::new(
            Header::default()
                .with_sequence_number(1)
                .with_timestamp(u32::MAX - 10) // Very high timestamp
                .with_marker(false),
            bytes!(0x01),
        ),
    );

    // Push packet with wrapped timestamp, too_old will say true and we would get a sample with above packet
    s.push(
        now,
        Packet::new(
            Header::default()
                .with_sequence_number(2)
                .with_timestamp(38) // Very low timestamp but the ts diff will be > 48
                .with_marker(false),
            bytes!(0x02),
        ),
    );

    // This test would panic with "attempt to subtract with overflow" if wrapping_sub wasn't used
    // The difference between timestamps should wrap around properly
    assert!(
        s.prepared.count() > 0, // due to ts diff 49 > 48 it will say that an old sample is done
        "Expected packets to be considered too old event with timestamp wrapping"
    );
}

#[test]
fn test_too_old_ok_timestamp_wrapping() {
    let now = Instant::now();
    // Create a SampleBuilder with 1ms max late duration (sample rate 48000 = 48 samples per 1ms)
    let mut s = SampleBuilder::new(10, FakeDepacketizer::new(), 48000)
        .with_max_time_delay(Duration::from_millis(1));

    // Push packet with very high timestamp that would wrap around
    s.push(
        now,
        Packet::new(
            Header::default()
                .with_sequence_number(1)
                .with_timestamp(u32::MAX - 10) // Very high timestamp
                .with_marker(false),
            bytes!(0x01),
        ),
    );

    // Push packet with low timestamp
    s.push(
        now,
        Packet::new(
            Header::default()
                .with_sequence_number(2)
                .with_timestamp(10) // Very low timestamp
                .with_marker(false),
            bytes!(0x02),
        ),
    );

    // This test would panic with "attempt to subtract with overflow" if wrapping_sub wasn't used
    // The difference between timestamps should wrap around properly
    assert!(
        !s.too_old(&s.filled), // 21 < 48
        "Expected packets to not be considered too old even with timestamp wrapping"
    );
    assert!(s.prepared.empty());
}

#[test]
fn test_sample_builder_data() {
    let now = Instant::now();
    let mut s = SampleBuilder::new(10, FakeDepacketizer::new(), 1);
    let mut j: usize = 0;
    for i in 0..0x20000_usize {
        let p = Packet::new(
            Header::default()
                .with_sequence_number(i as u16)
                .with_timestamp((i + 42) as u32),
            Bytes::copy_from_slice(&[i as u8]),
        );
        s.push(now, p);
        while let Some((sample, ts)) = s.pop_with_timestamp(now) {
            assert_eq!(ts, (j + 42) as u32, "timestamp");
            assert_eq!(sample.data.len(), 1, "data length");
            assert_eq!(sample.data[0], j as u8, "timestamp");
            j += 1;
        }
    }
    // only the last packet should be dropped
    assert_eq!(j, 0x1FFFF);
}

/// A peer sending only packets that can never build a sample (here VP8 payloads that are not a
/// partition head) makes every one a drop. The u16 drop counter used to overflow and panic
/// after 65536 of them; it saturates instead.
#[test]
fn test_sample_builder_drop_counter_does_not_overflow() {
    let now = Instant::now();
    let mut s = SampleBuilder::new(10, rtp::codec::vp8::Vp8Packet::default(), 90000);
    for i in 0..70_000u32 {
        s.push(
            now,
            Packet::new(
                Header::default()
                    .with_marker(true)
                    .with_sequence_number(i as u16)
                    .with_timestamp(i),
                bytes!(0x00, 0x00, 0x00, 0x00, 0x00),
            ),
        );
        while s.pop(now).is_some() {}
    }
    assert_eq!(s.dropped_packets, u16::MAX);
}

/// The packet after sequence number 65535 has a lower number, and still tells how long the sample
/// before it is.
#[test]
fn test_duration_across_sequence_number_wrap() {
    let now = Instant::now();
    let mut builder = SampleBuilder::new(50, rtp::codec::opus::OpusPacket::default(), 48000);
    let mut durations = vec![];
    for i in 0..6u16 {
        builder.push(
            now,
            Packet::new(
                Header::default()
                    .with_marker(true)
                    .with_sequence_number(65533u16.wrapping_add(i))
                    .with_timestamp(960 * u32::from(i)),
                bytes!(1, 2),
            ),
        );
        while let Some(sample) = builder.pop(now) {
            durations.push(sample.duration);
        }
    }
    assert_eq!(durations, vec![Duration::from_millis(20); 5]);
}

/// The timestamp, the data and the packets dropped before it of each sample from packets with a
/// timestamp, a marker and a payload.
fn samples_of(
    mut builder: SampleBuilder<impl Depacketizer>,
    packets: &[(u32, bool, &'static [u8])],
) -> Vec<(u32, Bytes, u16)> {
    let now = Instant::now();
    let mut samples = vec![];
    for (i, (timestamp, marker, payload)) in packets.iter().enumerate() {
        let header = Header::default()
            .with_marker(*marker)
            .with_sequence_number(i as u16)
            .with_timestamp(*timestamp);
        builder.push(now, Packet::new(header, Bytes::from_static(payload)));
        while let Some(s) = builder.pop(now) {
            samples.push((s.packet_timestamp, s.data, s.prev_dropped_packets));
        }
    }
    samples
}

/// The second sample ends a fragmented unit that it didn't start. It must not get the start that
/// the first sample left behind.
#[test]
fn test_unfinished_fragment_stays_out_of_the_next_sample() {
    use rtp::codec::h264::H264Packet;
    const START: &[u8] = &[0x7c, 0x85, 0xaa];
    const END: &[u8] = &[0x7c, 0x45, 0xbb];
    const WHOLE: &[u8] = &[0x41, 1, 2];
    const UNKNOWN_TYPE: &[u8] = &[0x1e, 1, 2];
    let whole = bytes!(0, 0, 0, 1, 0x41, 1, 2);
    let builder = || SampleBuilder::new(50, H264Packet::default(), 90_000);

    let unfinished = [
        (0, true, START),
        (1, false, WHOLE),
        (1, true, END),
        (2, true, WHOLE),
    ];
    assert_eq!(
        samples_of(builder(), &unfinished),
        [(0, Bytes::new(), 0), (1, whole.clone(), 0)]
    );
    assert_eq!(
        samples_of(builder().with_complete_samples(), &unfinished),
        [(1, whole.clone(), 1), (2, whole.clone(), 0)]
    );

    let failed = [
        (0, false, START),
        (0, true, UNKNOWN_TYPE),
        (1, false, WHOLE),
        (1, true, END),
        (2, true, WHOLE),
    ];
    assert_eq!(samples_of(builder(), &failed), [(1, whole.clone(), 2)]);
    assert_eq!(
        samples_of(builder().with_complete_samples(), &failed),
        [(1, whole.clone(), 2), (2, whole, 0)]
    );
}

/// A late packet can complete several samples at once. One that is dropped does not hide the ones
/// behind it from a loop that ends at `None`.
#[test]
fn test_pop_goes_on_after_a_dropped_sample() {
    use rtp::codec::h264::H264Packet;
    const WHOLE: &[u8] = &[0x41, 1, 2];
    const START: &[u8] = &[0x7c, 0x85, 0xaa];
    const UNKNOWN_TYPE: &[u8] = &[0x1e, 1, 2];
    let now = Instant::now();

    for (complete, dropped, expected) in [
        (true, START, &[0, 2, 3][..]),
        (true, UNKNOWN_TYPE, &[0, 2, 3]),
        // Without a packet after it, the last one waits.
        (false, UNKNOWN_TYPE, &[0, 2]),
    ] {
        let mut builder = SampleBuilder::new(50, H264Packet::default(), 90_000);
        if complete {
            builder = builder.with_complete_samples();
        }
        let packets = [
            (0, true, WHOLE),
            (1, false, WHOLE),
            (1, true, dropped),
            (2, true, WHOLE),
            (3, true, WHOLE),
        ];
        let mut timestamps = vec![];
        for i in [0, 2, 3, 4, 1] {
            let (timestamp, marker, payload) = packets[i];
            let header = Header::default()
                .with_marker(marker)
                .with_sequence_number(i as u16)
                .with_timestamp(timestamp);
            builder.push(now, Packet::new(header, Bytes::from_static(payload)));
            while let Some(sample) = builder.pop(now) {
                timestamps.push(sample.packet_timestamp);
            }
        }
        assert_eq!(timestamps, expected, "{complete} {dropped:x?}");
    }
}

#[test]
fn test_complete_samples_have_no_unfinished_fragment() {
    use rtp::codec::{av1::Av1Depacketizer, h265::H265Packet};

    let h265 = SampleBuilder::new(50, H265Packet::default(), 90_000).with_complete_samples();
    assert_eq!(
        samples_of(
            h265,
            &[(0, true, &[0x62, 1, 0x93, 1]), (1, true, &[2, 1, 1])]
        ),
        [(1, bytes!(2, 1, 1), 1)]
    );

    let av1 = SampleBuilder::new(50, Av1Depacketizer::default(), 90_000).with_complete_samples();
    assert_eq!(
        samples_of(
            av1,
            &[(0, true, &[0x50, 0x30, 1]), (1, true, &[0x10, 0x30, 1])]
        ),
        [(1, bytes!(0x32, 1, 1), 1)]
    );

    // The unit that comes instead of the last fragment is whole, but the sample is not.
    let av1 = SampleBuilder::new(50, Av1Depacketizer::default(), 90_000).with_complete_samples();
    assert_eq!(
        samples_of(
            av1,
            &[
                (0, false, &[0x50, 0x30, 1]),
                (0, true, &[0x10, 0x30, 1]),
                (1, true, &[0x10, 0x30, 1])
            ]
        ),
        [(1, bytes!(0x32, 1, 1), 2)]
    );
}
