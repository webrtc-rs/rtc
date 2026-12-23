//! Payload formats that carry several frames in one RTP packet, from the packetizer to the
//! sample builder. The format here follows the rules of RFC 3640 §3.1 and §3.2.3.1: a packet has
//! whole frames or one fragment, its timestamp is that of the first frame, and the marker is on
//! packets with whole frames and on last fragments.

use bytes::{Buf, BufMut, Bytes, BytesMut};
use rtc_media::io::sample_builder::SampleBuilder;
use rtp::Packet;
use rtp::codec::opus::{OpusPacket, OpusPayloader};
use rtp::packetizer::{Depacketizer, Frame, Packetizer, Payloader, new_packetizer};
use rtp::sequence::new_fixed_sequencer;
use shared::error::{Error, Result};
use std::time::{Duration, Instant};

const RATE: u32 = 48000;
/// What the format takes every frame but the last of a packet to last.
const SAMPLES: u32 = 1024;
const MTU: usize = 100;

/// The number of frames, the size of each whole frame, then the data.
#[derive(Debug, Clone, Copy)]
struct Bundle;

fn bundle(sizes: &[usize], data: &[&[u8]]) -> Bytes {
    let mut b = BytesMut::new();
    b.put_u8(sizes.len() as u8);
    sizes.iter().for_each(|size| b.put_u16(*size as u16));
    data.iter().for_each(|data| b.put_slice(data));
    b.freeze()
}

impl Payloader for Bundle {
    fn payload(&mut self, mtu: usize, b: &Bytes) -> Result<Vec<Bytes>> {
        Ok(self.payload_frames(mtu, &[Frame::new(b.clone(), 0)])?.1)
    }

    fn payload_frames(&mut self, mtu: usize, frames: &[Frame]) -> Result<(usize, Vec<Bytes>)> {
        let mut size = 1;
        let mut taken: Vec<&[u8]> = vec![];
        for frame in frames {
            size += 2 + frame.data.len();
            if size > mtu {
                break;
            }
            taken.push(&frame.data);
            if frame.samples != SAMPLES {
                break;
            }
        }
        if !taken.is_empty() {
            let sizes: Vec<usize> = taken.iter().map(|data| data.len()).collect();
            return Ok((taken.len(), vec![bundle(&sizes, &taken)]));
        }
        let data = &frames[0].data;
        let fragments = data.chunks(mtu - 3);
        Ok((1, fragments.map(|f| bundle(&[data.len()], &[f])).collect()))
    }

    fn clone_to(&self) -> Box<dyn Payloader> {
        Box::new(*self)
    }
}

impl Depacketizer for Bundle {
    fn depacketize(&mut self, _: &Bytes) -> Result<Bytes> {
        unreachable!("the sample builder asks for all frames")
    }

    fn depacketize_frames(&mut self, b: &Bytes) -> Result<Vec<Frame>> {
        let mut b = b.clone();
        let sizes: Vec<usize> = (0..b.get_u8()).map(|_| b.get_u16() as usize).collect();
        let frames = sizes.iter().map(|size| {
            let data = b.split_to(b.len().min(*size));
            Frame::new(data, SAMPLES)
        });
        Ok(frames.collect())
    }

    fn is_partition_head(&self, _: &Bytes) -> bool {
        true
    }

    fn is_partition_tail(&self, marker: bool, _: &Bytes) -> bool {
        marker
    }
}

fn frame(byte: u8, len: usize, samples: u32) -> Frame {
    Frame::new(Bytes::from(vec![byte; len]), samples)
}

fn packetizer(payloader: impl Payloader + 'static) -> impl Packetizer {
    let sequencer = Box::new(new_fixed_sequencer(65534));
    let payloader = Box::new(payloader);
    new_packetizer(Instant::now(), MTU + 12, 96, 1, payloader, sequencer, RATE)
}

/// The timestamp from the first packet on, the marker and the number of frames of each packet.
fn layout(packets: &[Packet]) -> Vec<(u32, bool, u8)> {
    let start = packets[0].header.timestamp;
    let row = |p: &Packet| {
        let timestamp = p.header.timestamp.wrapping_sub(start);
        (timestamp, p.header.marker, p.payload[0])
    };
    packets.iter().map(row).collect()
}

/// The data, timestamp and duration in RTP units of every sample.
fn samples(packets: &[Packet]) -> Vec<(Bytes, u32, u32)> {
    let now = Instant::now();
    let start = packets[0].header.timestamp;
    let mut builder = SampleBuilder::new(50, Bundle, RATE);
    let mut samples = vec![];
    for packet in packets {
        builder.push(now, packet.clone());
        while let Some(s) = builder.pop(now) {
            let units = (s.duration.as_secs_f64() * f64::from(RATE)).round() as u32;
            samples.push((s.data, s.packet_timestamp.wrapping_sub(start), units));
        }
    }
    samples
}

fn expected(frames: &[Frame]) -> Vec<(Bytes, u32, u32)> {
    let mut timestamp = 0;
    let row = |f: &Frame| {
        let row = (f.data.clone(), timestamp, f.samples);
        timestamp += f.samples;
        row
    };
    frames.iter().map(row).collect()
}

#[test]
fn whole_frames_share_packets() -> Result<()> {
    let frames: Vec<Frame> = (0..8).map(|i| frame(i, 30, SAMPLES)).collect();
    let packets = packetizer(Bundle).packetize_frames(Instant::now(), &frames)?;
    let start = |n| n * SAMPLES;
    let want = [(0, true, 3), (start(3), true, 3), (start(6), true, 2)];
    assert_eq!(layout(&packets), want);
    assert!(packets.iter().all(|p| p.payload.len() <= MTU));
    let numbers: Vec<u16> = packets.iter().map(|p| p.header.sequence_number).collect();
    assert_eq!(numbers, [65534, 65535, 0]);

    // The samples of the last packet need a packet after it.
    assert_eq!(samples(&packets), expected(&frames)[..6]);
    Ok(())
}

#[test]
fn a_large_frame_is_fragmented_between_whole_ones() -> Result<()> {
    let sizes = [30, 30, 250, 30, 30];
    let frames = sizes.map(|size| frame(size as u8, size, SAMPLES));
    let packets = packetizer(Bundle).packetize_frames(Instant::now(), &frames)?;
    let want = [
        (0, true, 2),
        (2 * SAMPLES, false, 1),
        (2 * SAMPLES, false, 1),
        (2 * SAMPLES, true, 1),
        (3 * SAMPLES, true, 2),
    ];
    assert_eq!(layout(&packets), want);
    assert_eq!(samples(&packets), expected(&frames)[..3]);
    Ok(())
}

/// The payloader sees how long each frame lasts, and ends a packet where the format can't tell.
#[test]
fn a_frame_of_another_duration_ends_a_packet() -> Result<()> {
    let durations = [SAMPLES, 480, SAMPLES, SAMPLES];
    let frames = durations.map(|samples| frame(1, 10, samples));
    let mut packetizer = packetizer(Bundle);
    let mut packets = packetizer.packetize_frames(Instant::now(), &frames)?;
    // The timestamp has moved past all the frames.
    packets.extend(packetizer.packetize(Instant::now(), &frames[0].data, SAMPLES)?);
    let want = [
        (0, true, 2),
        (SAMPLES + 480, true, 2),
        (3 * SAMPLES + 480, true, 1),
    ];
    assert_eq!(layout(&packets), want);
    assert_eq!(samples(&packets), expected(&frames));
    Ok(())
}

/// Has a frame for every two bytes: its data, and how many times 480 units it lasts.
#[derive(Debug)]
struct Script;

impl Depacketizer for Script {
    fn depacketize(&mut self, _: &Bytes) -> Result<Bytes> {
        unreachable!("the sample builder asks for all frames")
    }

    fn depacketize_frames(&mut self, b: &Bytes) -> Result<Vec<Frame>> {
        let frame = |i| Frame::new(b.slice(i..i + 1), u32::from(b[i + 1]) * 480);
        Ok((0..b.len()).step_by(2).map(frame).collect())
    }

    fn is_partition_head(&self, _: &Bytes) -> bool {
        true
    }

    fn is_partition_tail(&self, marker: bool, _: &Bytes) -> bool {
        marker
    }
}

/// A builder with one packet for each timestamp, marker and payload.
fn scripted(packets: &[(u32, bool, &'static [u8])]) -> SampleBuilder<Script> {
    let mut builder = SampleBuilder::new(50, Script, RATE);
    for (i, (timestamp, marker, payload)) in packets.iter().enumerate() {
        let mut packet = Packet::default();
        packet.header.sequence_number = i as u16;
        packet.header.timestamp = *timestamp;
        packet.header.marker = *marker;
        packet.payload = Bytes::from_static(payload);
        builder.push(Instant::now(), packet);
    }
    builder
}

/// `None` means that there is nothing more to get from the packets so far.
#[test]
fn a_packet_without_frames_does_not_end_the_samples() {
    let packets: [(u32, bool, &[u8]); 4] = [
        (0, true, &[1, 1]),
        (480, true, &[]),
        (960, true, &[2, 1]),
        (1440, true, &[3, 1]),
    ];
    let mut builder = scripted(&packets);
    let mut samples = vec![];
    while let Some(sample) = builder.pop(Instant::now()) {
        samples.push((sample.data[0], sample.prev_dropped_packets));
    }
    assert_eq!(samples, [(1, 0), (2, 1)]);
}

/// The samples of a packet are made when the ones before them are gone, not earlier.
#[test]
fn samples_are_made_when_needed() {
    let packets: [(u32, bool, &[u8]); 3] = [
        (0, true, &[1, 1, 2, 1, 3, 1]),
        (1440, true, &[4, 1, 5, 1]),
        (2400, true, &[6, 1]),
    ];
    let mut builder = scripted(&packets);
    let start = Instant::now();
    let samples: Vec<(u8, u64)> = (0..5)
        .map(|i| builder.pop(start + Duration::from_secs(i)).unwrap())
        .map(|sample| (sample.data[0], (sample.timestamp - start).as_secs()))
        .collect();
    assert_eq!(samples, [(1, 0), (2, 0), (3, 0), (4, 3), (5, 3)]);
}

/// Only the first fragment of the first frame tells how long the frame is.
#[test]
fn any_fragment_can_tell_the_duration() {
    let packets: [(u32, bool, &[u8]); 3] = [
        (0, false, &[1, 2]),
        (0, true, &[2, 0, 3, 1]),
        (1440, true, &[4, 1]),
    ];
    let mut builder = scripted(&packets);
    let mut samples = vec![];
    while let Some(sample) = builder.pop(Instant::now()) {
        samples.push((sample.data, sample.packet_timestamp, sample.duration));
    }
    let ms = Duration::from_millis;
    let want = [
        (Bytes::from_static(&[1, 2]), 0, ms(20)),
        (Bytes::from_static(&[3]), 960, ms(10)),
    ];
    assert_eq!(samples, want);
}

/// Every sample has the metadata of the packet it starts in, and a complete one doesn't wait for
/// the next packet.
#[test]
fn each_frame_has_the_metadata_of_its_packet() {
    let now = Instant::now();
    let mut heads = 0;
    let handler = |_: &Script, packet: &Packet| {
        heads += 1;
        (heads, packet.header.sequence_number)
    };
    let mut builder = SampleBuilder::new_with_packet_head_handler(50, Script, RATE, handler)
        .with_complete_samples();
    let packets: [(u16, u32, bool, bool, &[u8]); 5] = [
        (0, 0, true, false, &[1, 1, 2, 2]),
        (1, 1440, false, false, &[3, 1]),
        (2, 1440, false, true, &[]),
        (3, 1440, true, false, &[4, 0, 5, 1]),
        (4, 2400, true, false, &[6, 0]),
    ];
    let mut samples = vec![];
    for (sequence_number, timestamp, marker, padding, payload) in packets {
        let mut packet = Packet::default();
        packet.header.sequence_number = sequence_number;
        packet.header.timestamp = timestamp;
        packet.header.marker = marker;
        packet.header.padding = padding;
        packet.payload = Bytes::from_static(payload);
        builder.push(now, packet);
        while let Some((sample, metadata)) = builder.pop_with_metadata(now) {
            let units = (sample.duration.as_secs_f64() * f64::from(RATE)).round() as u32;
            let row = (sample.packet_timestamp, units, metadata.unwrap());
            samples.push((sample.data.to_vec(), row));
        }
    }
    let want = [
        (vec![1], (0, 480, (1, 0))),
        (vec![2], (480, 960, (2, 0))),
        (vec![3, 4], (1440, 480, (3, 1))),
        (vec![5], (1920, 480, (4, 3))),
        (vec![6], (2400, 0, (5, 4))),
    ];
    assert_eq!(samples, want);
}

/// Dropped packets count for the first sample after them only.
#[test]
fn dropped_packets_count_once() -> Result<()> {
    let frames: Vec<Frame> = (0..15).map(|i| frame(i, 30, SAMPLES)).collect();
    let mut packets = packetizer(Bundle).packetize_frames(Instant::now(), &frames)?;
    packets.remove(1);

    let now = Instant::now();
    let mut builder =
        SampleBuilder::new(1, Bundle, RATE).with_max_time_delay(Duration::from_millis(1));
    let mut samples = vec![];
    for packet in packets {
        builder.push(now, packet);
        while let Some(sample) = builder.pop(now) {
            samples.push((sample.data[0], sample.prev_dropped_packets));
        }
    }
    let want = [(0, 0), (1, 0), (2, 0), (6, 1), (7, 0), (8, 0)];
    assert_eq!(samples[..6], want);
    Ok(())
}

/// A codec with one frame per packet gives the same packets either way.
#[test]
fn other_codecs_get_a_packet_per_frame() -> Result<()> {
    let now = Instant::now();
    let frames = [frame(1, 30, 960), frame(2, 40, 480), frame(3, 20, 960)];
    let mut one_by_one = packetizer(OpusPayloader::default());
    let mut together = one_by_one.clone_to();
    let mut single = vec![];
    for frame in &frames {
        single.extend(one_by_one.packetize(now, &frame.data, frame.samples)?);
    }
    let packets = together.packetize_frames(now, &frames)?;
    assert_eq!(packets.len(), 3);
    for (a, b) in packets.iter().zip(&single) {
        // The clone shares the sequencer, so the sequence numbers go on.
        assert_eq!(a.header.timestamp, b.header.timestamp);
        assert_eq!(a.header.marker, b.header.marker);
        assert_eq!(a.payload, b.payload);
    }
    assert!(together.packetize_frames(now, &[])?.is_empty());

    let frames = OpusPacket::default().depacketize_frames(&packets[0].payload)?;
    let rows: Vec<(Bytes, u32)> = frames.into_iter().map(|f| (f.data, f.samples)).collect();
    assert_eq!(rows, [(Bytes::from(vec![1; 30]), 0)]);
    Ok(())
}

/// Fails, says that it took no frames or too many, or gives several payloads for several frames,
/// depending on the first byte.
#[derive(Debug, Clone, Copy)]
struct Broken;

impl Payloader for Broken {
    fn payload(&mut self, _: usize, _: &Bytes) -> Result<Vec<Bytes>> {
        unreachable!("the packetizer passes all frames")
    }

    fn payload_frames(&mut self, _: usize, frames: &[Frame]) -> Result<(usize, Vec<Bytes>)> {
        match frames[0].data[0] {
            0 => Ok((0, vec![])),
            7 => Ok((2, vec![frames[0].data.clone(), frames[1].data.clone()])),
            8 => Ok((frames.len() + 1, vec![])),
            9 => Err(Error::ErrShortPacket),
            _ => Ok((1, vec![frames[0].data.clone()])),
        }
    }

    fn clone_to(&self) -> Box<dyn Payloader> {
        Box::new(*self)
    }
}

/// A failure uses no sequence number and leaves the timestamp.
#[test]
fn a_failed_payloader_leaves_no_gap() -> Result<()> {
    let now = Instant::now();
    let mut packetizer = packetizer(Broken);
    let good = frame(1, 1, SAMPLES);
    let before = packetizer.packetize_frames(now, std::slice::from_ref(&good))?;
    for byte in [0, 7, 8, 9] {
        let frames = [good.clone(), frame(byte, 1, SAMPLES), good.clone()];
        assert!(packetizer.packetize_frames(now, &frames).is_err());
    }
    let after = packetizer.packetize_frames(now, &[good])?;
    let (before, after) = (&before[0].header, &after[0].header);
    assert_eq!(
        (before.sequence_number, after.sequence_number),
        (65534, 65535)
    );
    assert_eq!(after.timestamp.wrapping_sub(before.timestamp), SAMPLES);
    Ok(())
}
