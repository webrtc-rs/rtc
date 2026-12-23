//! Send-side FlexFEC draft-03: which streams get protected, and what reaches the network.
//!
//! A marker on the wire side of the encoder records everything that passes. That placement is the
//! point: repair packets must rejoin the belt, because a repair packet is a real outgoing RTP
//! packet that still needs the interceptors between the encoder and the wire — a transport-wide
//! sequence number, and a place in the send history congestion control reads. A repair packet
//! returned from a local queue would skip all of that.

use rtc_interceptor::{
    Attribute, AttributedPacket, FecProtection, FlexFec03SendBuilder, Interceptor, Packet,
    PacketLoss, Registry, Slot, StreamInfo, TaggedInterceptorEvent, TaggedPacket,
};
use sansio::Protocol;
use shared::TransportContext;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Instant;

const MEDIA_SSRC: u32 = 1000;
const REPAIR_SSRC: u32 = 2000;
const MEDIA_PT: u8 = 96;
const REPAIR_PT: u8 = 98;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Sent {
    ssrc: u32,
    payload_type: u8,
    sequence_number: u16,
}

struct Marker {
    sent: Arc<Mutex<Vec<Sent>>>,
    read_queue: VecDeque<TaggedPacket>,
    write_queue: VecDeque<TaggedPacket>,
}

impl Protocol<TaggedPacket, TaggedPacket, TaggedInterceptorEvent> for Marker {
    type Rout = TaggedPacket;
    type Wout = TaggedPacket;
    type Eout = TaggedInterceptorEvent;
    type Error = shared::error::Error;
    type Time = Instant;

    fn handle_read(&mut self, msg: TaggedPacket) -> Result<(), Self::Error> {
        self.read_queue.push_back(msg);
        Ok(())
    }

    fn poll_read(&mut self) -> Option<Self::Rout> {
        self.read_queue.pop_front()
    }

    fn handle_write(&mut self, msg: TaggedPacket) -> Result<(), Self::Error> {
        if let Packet::Rtp(rtp) = &msg.message.packet {
            self.sent.lock().unwrap().push(Sent {
                ssrc: rtp.header.ssrc,
                payload_type: rtp.header.payload_type,
                sequence_number: rtp.header.sequence_number,
            });
        }
        self.write_queue.push_back(msg);
        Ok(())
    }

    fn poll_write(&mut self) -> Option<Self::Wout> {
        self.write_queue.pop_front()
    }
}

impl Interceptor for Marker {
    fn bind_local_stream(&mut self, _info: &StreamInfo) {}
    fn unbind_local_stream(&mut self, _info: &StreamInfo) {}
    fn bind_remote_stream(&mut self, _info: &StreamInfo) {}
    fn unbind_remote_stream(&mut self, _info: &StreamInfo) {}
}

struct Harness {
    chain: Box<dyn Interceptor>,
    sent: Arc<Mutex<Vec<Sent>>>,
    epoch: Instant,
}

impl Harness {
    fn new(num_media_packets: u32, num_fec_packets: u32) -> Self {
        Self::with(
            FlexFec03SendBuilder::new()
                .with_num_media_packets(num_media_packets)
                .with_num_fec_packets(num_fec_packets),
        )
    }

    fn with(builder: FlexFec03SendBuilder) -> Self {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let marker_sent = Arc::clone(&sent);

        let chain = Registry::new()
            .with(
                // Wire-ward of the FEC encoder, so it sees the repair packets it emits.
                Slot::FecEncoder.wire_side(1),
                Marker {
                    sent: marker_sent,
                    read_queue: VecDeque::new(),
                    write_queue: VecDeque::new(),
                },
            )
            .with(Slot::FecEncoder, builder.build())
            .build()
            .unwrap();

        Self {
            chain: Box::new(chain),
            sent,
            epoch: Instant::now(),
        }
    }

    fn bind_protected(&mut self) {
        self.bind_protected_as(REPAIR_PT);
    }

    fn bind_protected_as(&mut self, payload_type_fec: u8) {
        self.chain.bind_local_stream(
            &StreamInfo::default()
                .with_ssrc(MEDIA_SSRC)
                .with_ssrc_fec(REPAIR_SSRC)
                .with_payload_type(MEDIA_PT)
                .with_payload_type_fec(payload_type_fec)
                .with_clock_rate(90_000),
        );
    }

    fn send(&mut self, sequence_number: u16) {
        self.send_on(MEDIA_SSRC, sequence_number);
    }

    fn send_on(&mut self, ssrc: u32, sequence_number: u16) {
        self.chain
            .handle_write(TaggedPacket::new(
                self.epoch,
                TransportContext::default(),
                AttributedPacket::new(Packet::Rtp(rtp::Packet::new(
                    rtp::header::Header::default()
                        .with_version(2)
                        .with_payload_type(MEDIA_PT)
                        .with_sequence_number(sequence_number)
                        .with_ssrc(ssrc),
                    vec![1, 2, 3, 4].into(),
                ))),
            ))
            .expect("handle_write");
    }

    fn sent(&self) -> Vec<Sent> {
        self.sent.lock().unwrap().clone()
    }

    fn repair_packets(&self) -> Vec<Sent> {
        self.sent()
            .into_iter()
            .filter(|packet| packet.ssrc == REPAIR_SSRC)
            .collect()
    }

    fn media_packets(&self) -> Vec<Sent> {
        self.sent()
            .into_iter()
            .filter(|packet| packet.ssrc == MEDIA_SSRC)
            .collect()
    }
}

// ---------------------------------------------------------------------------------------
// Binding
// ---------------------------------------------------------------------------------------

/// The gate FEC-PRE-01 exists to open: without both halves of the repair association, there is no
/// SSRC to send repair packets on and no payload type to mark them with.
#[test]
fn a_stream_without_a_repair_association_is_not_protected() {
    for info in [
        // Neither half.
        StreamInfo::default().with_ssrc(MEDIA_SSRC),
        // SSRC but no payload type.
        StreamInfo::default()
            .with_ssrc(MEDIA_SSRC)
            .with_ssrc_fec(REPAIR_SSRC),
        // Payload type but no SSRC.
        StreamInfo::default()
            .with_ssrc(MEDIA_SSRC)
            .with_payload_type_fec(REPAIR_PT),
    ] {
        let mut harness = Harness::new(2, 1);
        harness.chain.bind_local_stream(&info);

        harness.send(1);
        harness.send(2);

        assert!(
            harness.repair_packets().is_empty(),
            "no repair packets for {info:?}"
        );
        assert_eq!(2, harness.media_packets().len(), "media still goes out");
    }
}

#[test]
fn a_stream_with_both_halves_is_protected() {
    let mut harness = Harness::new(2, 1);
    harness.bind_protected();

    harness.send(1);
    harness.send(2);

    assert_eq!(1, harness.repair_packets().len());
}

#[test]
fn unbinding_stops_protection() {
    let mut harness = Harness::new(2, 1);
    harness.bind_protected();

    harness.send(1);
    harness.send(2);
    assert_eq!(1, harness.repair_packets().len());

    harness
        .chain
        .unbind_local_stream(&StreamInfo::default().with_ssrc(MEDIA_SSRC));

    harness.send(3);
    harness.send(4);
    assert_eq!(
        1,
        harness.repair_packets().len(),
        "no further repair packets after unbind"
    );
    assert_eq!(4, harness.media_packets().len(), "media is unaffected");
}

/// Only the stream that negotiated FEC is protected; another stream sharing the chain is not.
#[test]
fn an_unprotected_stream_passes_through_untouched() {
    let mut harness = Harness::new(2, 1);
    harness.bind_protected();

    harness.send_on(9999, 1);
    harness.send_on(9999, 2);

    assert!(harness.repair_packets().is_empty());
    assert_eq!(
        2,
        harness.sent().len(),
        "both packets went out as they were"
    );
}

// ---------------------------------------------------------------------------------------
// Block shape
// ---------------------------------------------------------------------------------------

/// Repair packets are produced once a block is full, not per packet — that is what makes the
/// overhead a fraction of the media rather than a multiple of it.
#[test]
fn repair_packets_appear_only_when_a_block_completes() {
    let mut harness = Harness::new(5, 2);
    harness.bind_protected();

    for sequence_number in 1..=4 {
        harness.send(sequence_number);
        assert!(
            harness.repair_packets().is_empty(),
            "block of 5 is not full after {sequence_number}"
        );
    }

    harness.send(5);
    assert_eq!(2, harness.repair_packets().len(), "the block completed");
}

#[test]
fn each_block_produces_its_own_repair_packets() {
    let mut harness = Harness::new(3, 1);
    harness.bind_protected();

    for sequence_number in 1..=9 {
        harness.send(sequence_number);
    }

    assert_eq!(3, harness.repair_packets().len(), "three full blocks");
    assert_eq!(9, harness.media_packets().len());
}

#[test]
fn the_repair_stream_has_its_own_identity_and_sequence_numbers() {
    let mut harness = Harness::new(2, 1);
    harness.bind_protected();

    for sequence_number in 1..=6 {
        harness.send(sequence_number);
    }

    let repair = harness.repair_packets();
    assert_eq!(3, repair.len());
    for packet in &repair {
        assert_eq!(REPAIR_SSRC, packet.ssrc);
        assert_eq!(REPAIR_PT, packet.payload_type);
    }
    assert_eq!(
        vec![0, 1, 2],
        repair
            .iter()
            .map(|packet| packet.sequence_number)
            .collect::<Vec<_>>(),
        "the repair stream numbers its own packets consecutively"
    );
}

/// Bound again with another payload type, the repair stream's sequence numbers go on.
#[test]
fn the_repair_stream_goes_on_with_another_payload_type() {
    let mut harness = Harness::new(2, 1);
    harness.bind_protected();
    harness.send(1);
    harness.send(2);
    harness.bind_protected_as(REPAIR_PT + 1);
    harness.send(3);
    harness.send(4);

    let sent = harness.sent.lock().unwrap().clone();
    let repair: Vec<_> = sent
        .iter()
        .filter(|packet| packet.ssrc == REPAIR_SSRC)
        .map(|packet| (packet.payload_type, packet.sequence_number))
        .collect();
    assert_eq!(repair, [(REPAIR_PT, 0), (REPAIR_PT + 1, 1)]);
}

/// They also do if FEC was given up in between.
#[test]
fn the_repair_stream_goes_on_after_a_time_without_fec() {
    let mut harness = Harness::new(2, 1);
    harness.bind_protected();
    harness.send(1);
    harness.send(2);
    harness.chain.bind_local_stream(
        &StreamInfo::default()
            .with_ssrc(MEDIA_SSRC)
            .with_payload_type(MEDIA_PT)
            .with_clock_rate(90_000),
    );
    harness.send(3);
    harness.send(4);
    assert_eq!(harness.repair_packets().len(), 1);
    harness.bind_protected();
    harness.send(5);
    harness.send(6);

    let repair = harness.repair_packets();
    let sequence_numbers: Vec<_> = repair.iter().map(|p| p.sequence_number).collect();
    assert_eq!(sequence_numbers, [0, 1]);
}

/// The media packet goes out before the repair packets that protect it — a receiver cannot use a
/// repair packet for media it has not been offered yet.
#[test]
fn media_precedes_the_repair_packets_that_protect_it() {
    let mut harness = Harness::new(2, 1);
    harness.bind_protected();

    harness.send(1);
    harness.send(2);

    let sent = harness.sent();
    assert_eq!(
        vec![MEDIA_SSRC, MEDIA_SSRC, REPAIR_SSRC],
        sent.iter().map(|packet| packet.ssrc).collect::<Vec<_>>()
    );
}

// ---------------------------------------------------------------------------------------
// Blocks the encoder cannot describe
// ---------------------------------------------------------------------------------------

/// A packet mask describes positions relative to one base sequence number, so a block with a gap
/// would protect the wrong packets. The block is dropped and the next one starts clean, rather
/// than the gap being retried as more packets arrive.
#[test]
fn a_block_with_a_gap_produces_no_repair_packets_and_does_not_stall() {
    let mut harness = Harness::new(3, 1);
    harness.bind_protected();

    harness.send(1);
    harness.send(2);
    harness.send(10); // gap

    assert!(
        harness.repair_packets().is_empty(),
        "the encoder refused a block it cannot describe"
    );
    assert_eq!(3, harness.media_packets().len(), "media still went out");

    // The next full block is clean and must be protected normally.
    harness.send(11);
    harness.send(12);
    harness.send(13);

    assert_eq!(
        1,
        harness.repair_packets().len(),
        "the buffer was cleared, so the next block works"
    );
}

/// The repair packets rejoin the belt, so an interceptor on the wire side sees them exactly as it
/// sees media. If they were sent past the chain instead, they would reach the network
/// without a transport-wide sequence number or an entry in the send history.
#[test]
fn repair_packets_traverse_the_layers_below() {
    let mut harness = Harness::new(2, 2);
    harness.bind_protected();

    harness.send(1);
    harness.send(2);

    assert_eq!(
        2,
        harness.repair_packets().len(),
        "both repair packets reached the layer below the FEC interceptor"
    );
}

#[test]
fn asking_for_no_repair_packets_produces_none() {
    let mut harness = Harness::new(2, 0);
    harness.bind_protected();

    harness.send(1);
    harness.send(2);

    assert!(harness.repair_packets().is_empty());
    assert_eq!(2, harness.media_packets().len());
}

/// RTCP is not media and carries no sequence number to protect; it passes through.
#[test]
fn rtcp_is_not_protected() {
    let mut harness = Harness::new(2, 1);
    harness.bind_protected();

    harness
        .chain
        .handle_write(TaggedPacket::new(
            harness.epoch,
            TransportContext::default(),
            AttributedPacket::new(Packet::Rtcp(vec![])),
        ))
        .expect("handle_write");

    assert!(harness.repair_packets().is_empty());
}

// ---------------------------------------------------------------------------------------
// Protection that changes (webrtc-rs/rtc#442)
// ---------------------------------------------------------------------------------------

impl Harness {
    /// An attribute arrives with feedback.
    fn tell(&mut self, attribute: Attribute) {
        self.chain
            .handle_read(TaggedPacket::new(
                self.epoch,
                TransportContext::default(),
                AttributedPacket::new(Packet::Rtcp(vec![])).with(attribute),
            ))
            .expect("handle_read");
        while self.chain.poll_read().is_some() {}
    }

    /// Send `count` media packets, and return how many repair packets there were.
    fn repair_packets_for(&mut self, count: u16) -> usize {
        let before = self.repair_packets().len();
        let next = self.media_packets().len() as u16;
        for sequence_number in next..next + count {
            self.send(sequence_number);
        }
        self.repair_packets().len() - before
    }
}

fn protection(num_media_packets: u32, num_fec_packets: u32) -> Attribute {
    Attribute::FecProtection(FecProtection::new(num_media_packets, num_fec_packets))
}

/// The number of repair packets follows the loss, up to the configured one, and does not flap
/// around a threshold.
#[test]
fn protection_follows_the_loss() {
    let mut harness = Harness::with(
        FlexFec03SendBuilder::new()
            .with_num_media_packets(10)
            .with_num_fec_packets(4)
            .with_loss_adaptation(),
    );
    harness.bind_protected();
    assert_eq!(4, harness.repair_packets_for(10), "not known yet");
    for (fraction, expected) in [
        (0.0, 0),
        (0.009, 0),
        (0.01, 1),
        (0.05, 1),
        (0.051, 2),
        (0.1, 2),
        (0.15, 3),
        (0.5, 4),
        (1.0, 4),
        (0.006, 1),
        (0.004, 0),
        (0.006, 0),
    ] {
        harness.tell(Attribute::PacketLoss(PacketLoss::new(fraction)));
        assert_eq!(expected, harness.repair_packets_for(10), "loss {fraction}");
    }

    // The maximum can be changed, too.
    harness.tell(Attribute::PacketLoss(PacketLoss::new(0.5)));
    harness.tell(protection(10, 1));
    assert_eq!(1, harness.repair_packets_for(10));
}

/// Without adaptation, the loss changes nothing.
#[test]
fn fixed_protection_ignores_the_loss() {
    let mut harness = Harness::new(5, 2);
    harness.bind_protected();
    for fraction in [0.0, 0.5] {
        harness.tell(Attribute::PacketLoss(PacketLoss::new(fraction)));
        assert_eq!(2, harness.repair_packets_for(5));
    }
}

/// An interceptor can set the protection. It applies from the next block on, and the repair
/// stream's sequence numbers go on, also after a time without protection.
#[test]
fn protection_can_be_set_at_runtime() {
    let mut harness = Harness::new(5, 2);
    harness.bind_protected();
    assert_eq!(0, harness.repair_packets_for(3));
    harness.tell(protection(4, 1));
    assert_eq!(
        2,
        harness.repair_packets_for(2),
        "the block goes on as it was"
    );
    assert_eq!(1, harness.repair_packets_for(4));
    harness.tell(protection(4, 0));
    assert_eq!(0, harness.repair_packets_for(9));

    // With an outbound packet.
    let mut packet = AttributedPacket::new(Packet::Rtcp(vec![]));
    packet.add(protection(2, 1));
    harness
        .chain
        .handle_write(TaggedPacket::new(
            harness.epoch,
            TransportContext::default(),
            packet,
        ))
        .expect("handle_write");
    assert_eq!(2, harness.repair_packets_for(4));

    let numbers: Vec<_> = harness
        .repair_packets()
        .iter()
        .map(|packet| packet.sequence_number)
        .collect();
    let expected: Vec<_> = (0..5).map(|i| numbers[0].wrapping_add(i)).collect();
    assert_eq!(expected, numbers);
}
