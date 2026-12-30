//! Pacing, asserted as a release *schedule*.
//!
//! The budget is a pure function of the instants handed in, so the schedule is reproducible: a
//! test can say exactly when each packet should leave, not merely that everything eventually
//! does. Upstream cannot do this without a fake clock, which is why its own tests check only that
//! packets come out.
//!
//! A marker on the wire side of the pacer records what the rest of the chain saw and when — that
//! placement is the point, since everything there must observe the release instant rather than the
//! instant the application enqueued.

use rtc_interceptor::{
    Attribute, AttributedPacket, Interceptor, PacerBuilder, Packet, Registry, Slot, StreamInfo,
    TaggedInterceptorEvent, TaggedPacket, TargetBitrate,
};
use sansio::Protocol;
use shared::TransportContext;
use shared::marshal::MarshalSize;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// One released packet: which it was, and when the layer below saw it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Released {
    sequence_number: u16,
    at: Duration,
}

struct Marker {
    released: Arc<Mutex<Vec<Released>>>,
    epoch: Instant,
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
            self.released.lock().unwrap().push(Released {
                sequence_number: rtp.header.sequence_number,
                at: msg.now.saturating_duration_since(self.epoch),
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

/// A maximum-sized packet: 12-byte RTP header plus payload makes 1500 bytes on the wire.
///
/// Full-sized because the smallest burst a pacer allows is one such packet — a burst below that
/// would make every packet take the larger-than-burst path and stop enforcing the rate at all.
const PAYLOAD_BYTES: usize = 1488;
const PACKET_BITS: f64 = 12_000.0;

/// 1.2 Mb/s: one 12 000-bit packet every 10 ms, which makes the schedule easy to read.
const BITRATE: f64 = 1_200_000.0;

struct Harness {
    chain: Box<dyn Interceptor>,
    released: Arc<Mutex<Vec<Released>>>,
    epoch: Instant,
}

impl Harness {
    /// A pacer with a burst of exactly one packet, so releases are one at a time and the schedule
    /// is the rate rather than the burst.
    fn new() -> Self {
        Self::with_burst(PACKET_BITS)
    }

    fn with_burst(burst_bits: f64) -> Self {
        Self::with(
            PacerBuilder::new()
                .with_target_bitrate(BITRATE)
                .with_burst_bits(burst_bits),
        )
    }

    fn with(pacer: PacerBuilder) -> Self {
        let epoch = Instant::now();
        let released = Arc::new(Mutex::new(Vec::new()));
        let marker_released = Arc::clone(&released);

        let chain = Registry::new()
            .with(
                // Wire-ward of the pacer, so it sees what the pacer released.
                Slot::Pacer.wire_side(1),
                Marker {
                    released: marker_released,
                    epoch,
                    read_queue: VecDeque::new(),
                    write_queue: VecDeque::new(),
                },
            )
            .with(Slot::Pacer, pacer.build())
            .build()
            .unwrap();

        Self {
            chain: Box::new(chain),
            released,
            epoch,
        }
    }

    fn send(&mut self, at: Duration, sequence_number: u16) {
        self.send_sized(at, sequence_number, PAYLOAD_BYTES);
    }

    fn send_sized(&mut self, at: Duration, sequence_number: u16, payload_bytes: usize) {
        self.send_on(1, at, sequence_number, payload_bytes);
    }

    fn send_on(&mut self, ssrc: u32, at: Duration, sequence_number: u16, payload_bytes: usize) {
        self.chain
            .handle_write(TaggedPacket::new(
                self.epoch + at,
                TransportContext::default(),
                AttributedPacket::new(Packet::Rtp(rtp::Packet::new(
                    rtp::header::Header::default()
                        .with_version(2)
                        .with_payload_type(96)
                        .with_sequence_number(sequence_number)
                        .with_ssrc(ssrc),
                    vec![0u8; payload_bytes].into(),
                ))),
            ))
            .expect("handle_write");
    }

    fn bind(&mut self, ssrc: u32, mime_type: &str) {
        self.chain.bind_local_stream(
            &StreamInfo::default()
                .with_ssrc(ssrc)
                .with_mime_type(mime_type.to_owned()),
        );
    }

    /// Tell the pacer a new target rate.
    ///
    /// On the **read** leg, because that is the only one the estimate can cross on: the congestion
    /// controller is on the wire side of the pacer, so on the write leg it never sees a packet
    /// before the pacer does. It attaches the attribute to the inbound feedback packet that
    /// produced the estimate, and the pacer reads it on the way past.
    fn retarget(&mut self, bits_per_second: f64) {
        let mut msg = TaggedPacket::new(
            self.epoch,
            TransportContext::default(),
            AttributedPacket::new(Packet::Rtcp(vec![])),
        );
        msg.message
            .add(Attribute::TargetBitrateChanged(TargetBitrate::new(
                bits_per_second,
            )));
        self.chain.handle_read(msg).expect("handle_read");
        while self.chain.poll_read().is_some() {}
    }

    /// Fire a timeout and then drain, which is what a driver does.
    ///
    /// The draining matters: a released packet is handed on by the pacer's `poll_write`, so it only
    /// reaches the interceptors between the pacer and
    /// the wire when the chain's `poll_write` walk runs. `handle_timeout` alone moves a packet out
    /// of the pacer's queue and no further.
    fn tick(&mut self, at: Duration) {
        self.chain
            .handle_timeout(self.epoch + at)
            .expect("handle_timeout");
        self.drain();
    }

    /// Pull everything the chain is ready to send.
    fn drain(&mut self) {
        while self.chain.poll_write().is_some() {}
    }

    /// Advance the clock the way the driver does: fire every deadline the chain asks for, in
    /// order, up to `at`. This is what turns "eventually" into a schedule.
    fn advance_to(&mut self, at: Duration) {
        let deadline = self.epoch + at;
        let mut fired_deadline = false;
        // Bounded so a pacer that reports a non-advancing deadline fails the test rather than
        // hanging it — the webrtc#862 failure mode.
        for _ in 0..10_000 {
            let Some(next) = self.chain.poll_timeout() else {
                break;
            };
            if next > deadline {
                break;
            }
            fired_deadline |= next == deadline;
            self.chain.handle_timeout(next).expect("handle_timeout");
            self.drain();
        }
        // Only if the loop did not already reach it: a driver fires each deadline once, and a
        // harness that fires twice would hide an interceptor that treats timeouts as edge
        // triggered. `repeated_timeouts_at_one_instant_release_nothing_extra` asserts that
        // property directly rather than leaning on this having covered it by accident.
        if !fired_deadline {
            self.tick(at);
        }
    }

    fn released(&self) -> Vec<Released> {
        self.released.lock().unwrap().clone()
    }

    fn schedule(&self) -> Vec<(u16, Duration)> {
        self.released()
            .iter()
            .map(|packet| (packet.sequence_number, packet.at))
            .collect()
    }

    fn next_timeout(&mut self) -> Option<Duration> {
        self.chain
            .poll_timeout()
            .map(|instant| instant.saturating_duration_since(self.epoch))
    }
}

fn ms(milliseconds: u64) -> Duration {
    Duration::from_millis(milliseconds)
}

// ---------------------------------------------------------------------------------------
// The schedule
// ---------------------------------------------------------------------------------------

/// A packet's size in bits over the rate is its spacing: 1000 bits at 100 kb/s is 10 ms.
#[test]
fn a_burst_is_released_at_the_configured_rate() {
    let mut harness = Harness::new();

    // Five packets handed over at once.
    for sequence_number in 0..5 {
        harness.send(ms(0), sequence_number);
    }
    assert!(
        harness.released().is_empty(),
        "enqueueing releases nothing; only the clock does"
    );

    harness.advance_to(ms(100));

    assert_eq!(
        vec![
            (0, ms(0)),
            (1, ms(10)),
            (2, ms(20)),
            (3, ms(30)),
            (4, ms(40))
        ],
        harness.schedule(),
        "one packet per 10 ms, in order"
    );
}

/// Changing the rate changes the spacing of everything after it — this is the knob a bandwidth
/// estimator turns, and it has to take effect on the next release rather than the next block.
#[test]
fn changing_the_rate_changes_the_subsequent_schedule() {
    let mut harness = Harness::new();
    for sequence_number in 0..4 {
        harness.send(ms(0), sequence_number);
    }

    harness.advance_to(ms(20));
    assert_eq!(
        vec![(0, ms(0)), (1, ms(10)), (2, ms(20))],
        harness.schedule(),
        "three released at the original rate"
    );

    // Twice the rate: the next packet is due half as long after the last one.
    harness.retarget(BITRATE * 2.0);
    harness.advance_to(ms(40));

    let schedule = harness.schedule();
    assert_eq!(4, schedule.len());
    assert_eq!(
        ms(25),
        schedule[3].1,
        "5 ms after the previous release, not 10: {schedule:?}"
    );
}

#[test]
fn a_larger_burst_releases_more_at_once() {
    let mut harness = Harness::with_burst(PACKET_BITS * 3.0);
    for sequence_number in 0..5 {
        harness.send(ms(0), sequence_number);
    }

    harness.tick(ms(0));

    assert_eq!(
        vec![(0, ms(0)), (1, ms(0)), (2, ms(0))],
        harness.schedule(),
        "a three-packet burst goes at once; the rest waits"
    );
}

/// Packets arriving while the queue drains join the back of it and keep their order.
#[test]
fn packets_arriving_mid_drain_keep_their_order() {
    let mut harness = Harness::new();
    harness.send(ms(0), 0);
    harness.send(ms(0), 1);

    harness.advance_to(ms(10));
    harness.send(ms(12), 2);
    harness.advance_to(ms(40));

    assert_eq!(
        vec![0, 1, 2],
        harness
            .schedule()
            .iter()
            .map(|(sequence_number, _)| *sequence_number)
            .collect::<Vec<_>>()
    );
}

// ---------------------------------------------------------------------------------------
// The chain contract
// ---------------------------------------------------------------------------------------

/// Everything on the wire side of the pacer must see the release instant; recording the enqueue
/// instant would charge this queueing delay to the network, which is what makes a bandwidth
/// estimate collapse.
#[test]
fn a_released_packet_carries_the_release_instant_not_the_enqueue_instant() {
    let mut harness = Harness::new();
    harness.send(ms(0), 0);
    harness.send(ms(0), 1);

    harness.advance_to(ms(50));

    let schedule = harness.schedule();
    assert_eq!(ms(0), schedule[0].1);
    assert_eq!(
        ms(10),
        schedule[1].1,
        "the second packet departed 10 ms later and says so"
    );
}

/// Released packets rejoin the belt, so an interceptor on the wire side sees each exactly once.
#[test]
fn each_packet_reaches_the_layer_below_exactly_once() {
    let mut harness = Harness::new();
    for sequence_number in 0..5 {
        harness.send(ms(0), sequence_number);
    }

    harness.advance_to(ms(200));

    let mut sequence_numbers: Vec<u16> = harness
        .schedule()
        .iter()
        .map(|(sequence_number, _)| *sequence_number)
        .collect();
    sequence_numbers.sort_unstable();
    assert_eq!(
        vec![0, 1, 2, 3, 4],
        sequence_numbers,
        "no duplicates, none lost"
    );
}

// ---------------------------------------------------------------------------------------
// Timers
// ---------------------------------------------------------------------------------------

/// Delivery rule 3: an idle pacer must not wake the chain, and an armed deadline must advance.
#[test]
fn poll_timeout_is_none_when_the_queue_is_empty() {
    let mut harness = Harness::new();

    assert_eq!(None, harness.next_timeout(), "nothing queued");

    harness.send(ms(0), 0);
    harness.send(ms(0), 1);
    assert_eq!(
        Some(ms(0)),
        harness.next_timeout(),
        "the head can go immediately"
    );

    harness.tick(ms(0));
    assert_eq!(
        Some(ms(10)),
        harness.next_timeout(),
        "and the next is due a packet-time later"
    );

    harness.advance_to(ms(100));
    assert_eq!(
        None,
        harness.next_timeout(),
        "drained, so idle again rather than waking at the pacing interval"
    );
}

/// The deadline is derived from when the head can afford to go, so it is always in the future —
/// a repeated past instant is the webrtc#862 busy-loop, and `advance_to` would spin on it.
#[test]
fn the_reported_deadline_advances() {
    let mut harness = Harness::new();
    for sequence_number in 0..3 {
        harness.send(ms(0), sequence_number);
    }

    harness.tick(ms(0));
    let first = harness.next_timeout().expect("armed");
    harness.tick(first);
    let second = harness.next_timeout().expect("armed");

    assert!(second > first, "{second:?} follows {first:?}");
}

// ---------------------------------------------------------------------------------------
// Edges
// ---------------------------------------------------------------------------------------

/// RTCP is not paced: feedback is only useful while it is fresh, and holding it back would delay
/// the very reports congestion control depends on.
#[test]
fn rtcp_is_not_paced() {
    let mut harness = Harness::new();

    harness
        .chain
        .handle_write(TaggedPacket::new(
            harness.epoch,
            TransportContext::default(),
            AttributedPacket::new(Packet::Rtcp(vec![])),
        ))
        .expect("handle_write");

    assert!(
        harness.chain.poll_write().is_some(),
        "RTCP leaves immediately rather than waiting for a release deadline"
    );
}

/// A driver may hand the same instant over more than once — two protocols' deadlines can coincide.
/// Releasing again on the second call would put a packet on the wire that the budget never paid
/// for.
#[test]
fn repeated_timeouts_at_one_instant_release_nothing_extra() {
    let mut harness = Harness::new();
    for sequence_number in 0..4 {
        harness.send(ms(0), sequence_number);
    }

    harness.tick(ms(0));
    let once = harness.schedule();
    harness.tick(ms(0));
    harness.tick(ms(0));

    assert_eq!(
        vec![(0, ms(0))],
        once,
        "one packet fits the one-packet burst"
    );
    assert_eq!(
        once,
        harness.schedule(),
        "and repeating the instant adds none"
    );
}

/// A burst the caller configured is not a function of the rate, so an estimator raising the rate
/// must not widen it. Otherwise the first rate update silently turns a one-at-a-time sender into a
/// bursty one, which is exactly what a pacer exists to prevent.
///
/// The pacer has to be left *idle* across the rate change for this to bite: a widened burst only
/// shows up once the budget has had time to accumulate into it. Draining continuously hides it.
#[test]
fn a_configured_burst_survives_a_rate_change() {
    let mut harness = Harness::new();
    harness.tick(ms(0));

    // Twenty times the rate. A burst derived from this would be 240 000 bits — twenty packets.
    harness.retarget(BITRATE * 20.0);

    // Idle long enough for the budget to fill whatever the burst now is.
    harness.advance_to(ms(100));
    for sequence_number in 0..6 {
        harness.send(ms(100), sequence_number);
    }
    harness.tick(ms(100));

    assert_eq!(
        vec![(0, ms(100))],
        harness.schedule(),
        "one packet, not a burst at the widened rate"
    );
}

/// Packets larger than the burst are paced too. Releasing them unconditionally — the only way to
/// keep them from stalling the queue — would let a run of them leave all at once, defeating the
/// pacer for exactly the traffic that stresses the path most.
#[test]
fn oversized_packets_are_paced_not_dumped() {
    let mut harness = Harness::with_burst(PACKET_BITS);
    for sequence_number in 0..4 {
        harness.send_sized(ms(0), sequence_number, 4000);
    }

    harness.advance_to(ms(0));
    assert_eq!(
        1,
        harness.schedule().len(),
        "one oversized packet per release: {:?}",
        harness.schedule()
    );

    // 4012 bytes is 32 096 bits; at 1.2 Mb/s that is 26.7 ms of debt before the next may go.
    harness.advance_to(ms(26));
    assert_eq!(1, harness.schedule().len(), "the next still owes");
    harness.advance_to(ms(27));
    assert_eq!(2, harness.schedule().len(), "and then goes");

    harness.advance_to(ms(500));
    assert_eq!(4, harness.schedule().len(), "all of them get out");
}

/// A packet larger than a full burst can never become affordable, since the budget caps at the
/// burst. It must still get out, or it stalls the whole queue behind it forever.
#[test]
fn a_packet_larger_than_the_burst_is_still_released() {
    let mut harness = Harness::with_burst(PACKET_BITS);

    harness
        .chain
        .handle_write(TaggedPacket::new(
            harness.epoch,
            TransportContext::default(),
            AttributedPacket::new(Packet::Rtp(rtp::Packet::new(
                rtp::header::Header::default()
                    .with_version(2)
                    .with_sequence_number(99)
                    .with_ssrc(1),
                // Far bigger than the one-packet burst.
                vec![0u8; 4000].into(),
            ))),
        ))
        .expect("handle_write");
    harness.send(ms(0), 100);

    harness.advance_to(ms(500));

    let sequence_numbers: Vec<u16> = harness
        .schedule()
        .iter()
        .map(|(sequence_number, _)| *sequence_number)
        .collect();
    assert!(
        sequence_numbers.contains(&99),
        "the oversized packet was released: {sequence_numbers:?}"
    );
    assert!(
        sequence_numbers.contains(&100),
        "and did not stall the packet behind it"
    );
}

/// The queue is bounded. Under sustained overload the arrival is refused rather than a queued
/// packet evicted, since the queued ones are older and dropping one would put a hole mid-stream.
#[test]
fn the_queue_is_bounded_and_refuses_new_arrivals_when_full() {
    let epoch = Instant::now();
    let mut chain = Registry::new()
        .with(
            Slot::Pacer,
            PacerBuilder::new()
                .with_target_bitrate(BITRATE)
                .with_queue_limit(3)
                .build(),
        )
        .build()
        .unwrap();

    for sequence_number in 0..10u16 {
        chain
            .handle_write(TaggedPacket::new(
                epoch,
                TransportContext::default(),
                AttributedPacket::new(Packet::Rtp(rtp::Packet::new(
                    rtp::header::Header::default()
                        .with_version(2)
                        .with_sequence_number(sequence_number)
                        .with_ssrc(1),
                    vec![0u8; PAYLOAD_BYTES].into(),
                ))),
            ))
            .expect("handle_write");
    }

    // Drain everything the pacer will ever release: only what fitted in the queue comes out.
    let mut released = 0;
    let mut now = epoch;
    for _ in 0..100 {
        chain.handle_timeout(now).expect("handle_timeout");
        while chain.poll_write().is_some() {
            released += 1;
        }
        now += Duration::from_millis(10);
    }

    assert_eq!(
        3, released,
        "capped at the queue limit; the other seven arrivals were refused"
    );
}

/// A packet's size is its size on the wire, since that is what occupies the path.
#[test]
fn pacing_meters_the_wire_size() {
    let packet = rtp::Packet::new(
        rtp::header::Header::default()
            .with_version(2)
            .with_payload_type(96)
            .with_sequence_number(0)
            .with_ssrc(1),
        vec![0u8; PAYLOAD_BYTES].into(),
    );
    assert_eq!(
        PACKET_BITS as usize,
        packet.marshal_size() * 8,
        "the fixture is the size the schedule assumes"
    );
}

// ---------------------------------------------------------------------------------------
// Audio, headroom and queue time (webrtc-rs/rtc#440)
// ---------------------------------------------------------------------------------------

/// Audio is numbered from here on, video from 0.
const AUDIO: u16 = 1000;

/// Audio leaves at once and in order, though a keyframe is queued, and video makes room for it.
#[test]
fn audio_does_not_wait_behind_video() {
    let mut harness = Harness::new();
    harness.bind(1, "video/VP8");
    harness.bind(2, "audio/opus");
    for sequence_number in 0..20 {
        harness.send(ms(0), sequence_number);
    }
    // 1500 bits every 20 ms: an eighth of a video packet, so 1.25 ms each.
    for i in 0..8 {
        harness.advance_to(ms(20 * u64::from(i)));
        harness.send_on(2, ms(20 * u64::from(i)), AUDIO + i, 1500 / 8 - 12);
        harness.drain();
    }
    harness.advance_to(ms(1000));

    let schedule = harness.schedule();
    let (audio, video): (Vec<_>, Vec<_>) = schedule.iter().partition(|(n, _)| *n >= AUDIO);
    let expected: Vec<_> = (0..8).map(|i| (AUDIO + i, ms(20 * u64::from(i)))).collect();
    assert_eq!(expected, audio);

    let order: Vec<_> = video.iter().map(|(n, _)| *n).collect();
    assert_eq!((0..20).collect::<Vec<_>>(), order);
    // The burst of one packet, 19 packets of 10 ms each, and the audio.
    let last = video[19].1.as_secs_f64();
    let audio_bits = 8.0 * f64::from(1500 / 8 * 8);
    assert!((last - 0.19 - audio_bits / BITRATE).abs() < 1e-6, "{last}");

    // No longer bound, it is paced as anything else.
    harness.bind(2, "video/VP8");
    harness.send(ms(1000), 20);
    harness.send_on(2, ms(1000), AUDIO + 8, PAYLOAD_BYTES);
    harness.advance_to(ms(2000));
    assert_eq!(ms(1010), harness.schedule().last().unwrap().1);
}

/// Audio that alone exceeds the rate does not stop video for longer than one burst takes.
#[test]
fn audio_above_the_rate_does_not_starve_video_for_long() {
    let mut harness = Harness::new();
    harness.bind(2, "audio/opus");
    for i in 0..100 {
        harness.send_on(2, ms(0), AUDIO + i, PAYLOAD_BYTES);
    }
    harness.send(ms(0), 0);
    harness.advance_to(ms(1000));
    assert_eq!(Some(&(0, ms(20))), harness.schedule().last());
}

/// The queue is released faster by the headroom.
#[test]
fn headroom_releases_faster_than_the_target() {
    for (headroom, spacing) in [(2.5, 4), (0.5, 10)] {
        let mut harness = Harness::with(
            PacerBuilder::new()
                .with_target_bitrate(BITRATE)
                .with_burst_bits(PACKET_BITS)
                .with_headroom(headroom),
        );
        for sequence_number in 0..10 {
            harness.send(ms(0), sequence_number);
        }
        harness.advance_to(ms(1000));
        let expected: Vec<_> = (0..10).map(|i| (i, ms(u64::from(i) * spacing))).collect();
        assert_eq!(expected, harness.schedule());
    }
}

/// No packet waits longer than the limit, also if the target falls or audio takes up the rate, and
/// what is queued is spread over that time. Then the target applies again.
#[test]
fn the_queue_time_is_limited() {
    for (retarget, audio) in [(false, false), (true, false), (true, true)] {
        let mut harness = Harness::with(
            PacerBuilder::new()
                .with_target_bitrate(BITRATE)
                .with_burst_bits(PACKET_BITS)
                .with_max_queue_time(ms(200)),
        );
        harness.bind(2, "audio/opus");
        // 1 s of packets at the target rate, in two frames.
        for sequence_number in 0..50 {
            harness.send(ms(0), sequence_number);
        }
        harness.advance_to(ms(30));
        for sequence_number in 50..100 {
            harness.send(ms(30), sequence_number);
        }
        if retarget {
            harness.retarget(BITRATE / 100.0);
        }
        for millis in (30..300).step_by(10) {
            harness.advance_to(ms(millis));
            if audio {
                harness.send_on(2, ms(millis), AUDIO, PAYLOAD_BYTES);
            }
        }

        let schedule = harness.schedule();
        let video: Vec<_> = schedule.iter().filter(|(n, _)| *n < AUDIO).collect();
        assert_eq!(100, video.len());
        for (sequence_number, at) in &video {
            let queued = if *sequence_number < 50 { 0 } else { 30 };
            assert!(*at <= ms(queued + 200), "{sequence_number} left at {at:?}");
        }
        for window in video.windows(15) {
            assert!(window[14].1 - window[0].1 > ms(20), "a burst: {window:?}");
        }

        if !retarget {
            harness.advance_to(ms(1000));
            for sequence_number in 200..210 {
                harness.send(ms(1000), sequence_number);
            }
            harness.advance_to(ms(2000));
            let expected = (209, ms(1090));
            assert_eq!(Some(&expected), harness.schedule().last());
        }
    }
}

/// The limit is that of every packet, not only of the last one queued, which has the most time.
#[test]
fn an_older_packet_is_in_time_though_a_newer_one_has_time_left() {
    let mut harness = Harness::with(
        PacerBuilder::new()
            .with_target_bitrate(BITRATE)
            .with_burst_bits(PACKET_BITS)
            .with_max_queue_time(ms(200)),
    );
    harness.bind(2, "audio/opus");
    for sequence_number in 0..50 {
        harness.send(ms(0), sequence_number);
    }
    harness.advance_to(ms(190));
    harness.send(ms(190), 50);
    harness.advance_to(ms(195));
    harness.send_on(2, ms(195), AUDIO, PAYLOAD_BYTES);
    harness.send_on(2, ms(195), AUDIO + 1, PAYLOAD_BYTES);
    harness.advance_to(ms(400));

    let schedule = harness.schedule();
    let last_of_frame = schedule.iter().find(|(n, _)| *n == 49).unwrap();
    assert!(last_of_frame.1 <= ms(200), "{last_of_frame:?}");
}

#[test]
fn retransmission_is_prioritized_over_queued_media() {
    let mut harness = Harness::with(
        PacerBuilder::new()
            .with_target_bitrate(BITRATE)
            .with_burst_bits(PACKET_BITS),
    );
    for sequence_number in 0..5 {
        harness.send(ms(0), sequence_number);
    }
    let mut pkt = rtp::Packet::default();
    pkt.header.ssrc = 1;
    pkt.header.sequence_number = 99;
    pkt.payload = vec![0u8; PAYLOAD_BYTES].into();
    harness
        .chain
        .handle_write(TaggedPacket::new(
            harness.epoch,
            TransportContext::default(),
            AttributedPacket::new(Packet::Rtp(pkt)).with(Attribute::Retransmission),
        ))
        .unwrap();
    harness.advance_to(ms(100));
    let seqs: Vec<u16> = harness.schedule().iter().map(|(seq, _)| *seq).collect();
    assert_eq!(seqs, vec![99, 0, 1, 2, 3, 4]);
}
