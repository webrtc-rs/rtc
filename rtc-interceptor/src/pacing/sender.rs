//! Smooths outgoing packets to a target rate.

use super::pacer::Pacer as LeakyBucket;
use crate::Interceptor;
use crate::StreamInfo;
use crate::{Attribute, Packet, TaggedInterceptorEvent, TaggedPacket, TargetBitrate};
use sansio::Protocol;
use shared::error::Error;
use shared::marshal::MarshalSize;
use std::collections::{HashSet, VecDeque};
use std::time::{Duration, Instant};

/// Rate used when none is configured: 1 Mb/s.
pub const DEFAULT_BITRATE: f64 = 1_000_000.0;

/// Packets held before new ones are refused.
pub const DEFAULT_QUEUE_LIMIT: usize = 4096;

/// Builder for [`PacerInterceptor`].
///
/// # Example
///
/// ```
/// use rtc_interceptor::{Slot, PacerBuilder, Registry};
///
/// let chain = Registry::new()
///     .with(Slot::Pacer, PacerBuilder::new().with_target_bitrate(2_000_000.0).build())
///     .build().unwrap();
/// ```
pub struct PacerBuilder {
    bitrate: f64,
    burst_bits: Option<f64>,
    queue_limit: usize,
    headroom: f64,
    max_queue_time: Option<Duration>,
}

impl Default for PacerBuilder {
    fn default() -> Self {
        Self {
            bitrate: DEFAULT_BITRATE,
            burst_bits: None,
            queue_limit: DEFAULT_QUEUE_LIMIT,
            headroom: 1.0,
            max_queue_time: None,
        }
    }
}

impl PacerBuilder {
    /// Create a builder with the default rate and queue limit.
    pub fn new() -> Self {
        Self::default()
    }

    /// The rate to pace at, in bits per second.
    pub fn with_target_bitrate(mut self, bits_per_second: f64) -> Self {
        self.bitrate = bits_per_second;
        self
    }

    /// How much may be released at once, in bits.
    ///
    /// Larger bursts smooth less but cost fewer wake-ups.
    pub fn with_burst_bits(mut self, burst_bits: f64) -> Self {
        self.burst_bits = Some(burst_bits);
        self
    }

    /// How many packets may be queued before new ones are refused.
    pub fn with_queue_limit(mut self, queue_limit: usize) -> Self {
        self.queue_limit = queue_limit;
        self
    }

    /// Release queued packets at `headroom` times the target rate.
    ///
    /// An encoder keeps to the target only on average, and a keyframe is many times larger than
    /// other frames. With headroom it is sent sooner, at the cost of a short queue in the network.
    /// The target itself is not changed. The default is 1.0, and lower values are taken as that.
    pub fn with_headroom(mut self, headroom: f64) -> Self {
        self.headroom = headroom;
        self
    }

    /// Release every packet `max_queue_time` after it was queued at the latest.
    ///
    /// As many packets as cannot leave in this time at the target rate, or that times the
    /// [headroom](Self::with_headroom), are released faster. By default there is no limit.
    pub fn with_max_queue_time(mut self, max_queue_time: Duration) -> Self {
        self.max_queue_time = Some(max_queue_time.max(Duration::from_millis(1)));
        self
    }

    /// Build the interceptor.
    pub fn build(self) -> PacerInterceptor {
        let mut bucket = LeakyBucket::new(self.bitrate).with_headroom(self.headroom);
        if let Some(burst_bits) = self.burst_bits {
            bucket = bucket.with_burst_bits(burst_bits);
        }
        PacerInterceptor::new(bucket, self.queue_limit, self.max_queue_time)
    }
}

/// Releases queued packets at a target rate rather than as fast as they arrive.
///
/// # Where this belongs in the chain
///
/// At [`Slot::Pacer`](crate::Slot::Pacer), **with every generator on the application side of it**.
/// Everything on its wire side observes the *release* instant, so the send history is there and
/// records what actually left; placed the other way round it would record the enqueue instant and
/// charge this queueing delay to the network.
///
/// Retransmissions, FEC repair packets and generated RTCP are all produced on the application side
/// and reach the pacer on the belt.
///
/// # Audio
///
/// Audio is not queued, as in libwebrtc: it has a low and steady rate, and would otherwise wait
/// behind every video keyframe. It counts against the budget, so that video makes room for it. The
/// streams are known as audio by the MIME type they are bound with.
///
/// # Differences from upstream
///
/// - **No ticker and no goroutine.** Upstream runs a loop on a 5 ms `time.Ticker`; here the
///   budget is a pure function of the instants handed in, so a release schedule is reproducible
///   rather than merely eventually-correct.
/// - **Idle means idle.** `poll_timeout` returns `None` with nothing queued, so an idle
///   connection does not wake the whole chain at the pacing interval.
/// - **The deadline is when the head can afford to go**, not `now + interval`, so it always
///   advances — a deadline at or before the `now` just handed to `handle_timeout` is the
///   webrtc#862 busy-loop.
pub struct PacerInterceptor {
    pacer: LeakyBucket,
    /// Retransmissions prioritized ahead of normal media packets.
    rtx_queue: VecDeque<TaggedPacket>,
    queue: VecDeque<TaggedPacket>,
    /// The size of the packets in `queue`.
    queued_bits: f64,
    queue_limit: usize,
    max_queue_time: Option<Duration>,
    /// The SSRCs of the audio streams.
    audio: HashSet<u32>,
    /// Packets refused because the queue was full.
    dropped: u64,
    /// Packets the budget has released, waiting to join the belt.
    released: VecDeque<TaggedPacket>,
    /// Inbound packets ready for the next interceptor.
    read_queue: VecDeque<TaggedPacket>,
    /// Outbound packets ready for the next interceptor: what passed through, plus
    /// anything this one generated.
    write_queue: VecDeque<TaggedPacket>,
}

impl PacerInterceptor {
    fn new(pacer: LeakyBucket, queue_limit: usize, max_queue_time: Option<Duration>) -> Self {
        Self {
            read_queue: VecDeque::new(),
            write_queue: VecDeque::new(),
            released: VecDeque::new(),
            pacer,
            rtx_queue: VecDeque::new(),
            queue: VecDeque::new(),
            queued_bits: 0.0,
            queue_limit: queue_limit.max(1),
            max_queue_time,
            audio: HashSet::new(),
            dropped: 0,
        }
    }

    /// How many packets are waiting to be released.
    pub fn queued(&self) -> usize {
        self.rtx_queue.len() + self.queue.len()
    }

    /// How many packets have been refused because the queue was full.
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    /// The size of a packet on the wire, in bits — the unit the budget is kept in.
    fn bits_of(packet: &TaggedPacket) -> f64 {
        match &packet.message.packet {
            Packet::Rtp(rtp) => (rtp.marshal_size() * 8) as f64,
            Packet::Rtcp(_) => 0.0,
        }
    }

    /// The instant the head of the queue can next be released.
    fn next_release(&self) -> Option<Instant> {
        let head = self.rtx_queue.front().or_else(|| self.queue.front())?;
        let affordable = self.pacer.releasable_at(Self::bits_of(head));
        affordable.into_iter().chain(self.deadline(head)).min()
    }

    /// Raise the rate if the queue would otherwise not be empty by the deadline of its last packet.
    /// It stays that high until the queue is empty, for the packets before it, too.
    fn keep_queue_time(&mut self, now: Instant) {
        let Some(deadline) = self
            .queue
            .back()
            .or_else(|| self.rtx_queue.back())
            .and_then(|last| self.deadline(last))
        else {
            return;
        };
        let remaining = deadline.saturating_duration_since(now);
        let owed = (-self.pacer.budget_bits()).max(0.0);
        self.pacer.raise_min_rate(
            (self.queued_bits + owed) / remaining.max(Duration::from_millis(1)).as_secs_f64(),
        );
    }

    /// The instant a queued packet is released even if the budget does not allow it.
    fn deadline(&self, packet: &TaggedPacket) -> Option<Instant> {
        self.max_queue_time.map(|time| packet.now + time)
    }
}

impl Protocol<TaggedPacket, TaggedPacket, TaggedInterceptorEvent> for PacerInterceptor {
    type Rout = TaggedPacket;
    type Wout = TaggedPacket;
    type Eout = TaggedInterceptorEvent;
    type Error = Error;
    type Time = Instant;

    fn handle_read(&mut self, msg: TaggedPacket) -> Result<(), Self::Error> {
        // Follow the congestion controller's estimate.
        //
        // It arrives on the **read** leg because that is the only one it can cross on. The
        // controller is closest to the wire, so on the write leg it is the last interceptor to see
        // a packet and anything it attached would already have gone past here. On the read leg it
        // is the first, and this comes after it — so the feedback packet that produced the estimate
        // carries it here on its way to the application.
        //
        // Observed, not consumed: the packet carries on with the attribute attached, so anything
        // further along reads the same number.
        if let Some(Attribute::TargetBitrateChanged(target)) = msg
            .message
            .get(&Attribute::TargetBitrateChanged(TargetBitrate::new(0.0)))
        {
            self.pacer.set_target_bitrate(target.bits_per_second);
        }

        self.read_queue.push_back(msg);
        Ok(())
    }

    fn poll_read(&mut self) -> Option<Self::Rout> {
        self.read_queue.pop_front()
    }

    fn handle_write(&mut self, msg: TaggedPacket) -> Result<(), Self::Error> {
        // No estimate is read here. It was, once — but the congestion controller sits wire-*ward*
        // of the pacer, so on the write leg it never sees a packet before this interceptor does and
        // the branch had no possible producer. If an application-set target is ever wanted it comes
        // back with its own `RTCEvent` variant, and a test.

        // RTCP is control traffic and mostly time-sensitive — feedback is only useful while it is
        // fresh — so it is not paced.
        let Packet::Rtp(rtp_packet) = &msg.message.packet else {
            self.write_queue.push_back(msg);
            return Ok(());
        };
        let ssrc = rtp_packet.header.ssrc;
        let bits = Self::bits_of(&msg);
        let now = msg.now;

        // Keeping the budget current at enqueue time is what lets `poll_timeout` compute a
        // deadline that is never in the past, even before the first `handle_timeout`.
        self.pacer.refill(msg.now);

        if self.audio.contains(&ssrc) {
            self.pacer.consume_unpaced(bits);
            self.keep_queue_time(now);
            self.write_queue.push_back(msg);
            return Ok(());
        }

        if self.rtx_queue.len() + self.queue.len() >= self.queue_limit {
            // Refuse the arrival rather than evicting something already queued: the queued
            // packets are older, and dropping one of those would put a hole in the middle of a
            // stream that the receiver would have to recover from.
            self.dropped += 1;
            // Refused, so it never leaves.
            return Ok(());
        }

        // Prioritize retransmissions ahead of new media packets so NACK recovery is not
        // delayed behind queued keyframes or bitrate drops.
        if msg.message.has(&Attribute::Retransmission) {
            self.rtx_queue.push_back(msg);
        } else {
            self.queue.push_back(msg);
        }
        self.queued_bits += bits;
        self.keep_queue_time(now);
        Ok(())
    }

    fn poll_write(&mut self) -> Option<TaggedPacket> {
        // Unpaced traffic goes first — RTCP and audio are only useful while they are fresh, and
        // holding them behind the budget would be pacing them after all.
        self.write_queue
            .pop_front()
            .or_else(|| self.released.pop_front())
    }

    fn handle_timeout(&mut self, now: Instant) -> Result<(), Error> {
        self.pacer.refill(now);

        while let Some(head) = self.rtx_queue.front().or_else(|| self.queue.front()) {
            let from_rtx = !self.rtx_queue.is_empty();
            let bits = Self::bits_of(head);
            let is_due = self.deadline(head).is_some_and(|deadline| deadline <= now);
            if !is_due && !self.pacer.can_release(bits) {
                break;
            }

            let mut packet = if from_rtx {
                self.rtx_queue.pop_front().expect("front just checked")
            } else {
                self.queue.pop_front().expect("front just checked")
            };
            self.queued_bits -= bits;
            self.pacer.consume(bits);
            // The packet departs now. Anything on the wire side that records departure — the send
            // history congestion control reads — must see the release instant, not the enqueue
            // instant, or this queueing delay is charged to the network.
            packet.now = now;
            // Queued for `poll_write`, which puts it back on the belt so it traverses every
            // interceptor ahead — numbering, and the send history reading the release instant just set.
            self.released.push_back(packet);
        }
        if self.rtx_queue.is_empty() && self.queue.is_empty() {
            self.queued_bits = 0.0;
            self.pacer.reset_min_rate();
        }
        Ok(())
    }

    fn poll_timeout(&mut self) -> Option<Instant> {
        self.next_release()
    }
}

impl Interceptor for PacerInterceptor {
    fn bind_local_stream(&mut self, info: &StreamInfo) {
        let is_audio = info
            .mime_type
            .get(..6)
            .is_some_and(|kind| kind.eq_ignore_ascii_case("audio/"));
        if is_audio {
            self.audio.insert(info.ssrc);
        } else {
            self.audio.remove(&info.ssrc);
        }
    }

    fn unbind_local_stream(&mut self, info: &StreamInfo) {
        self.audio.remove(&info.ssrc);
    }

    fn bind_remote_stream(&mut self, _info: &StreamInfo) {}

    fn unbind_remote_stream(&mut self, _info: &StreamInfo) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The headroom is not part of the target.
    #[test]
    fn headroom_does_not_change_the_target() {
        let pacer = PacerBuilder::new()
            .with_target_bitrate(1_200_000.0)
            .with_headroom(2.5)
            .build();
        assert_eq!(1_200_000.0, pacer.pacer.target_bitrate());
    }
}
