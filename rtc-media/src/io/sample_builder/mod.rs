#[cfg(test)]
mod limits_test;
#[cfg(test)]
mod metadata_test;
#[cfg(test)]
mod sample_builder_test;
#[cfg(test)]
mod sample_sequence_location_test;

/// Tracks where a sample sits within the RTP sequence-number space.
pub mod sample_sequence_location;

use self::sample_sequence_location::{Comparison, SampleSequenceLocation};
use crate::Sample;
use bytes::Bytes;
use rtp::Packet;
use rtp::packetizer::{Depacketizer, Frame};
use std::time::{Duration, Instant};

fn is_padding(packet: &Packet) -> bool {
    packet.header.padding && packet.payload.is_empty()
}

#[derive(Debug, Clone, Copy)]
struct InFlightTimestamp {
    timestamp: u32,
    packets: usize,
    first_seen: Instant,
    expired: bool,
}

/// SampleBuilder buffers packets until media frames are complete.
pub struct SampleBuilder<T: Depacketizer, M = (), F = fn(&T, &Packet) -> M> {
    /// how many packets to wait until we get a valid Sample
    max_late: u16,
    /// max timestamp between old and new timestamps before dropping packets
    max_late_timestamp: u32,
    /// Optional single SSRC accepted by this builder.
    ssrc: Option<u32>,
    /// Optional cap on packets held in `buffer` at once.
    max_buffered_packets: Option<usize>,
    /// Optional cap on total payload bytes held in `buffer` at once.
    max_buffered_bytes: Option<usize>,
    /// Optional cap on total RTP payload bytes of one sample, checked before depacketizing.
    max_sample_payload_bytes: Option<usize>,
    /// Optional cap on distinct media timestamps buffered in flight at once.
    max_timestamps: Option<usize>,
    /// Optional cap on assembled samples waiting in `prepared_samples`.
    max_prepared_samples: Option<usize>,
    /// Optional maximum age of an in-flight sample from its first admitted packet.
    max_sample_age: Option<Duration>,
    /// Require the depacketizer's partition tail on every assembly path.
    require_tail: bool,
    /// In complete mode (or after age expiry), filled.head becomes a lower bound after retirement.
    /// Before that, the first observed packet may be a reordered tail.
    committed_head: bool,
    /// Whether `max_sample_age` has retired at least one head slot, making `filled.head` a lower bound.
    aged_out_head: bool,
    /// Complete mode (and age expiry) must not restart assembly mid-picture after expiry.
    expired_timestamp: Option<u32>,
    /// Timestamp most recently expired by `max_sample_age` whose partition tail has not passed yet.
    aged_expired_timestamp: Option<u32>,
    /// When the current leading sequence gap at `filled.head` was first observed.
    head_gap_since: Option<Instant>,
    buffered_packets: usize,
    buffered_payload_bytes: usize,
    in_flight: Vec<InFlightTimestamp>,
    buffer: Vec<Option<Packet>>,
    prepared_samples: Vec<Option<(Sample, Option<M>)>>,
    last_sample_timestamp: Option<u32>,

    /// Interface that allows us to take RTP packets to samples
    depacketizer: T,
    packet_head_handler: F,

    /// sample_rate allows us to compute duration of media.SamplecA
    sample_rate: u32,

    /// filled contains the head/tail of the packets inserted into the buffer
    filled: SampleSequenceLocation,

    /// active contains the active head/tail of the timestamp being actively processed
    active: SampleSequenceLocation,

    /// prepared contains the samples that have been processed to date
    prepared: SampleSequenceLocation,

    /// number of packets forced to be dropped
    dropped_packets: u16,

    /// number of padding packets detected and dropped. This number will be a subset of
    /// `dropped_packets`
    padding_packets: u16,
}

impl<T: Depacketizer> SampleBuilder<T> {
    /// Constructs a new SampleBuilder.
    /// `max_late` is how long to wait until we can construct a completed [`Sample`].
    /// `max_late` is measured in RTP packet sequence numbers.
    /// A large max_late will result in less packet loss but higher latency.
    /// The depacketizer extracts media samples from RTP packets.
    pub fn new(max_late: u16, depacketizer: T, sample_rate: u32) -> Self {
        Self::new_with_packet_head_handler(max_late, depacketizer, sample_rate, |_, _| ())
    }
}

impl<T: Depacketizer, M, F> SampleBuilder<T, M, F>
where
    F: FnMut(&T, &Packet) -> M,
{
    /// Constructs a builder with owned metadata for each assembled sample.
    ///
    /// The handler runs after the first media packet of a sample is successfully
    /// depacketized, before later packets can change the depacketizer. If a packet
    /// has several frames, it runs for each sample that starts there. Its result is kept
    /// with the sample only if the entire assembly succeeds; otherwise it is
    /// dropped. A sample containing only skipped padding has no metadata.
    /// Use [`Self::pop_with_metadata`] to retrieve the pair.
    ///
    /// The handler can capture per-stream state. Changes to that state persist
    /// even if a later packet in the same sample fails to depacketize.
    /// Let Rust infer the handler type for capturing closures.
    ///
    /// ```
    /// use rtc_media::io::sample_builder::SampleBuilder;
    /// use rtp::codec::h264::H264Packet;
    ///
    /// let stream_id = 42;
    /// let mut heads = 0_u64;
    /// let builder = SampleBuilder::new_with_packet_head_handler(
    ///     16, H264Packet::default(), 90_000, move |_, packet| {
    ///         heads += 1;
    ///         (stream_id, heads, packet.header.timestamp)
    ///     },
    /// );
    /// ```
    pub fn new_with_packet_head_handler(
        max_late: u16,
        depacketizer: T,
        sample_rate: u32,
        packet_head_handler: F,
    ) -> Self {
        Self {
            max_late,
            max_late_timestamp: 0,
            ssrc: None,
            max_buffered_packets: None,
            max_buffered_bytes: None,
            max_sample_payload_bytes: None,
            max_timestamps: None,
            max_prepared_samples: None,
            max_sample_age: None,
            require_tail: false,
            committed_head: false,
            aged_out_head: false,
            expired_timestamp: None,
            aged_expired_timestamp: None,
            head_gap_since: None,
            buffered_packets: 0,
            buffered_payload_bytes: 0,
            in_flight: Vec::new(),
            buffer: vec![None; u16::MAX as usize + 1],
            prepared_samples: (0..=u16::MAX as usize).map(|_| None).collect(),
            last_sample_timestamp: None,
            depacketizer,
            packet_head_handler,
            sample_rate,
            filled: SampleSequenceLocation::new(),
            active: SampleSequenceLocation::new(),
            prepared: SampleSequenceLocation::new(),
            dropped_packets: 0,
            padding_packets: 0,
        }
    }

    /// Sets how long to wait for a missing packet before giving up on the sample it belongs to.
    ///
    /// Bounds head-of-line blocking: without it a single lost packet would stall reassembly
    /// indefinitely.
    pub fn with_max_time_delay(mut self, max_late_duration: Duration) -> Self {
        self.max_late_timestamp =
            (self.sample_rate as u128 * max_late_duration.as_millis() / 1000) as u32;
        self
    }

    /// Emit only complete partitions, without waiting for a later timestamp.
    ///
    /// The depacketizer's tail check must identify a complete partition (for
    /// example H264's RTP marker). Known sequence gaps wait for reordering
    /// until expiry. At stream startup the builder cannot infer missing packets
    /// before the first observed head, or verify codec-level frame boundaries.
    /// This policy also applies during expiry:
    /// incomplete partitions are discarded, never emitted as partial samples.
    /// So is one with a fragmented unit whose last fragment is missing.
    /// When no following timestamp is available, `duration` is what the payload
    /// tells, or zero.
    pub fn with_complete_samples(mut self) -> Self {
        self.require_tail = true;
        self
    }

    /// Accepts only packets with `ssrc`, ignoring packets from any other SSRC.
    ///
    /// Ignored packets allocate nothing and do not move sequence numbers, timestamps or drop
    /// counters.
    ///
    /// ```
    /// use rtc_media::io::sample_builder::SampleBuilder;
    /// use rtp::codec::h264::H264Packet;
    ///
    /// let builder = SampleBuilder::new(32, H264Packet::default(), 90_000).with_ssrc(0x1234_5678);
    /// ```
    pub fn with_ssrc(mut self, ssrc: u32) -> Self {
        self.ssrc = Some(ssrc);
        self
    }

    /// Sets the maximum number of packets held in the reorder buffer at once.
    ///
    /// Unlike `max_late`, which bounds the sequence-number span including missing gaps, this caps
    /// how many occupied packet slots may be buffered simultaneously. When exceeded, the oldest
    /// buffered packets are retired.
    pub fn with_max_buffered_packets(mut self, max_packets: usize) -> Self {
        self.max_buffered_packets = Some(max_packets);
        self
    }

    /// Sets the maximum total RTP payload bytes held across all buffered packets at once.
    ///
    /// When enabled, admitted packet payloads and header extension values are copied into compact
    /// [`Bytes`] allocations so buffered packets cannot keep larger transport receive buffers
    /// alive. A packet whose own payload exceeds `max_bytes` is dropped on arrival without
    /// copying; otherwise the oldest buffered packets are retired until total buffered payload
    /// bytes stay within `max_bytes`.
    pub fn with_max_buffered_bytes(mut self, max_bytes: usize) -> Self {
        self.max_buffered_bytes = Some(max_bytes);
        self
    }

    /// Sets the maximum total RTP payload bytes of one sample, checked before depacketizing.
    ///
    /// Every codec benefits from this check because packets belonging to an oversized sample are
    /// dropped and counted in [`Sample::prev_dropped_packets`] before [`Depacketizer`] allocates
    /// or reassembles anything for them.
    pub fn with_max_sample_payload_bytes(mut self, max_bytes: usize) -> Self {
        self.max_sample_payload_bytes = Some(max_bytes);
        self
    }

    /// Sets the maximum number of distinct media RTP timestamps buffered in flight at once.
    ///
    /// Padding-only packets are excluded. When a newer packet pushes the count past
    /// `max_timestamps`, the oldest buffered packets are retired.
    pub fn with_max_timestamps(mut self, max_timestamps: usize) -> Self {
        self.max_timestamps = Some(max_timestamps);
        self
    }

    /// Sets the maximum number of assembled samples kept in the prepared queue before [`Self::pop`].
    ///
    /// When full, the oldest prepared sample is dropped to make room for the newest one, carrying
    /// its drop counters forward to the next sample.
    pub fn with_max_prepared_samples(mut self, max_samples: usize) -> Self {
        self.max_prepared_samples = Some(max_samples);
        self
    }

    /// Sets how long an in-flight sample may stay buffered after its first packet arrives.
    ///
    /// Age is measured strictly from the `now: Instant` passed to [`Self::push`] and
    /// [`Self::pop`], without reading a system clock. Duplicate packets and later fragments of the
    /// same RTP timestamp do not extend its deadline. Once elapsed (`>= max_age`), buffered
    /// packets of the expired sample are dropped without emitting a partial sample.
    pub fn with_max_sample_age(mut self, max_age: Duration) -> Self {
        self.max_sample_age = Some(max_age);
        self
    }

    fn too_old(&self, location: &SampleSequenceLocation) -> bool {
        if self.max_late_timestamp == 0 {
            return false;
        }

        // A gap immediately after a drained window has no timestamp of its
        // own. Age it against the last emitted media until the gap is gone.
        let gap_timestamp = if self.require_tail && self.buffer[location.head as usize].is_none() {
            self.last_sample_timestamp
        } else {
            None
        };
        let mut found_head: Option<u32> = None;
        let mut found_tail: Option<u32> = None;

        let mut i = location.head;
        while i != location.tail {
            if let Some(packet) = self.buffer[i as usize].as_ref().filter(|p| !is_padding(p)) {
                found_head = gap_timestamp.or(Some(packet.header.timestamp));
                break;
            }
            i = i.wrapping_add(1);
        }

        if found_head.is_none() {
            return false;
        }

        let mut i = location.tail.wrapping_sub(1);
        while i != location.head {
            if let Some(packet) = self.buffer[i as usize].as_ref().filter(|p| !is_padding(p)) {
                found_tail = Some(packet.header.timestamp);
                break;
            }
            i = i.wrapping_sub(1);
        }

        if found_tail.is_none() {
            return false;
        }

        found_tail.unwrap().wrapping_sub(found_head.unwrap()) > self.max_late_timestamp
    }

    /// Returns the timestamp associated with a given sample location
    fn fetch_timestamp(&self, location: &SampleSequenceLocation) -> Option<u32> {
        if location.empty() {
            None
        } else {
            Some(
                (self.buffer[location.head as usize])
                    .as_ref()?
                    .header
                    .timestamp,
            )
        }
    }

    fn store_packet(&mut self, now: Instant, i: u16, p: Packet) {
        if !is_padding(&p) {
            let expired = self.aged_expired_timestamp == Some(p.header.timestamp);
            if let Some(entry) = self
                .in_flight
                .iter_mut()
                .find(|entry| entry.timestamp == p.header.timestamp)
            {
                entry.packets += 1;
                entry.expired |= expired;
            } else {
                self.in_flight.push(InFlightTimestamp {
                    timestamp: p.header.timestamp,
                    packets: 1,
                    first_seen: now,
                    expired,
                });
            }
        }
        self.release_packet(i);
        self.buffered_packets += 1;
        self.buffered_payload_bytes += p.payload.len();
        self.buffer[i as usize] = Some(p);
    }

    fn release_packet(&mut self, i: u16) {
        if let Some(packet) = self.buffer[i as usize].take() {
            self.buffered_packets -= 1;
            self.buffered_payload_bytes -= packet.payload.len();
            if !is_padding(&packet)
                && let Some(pos) = self
                    .in_flight
                    .iter()
                    .position(|entry| entry.timestamp == packet.header.timestamp)
            {
                self.in_flight[pos].packets -= 1;
                if self.in_flight[pos].packets == 0 {
                    self.in_flight.remove(pos);
                }
            }
        }
    }

    fn update_head_gap(&mut self, now: Instant) {
        if self.max_sample_age.is_none() {
            return;
        }
        if self.filled.has_data() && self.buffer[self.filled.head as usize].is_none() {
            self.head_gap_since.get_or_insert(now);
        } else {
            self.head_gap_since = None;
        }
    }

    fn expire_aged_samples(&mut self, now: Instant) {
        let Some(max_age) = self.max_sample_age else {
            return;
        };
        self.purge_consumed_buffers();
        let mut retired_expired_packet = false;
        loop {
            self.discard_expired_remainder();
            self.update_head_gap(now);
            if self.filled.empty() {
                break;
            }
            let has_expired_packet = self.in_flight.iter().any(|entry| {
                entry.expired || now.saturating_duration_since(entry.first_seen) >= max_age
            });
            let head = self.filled.head;
            if let Some(packet) = &self.buffer[head as usize] {
                if !has_expired_packet {
                    break;
                }
                retired_expired_packet = true;
                if !is_padding(packet) {
                    if !self
                        .depacketizer
                        .is_partition_tail(packet.header.marker, &packet.payload)
                    {
                        self.expired_timestamp = Some(packet.header.timestamp);
                        self.aged_expired_timestamp = Some(packet.header.timestamp);
                    } else if self.aged_expired_timestamp == Some(packet.header.timestamp) {
                        self.aged_expired_timestamp = None;
                    }
                    self.dropped_packets = self.dropped_packets.saturating_add(1);
                }
                self.release_packet(head);
            } else {
                let expired_gap = self
                    .head_gap_since
                    .is_some_and(|since| now.saturating_duration_since(since) >= max_age);
                if !has_expired_packet && !expired_gap && !retired_expired_packet {
                    break;
                }
                self.dropped_packets = self.dropped_packets.saturating_add(1);
            }
            self.filled.head = head.wrapping_add(1);
            self.committed_head = true;
            self.aged_out_head = true;
            self.active = self.filled;
        }
        self.update_head_gap(now);
    }

    /// Clears all buffers that have already been consumed by
    /// popping.
    fn purge_consumed_buffers(&mut self) {
        while self.filled.has_data() && self.active.compare(self.filled.head) == Comparison::Before
        {
            self.release_packet(self.filled.head);
            self.filled.head = self.filled.head.wrapping_add(1);
        }
    }

    /// Clears all buffers that have already been consumed
    /// during a sample building method.
    fn purge_consumed_location(&mut self, consume: &SampleSequenceLocation, force_consume: bool) {
        if !self.filled.has_data() {
            return;
        }
        match consume.compare(self.filled.head) {
            Comparison::Inside if force_consume => {
                self.release_packet(self.filled.head);
                self.filled.head = self.filled.head.wrapping_add(1);
            }
            Comparison::Before => {
                self.release_packet(self.filled.head);
                self.filled.head = self.filled.head.wrapping_add(1);
            }
            _ => {}
        }
    }

    /// A later slice can satisfy both partition checks on its own. Once a
    /// media packet expires, discard the rest of that timestamp through its
    /// tail. Stop at holes so normal lateness bounds still apply to them.
    fn discard_expired_remainder(&mut self) {
        while let Some(timestamp) = self.expired_timestamp {
            if self.filled.empty() {
                break;
            }
            let head = self.filled.head;
            let Some(packet) = &self.buffer[head as usize] else {
                break;
            };
            if !is_padding(packet) {
                if packet.header.timestamp != timestamp {
                    self.expired_timestamp = None;
                    if self.aged_expired_timestamp == Some(timestamp) {
                        self.aged_expired_timestamp = None;
                    }
                    break;
                }
                if self
                    .depacketizer
                    .is_partition_tail(packet.header.marker, &packet.payload)
                {
                    self.expired_timestamp = None;
                    if self.aged_expired_timestamp == Some(timestamp) {
                        self.aged_expired_timestamp = None;
                    }
                }
                self.dropped_packets = self.dropped_packets.saturating_add(1);
            }
            self.release_packet(head);
            self.filled.head = head.wrapping_add(1);
            self.committed_head = true;
            self.active = self.filled;
        }
    }

    /// Flushes all buffers that are already consumed or those buffers
    /// that are too late to consume.
    fn purge_buffers(&mut self, now: Instant) {
        self.expire_aged_samples(now);
        self.purge_consumed_buffers();

        // Once timestamps expire, retire head holes until a packet can be aged again.
        let mut purging_expired_timestamp = false;
        loop {
            self.discard_expired_remainder();
            if self.filled.empty() {
                break;
            }
            let too_old = self.too_old(&self.filled);
            let over_packets = self
                .max_buffered_packets
                .is_some_and(|max| self.buffered_packets > max);
            let over_bytes = self
                .max_buffered_bytes
                .is_some_and(|max| self.buffered_payload_bytes > max);
            let over_timestamps = self
                .max_timestamps
                .is_some_and(|max| self.in_flight.len() > max);
            let over_limit = over_packets || over_bytes || over_timestamps;
            let expired_hole =
                purging_expired_timestamp && self.buffer[self.filled.head as usize].is_none();
            if !too_old && self.filled.count() <= self.max_late && !over_limit && !expired_hole {
                break;
            }
            purging_expired_timestamp |= too_old || over_limit;
            if self.active.empty() {
                // refill the active based on the filled packets
                self.active = self.filled;
            }

            if self.active.has_data() && (self.active.head == self.filled.head) {
                // attempt to force the active packet to be consumed even though
                // outstanding data may be pending arrival
                let head = self.filled.head;
                let err = match self.build_sample(now, true) {
                    Ok(_) => continue,
                    Err(e) => e,
                };
                // Padding or a failed assembly may already have advanced the cursor.
                if self.filled.head != head && !matches!(err, BuildError::InvalidPartition(_)) {
                    continue;
                }

                if self.require_tail
                    && let Some(packet) = self.buffer[head as usize]
                        .as_ref()
                        .filter(|p| !is_padding(p))
                {
                    // Retire this packet and any remaining slices together.
                    self.expired_timestamp = Some(packet.header.timestamp);
                    continue;
                }

                if !matches!(err, BuildError::InvalidPartition(_)) {
                    // In the InvalidPartition case `build_sample` will have already adjusted `dropped_packets`.
                    self.dropped_packets = self.dropped_packets.saturating_add(1);
                }

                // could not build the sample so drop it
                self.active.head = self.active.head.wrapping_add(1);
            }

            self.release_packet(self.filled.head);
            self.filled.head = self.filled.head.wrapping_add(1);
            self.committed_head = true;
        }
        self.update_head_gap(now);
    }

    /// Adds an RTP Packet to self's buffer.
    ///
    /// Push does not copy the input unless [`Self::with_max_buffered_bytes`] is set.
    /// If you wish to reuse this memory otherwise, make sure to copy before calling push.
    pub fn push(&mut self, now: Instant, mut p: Packet) {
        self.expire_aged_samples(now);
        if self.ssrc.is_some_and(|ssrc| p.header.ssrc != ssrc) {
            return;
        }
        let sequence_number = p.header.sequence_number;
        // Compare within the RTP half-space, including when the window is
        // empty and its head still points one past the last retired packet.
        let preserve_head = (self.require_tail || self.aged_out_head) && self.committed_head;
        if preserve_head && sequence_number.wrapping_sub(self.filled.head) >= 1 << 15 {
            return;
        }
        let cannot_fit = self.max_buffered_packets == Some(0)
            || self
                .max_buffered_bytes
                .is_some_and(|max| p.payload.len() > max)
            || (self.max_timestamps == Some(0) && !is_padding(&p));
        if cannot_fit {
            if self.filled.empty() && (!preserve_head || sequence_number == self.filled.head) {
                if !is_padding(&p) {
                    if self.require_tail
                        && !self
                            .depacketizer
                            .is_partition_tail(p.header.marker, &p.payload)
                    {
                        self.expired_timestamp = Some(p.header.timestamp);
                    }
                    self.dropped_packets = self.dropped_packets.saturating_add(1);
                }
                if preserve_head {
                    self.filled.head = sequence_number.wrapping_add(1);
                    self.filled.tail = self.filled.head;
                }
            }
            return;
        }
        if self.max_buffered_bytes.is_some() {
            p.payload = Bytes::copy_from_slice(&p.payload);
            for ext in &mut p.header.extensions {
                ext.payload = Bytes::copy_from_slice(&ext.payload);
            }
            p.header.csrc.shrink_to_fit();
            p.header.extensions.shrink_to_fit();
        }
        self.store_packet(now, sequence_number, p);
        match self.filled.compare(sequence_number) {
            Comparison::Void => {
                // After a completed sample, preserve missing sequence numbers
                // even across an empty window. A marked NAL may be only the
                // final slice of a multi-packet access unit (RFC 6184 §5.1).
                if !preserve_head {
                    self.filled.head = sequence_number;
                }
                self.filled.tail = sequence_number.wrapping_add(1);
            }
            Comparison::Before => {
                self.filled.head = sequence_number;
            }
            Comparison::After => {
                self.filled.tail = sequence_number.wrapping_add(1);
            }
            _ => {}
        }
        self.purge_buffers(now);
    }

    fn retire_leading_padding(&mut self) {
        let window = if self.active.empty() {
            self.filled
        } else {
            self.active
        };
        let mut head = window.head;
        while window.compare(head) == Comparison::Inside
            && self.buffer[head as usize].as_ref().is_some_and(is_padding)
        {
            head = head.wrapping_add(1);
        }
        // An isolated padding packet may precede an out-of-order FU start.
        // Retire the prefix only once the next media partition has a head.
        if head != window.head
            && window.compare(head) == Comparison::Inside
            && self.buffer[head as usize]
                .as_ref()
                .is_some_and(|packet| self.depacketizer.is_partition_head(&packet.payload))
        {
            let mut i = window.head;
            while i != head {
                self.release_packet(i);
                if self.filled.head == i {
                    self.filled.head = i.wrapping_add(1);
                }
                i = i.wrapping_add(1);
            }
            if self.active.has_data() {
                self.active.head = head;
            }
        }
    }

    /// Creates a sample from a valid collection of RTP Packets by
    /// walking forwards building a sample if everything looks good clear and
    /// update buffer+values
    fn build_sample(
        &mut self,
        now: Instant,
        purging_buffers: bool,
    ) -> Result<SampleSequenceLocation, BuildError> {
        if self.active.has_data() && self.filled.compare(self.active.tail) == Comparison::Inside {
            self.active.tail = self.filled.tail;
        }
        self.retire_leading_padding();
        if self.active.empty() {
            // A marker may arrive before its partition head. Do not commit the
            // initial read position until reordering supplies that head.
            if self.buffer[self.filled.head as usize]
                .as_ref()
                .is_some_and(|packet| {
                    is_padding(packet)
                        || (self.require_tail
                            && !self.depacketizer.is_partition_head(&packet.payload))
                })
            {
                return Err(BuildError::GapInSegment);
            }
            self.active = self.filled;
        }

        if self.active.empty() {
            return Err(BuildError::NoActiveSegment);
        }

        let mut consume = SampleSequenceLocation::new();
        let mut complete = false;

        let mut i = self.active.head;
        // `self.active` isn't modified in the loop, fetch the timestamp once and cache it.
        let head_timestamp = self.fetch_timestamp(&self.active);
        while let Some(ref packet) = self.buffer[i as usize] {
            if self.active.compare(i) == Comparison::After {
                break;
            }
            if is_padding(packet) {
                i = i.wrapping_add(1);
                continue;
            }
            let is_same_timestamp = head_timestamp.map(|t| packet.header.timestamp == t);
            let is_different_timestamp = is_same_timestamp.map(std::ops::Not::not);
            let is_partition_tail = self
                .depacketizer
                .is_partition_tail(packet.header.marker, &packet.payload);

            // If the timestamp is not the same it might be because the next packet is both a start
            // and end of the next partition in which case a sample should be generated now. This
            // can happen when padding packets are used .e.g:
            //
            // p1(t=1), p2(t=1), p3(t=1), p4(t=2, marker=true, start=true)
            //
            // In thic case the generated sample should be p1 through p3, but excluding p4 which is
            // its own sample.
            if is_partition_tail && is_same_timestamp.unwrap_or(true) {
                consume.head = self.active.head;
                consume.tail = i.wrapping_add(1);
                complete = true;
                break;
            }

            if is_different_timestamp.unwrap_or(false) {
                consume.head = self.active.head;
                consume.tail = i;
                break;
            }
            i = i.wrapping_add(1);
        }

        if consume.empty() {
            return Err(BuildError::NothingToConsume);
        }

        if self.require_tail && !complete {
            return Err(BuildError::PendingTimestampPacket);
        }

        let sample_timestamp = self.fetch_timestamp(&self.active).unwrap_or(0);
        // The exclusive tail wraps to zero after RTP sequence number 65535.
        let following = SampleSequenceLocation {
            head: consume.tail,
            tail: self.active.tail,
        };
        // Duration mode waits for actual media. A gap may still contain the
        // next timestamp, so only forced assembly may search beyond it.
        let after_timestamp = following
            .range(&self.buffer)
            .take_while(|packet| purging_buffers || packet.is_some())
            .flatten()
            .find(|p| !is_padding(p))
            .map(|p| p.header.timestamp);
        if !purging_buffers && after_timestamp.is_none() {
            return Err(BuildError::PendingTimestampPacket);
        }

        // prior to decoding all the packets, check if this packet
        // would end being disposed anyway
        let head_payload = self.buffer[consume.head as usize]
            .as_ref()
            .map(|p| &p.payload)
            .ok_or(BuildError::GapInSegment)?;
        if !self.depacketizer.is_partition_head(head_payload) {
            if self.require_tail {
                return Err(BuildError::GapInSegment);
            }
            // libWebRTC will sometimes send several empty padding packets to smooth out send
            // rate. These packets don't carry any media payloads.
            let is_padding = consume.range(&self.buffer).all(|p| {
                p.map(|p| {
                    self.last_sample_timestamp == Some(p.header.timestamp) && p.payload.is_empty()
                })
                .unwrap_or(false)
            });

            self.dropped_packets = self.dropped_packets.saturating_add(consume.count());
            if is_padding {
                self.padding_packets = self.padding_packets.saturating_add(consume.count());
            }
            self.purge_consumed_location(&consume, true);
            self.purge_consumed_buffers();

            self.active.head = consume.tail;
            return Err(BuildError::InvalidPartition(consume));
        }

        // the head set of packets is now fully consumed
        self.active.head = consume.tail;

        // Assembly can fail after invoking the head handler. Retire this
        // range once on either outcome so a later pop cannot replay it.
        let result = self.assemble_frames(&consume);
        // After an error too, or the next sample could continue a fragment of this one.
        let finished = self.depacketizer.finish_sample();
        let result = result.and_then(|frames| match finished {
            Err(_) if self.require_tail => Err(BuildError::DepacketizerFailed),
            _ => Ok(frames),
        });
        self.committed_head = true;
        self.purge_consumed_location(&consume, true);
        self.purge_consumed_buffers();

        // Unlike duration-oriented pop, a complete partition can consume the
        // entire active window. Do not refill it from already consumed packets.
        if self.require_tail || result.is_err() {
            while self.filled.has_data()
                && matches!(
                    consume.compare(self.filled.head),
                    Comparison::Before | Comparison::Inside
                )
            {
                self.purge_consumed_location(&consume, true);
            }
        }
        self.update_head_gap(now);

        let frames = result.inspect_err(|_| {
            self.dropped_packets = self.dropped_packets.saturating_add(consume.count());
        })?;
        if frames.is_empty() {
            self.dropped_packets = self.dropped_packets.saturating_add(consume.count());
        }
        let mut timestamp = sample_timestamp;
        let mut left = frames.len();
        for (frame, metadata) in frames {
            left -= 1;
            // The next packet tells how long the last frame is.
            let samples = match after_timestamp {
                Some(after) if left == 0 => {
                    let total = after.wrapping_sub(sample_timestamp);
                    let elapsed = timestamp.wrapping_sub(sample_timestamp);
                    total.checked_sub(elapsed).unwrap_or(frame.samples)
                }
                _ => frame.samples,
            };

            let sample = Sample {
                data: frame.data,
                timestamp: now,
                duration: Duration::from_secs_f64((samples as f64) / (self.sample_rate as f64)),
                packet_timestamp: timestamp,
                prev_dropped_packets: std::mem::take(&mut self.dropped_packets),
                prev_padding_packets: std::mem::take(&mut self.padding_packets),
            };
            self.enqueue_prepared_sample(sample, metadata);
            timestamp = timestamp.wrapping_add(frame.samples);
        }
        self.last_sample_timestamp = Some(sample_timestamp);

        Ok(consume)
    }

    fn enqueue_prepared_sample(&mut self, mut sample: Sample, metadata: Option<M>) {
        if let Some(max_samples) = self.max_prepared_samples {
            if max_samples == 0 {
                self.dropped_packets = self
                    .dropped_packets
                    .saturating_add(sample.prev_dropped_packets);
                self.padding_packets = self
                    .padding_packets
                    .saturating_add(sample.prev_padding_packets);
                return;
            }
            while usize::from(self.prepared.count()) >= max_samples {
                if let Some((evicted, _)) =
                    self.prepared_samples[self.prepared.head as usize].take()
                {
                    self.prepared.head = self.prepared.head.wrapping_add(1);
                    if self.prepared.has_data()
                        && let Some((next, _)) =
                            self.prepared_samples[self.prepared.head as usize].as_mut()
                    {
                        next.prev_dropped_packets = next
                            .prev_dropped_packets
                            .saturating_add(evicted.prev_dropped_packets);
                        next.prev_padding_packets = next
                            .prev_padding_packets
                            .saturating_add(evicted.prev_padding_packets);
                    } else {
                        sample.prev_dropped_packets = sample
                            .prev_dropped_packets
                            .saturating_add(evicted.prev_dropped_packets);
                        sample.prev_padding_packets = sample
                            .prev_padding_packets
                            .saturating_add(evicted.prev_padding_packets);
                    }
                } else {
                    self.prepared.head = self.prepared.head.wrapping_add(1);
                }
            }
        }
        self.prepared_samples[self.prepared.tail as usize] = Some((sample, metadata));
        self.prepared.tail = self.prepared.tail.wrapping_add(1);
    }

    /// The frames in the packets of one partition, each with the metadata of the packet it
    /// starts in.
    fn assemble_frames(
        &mut self,
        consume: &SampleSequenceLocation,
    ) -> Result<Vec<(Frame, Option<M>)>, BuildError> {
        if let Some(max_bytes) = self.max_sample_payload_bytes {
            let mut sample_payload_bytes = 0usize;
            for packet in consume.range(&self.buffer) {
                let packet = packet.ok_or(BuildError::GapInSegment)?;
                if is_padding(packet) {
                    continue;
                }
                sample_payload_bytes = sample_payload_bytes
                    .checked_add(packet.payload.len())
                    .ok_or(BuildError::DepacketizerFailed)?;
                if sample_payload_bytes > max_bytes {
                    return Err(BuildError::DepacketizerFailed);
                }
            }
        }

        // For the common single-packet sample (all audio, and any frame that fits one RTP
        // packet) hand back the depacketized `Bytes` directly — it is refcounted, so no copy is
        // needed. Only multi-packet samples require concatenation, and even then
        // `Bytes::from(data)` reuses the `Vec`'s buffer instead of copying it a second time.
        if consume.count() == 1 {
            let packet = self.buffer[consume.head as usize]
                .as_ref()
                .ok_or(BuildError::GapInSegment)?;
            let frames = self
                .depacketizer
                .depacketize_frames(&packet.payload)
                .map_err(|_| BuildError::DepacketizerFailed)?;
            return Ok(frames
                .into_iter()
                .map(|frame| {
                    let metadata = (self.packet_head_handler)(&self.depacketizer, packet);
                    (frame, Some(metadata))
                })
                .collect());
        }

        let mut frames: Vec<(Vec<u8>, u32, Option<M>)> = vec![];
        let mut only_padding = true;
        for packet in consume.range(&self.buffer) {
            let packet = packet.ok_or(BuildError::GapInSegment)?;
            // RTP padding occupies a sequence number but has no codec data.
            if is_padding(packet) {
                continue;
            }
            only_padding = false;

            let payload = self
                .depacketizer
                .depacketize_frames(&packet.payload)
                .map_err(|_| BuildError::DepacketizerFailed)?;
            for (i, frame) in payload.into_iter().enumerate() {
                match frames.last_mut() {
                    // The first frame of a payload continues the one before it.
                    Some((data, samples, _)) if i == 0 => {
                        data.extend_from_slice(&frame.data);
                        if frame.samples != 0 {
                            *samples = frame.samples;
                        }
                    }
                    _ => {
                        let metadata = (self.packet_head_handler)(&self.depacketizer, packet);
                        frames.push((frame.data.to_vec(), frame.samples, Some(metadata)));
                    }
                }
            }
        }
        if only_padding {
            frames.push((vec![], 0, None));
        }
        Ok(frames
            .into_iter()
            .map(|(data, samples, metadata)| (Frame::new(data.into(), samples), metadata))
            .collect())
    }

    /// Compiles pushed RTP packets into media samples and then
    /// returns the next valid sample (or None if no sample is compiled).
    ///
    /// One packet can give several samples, so call this until it returns `None`.
    pub fn pop(&mut self, now: Instant) -> Option<Sample> {
        self.pop_with_metadata(now).map(|(sample, _)| sample)
    }

    /// Returns the next valid sample and its owned first-packet metadata.
    ///
    /// Samples prepared during [`Self::push`] retain their own metadata.
    ///
    /// One packet can give several samples, so call this until it returns `None`.
    pub fn pop_with_metadata(&mut self, now: Instant) -> Option<(Sample, Option<M>)> {
        self.expire_aged_samples(now);
        // A packet can also have no frame, and then the next one may have some. The same goes for a
        // sample that was dropped, whose packets are gone.
        while self.prepared.empty()
            && matches!(
                self.build_sample(now, self.require_tail),
                Ok(_) | Err(BuildError::DepacketizerFailed)
            )
        {}

        if self.prepared.empty() {
            return None;
        }
        let result = self.prepared_samples[self.prepared.head as usize].take();
        self.prepared.head = self.prepared.head.wrapping_add(1);
        result
    }

    /// Compiles pushed RTP packets into media samples and then
    /// returns the next valid sample with its associated RTP timestamp (or `None` if
    /// no sample is compiled).
    ///
    /// One packet can give several samples, so call this until it returns `None`.
    pub fn pop_with_timestamp(&mut self, now: Instant) -> Option<(Sample, u32)> {
        if let Some(sample) = self.pop(now) {
            let timestamp = sample.packet_timestamp;
            Some((sample, timestamp))
        } else {
            None
        }
    }
}

// Computes the distance between two sequence numbers
/*pub(crate) fn seqnum_distance(head: u16, tail: u16) -> u16 {
    if head > tail {
        head.wrapping_add(tail)
    } else {
        tail - head
    }
}*/

pub(crate) fn seqnum_distance(x: u16, y: u16) -> u16 {
    let diff = x.wrapping_sub(y);
    if diff > 0xFFFF / 2 {
        0xFFFF - diff + 1
    } else {
        diff
    }
}

#[derive(Debug)]
enum BuildError {
    /// There's no active segment of RTP packets to consider yet.
    NoActiveSegment,

    /// No sample partition could be found in the active segment.
    NothingToConsume,

    /// A segment to consume was identified, but a subsequent packet is needed to determine the
    /// duration of the sample.
    PendingTimestampPacket,

    /// The active segment's head was not aligned with a sample partition head. Some packets were
    /// dropped.
    InvalidPartition(SampleSequenceLocation),

    /// There was a gap in the active segment because of one or more missing RTP packets.
    GapInSegment,

    /// We failed to depacketize an RTP packet, or a complete sample lacks the last fragment of a unit.
    DepacketizerFailed,
}
