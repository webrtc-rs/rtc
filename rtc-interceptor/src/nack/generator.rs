//! NACK Generator Interceptor - Generates NACK requests for missing packets.

use super::receive_log::ReceiveLog;
use super::retry::{MissingPackets, RoundTripTime};
use super::stream_supports_nack;
use crate::stream_info::StreamInfo;
use crate::{
    Attribute, AttributedPacket, Interceptor, Packet, Role, TaggedInterceptorEvent, TaggedPacket,
};
use rtcp::transport_feedbacks::transport_layer_nack::{
    TransportLayerNack, nack_pairs_from_sequence_numbers,
};
use sansio::Protocol;
use shared::TransportContext;
use shared::error::Error;
use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

/// How often a packet is requested before it is given up, as in libwebrtc.
const DEFAULT_MAX_NACKS_PER_PACKET: u16 = 100;

/// Builder for the NackGeneratorInterceptor.
///
/// # Example
///
/// ```
/// use rtc_interceptor::{Slot, Registry, NackGeneratorBuilder};
///
/// let chain = Registry::new()
///     .with(Slot::NackGenerator, NackGeneratorBuilder::new()
///         .with_size(512)
///         .with_skip_last_n(2)
///         .build())
///     .build()
///     .unwrap();
/// ```
pub struct NackGeneratorBuilder {
    /// Size of the receive log (must be power of 2: 64, 128, ..., 32768).
    size: u16,
    /// Interval between NACK generation cycles, or `None` to follow the round-trip time.
    interval: Option<Duration>,
    /// Number of most recent packets to skip when generating NACKs.
    skip_last_n: u16,
    /// Maximum number of NACKs to send per missing packet (0 = unlimited).
    max_nacks_per_packet: u16,
}

impl Default for NackGeneratorBuilder {
    fn default() -> Self {
        Self {
            size: 512,
            interval: None,
            skip_last_n: 0,
            max_nacks_per_packet: DEFAULT_MAX_NACKS_PER_PACKET,
        }
    }
}

impl NackGeneratorBuilder {
    /// Create a new builder with default settings.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the size of the receive log.
    ///
    /// Size must be a power of 2 between 64 and 32768 (inclusive).
    pub fn with_size(mut self, size: u16) -> Self {
        self.size = size;
        self
    }

    /// Request missing packets in cycles of a fixed length.
    ///
    /// Without this, a packet is requested as soon as it is missed, and again when the round-trip
    /// time has passed without an answer (RFC 4588 section 6.3). That time is measured from
    /// requests to the RTX packets that answer them. Until there has been one, a request is repeated
    /// after 100 ms.
    pub fn with_interval(mut self, interval: Duration) -> Self {
        self.interval = Some(interval);
        self
    }

    /// Set the number of most recent packets to skip when generating NACKs.
    ///
    /// This helps avoid generating NACKs for packets that are simply delayed
    /// and haven't arrived yet.
    pub fn with_skip_last_n(mut self, skip_last_n: u16) -> Self {
        self.skip_last_n = skip_last_n;
        self
    }

    /// Set the maximum number of NACKs to send per missing packet.
    ///
    /// The default is 100. Set to 0 for unlimited NACKs.
    pub fn with_max_nacks_per_packet(mut self, max: u16) -> Self {
        self.max_nacks_per_packet = max;
        self
    }

    /// Build the interceptor.
    pub fn build(self) -> NackGeneratorInterceptor {
        NackGeneratorInterceptor::new(
            self.size,
            self.interval,
            self.skip_last_n,
            self.max_nacks_per_packet,
        )
    }
}

/// Interceptor that generates NACK requests for missing RTP packets.
///
/// This interceptor monitors incoming RTP packets on remote streams,
/// tracks which sequence numbers have been received, and generates RTCP
/// TransportLayerNack packets for missing sequences.
///
/// Nothing is requested on the RTX and FEC streams themselves: "NACKs MUST be sent only for the
/// original RTP stream" (RFC 4588 section 6.3).
///
/// # Where this belongs in the chain
///
/// At [`Slot::NackGenerator`](crate::Slot::NackGenerator), after what recovers packets and before
/// what delays them. It takes [`RtxReceiverInterceptor`](crate::RtxReceiverInterceptor) on its wire
/// side to notice that a packet has come as RTX.
pub struct NackGeneratorInterceptor {
    /// Configuration
    size: u16,
    interval: Option<Duration>,
    skip_last_n: u16,
    max_nacks_per_packet: u16,

    /// Next timeout for NACK generation
    next_timeout: Option<Instant>,

    /// Sender SSRC for NACK packets
    sender_ssrc: u32,

    /// Receive logs per remote stream SSRC
    receive_logs: HashMap<u32, ReceiveLog>,

    /// The SSRCs of RTX and FEC streams, with that of the media they repair.
    repair_streams: HashMap<u32, u32>,

    /// Without a fixed interval: the packets that are requested, per remote stream SSRC.
    missing: HashMap<u32, MissingPackets>,
    /// Without a fixed interval: how long the answer to a request takes.
    round_trip_time: RoundTripTime,

    /// With a fixed interval: NACK count per (SSRC, sequence number) for max_nacks_per_packet
    /// limiting
    nack_counts: HashMap<u32, HashMap<u16, u16>>,

    /// Queue for outgoing NACK packets
    write_queue: VecDeque<TaggedPacket>,
    /// Inbound packets ready for the next interceptor.
    read_queue: VecDeque<TaggedPacket>,
}

impl NackGeneratorInterceptor {
    fn new(
        size: u16,
        interval: Option<Duration>,
        skip_last_n: u16,
        max_nacks_per_packet: u16,
    ) -> Self {
        Self {
            read_queue: VecDeque::new(),
            size,
            interval,
            skip_last_n,
            max_nacks_per_packet,
            next_timeout: None,
            sender_ssrc: rand::random(),
            receive_logs: HashMap::new(),
            repair_streams: HashMap::new(),
            missing: HashMap::new(),
            round_trip_time: RoundTripTime::default(),
            nack_counts: HashMap::new(),
            write_queue: VecDeque::new(),
        }
    }

    /// A packet of `ssrc` was added to its log, without a fixed interval: request what it shows to
    /// be missing.
    fn follow_arrival(&mut self, ssrc: u32, sequence_number: u16, is_rtx: bool, now: Instant) {
        let Some(receive_log) = self.receive_logs.get(&ssrc) else {
            return;
        };
        let missing = self
            .missing
            .entry(ssrc)
            .or_insert_with(|| MissingPackets::new(sequence_number));

        let answered = missing.arrived(sequence_number);
        if let Some(request) = &answered
            && is_rtx
        {
            self.round_trip_time.answered(request, now);
        }
        let new = missing.request_new(
            receive_log,
            self.skip_last_n,
            self.max_nacks_per_packet,
            now,
        );
        if answered.is_some() || !new.is_empty() {
            self.queue_nack(ssrc, &new, now);
            self.schedule_retry();
        }
    }

    /// Repeat the requests that have had no answer in time, without a fixed interval.
    fn repeat_requests(&mut self, now: Instant) {
        let retry_after = self.round_trip_time.retry_after();
        let mut nacks = Vec::new();
        for (&ssrc, missing) in &mut self.missing {
            if let Some(receive_log) = self.receive_logs.get(&ssrc) {
                let again =
                    missing.request_again(receive_log, retry_after, self.max_nacks_per_packet, now);
                nacks.push((ssrc, again));
            }
        }
        for (ssrc, again) in nacks {
            self.queue_nack(ssrc, &again, now);
        }
        self.schedule_retry();
    }

    /// Forget what is known of a stream.
    fn stop_requests(&mut self, ssrc: u32) {
        self.receive_logs.remove(&ssrc);
        self.nack_counts.remove(&ssrc);
        if self.missing.remove(&ssrc).is_some() {
            self.schedule_retry();
        }
    }

    fn schedule_retry(&mut self) {
        let retry_after = self.round_trip_time.retry_after();
        self.next_timeout = self
            .missing
            .values()
            .filter_map(|missing| missing.next_retry(retry_after))
            .min();
    }

    fn queue_nack(&mut self, media_ssrc: u32, sequence_numbers: &[u16], now: Instant) {
        if sequence_numbers.is_empty() {
            return;
        }
        let nack = TransportLayerNack::default()
            .with_sender_ssrc(self.sender_ssrc)
            .with_media_ssrc(media_ssrc)
            .with_nacks(nack_pairs_from_sequence_numbers(sequence_numbers));
        self.write_queue.push_back(TaggedPacket::new(
            now,
            TransportContext::default(),
            AttributedPacket::new(Packet::Rtcp(vec![Box::new(nack)])),
        ));
    }

    /// Generate NACKs for all streams with missing packets, with a fixed interval.
    fn generate_nacks(&mut self, now: Instant) {
        let mut nacks = Vec::new();
        for (&ssrc, receive_log) in &self.receive_logs {
            let missing = receive_log.missing_seq_numbers(self.skip_last_n);
            if missing.is_empty() {
                // Clear nack counts for this SSRC if no missing packets
                self.nack_counts.remove(&ssrc);
                continue;
            }

            // Initialize nack counts for this SSRC if needed
            let nack_count = self.nack_counts.entry(ssrc).or_default();

            // Filter by max_nacks_per_packet if configured
            let filtered: Vec<u16> = if self.max_nacks_per_packet > 0 {
                missing
                    .iter()
                    .filter(|&&seq| {
                        let count = nack_count.entry(seq).or_insert(0);
                        if *count < self.max_nacks_per_packet {
                            *count += 1;
                            true
                        } else {
                            false
                        }
                    })
                    .copied()
                    .collect()
            } else {
                missing.clone()
            };

            if filtered.is_empty() {
                continue;
            }

            // Clean up nack counts for packets no longer missing
            nack_count.retain(|seq, _| missing.contains(seq));

            nacks.push((ssrc, filtered));
        }
        for (ssrc, filtered) in nacks {
            self.queue_nack(ssrc, &filtered, now);
        }
    }
}

impl Protocol<TaggedPacket, TaggedPacket, TaggedInterceptorEvent> for NackGeneratorInterceptor {
    type Rout = TaggedPacket;
    type Wout = TaggedPacket;
    type Eout = TaggedInterceptorEvent;
    type Error = Error;
    type Time = Instant;

    fn handle_read(&mut self, msg: TaggedPacket) -> Result<(), Self::Error> {
        // Track incoming RTP packets
        if let Packet::Rtp(ref rtp_packet) = msg.message.packet
            && let Some(receive_log) = self.receive_logs.get_mut(&rtp_packet.header.ssrc)
            // The log does not start with a retransmission. It can be of an older packet, as
            // padding, and what is missing between that and the stream was never sent here.
            && (receive_log.is_started() || !msg.message.has(&Attribute::Retransmission))
        {
            let ssrc = rtp_packet.header.ssrc;
            let sequence_number = rtp_packet.header.sequence_number;
            receive_log.add(sequence_number);

            match self.interval {
                // Arm the NACK timer from the first tracked packet's instant. `None` means nothing
                // is scheduled, so the interceptor asks for no wake-up until a stream is actually
                // flowing.
                Some(interval) => {
                    self.next_timeout.get_or_insert(msg.now + interval);
                }
                None => {
                    let is_rtx = msg.message.has(&Attribute::Retransmission);
                    self.follow_arrival(ssrc, sequence_number, is_rtx, msg.now);
                }
            }
        }

        self.read_queue.push_back(msg);

        Ok(())
    }

    fn poll_read(&mut self) -> Option<Self::Rout> {
        self.read_queue.pop_front()
    }

    fn handle_write(&mut self, msg: TaggedPacket) -> Result<(), Self::Error> {
        self.write_queue.push_back(msg);
        Ok(())
    }

    fn poll_write(&mut self) -> Option<TaggedPacket> {
        // First drain generated NACK packets
        if let Some(pkt) = self.write_queue.pop_front() {
            return Some(pkt);
        }
        None
    }

    fn handle_timeout(&mut self, now: Instant) -> Result<(), Error> {
        if let Some(next_timeout) = self.next_timeout
            && now >= next_timeout
        {
            match self.interval {
                Some(interval) => {
                    self.next_timeout = Some(now + interval);
                    self.generate_nacks(now);
                }
                None => self.repeat_requests(now),
            }
        }
        Ok(())
    }

    fn poll_timeout(&mut self) -> Option<Instant> {
        self.next_timeout
    }
}

impl Interceptor for NackGeneratorInterceptor {
    fn roles(&self) -> &'static [Role] {
        &[Role::FindsLoss, Role::GeneratesPackets]
    }

    fn bind_remote_stream(&mut self, info: &StreamInfo) {
        // A repair stream is bound in its own right as well, with the feedback of its media.
        if self.repair_streams.contains_key(&info.ssrc) {
            return;
        }
        self.repair_streams
            .retain(|_, media_ssrc| *media_ssrc != info.ssrc);
        for repair_ssrc in [info.ssrc_rtx, info.ssrc_fec].into_iter().flatten() {
            self.stop_requests(repair_ssrc);
            self.repair_streams.insert(repair_ssrc, info.ssrc);
        }

        if !stream_supports_nack(info) {
            self.stop_requests(info.ssrc);
        } else if !self.receive_logs.contains_key(&info.ssrc)
            && let Some(receive_log) = ReceiveLog::new(self.size)
        {
            self.receive_logs.insert(info.ssrc, receive_log);
        }
    }

    fn unbind_remote_stream(&mut self, info: &StreamInfo) {
        self.stop_requests(info.ssrc);
        self.repair_streams
            .retain(|_, media_ssrc| *media_ssrc != info.ssrc);
    }

    fn bind_local_stream(&mut self, _info: &StreamInfo) {}

    fn unbind_local_stream(&mut self, _info: &StreamInfo) {}
}
