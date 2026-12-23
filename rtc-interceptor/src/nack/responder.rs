//! NACK Responder Interceptor - Responds to NACK requests by retransmitting packets.

use super::send_buffer::SendBuffer;
use super::stream_supports_nack;
use crate::stream_info::StreamInfo;
use crate::{Attribute, AttributedPacket, Packet, TaggedInterceptorEvent, TaggedPacket};
use crate::{Interceptor, Role};
use log::debug;
use sansio::Protocol;
use shared::TransportContext;
use shared::error::Error;
use shared::marshal::MarshalSize;
use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

/// A packet is sent again at most this often, however often it is NACKed. What was sent again can't
/// have been missed much earlier.
const MIN_RETRANSMIT_INTERVAL: Duration = Duration::from_millis(20);

/// What the budget for retransmissions holds for each packet of the send buffer.
const BUDGET_PER_PACKET: usize = 1500;

/// What an RTX packet has in front of the original payload (RFC 4588 section 4).
const RTX_PREFIX_LENGTH: usize = 2;

/// The smallest send buffer that the budget for retransmissions is made for.
const MIN_BUDGET_PACKETS: usize = 64;

/// Builder for the NackResponderInterceptor.
///
/// # Example
///
/// ```
/// use rtc_interceptor::{Slot, Registry, NackResponderBuilder};
///
/// let chain = Registry::new()
///     .with(Slot::NackResponder, NackResponderBuilder::new()
///         .with_size(1024)
///         .build())
///     .build()
///     .unwrap();
/// ```
pub struct NackResponderBuilder {
    /// Size of the send buffer (must be power of 2: 1, 2, 4, ..., 32768).
    size: u16,
}

impl Default for NackResponderBuilder {
    fn default() -> Self {
        Self { size: 1024 }
    }
}

impl NackResponderBuilder {
    /// Create a new builder with default settings.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the size of the send buffer.
    ///
    /// Size must be a power of 2 between 1 and 32768 (inclusive).
    /// Larger buffers can retransmit older packets but use more memory.
    pub fn with_size(mut self, size: u16) -> Self {
        self.size = size;
        self
    }

    /// Build the interceptor.
    pub fn build(self) -> NackResponderInterceptor {
        NackResponderInterceptor::new(self.size)
    }
}

/// Per-stream state for the responder.
struct LocalStream {
    /// Buffer of sent packets for retransmission. `None` while a renegotiation has given up NACK:
    /// the stream is kept for its RTX sequence numbers, which SRTP allows to be used only once.
    send_buffer: Option<SendBuffer>,
    /// Payload type of the stream.
    payload_type: u8,
    /// RTX SSRC for RFC4588 retransmission (if configured).
    ssrc_rtx: Option<u32>,
    /// RTX payload type for RFC4588 retransmission (if configured).
    payload_type_rtx: Option<u8>,
    /// Sequence number counter for RTX packets.
    rtx_sequence_number: u16,
    /// How many bytes may be sent again.
    ///
    /// A NACK is small, but names many packets, and can be repeated, so that a peer could have us
    /// send far more than it does. What is sent earns as much to be sent again, which is enough if
    /// half of it is lost, retransmissions as well. Up to a whole buffer may be sent at once, after
    /// an outage.
    budget: usize,
    max_budget: usize,
}

impl LocalStream {
    fn earn_budget(&mut self, packet: &rtp::Packet) {
        self.budget = (self.budget + packet.marshal_size()).min(self.max_budget);
    }
}

/// Interceptor that responds to NACK requests by retransmitting packets.
///
/// This interceptor buffers outgoing RTP packets on local streams and
/// retransmits them when RTCP TransportLayerNack packets are received.
///
/// # Where this belongs in the chain
///
/// At [`Slot::NackResponder`](crate::Slot::NackResponder), on the application side of the pacer,
/// the TWCC sender and the send history, so that a retransmission is paced, numbered and recorded.
pub struct NackResponderInterceptor {
    /// Configuration
    size: u16,

    /// Send buffers per local stream SSRC
    streams: HashMap<u32, LocalStream>,

    /// Queue for retransmitted packets
    write_queue: VecDeque<TaggedPacket>,
    /// Inbound packets ready for the next interceptor.
    read_queue: VecDeque<TaggedPacket>,
}

impl NackResponderInterceptor {
    fn new(size: u16) -> Self {
        Self {
            read_queue: VecDeque::new(),
            size,
            streams: HashMap::new(),
            write_queue: VecDeque::new(),
        }
    }

    /// Handle a NACK request by queuing retransmissions.
    fn handle_nack(
        &mut self,
        now: Instant,
        nack: &rtcp::transport_feedbacks::transport_layer_nack::TransportLayerNack,
    ) {
        let Some(stream) = self.streams.get_mut(&nack.media_ssrc) else {
            return;
        };
        let Some(send_buffer) = &mut stream.send_buffer else {
            return;
        };

        // Queue retransmissions
        for seq in nack.nacks.iter().flat_map(|nack_pair| *nack_pair) {
            let Some(original_packet) =
                send_buffer.get_to_retransmit(seq, now, MIN_RETRANSMIT_INTERVAL)
            else {
                continue;
            };

            // As an RTX packet it has the original sequence number as well.
            let size = original_packet.marshal_size() + RTX_PREFIX_LENGTH;
            let Some(budget) = stream.budget.checked_sub(size) else {
                debug!(
                    "not retransmitting {} of {}, as too much has been",
                    seq, nack.media_ssrc
                );
                break;
            };
            stream.budget = budget;

            let packet = if let (Some(ssrc_rtx), Some(pt_rtx)) =
                (stream.ssrc_rtx, stream.payload_type_rtx)
            {
                // RFC4588: Create RTX packet
                // - Use RTX SSRC and payload type
                // - Prepend original sequence number (2 bytes big-endian) to payload
                // - Use separate RTX sequence number counter
                let original_seq = original_packet.header.sequence_number;
                let mut rtx_payload = Vec::with_capacity(2 + original_packet.payload.len());
                rtx_payload.extend_from_slice(&original_seq.to_be_bytes());
                rtx_payload.extend_from_slice(&original_packet.payload);

                let rtx_seq = stream.rtx_sequence_number;
                stream.rtx_sequence_number = stream.rtx_sequence_number.wrapping_add(1);

                rtp::Packet::new(
                    rtp::header::Header::default()
                        // Not left to `..Default::default()`: the default
                        // header is version 0, and receivers discard
                        // version != 2 before examining anything else, so a
                        // defaulted RTX packet is dropped on arrival and the
                        // NACKed gap never repairs.
                        .with_version(2)
                        .with_ssrc(ssrc_rtx)
                        .with_payload_type(pt_rtx)
                        .with_sequence_number(rtx_seq)
                        .with_timestamp(original_packet.header.timestamp)
                        .with_marker(original_packet.header.marker),
                    rtx_payload.into(),
                )
            } else {
                // No RTX: retransmit original packet as-is
                original_packet.clone()
            };

            send_buffer.set_retransmitted(seq, now);

            // Tagged so the send history, on the wire side, counts it as new bytes on the wire
            // rather than as the original transmission. A bandwidth estimator that cannot tell the
            // two apart under-counts exactly when the path is lossy — it sees fewer bytes than are
            // really being sent, infers headroom, and raises the target during loss.
            self.write_queue.push_back(TaggedPacket::new(
                now,
                TransportContext::default(),
                AttributedPacket::new(Packet::Rtp(packet)).with(Attribute::Retransmission),
            ));
        }
    }
}

impl Protocol<TaggedPacket, TaggedPacket, TaggedInterceptorEvent> for NackResponderInterceptor {
    type Rout = TaggedPacket;
    type Wout = TaggedPacket;
    type Eout = TaggedInterceptorEvent;
    type Error = Error;
    type Time = Instant;

    fn handle_read(&mut self, msg: TaggedPacket) -> Result<(), Self::Error> {
        // Process NACK packets
        if let Packet::Rtcp(ref rtcp_packets) = msg.message.packet {
            for rtcp_packet in rtcp_packets {
                if let Some(nack) = rtcp_packet
                    .as_any()
                    .downcast_ref::<rtcp::transport_feedbacks::transport_layer_nack::TransportLayerNack>()
                {
                    self.handle_nack(msg.now, nack);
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
        // Buffer outgoing RTP packets
        if let Packet::Rtp(ref rtp_packet) = msg.message.packet
            && let Some(stream) = self.streams.get_mut(&rtp_packet.header.ssrc)
        {
            stream.earn_budget(rtp_packet);
            if let Some(send_buffer) = &mut stream.send_buffer {
                send_buffer.add(rtp_packet.clone());
            }
        }

        self.write_queue.push_back(msg);

        Ok(())
    }

    fn poll_write(&mut self) -> Option<TaggedPacket> {
        // First drain retransmitted packets
        self.write_queue.pop_front()
    }

    fn handle_timeout(&mut self, _now: Instant) -> Result<(), Self::Error> {
        Ok(())
    }

    fn poll_timeout(&mut self) -> Option<Self::Time> {
        None
    }
}

impl Interceptor for NackResponderInterceptor {
    fn roles(&self) -> &'static [Role] {
        &[Role::RetransmitsPackets]
    }

    fn bind_local_stream(&mut self, info: &StreamInfo) {
        if !stream_supports_nack(info) {
            if let Some(stream) = self.streams.get_mut(&info.ssrc) {
                stream.send_buffer = None;
            }
        } else if let Some(send_buffer) = SendBuffer::new(self.size) {
            if let Some(stream) = self.streams.get_mut(&info.ssrc) {
                stream.ssrc_rtx = info.ssrc_rtx;
                stream.payload_type_rtx = info.payload_type_rtx;
                // The new RTX payload type does not stand for packets of another payload type.
                if stream.payload_type != info.payload_type || stream.send_buffer.is_none() {
                    stream.payload_type = info.payload_type;
                    stream.send_buffer = Some(send_buffer);
                }
                return;
            }
            let max_budget = MIN_BUDGET_PACKETS.max(self.size.into()) * BUDGET_PER_PACKET;
            self.streams.insert(
                info.ssrc,
                LocalStream {
                    send_buffer: Some(send_buffer),
                    payload_type: info.payload_type,
                    ssrc_rtx: info.ssrc_rtx,
                    payload_type_rtx: info.payload_type_rtx,
                    rtx_sequence_number: 0,
                    budget: max_budget,
                    max_budget,
                },
            );
        }
    }

    fn unbind_local_stream(&mut self, info: &StreamInfo) {
        self.streams.remove(&info.ssrc);
    }

    fn bind_remote_stream(&mut self, _info: &StreamInfo) {}

    fn unbind_remote_stream(&mut self, _info: &StreamInfo) {}
}
