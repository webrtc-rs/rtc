//! Send-side FlexFEC draft-03: protects outgoing media with repair packets.

use super::encoder::FlexFec03Encoder;
use super::send_time::SendTimeExtensions;
use crate::Interceptor;
use crate::stream_info::StreamInfo;
use crate::twcc::stream_supports_twcc;
use crate::{
    Attribute, AttributedPacket, Packet, PacketLoss, TaggedInterceptorEvent, TaggedPacket,
};
use sansio::Protocol;
use shared::error::Error;
use std::collections::{HashMap, VecDeque};
use std::time::Instant;

/// Media packets gathered before a repair block is produced.
pub const DEFAULT_NUM_MEDIA_PACKETS: u32 = 5;

/// Repair packets produced per block.
pub const DEFAULT_NUM_FEC_PACKETS: u32 = 2;

/// Builder for [`FlexFec03SendInterceptor`].
///
/// # Example
///
/// ```
/// use rtc_interceptor::{Slot, FlexFec03SendBuilder, Registry};
///
/// let chain = Registry::new()
///     .with(Slot::FecEncoder, FlexFec03SendBuilder::new().with_num_fec_packets(1).build())
///     .build().unwrap();
/// ```
pub struct FlexFec03SendBuilder {
    num_media_packets: u32,
    num_fec_packets: u32,
    adapts_to_loss: bool,
    has_twcc_sender: bool,
}

impl Default for FlexFec03SendBuilder {
    fn default() -> Self {
        Self {
            num_media_packets: DEFAULT_NUM_MEDIA_PACKETS,
            num_fec_packets: DEFAULT_NUM_FEC_PACKETS,
            adapts_to_loss: false,
            has_twcc_sender: false,
        }
    }
}

impl FlexFec03SendBuilder {
    /// Create a builder with the default block shape.
    pub fn new() -> Self {
        Self::default()
    }

    /// How many media packets one repair block protects.
    ///
    /// Larger blocks cost less bandwidth per protected packet and recover later, since the block
    /// is only sent once it is full.
    ///
    /// The packet masks of FlexFEC have room for 110. With more than that there are no repair packets.
    pub fn with_num_media_packets(mut self, num_media_packets: u32) -> Self {
        self.num_media_packets = num_media_packets;
        self
    }

    /// How many repair packets each block produces.
    ///
    /// This is what the block can survive: *n* repair packets recover up to *n* losses, spread
    /// across the block by the interleaving. There are at most 110.
    pub fn with_num_fec_packets(mut self, num_fec_packets: u32) -> Self {
        self.num_fec_packets = num_fec_packets;
        self
    }

    /// Produce as many repair packets as the loss on the path calls for.
    ///
    /// The number per block is about twice the media packets that are lost, and at most
    /// [`with_num_fec_packets`](Self::with_num_fec_packets). There are none until 1 % of the packets
    /// are lost, and again when it is less than 0.5 %.
    ///
    /// The loss comes from a [`CongestionControlInterceptor`](crate::CongestionControlInterceptor)
    /// whose estimator measures it, such as [`Gcc`](crate::Gcc). That is an average, so protection
    /// goes on for some seconds after the loss has ended. Until it is known, blocks are protected as
    /// configured.
    pub fn with_loss_adaptation(mut self) -> Self {
        self.adapts_to_loss = true;
        self
    }

    /// Reserve the space for the transport-wide sequence number in the packets that are protected.
    ///
    /// Needed if there is a [`TwccSenderInterceptor`](crate::TwccSenderInterceptor) in the chain, which
    /// `configure_twcc`, `configure_twcc_sender_only` and `configure_congestion_control` with TWCC add in
    /// `rtc`. It writes the number after the packet has been protected, and that makes the header
    /// longer. Without the space, a receiver rebuilds a lost packet with a wrong payload.
    ///
    /// Do not use it without a TWCC sender: then the packet that is sent is the shorter one, and the
    /// result is the same.
    pub fn with_twcc_sender(mut self) -> Self {
        self.has_twcc_sender = true;
        self
    }

    /// Build the interceptor.
    pub fn build(self) -> FlexFec03SendInterceptor {
        FlexFec03SendInterceptor::new(self)
    }
}

/// From this loss on, repair packets are produced.
const START_LOSS: f64 = 0.01;

/// Below this loss, no more repair packets are produced.
const STOP_LOSS: f64 = 0.005;

/// One protected media stream.
struct ProtectedStream {
    encoder: FlexFec03Encoder,
    /// Media packets awaiting a full block, as they are protected.
    block: Vec<rtp::Packet>,
    /// The number of media and of repair packets of the block, set when it starts.
    block_size: (u32, u32),
    send_time_extensions: SendTimeExtensions,
    /// The id of the header extension that the TWCC sender adds, if there is one.
    twcc_extension_id: Option<u8>,
    /// False while a renegotiation has given up FEC: the stream is kept for the sequence numbers of
    /// its repair stream, which SRTP allows to be used only once.
    is_protected: bool,
}

/// Produces FlexFEC draft-03 repair packets for outgoing media.
///
/// Binds only when the stream carries both a FEC SSRC and a FEC payload type: a repair stream
/// needs its own SSRC to send on and its own payload type to be recognised by, and half an
/// association is not usable. Those come from the negotiated `a=ssrc-group:FEC-FR`.
///
/// # Where this belongs in the chain
///
/// At [`Slot::FecEncoder`](crate::Slot::FecEncoder), on the application side of the pacer, the TWCC
/// sender and the send history, so that its repair packets are paced, numbered and recorded.
///
/// It protects a packet with zero in the header extensions that are written as it is sent, such as
/// the transport-wide sequence number. If there is a TWCC sender in the chain, use
/// [`with_twcc_sender`](FlexFec03SendBuilder::with_twcc_sender). Any other interceptor that adds an
/// extension belongs on the application side of this one. Otherwise the packet that is sent is longer
/// than the one that was protected, and a receiver rebuilds it with a wrong payload.
pub struct FlexFec03SendInterceptor {
    num_media_packets: u32,
    num_fec_packets: u32,
    adapts_to_loss: bool,
    has_twcc_sender: bool,
    /// The loss on the path, if it is known and there is adaptation to it. It is 0 while it does not
    /// call for protection.
    loss: Option<f64>,
    /// Keyed by the **media** SSRC being protected.
    streams: HashMap<u32, ProtectedStream>,
    /// Inbound packets ready for the next interceptor.
    read_queue: VecDeque<TaggedPacket>,
    /// Outbound packets ready for the next interceptor: what passed through, plus
    /// anything this one generated.
    write_queue: VecDeque<TaggedPacket>,
}

impl FlexFec03SendInterceptor {
    fn new(builder: FlexFec03SendBuilder) -> Self {
        Self {
            read_queue: VecDeque::new(),
            write_queue: VecDeque::new(),
            num_media_packets: builder.num_media_packets.max(1),
            num_fec_packets: builder.num_fec_packets,
            adapts_to_loss: builder.adapts_to_loss,
            has_twcc_sender: builder.has_twcc_sender,
            loss: None,
            streams: HashMap::new(),
        }
    }

    /// Follow what other interceptors have attached to a packet.
    fn follow(&mut self, message: &AttributedPacket) {
        for attribute in &message.attributes {
            match *attribute {
                Attribute::PacketLoss(PacketLoss { fraction, .. }) if self.adapts_to_loss => {
                    let is_protecting = self.loss.is_none_or(|loss| loss > 0.0);
                    let least = if is_protecting { STOP_LOSS } else { START_LOSS };
                    self.loss = Some(if fraction >= least { fraction } else { 0.0 });
                }
                Attribute::FecProtection(protection) => {
                    self.num_media_packets = protection.num_media_packets.max(1);
                    self.num_fec_packets = protection.num_fec_packets;
                }
                _ => {}
            }
        }
    }

    /// The number of media and of repair packets of a block that starts now.
    fn block_size(&self) -> (u32, u32) {
        let num_fec_packets = match self.loss {
            Some(loss) => {
                let wanted = f64::from(self.num_media_packets) * 2.0 * loss;
                self.num_fec_packets.min(wanted.ceil() as u32)
            }
            None => self.num_fec_packets,
        };
        (self.num_media_packets, num_fec_packets)
    }

    /// The media SSRCs currently being protected.
    pub fn protected_streams(&self) -> impl Iterator<Item = u32> + '_ {
        self.streams
            .iter()
            .filter(|(_, stream)| stream.is_protected)
            .map(|(&ssrc, _)| ssrc)
    }
}

impl Protocol<TaggedPacket, TaggedPacket, TaggedInterceptorEvent> for FlexFec03SendInterceptor {
    type Rout = TaggedPacket;
    type Wout = TaggedPacket;
    type Eout = TaggedInterceptorEvent;
    type Error = Error;
    type Time = Instant;

    fn handle_read(&mut self, msg: TaggedPacket) -> Result<(), Self::Error> {
        self.follow(&msg.message);
        self.read_queue.push_back(msg);
        Ok(())
    }

    fn poll_read(&mut self) -> Option<Self::Rout> {
        self.read_queue.pop_front()
    }

    fn handle_write(&mut self, msg: TaggedPacket) -> Result<(), Self::Error> {
        self.follow(&msg.message);
        let block_size = self.block_size();
        let Packet::Rtp(rtp_packet) = &msg.message.packet else {
            self.write_queue.push_back(msg);
            return Ok(());
        };

        let ssrc = rtp_packet.header.ssrc;
        let now = msg.now;
        let transport = msg.transport;

        let Some(stream) = self.streams.get_mut(&ssrc).filter(|s| s.is_protected) else {
            self.write_queue.push_back(msg);
            return Ok(());
        };

        if stream.block.is_empty() {
            stream.block_size = block_size;
        }
        let (num_media_packets, num_fec_packets) = stream.block_size;
        if num_fec_packets == 0 {
            self.write_queue.push_back(msg);
            return Ok(());
        }

        let mut protected = rtp_packet.clone();
        if let Some(id) = stream.twcc_extension_id {
            // As in the TWCC sender, a failure leaves the packet as it is.
            let _ = protected.header.set_extension(id, vec![0; 2].into());
        }
        stream.send_time_extensions.clear(&mut protected.header);
        stream.block.push(protected);
        let repair_packets = if stream.block.len() as u32 >= num_media_packets {
            let repair = stream.encoder.encode(&stream.block, num_fec_packets);
            // Cleared either way: a block the encoder refused — a gap, or one longer than the
            // masks describe — must not be retried packet by packet as more arrive.
            stream.block.clear();
            repair
        } else {
            Vec::new()
        };

        // The media packet goes out first; the repair packets protect what has already left.
        self.write_queue.push_back(msg);

        for packet in repair_packets {
            // Queued for `poll_write`, which puts them back on the belt: a repair packet is a real
            // outgoing RTP packet and still needs every interceptor ahead — a transport-wide sequence
            // number, the pacer, and a place in the send history congestion control reads.
            self.write_queue.push_back(TaggedPacket::new(
                now,
                transport,
                AttributedPacket::new(Packet::Rtp(packet)),
            ));
        }
        Ok(())
    }

    fn poll_write(&mut self) -> Option<TaggedPacket> {
        self.write_queue.pop_front()
    }

    fn handle_timeout(&mut self, _now: Instant) -> Result<(), Self::Error> {
        Ok(())
    }

    fn poll_timeout(&mut self) -> Option<Self::Time> {
        None
    }
}

impl Interceptor for FlexFec03SendInterceptor {
    fn bind_local_stream(&mut self, info: &StreamInfo) {
        // The gate FEC-PRE-01 exists to open. Both halves or neither: an SSRC with no payload
        // type has nothing to mark its packets with, and a payload type with no SSRC has nowhere
        // to send them.
        if let (Some(ssrc_fec), Some(payload_type_fec)) = (info.ssrc_fec, info.payload_type_fec) {
            let send_time_extensions = SendTimeExtensions::new(info);
            let twcc_extension_id =
                stream_supports_twcc(info).filter(|&id| self.has_twcc_sender && id != 0);
            // If it is bound again, the repair stream's sequence numbers go on.
            if let Some(stream) = self.streams.get_mut(&info.ssrc)
                && stream.encoder.ssrc() == ssrc_fec
            {
                stream.encoder.set_payload_type(payload_type_fec);
                stream.send_time_extensions = send_time_extensions;
                stream.twcc_extension_id = twcc_extension_id;
                stream.is_protected = true;
                return;
            }
            self.streams.insert(
                info.ssrc,
                ProtectedStream {
                    encoder: FlexFec03Encoder::new(payload_type_fec, ssrc_fec),
                    block: Vec::new(),
                    block_size: (0, 0),
                    send_time_extensions,
                    twcc_extension_id,
                    is_protected: true,
                },
            );
        } else if let Some(stream) = self.streams.get_mut(&info.ssrc) {
            stream.block.clear();
            stream.is_protected = false;
        }
    }

    fn unbind_local_stream(&mut self, info: &StreamInfo) {
        // Any partly-filled block goes with it: those packets have already been sent unprotected,
        // and a repair packet for a stream that has stopped has nothing left to repair.
        self.streams.remove(&info.ssrc);
    }

    fn bind_remote_stream(&mut self, _info: &StreamInfo) {}

    fn unbind_remote_stream(&mut self, _info: &StreamInfo) {}
}
