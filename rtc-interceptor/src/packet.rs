use shared::TransportMessage;
use std::any::Any;
use std::sync::Arc;

/// RTP/RTCP Packet
///
/// An enum representing either an RTP or RTCP packet that can be processed
/// by interceptors in the chain.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum Packet {
    /// RTP (Real-time Transport Protocol) packet containing media data
    Rtp(rtp::Packet),
    /// RTCP (RTP Control Protocol) packets for feedback and statistics.
    ///
    /// # An empty vector is reserved
    ///
    /// `Packet::Rtcp(vec![])` means **attribute carrier** and nothing else: a packet that exists
    /// only to carry [`Attribute`]s when no real packet is going the same way. `rtc`'s handler
    /// reads the attributes off it and then drops it, so it never reaches the wire or the
    /// application.
    ///
    /// An interceptor must therefore never emit an empty compound packet meaning anything else —
    /// it would be discarded with no error and no trace. Generators that build from a
    /// variable-length list return early when that list is empty rather than emitting nothing-shaped
    /// output; `rtc-interceptor/tests/empty_rtcp_is_reserved.rs` holds them to it.
    Rtcp(Vec<Box<dyn rtcp::Packet>>),
}

/// A fact about a packet, attached by one interceptor and readable by the rest.
///
/// # Why it rides with the packet
///
/// Because it has to survive the journey. An interceptor that queues a packet and emits it later
/// puts it back on the belt *behind* itself, where every interceptor ahead sees it again — so what
/// was learned about that packet has to travel with it or be worked out twice. A side channel
/// cannot manage that: it has no way to say *which* packet it refers to once the packet has been
/// held, reordered or duplicated.
///
/// There are no [`InterceptorEvent`](crate::InterceptorEvent)s yet, so this is the only way
/// information crosses interceptors.
///
/// # When there is no packet to ride
///
/// A connection-level fact — a bandwidth estimate, a keyframe request from the application — often
/// needs to travel when no media is going that way. The carrier for those is an RTCP packet with an
/// empty payload, [`Packet::Rtcp(vec![])`](Packet::Rtcp), which is inert to every interceptor that
/// does not look for attributes and is dropped at the crate boundary once its attributes are read.
/// That makes an empty compound RTCP packet **reserved**: see [`Packet::Rtcp`].
///
/// # Cost
///
/// [`AttributedPacket`] holds a `Vec`, which does not allocate while empty — and most packets carry
/// nothing. Lookup is a linear scan of a handful of words, cheaper than hashing.
#[derive(Clone)]
#[non_exhaustive]
pub enum Attribute {
    /// Rebuilt by FEC rather than received: these bytes never arrived on the wire.
    ///
    /// Not needed by the NACK generator, despite the obvious guess. The FEC decoder is on its wire
    /// side, so a rebuilt packet reaches the generator on the read walk like any other arrival and
    /// fills the gap in its receive log — there is nothing left to ask for, by ordering rather than
    /// by inspection. `tests/flexfec_receive.rs` pins that.
    ///
    /// Nor is it needed by the interceptors that report arrivals to the remote: they are on the
    /// wire side of the decoder, and never see a rebuilt packet. It matters to one on the
    /// application side that must distinguish *arrived* from *present*, such as a counter of
    /// recovered packets.
    RecoveredByFec,

    /// A retransmission answering a NACK, not a first transmission.
    ///
    /// Still new bytes on the wire, which is why a send history has to count it — counting it as
    /// an original tells a bandwidth estimator the path is carrying less than it is.
    ///
    /// Inbound, it is a packet that came as RTX, which
    /// [`RtxReceiverInterceptor`](crate::RtxReceiverInterceptor) has unwrapped.
    Retransmission,

    /// Inbound RTCP an interceptor has decided the application should see.
    ///
    /// [`NoopInterceptor`](crate::NoopInterceptor) ends the inbound RTCP path unless the packet
    /// carries this, which makes forwarding a per-packet judgement by whichever interceptor is
    /// qualified to make it, rather than a chain-wide setting. An SFU relaying keyframe requests
    /// marks those and leaves the receiver reports its own chain is acting on alone; a chain-wide
    /// switch could only offer all of it or none.
    ///
    /// Usually attached by an interceptor the application supplies, since the application is what
    /// knows which packets it can act on. Attaching it is the only way past the terminus:
    /// re-emitting a copy does not work, because what an interceptor emits from `poll_read` rejoins
    /// the belt *behind* itself, where the terminus is still ahead of it.
    DeliverToApplication,

    /// The congestion controller's estimate, in bits per second.
    ///
    /// Rides inbound, on the feedback that produced it, so the pacer reads it on the way past. A
    /// bitrate is connection state rather than a property of the packet carrying it — it travels
    /// this way because there are no [`InterceptorEvent`](crate::InterceptorEvent)s yet.
    TargetBitrateChanged(TargetBitrate),

    /// The fraction of packets that the remote reported lost, from 0 to 1, as the congestion
    /// controller's estimator measures it.
    ///
    /// Attached like [`Attribute::TargetBitrateChanged`], when it has changed. An FEC encoder with
    /// [`with_loss_adaptation`](crate::FlexFec03SendBuilder::with_loss_adaptation) follows it.
    PacketLoss(PacketLoss),

    /// How much the FEC encoder is to protect from its next block on, for all streams.
    ///
    /// For an interceptor of the application to attach, to any packet it handles or to an empty
    /// RTCP packet, on either leg. The encoder has to be further along on that leg: at
    /// [`Slot::FecEncoder`](crate::Slot::FecEncoder), inbound packets reach it from slots on its
    /// wire side and outbound ones from slots on its application side.
    FecProtection(FecProtection),

    /// Anything an application defines, so this enum is never a bottleneck on it.
    ///
    /// `Arc` rather than `Box` so an attributed packet stays cheap to clone — the NACK responder
    /// clones into its send buffer and the FEC encoder into its block, and neither should deep-copy
    /// an application's payload. Reached by type: [`AttributedPacket::custom`].
    Custom(Arc<dyn Any + Send + Sync>),
}

impl std::fmt::Debug for Attribute {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RecoveredByFec => f.write_str("RecoveredByFec"),
            Self::Retransmission => f.write_str("Retransmission"),
            Self::DeliverToApplication => f.write_str("DeliverToApplication"),
            Self::TargetBitrateChanged(target) => {
                f.debug_tuple("TargetBitrateChanged").field(target).finish()
            }
            Self::PacketLoss(loss) => f.debug_tuple("PacketLoss").field(loss).finish(),
            Self::FecProtection(protection) => {
                f.debug_tuple("FecProtection").field(protection).finish()
            }
            // The payload is `dyn Any`, which is not `Debug`.
            Self::Custom(_) => f.write_str("Custom(..)"),
        }
    }
}

/// The bitrate to send at, in [`Attribute::TargetBitrateChanged`].
#[derive(Debug, Clone, Copy, PartialEq)]
#[non_exhaustive]
pub struct TargetBitrate {
    /// The new target, in bits per second.
    pub bits_per_second: f64,
}

impl TargetBitrate {
    /// Creates a target of `bits_per_second`.
    pub fn new(bits_per_second: f64) -> Self {
        Self { bits_per_second }
    }
}

/// The loss on the path, in [`Attribute::PacketLoss`].
#[derive(Debug, Clone, Copy, PartialEq)]
#[non_exhaustive]
pub struct PacketLoss {
    /// Lost packets, of all that were sent, from 0 to 1.
    pub fraction: f64,
}

impl PacketLoss {
    /// Creates a loss of `fraction`, from 0 to 1.
    pub fn new(fraction: f64) -> Self {
        Self { fraction }
    }
}

/// The shape of the blocks that the FEC encoder protects, in [`Attribute::FecProtection`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct FecProtection {
    /// Media packets gathered before a repair block is produced.
    pub num_media_packets: u32,
    /// Repair packets produced per block. With 0 there is no protection. With
    /// [`with_loss_adaptation`](crate::FlexFec03SendBuilder::with_loss_adaptation), this is the
    /// maximum.
    pub num_fec_packets: u32,
}

impl FecProtection {
    /// Creates a protection with `num_fec_packets` repair packets for each `num_media_packets` media
    /// packets.
    pub fn new(num_media_packets: u32, num_fec_packets: u32) -> Self {
        Self {
            num_media_packets,
            num_fec_packets,
        }
    }
}

/// A packet together with what the interceptors have learned about it.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct AttributedPacket {
    /// What the interceptors have attached on the way, in the order they attached it.
    pub attributes: Vec<Attribute>,
    /// The packet itself.
    pub packet: Packet,
}

impl AttributedPacket {
    /// A packet with nothing attached.
    pub fn new(packet: Packet) -> Self {
        Self {
            attributes: Vec::new(),
            packet,
        }
    }
    /// Attach `attribute`, taking ownership — for building a packet in one expression.
    pub fn with(mut self, attribute: Attribute) -> Self {
        self.attributes.push(attribute);
        self
    }
    /// Attach `attribute`.
    ///
    /// Attaching the same one twice is allowed and means nothing extra; [`has`](Self::has) answers
    /// the only question anyone asks of it.
    pub fn add(&mut self, attribute: Attribute) -> &mut Self {
        self.attributes.push(attribute);
        self
    }

    /// Whether this packet carries `attribute`.
    ///
    /// Compares by variant, not by value, so `has(&Attribute::TargetBitrateChanged(..))` finds one
    /// whatever the rate is, and [`Attribute::Custom`] never satisfies a query for a built-in.
    pub fn has(&self, attribute: &Attribute) -> bool {
        let wanted = std::mem::discriminant(attribute);
        self.attributes
            .iter()
            .any(|held| std::mem::discriminant(held) == wanted)
    }

    /// The first attribute matching `attribute`'s variant, for reading a value out of it.
    pub fn get(&self, attribute: &Attribute) -> Option<&Attribute> {
        let wanted = std::mem::discriminant(attribute);
        self.attributes
            .iter()
            .find(|held| std::mem::discriminant(*held) == wanted)
    }

    /// The first [`Attribute::Custom`] payload of type `T`, if this packet carries one.
    pub fn custom<T: Any + Send + Sync>(&self) -> Option<&T> {
        self.attributes
            .iter()
            .find_map(|attribute| match attribute {
                Attribute::Custom(value) => value.downcast_ref::<T>(),
                _ => None,
            })
    }
}

impl From<Packet> for AttributedPacket {
    fn from(packet: Packet) -> Self {
        Self::new(packet)
    }
}

/// Tagged packet with transport metadata.
///
/// A [`TransportMessage`] wrapping a [`Packet`], which includes transport-level
/// context such as source/destination addresses and protocol information.
/// This is the primary message type passed through interceptor chains.
pub type TaggedPacket = TransportMessage<AttributedPacket>;
