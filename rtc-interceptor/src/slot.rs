//! The positions of a chain.

use std::fmt;

/// The named positions of a chain, from the wire to the application.
///
/// Read walks the list forwards and write walks it in reverse, so an earlier slot is closer to the
/// network in both directions. The order of the variants is the order of the chain.
///
/// [`Slot::Wire`] and [`Slot::App`] are its two ends. They only show the direction: nothing can be
/// placed at them, or beyond them.
///
/// # An interceptor of your own
///
/// It goes next to a slot, at a distance that starts at 1:
///
/// ```
/// use rtc_interceptor::{NoopInterceptor, Registry, Slot};
///
/// # let (drop_filter, recovery_counter) = (NoopInterceptor::new(), NoopInterceptor::new());
/// let registry = Registry::new()
///     .with(Slot::Wire.app_side(1), drop_filter)              // closest to the wire
///     .with(Slot::FecDecoder.app_side(1), recovery_counter);  // sees rebuilt packets
/// ```
///
/// The slot itself may be empty. Several interceptors go at different distances, in whatever order
/// they are added:
///
/// ```text
/// CongestionControl
/// CongestionControl.app_side(1)
/// CongestionControl.app_side(2)
/// TwccSender.wire_side(2)
/// TwccSender.wire_side(1)
/// TwccSender
/// ```
///
/// Pick the slot that the interceptor relates to. A later version may add a slot between two others
/// or change their order, and the interceptor then stays next to the one it was placed at.
///
/// Both legs walk this one list, so a place is a position in both directions at once. Work out which
/// legs the interceptor uses, then apply the rules that the named slots obey:
///
/// * *It produces packets* — retransmissions, repair, RTCP, anything the wire has not seen yet. Put
///   it on the application side of [`Slot::Pacer`], or its output leaves unpaced and the send
///   history never counts the bytes. This is the constraint people miss, because an interceptor that
///   only *reports* on what it received still produces packets to report with.
/// * *It reads inbound sequence numbers or arrival times.* Put it on the wire side of
///   [`Slot::JitterBuffer`], so it sees the order and timing the path produced rather than what
///   this endpoint replays. If it reports them to the remote, put it on the wire side of
///   [`Slot::FecDecoder`] as well, or it reports lost packets as received.
/// * *It repairs or recovers inbound packets.* Put it on the application side of
///   [`Slot::ReceiverReport`], the last one that reports what arrived, and on the wire side of
///   [`Slot::NackGenerator`], which would otherwise ask for them again.
/// * *It adds a header extension to outbound packets, or removes or resizes one.* Put it on the
///   application side of [`Slot::FecEncoder`], or the packet that is sent is not the one that FEC
///   protects. If the value is only known closer to the wire, add zeros there, and overwrite them
///   with a value of the same size.
/// * *It only observes, and emits nothing.* Nothing pins it.
///
/// Nothing checks these rules for an interceptor of your own.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Slot {
    /// The network end of the chain. Reserved: it holds no interceptor.
    ///
    /// `Slot::Wire.app_side(1)` is the place closest to the network.
    Wire,
    /// `CongestionControlInterceptor` — the send history, and the ingest of returning feedback.
    ///
    /// **Both legs.** *Read:* ingests inbound TWCC or CCFB and hands the reports to the estimator.
    /// *Write:* records every departing RTP packet in the send history.
    ///
    /// **Why here — closest to the wire.** The write walk runs from the application to the wire, so
    /// this is the *last* thing a departing packet meets. Two facts depend on that. The
    /// departure instant it records is the moment the packet actually left, after the pacer held
    /// it; recording at enqueue instead would charge the pacer's own queueing delay to the network
    /// and drive the estimate down for a delay this endpoint created. And the transport-wide
    /// sequence number the history keys on has already been assigned by [`Slot::TwccSender`], so a
    /// report naming that number can be matched to the packet that carried it.
    CongestionControl,
    /// `TwccSenderInterceptor` — stamps each departing RTP packet with the transport-wide sequence
    /// number the remote will report against.
    ///
    /// **Outbound only.** Inbound packets pass through untouched.
    ///
    /// **Why here — between the history and every generator.** The write walk must reach it
    /// *before* [`Slot::CongestionControl`], or the history would key on a number that does not
    /// exist yet. Everything that produces a packet must be on its application side — the NACK
    /// responder, the FEC encoder, every RTCP generator — because a packet that never passes this
    /// slot is never numbered, and the remote cannot report on what it cannot name. A
    /// retransmission is exactly that case.
    ///
    /// The number must not make the header longer after the FEC encoder has protected the packet. So
    /// the encoder adds the extension with zeros, and this interceptor overwrites them.
    TwccSender,
    /// `PacerInterceptor` — gates departures, releasing at the estimated rate.
    ///
    /// **Outbound, with one inbound read.** *Write:* queues RTP and releases it on a timer; RTCP
    /// passes straight through, because feedback is only useful while it is fresh, and so does
    /// audio, which is small and cannot wait for a video frame. *Read:* observes
    /// [`Attribute::TargetBitrateChanged`](crate::Attribute::TargetBitrateChanged) going past.
    ///
    /// **Why here — the meter every generated byte must cross.** Everything that produces a packet
    /// is on the application side of this slot, so retransmissions, FEC repair and generated RTCP
    /// all come through it rather than bursting past the estimate. The TWCC sender is on its wire
    /// side, so that numbering happens at release rather than at enqueue, which keeps the numbers
    /// in the order the packets actually reach the wire.
    ///
    /// The estimate reaches it on the *read* leg because that is the only leg it can: the
    /// controller is on the wire side, so on the write leg it sees packets after this interceptor
    /// — too late to inform it.
    Pacer,
    /// `NackResponderInterceptor` — answers a NACK by resending from its own buffer.
    ///
    /// **Both legs.** *Write:* buffers each departing RTP packet against a later request.
    /// *Read:* watches for inbound NACK and queues the retransmissions it asks for.
    ///
    /// **Why here — the generator closest to the wire.** A retransmission it emits re-enters the
    /// belt at this slot and continues to the wire, so it is still paced, numbered and recorded. It
    /// has to be: a retransmission is new bytes on the wire, and an estimator that does not see
    /// them believes the path is carrying less than it is — then raises the rate during loss, which
    /// is the worst moment to do it.
    NackResponder,
    /// `FlexFec03SendInterceptor` — generates repair packets for the media it sees leaving.
    ///
    /// **Outbound, with one inbound read.** *Write:* gathers media and adds repair packets.
    /// *Read:* observes [`Attribute::PacketLoss`](crate::Attribute::PacketLoss) and
    /// [`Attribute::FecProtection`](crate::Attribute::FecProtection) going past.
    ///
    /// **Why here — a generator, so on the application side of the pacer.** Its repair packets are
    /// real bytes and are metered, numbered and recorded like any other. It is on the application
    /// side of the NACK responder too, so that retransmissions do not break up its blocks.
    ///
    /// From here to the wire, no header extension may be added, removed or resized, or a receiver cannot
    /// rebuild lost packets. An interceptor that adds one belongs on the application side of this slot,
    /// see [`FlexFec03SendInterceptor`](crate::FlexFec03SendInterceptor).
    FecEncoder,
    /// `TwccReceiverInterceptor` — reports arrival times to the **remote** sender's congestion
    /// controller.
    ///
    /// **Both legs.** *Read:* records when each inbound packet arrived. *Write:* emits
    /// `TransportLayerCC` on a timer.
    ///
    /// **Why here — the write leg is what pins it.** It reads as a receive-side interceptor, and
    /// moving it towards the wire looks harmless because nothing it does affects what this endpoint
    /// sends. It does not work: it *generates*, and on the wire side of the pacer its feedback
    /// would leave without passing the interceptors that every departing packet has to pass. It is
    /// also an arrival recorder, so it must precede everything that adds, removes or delays inbound
    /// packets. After [`Slot::FecDecoder`] it would miss the repair packets and report lost packets
    /// as received; after [`Slot::JitterBuffer`] it would report the buffering here as delay of the
    /// path.
    TwccReceiver,
    /// `Rfc8888Interceptor` — the same job as [`Slot::TwccReceiver`] in a different format.
    ///
    /// **Both legs**, and pinned by the same two constraints: a generator on the application side
    /// of the pacer, an arrival recorder on the wire side of the FEC decoder. It sits next to the
    /// TWCC receiver because the two are alternatives — registering both reports every packet to
    /// the remote twice, and its estimator cannot tell the two formats apart, so it reads the path
    /// as carrying double.
    Rfc8888,
    /// `ReceiverReportInterceptor` — RFC 3550 reception quality, not congestion-control feedback.
    ///
    /// **Both legs.** *Read:* accumulates loss, jitter and the extended sequence number from
    /// inbound RTP. *Write:* emits RR on a timer.
    ///
    /// **Why here — the same pair of constraints as the two before it.** On the application side of
    /// the pacer because it generates; before the FEC decoder because RFC 3550 section 6.4.1 counts
    /// "packets actually received", and before the jitter buffer because the jitter it measures
    /// must be the path's.
    ReceiverReport,
    /// `FlexFec03ReceiveInterceptor` — rebuilds packets the path dropped.
    ///
    /// **Inbound only.** Nothing on the write leg.
    ///
    /// **Why here — after the arrival recorders, before anything looks for loss.** The read walk runs
    /// wire to application, so this recovers a packet before the NACK generator can notice it was
    /// missing. Placed the other way round, this endpoint would ask the remote to retransmit
    /// packets it was about to rebuild locally — paying for the same data twice, and adding a round
    /// trip to data it already had.
    FecDecoder,
    /// `RtxReceiverInterceptor` — turns RTX packets back into the packets they carry.
    ///
    /// **Inbound only.**
    ///
    /// **Why here — before anything looks for loss, and after FEC.** The NACK generator would go on
    /// requesting a packet that has come as RTX, and the jitter buffer would not find its place. The
    /// FEC decoder needs packets as they were protected, and RTX does not restore every header field.
    /// The arrival recorders report the RTX packet itself.
    RtxReceiver,
    /// `NackGeneratorInterceptor` — asks the remote for what did not arrive.
    ///
    /// **Both legs.** *Read:* detects gaps in the inbound sequence space. *Write:* emits NACK as
    /// soon as there is a gap, and again on a timer.
    ///
    /// **Why here — after recovery, before re-timing.** After the FEC decoder and the RTX receiver,
    /// so a recovered packet counts as arrived and is not requested again. Before the jitter
    /// buffer, so it judges loss from arrival order rather than from playout order. And, being a
    /// generator, on the application side of the pacer.
    NackGenerator,
    /// `SenderReportInterceptor` — emits SR on a timer, describing what this endpoint has sent.
    ///
    /// **Outbound only.**
    ///
    /// **Why here — generator, and nothing else constrains it.** On the application side of the
    /// pacer, as every generator. Nothing inbound informs it, so it has no read-side ordering
    /// requirement and its exact position among the generators does not matter.
    SenderReport,
    /// `IntervalPliInterceptor` — asks the remote for a keyframe on a timer.
    ///
    /// **Outbound only.**
    ///
    /// **Why here — generator, and nothing else constrains it**, exactly as for
    /// [`Slot::SenderReport`].
    IntervalPli,
    /// `JitterBufferInterceptor` — holds inbound packets to smooth arrival jitter, then releases
    /// them in order on a timer.
    ///
    /// **Inbound only.**
    ///
    /// **Why here — closest to the application, because it re-times what passes through it.** Every
    /// arrival recorder must precede it. One placed after would read a packet's *playout* instant
    /// and report it to the remote as its arrival time; the remote's congestion controller would
    /// then see this endpoint's own buffering depth as network delay variation — a delay signal
    /// manufactured locally and indistinguishable, at the far end, from a congested path.
    JitterBuffer,
    /// The application end of the chain. Reserved: it holds no interceptor.
    ///
    /// `Slot::App.wire_side(1)` is the place closest to the application.
    App,
}

impl Slot {
    /// The place `distance` steps from this slot, towards the application.
    ///
    /// The distance only orders what is placed between this slot and the next one. 1 is directly
    /// next to the slot.
    ///
    /// # Panics
    ///
    /// If `distance` is 0, which would be the slot itself, or if this is [`Slot::App`].
    #[track_caller]
    pub const fn app_side(self, distance: u16) -> Place {
        assert!(!matches!(self, Self::App), "nothing comes after Slot::App");
        assert!(distance > 0, "a distance of 0 is the slot itself");
        Place {
            slot: self,
            offset: distance as i32,
        }
    }

    /// The place `distance` steps from this slot, towards the wire.
    ///
    /// The distance only orders what is placed between this slot and the one before it. 1 is
    /// directly next to the slot.
    ///
    /// # Panics
    ///
    /// If `distance` is 0, which would be the slot itself, or if this is [`Slot::Wire`].
    #[track_caller]
    pub const fn wire_side(self, distance: u16) -> Place {
        assert!(
            !matches!(self, Self::Wire),
            "nothing comes before Slot::Wire"
        );
        assert!(distance > 0, "a distance of 0 is the slot itself");
        Place {
            slot: self,
            offset: -(distance as i32),
        }
    }
}

/// A position in a chain: a [`Slot`], or next to one.
///
/// Made with `Place::from(slot)`, [`Slot::app_side`] or [`Slot::wire_side`]. The order of places is
/// that of the chain, from the wire to the application.
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Place {
    // The fields are compared in this order: what is next to a slot comes before the next slot.
    slot: Slot,
    /// Negative towards the wire.
    offset: i32,
}

impl Place {
    /// Whether this is an end of the chain itself, where nothing can be placed.
    pub(crate) const fn is_end(self) -> bool {
        self.offset == 0 && matches!(self.slot, Slot::Wire | Slot::App)
    }
}

impl From<Slot> for Place {
    fn from(slot: Slot) -> Self {
        Self { slot, offset: 0 }
    }
}

/// Whether this is the slot itself, and not a place next to it.
impl PartialEq<Slot> for Place {
    fn eq(&self, slot: &Slot) -> bool {
        *self == Self::from(*slot)
    }
}

/// As it is written in code: `FecDecoder` or `FecDecoder.app_side(1)`.
impl fmt::Debug for Place {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self { slot, offset } = self;
        match offset {
            0 => write!(f, "{slot:?}"),
            1.. => write!(f, "{slot:?}.app_side({offset})"),
            _ => write!(f, "{slot:?}.wire_side({})", -offset),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn places_are_ordered_from_the_wire_to_the_application() {
        let in_order = [
            Slot::Wire.into(),
            Slot::Wire.app_side(1),
            Slot::Wire.app_side(u16::MAX),
            Slot::CongestionControl.wire_side(u16::MAX),
            Slot::CongestionControl.wire_side(1),
            Slot::CongestionControl.into(),
            Slot::CongestionControl.app_side(1),
            Slot::CongestionControl.app_side(2),
            Slot::CongestionControl.app_side(u16::MAX),
            Slot::TwccSender.wire_side(2),
            Slot::TwccSender.wire_side(1),
            Slot::TwccSender.into(),
            Slot::JitterBuffer.into(),
            Slot::JitterBuffer.app_side(1),
            Slot::App.wire_side(u16::MAX),
            Slot::App.wire_side(1),
            Slot::App.into(),
        ];
        assert!(in_order.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(in_order[5] == Slot::CongestionControl && in_order[6] != Slot::CongestionControl);
    }

    /// It would look like a place next to the slot, and be the slot itself.
    #[test]
    fn a_distance_of_zero_is_refused() {
        for side in [Slot::app_side, Slot::wire_side] {
            assert!(std::panic::catch_unwind(|| side(Slot::Pacer, 0)).is_err());
        }
    }

    #[test]
    fn there_is_nothing_beyond_the_ends() {
        assert!(std::panic::catch_unwind(|| Slot::Wire.wire_side(1)).is_err());
        assert!(std::panic::catch_unwind(|| Slot::App.app_side(1)).is_err());
    }

    #[test]
    fn a_place_is_shown_as_it_is_written() {
        assert_eq!("Pacer", format!("{:?}", Place::from(Slot::Pacer)));
        assert_eq!(
            "Pacer.app_side(1)",
            format!("{:?}", Slot::Pacer.app_side(1))
        );
        assert_eq!(
            "Pacer.wire_side(20)",
            format!("{:?}", Slot::Pacer.wire_side(20))
        );
    }
}
