//! Building a chain.

use crate::chain::Chain;
use crate::noop::NoopInterceptor;
use crate::role;
use crate::slot::Place;
use crate::{BoxedInterceptor, Interceptor};
use log::warn;
use shared::error::Error;
use std::collections::BTreeMap;

/// Collects interceptors and assembles them into a chain.
///
/// # Order
///
/// Every interceptor is added at a [`Place`]: a [`Slot`](crate::Slot), or next to one. Places are
/// ordered by their distance from the wire: the first is closest to the network, the last closest to
/// the application. Read walks that order, write walks it in reverse, so one list serves both
/// directions and "closest to the wire" means one thing rather than opposite things per direction.
///
/// ```text
/// Registry::new()
///     .with(Slot::TwccSender, a)               // closest to the wire
///     .with(Slot::NackGenerator, b)
///     .with(Slot::NackGenerator.app_side(1), c)  // closest to the application
///     .build()?
///
/// read:   a → b → c → application
/// write:  application → c → b → a → wire
/// ```
///
/// Declaring the position rather than relying on call order is what makes the helpers in
/// `rtc` composable: those of `configure_twcc` and `configure_nack` interleave, and do so correctly
/// however the caller sequences them. With order taken from insertion, calling them in either
/// sequence would produce a chain that is wrong in a different way each time.
///
/// [`build`](Self::build) checks the order as well: it returns an error if two interceptors are the
/// wrong way round for their [`Role`](crate::Role)s, which an interceptor at a place of its own can
/// be.
///
/// A place holds one interceptor. Several of your own go next to a slot at different distances, see
/// [`Slot`](crate::Slot).
///
/// # Example
///
/// ```
/// use rtc_interceptor::{NackGeneratorBuilder, Registry, Slot, TwccSenderBuilder};
///
/// let chain = Registry::new()
///     .with(Slot::TwccSender, TwccSenderBuilder::new().build())        // closest to the wire
///     .with(Slot::NackGenerator, NackGeneratorBuilder::new().build())  // sees arrivals after it
///     .build()                                                         // terminus appended here
///     .unwrap();
/// # let _ = chain;
/// ```
#[derive(Default)]
pub struct Registry {
    interceptors: BTreeMap<Place, BoxedInterceptor>,
    /// What each interceptor is called, keyed the same way as `interceptors`.
    ///
    /// Kept beside the chain rather than asked of it: `Interceptor` is a trait object by the time
    /// it is stored, and a trait object cannot say what it used to be. Recording the name at the
    /// one moment the concrete type is still in hand is the only way to have it later, which is
    /// also why [`with`](Self::with) takes a concrete interceptor rather than a boxed one.
    names: BTreeMap<Place, String>,
}

/// A type's name without its module paths — `TwccSenderInterceptor`, not
/// `rtc_interceptor::twcc::sender::TwccSenderInterceptor`.
///
/// Every path is shortened, not just the outermost one, so a congestion controller reads as
/// `CongestionControlInterceptor<Gcc>`. Splitting the whole string on its last `::` would be
/// simpler and wrong: on a generic type that separator sits inside the *argument*, and
/// `CongestionControlInterceptor<rtc_interceptor::cc::estimator::ConstantBitrate>` comes back as
/// `ConstantBitrate>` — the interceptor's own name gone, and a stray bracket left behind.
///
/// The generic argument is kept because it is often the only thing telling two interceptors apart:
/// which estimator a congestion controller carries is the interesting half of its name.
fn short_type_name<T: ?Sized>() -> String {
    let full = std::any::type_name::<T>();
    let mut out = String::with_capacity(full.len());
    let mut segment = String::new();

    let flush = |segment: &mut String, out: &mut String| {
        out.push_str(segment.rsplit("::").next().unwrap_or(segment));
        segment.clear();
    };

    for ch in full.chars() {
        // A path segment runs until punctuation that cannot appear in one: `<`, `>`, `,`, a space.
        if ch.is_alphanumeric() || ch == '_' || ch == ':' {
            segment.push(ch);
        } else {
            flush(&mut segment, &mut out);
            out.push(ch);
        }
    }
    flush(&mut segment, &mut out);

    out
}

impl Registry {
    /// An empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add an interceptor at a [`Slot`](crate::Slot), or at a place next to one.
    ///
    /// Call order does not matter: the place decides the position. It holds one interceptor, so
    /// adding a second at the same place replaces the first and says so in the log.
    ///
    /// # Panics
    ///
    /// If `place` is [`Slot::Wire`](crate::Slot::Wire) or [`Slot::App`](crate::Slot::App), the ends
    /// of the chain.
    #[track_caller]
    pub fn with<T: Interceptor + 'static>(
        mut self,
        place: impl Into<Place>,
        interceptor: T,
    ) -> Self {
        let place = place.into();
        assert!(
            !place.is_end(),
            "Slot::{place:?} is an end of the chain and holds no interceptor"
        );
        let name = short_type_name::<T>();

        // One interceptor per place: the map key is the position. Replacing rather than stacking is
        // what a map gives, and it is announced rather than done quietly — an interceptor that
        // vanished because something else claimed its place is the kind of fault that shows up much
        // later as "the chain does not do what I configured".
        if let Some(displaced) = self.names.insert(place, name.clone()) {
            warn!("{place:?} already held {displaced}; {name} replaced it");
        }
        self.interceptors.insert(place, Box::new(interceptor));
        self
    }

    /// What this registry holds, wire-to-application: each interceptor's place and its type name,
    /// in the order [`build`](Self::build) will compose them.
    ///
    /// Present so a caller assembling a chain from several helpers can assert what it got. Each
    /// helper places interceptors at its own slots and none of them sees the whole, so the
    /// composition is precisely the thing no single helper can check.
    pub fn slots(&self) -> Vec<(Place, String)> {
        // Already wire-to-application: a `BTreeMap` iterates in key order, and `Place` orders by
        // position. This is the order `build` will compose them in, for the same reason.
        self.names
            .iter()
            .map(|(place, name)| (*place, name.clone()))
            .collect()
    }

    /// Assemble the interceptor chain.
    ///
    /// [`NoopInterceptor`] is appended last, at the application end, so every chain ends the
    /// inbound RTCP path. That is a property of a chain rather than something a caller opts into:
    /// left out, an application would get a stream of control traffic it never asked for, and the
    /// omission would look like working code.
    ///
    /// What gets past it is decided per packet, by an interceptor attaching
    /// [`Attribute::DeliverToApplication`](crate::Attribute::DeliverToApplication) to the ones it
    /// vouches for — the component that knows which packets an application can act on is the one
    /// that makes the call, rather than a switch here that could only say "all of it or none".
    ///
    /// # Errors
    ///
    /// If two interceptors are the wrong way round for what they do, see [`Role`](crate::Role).
    pub fn build(self) -> Result<impl Interceptor, Error> {
        self.check_order()?;

        // No sort: a `BTreeMap` is already in key order, and `Place` orders by distance from the
        // wire, which is the order the chain runs in.
        let mut interceptors: Vec<BoxedInterceptor> = self.interceptors.into_values().collect();

        interceptors.push(Box::new(NoopInterceptor::new()));

        Ok(Chain::new(interceptors))
    }

    /// Compare the roles of each interceptor with those of the ones further from the wire.
    fn check_order(&self) -> Result<(), Error> {
        for (i, (wire_side, first)) in self.interceptors.iter().enumerate() {
            for (app_side, second) in self.interceptors.iter().skip(i + 1) {
                if let Some(problem) = role::conflict(first.roles(), second.roles()) {
                    return Err(Error::Other(format!(
                        "{} at {app_side:?} has to be closer to the wire than {} at {wire_side:?}: \
                         {problem}",
                        self.names[app_side], self.names[wire_side],
                    )));
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AttributedPacket, Packet, TaggedInterceptorEvent, TaggedPacket};
    use crate::{Slot, StreamInfo};
    use sansio::Protocol;
    use shared::TransportContext;
    use shared::marshal::MarshalSize;
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    #[derive(Clone, Default)]
    struct Log(Arc<Mutex<Vec<&'static str>>>);

    struct Marker {
        name: &'static str,
        log: Log,
        read_queue: VecDeque<TaggedPacket>,
        write_queue: VecDeque<TaggedPacket>,
    }

    impl Marker {
        fn new(name: &'static str, log: Log) -> Self {
            Self {
                name,
                log,
                read_queue: VecDeque::new(),
                write_queue: VecDeque::new(),
            }
        }
    }

    impl Protocol<TaggedPacket, TaggedPacket, TaggedInterceptorEvent> for Marker {
        type Rout = TaggedPacket;
        type Wout = TaggedPacket;
        type Eout = TaggedInterceptorEvent;
        type Error = Error;
        type Time = Instant;

        fn handle_read(&mut self, msg: TaggedPacket) -> Result<(), Self::Error> {
            self.log.0.lock().unwrap().push(self.name);
            self.read_queue.push_back(msg);
            Ok(())
        }

        fn poll_read(&mut self) -> Option<Self::Rout> {
            self.read_queue.pop_front()
        }

        fn handle_write(&mut self, msg: TaggedPacket) -> Result<(), Self::Error> {
            self.log.0.lock().unwrap().push(self.name);
            self.write_queue.push_back(msg);
            Ok(())
        }

        fn poll_write(&mut self) -> Option<Self::Wout> {
            self.write_queue.pop_front()
        }

        fn handle_timeout(&mut self, _now: Instant) -> Result<(), Self::Error> {
            Ok(())
        }

        fn poll_timeout(&mut self) -> Option<Self::Time> {
            None
        }
    }

    impl Interceptor for Marker {
        fn bind_local_stream(&mut self, _info: &StreamInfo) {}
        fn unbind_local_stream(&mut self, _info: &StreamInfo) {}
        fn bind_remote_stream(&mut self, _info: &StreamInfo) {}
        fn unbind_remote_stream(&mut self, _info: &StreamInfo) {}
    }

    fn packet() -> TaggedPacket {
        TaggedPacket::new(
            Instant::now(),
            TransportContext::default(),
            AttributedPacket::new(Packet::Rtp(rtp::Packet::default())),
        )
    }

    fn chain(log: &Log) -> impl Interceptor {
        Registry::new()
            .with(Slot::TwccSender, Marker::new("wire", log.clone()))
            .with(Slot::NackGenerator, Marker::new("middle", log.clone()))
            .with(Slot::JitterBuffer, Marker::new("app", log.clone()))
            .build()
            .unwrap()
    }

    /// Slots decide the order, not the sequence of calls. Adding the one closest to the application
    /// first must compose the same chain as adding the one closest to the wire first — the property
    /// the helpers in `rtc` rely on to be callable in any sequence.
    #[test]
    fn call_order_does_not_decide_chain_order() {
        let log = Log::default();
        let mut chain = Registry::new()
            .with(Slot::JitterBuffer, Marker::new("app", log.clone()))
            .with(Slot::TwccSender, Marker::new("wire", log.clone()))
            .with(Slot::NackGenerator, Marker::new("middle", log.clone()))
            .build()
            .unwrap();

        chain.handle_read(packet()).unwrap();
        while chain.poll_read().is_some() {}

        assert_eq!(vec!["wire", "middle", "app"], *log.0.lock().unwrap());
    }

    /// A slot holds one interceptor: adding a second at the same position replaces the first
    /// rather than stacking with it.
    #[test]
    fn a_slot_holds_one_interceptor() {
        let log = Log::default();
        let mut chain = Registry::new()
            .with(Slot::NackGenerator, Marker::new("first", log.clone()))
            .with(Slot::NackGenerator, Marker::new("second", log.clone()))
            .build()
            .unwrap();

        chain.handle_read(packet()).unwrap();
        while chain.poll_read().is_some() {}

        assert_eq!(
            vec!["second"],
            *log.0.lock().unwrap(),
            "the later one claimed the slot; the earlier one is not in the chain"
        );
    }

    /// Read runs the list forwards: the first interceptor added is closest to the wire.
    #[test]
    fn read_runs_in_the_order_stages_were_added() {
        let log = Log::default();
        let mut chain = chain(&log);

        chain.handle_read(packet()).unwrap();
        while chain.poll_read().is_some() {}

        assert_eq!(vec!["wire", "middle", "app"], *log.0.lock().unwrap());
    }

    /// Write runs it backwards, so the same list describes both directions.
    #[test]
    fn write_runs_in_reverse() {
        let log = Log::default();
        let mut chain = chain(&log);

        chain.handle_write(packet()).unwrap();
        while chain.poll_write().is_some() {}

        assert_eq!(vec!["app", "middle", "wire"], *log.0.lock().unwrap());
    }

    /// Ending the inbound RTCP path is a property of every chain, not something a caller adds.
    #[test]
    fn a_registry_with_nothing_added_still_has_the_terminus() {
        let mut chain = Registry::new().build().unwrap();

        chain
            .handle_read(TaggedPacket::new(
                Instant::now(),
                TransportContext::default(),
                AttributedPacket::new(Packet::Rtcp(vec![])),
            ))
            .unwrap();
        assert!(
            chain.poll_read().is_none(),
            "inbound RTCP stops before the application"
        );
    }

    /// The terminus goes last, so every interceptor sees inbound RTCP before it is dropped.
    #[test]
    fn the_terminus_is_application_most() {
        let log = Log::default();
        let mut chain = Registry::new()
            .with(Slot::TwccSender, Marker::new("wire", log.clone()))
            .build()
            .unwrap();

        chain
            .handle_read(TaggedPacket::new(
                Instant::now(),
                TransportContext::default(),
                AttributedPacket::new(Packet::Rtcp(vec![])),
            ))
            .unwrap();

        assert_eq!(
            vec!["wire"],
            *log.0.lock().unwrap(),
            "the stage saw the RTCP packet; the terminus dropped it afterwards"
        );
        assert!(chain.poll_read().is_none());
    }

    /// Several interceptors of an application fit into one gap, and the order of the calls does not
    /// matter there either.
    #[test]
    fn interceptors_next_to_a_slot_are_ordered_by_their_distance() {
        let log = Log::default();
        let marker = |name| Marker::new(name, log.clone());
        let mut chain = Registry::new()
            .with(Slot::TwccSender.wire_side(1), marker("d"))
            .with(Slot::CongestionControl.app_side(2), marker("b"))
            .with(Slot::TwccSender, marker("twcc"))
            .with(Slot::TwccSender.wire_side(2), marker("c"))
            .with(Slot::CongestionControl.app_side(1), marker("a"))
            .with(Slot::CongestionControl, marker("cc"))
            .with(Slot::CongestionControl.wire_side(1), marker("drop"))
            .build()
            .unwrap();

        chain.handle_read(packet()).unwrap();
        while chain.poll_read().is_some() {}

        assert_eq!(
            vec!["drop", "cc", "a", "b", "c", "d", "twcc"],
            *log.0.lock().unwrap()
        );
    }

    /// A registry records what each interceptor is called, which a chain of trait objects could not
    /// tell you afterwards. It is what makes a composed chain inspectable — several helpers each
    /// place interceptors at their own slots, and this is the only view of the result.
    #[test]
    fn slots_carry_the_interceptor_names() {
        let log = Log::default();
        let registry = Registry::new()
            .with(Slot::JitterBuffer, Marker::new("app", log.clone()))
            .with(Slot::TwccSender, crate::TwccSenderBuilder::new().build());

        assert_eq!(
            vec![
                (Slot::TwccSender.into(), "TwccSenderInterceptor".to_owned()),
                (Slot::JitterBuffer.into(), "Marker".to_owned()),
            ],
            registry.slots(),
            "names come back with their places, sorted wire-to-application"
        );
    }

    /// The module path is dropped: a name is for reading, and the full path is mostly the crate's
    /// own directory layout.
    #[test]
    fn names_are_stripped_of_their_module_path() {
        let registry = Registry::new().with(
            Slot::CongestionControl,
            crate::CongestionControlBuilder::new(crate::ConstantBitrate::new(1_000_000.0)).build(),
        );

        let (_, name) = &registry.slots()[0];
        assert!(
            !name.contains("::"),
            "a module path leaked into the name: {name}"
        );
        assert_eq!(
            "CongestionControlInterceptor<ConstantBitrate>", name,
            "the generic argument is shortened too, and kept — it is what tells two \
             congestion controllers apart"
        );
    }

    /// The slots, in order. A new one does not compile until it is added here.
    fn next(slot: Slot) -> Option<Slot> {
        Some(match slot {
            Slot::Wire => Slot::CongestionControl,
            Slot::CongestionControl => Slot::TwccSender,
            Slot::TwccSender => Slot::Pacer,
            Slot::Pacer => Slot::NackResponder,
            Slot::NackResponder => Slot::FecEncoder,
            Slot::FecEncoder => Slot::TwccReceiver,
            Slot::TwccReceiver => Slot::Rfc8888,
            Slot::Rfc8888 => Slot::ReceiverReport,
            Slot::ReceiverReport => Slot::FecDecoder,
            Slot::FecDecoder => Slot::RtxReceiver,
            Slot::RtxReceiver => Slot::NackGenerator,
            Slot::NackGenerator => Slot::SenderReport,
            Slot::SenderReport => Slot::IntervalPli,
            Slot::IntervalPli => Slot::JitterBuffer,
            Slot::JitterBuffer => Slot::App,
            Slot::App => return None,
        })
    }

    /// Those that hold an interceptor.
    fn slots() -> impl Iterator<Item = Slot> {
        std::iter::successors(Some(Slot::Wire), |&slot| next(slot))
            .filter(|slot| !matches!(slot, Slot::Wire | Slot::App))
    }

    /// The interceptor that a slot is meant for.
    fn built_in(slot: Slot) -> BoxedInterceptor {
        use crate::*;
        match slot {
            Slot::CongestionControl => {
                Box::new(CongestionControlBuilder::new(ConstantBitrate::new(1e6)).build())
            }
            Slot::TwccSender => Box::new(TwccSenderBuilder::new().build()),
            Slot::Pacer => Box::new(PacerBuilder::new().build()),
            Slot::NackResponder => Box::new(NackResponderBuilder::new().build()),
            Slot::FecEncoder => Box::new(FlexFec03SendBuilder::new().build()),
            Slot::TwccReceiver => Box::new(TwccReceiverBuilder::new().build()),
            Slot::Rfc8888 => Box::new(Rfc8888Builder::new().build()),
            Slot::ReceiverReport => Box::new(ReceiverReportBuilder::new().build()),
            Slot::FecDecoder => Box::new(FlexFec03ReceiveBuilder::new().build()),
            Slot::RtxReceiver => Box::new(RtxReceiverInterceptor::new()),
            Slot::NackGenerator => Box::new(NackGeneratorBuilder::new().build()),
            Slot::SenderReport => Box::new(SenderReportBuilder::new().build()),
            Slot::IntervalPli => {
                Box::new(IntervalPliInterceptor::new(INTERVAL_PLI_DEFAULT_INTERVAL))
            }
            Slot::JitterBuffer => Box::new(JitterBufferBuilder::new().build()),
            Slot::Wire | Slot::App => unreachable!("the ends hold no interceptor"),
        }
    }

    /// The ends are the ends, and no interceptor can take their place.
    #[test]
    fn the_ends_of_the_chain_are_reserved() {
        let all: Vec<_> = std::iter::successors(Some(Slot::Wire), |&slot| next(slot)).collect();
        assert!(all.is_sorted());
        assert_eq!(Some(&Slot::App), all.last());
        for end in [Slot::Wire, Slot::App] {
            let add = || Registry::new().with(end, NoopInterceptor::new());
            assert!(std::panic::catch_unwind(add).is_err());
        }
        let registry = Registry::new()
            .with(Slot::App.wire_side(1), NoopInterceptor::new())
            .with(Slot::Wire.app_side(1), NoopInterceptor::new());
        assert_eq!(2, registry.slots().len());
    }

    /// The order of the slots is right for everything this crate puts in them, all at once.
    #[test]
    fn the_slots_are_in_an_order_that_works() {
        let mut registry = Registry::new();
        for slot in slots() {
            let interceptor = built_in(slot);
            assert!(!interceptor.roles().is_empty(), "{slot:?} has no roles");
            for role in interceptor.roles() {
                let compared = role::tests::direction(*role);
                assert!(
                    compared.contains(role),
                    "{role:?} is not compared with others"
                );
            }
            registry = registry.with(slot, interceptor);
        }
        registry.build().unwrap();
    }

    /// What led to #438: a header that grows after another interceptor has relied on its size.
    #[test]
    fn a_header_keeps_the_size_that_was_reserved() {
        let info = StreamInfo {
            ssrc: 1,
            ssrc_fec: Some(2),
            payload_type_fec: Some(49),
            clock_rate: 90_000,
            rtp_header_extensions: vec![crate::RTPHeaderExtension {
                uri: crate::twcc::TRANSPORT_CC_URI.to_owned(),
                id: 1,
            }],
            ..Default::default()
        };
        let mut chain = slots()
            .fold(Registry::new(), |registry, slot| {
                registry.with(slot, built_in(slot))
            })
            .build()
            .unwrap();
        chain.bind_local_stream(&info);

        let mut packet = packet();
        let now = packet.now;
        let Packet::Rtp(rtp_packet) = &mut packet.message.packet else {
            unreachable!()
        };
        rtp_packet.header.ssrc = info.ssrc;
        let mut reserved = rtp_packet.header.clone();
        chain.reserve_header(&mut reserved);
        assert_ne!(rtp_packet.header.marshal_size(), reserved.marshal_size());

        chain.handle_write(packet).unwrap();
        chain.handle_timeout(now + Duration::from_secs(1)).unwrap();
        let sent = std::iter::from_fn(|| chain.poll_write())
            .find_map(|packet| match packet.message.packet {
                Packet::Rtp(packet) => Some(packet.header),
                _ => None,
            })
            .expect("the packet leaves the chain");
        assert_eq!(reserved.marshal_size(), sent.marshal_size());
    }

    /// The order that led to #437.
    #[test]
    fn a_chain_in_the_wrong_order_is_refused() {
        let error = Registry::new()
            .with(
                Slot::TwccReceiver.wire_side(1),
                crate::FlexFec03ReceiveBuilder::new().build(),
            )
            .with(
                Slot::TwccReceiver,
                crate::TwccReceiverBuilder::new().build(),
            )
            .build()
            .err()
            .expect("the recorder is behind the decoder");
        assert_eq!(
            "TwccReceiverInterceptor at TwccReceiver has to be closer to the wire than \
             FlexFec03ReceiveInterceptor at TwccReceiver.wire_side(1): lost packets are reported as \
             received, and repair packets are not reported",
            error.to_string()
        );
    }
}
