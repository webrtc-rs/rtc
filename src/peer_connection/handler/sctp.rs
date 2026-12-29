use crate::peer_connection::event::{RTCEventInternal, TaggedRTCEventInternal};
use crate::peer_connection::message::internal::{
    DTLSMessage, RTCMessageInternal, TaggedRTCMessageInternal,
};
use crate::peer_connection::transport::sctp::SctpTransport;
use bytes::{Bytes, BytesMut};
use datachannel::data_channel::{BufferedAmountThreshold, DataChannelMessage, DataChannelOutput};
use datachannel::message::Message;
use log::{debug, warn};
use sctp::{
    Association, AssociationError, AssociationEvent, AssociationHandle, DatagramEvent,
    EndpointEvent, Event, PayloadProtocolIdentifier, Stream, StreamEvent, StreamId,
};
use shared::error::{Error, Result};
use shared::marshal::Unmarshal;
use shared::{TransportContext, TransportMessage};
use std::collections::{HashMap, HashSet, VecDeque};
use std::time::Instant;

pub(crate) struct SctpHandlerContext {
    pub(crate) sctp_transport: SctpTransport,

    pub(crate) read_outs: VecDeque<TaggedRTCMessageInternal>,
    pub(crate) write_outs: VecDeque<TaggedRTCMessageInternal>,
    pub(crate) event_outs: VecDeque<TaggedRTCEventInternal>,

    // Batch-drain state: handle_read/handle_write/handle_timeout only INGEST (set
    // `flush_dirty`); poll_write flushes once per driver event-loop iteration, so a
    // burst from the driver's burst-read leaves in one pass. The association still
    // SACKs every second DATA packet within it. `now` carries the newest timestamp
    // seen into that flush.
    flush_dirty: bool,

    /// Set by [`SctpHandler::request_abort`]: abort every association at the next `poll_write`.
    abort_requested: bool,

    /// Streams left with unread data because the pipeline backlog was over its bound.
    ///
    /// This set is what makes bounded draining safe. `StreamEvent::Readable` is
    /// **edge-triggered** — `association/mod.rs` emits it from `handle_data` when a *new* DATA
    /// chunk arrives, and from ForwardTSN; it is never re-emitted merely because unread data
    /// remains. So a handler that stops mid-stream gets no further notification, and the
    /// moment back-pressure works the peer stops sending, so no new chunk arrives, so no new
    /// `Readable` fires: **the stream would deadlock exactly when the feature engages.**
    /// Remembering the stream here, and retrying from `handle_read`/`handle_timeout`, is the
    /// level-triggered re-arm that closes that hole.
    pending_readable: HashSet<(AssociationHandle, StreamId)>,

    /// Streams the peer created whose first message has not been drained yet.
    ///
    /// RFC 8832 §5.1: the Channel Type and Reliability Parameter of a `DATA_CHANNEL_OPEN`
    /// describe the data channel, and both of its directions are sent with them. The opener
    /// configures its stream from its own OPEN in `handle_write`; the accepting side has to
    /// configure its outgoing direction from the OPEN it receives, which is the first message
    /// on a stream the peer created. A stream enters this set on `StreamEvent::Opened` and
    /// leaves it when its first message is drained, so only that message can configure it,
    /// and a stream this side opened itself is never reconfigured by the peer.
    peer_opened_streams: HashSet<(AssociationHandle, StreamId)>,

    /// Associations that came up here and whose `SCTPHandshakeComplete` still waits in
    /// `event_outs`.
    ///
    /// Their inbound data is held back (parked in `pending_readable`) until the event has
    /// been handed on. The event and the data travel by different queues: `Event::Connected` becomes
    /// an event, which the pipeline hands on in `poll_event`, while a `Readable` stream
    /// becomes a read, which it hands on within the same `handle_read`. Data that came in the
    /// same sweep as the COOKIE ACK (or ECHO) that brought the association up — a peer may
    /// send the moment its own side is up — would otherwise reach the data channel handler
    /// before the event on which that handler opens the negotiated channels: the message
    /// finds its channel not open yet and is dropped, though SCTP has already acknowledged
    /// it. [`SctpHandler::poll_event`] takes the association out of here as it hands the
    /// event on, and the pipeline pumps the reads right after the events, so the held data
    /// follows at once.
    unannounced: HashSet<AssociationHandle>,

    /// Streams SCTP has removed whose `SCTPStreamClosed` still waits in `event_outs`.
    ///
    /// Their inbound data is held back (parked in `pending_readable`) until the event has been
    /// handed on, for the same reason as [`Self::unannounced`]: the close travels as an event,
    /// the data as a read. The peer may open its next data channel on the stream id as soon as
    /// the reset response has left, which can be before the close is polled. That channel's
    /// DCEP OPEN would otherwise reach the data channel handler while the old channel is still
    /// registered under the id, which would answer the OPEN and take its messages, or drop it if
    /// it was closed locally. [`SctpHandler::poll_event`] takes the stream out of here as it
    /// hands the event on. As with `unannounced`, the data waits in SCTP until events are polled.
    retiring: HashSet<(AssociationHandle, StreamId)>,

    /// Transport context of the most recent inbound datagram, **per association**.
    ///
    /// A resumed drain has no triggering packet to copy this from. A single `last_transport`
    /// would be wrong the moment the endpoint carries more than one association — and it can:
    /// `sctp_associations` is a map, and `establish_two()` in the tests builds exactly that
    /// case. Messages resumed for association A would then be stamped with B's peer address.
    ///
    /// Keyed by association because the 5-tuple is a property of the association, not of the
    /// stream. An association with no entry has never received a datagram, so it cannot have
    /// parked data either.
    association_transport: HashMap<AssociationHandle, TransportContext>,

    /// The newest instant a caller has supplied, seeded at construction.
    ///
    /// This is the one place in the core that genuinely needs a retained instant: the flush is
    /// armed by a `handle_*` but executed by the next `poll_write`, and `flush_transmits` does
    /// real time-dependent work there — retransmit timers, congestion window, SACK scheduling.
    /// It was `Option<Instant>` with an `unwrap_or_else(Instant::now)` fallback only because
    /// nothing seeded it; that fallback was taken on **every client connection**, for the flush
    /// that emits the INIT chunk. Seeding at construction makes the `Option` unnecessary.
    now: Instant,
}

impl SctpHandlerContext {
    pub(crate) fn new(now: Instant, sctp_transport: SctpTransport) -> Self {
        Self {
            sctp_transport,
            read_outs: VecDeque::new(),
            write_outs: VecDeque::new(),
            event_outs: VecDeque::new(),
            flush_dirty: false,
            abort_requested: false,
            pending_readable: HashSet::new(),
            peer_opened_streams: HashSet::new(),
            unannounced: HashSet::new(),
            retiring: HashSet::new(),
            association_transport: HashMap::new(),
            now,
        }
    }

    /// Records the newest instant a caller has supplied.
    ///
    /// `max` rather than assignment, and without a monotonicity assert: an outbound message
    /// carries the instant of the input that *caused* it, so `handle_write` can legitimately be
    /// handed one older than the newest seen. See the design's §9.3.
    fn observe(&mut self, now: Instant) {
        self.now = now.max(self.now);
    }
}

/// How many undelivered inbound messages the pipeline may hold before this handler stops
/// draining SCTP's reassembly queues.
///
/// Draining unconditionally is what defeats SCTP's own flow control: bytes left in a
/// reassembly queue are what `get_my_receiver_window_credit()` subtracts from
/// `max_receive_buffer_size`, and that credit is advertised as `a_rwnd` in every SACK. Empty
/// the queue on arrival and `a_rwnd` never falls, so the peer is never told to slow down and
/// the backlog reappears — unbounded — further up the pipeline. Leaving messages in the
/// reassembly queue is not a leak; it is the mechanism.
///
/// The bound is a message count, so the bytes held depend on message size; SCTP's own
/// `max_receive_buffer_size` (1 MiB by default, `SettingEngineBuilder::with_sctp_max_receive_buffer_size`)
/// is the byte-denominated bound underneath it and is what the peer actually sees.
pub(crate) const SCTP_PIPELINE_READ_BACKLOG_LIMIT: usize = 256;

/// SctpHandler implements SCTP Protocol handling
pub(crate) struct SctpHandler<'a> {
    ctx: &'a mut SctpHandlerContext,
    /// Undelivered messages already sitting in `pipeline_context.read_outs`.
    ///
    /// Passed in rather than read from `ctx` because **this handler's own `read_outs` is not
    /// where the backlog forms**: the pipeline drains it into `intermediate_routs` inside the
    /// same `handle_read` call, so it is empty again by the time anything could observe it.
    /// Bounding against it would be a no-op. The queue that actually grows when the
    /// application stops consuming is the pipeline's, one hop downstream.
    downstream_backlog: usize,
}

impl<'a> SctpHandler<'a> {
    pub(crate) fn new(ctx: &'a mut SctpHandlerContext, downstream_backlog: usize) -> Self {
        SctpHandler {
            ctx,
            downstream_backlog,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn forward_association_event(
        events: &mut VecDeque<TaggedRTCEventInternal>,
        pending: &mut HashSet<(AssociationHandle, StreamId)>,
        peer_opened: &mut HashSet<(AssociationHandle, StreamId)>,
        unannounced: &mut HashSet<AssociationHandle>,
        retiring: &mut HashSet<(AssociationHandle, StreamId)>,
        ch: AssociationHandle,
        event: Event,
        now: Instant,
    ) {
        let forwarded = match event {
            Event::HandshakeFailed { reason, .. } => {
                debug!(
                    "association_handle {} handshake failed due to {}",
                    ch.0, reason
                );
                None
            }
            Event::Connected => {
                debug!("association_handle {} is connected", ch.0);
                // Its data waits for the event (see `unannounced`).
                unannounced.insert(ch);
                Some(RTCEventInternal::SCTPHandshakeComplete(ch.0))
            }
            Event::AssociationLost { reason, id, .. } => {
                debug!("association_handle {} is closed due to {}", ch.0, reason);
                pending.remove(&(ch, id));
                peer_opened.remove(&(ch, id));
                // A later use of the id waits for this close (see `retiring`).
                retiring.insert((ch, id));
                Some(RTCEventInternal::SCTPStreamClosed(ch.0, id))
            }
            Event::Stream(StreamEvent::Opened { id, .. }) => {
                peer_opened.insert((ch, id));
                None
            }
            Event::Stream(StreamEvent::Readable { id, .. }) => {
                // Timeout processing has no inbound packet to drain against.
                // The normal level-triggered read path resumes this stream.
                pending.insert((ch, id));
                None
            }
            Event::Stream(StreamEvent::BufferedAmountLow { id, .. }) => {
                Some(RTCEventInternal::SCTPBufferedAmountLow(ch.0, id))
            }
            Event::Stream(StreamEvent::BufferedAmountHigh { id, .. }) => {
                Some(RTCEventInternal::SCTPBufferedAmountHigh(ch.0, id))
            }
            Event::Stream(StreamEvent::BufferedAmountReleased { id, n_bytes, .. }) => {
                Some(RTCEventInternal::SCTPBufferReleased(ch.0, id, n_bytes))
            }
            _ => None,
        };
        if let Some(event) = forwarded {
            events.push_back(TaggedRTCEventInternal { now, event });
        }
    }

    /// How many more messages may be pulled out of SCTP before the pipeline is over its bound.
    fn read_budget(&self) -> usize {
        SCTP_PIPELINE_READ_BACKLOG_LIMIT
            .saturating_sub(self.downstream_backlog)
            .saturating_sub(self.ctx.read_outs.len())
    }

    /// Drain one stream while budget allows, recording it as pending if data is left behind.
    ///
    /// Returns the messages read. The budget is checked **before** each `read_sctp()` because
    /// that call consumes a message: testing afterwards would mean having already taken the
    /// thing there was no room for.
    ///
    /// Both the immediate drain in `handle_read` and the resumed one in `resume_pending_reads`
    /// come through here, so the first message of a peer-opened stream configures the stream
    /// (see [`Self::apply_peer_reliability`]) whichever of the two delivers it.
    #[allow(clippy::too_many_arguments)]
    fn drain_stream(
        ctx_pending: &mut HashSet<(AssociationHandle, StreamId)>,
        peer_opened: &mut HashSet<(AssociationHandle, StreamId)>,
        unannounced: &HashSet<AssociationHandle>,
        retiring: &HashSet<(AssociationHandle, StreamId)>,
        conn: &mut Association,
        ch: AssociationHandle,
        id: StreamId,
        max_len: usize,
        budget: &mut usize,
        messages: &mut Vec<SctpMessage>,
    ) -> Result<()> {
        // An SCTP DATA chunk may arrive in the same flight as the tail of the
        // association handshake.  Do not expose that chunk to the DataChannel
        // handler while the association is still in COOKIE-WAIT/COOKIE-ECHOED:
        // doing so can announce `OnOpen` before the underlying data transport is
        // established, and an immediate application send cannot be transmitted
        // reliably.  Keep the chunk in SCTP's reassembly queue and let the
        // level-triggered pending path retry it after Event::Connected.
        //
        // Nor once it is established but its `SCTPHandshakeComplete` has not reached the
        // DataChannel handler yet (see `SctpHandlerContext::unannounced`): that handler opens
        // the negotiated channels on that event, and would drop data for one not open yet.
        //
        // Nor while the close of an earlier use of the stream id has not reached it either
        // (see `SctpHandlerContext::retiring`): this data belongs to the next channel.
        if conn.is_handshaking() || unannounced.contains(&ch) || retiring.contains(&(ch, id)) {
            ctx_pending.insert((ch, id));
            return Ok(());
        }

        let mut stream = match conn.stream(id) {
            Ok(stream) => stream,
            Err(Error::ErrStreamNotExisted) => {
                // Draining an earlier `Readable` of this stream can complete a deferred
                // reset and remove the stream, which leaves this event stale.
                ctx_pending.remove(&(ch, id));
                return Ok(());
            }
            Err(err) => return Err(err),
        };
        loop {
            if *budget == 0 {
                // Leave the rest in the reassembly queue: that is what shrinks `a_rwnd`.
                ctx_pending.insert((ch, id));
                return Ok(());
            }
            let chunks = match stream.read_sctp() {
                Ok(Some(chunks)) => chunks,
                Ok(None) | Err(Error::ErrStreamClosed) => {
                    // Draining the final message can complete a deferred reset and
                    // remove the stream. Preserve messages already collected in this batch.
                    ctx_pending.remove(&(ch, id));
                    return Ok(());
                }
                Err(err) => return Err(err),
            };
            // Reassemble straight into the delivered buffer: one copy instead of the
            // scratch-buffer round-trip (`max_len` preserves the max-message-size bound
            // `read()` enforced via `ErrShortBuffer`).
            let payload = chunks.to_payload(max_len)?;
            // An in-band channel is opened by a DATA_CHANNEL_OPEN on its stream (RFC 8832 §6),
            // so only the first message of a stream the peer created can be the OPEN that
            // describes it. A first message that is not DCEP belongs to an out-of-band
            // negotiated channel, which this side configured itself.
            if peer_opened.remove(&(ch, id)) && chunks.ppi == PayloadProtocolIdentifier::Dcep {
                Self::apply_peer_reliability(&mut stream, &payload)?;
            }
            messages.push(SctpMessage::Inbound(
                DataChannelMessage::default()
                    .with_association_handle(ch.0)
                    .with_stream_id(id)
                    .with_ppi(chunks.ppi)
                    .with_payload(payload)
                    .with_negotiated(false),
            ));
            *budget -= 1;
        }
    }

    /// Configures this side's outgoing direction of a peer-opened stream from the peer's
    /// `DATA_CHANNEL_OPEN`.
    ///
    /// RFC 8832 §5.1 defines the Channel Type and Reliability Parameter for the data channel
    /// as a whole, not for the opener's direction alone. Without this the accepting side
    /// sends every message ordered and fully reliable whatever the peer asked for: no U bit
    /// on an unordered channel, and no abandonment on a partially reliable one. This is the
    /// accept-side counterpart of the `set_reliability_params` call `handle_write` makes for
    /// an OPEN sent from this side, and uses the same Channel Type mapping.
    ///
    /// A payload that is not a well-formed OPEN is left alone: the data channel handler
    /// rejects it when it tries to accept the channel.
    fn apply_peer_reliability(stream: &mut Stream<'_>, payload: &[u8]) -> Result<()> {
        let mut buf = payload;
        if let Ok(Message::DataChannelOpen(data_channel_open)) = Message::unmarshal(&mut buf) {
            debug!(
                "sctp data channel open from peer {:?} for stream id {}",
                data_channel_open,
                stream.stream_identifier()
            );
            let (unordered, reliability_type) =
                ::datachannel::data_channel::DataChannel::get_reliability_params(
                    data_channel_open.channel_type,
                );
            match stream.set_reliability_params(
                unordered,
                reliability_type,
                data_channel_open.reliability_parameter,
            ) {
                // Reading the OPEN can complete a deferred reset and remove the stream, which
                // leaves nothing to configure.
                Ok(()) | Err(Error::ErrStreamClosed) => {}
                Err(err) => return Err(err),
            }
        }
        Ok(())
    }

    /// Retry streams parked by a full pipeline. The level-triggered half of the drain.
    fn resume_pending_reads(&mut self, now: Instant) -> Result<()> {
        if self.ctx.pending_readable.is_empty() {
            return Ok(());
        }
        let mut budget = self.read_budget();
        if budget == 0 {
            return Ok(());
        }

        let max_len = self.ctx.sctp_transport.internal_buffer.len();
        let mut pending: Vec<(AssociationHandle, StreamId)> =
            self.ctx.pending_readable.iter().copied().collect();
        pending.sort_unstable();

        let mut drained_any = false;
        for (ch, id) in pending {
            if budget == 0 {
                break;
            }
            let Some(transport) = self.ctx.association_transport.get(&ch).copied() else {
                // Never received a datagram, so it cannot have parked data.
                self.ctx.pending_readable.remove(&(ch, id));
                continue;
            };
            let Some(conn) = self.ctx.sctp_transport.sctp_associations.get_mut(&ch) else {
                // The association went away while parked; nothing to resume. Unreachable in
                // practice — the two sites that remove an association clear both maps with it
                // — so this drops the transport entry too rather than leaving the one map to
                // outlive the other.
                self.ctx.pending_readable.remove(&(ch, id));
                self.ctx.association_transport.remove(&ch);
                continue;
            };

            // Drained per association, and stamped with *that* association's 5-tuple: a
            // shared batch would let one association's messages inherit another's transport.
            let mut messages = vec![];
            Self::drain_stream(
                &mut self.ctx.pending_readable,
                &mut self.ctx.peer_opened_streams,
                &self.ctx.unannounced,
                &self.ctx.retiring,
                conn,
                ch,
                id,
                max_len,
                &mut budget,
                &mut messages,
            )?;

            for message in messages {
                if let SctpMessage::Inbound(message) = message {
                    drained_any = true;
                    self.ctx.read_outs.push_back(TaggedRTCMessageInternal {
                        now,
                        transport,
                        message: RTCMessageInternal::Dtls(DTLSMessage::SctpRead(message)),
                    });
                }
            }
        }

        if drained_any {
            // Reading drops bytes out of the reassembly queue, which raises the
            // receiver-window credit — the peer only learns that from a SACK, so flush.
            self.ctx.flush_dirty = true;
        }
        Ok(())
    }

    pub(crate) fn name(&self) -> &'static str {
        "SctpHandler"
    }

    /// Asks for every association to be aborted (W3C `close()`: "tear down the underlying SCTP
    /// association by sending an SCTP ABORT chunk").
    ///
    /// Done at this handler's next `poll_write`, not here, so the data still pending in the
    /// associations goes out first: [`Association::abort`] would discard it.
    ///
    /// `now` is when the connection is closed, which that flush and the ABORTs are stamped with.
    pub(crate) fn request_abort(&mut self, now: Instant) {
        self.ctx.observe(now);
        self.ctx.abort_requested = true;
    }

    /// Aborts every association and queues the ABORTs. The local data channels are closed
    /// abruptly, without their closing procedure (W3C `close()`), so the stream losses the aborts
    /// report are dropped rather than surfaced as `OnClose`.
    fn abort_associations(&mut self) {
        for association in self.ctx.sctp_transport.sctp_associations.values_mut() {
            if let Err(err) = association.abort() {
                warn!("failed to abort sctp association: {}", err);
            }
            while association.poll().is_some() {}
        }
        self.ctx.pending_readable.clear();
        self.ctx.peer_opened_streams.clear();
        self.ctx.unannounced.clear();
        self.ctx.retiring.clear();
        self.flush_transmits(self.ctx.now);
    }

    /// Batch-drain flush: gather every association's pending outbound in one pass
    /// into `write_outs`. Called once per event-loop iteration from poll_write when
    /// `flush_dirty` is set, after a burst of inbound packets has been ingested, so
    /// what they produced (a SACK per two DATA packets) leaves in one pass.
    fn flush_transmits(&mut self, now: Instant) {
        for conn in self.ctx.sctp_transport.sctp_associations.values_mut() {
            while let Some(x) = conn.poll_transmit(now) {
                self.ctx.write_outs.extend(datagrams(x));
            }
        }
    }
}

enum SctpMessage {
    Inbound(DataChannelMessage),
    Outbound(TransportMessage<Vec<Bytes>>),
}

impl<'a>
    sansio::Protocol<TaggedRTCMessageInternal, TaggedRTCMessageInternal, TaggedRTCEventInternal>
    for SctpHandler<'a>
{
    type Rout = TaggedRTCMessageInternal;
    type Wout = TaggedRTCMessageInternal;
    type Eout = TaggedRTCEventInternal;
    type Error = Error;
    type Time = Instant;

    fn handle_read(&mut self, msg: TaggedRTCMessageInternal) -> Result<()> {
        let now = msg.now;
        if let RTCMessageInternal::Dtls(DTLSMessage::Raw(dtls_message)) = msg.message {
            debug!("recv sctp RAW {:?}", msg.transport.peer_addr);

            if self.ctx.sctp_transport.sctp_endpoint.is_none() {
                warn!(
                    "drop sctp RAW {:?} due to sctp_endpoint is not ready yet",
                    msg.transport.peer_addr
                );
                return Ok(());
            }

            // A packet that DTLS decrypted proves DTLS is up as well as the event does, and a
            // driver that reads every datagram before it polls events delivers the peer's
            // first DATA, or its INIT, here ahead of `DTLSHandshakeComplete`.
            self.ctx.sctp_transport.establish_snap_association();
            self.ctx.sctp_transport.start_client_association(now)?;

            // Both are read before `sctp_transport` is split up below, which would otherwise
            // conflict with the borrow of `sctp_associations`.
            let max_len = self.ctx.sctp_transport.internal_buffer.len();
            let mut budget = self.read_budget();
            let mut inbound_transport = None;

            let (sctp_endpoint, sctp_associations) = (
                self.ctx
                    .sctp_transport
                    .sctp_endpoint
                    .as_mut()
                    .ok_or(Error::ErrSCTPNotEstablished)?,
                &mut self.ctx.sctp_transport.sctp_associations,
            );

            let mut sctp_events: HashMap<AssociationHandle, VecDeque<AssociationEvent>> =
                HashMap::new();
            if let Some((ch, event)) = sctp_endpoint.handle(
                msg.now,
                msg.transport.peer_addr,
                msg.transport.ecn,
                dtls_message.freeze(), //TODO: switch API Bytes to BytesMut
            ) {
                // `ch` is the association this datagram belongs to — the only safe key for
                // remembering its 5-tuple.
                inbound_transport = Some((ch, msg.transport));
                match event {
                    DatagramEvent::NewAssociation(conn) => {
                        sctp_associations.insert(ch, conn);
                    }
                    DatagramEvent::AssociationEvent(event) => {
                        sctp_events.entry(ch).or_default().push_back(event);
                    }
                    _ => {}
                }
            }

            let mut messages = vec![];
            {
                let mut endpoint_events: Vec<(AssociationHandle, EndpointEvent)> = vec![];

                for (ch, conn) in sctp_associations.iter_mut() {
                    for (event_ch, conn_events) in sctp_events.iter_mut() {
                        if ch == event_ch {
                            for event in conn_events.drain(..) {
                                debug!(
                                    "association_handle {} handle_event for Datagram from {}",
                                    ch.0, msg.transport.peer_addr
                                );
                                conn.handle_event(event);
                            }
                        }
                    }

                    while let Some(event) = conn.poll() {
                        match event {
                            Event::Stream(StreamEvent::Readable { id, .. }) => {
                                Self::drain_stream(
                                    &mut self.ctx.pending_readable,
                                    &mut self.ctx.peer_opened_streams,
                                    &self.ctx.unannounced,
                                    &self.ctx.retiring,
                                    conn,
                                    *ch,
                                    id,
                                    max_len,
                                    &mut budget,
                                    &mut messages,
                                )?;
                            }
                            event => Self::forward_association_event(
                                &mut self.ctx.event_outs,
                                &mut self.ctx.pending_readable,
                                &mut self.ctx.peer_opened_streams,
                                &mut self.ctx.unannounced,
                                &mut self.ctx.retiring,
                                *ch,
                                event,
                                now,
                            ),
                        }
                    }

                    while let Some(event) = conn.poll_endpoint_event() {
                        endpoint_events.push((*ch, event));
                    }
                    // Transmit flush is deferred to poll_write (batch-drain), once
                    // per burst of inbound packets.
                }

                // Teardown safety: each association that emitted an endpoint event
                // is about to be removed below (drain/shutdown). Flush ITS pending
                // outbound now — the deferred poll_write flush runs after removal and
                // would drop its final packets. Only the draining associations are
                // touched, so non-draining ones keep coalescing and still flush
                // normally in poll_write.
                for (drained_ch, _event) in &endpoint_events {
                    if let Some(conn) = sctp_associations.get_mut(drained_ch) {
                        while let Some(x) = conn.poll_transmit(now) {
                            messages.push(SctpMessage::Outbound(x));
                        }
                    }
                }

                for (ch, event) in endpoint_events {
                    sctp_endpoint.handle_event(ch, event); // handle drain event
                    sctp_associations.remove(&ch);
                    self.ctx.sctp_transport.association_removed = true;
                    self.ctx.event_outs.push_back(TaggedRTCEventInternal {
                        now,
                        event: RTCEventInternal::SCTPAssociationClosed(ch.0),
                    });
                    // Drop the per-association bookkeeping with it, or a long-lived endpoint
                    // accumulates entries for associations that no longer exist.
                    self.ctx.association_transport.remove(&ch);
                    self.ctx.pending_readable.retain(|(pch, _)| *pch != ch);
                    self.ctx.peer_opened_streams.retain(|(pch, _)| *pch != ch);
                    self.ctx.unannounced.remove(&ch);
                    self.ctx.retiring.retain(|(pch, _)| *pch != ch);
                }
            }

            for message in messages {
                match message {
                    SctpMessage::Inbound(message) => {
                        debug!(
                            "recv sctp data channel message {:?}",
                            msg.transport.peer_addr
                        );
                        self.ctx.read_outs.push_back(TaggedRTCMessageInternal {
                            now: msg.now,
                            transport: msg.transport,
                            message: RTCMessageInternal::Dtls(DTLSMessage::SctpRead(message)),
                        })
                    }
                    SctpMessage::Outbound(transmit) => {
                        self.ctx.write_outs.extend(datagrams(transmit));
                    }
                }
            }

            if let Some((ch, transport)) = inbound_transport
                && self.ctx.sctp_transport.sctp_associations.contains_key(&ch)
            {
                self.ctx.association_transport.insert(ch, transport);
            }

            // The application may have drained while this packet was in flight, so retry
            // anything parked before giving up until the retry timer.
            self.resume_pending_reads(now)?;

            // Ingest done — mark dirty so poll_write runs the single flush.
            self.ctx.flush_dirty = true;
            self.ctx.observe(now);
        } else {
            // Bypass
            debug!("bypass sctp read {:?}", msg.transport.peer_addr);
            self.ctx.read_outs.push_back(msg);
        }
        Ok(())
    }

    fn poll_read(&mut self) -> Option<Self::Rout> {
        // Top up from streams parked by back-pressure. This is exactly when capacity has
        // appeared — somebody is asking for data, so the pipeline ahead has drained — and it
        // needs no timer, no invented interval and no influence on `poll_timeout`.
        //
        // It is also the level-triggered half of the bounded drain. `StreamEvent::Readable`
        // is edge-triggered: it fires on a *new* DATA chunk, never because unread data
        // remains. The moment back-pressure works the peer stops sending, so nothing arrives
        // to re-trigger the drain — without this the stream would deadlock precisely when the
        // feature engages.
        if self.ctx.read_outs.is_empty() && !self.ctx.pending_readable.is_empty() {
            let now = self.ctx.now;
            if let Err(err) = self.resume_pending_reads(now) {
                warn!("failed to resume parked SCTP streams: {}", err);
            }
        }
        self.ctx.read_outs.pop_front()
    }

    fn handle_write(&mut self, msg: TaggedRTCMessageInternal) -> Result<()> {
        let now = msg.now;
        if let RTCMessageInternal::Dtls(DTLSMessage::SctpWrite(output)) = msg.message {
            debug!(
                "send sctp data channel message to {:?}",
                msg.transport.peer_addr
            );

            if let DataChannelOutput::Message(message) = &output
                && message.payload.len() > self.ctx.sctp_transport.internal_buffer.len()
            {
                return Err(Error::ErrOutboundPacketTooLarge);
            }

            let (association_handle, stream_id) = output.stream();
            let stream_key = (AssociationHandle::new(association_handle), stream_id);

            // SCTP has removed the stream, and the data channel handler wrote this before it heard
            // of that (see `SctpHandlerContext::retiring`). It belongs to the channel that closed:
            // a DCEP OPEN would open the stream again with no channel behind it, and a close would
            // reset it once more, closing whatever the peer opens next on the id.
            if self.ctx.retiring.contains(&stream_key) {
                debug!("dropped a write to stream {stream_id}, which closed");
                return Ok(());
            }

            let conn = self
                .ctx
                .sctp_transport
                .sctp_associations
                .get_mut(&stream_key.0)
                .ok_or(Error::ErrAssociationNotExisted)?;
            match output {
                DataChannelOutput::Message(mut message) => {
                    let mut is_sent = true;
                    if message.ppi == PayloadProtocolIdentifier::Dcep
                        && let Message::DataChannelOpen(data_channel_open) =
                            Message::unmarshal(&mut &message.payload[..])?
                    {
                        debug!(
                            "sctp data channel open {data_channel_open:?} for stream id {stream_id}"
                        );
                        let (unordered, reliability_type) =
                            ::datachannel::data_channel::DataChannel::get_reliability_params(
                                data_channel_open.channel_type,
                            );
                        let mut stream = match conn.open_stream(stream_id, message.ppi) {
                            Ok(stream) => stream,
                            // The peer's data reached SCTP before this side opened the stream,
                            // and SCTP created the stream from it: the peer sent before this
                            // side created its negotiated channel, or, both having created it
                            // before negotiating, with the end of the SCTP handshake, before the
                            // connected procedure here opened it. No other channel of this side
                            // has the stream, as `create_data_channel` refuses an id in use, so
                            // the channel takes it over, with its own settings.
                            Err(Error::ErrStreamAlreadyExist) if message.negotiated => {
                                debug!(
                                    "negotiated channel takes over stream {stream_id}, which the peer's data opened"
                                );
                                conn.stream(stream_id)?
                            }
                            Err(err) => return Err(err),
                        };
                        stream.set_reliability_params(
                            unordered,
                            reliability_type,
                            data_channel_open.reliability_parameter,
                        )?;
                        // This side owns the stream's parameters now. A record left by an
                        // earlier, peer-created use of the same stream id must not let a
                        // later OPEN from the peer override them.
                        self.ctx.peer_opened_streams.remove(&stream_key);

                        // Out-of-band negotiated channels (W3C WebRTC
                        // `RTCDataChannelInit.negotiated`) only open the SCTP
                        // stream locally; the DCEP handshake must not be sent
                        // to the peer, which already created its own channel
                        // with the pre-agreed stream id.
                        is_sent = !message.negotiated;
                    }

                    if is_sent {
                        let mut stream = conn.stream(stream_id)?;
                        if stream.is_writable() {
                            // The payload is owned end-to-end (the DataChannel `send` API
                            // takes the buffer by value), so hand it to SCTP zero-copy:
                            // `freeze()` is O(1) and the enqueued chunks are refcounted
                            // slices, eliminating a per-message alloc + full-payload memcpy.
                            let payload = std::mem::take(&mut message.payload).freeze();
                            stream.write_chunk_with_ppi(now, &payload, message.ppi)?;
                        }
                    }
                }
                DataChannelOutput::Close { .. } => {
                    debug!("sctp data channel close for stream id {stream_id}");
                    // Closing can retire the stream at once, when the peer's reset
                    // was only waiting for its unread messages.
                    conn.stream(stream_id)?.close(now)?;
                    // Closing drops what was left unread, so nothing parked remains.
                    self.ctx.pending_readable.remove(&stream_key);

                    // The stream reset is asynchronous. Keep the RTC channel's
                    // stream ID reserved until SCTP reports AssociationLost.
                }
                DataChannelOutput::Threshold { threshold, .. } => {
                    debug!(
                        "sctp data channel set threshold {threshold:?} for stream id {stream_id}"
                    );
                    let mut stream = conn.stream(stream_id)?;
                    match threshold {
                        BufferedAmountThreshold::Low(threshold) => {
                            stream.set_buffered_amount_low_threshold(threshold as usize)?;
                        }
                        BufferedAmountThreshold::High(threshold) => {
                            stream.set_buffered_amount_high_threshold(threshold as usize)?;
                        }
                        _ => {}
                    }
                }
                _ => {}
            }

            // Transmit flush is deferred to poll_write (batch-drain).
            // Ingest done — mark dirty so poll_write runs the single flush.
            self.ctx.flush_dirty = true;
            self.ctx.observe(now);
        } else {
            // Bypass
            debug!("Bypass sctp write {:?}", msg.transport.peer_addr);
            self.ctx.write_outs.push_back(msg);
        }
        Ok(())
    }

    fn poll_write(&mut self) -> Option<Self::Wout> {
        // Batch-drain: run the single deferred transmit flush for this event-loop
        // iteration before serving queued outbound.
        if self.ctx.flush_dirty || self.ctx.abort_requested {
            self.ctx.flush_dirty = false;
            self.flush_transmits(self.ctx.now);
        }
        // After the flush above, so data the associations still held is sent before the ABORT.
        if std::mem::take(&mut self.ctx.abort_requested) {
            self.abort_associations();
        }
        self.ctx.write_outs.pop_front()
    }

    fn handle_event(&mut self, evt: TaggedRTCEventInternal) -> Result<()> {
        // The event's instant arms the deferred flush below, so `poll_write` can stamp the
        // client INIT with the time the handshake completed rather than the wall clock.
        let now = evt.now;
        self.ctx.observe(now);

        // DTLSHandshakeComplete is not terminated here since SRTP handler needs it
        let dtls_complete = matches!(&evt.event, RTCEventInternal::DTLSHandshakeComplete(_, _));
        if dtls_complete {
            debug!("sctp recv dtls handshake complete");

            self.ctx.sctp_transport.establish_snap_association();

            self.ctx.sctp_transport.start_client_association(now)?;
            // `connect` may have queued the client INIT. Mark dirty so poll_write emits
            // it at the next flush instead of waiting for a later handle_* (the
            // deferred flush is the only transmit path).
            self.ctx.flush_dirty = true;
        }

        // The DTLS transport the associations run over has ended, so they are over too.
        // Nothing is sent: there is no transport left to send it on. The data channel handler,
        // next in line for this event, closes the channels themselves.
        if matches!(
            &evt.event,
            RTCEventInternal::DTLSClosed | RTCEventInternal::DTLSFailed
        ) {
            debug!("sctp closing associations: dtls has ended");
            for association in self.ctx.sctp_transport.sctp_associations.values_mut() {
                if let Err(err) = association.close(AssociationError::ApplicationClosed) {
                    warn!("failed to close sctp association: {}", err);
                }
            }
            self.ctx.pending_readable.clear();
            self.ctx.peer_opened_streams.clear();
            self.ctx.unannounced.clear();
            self.ctx.retiring.clear();
        }

        self.ctx.event_outs.push_back(evt);

        Ok(())
    }

    fn poll_event(&mut self) -> Option<Self::Eout> {
        // Application reads can finish a deferred reset without receiving another
        // datagram. Surface the resulting lifecycle and credit events on this path too.
        for (ch, conn) in self.ctx.sctp_transport.sctp_associations.iter_mut() {
            while let Some(event) = conn.poll() {
                Self::forward_association_event(
                    &mut self.ctx.event_outs,
                    &mut self.ctx.pending_readable,
                    &mut self.ctx.peer_opened_streams,
                    &mut self.ctx.unannounced,
                    &mut self.ctx.retiring,
                    *ch,
                    event,
                    self.ctx.now,
                );
            }
        }
        let evt = self.ctx.event_outs.pop_front()?;
        // The next handler takes this event before any read the pipeline pumps after it, so
        // the association's data may follow from now on (see `SctpHandlerContext::unannounced`).
        match &evt.event {
            RTCEventInternal::SCTPHandshakeComplete(handle) => {
                self.ctx
                    .unannounced
                    .remove(&AssociationHandle::new(*handle));
            }
            // Likewise, a later use of the stream id may follow its close (see `retiring`).
            RTCEventInternal::SCTPStreamClosed(handle, id) => {
                self.ctx
                    .retiring
                    .remove(&(AssociationHandle::new(*handle), *id));
            }
            _ => {}
        }
        Some(evt)
    }

    fn handle_timeout(&mut self, now: Instant) -> Result<()> {
        if self.ctx.sctp_transport.sctp_endpoint.is_none() {
            return Ok(());
        }

        let mut transmits = vec![];

        let (sctp_endpoint, sctp_associations) = (
            self.ctx
                .sctp_transport
                .sctp_endpoint
                .as_mut()
                .ok_or(Error::ErrSCTPNotEstablished)?,
            &mut self.ctx.sctp_transport.sctp_associations,
        );

        let mut endpoint_events: Vec<(AssociationHandle, EndpointEvent)> = vec![];
        for (ch, conn) in sctp_associations.iter_mut() {
            conn.handle_timeout(now);
            while let Some(event) = conn.poll() {
                Self::forward_association_event(
                    &mut self.ctx.event_outs,
                    &mut self.ctx.pending_readable,
                    &mut self.ctx.peer_opened_streams,
                    &mut self.ctx.unannounced,
                    &mut self.ctx.retiring,
                    *ch,
                    event,
                    now,
                );
            }

            while let Some(event) = conn.poll_endpoint_event() {
                endpoint_events.push((*ch, event));
            }
            // Transmit flush is deferred to poll_write (batch-drain).
        }

        // Teardown safety (see handle_read): flush each draining association's final
        // packets before it is removed below, so the deferred flush doesn't drop
        // them. Non-draining associations flush normally in poll_write.
        for (drained_ch, _event) in &endpoint_events {
            if let Some(conn) = sctp_associations.get_mut(drained_ch) {
                while let Some(x) = conn.poll_transmit(now) {
                    transmits.push(x);
                }
            }
        }

        for (ch, event) in endpoint_events {
            sctp_endpoint.handle_event(ch, event); // handle drain event
            sctp_associations.remove(&ch);
            self.ctx.sctp_transport.association_removed = true;
            self.ctx.event_outs.push_back(TaggedRTCEventInternal {
                now,
                event: RTCEventInternal::SCTPAssociationClosed(ch.0),
            });
            self.ctx.association_transport.remove(&ch);
            self.ctx.pending_readable.retain(|(pch, _)| *pch != ch);
            self.ctx.peer_opened_streams.retain(|(pch, _)| *pch != ch);
            self.ctx.unannounced.remove(&ch);
            self.ctx.retiring.retain(|(pch, _)| *pch != ch);
        }

        for transmit in transmits {
            self.ctx.write_outs.extend(datagrams(transmit));
        }

        // Timer processed — mark dirty so poll_write runs the single flush.
        self.ctx.flush_dirty = true;
        self.ctx.observe(now);

        Ok(())
    }

    fn poll_timeout(&mut self) -> Option<Instant> {
        let mut eto = None;

        for conn in self.ctx.sctp_transport.sctp_associations.values() {
            if let Some(timeout) = conn.poll_timeout() {
                eto = Some(eto.map_or(timeout, |e: Instant| e.min(timeout)));
            }
        }

        eto
    }

    fn close(&mut self, _now: Instant) -> Result<()> {
        Ok(())
    }
}

/// The packets of a transmit, each as a message of its own.
fn datagrams(
    transmit: TransportMessage<Vec<Bytes>>,
) -> impl Iterator<Item = TaggedRTCMessageInternal> {
    let (now, transport) = (transmit.now, transmit.transport);
    transmit
        .message
        .into_iter()
        .map(move |raw| TaggedRTCMessageInternal {
            now,
            transport,
            message: RTCMessageInternal::Dtls(DTLSMessage::Raw(BytesMut::from(&raw[..]))),
        })
}

#[cfg(test)]
mod tests {
    //! Coverage for the batch-drain teardown-safety flush.
    //!
    //! `handle_read` / `handle_timeout` normally only INGEST and defer the transmit
    //! flush to `poll_write`. But when an association drains (graceful shutdown) it is
    //! removed in that same call — so its final packet (SHUTDOWN / SHUTDOWN_COMPLETE)
    //! would be dropped by a flush that runs *after* removal, and the peer would hang
    //! waiting for it. The teardown-safety block flushes pending outbound *before*
    //! removal. These tests drive a real client<->server SCTP handshake through the
    //! public `sctp` API (no DTLS/ICE), then verify the draining association's final
    //! packet reaches `write_outs` instead of being lost.

    use super::*;
    use crate::data_channel::RTCDataChannelId;
    use crate::data_channel::registry::DataChannelRegistry;
    use crate::peer_connection::configuration::setting_engine::SctpMaxMessageSize;
    use crate::peer_connection::event::{RTCDataChannelEvent, RTCPeerConnectionEvent};
    use crate::peer_connection::handler::datachannel::{
        DataChannelHandler, DataChannelHandlerContext,
    };
    use crate::peer_connection::message::internal::DataChannelEvent;
    use crate::peer_connection::transport::dtls::role::RTCDtlsRole;
    use crate::peer_connection::transport::{RTCTransportId, TransportKind};
    use crate::statistics::accumulator::RTCStatsAccumulator;
    use datachannel::message::message_channel_ack::DataChannelAck;
    use datachannel::message::message_channel_open::{
        CHANNEL_PRIORITY_NORMAL, ChannelType, DataChannelOpen,
    };
    use sansio::Protocol;
    use sctp::{
        Association, ClientConfig, Endpoint, EndpointConfig, ReliabilityType, ServerConfig,
        TransportConfig,
    };
    use shared::{TransportProtocol, marshal::Marshal};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::time::Duration;

    /// A fixed nonce keeps test ids deterministic while still distinguishing the kinds.
    fn test_transport_id(kind: TransportKind) -> RTCTransportId {
        RTCTransportId::new(0xabcd_ef01_2345_6789, kind)
    }

    fn client_addr() -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4444)
    }

    fn server_addr() -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5555)
    }

    /// An established client<->server SCTP association pair, driven purely through the
    /// public `sctp` API so a handler test can operate on a real, connected
    /// association without standing up the full peer-connection stack.
    struct Established {
        client_ep: Endpoint,
        client_ch: AssociationHandle,
        client_conn: Association,
        server_ep: Endpoint,
        server_ch: AssociationHandle,
        server_conn: Association,
    }

    /// Drain every datagram an association currently wants to transmit.
    fn drain_transmits(conn: &mut Association, now: Instant) -> Vec<Bytes> {
        let mut out = vec![];
        while let Some(t) = conn.poll_transmit(now) {
            out.extend(t.message);
        }
        out
    }

    /// Run the SCTP handshake to completion and return the established pair. The
    /// shuttle plays the role the ICE handler plays in production: it rewrites each
    /// datagram's source address for the receiving endpoint.
    fn establish() -> Established {
        let now = Instant::now();

        let mut client_ep = Endpoint::new(
            client_addr(),
            TransportProtocol::UDP,
            EndpointConfig::default().into(),
            None,
        );
        let mut server_ep = Endpoint::new(
            server_addr(),
            TransportProtocol::UDP,
            EndpointConfig::default().into(),
            Some(ServerConfig::new(TransportConfig::default()).into()),
        );

        let (client_ch, mut client_conn) = client_ep
            .connect(
                now,
                ClientConfig::new(TransportConfig::default()),
                server_addr(),
            )
            .expect("client connect");

        let mut server_conns: HashMap<AssociationHandle, Association> = HashMap::new();
        let mut connected = false;

        for _ in 0..50 {
            // client -> server
            let c_out = drain_transmits(&mut client_conn, now);
            let mut moved = !c_out.is_empty();
            for dgram in c_out {
                if let Some((ch, event)) = server_ep.handle(now, client_addr(), None, dgram) {
                    match event {
                        DatagramEvent::NewAssociation(conn) => {
                            server_conns.insert(ch, conn);
                        }
                        DatagramEvent::AssociationEvent(e) => {
                            if let Some(sc) = server_conns.get_mut(&ch) {
                                sc.handle_event(e);
                            }
                        }
                        _ => {}
                    }
                }
            }

            // server -> client
            let mut s_out = vec![];
            for sc in server_conns.values_mut() {
                while sc.poll().is_some() {}
                s_out.extend(drain_transmits(sc, now));
            }
            moved |= !s_out.is_empty();
            for dgram in s_out {
                if let Some((_ch, DatagramEvent::AssociationEvent(e))) =
                    client_ep.handle(now, server_addr(), None, dgram)
                {
                    client_conn.handle_event(e);
                }
            }

            while let Some(event) = client_conn.poll() {
                if let Event::Connected = event {
                    connected = true;
                }
            }

            if connected && !moved {
                break;
            }
        }

        assert!(connected, "SCTP handshake did not complete");
        assert_eq!(server_conns.len(), 1, "exactly one server association");
        let (server_ch, server_conn) = server_conns.into_iter().next().unwrap();

        Established {
            client_ep,
            client_ch,
            client_conn,
            server_ep,
            server_ch,
            server_conn,
        }
    }

    /// Build a client association that has sent COOKIE-ECHO but has not yet received COOKIE-ACK,
    /// then create one DATA datagram from the already-established server.  This is the ordering
    /// that can occur when a peer opens a DataChannel in the same flight as the final SCTP
    /// handshake packet.
    fn client_with_data_before_cookie_ack() -> (SctpHandlerContext, Vec<Bytes>, Vec<Bytes>) {
        client_with_open_before_cookie_ack(ChannelType::Reliable, 0)
    }

    /// [`client_with_data_before_cookie_ack`] with the early `DATA_CHANNEL_OPEN` carrying the
    /// given channel type and reliability parameter.
    fn client_with_open_before_cookie_ack(
        channel_type: ChannelType,
        reliability_parameter: u32,
    ) -> (SctpHandlerContext, Vec<Bytes>, Vec<Bytes>) {
        let now = Instant::now();

        let mut client_ep = Endpoint::new(
            client_addr(),
            TransportProtocol::UDP,
            EndpointConfig::default().into(),
            None,
        );
        let mut server_ep = Endpoint::new(
            server_addr(),
            TransportProtocol::UDP,
            EndpointConfig::default().into(),
            Some(ServerConfig::new(TransportConfig::default()).into()),
        );

        let (client_ch, mut client_conn) = client_ep
            .connect(
                now,
                ClientConfig::new(TransportConfig::default()),
                server_addr(),
            )
            .expect("client connect");

        // Client INIT -> server association.
        let init = drain_transmits(&mut client_conn, now);
        let (server_ch, mut server_conn) = init
            .into_iter()
            .find_map(|dgram| {
                server_ep.handle(now, client_addr(), None, dgram).and_then(
                    |(ch, event)| match event {
                        DatagramEvent::NewAssociation(conn) => Some((ch, conn)),
                        _ => None,
                    },
                )
            })
            .expect("server association");

        // Server INIT-ACK -> client COOKIE-ECHO.
        let init_ack = drain_transmits(&mut server_conn, now);
        for dgram in init_ack {
            if let Some((ch, DatagramEvent::AssociationEvent(event))) =
                client_ep.handle(now, server_addr(), None, dgram)
            {
                assert_eq!(ch, client_ch);
                client_conn.handle_event(event);
            }
        }
        let cookie_echo = drain_transmits(&mut client_conn, now);

        // Server processes COOKIE-ECHO and becomes established, producing COOKIE-ACK.
        for dgram in cookie_echo {
            if let Some((ch, DatagramEvent::AssociationEvent(event))) =
                server_ep.handle(now, client_addr(), None, dgram)
            {
                assert_eq!(ch, server_ch);
                server_conn.handle_event(event);
            }
        }
        while server_conn.poll().is_some() {}
        let cookie_ack = drain_transmits(&mut server_conn, now);
        assert!(!cookie_ack.is_empty(), "server must produce COOKIE-ACK");

        // Send a DCEP OPEN before the client receives COOKIE-ACK.
        let dcep_open = Message::DataChannelOpen(DataChannelOpen::new(
            channel_type,
            CHANNEL_PRIORITY_NORMAL,
            reliability_parameter,
            b"early-channel".to_vec(),
            Vec::new(),
        ))
        .marshal()
        .expect("DCEP OPEN");
        {
            let mut stream = server_conn
                .open_stream(1, PayloadProtocolIdentifier::Dcep)
                .expect("open server stream");
            stream
                .write_sctp(
                    now,
                    &Bytes::from(dcep_open),
                    PayloadProtocolIdentifier::Dcep,
                )
                .expect("server data");
        }
        let early_data = drain_transmits(&mut server_conn, now);
        assert!(!early_data.is_empty(), "server must produce DCEP DATA");

        (
            client_ctx(now, client_ep, client_ch, client_conn),
            cookie_ack,
            early_data,
        )
    }

    /// Establish TWO independent associations on a single client endpoint (each to
    /// its own server), so a handler test can drain one while the other stays live.
    fn establish_two() -> (
        Endpoint,
        AssociationHandle,
        Association,
        AssociationHandle,
        Association,
    ) {
        let now = Instant::now();
        let server_a_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5555);
        let server_b_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 6666);

        let mut client_ep = Endpoint::new(
            client_addr(),
            TransportProtocol::UDP,
            EndpointConfig::default().into(),
            None,
        );
        let mut server_a = Endpoint::new(
            server_a_addr,
            TransportProtocol::UDP,
            EndpointConfig::default().into(),
            Some(ServerConfig::new(TransportConfig::default()).into()),
        );
        let mut server_b = Endpoint::new(
            server_b_addr,
            TransportProtocol::UDP,
            EndpointConfig::default().into(),
            Some(ServerConfig::new(TransportConfig::default()).into()),
        );

        let (ch_a, mut conn_a) = client_ep
            .connect(
                now,
                ClientConfig::new(TransportConfig::default()),
                server_a_addr,
            )
            .expect("connect A");
        let (ch_b, mut conn_b) = client_ep
            .connect(
                now,
                ClientConfig::new(TransportConfig::default()),
                server_b_addr,
            )
            .expect("connect B");

        let mut sa: HashMap<AssociationHandle, Association> = HashMap::new();
        let mut sb: HashMap<AssociationHandle, Association> = HashMap::new();
        let mut a_up = false;
        let mut b_up = false;

        for _ in 0..100 {
            let mut moved = false;

            // client A -> server A, client B -> server B
            for d in drain_transmits(&mut conn_a, now) {
                moved = true;
                if let Some((ch, ev)) = server_a.handle(now, client_addr(), None, d) {
                    match ev {
                        DatagramEvent::NewAssociation(c) => {
                            sa.insert(ch, c);
                        }
                        DatagramEvent::AssociationEvent(e) => {
                            if let Some(c) = sa.get_mut(&ch) {
                                c.handle_event(e);
                            }
                        }
                        _ => {}
                    }
                }
            }
            for d in drain_transmits(&mut conn_b, now) {
                moved = true;
                if let Some((ch, ev)) = server_b.handle(now, client_addr(), None, d) {
                    match ev {
                        DatagramEvent::NewAssociation(c) => {
                            sb.insert(ch, c);
                        }
                        DatagramEvent::AssociationEvent(e) => {
                            if let Some(c) = sb.get_mut(&ch) {
                                c.handle_event(e);
                            }
                        }
                        _ => {}
                    }
                }
            }

            // servers -> client (client_ep routes back by verification tag)
            let mut back = vec![];
            for c in sa.values_mut() {
                while c.poll().is_some() {}
                for d in drain_transmits(c, now) {
                    back.push((server_a_addr, d));
                }
            }
            for c in sb.values_mut() {
                while c.poll().is_some() {}
                for d in drain_transmits(c, now) {
                    back.push((server_b_addr, d));
                }
            }
            for (from, d) in back {
                moved = true;
                if let Some((ch, DatagramEvent::AssociationEvent(e))) =
                    client_ep.handle(now, from, None, d)
                {
                    if ch == ch_a {
                        conn_a.handle_event(e);
                    } else if ch == ch_b {
                        conn_b.handle_event(e);
                    }
                }
            }

            while let Some(ev) = conn_a.poll() {
                if let Event::Connected = ev {
                    a_up = true;
                }
            }
            while let Some(ev) = conn_b.poll() {
                if let Event::Connected = ev {
                    b_up = true;
                }
            }

            if a_up && b_up && !moved {
                break;
            }
        }

        assert!(a_up && b_up, "both associations must connect");
        (client_ep, ch_a, conn_a, ch_b, conn_b)
    }

    /// Wrap an established client endpoint + association in a handler context.
    fn client_ctx(
        now: Instant,
        client_ep: Endpoint,
        ch: AssociationHandle,
        conn: Association,
    ) -> SctpHandlerContext {
        let mut transport = SctpTransport::new(
            SctpMaxMessageSize::default(),
            None,
            None,
            test_transport_id(TransportKind::Sctp),
            test_transport_id(TransportKind::Dtls),
        );
        transport
            .internal_buffer
            .resize(SctpMaxMessageSize::DEFAULT_MESSAGE_SIZE as usize, 0);
        transport.sctp_endpoint = Some(client_ep);
        transport.sctp_associations.insert(ch, conn);
        SctpHandlerContext::new(now, transport)
    }

    // First-chunk types we assert on (RFC 9260 §3.2). The `sctp` crate keeps its
    // `CT_*` constants crate-private, so we decode the wire format directly.
    const CT_PAYLOAD_DATA: u8 = 0;
    const CT_SHUTDOWN: u8 = 7;
    const CT_SHUTDOWN_COMPLETE: u8 = 14;

    /// First SCTP chunk type of every datagram flushed into `write_outs`. The SCTP
    /// common header is a fixed 12 bytes (RFC 9260 §3.1), so the first chunk's type
    /// field is byte 12.
    fn flushed_chunk_types(ctx: &SctpHandlerContext) -> Vec<u8> {
        ctx.write_outs
            .iter()
            .filter_map(|m| match &m.message {
                RTCMessageInternal::Dtls(DTLSMessage::Raw(raw)) if raw.len() > 12 => Some(raw[12]),
                _ => None,
            })
            .collect()
    }

    const CT_SACK: u8 = 3;

    /// The advertised receiver window (`a_rwnd`) from the first flushed SACK.
    ///
    /// Asserting on the wire rather than on the association's internal credit: `a_rwnd` is
    /// what the peer actually reads, and `get_my_receiver_window_credit()` is `pub(crate)` to
    /// the `sctp` crate anyway. Layout is RFC 9260 §3.3.4 — 12-byte common header, then the
    /// 4-byte chunk header, then a 4-byte Cumulative TSN Ack, then `a_rwnd`.
    fn flushed_sack_a_rwnd(flushed: &[TaggedRTCMessageInternal]) -> Option<u32> {
        flushed.iter().find_map(|m| match &m.message {
            RTCMessageInternal::Dtls(DTLSMessage::Raw(raw))
                if raw.len() >= 24 && raw[12] == CT_SACK =>
            {
                Some(u32::from_be_bytes([raw[20], raw[21], raw[22], raw[23]]))
            }
            _ => None,
        })
    }

    /// Feed `dgrams` to a client handler with the given downstream backlog, flush, and return
    /// the resulting context.
    fn run_client(
        now: Instant,
        e: Established,
        dgrams: Vec<Bytes>,
        backlog: usize,
    ) -> (SctpHandlerContext, Vec<TaggedRTCMessageInternal>) {
        let mut ctx = client_ctx(now, e.client_ep, e.client_ch, e.client_conn);
        let mut flushed = vec![];
        let mut handler = SctpHandler::new(&mut ctx, backlog);
        for dgram in dgrams {
            handler.handle_read(raw_read(now, dgram)).expect("read");
        }
        // The first DATA arms a *delayed* ack, so without letting that timer expire there is
        // no SACK to read `a_rwnd` from. Harmless in the parked case: the backlog is still
        // over the bound there, so the resume finds no budget and changes nothing.
        handler
            .handle_timeout(now + Duration::from_millis(500))
            .expect("delayed-ack timer");
        // `poll_write` *pops*: collect, or the evidence is thrown away.
        while let Some(m) = handler.poll_write() {
            flushed.push(m);
        }
        (ctx, flushed)
    }

    /// Push `count` messages from the server onto `stream_id` and return the datagrams the
    /// client must receive. Returns raw wire bytes so the test drives the real
    /// `handle_read` path rather than poking handler internals.
    fn server_datagrams_carrying(
        e: &mut Established,
        stream_id: StreamId,
        count: usize,
        now: Instant,
    ) -> Vec<Bytes> {
        {
            let mut stream = e
                .server_conn
                .open_stream(stream_id, PayloadProtocolIdentifier::Binary)
                .expect("open server stream");
            for i in 0..count {
                stream
                    .write_sctp(
                        now,
                        &Bytes::from(vec![i as u8; 64]),
                        PayloadProtocolIdentifier::Binary,
                    )
                    .expect("server write");
            }
        }
        while e.server_conn.poll().is_some() {}
        drain_transmits(&mut e.server_conn, now)
    }

    fn raw_read(now: Instant, dgram: Bytes) -> TaggedRTCMessageInternal {
        TaggedRTCMessageInternal {
            now,
            transport: TransportContext::new(client_addr(), server_addr(), TransportProtocol::UDP),
            message: RTCMessageInternal::Dtls(DTLSMessage::Raw(BytesMut::from(&dgram[..]))),
        }
    }

    /// An SCTP DATA message received before COOKIE-ACK must stay in the association's receive
    /// queue.  Once COOKIE-ACK establishes the association, the same message is delivered exactly
    /// once, allowing the DataChannel handler to announce `OnOpen` only after SCTP is ready.
    #[test]
    fn inbound_data_waits_for_sctp_handshake() {
        let now = Instant::now();
        let (mut ctx, cookie_ack, early_data) = client_with_data_before_cookie_ack();

        {
            let mut handler = SctpHandler::new(&mut ctx, 0);
            for dgram in early_data {
                handler
                    .handle_read(raw_read(now, dgram))
                    .expect("early DATA");
            }
        }

        assert!(
            ctx.read_outs.is_empty(),
            "handshaking SCTP data must not reach the DataChannel handler"
        );
        assert_eq!(
            ctx.pending_readable.len(),
            1,
            "the readable stream must be retried after SCTP connects"
        );

        let inbound = {
            let mut handler = SctpHandler::new(&mut ctx, 0);
            for dgram in cookie_ack {
                handler
                    .handle_read(raw_read(now, dgram))
                    .expect("COOKIE-ACK");
            }
            // Established now, but the event that says so has not gone on yet: the data
            // waits for it (the DataChannel handler opens negotiated channels on that event).
            assert!(
                handler.poll_read().is_none(),
                "data must not overtake SCTPHandshakeComplete"
            );
            let mut announced = false;
            while let Some(evt) = handler.poll_event() {
                announced |= matches!(evt.event, RTCEventInternal::SCTPHandshakeComplete(_));
            }
            assert!(announced, "the association must say it is up");
            handler.poll_read().expect("delivered DCEP")
        };

        assert!(
            ctx.pending_readable.is_empty(),
            "the stream must be drained after SCTP becomes established"
        );
        assert!(
            ctx.read_outs.is_empty(),
            "early DCEP must be delivered once"
        );
        assert!(matches!(
            &inbound.message,
            RTCMessageInternal::Dtls(DTLSMessage::SctpRead(data))
                if data.ppi == PayloadProtocolIdentifier::Dcep
        ));

        // The DataChannel handler now sees the DCEP message only after SCTP has become
        // established. It can therefore accept the channel, emit Open, and queue its ACK
        // without attempting a write in CookieEchoed.
        let mut data_channel_ctx = DataChannelHandlerContext::new(now);
        let mut data_channels = DataChannelRegistry::new();
        let mut stats = RTCStatsAccumulator::new();
        {
            let mut handler = DataChannelHandler::new(
                &mut data_channel_ctx,
                &mut data_channels,
                &mut stats,
                None,
                RTCDtlsRole::Client,
                None,
            );
            handler
                .handle_read(inbound)
                .expect("accept DCEP after SCTP handshake");
        }
        assert!(
            data_channel_ctx.read_outs.iter().any(|message| matches!(
                &message.message,
                RTCMessageInternal::Dtls(DTLSMessage::DataChannel(app))
                    if matches!(app.data_channel_event, DataChannelEvent::Open)
            )),
            "the DataChannel Open event must follow SCTP establishment"
        );
    }

    /// Data the peer sends the moment its side is up can arrive in the same sweep as the
    /// COOKIE-ACK that brings this side up. It must not reach the DataChannel handler before
    /// the `SCTPHandshakeComplete` on which that handler opens the negotiated channels, or the
    /// handler drops it for a channel not open yet, after SCTP has acknowledged it.
    #[test]
    fn data_right_after_cookie_ack_waits_for_the_handshake_event() {
        let now = Instant::now();
        let (mut ctx, cookie_ack, early_data) = client_with_data_before_cookie_ack();
        let mut handler = SctpHandler::new(&mut ctx, 0);
        for dgram in cookie_ack.into_iter().chain(early_data) {
            handler
                .handle_read(raw_read(now, dgram))
                .expect("COOKIE-ACK, then DATA");
        }
        // The pipeline pumps this handler's reads within `handle_read`, before its events.
        assert!(
            handler.poll_read().is_none(),
            "data must not overtake SCTPHandshakeComplete"
        );
        let mut announced = false;
        while let Some(evt) = handler.poll_event() {
            announced |= matches!(evt.event, RTCEventInternal::SCTPHandshakeComplete(_));
        }
        assert!(announced, "the association must say it is up");
        let inbound = handler
            .poll_read()
            .expect("the data, once the event has gone");
        assert!(matches!(
            &inbound.message,
            RTCMessageInternal::Dtls(DTLSMessage::SctpRead(data))
                if data.ppi == PayloadProtocolIdentifier::Dcep
        ));
        assert!(handler.poll_read().is_none(), "delivered once");
    }

    /// With the pipeline already at its bound, inbound DATA must be left in the reassembly
    /// queue rather than pulled into the pipeline — and the peer must be *told*, by the only
    /// channel SCTP has for saying so: a smaller `a_rwnd` in the SACK.
    ///
    /// Draining unconditionally is exactly what defeats this. The bytes sitting in the
    /// reassembly queue are what `max_receive_buffer_size` is measured against, so emptying
    /// it on arrival keeps `a_rwnd` pinned at maximum however far behind the application is.
    #[test]
    fn a_full_pipeline_parks_the_stream_and_shrinks_the_advertised_window() {
        let now = Instant::now();

        // Same traffic, two identical associations: one allowed to drain, one at the bound.
        let mut e_free = establish();
        let free_dgrams = server_datagrams_carrying(&mut e_free, 1, 8, now);
        let mut e_full = establish();
        let full_dgrams = server_datagrams_carrying(&mut e_full, 1, 8, now);
        assert!(!full_dgrams.is_empty(), "server produced no DATA");

        let (ctx_free, flushed_free) = run_client(now, e_free, free_dgrams, 0);
        let (ctx_full, flushed_full) =
            run_client(now, e_full, full_dgrams, SCTP_PIPELINE_READ_BACKLOG_LIMIT);

        assert!(
            !ctx_free.read_outs.is_empty(),
            "control: an empty pipeline must receive the messages"
        );
        assert!(
            ctx_free.pending_readable.is_empty(),
            "control: nothing should be parked when there is room"
        );

        assert!(
            ctx_full.read_outs.is_empty(),
            "a full pipeline must not be handed more messages, got {}",
            ctx_full.read_outs.len()
        );
        assert!(
            !ctx_full.pending_readable.is_empty(),
            "the stream must be remembered, or the edge-triggered Readable is lost forever"
        );

        let free = flushed_sack_a_rwnd(&flushed_free).expect("control flushed no SACK");
        let full = flushed_sack_a_rwnd(&flushed_full).expect("parked run flushed no SACK");
        assert!(
            full < free,
            "undrained bytes must shrink the window advertised to the peer: \
             parked a_rwnd {full} should be below drained a_rwnd {free}"
        );
    }

    /// **The deadlock this feature would otherwise create.**
    ///
    /// `StreamEvent::Readable` is edge-triggered: `association/mod.rs` emits it when a *new*
    /// DATA chunk arrives, never because unread data remains. So the moment back-pressure
    /// works — the peer throttled, no new chunk coming — a stream parked mid-drain would
    /// never be revisited, and the connection would stall exactly when the feature engaged.
    ///
    /// This drives `handle_timeout` with **no new inbound datagram** and requires the parked
    /// data to come through anyway.
    #[test]
    fn a_parked_stream_resumes_without_a_new_inbound_chunk() {
        let now = Instant::now();
        let mut e = establish();
        let dgrams = server_datagrams_carrying(&mut e, 1, 8, now);

        let mut ctx = client_ctx(now, e.client_ep, e.client_ch, e.client_conn);
        {
            let mut handler = SctpHandler::new(&mut ctx, SCTP_PIPELINE_READ_BACKLOG_LIMIT);
            for dgram in dgrams {
                handler.handle_read(raw_read(now, dgram)).expect("read");
            }
        }
        assert!(ctx.read_outs.is_empty(), "precondition: nothing drained");
        assert!(!ctx.pending_readable.is_empty(), "precondition: parked");

        // The application drains, so the pipeline has room again. Nothing else happens: no
        // packet arrives, and the peer — correctly throttled — sends nothing. The only call
        // is the one the pipeline makes when it wants data.
        let resumed = {
            let mut handler = SctpHandler::new(&mut ctx, 0);
            handler.poll_read()
        };

        assert!(
            resumed.is_some(),
            "parked stream never resumed — this is the edge-triggered Readable deadlock: \
             the peer is throttled so no new chunk will arrive to re-trigger the drain"
        );
        assert!(
            ctx.pending_readable.is_empty(),
            "a fully drained stream must stop being remembered"
        );
    }

    /// A resumed drain must be stamped with **its own** association's 5-tuple.
    ///
    /// The first version of this kept a single `last_transport` — the most recent inbound
    /// datagram's context — and reused it for every resumed message. With more than one
    /// association on the endpoint (which `sctp_associations` being a map allows, and
    /// `establish_two` exercises) that hands association A's messages association B's peer
    /// address, because whichever datagram arrived last wins.
    #[test]
    fn a_resumed_drain_uses_its_own_associations_transport() {
        let now = Instant::now();

        // Two associations to two different peers, each carrying parked data.
        let mut e_a = establish();
        let a_dgrams = server_datagrams_carrying(&mut e_a, 1, 4, now);
        let mut e_b = establish();
        let b_dgrams = server_datagrams_carrying(&mut e_b, 1, 4, now);

        let peer_a = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 7001);
        let peer_b = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 7002);

        let mut ctx = client_ctx(now, e_a.client_ep, e_a.client_ch, e_a.client_conn);
        {
            let mut handler = SctpHandler::new(&mut ctx, SCTP_PIPELINE_READ_BACKLOG_LIMIT);
            for dgram in a_dgrams {
                let mut msg = raw_read(now, dgram);
                msg.transport.peer_addr = peer_a;
                handler.handle_read(msg).expect("read A");
            }
        }
        assert!(!ctx.pending_readable.is_empty(), "A must be parked");

        // A datagram from a *different* peer arrives afterwards. Under the old single
        // `last_transport` this is the value A's resumed messages would inherit.
        {
            let mut handler = SctpHandler::new(&mut ctx, SCTP_PIPELINE_READ_BACKLOG_LIMIT);
            for dgram in b_dgrams {
                let mut msg = raw_read(now, dgram);
                msg.transport.peer_addr = peer_b;
                // Belongs to no association on this endpoint; under the old single
                // `last_transport` it would still have overwritten it.
                let _ = handler.handle_read(msg);
            }
        }

        // Now let A resume, through the path that actually resumes it.
        let mut resumed = vec![];
        {
            let mut handler = SctpHandler::new(&mut ctx, 0);
            while let Some(msg) = handler.poll_read() {
                resumed.push(msg);
            }
        }

        assert!(!resumed.is_empty(), "A never resumed");
        for msg in &resumed {
            assert_eq!(
                msg.transport.peer_addr, peer_a,
                "a resumed message must carry its own association's peer address, not \
                 whichever datagram happened to arrive most recently"
            );
        }
    }

    /// `poll_timeout` must stay silent about parked streams.
    ///
    /// Reporting a deadline for them was tried and reverted. The only instant available here
    /// is the *retained* one, which is always in the past relative to the caller's clock, and
    /// a caller that computes `deadline - now` gets zero. `tests/ice_tcp_active_passive.rs`
    /// treats a zero delay as "handle the timeout and `continue`", skipping its socket reads
    /// — so a past deadline starved the connection of I/O for the test's full 30 s budget and
    /// no data-channel message was ever delivered.
    #[test]
    fn poll_timeout_reports_nothing_for_a_parked_stream() {
        let now = Instant::now();
        let mut e = establish();
        let dgrams = server_datagrams_carrying(&mut e, 1, 8, now);

        let mut ctx = client_ctx(now, e.client_ep, e.client_ch, e.client_conn);
        {
            let mut handler = SctpHandler::new(&mut ctx, SCTP_PIPELINE_READ_BACKLOG_LIMIT);
            for dgram in dgrams {
                handler.handle_read(raw_read(now, dgram)).expect("read");
            }
        }
        assert!(!ctx.pending_readable.is_empty(), "precondition: parked");

        // With room, and with none: neither may produce a deadline at or before `now`.
        for backlog in [0, SCTP_PIPELINE_READ_BACKLOG_LIMIT] {
            let mut handler = SctpHandler::new(&mut ctx, backlog);
            if let Some(eto) = handler.poll_timeout() {
                assert!(
                    eto > now,
                    "a parked stream must not put a past deadline in front of the caller \
                     (backlog {backlog}): callers read that as zero delay and skip their I/O"
                );
            }
        }
    }

    // handle_timeout teardown-safety block: a graceful shutdown queues both the
    // `Drained` endpoint event AND the final SHUTDOWN datagram. handle_timeout
    // collects the drain (removing the association) and must flush the SHUTDOWN
    // *before* removal, or the peer would never learn the association closed.
    #[test]
    fn handle_timeout_flushes_final_packet_before_drain() {
        let now = Instant::now();
        let e = establish();
        let mut client_conn = e.client_conn;
        client_conn
            .shutdown()
            .expect("shutdown from Established queues Drained + SHUTDOWN");

        let mut ctx = client_ctx(now, e.client_ep, e.client_ch, client_conn);
        assert_eq!(ctx.sctp_transport.sctp_associations.len(), 1);

        {
            let mut handler = SctpHandler::new(&mut ctx, 0);
            handler
                .handle_timeout(Instant::now())
                .expect("handle_timeout");
        }

        assert!(
            ctx.sctp_transport.sctp_associations.is_empty(),
            "draining association must be removed"
        );
        assert_eq!(
            association_closed_events(&ctx),
            vec![e.client_ch.0],
            "the removal is reported"
        );
        assert_eq!(
            ctx.sctp_transport.state(),
            crate::peer_connection::transport::RTCSctpTransportState::Closed
        );
        let flushed = flushed_chunk_types(&ctx);
        assert!(
            flushed.contains(&CT_SHUTDOWN),
            "the final SHUTDOWN must be flushed before removal, not dropped \
             (flushed chunk types: {flushed:?})"
        );
    }

    fn association_closed_events(ctx: &SctpHandlerContext) -> Vec<usize> {
        ctx.event_outs
            .iter()
            .filter_map(|e| match e.event {
                RTCEventInternal::SCTPAssociationClosed(handle) => Some(handle),
                _ => None,
            })
            .collect()
    }

    /// RFC 9260 §9.1: on the peer's ABORT the association MUST be removed "from its record". It
    /// is removed in the same read, the data channel handler hears of it, and the transport
    /// reports "closed" (W3C `RTCSctpTransportState`) with no association left.
    #[test]
    fn the_peers_abort_removes_the_association() {
        let now = Instant::now();
        let e = establish();
        let mut server_conn = e.server_conn;
        server_conn.abort().expect("abort");
        let abort = drain_transmits(&mut server_conn, now);
        assert!(!abort.is_empty(), "the server sends its ABORT");

        let mut ctx = client_ctx(now, e.client_ep, e.client_ch, e.client_conn);
        assert_eq!(
            ctx.sctp_transport.state(),
            crate::peer_connection::transport::RTCSctpTransportState::Connected
        );
        {
            let mut handler = SctpHandler::new(&mut ctx, 0);
            for d in abort {
                handler
                    .handle_read(TaggedRTCMessageInternal {
                        now,
                        transport: TransportContext::new(
                            client_addr(),
                            server_addr(),
                            TransportProtocol::UDP,
                        ),
                        message: RTCMessageInternal::Dtls(DTLSMessage::Raw(BytesMut::from(&d[..]))),
                    })
                    .expect("handle_read");
            }
        }

        assert!(ctx.sctp_transport.sctp_associations.is_empty());
        assert_eq!(association_closed_events(&ctx), vec![e.client_ch.0]);
        assert_eq!(
            ctx.sctp_transport.state(),
            crate::peer_connection::transport::RTCSctpTransportState::Closed
        );
    }

    const CT_ABORT: u8 = 6;

    // `close()` asks for an abort (W3C close(): "tear down the underlying SCTP association by
    // sending an SCTP ABORT chunk"). The data still queued must go out before the ABORT, which
    // would otherwise discard it, and the stream losses the abort reports must not stay queued
    // for a later read to surface as OnClose: the local channels close without their closing
    // procedure.
    #[test]
    fn abort_sends_pending_data_then_abort_and_drops_local_events() {
        let now = Instant::now();
        let e = establish();
        let mut client_conn = e.client_conn;
        client_conn
            .open_stream(1, PayloadProtocolIdentifier::Binary)
            .and_then(|mut s| {
                s.write_chunk_with_ppi(
                    now,
                    &Bytes::from_static(b"last words"),
                    PayloadProtocolIdentifier::Binary,
                )
            })
            .expect("queue DATA");

        let mut ctx = client_ctx(now, e.client_ep, e.client_ch, client_conn);
        let closed_at = now + Duration::from_secs(7);
        let mut sent = vec![];
        {
            let mut handler = SctpHandler::new(&mut ctx, 0);
            handler.request_abort(closed_at);
            while let Some(msg) = handler.poll_write() {
                sent.push(msg);
            }
        }
        assert!(
            sent.iter().all(|msg| msg.now == closed_at),
            "what the abort sends is stamped with the close, not with the last input before it"
        );
        let types: Vec<u8> = sent
            .iter()
            .filter_map(|m| match &m.message {
                RTCMessageInternal::Dtls(DTLSMessage::Raw(raw)) if raw.len() > 12 => Some(raw[12]),
                _ => None,
            })
            .collect();
        let data = types.iter().position(|t| *t == CT_PAYLOAD_DATA);
        let abort = types.iter().position(|t| *t == CT_ABORT);
        assert!(
            matches!((data, abort), (Some(d), Some(a)) if d < a),
            "the pending DATA must be sent, then the ABORT (chunk types: {types:?})"
        );

        for association in ctx.sctp_transport.sctp_associations.values_mut() {
            assert!(association.is_closed(), "the association is closed");
            assert!(
                association.poll().is_none(),
                "the abort's stream losses must not stay queued"
            );
        }
    }

    // handle_read teardown-safety block (+ the SctpMessage::Outbound arm): when the
    // client, mid graceful-shutdown, receives the peer's SHUTDOWN_ACK it must emit a
    // SHUTDOWN_COMPLETE. That inbound arrives via handle_read, which collects the
    // Drained and removes the association — so the SHUTDOWN_COMPLETE has to be flushed
    // in the same call.
    #[test]
    fn handle_read_flushes_final_packet_before_drain() {
        let e = establish();
        let mut client_conn = e.client_conn;
        let mut server_ep = e.server_ep;
        let mut server_conn = e.server_conn;
        let server_ch = e.server_ch;
        let now = Instant::now();

        // Client initiates graceful shutdown -> emits SHUTDOWN.
        client_conn.shutdown().expect("shutdown");
        let shutdown_dgrams = drain_transmits(&mut client_conn, now);
        assert!(!shutdown_dgrams.is_empty(), "shutdown emits SHUTDOWN");

        // Server processes SHUTDOWN -> replies SHUTDOWN_ACK.
        for d in shutdown_dgrams {
            if let Some((ch, DatagramEvent::AssociationEvent(ev))) =
                server_ep.handle(now, client_addr(), None, d)
            {
                assert_eq!(ch, server_ch);
                server_conn.handle_event(ev);
            }
        }
        while server_conn.poll().is_some() {}
        let ack_dgrams = drain_transmits(&mut server_conn, now);
        assert!(!ack_dgrams.is_empty(), "server replies SHUTDOWN_ACK");

        // Feed SHUTDOWN_ACK to the client HANDLER via handle_read.
        let mut ctx = client_ctx(now, e.client_ep, e.client_ch, client_conn);
        assert_eq!(ctx.sctp_transport.sctp_associations.len(), 1);
        {
            let mut handler = SctpHandler::new(&mut ctx, 0);
            for d in ack_dgrams {
                let msg = TaggedRTCMessageInternal {
                    now,
                    transport: TransportContext::new(
                        client_addr(),
                        server_addr(),
                        TransportProtocol::UDP,
                    ),
                    message: RTCMessageInternal::Dtls(DTLSMessage::Raw(BytesMut::from(&d[..]))),
                };
                handler.handle_read(msg).expect("handle_read");
            }
        }

        assert!(
            ctx.sctp_transport.sctp_associations.is_empty(),
            "draining association must be removed"
        );
        let flushed = flushed_chunk_types(&ctx);
        assert!(
            flushed.contains(&CT_SHUTDOWN_COMPLETE),
            "the final SHUTDOWN_COMPLETE must be flushed before removal, not dropped \
             (flushed chunk types: {flushed:?})"
        );
    }

    // The teardown-safety flush must touch ONLY the draining association. With two
    // live associations, draining A must flush A's final SHUTDOWN and remove A while
    // leaving B — and B's queued DATA — untouched (B keeps coalescing and is flushed
    // later in poll_write). The over-broad "flush every association" form would drain
    // B's DATA here too; this test rejects that.
    #[test]
    fn teardown_flush_targets_only_the_draining_association() {
        let now = Instant::now();
        let (client_ep, ch_a, mut conn_a, ch_b, mut conn_b) = establish_two();

        // A: graceful shutdown -> Drained + a pending SHUTDOWN.
        conn_a.shutdown().expect("shutdown A");
        // B: queue DATA that is NOT yet flushed (stays pending in the association).
        conn_b
            .open_stream(1, PayloadProtocolIdentifier::Binary)
            .and_then(|mut s| {
                s.write_chunk_with_ppi(
                    now,
                    &Bytes::from_static(b"pending payload on B"),
                    PayloadProtocolIdentifier::Binary,
                )
            })
            .expect("queue DATA on B");

        let mut transport = SctpTransport::new(
            SctpMaxMessageSize::default(),
            None,
            None,
            test_transport_id(TransportKind::Sctp),
            test_transport_id(TransportKind::Dtls),
        );
        transport
            .internal_buffer
            .resize(SctpMaxMessageSize::DEFAULT_MESSAGE_SIZE as usize, 0);
        transport.sctp_endpoint = Some(client_ep);
        transport.sctp_associations.insert(ch_a, conn_a);
        transport.sctp_associations.insert(ch_b, conn_b);
        let mut ctx = SctpHandlerContext::new(now, transport);

        {
            let mut handler = SctpHandler::new(&mut ctx, 0);
            handler
                .handle_timeout(Instant::now())
                .expect("handle_timeout");
        }

        // A (draining) removed; B (live) retained.
        assert!(
            !ctx.sctp_transport.sctp_associations.contains_key(&ch_a),
            "draining association A must be removed"
        );
        assert!(
            ctx.sctp_transport.sctp_associations.contains_key(&ch_b),
            "live association B must be retained"
        );

        // Only A's SHUTDOWN was flushed; B's DATA was NOT.
        let flushed = flushed_chunk_types(&ctx);
        assert!(
            flushed.contains(&CT_SHUTDOWN),
            "A's final SHUTDOWN must be flushed (flushed chunk types: {flushed:?})"
        );
        assert!(
            !flushed.contains(&CT_PAYLOAD_DATA),
            "B's DATA must NOT be flushed by A's teardown (flushed chunk types: {flushed:?})"
        );

        // ...and B's DATA is still pending in the association, ready for poll_write.
        let b = ctx
            .sctp_transport
            .sctp_associations
            .get_mut(&ch_b)
            .expect("B present");
        assert!(
            b.poll_transmit(Instant::now()).is_some(),
            "B's queued DATA must remain pending, not consumed by A's teardown"
        );
    }

    // Design §3.7's worked example. The client INIT is queued by `connect` inside
    // `handle_event` and emitted by the *next* `poll_write` — so before C3-01 gave the event
    // channel a timestamp, the retained instant was still unset at that point and the flush
    // fell back to `Instant::now()`. That was not a defensive branch: it was the path taken on
    // every client connection. Now the INIT is stamped from the event that armed it.
    #[test]
    fn client_init_flush_is_stamped_from_the_event_that_armed_it() {
        let base = Instant::now();
        let t = |secs| base + Duration::from_secs(secs);

        let mut transport = SctpTransport::new(
            SctpMaxMessageSize::default(),
            None,
            None,
            test_transport_id(TransportKind::Sctp),
            test_transport_id(TransportKind::Dtls),
        );
        transport
            .internal_buffer
            .resize(SctpMaxMessageSize::DEFAULT_MESSAGE_SIZE as usize, 0);
        transport.sctp_endpoint = Some(Endpoint::new(
            client_addr(),
            TransportProtocol::UDP,
            EndpointConfig::default().into(),
            None,
        ));
        transport.sctp_transport_config = Some(TransportConfig::default());
        let mut ctx = SctpHandlerContext::new(t(0), transport);

        // No inbound SCTP has been seen, so nothing but the event has moved the retained
        // instant off its construction seed.
        assert_eq!(ctx.now, t(0));

        {
            let mut handler = SctpHandler::new(&mut ctx, 0);
            handler
                .handle_event(TaggedRTCEventInternal {
                    now: t(7),
                    event: RTCEventInternal::DTLSHandshakeComplete(None, None),
                })
                .expect("handle_event");
        }
        assert_eq!(
            ctx.now,
            t(7),
            "the event's instant must arm the deferred flush"
        );

        let flushed = {
            let mut handler = SctpHandler::new(&mut ctx, 0);
            let mut out = vec![];
            while let Some(msg) = handler.poll_write() {
                out.push(msg);
            }
            out
        };

        assert!(!flushed.is_empty(), "poll_write must emit the client INIT");
        for msg in &flushed {
            assert_eq!(
                msg.now,
                t(7),
                "the INIT carries the instant of the event that caused it, not the wall clock"
            );
        }
    }

    /// A peer can send its own INIT right behind its last DTLS flight (libwebrtc does, from either
    /// DTLS role). With DTLS 1.2, in a full handshake, the client completes on the server's final
    /// flight, so a driver that reads every datagram before it polls events hands the INIT to the
    /// DTLS client ahead of `DTLSHandshakeComplete`. Its endpoint accepts no association, so the
    /// client must have started its own to answer the INIT, and the event must not start another.
    #[test]
    fn a_dtls_client_answers_an_init_read_before_the_handshake_event() {
        const CT_INIT: u8 = 1;
        const CT_INIT_ACK: u8 = 2;
        let now = Instant::now();
        let mut transport = SctpTransport::new(
            SctpMaxMessageSize::default(),
            None,
            None,
            test_transport_id(TransportKind::Sctp),
            test_transport_id(TransportKind::Dtls),
        );
        transport
            .internal_buffer
            .resize(SctpMaxMessageSize::DEFAULT_MESSAGE_SIZE as usize, 0);
        transport.sctp_endpoint = Some(Endpoint::new(
            client_addr(),
            TransportProtocol::UDP,
            EndpointConfig::default().into(),
            None,
        ));
        transport.sctp_transport_config = Some(TransportConfig::default());
        let mut ctx = SctpHandlerContext::new(now, transport);

        let mut peer_ep = Endpoint::new(
            server_addr(),
            TransportProtocol::UDP,
            EndpointConfig::default().into(),
            None,
        );
        let (_, mut peer_conn) = peer_ep
            .connect(
                now,
                ClientConfig::new(TransportConfig::default()),
                client_addr(),
            )
            .expect("peer connect");

        let mut chunk_types = vec![];
        {
            let mut handler = SctpHandler::new(&mut ctx, 0);
            for d in drain_transmits(&mut peer_conn, now) {
                handler
                    .handle_read(TaggedRTCMessageInternal {
                        now,
                        // ICE hands every packet up with this placeholder address.
                        transport: TransportContext::default(),
                        message: RTCMessageInternal::Dtls(DTLSMessage::Raw(BytesMut::from(&d[..]))),
                    })
                    .expect("handle_read");
            }
            handler
                .handle_event(TaggedRTCEventInternal {
                    now,
                    event: RTCEventInternal::DTLSHandshakeComplete(None, None),
                })
                .expect("handle_event");
            while let Some(msg) = handler.poll_write() {
                if let RTCMessageInternal::Dtls(DTLSMessage::Raw(raw)) = &msg.message {
                    chunk_types.push(raw[12]);
                }
            }
        }
        chunk_types.sort_unstable();
        assert_eq!(
            (vec![CT_INIT, CT_INIT_ACK], 1),
            (chunk_types, ctx.sctp_transport.sctp_associations.len()),
            "(chunk types sent, associations): one INIT of its own and the INIT ACK"
        );
    }

    // C4-04 replaced `last_now: Option<Instant>` + `unwrap_or_else(Instant::now)` with a
    // construction-seeded `now: Instant`. The *point* of the deferred flush is batching: N
    // inbound DATA packets ingested before one flush. This asserts it structurally: a burst of
    // reads must arm the flush once, and that flush carries one SACK per two DATA packets
    // (RFC 9260 section 6.2), not one for the burst.
    #[test]
    fn a_burst_of_reads_produces_one_flush_not_one_per_packet() {
        let base = Instant::now();
        let t = |millis| base + Duration::from_millis(millis);

        let e = establish();
        let mut server_conn = e.server_conn;
        let server_ch = e.server_ch;
        let mut ctx = client_ctx(t(0), e.client_ep, e.client_ch, e.client_conn);

        // Server sends several DATA chunks; each becomes its own inbound datagram.
        let mut stream = server_conn
            .open_stream(1, PayloadProtocolIdentifier::Binary)
            .expect("open stream");
        for i in 0..4u8 {
            stream
                .write_chunk_with_ppi(
                    base,
                    &Bytes::from(vec![i; 1024]),
                    PayloadProtocolIdentifier::Binary,
                )
                .expect("queue DATA");
        }
        let dgrams = drain_transmits(&mut server_conn, t(0));
        assert!(
            dgrams.len() >= 2,
            "the burst must be more than one datagram to be worth batching, got {}",
            dgrams.len()
        );
        let _ = server_ch;

        // Ingest the whole burst. Every read arms the flush; none performs it.
        {
            let mut handler = SctpHandler::new(&mut ctx, 0);
            for (i, d) in dgrams.iter().enumerate() {
                handler
                    .handle_read(TaggedRTCMessageInternal {
                        now: t(i as u64),
                        transport: TransportContext::new(
                            client_addr(),
                            server_addr(),
                            TransportProtocol::UDP,
                        ),
                        message: RTCMessageInternal::Dtls(DTLSMessage::Raw(BytesMut::from(&d[..]))),
                    })
                    .expect("handle_read");
            }
        }
        assert!(
            ctx.write_outs.is_empty(),
            "ingest must not flush: the flush runs once per burst"
        );
        assert_eq!(
            ctx.now,
            t(dgrams.len() as u64 - 1),
            "the retained instant is the newest of the burst, which is what stamps the flush"
        );

        // One poll_write runs the single flush for the whole burst.
        let flushed = {
            let mut handler = SctpHandler::new(&mut ctx, 0);
            let mut out = vec![];
            while let Some(msg) = handler.poll_write() {
                out.push(msg);
            }
            out
        };
        assert_eq!(
            dgrams.len() / 2,
            flushed.len(),
            "the flush must emit one SACK per two DATA packets ({} in)",
            dgrams.len()
        );
    }

    // Accept-side DCEP reliability. RFC 8832 §5.1 defines the Channel Type and Reliability
    // Parameter of a DATA_CHANNEL_OPEN for the data channel, so the side that *accepts* the
    // channel must send with them too. These tests let the server play the peer that opens the
    // channel and assert on what the client handler then puts on the wire.

    /// The stream the server (the peer) opens its data channel on.
    const PEER_STREAM: StreamId = 1;

    // RFC 9260 §3.3.1 DATA chunk flags, and the RFC 3758 §3.2 FORWARD TSN and RFC 6525 §3.1
    // RE-CONFIG chunk types.
    const DATA_FLAG_UNORDERED: u8 = 0x04;
    const DATA_FLAG_BEGINNING: u8 = 0x02;
    const DATA_FLAG_ENDING: u8 = 0x01;
    const CT_FORWARD_TSN: u8 = 192;
    const CT_RECONFIG: u8 = 130;

    // RFC 8831 §8 payload protocol identifiers, as they appear on the wire.
    const PPID_DCEP: u32 = 50;
    const PPID_BINARY: u32 = 53;

    /// RFC 8832 §5.1 and §5.2 message types of a DATA_CHANNEL_OPEN and a DATA_CHANNEL_ACK.
    const DCEP_OPEN: u8 = 0x03;
    const DCEP_ACK: u8 = 0x02;

    /// How far the timer-driven tests advance the clock. Long enough for T3-rtx to fire three
    /// times (RTO 1 s, then 2 s and 4 s of backoff), short of the 30 s heartbeat.
    const TIMER_HORIZON: Duration = Duration::from_secs(10);

    /// One chunk of an SCTP packet: type, flags and the value after the 4-byte chunk header.
    struct WireChunk {
        kind: u8,
        flags: u8,
        value: Vec<u8>,
    }

    /// Every chunk of an SCTP packet, not only the first: the association bundles SACKs and
    /// FORWARD TSNs with DATA.
    fn wire_chunks(packet: &[u8]) -> Vec<WireChunk> {
        let mut chunks = vec![];
        let mut at = 12;
        while at + 4 <= packet.len() {
            let len = u16::from_be_bytes([packet[at + 2], packet[at + 3]]) as usize;
            if len < 4 || at + len > packet.len() {
                break;
            }
            chunks.push(WireChunk {
                kind: packet[at],
                flags: packet[at + 1],
                value: packet[at + 4..at + len].to_vec(),
            });
            at += len.next_multiple_of(4);
        }
        chunks
    }

    /// The fields of a DATA chunk these tests assert on (RFC 9260 §3.3.1).
    #[derive(Debug, Clone, Copy)]
    struct WireData {
        tsn: u32,
        stream_id: StreamId,
        ppid: u32,
        flags: u8,
        first_byte: Option<u8>,
    }

    impl WireData {
        fn unordered(&self) -> bool {
            self.flags & DATA_FLAG_UNORDERED != 0
        }
    }

    fn wire_data(packet: &[u8]) -> Vec<WireData> {
        wire_chunks(packet)
            .into_iter()
            .filter(|c| c.kind == CT_PAYLOAD_DATA && c.value.len() >= 12)
            .map(|c| WireData {
                tsn: u32::from_be_bytes([c.value[0], c.value[1], c.value[2], c.value[3]]),
                stream_id: u16::from_be_bytes([c.value[4], c.value[5]]),
                ppid: u32::from_be_bytes([c.value[8], c.value[9], c.value[10], c.value[11]]),
                flags: c.flags,
                first_byte: c.value.get(12).copied(),
            })
            .collect()
    }

    /// The New Cumulative TSN of every FORWARD TSN chunk in the packet (RFC 3758 §3.2).
    fn wire_forward_tsns(packet: &[u8]) -> Vec<u32> {
        wire_chunks(packet)
            .into_iter()
            .filter(|c| c.kind == CT_FORWARD_TSN && c.value.len() >= 4)
            .map(|c| u32::from_be_bytes([c.value[0], c.value[1], c.value[2], c.value[3]]))
            .collect()
    }

    /// The `a_rwnd` of the last SACK among `packets` (RFC 9260 §3.3.4).
    fn last_sack_a_rwnd(packets: &[Bytes]) -> Option<u32> {
        packets
            .iter()
            .flat_map(|p| wire_chunks(p))
            .filter(|c| c.kind == CT_SACK && c.value.len() >= 8)
            .map(|c| u32::from_be_bytes([c.value[4], c.value[5], c.value[6], c.value[7]]))
            .last()
    }

    fn dcep_open(channel_type: ChannelType, reliability_parameter: u32) -> Bytes {
        Bytes::from(
            Message::DataChannelOpen(DataChannelOpen::new(
                channel_type,
                CHANNEL_PRIORITY_NORMAL,
                reliability_parameter,
                b"accepted".to_vec(),
                Vec::new(),
            ))
            .marshal()
            .expect("DCEP OPEN"),
        )
    }

    /// A well-formed DCEP message that is not a `DATA_CHANNEL_OPEN`.
    fn dcep_ack() -> Bytes {
        Bytes::from(
            Message::DataChannelAck(DataChannelAck::default())
                .marshal()
                .expect("DCEP ACK"),
        )
    }

    /// Queue `messages` on the server's `stream_id`, creating the stream on its first use, and
    /// return the datagrams the server sends for them.
    fn server_send(
        server_conn: &mut Association,
        stream_id: StreamId,
        messages: &[(PayloadProtocolIdentifier, Bytes)],
        now: Instant,
    ) -> Vec<Bytes> {
        // Fails when the stream already exists; either way it exists afterwards.
        let _ = server_conn.open_stream(stream_id, PayloadProtocolIdentifier::Dcep);
        {
            let mut stream = server_conn.stream(stream_id).expect("server stream");
            for (ppi, payload) in messages {
                stream.write_sctp(now, payload, *ppi).expect("server write");
            }
        }
        while server_conn.poll().is_some() {}
        drain_transmits(server_conn, now)
    }

    /// Close the server's `stream_id` and return the datagrams that carry the reset. They must
    /// not carry DATA, so that a test can deliver them ahead of the data.
    fn server_reset(
        server_conn: &mut Association,
        stream_id: StreamId,
        now: Instant,
    ) -> Vec<Bytes> {
        server_conn
            .stream(stream_id)
            .expect("server stream")
            .close(now)
            .expect("peer reset");
        let reset = drain_transmits(server_conn, now);
        assert!(
            reset
                .iter()
                .any(|p| wire_chunks(p).iter().any(|c| c.kind == CT_RECONFIG)),
            "precondition: the peer sends its reset"
        );
        assert!(
            reset.iter().all(|p| wire_data(p).is_empty()),
            "precondition: the reset is sent without the data"
        );
        reset
    }

    /// Take the client handler's close event for `stream_id`, which must be its only event.
    fn poll_only_close(
        ctx: &mut SctpHandlerContext,
        ch: AssociationHandle,
        stream_id: StreamId,
    ) -> TaggedRTCEventInternal {
        let mut handler = SctpHandler::new(ctx, 0);
        let event = handler.poll_event().expect("a close event");
        assert!(matches!(
            event.event,
            RTCEventInternal::SCTPStreamClosed(association, id)
                if association == ch.0 && id == stream_id
        ));
        assert!(handler.poll_event().is_none());
        event
    }

    fn deliver_to_server(
        server_ep: &mut Endpoint,
        server_conn: &mut Association,
        dgrams: Vec<Bytes>,
        now: Instant,
    ) {
        for dgram in dgrams {
            if let Some((_, DatagramEvent::AssociationEvent(event))) =
                server_ep.handle(now, client_addr(), None, dgram)
            {
                server_conn.handle_event(event);
            }
        }
        while server_conn.poll().is_some() {}
    }

    fn client_read(ctx: &mut SctpHandlerContext, backlog: usize, dgrams: Vec<Bytes>, now: Instant) {
        let mut handler = SctpHandler::new(ctx, backlog);
        for dgram in dgrams {
            handler
                .handle_read(raw_read(now, dgram))
                .expect("client read");
        }
    }

    fn client_write(
        ctx: &mut SctpHandlerContext,
        now: Instant,
        ch: AssociationHandle,
        stream_id: StreamId,
        ppi: PayloadProtocolIdentifier,
        payload: &[u8],
    ) {
        SctpHandler::new(ctx, 0)
            .handle_write(sctp_write(
                now,
                DataChannelOutput::Message(
                    DataChannelMessage::default()
                        .with_association_handle(ch.0)
                        .with_stream_id(stream_id)
                        .with_ppi(ppi)
                        .with_payload(BytesMut::from(payload))
                        .with_negotiated(false),
                ),
            ))
            .expect("client write");
    }

    /// What the data channel handler hands on to the SCTP handler.
    fn sctp_write(now: Instant, output: DataChannelOutput) -> TaggedRTCMessageInternal {
        TaggedRTCMessageInternal {
            now,
            transport: TransportContext::default(),
            message: RTCMessageInternal::Dtls(DTLSMessage::SctpWrite(output)),
        }
    }

    fn close_of(ch: AssociationHandle, stream_id: StreamId) -> DataChannelOutput {
        let mut channel =
            datachannel::data_channel::DataChannel::dial(Default::default(), ch.0, stream_id)
                .expect("dial");
        channel.close(()).expect("close");
        std::iter::from_fn(|| channel.poll_write())
            .last()
            .expect("the close")
    }

    /// Run the deferred flush and return the datagrams the client handler sends.
    fn flush(ctx: &mut SctpHandlerContext) -> Vec<Bytes> {
        let mut handler = SctpHandler::new(ctx, 0);
        let mut out = vec![];
        while let Some(msg) = handler.poll_write() {
            if let RTCMessageInternal::Dtls(DTLSMessage::Raw(raw)) = msg.message {
                out.push(raw.freeze());
            }
        }
        out
    }

    /// The only association of a single-association context.
    fn only_association(ctx: &SctpHandlerContext) -> AssociationHandle {
        let mut handles = ctx.sctp_transport.sctp_associations.keys();
        let ch = *handles.next().expect("one association");
        assert!(handles.next().is_none(), "exactly one association");
        ch
    }

    /// A client handler that has received the peer's DATA_CHANNEL_OPEN on `PEER_STREAM`, with
    /// the server end of the association kept for further peer traffic.
    struct Accepted {
        now: Instant,
        ctx: SctpHandlerContext,
        ch: AssociationHandle,
        server_ep: Endpoint,
        server_conn: Association,
    }

    fn accept_peer_open(channel_type: ChannelType, reliability_parameter: u32) -> Accepted {
        let now = Instant::now();
        let e = establish();
        let (server_ep, mut server_conn) = (e.server_ep, e.server_conn);
        let open = server_send(
            &mut server_conn,
            PEER_STREAM,
            &[(
                PayloadProtocolIdentifier::Dcep,
                dcep_open(channel_type, reliability_parameter),
            )],
            now,
        );
        let ch = e.client_ch;
        let mut ctx = client_ctx(now, e.client_ep, ch, e.client_conn);
        client_read(&mut ctx, 0, open, now);
        assert!(
            matches!(
                ctx.read_outs.front().map(|m| &m.message),
                Some(RTCMessageInternal::Dtls(DTLSMessage::SctpRead(m)))
                    if m.ppi == PayloadProtocolIdentifier::Dcep && m.stream_id == PEER_STREAM
            ),
            "precondition: the peer's OPEN is delivered"
        );
        Accepted {
            now,
            ctx,
            ch,
            server_ep,
            server_conn,
        }
    }

    /// Write one Binary message on `stream_id` and return the DATA chunk that carries it.
    fn send_probe(
        ctx: &mut SctpHandlerContext,
        ch: AssociationHandle,
        stream_id: StreamId,
        now: Instant,
    ) -> WireData {
        client_write(
            ctx,
            now,
            ch,
            stream_id,
            PayloadProtocolIdentifier::Binary,
            b"probe",
        );
        let data: Vec<WireData> = flush(ctx)
            .iter()
            .flat_map(|p| wire_data(p))
            .filter(|d| d.stream_id == stream_id && d.ppid == PPID_BINARY)
            .collect();
        assert_eq!(data.len(), 1, "one DATA chunk carries the probe: {data:?}");
        data[0]
    }

    /// What the client sends once the probe is lost: its timers run up to `TIMER_HORIZON` and
    /// nothing it sends reaches the peer, so nothing is ever acknowledged.
    struct AfterLoss {
        /// Instants at which the probe's TSN was sent again.
        retransmits: Vec<Instant>,
        /// Instant and New Cumulative TSN of every FORWARD TSN sent.
        forward_tsns: Vec<(Instant, u32)>,
    }

    fn lose_probe(ctx: &mut SctpHandlerContext, probe: WireData, from: Instant) -> AfterLoss {
        let mut after = AfterLoss {
            retransmits: vec![],
            forward_tsns: vec![],
        };
        // Bounded twice: by the horizon on the virtual clock and by an iteration count.
        for _ in 0..64 {
            let mut handler = SctpHandler::new(ctx, 0);
            let Some(at) = handler.poll_timeout() else {
                break;
            };
            if at > from + TIMER_HORIZON {
                break;
            }
            handler.handle_timeout(at).expect("handle_timeout");
            while let Some(msg) = handler.poll_write() {
                let RTCMessageInternal::Dtls(DTLSMessage::Raw(raw)) = msg.message else {
                    continue;
                };
                if wire_data(&raw).iter().any(|d| d.tsn == probe.tsn) {
                    after.retransmits.push(at);
                }
                for new_cumulative_tsn in wire_forward_tsns(&raw) {
                    after.forward_tsns.push((at, new_cumulative_tsn));
                }
            }
        }
        after
    }

    /// How a lost message on the channel must be recovered.
    enum Recovery {
        /// Fully reliable: retransmitted, never skipped.
        Retransmit,
        /// `maxRetransmits` 0: skipped with a FORWARD TSN at the first retry, never resent.
        AbandonAtFirstRetry,
        /// `maxPacketLifeTime`: resent while the lifetime lasts, skipped after it.
        AbandonAfter(Duration),
    }

    fn assert_recovery(after: &AfterLoss, probe: WireData, sent_at: Instant, recovery: Recovery) {
        match recovery {
            Recovery::Retransmit => {
                assert!(
                    !after.retransmits.is_empty(),
                    "a reliable channel must retransmit a lost message"
                );
                assert!(
                    after.forward_tsns.is_empty(),
                    "a reliable channel must never skip a message: {:?}",
                    after.forward_tsns
                );
            }
            Recovery::AbandonAtFirstRetry => {
                assert!(
                    after.retransmits.is_empty(),
                    "maxRetransmits 0 forbids any retransmission, sent again at {:?}",
                    after.retransmits
                );
                let (_, new_cumulative_tsn) = *after.forward_tsns.first().expect(
                    "maxRetransmits 0: the lost message must be abandoned with a FORWARD TSN",
                );
                assert_eq!(
                    new_cumulative_tsn, probe.tsn,
                    "the FORWARD TSN must skip exactly the abandoned message"
                );
            }
            Recovery::AbandonAfter(lifetime) => {
                let deadline = sent_at + lifetime;
                assert!(
                    after.retransmits.iter().any(|at| *at < deadline),
                    "within its lifetime a lost message is still retransmitted"
                );
                assert!(
                    after.retransmits.iter().all(|at| *at < deadline),
                    "past its lifetime a message must not be retransmitted"
                );
                let (at, new_cumulative_tsn) = *after
                    .forward_tsns
                    .first()
                    .expect("past its lifetime the message must be abandoned with a FORWARD TSN");
                assert!(
                    at >= deadline,
                    "a message must not be abandoned before its lifetime ends"
                );
                assert_eq!(
                    new_cumulative_tsn, probe.tsn,
                    "the FORWARD TSN must skip exactly the abandoned message"
                );
            }
        }
    }

    /// The peer opens a channel of `channel_type`; the client then sends on it and loses the
    /// message. Both the U bit and the recovery must follow the peer's OPEN.
    fn assert_accepted_channel_follows_peer_open(
        channel_type: ChannelType,
        reliability_parameter: u32,
        unordered: bool,
        recovery: Recovery,
    ) {
        let mut a = accept_peer_open(channel_type, reliability_parameter);
        let probe = send_probe(&mut a.ctx, a.ch, PEER_STREAM, a.now);
        assert_eq!(
            probe.unordered(),
            unordered,
            "{channel_type:?}: the U bit of this side's DATA must follow the peer's OPEN"
        );
        let after = lose_probe(&mut a.ctx, probe, a.now);
        assert_recovery(&after, probe, a.now, recovery);
    }

    #[test]
    fn accepted_reliable_channel_sends_ordered_and_retransmits() {
        assert_accepted_channel_follows_peer_open(
            ChannelType::Reliable,
            0,
            false,
            Recovery::Retransmit,
        );
    }

    #[test]
    fn accepted_reliable_unordered_channel_sends_unordered_and_retransmits() {
        assert_accepted_channel_follows_peer_open(
            ChannelType::ReliableUnordered,
            0,
            true,
            Recovery::Retransmit,
        );
    }

    #[test]
    fn accepted_rexmit_channel_abandons_instead_of_retransmitting() {
        assert_accepted_channel_follows_peer_open(
            ChannelType::PartialReliableRexmit,
            0,
            false,
            Recovery::AbandonAtFirstRetry,
        );
    }

    #[test]
    fn accepted_rexmit_unordered_channel_sends_unordered_and_abandons() {
        assert_accepted_channel_follows_peer_open(
            ChannelType::PartialReliableRexmitUnordered,
            0,
            true,
            Recovery::AbandonAtFirstRetry,
        );
    }

    /// The lifetime outlasts the first RTO (1 s) and ends before the second retry (3 s), so a
    /// single run shows both halves: retransmitted within it, abandoned after it.
    const TIMED_LIFETIME: Duration = Duration::from_millis(2500);

    #[test]
    fn accepted_timed_channel_abandons_after_its_lifetime() {
        assert_accepted_channel_follows_peer_open(
            ChannelType::PartialReliableTimed,
            TIMED_LIFETIME.as_millis() as u32,
            false,
            Recovery::AbandonAfter(TIMED_LIFETIME),
        );
    }

    #[test]
    fn accepted_timed_unordered_channel_sends_unordered_and_abandons_after_its_lifetime() {
        assert_accepted_channel_follows_peer_open(
            ChannelType::PartialReliableTimedUnordered,
            TIMED_LIFETIME.as_millis() as u32,
            true,
            Recovery::AbandonAfter(TIMED_LIFETIME),
        );
    }

    /// A stream configured as `PartialReliableRexmitUnordered` with 0 retransmits: sends carry
    /// the U bit, and a lost one is skipped rather than resent.
    fn assert_sends_unordered_without_retransmits(
        ctx: &mut SctpHandlerContext,
        ch: AssociationHandle,
        now: Instant,
    ) {
        let probe = send_probe(ctx, ch, PEER_STREAM, now);
        assert!(
            probe.unordered(),
            "the peer's unordered channel type must reach this side's DATA"
        );
        let after = lose_probe(ctx, probe, now);
        assert_recovery(&after, probe, now, Recovery::AbandonAtFirstRetry);
    }

    /// The OPEN arrives in the same flight as the end of the handshake, before COOKIE-ACK. It is
    /// held in the reassembly queue and drained by the resume once the association has
    /// connected and its `SCTPHandshakeComplete` has gone on, not by the `Readable` that
    /// announced it, and must still configure the stream.
    #[test]
    fn an_open_received_before_cookie_ack_still_configures_the_stream() {
        let now = Instant::now();
        let (mut ctx, cookie_ack, early_data) =
            client_with_open_before_cookie_ack(ChannelType::PartialReliableRexmitUnordered, 0);
        let ch = only_association(&ctx);

        client_read(&mut ctx, 0, early_data, now);
        assert!(
            ctx.read_outs.is_empty(),
            "precondition: held until COOKIE-ACK"
        );
        assert!(
            ctx.peer_opened_streams.contains(&(ch, PEER_STREAM)),
            "the stream the peer created is recorded although its OPEN is not drained yet"
        );

        client_read(&mut ctx, 0, cookie_ack, now);
        let delivered = {
            let mut handler = SctpHandler::new(&mut ctx, 0);
            while handler.poll_event().is_some() {}
            handler.poll_read()
        };
        assert!(
            matches!(
                delivered.as_ref().map(|m| &m.message),
                Some(RTCMessageInternal::Dtls(DTLSMessage::SctpRead(m)))
                    if m.ppi == PayloadProtocolIdentifier::Dcep && m.stream_id == PEER_STREAM
            ),
            "precondition: the OPEN is delivered"
        );
        assert!(
            ctx.peer_opened_streams.is_empty(),
            "draining the first message ends the record"
        );

        assert_sends_unordered_without_retransmits(&mut ctx, ch, now);
    }

    /// The OPEN arrives while the pipeline is at its bound, so the stream is parked and the OPEN
    /// is only drained later, from `poll_read`. That drain must configure the stream too.
    #[test]
    fn an_open_parked_by_backpressure_still_configures_the_stream() {
        let (now, mut ctx, ch) = parked_peer_open();

        let resumed = SctpHandler::new(&mut ctx, 0).poll_read();
        assert!(
            matches!(
                resumed.as_ref().map(|m| &m.message),
                Some(RTCMessageInternal::Dtls(DTLSMessage::SctpRead(m)))
                    if m.ppi == PayloadProtocolIdentifier::Dcep
            ),
            "precondition: the parked OPEN is delivered on resume"
        );
        assert!(
            ctx.peer_opened_streams.is_empty(),
            "draining the first message ends the record"
        );

        assert_sends_unordered_without_retransmits(&mut ctx, ch, now);
    }

    /// The peer's `PartialReliableRexmitUnordered` OPEN, parked behind a full pipeline: the
    /// stream is recorded as peer-opened and its first message is still undrained.
    fn parked_peer_open() -> (Instant, SctpHandlerContext, AssociationHandle) {
        let now = Instant::now();
        let e = establish();
        let mut server_conn = e.server_conn;
        let open = server_send(
            &mut server_conn,
            PEER_STREAM,
            &[(
                PayloadProtocolIdentifier::Dcep,
                dcep_open(ChannelType::PartialReliableRexmitUnordered, 0),
            )],
            now,
        );
        let ch = e.client_ch;
        let mut ctx = client_ctx(now, e.client_ep, ch, e.client_conn);
        client_read(&mut ctx, SCTP_PIPELINE_READ_BACKLOG_LIMIT, open, now);
        assert!(ctx.read_outs.is_empty(), "precondition: the OPEN is parked");
        assert!(
            ctx.peer_opened_streams.contains(&(ch, PEER_STREAM)),
            "precondition: the stream is recorded as peer-opened"
        );
        (now, ctx, ch)
    }

    /// The accepting side answers with a DATA_CHANNEL_ACK on the channel's own stream. DCEP
    /// messages are always sent ordered and reliable (RFC 8832 §6), so configuring that stream
    /// as unordered must not leak into the ACK.
    #[test]
    fn the_dcep_ack_stays_ordered_on_an_accepted_unordered_channel() {
        let mut a = accept_peer_open(ChannelType::PartialReliableRexmitUnordered, 0);
        let inbound = a.ctx.read_outs.pop_front().expect("the OPEN");

        let mut data_channel_ctx = DataChannelHandlerContext::new(a.now);
        let mut data_channels = DataChannelRegistry::new();
        let mut stats = RTCStatsAccumulator::new();
        let mut replies = vec![];
        {
            let mut handler = DataChannelHandler::new(
                &mut data_channel_ctx,
                &mut data_channels,
                &mut stats,
                None,
                RTCDtlsRole::Client,
                None,
            );
            handler.handle_read(inbound).expect("accept the channel");
            while let Some(msg) = handler.poll_write() {
                replies.push(msg);
            }
        }
        assert!(!replies.is_empty(), "accepting must queue the ACK");
        {
            let mut handler = SctpHandler::new(&mut a.ctx, 0);
            for reply in replies {
                handler.handle_write(reply).expect("send the ACK");
            }
        }

        let dcep: Vec<WireData> = flush(&mut a.ctx)
            .iter()
            .flat_map(|p| wire_data(p))
            .filter(|d| d.stream_id == PEER_STREAM && d.ppid == PPID_DCEP)
            .collect();
        assert_eq!(dcep.len(), 1, "one DCEP message is sent: {dcep:?}");
        assert_eq!(dcep[0].first_byte, Some(DCEP_ACK), "it is the ACK");
        assert!(
            !dcep[0].unordered(),
            "DCEP messages must be sent ordered (RFC 8832 §6)"
        );

        // Control: the stream itself is unordered, so the ACK's ordering is not the default.
        let probe = send_probe(&mut a.ctx, a.ch, PEER_STREAM, a.now);
        assert!(
            probe.unordered(),
            "precondition: user data on the channel is unordered"
        );
    }

    /// This side opened the stream itself, so the peer's DATA arrives on an existing stream and
    /// is not a peer-created one. A DATA_CHANNEL_OPEN the peer sends there must not reconfigure
    /// it.
    #[test]
    fn a_peer_open_on_a_stream_this_side_opened_does_not_reconfigure_it() {
        let now = Instant::now();
        let e = establish();
        let mut server_conn = e.server_conn;
        let ch = e.client_ch;
        let mut ctx = client_ctx(now, e.client_ep, ch, e.client_conn);

        client_write(
            &mut ctx,
            now,
            ch,
            PEER_STREAM,
            PayloadProtocolIdentifier::Dcep,
            &dcep_open(ChannelType::Reliable, 0),
        );
        let _ = flush(&mut ctx);

        let open = server_send(
            &mut server_conn,
            PEER_STREAM,
            &[(
                PayloadProtocolIdentifier::Dcep,
                dcep_open(ChannelType::PartialReliableRexmitUnordered, 0),
            )],
            now,
        );
        client_read(&mut ctx, 0, open, now);
        assert_eq!(
            ctx.read_outs.len(),
            1,
            "precondition: the peer's OPEN is read"
        );

        let probe = send_probe(&mut ctx, ch, PEER_STREAM, now);
        assert!(
            !probe.unordered(),
            "this side's ordered stream stays ordered"
        );
        let after = lose_probe(&mut ctx, probe, now);
        assert_recovery(&after, probe, now, Recovery::Retransmit);
    }

    /// The peer sends on a negotiated channel before this side has created it, so SCTP creates
    /// the stream from that data, which the data channel handler drops. The OPEN of the channel
    /// this side creates next finds the stream there. A negotiated channel takes it over with its
    /// own settings, where the stream used to stay ordered and reliable; an in-band one, which the
    /// peer would answer, still may not open a stream the peer is using.
    #[test]
    fn a_negotiated_open_takes_over_a_stream_the_peer_sent_on_first() {
        let now = Instant::now();
        let e = establish();
        let mut server_conn = e.server_conn;
        let early = server_send(
            &mut server_conn,
            PEER_STREAM,
            &[(
                PayloadProtocolIdentifier::String,
                Bytes::from_static(b"early"),
            )],
            now,
        );
        let ch = e.client_ch;
        let mut ctx = client_ctx(now, e.client_ep, ch, e.client_conn);
        client_read(&mut ctx, 0, early, now);
        assert!(
            matches!(
                ctx.read_outs.pop_front().map(|m| m.message),
                Some(RTCMessageInternal::Dtls(DTLSMessage::SctpRead(m)))
                    if m.ppi == PayloadProtocolIdentifier::String && m.stream_id == PEER_STREAM
            ),
            "precondition: the early message is read, for the data channel handler to drop"
        );

        let open = |channel_type, negotiated| {
            sctp_write(
                now,
                DataChannelOutput::Message(
                    DataChannelMessage::default()
                        .with_association_handle(ch.0)
                        .with_stream_id(PEER_STREAM)
                        .with_ppi(PayloadProtocolIdentifier::Dcep)
                        .with_payload(BytesMut::from(&dcep_open(channel_type, 0)[..]))
                        .with_negotiated(negotiated),
                ),
            )
        };
        let mut handler = SctpHandler::new(&mut ctx, 0);
        assert!(matches!(
            handler.handle_write(open(ChannelType::Reliable, false)),
            Err(Error::ErrStreamAlreadyExist)
        ));
        handler
            .handle_write(open(ChannelType::PartialReliableRexmitUnordered, true))
            .expect("the negotiated channel takes the stream over");

        let probe = send_probe(&mut ctx, ch, PEER_STREAM, now);
        assert!(
            probe.unordered(),
            "the stream follows the channel's settings"
        );
        let after = lose_probe(&mut ctx, probe, now);
        assert_recovery(&after, probe, now, Recovery::AbandonAtFirstRetry);
    }

    /// `handle_write` drops the peer-opened record of a stream this side opens, so a stale
    /// record from an earlier, peer-created use of the same stream id cannot let a later peer
    /// OPEN override this side's parameters.
    ///
    /// The record is seeded directly: leaving one behind through the wire takes a full stream
    /// reset round trip with the first message never drained. The contract under test is the
    /// one stated where `handle_write` removes it.
    #[test]
    fn opening_a_stream_locally_drops_a_stale_peer_opened_record() {
        let now = Instant::now();
        let e = establish();
        let mut server_conn = e.server_conn;
        let ch = e.client_ch;
        let mut ctx = client_ctx(now, e.client_ep, ch, e.client_conn);
        ctx.peer_opened_streams.insert((ch, PEER_STREAM));

        client_write(
            &mut ctx,
            now,
            ch,
            PEER_STREAM,
            PayloadProtocolIdentifier::Dcep,
            &dcep_open(ChannelType::Reliable, 0),
        );
        let _ = flush(&mut ctx);
        assert!(
            !ctx.peer_opened_streams.contains(&(ch, PEER_STREAM)),
            "a stream this side opens is no longer peer-opened"
        );

        let open = server_send(
            &mut server_conn,
            PEER_STREAM,
            &[(
                PayloadProtocolIdentifier::Dcep,
                dcep_open(ChannelType::PartialReliableRexmitUnordered, 0),
            )],
            now,
        );
        client_read(&mut ctx, 0, open, now);
        assert_eq!(
            ctx.read_outs.len(),
            1,
            "precondition: the peer's OPEN is read"
        );

        let probe = send_probe(&mut ctx, ch, PEER_STREAM, now);
        assert!(
            !probe.unordered(),
            "this side's ordered stream stays ordered"
        );
        let after = lose_probe(&mut ctx, probe, now);
        assert_recovery(&after, probe, now, Recovery::Retransmit);
    }

    /// A peer-created stream whose first message is not DCEP belongs to an out-of-band
    /// negotiated channel. Only the first message can be the OPEN that describes a channel, so a
    /// DATA_CHANNEL_OPEN arriving after it must not reconfigure the stream.
    #[test]
    fn a_peer_stream_whose_first_message_is_not_dcep_is_not_reconfigured() {
        let now = Instant::now();
        let e = establish();
        let mut server_conn = e.server_conn;
        let messages = server_send(
            &mut server_conn,
            PEER_STREAM,
            &[
                (
                    PayloadProtocolIdentifier::Binary,
                    Bytes::from_static(b"negotiated"),
                ),
                (
                    PayloadProtocolIdentifier::Dcep,
                    dcep_open(ChannelType::PartialReliableRexmitUnordered, 0),
                ),
            ],
            now,
        );
        let ch = e.client_ch;
        let mut ctx = client_ctx(now, e.client_ep, ch, e.client_conn);
        client_read(&mut ctx, 0, messages, now);
        assert_eq!(
            ctx.read_outs.len(),
            2,
            "precondition: both messages are read"
        );
        assert!(
            ctx.peer_opened_streams.is_empty(),
            "the first message ends the record whatever it is"
        );

        let probe = send_probe(&mut ctx, ch, PEER_STREAM, now);
        assert!(!probe.unordered(), "the stream keeps its ordered default");
        let after = lose_probe(&mut ctx, probe, now);
        assert_recovery(&after, probe, now, Recovery::Retransmit);
    }

    /// The first message of a peer-created stream can carry the DCEP PPI without being a
    /// `DATA_CHANNEL_OPEN`: a `DATA_CHANNEL_ACK`, or bytes that do not parse. The stream keeps
    /// the ordered, fully reliable default, the message is still delivered, and the record ends,
    /// so a later OPEN cannot configure it either.
    #[test]
    fn a_dcep_first_message_that_is_not_an_open_leaves_the_stream_unchanged() {
        for (label, first) in [
            ("ACK", dcep_ack()),
            ("unparsed", Bytes::from_static(&[0xff])),
        ] {
            let now = Instant::now();
            let e = establish();
            let mut server_conn = e.server_conn;
            let messages = server_send(
                &mut server_conn,
                PEER_STREAM,
                &[
                    (PayloadProtocolIdentifier::Dcep, first),
                    (
                        PayloadProtocolIdentifier::Dcep,
                        dcep_open(ChannelType::PartialReliableRexmitUnordered, 0),
                    ),
                ],
                now,
            );
            let ch = e.client_ch;
            let mut ctx = client_ctx(now, e.client_ep, ch, e.client_conn);
            client_read(&mut ctx, 0, messages, now);
            assert_eq!(
                ctx.read_outs.len(),
                2,
                "{label}: both messages are delivered"
            );
            assert!(
                matches!(
                    ctx.read_outs.front().map(|m| &m.message),
                    Some(RTCMessageInternal::Dtls(DTLSMessage::SctpRead(m)))
                        if m.ppi == PayloadProtocolIdentifier::Dcep && m.stream_id == PEER_STREAM
                ),
                "{label}: the non-OPEN DCEP message is still delivered"
            );
            assert!(
                ctx.peer_opened_streams.is_empty(),
                "{label}: the first message ends the record"
            );

            let probe = send_probe(&mut ctx, ch, PEER_STREAM, now);
            assert!(
                !probe.unordered(),
                "{label}: the stream keeps its ordered default"
            );
            let after = lose_probe(&mut ctx, probe, now);
            assert_recovery(&after, probe, now, Recovery::Retransmit);
        }
    }

    #[test]
    fn a_peer_opened_stream_is_forgotten_once_its_first_message_is_drained() {
        // Drained at once by the `Readable` that announced it.
        let a = accept_peer_open(ChannelType::Reliable, 0);
        assert!(
            a.ctx.peer_opened_streams.is_empty(),
            "the record must end with the immediate drain of the first message"
        );

        // Parked first, drained later by the resume.
        let (_, mut ctx, ch) = parked_peer_open();
        assert!(ctx.peer_opened_streams.contains(&(ch, PEER_STREAM)));
        while SctpHandler::new(&mut ctx, 0).poll_read().is_some() {}
        assert!(
            ctx.peer_opened_streams.is_empty(),
            "the record must end with the resumed drain of the first message"
        );
    }

    #[test]
    fn removing_an_association_forgets_its_peer_opened_streams() {
        let (now, mut ctx, ch) = parked_peer_open();
        ctx.sctp_transport
            .sctp_associations
            .get_mut(&ch)
            .expect("association")
            .shutdown()
            .expect("shutdown");

        SctpHandler::new(&mut ctx, SCTP_PIPELINE_READ_BACKLOG_LIMIT)
            .handle_timeout(now)
            .expect("handle_timeout");

        assert!(
            !ctx.sctp_transport.sctp_associations.contains_key(&ch),
            "precondition: the drained association is removed"
        );
        assert!(
            ctx.peer_opened_streams.is_empty(),
            "a removed association's streams must not stay recorded"
        );
    }

    #[test]
    fn aborting_forgets_peer_opened_streams() {
        let (now, mut ctx, _) = parked_peer_open();
        {
            let mut handler = SctpHandler::new(&mut ctx, SCTP_PIPELINE_READ_BACKLOG_LIMIT);
            handler.request_abort(now);
            while handler.poll_write().is_some() {}
        }
        assert!(
            ctx.peer_opened_streams.is_empty(),
            "an aborted association's streams must not stay recorded"
        );
    }

    #[test]
    fn dtls_closed_forgets_peer_opened_streams() {
        let (now, mut ctx, _) = parked_peer_open();
        SctpHandler::new(&mut ctx, SCTP_PIPELINE_READ_BACKLOG_LIMIT)
            .handle_event(TaggedRTCEventInternal {
                now,
                event: RTCEventInternal::DTLSClosed,
            })
            .expect("handle_event");
        assert!(
            ctx.peer_opened_streams.is_empty(),
            "closed associations' streams must not stay recorded"
        );
    }

    /// An accepted unordered channel must also *receive* as one: when the peer abandons a
    /// fragmented message and sends FORWARD TSN, the fragments already here are dropped, or they
    /// hold receive window for good. FORWARD TSN applies to both kinds of reassembly whatever
    /// the stream sends, so this checks the window is given back end to end.
    #[test]
    fn an_accepted_unordered_stream_drops_abandoned_fragments_on_forward_tsn() {
        let mut a = accept_peer_open(ChannelType::PartialReliableRexmitUnordered, 0);
        a.ctx.read_outs.clear();
        // The opener configures its own stream from the OPEN it sent, as `handle_write` does.
        a.server_conn
            .stream(PEER_STREAM)
            .and_then(|mut s| s.set_reliability_params(true, ReliabilityType::Rexmit, 0))
            .expect("configure the peer's stream");

        let t0 = a.now + Duration::from_millis(500);
        SctpHandler::new(&mut a.ctx, 0)
            .handle_timeout(t0)
            .expect("delayed-ack timer");
        let acks = flush(&mut a.ctx);
        let empty_window = last_sack_a_rwnd(&acks).expect("the OPEN is acknowledged");
        deliver_to_server(&mut a.server_ep, &mut a.server_conn, acks, t0);

        // One message in three fragments; the middle one is lost.
        let message = Bytes::from(vec![0xab; 3000]);
        let (lost, kept): (Vec<Bytes>, Vec<Bytes>) = server_send(
            &mut a.server_conn,
            PEER_STREAM,
            &[(PayloadProtocolIdentifier::Binary, message)],
            t0,
        )
        .into_iter()
        .partition(|p| {
            wire_data(p)
                .iter()
                .any(|d| d.flags & (DATA_FLAG_BEGINNING | DATA_FLAG_ENDING) == 0)
        });
        assert_eq!(lost.len(), 1, "precondition: one middle fragment");
        let kept_fragments: Vec<WireData> = kept.iter().flat_map(|p| wire_data(p)).collect();
        assert_eq!(
            kept_fragments.len(),
            2,
            "precondition: first and last fragment: {kept_fragments:?}"
        );
        assert!(
            kept_fragments.iter().all(WireData::unordered),
            "precondition: the peer sends the message unordered"
        );

        client_read(&mut a.ctx, 0, kept, t0);
        assert!(a.ctx.read_outs.is_empty(), "an incomplete message is held");
        let t1 = t0 + Duration::from_millis(500);
        SctpHandler::new(&mut a.ctx, 0)
            .handle_timeout(t1)
            .expect("delayed-ack timer");
        let gap_acks = flush(&mut a.ctx);
        let held_window = last_sack_a_rwnd(&gap_acks).expect("the fragments are acknowledged");
        assert!(
            held_window < empty_window,
            "precondition: the held fragments occupy receive window ({held_window} vs {empty_window})"
        );
        deliver_to_server(&mut a.server_ep, &mut a.server_conn, gap_acks, t1);

        // The peer may not retransmit, so its T3-rtx abandons the message with a FORWARD TSN.
        let mut forward = None;
        for _ in 0..16 {
            let Some(at) = a.server_conn.poll_timeout() else {
                break;
            };
            a.server_conn.handle_timeout(at);
            let out = drain_transmits(&mut a.server_conn, at);
            if out.iter().any(|p| !wire_forward_tsns(p).is_empty()) {
                forward = Some((at, out));
                break;
            }
        }
        let (at, forward) = forward.expect("the peer abandons the message with a FORWARD TSN");

        client_read(&mut a.ctx, 0, forward, at);
        SctpHandler::new(&mut a.ctx, 0)
            .handle_timeout(at + Duration::from_millis(500))
            .expect("delayed-ack timer");
        let after = last_sack_a_rwnd(&flush(&mut a.ctx)).expect("the FORWARD TSN is acknowledged");
        assert_eq!(
            after, empty_window,
            "the abandoned fragments must be dropped and their window given back"
        );
    }
    #[test]
    fn a_parked_response_survives_peer_reset_before_application_drain() {
        let now = Instant::now();
        let mut e = establish();
        let data = server_datagrams_carrying(&mut e, 1, 1, now);
        e.server_conn
            .stream(1)
            .expect("server stream")
            .close(now)
            .expect("peer reset");
        let reset = drain_transmits(&mut e.server_conn, now);
        assert!(!reset.is_empty());
        let mut ctx = client_ctx(now, e.client_ep, e.client_ch, e.client_conn);
        {
            let mut handler = SctpHandler::new(&mut ctx, SCTP_PIPELINE_READ_BACKLOG_LIMIT);
            for datagram in data.into_iter().chain(reset) {
                handler
                    .handle_read(raw_read(now, datagram))
                    .expect("read DATA and reset");
            }
        }
        assert!(ctx.read_outs.is_empty());
        assert!(!ctx.pending_readable.is_empty());

        let response = SctpHandler::new(&mut ctx, 0)
            .poll_read()
            .expect("the final buffered response must survive deferred reset completion");
        assert!(
            matches!(response.message, RTCMessageInternal::Dtls(DTLSMessage::SctpRead(DataChannelMessage { payload, .. })) if payload.as_ref() == [0; 64])
        );
        assert!(ctx.pending_readable.is_empty());
        assert!(ctx.event_outs.is_empty());
        assert!(
            ctx.sctp_transport
                .sctp_associations
                .get_mut(&e.client_ch)
                .unwrap()
                .stream(1)
                .is_err(),
            "draining the final response must complete the deferred reset"
        );

        // The read above generated the stream-loss event. No timeout or new
        // datagram should be needed to deliver it, and it must be delivered once.
        let mut handler = SctpHandler::new(&mut ctx, 0);
        assert!(matches!(
            handler.poll_event(),
            Some(TaggedRTCEventInternal {
                now: observed_at,
                event: RTCEventInternal::SCTPStreamClosed(association, 1),
            }) if observed_at == now && association == e.client_ch.0
        ));
        assert!(handler.poll_event().is_none());
    }

    #[test]
    fn a_stale_readable_after_a_deferred_reset_keeps_the_drained_messages() {
        let now = Instant::now();
        let mut e = establish();
        let data = server_datagrams_carrying(&mut e, 1, 2, now);
        // Both messages in one datagram queue two `Readable` events before either is polled.
        assert_eq!(data.len(), 1, "precondition: one datagram");
        let chunks = wire_data(&data[0]);
        assert_eq!(chunks.len(), 2, "precondition: two messages: {chunks:?}");
        assert!(
            chunks.iter().all(|c| c.stream_id == 1
                && c.flags & DATA_FLAG_BEGINNING != 0
                && c.flags & DATA_FLAG_ENDING != 0),
            "precondition: both are complete messages of stream 1: {chunks:?}"
        );
        let reset = server_reset(&mut e.server_conn, 1, now);

        // The datagrams are reordered: the reset arrives first and has to wait for the data.
        let mut ctx = client_ctx(now, e.client_ep, e.client_ch, e.client_conn);
        client_read(&mut ctx, 0, reset, now);
        assert!(ctx.read_outs.is_empty());
        assert!(ctx.event_outs.is_empty(), "precondition: the reset waits");

        // The first `Readable` drains both messages, which completes the reset and removes the
        // stream, so the second one names a stream that no longer exists.
        let result = SctpHandler::new(&mut ctx, 0).handle_read(raw_read(now, data[0].clone()));
        let payloads: Vec<&[u8]> = ctx
            .read_outs
            .iter()
            .filter_map(|m| match &m.message {
                RTCMessageInternal::Dtls(DTLSMessage::SctpRead(m)) if m.stream_id == 1 => {
                    Some(m.payload.as_ref())
                }
                _ => None,
            })
            .collect();
        assert!(
            result.is_ok() && payloads == [[0; 64], [1; 64]],
            "both messages must be delivered once and in order: {result:?}, {} delivered",
            payloads.len()
        );
        assert!(ctx.pending_readable.is_empty());
        assert!(ctx.peer_opened_streams.is_empty());
        assert!(
            ctx.sctp_transport
                .sctp_associations
                .get_mut(&e.client_ch)
                .unwrap()
                .stream(1)
                .is_err(),
            "draining the last message must complete the deferred reset"
        );
        poll_only_close(&mut ctx, e.client_ch, 1);
    }

    #[test]
    fn a_stale_readable_after_a_deferred_reset_keeps_another_streams_message() {
        let now = Instant::now();
        let mut e = establish();
        // Queued before anything is sent, so that all three messages share a datagram.
        for (id, fills) in [(3, vec![7u8]), (1, vec![0, 1])] {
            let mut stream = e
                .server_conn
                .open_stream(id, PayloadProtocolIdentifier::Binary)
                .expect("open server stream");
            for fill in fills {
                stream
                    .write_sctp(
                        now,
                        &Bytes::from(vec![fill; 64]),
                        PayloadProtocolIdentifier::Binary,
                    )
                    .expect("server write");
            }
        }
        let data = drain_transmits(&mut e.server_conn, now);
        assert_eq!(data.len(), 1, "precondition: one datagram");
        let order: Vec<StreamId> = wire_data(&data[0]).iter().map(|c| c.stream_id).collect();
        assert_eq!(
            order,
            [3, 1, 1],
            "precondition: stream 3 is drained before stream 1's stale event"
        );
        let reset = server_reset(&mut e.server_conn, 1, now);

        let mut ctx = client_ctx(now, e.client_ep, e.client_ch, e.client_conn);
        client_read(&mut ctx, 0, reset, now);
        assert!(ctx.read_outs.is_empty());
        assert!(ctx.event_outs.is_empty(), "precondition: the reset waits");

        let result = SctpHandler::new(&mut ctx, 0).handle_read(raw_read(now, data[0].clone()));
        let delivered: Vec<(StreamId, u8)> = ctx
            .read_outs
            .iter()
            .filter_map(|m| match &m.message {
                RTCMessageInternal::Dtls(DTLSMessage::SctpRead(m)) => {
                    Some((m.stream_id, m.payload[0]))
                }
                _ => None,
            })
            .collect();
        assert!(
            result.is_ok() && delivered == [(3, 7), (1, 0), (1, 1)],
            "closing stream 1 must not lose stream 3's message: {result:?}, {delivered:?}"
        );
        let conn = ctx
            .sctp_transport
            .sctp_associations
            .get_mut(&e.client_ch)
            .unwrap();
        assert!(conn.stream(1).is_err(), "stream 1 is reset");
        assert!(conn.stream(3).is_ok(), "stream 3 stays open");
        poll_only_close(&mut ctx, e.client_ch, 1);
    }

    /// The peer opens a channel and closes it without sending on it, so its OPEN is the last
    /// message of the stream, and reading it completes the deferred reset.
    #[test]
    fn an_open_whose_read_removes_the_stream_keeps_the_drained_messages() {
        let now = Instant::now();
        let mut e = establish();
        // Queued before anything is sent, so that both messages share a datagram.
        let binary = PayloadProtocolIdentifier::Binary;
        let dcep = PayloadProtocolIdentifier::Dcep;
        let open = dcep_open(ChannelType::PartialReliableRexmitUnordered, 0);
        for (id, ppi, payload) in [
            (3, binary, Bytes::from(vec![7; 64])),
            (PEER_STREAM, dcep, open),
        ] {
            e.server_conn
                .open_stream(id, ppi)
                .expect("open server stream")
                .write_sctp(now, &payload, ppi)
                .expect("server write");
        }
        let data = drain_transmits(&mut e.server_conn, now);
        assert_eq!(data.len(), 1, "precondition: one datagram");
        let order: Vec<(StreamId, u32)> = wire_data(&data[0])
            .iter()
            .map(|c| (c.stream_id, c.ppid))
            .collect();
        assert_eq!(
            order,
            [(3, PPID_BINARY), (PEER_STREAM, PPID_DCEP)],
            "precondition: stream 3 is drained before the OPEN"
        );
        let reset = server_reset(&mut e.server_conn, PEER_STREAM, now);

        let mut ctx = client_ctx(now, e.client_ep, e.client_ch, e.client_conn);
        client_read(&mut ctx, 0, reset, now);
        assert!(ctx.read_outs.is_empty());
        assert!(ctx.event_outs.is_empty(), "precondition: the reset waits");

        let result = SctpHandler::new(&mut ctx, 0).handle_read(raw_read(now, data[0].clone()));
        let delivered: Vec<(StreamId, u8)> = ctx
            .read_outs
            .iter()
            .filter_map(|m| match &m.message {
                RTCMessageInternal::Dtls(DTLSMessage::SctpRead(m)) => {
                    Some((m.stream_id, m.payload[0]))
                }
                _ => None,
            })
            .collect();
        assert!(
            result.is_ok() && delivered == [(3, 7), (PEER_STREAM, DCEP_OPEN)],
            "both the OPEN and stream 3's message must be delivered: {result:?}, {delivered:?}"
        );
        assert!(ctx.pending_readable.is_empty());
        let conn = ctx
            .sctp_transport
            .sctp_associations
            .get_mut(&e.client_ch)
            .unwrap();
        assert!(conn.stream(PEER_STREAM).is_err(), "the stream is reset");
        assert!(conn.stream(3).is_ok(), "stream 3 stays open");

        // The channel still opens and closes, although its ACK is not sent any more.
        let mut data_channel_ctx = DataChannelHandlerContext::new(now);
        let mut data_channels = DataChannelRegistry::new();
        let mut stats = RTCStatsAccumulator::new();
        let mut handler = DataChannelHandler::new(
            &mut data_channel_ctx,
            &mut data_channels,
            &mut stats,
            None,
            RTCDtlsRole::Client,
            None,
        );
        let open = ctx.read_outs.pop_back().expect("the OPEN");
        handler.handle_read(open).expect("accept the channel");
        assert!(matches!(
            handler.poll_read().map(|m| m.message),
            Some(RTCMessageInternal::Dtls(DTLSMessage::DataChannel(app)))
                if matches!(app.data_channel_event, DataChannelEvent::Open)
        ));
        // The ACK was written before the close was handed on, so it is dropped as the
        // closed channel's, rather than opening the stream again.
        let ack = handler.poll_write().expect("the ACK");
        assert!(
            SctpHandler::new(&mut ctx, 0).handle_write(ack).is_ok(),
            "a write to a stream whose close waits is dropped"
        );
        assert!(
            ctx.sctp_transport
                .sctp_associations
                .get_mut(&e.client_ch)
                .unwrap()
                .stream(PEER_STREAM)
                .is_err(),
            "the stream is not opened again"
        );
        let close = poll_only_close(&mut ctx, e.client_ch, PEER_STREAM);
        handler.handle_event(close).expect("close the channel");
        assert!(matches!(
            handler.poll_event().map(|e| e.event),
            Some(RTCEventInternal::RTCPeerConnectionEvent(
                RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnClose(_))
            ))
        ));
        assert!(handler.poll_event().is_none());
        assert!(data_channels.get_by_stream_mut(&PEER_STREAM).is_none());
    }

    #[test]
    fn a_reused_stream_waits_until_its_old_close_is_handed_on() {
        let now = Instant::now();
        let mut e = establish();
        // The old use of stream 1: a message parked by a full pipeline, then the peer's reset.
        let data = server_datagrams_carrying(&mut e, 1, 1, now);
        e.server_conn
            .stream(1)
            .expect("server stream")
            .close(now)
            .expect("peer reset");
        let reset = drain_transmits(&mut e.server_conn, now);
        let mut ctx = client_ctx(now, e.client_ep, e.client_ch, e.client_conn);
        let datagrams = data.into_iter().chain(reset).collect();
        client_read(&mut ctx, SCTP_PIPELINE_READ_BACKLOG_LIMIT, datagrams, now);
        // Reading the message completes the deferred reset. Its close is not polled yet.
        assert!(SctpHandler::new(&mut ctx, 0).poll_read().is_some());
        assert!(ctx.event_outs.is_empty());

        // The reset response goes out at once, and the peer opens stream 1 again.
        let answer = flush(&mut ctx);
        deliver_to_server(&mut e.server_ep, &mut e.server_conn, answer, now);
        let reused = server_send(
            &mut e.server_conn,
            1,
            &[(
                PayloadProtocolIdentifier::Binary,
                Bytes::from_static(b"next use"),
            )],
            now,
        );
        client_read(&mut ctx, 0, reused, now);
        assert!(
            ctx.read_outs.is_empty(),
            "the next use of the stream must not overtake the close of the old one"
        );

        let mut handler = SctpHandler::new(&mut ctx, 0);
        assert!(matches!(
            handler.poll_event(),
            Some(TaggedRTCEventInternal {
                event: RTCEventInternal::SCTPStreamClosed(association, 1),
                ..
            }) if association == e.client_ch.0
        ));
        assert!(
            handler.poll_read().is_some(),
            "the new data follows once the close has been handed on"
        );
    }

    #[test]
    fn event_polling_reports_send_high_watermark_without_an_inbound_packet() {
        let now = Instant::now();
        let e = establish();
        let mut ctx = client_ctx(now, e.client_ep, e.client_ch, e.client_conn);
        ctx.sctp_transport
            .sctp_associations
            .get_mut(&e.client_ch)
            .unwrap()
            .open_stream(1, PayloadProtocolIdentifier::Binary)
            .unwrap()
            .set_buffered_amount_high_threshold(4)
            .unwrap();

        let mut handler = SctpHandler::new(&mut ctx, 0);
        handler
            .handle_write(sctp_write(
                now,
                DataChannelOutput::Message(
                    DataChannelMessage::default()
                        .with_association_handle(e.client_ch.0)
                        .with_stream_id(1)
                        .with_ppi(PayloadProtocolIdentifier::Binary)
                        .with_payload(BytesMut::from(&b"buffered"[..]))
                        .with_negotiated(false),
                ),
            ))
            .unwrap();

        assert!(handler.ctx.event_outs.is_empty());
        assert!(matches!(
            handler.poll_event(),
            Some(TaggedRTCEventInternal {
                now: observed_at,
                event: RTCEventInternal::SCTPBufferedAmountHigh(association, 1),
            }) if observed_at == now && association == e.client_ch.0
        ));
        assert!(handler.poll_event().is_none());
    }

    /// The data channel handler can write to a stream that SCTP has just removed, before it hears
    /// of that: it opens and resets a negotiated channel closed before the association came up,
    /// while the peer's reset of the stream comes in. Those writes belong to the channel that
    /// closed. They must neither open the stream again nor reset it once more.
    #[test]
    fn writes_to_a_stream_whose_close_is_not_handed_on_are_dropped() {
        let now = Instant::now();
        let mut e = establish();
        e.server_conn
            .open_stream(1, PayloadProtocolIdentifier::Binary)
            .expect("server stream")
            .close(now)
            .expect("peer reset");
        let reset = drain_transmits(&mut e.server_conn, now);
        let mut ctx = client_ctx(now, e.client_ep, e.client_ch, e.client_conn);
        client_read(&mut ctx, SCTP_PIPELINE_READ_BACKLOG_LIMIT, reset, now);
        // The reciprocal reset goes out; the close waits in `event_outs`.
        assert!(!flush(&mut ctx).is_empty());

        let mut handler = SctpHandler::new(&mut ctx, 0);
        for output in [
            DataChannelOutput::Message(
                DataChannelMessage::default()
                    .with_association_handle(e.client_ch.0)
                    .with_stream_id(1)
                    .with_ppi(PayloadProtocolIdentifier::Dcep)
                    .with_payload(BytesMut::from(&dcep_open(ChannelType::Reliable, 0)[..]))
                    .with_negotiated(true),
            ),
            close_of(e.client_ch, 1),
        ] {
            handler.handle_write(sctp_write(now, output)).unwrap();
        }
        assert!(
            handler
                .ctx
                .sctp_transport
                .sctp_associations
                .get_mut(&e.client_ch)
                .unwrap()
                .stream(1)
                .is_err(),
            "the stream is not opened again"
        );
        assert!(
            flush(handler.ctx).is_empty(),
            "nothing resets the stream once more"
        );
        assert!(matches!(
            handler.poll_event(),
            Some(TaggedRTCEventInternal {
                event: RTCEventInternal::SCTPStreamClosed(_, 1),
                ..
            })
        ));
    }

    #[test]
    fn local_close_waits_for_sctp_stream_removal() {
        let now = Instant::now();
        let e = establish();
        let mut ctx = client_ctx(now, e.client_ep, e.client_ch, e.client_conn);
        ctx.sctp_transport
            .sctp_associations
            .get_mut(&e.client_ch)
            .unwrap()
            .open_stream(1, PayloadProtocolIdentifier::Binary)
            .unwrap();
        let mut handler = SctpHandler::new(&mut ctx, 0);
        handler
            .handle_write(sctp_write(now, close_of(e.client_ch, 1)))
            .unwrap();
        assert!(
            handler
                .ctx
                .sctp_transport
                .sctp_associations
                .get_mut(&e.client_ch)
                .unwrap()
                .stream(1)
                .is_ok()
        );
        assert!(
            handler.poll_event().is_none(),
            "requesting reset must not release the RTC stream reservation"
        );
    }

    #[test]
    fn local_close_with_parked_data_completes_when_the_peer_resets() {
        let now = Instant::now();
        let mut e = establish();
        let data = server_datagrams_carrying(&mut e, 1, 1, now);
        let mut ctx = client_ctx(now, e.client_ep, e.client_ch, e.client_conn);
        // A full pipeline leaves the message in SCTP.
        client_read(&mut ctx, SCTP_PIPELINE_READ_BACKLOG_LIMIT, data, now);
        assert!(ctx.read_outs.is_empty());
        assert!(!ctx.pending_readable.is_empty());
        // The channel is closed before the message is read.
        SctpHandler::new(&mut ctx, 0)
            .handle_write(sctp_write(now, close_of(e.client_ch, 1)))
            .expect("client close");
        let reset = flush(&mut ctx);
        assert!(!reset.is_empty());
        deliver_to_server(&mut e.server_ep, &mut e.server_conn, reset, now);
        // The peer answers and resets its own direction.
        let answer = drain_transmits(&mut e.server_conn, now);
        client_read(&mut ctx, SCTP_PIPELINE_READ_BACKLOG_LIMIT, answer, now);
        let mut handler = SctpHandler::new(&mut ctx, SCTP_PIPELINE_READ_BACKLOG_LIMIT);
        let mut closed = 0;
        while let Some(event) = handler.poll_event() {
            if let RTCEventInternal::SCTPStreamClosed(association, 1) = event.event {
                assert_eq!(e.client_ch.0, association);
                closed += 1;
            }
        }
        assert_eq!(
            1, closed,
            "the unread message must not hold the stream reserved"
        );
        assert!(
            handler
                .ctx
                .sctp_transport
                .sctp_associations
                .get_mut(&e.client_ch)
                .unwrap()
                .stream(1)
                .is_err()
        );
    }

    #[test]
    fn local_close_after_peer_reset_with_parked_data_closes_at_once() {
        let now = Instant::now();
        let mut e = establish();
        let data = server_datagrams_carrying(&mut e, 1, 1, now);
        e.server_conn
            .stream(1)
            .expect("server stream")
            .close(now)
            .expect("peer reset");
        let reset = drain_transmits(&mut e.server_conn, now);
        let mut ctx = client_ctx(now, e.client_ep, e.client_ch, e.client_conn);
        // The peer's reset waits for the message parked by a full pipeline.
        let datagrams = data.into_iter().chain(reset).collect();
        client_read(&mut ctx, SCTP_PIPELINE_READ_BACKLOG_LIMIT, datagrams, now);
        assert!(ctx.read_outs.is_empty());
        assert!(!ctx.pending_readable.is_empty());
        SctpHandler::new(&mut ctx, 0)
            .handle_write(sctp_write(now, close_of(e.client_ch, 1)))
            .expect("client close");
        assert!(ctx.pending_readable.is_empty());
        let mut handler = SctpHandler::new(&mut ctx, 0);
        assert!(
            handler.poll_read().is_none(),
            "the dropped message is not read"
        );
        let mut closed = 0;
        while let Some(event) = handler.poll_event() {
            if let RTCEventInternal::SCTPStreamClosed(association, 1) = event.event {
                assert_eq!(e.client_ch.0, association);
                closed += 1;
            }
        }
        assert_eq!(1, closed, "closing completes the peer's waiting reset");
    }

    #[test]
    fn timeout_processing_forwards_stream_loss_without_an_inbound_datagram() {
        let now = Instant::now();
        let e = establish();
        let mut conn = e.client_conn;
        conn.open_stream(1, PayloadProtocolIdentifier::Binary)
            .unwrap();
        conn.close(AssociationError::LocallyClosed).unwrap();
        let mut ctx = client_ctx(now, e.client_ep, e.client_ch, conn);
        let mut handler = SctpHandler::new(&mut ctx, 0);
        handler.handle_timeout(now).unwrap();
        assert!(
            matches!(
                handler.poll_event(),
                Some(TaggedRTCEventInternal {
                    event: RTCEventInternal::SCTPStreamClosed(_, 1),
                    ..
                })
            ),
            "timeout processing must forward queued stream loss without a later packet"
        );
    }
    #[test]
    fn application_close_waits_until_its_queued_messages_are_read() {
        use crate::peer_connection::event::RTCDataChannelEvent;
        use crate::peer_connection::message::{RTCMessage, TaggedRTCMessage};
        let now = Instant::now();
        let mut peer = crate::peer_connection::RTCPeerConnectionBuilder::new()
            .build(now)
            .unwrap();
        peer.pipeline_context
            .data_read_outs
            .push_back(TaggedRTCMessage {
                now,
                message: RTCMessage::DataChannelMessage(
                    RTCDataChannelId(7),
                    crate::data_channel::message::RTCDataChannelMessage {
                        is_string: false,
                        data: BytesMut::from(&b"final response"[..]),
                    },
                ),
            });
        peer.pipeline_context.event_outs.push_back(
            crate::peer_connection::event::RTCPeerConnectionEvent::OnDataChannel(
                RTCDataChannelEvent::OnClose(RTCDataChannelId(7)),
            ),
        );
        peer.pipeline_context.event_outs.push_back(
            crate::peer_connection::event::RTCPeerConnectionEvent::OnDataChannel(
                RTCDataChannelEvent::OnOpen(RTCDataChannelId(9)),
            ),
        );
        assert!(
            matches!(
                peer.poll_event(),
                Some(
                    crate::peer_connection::event::RTCPeerConnectionEvent::OnDataChannel(
                        RTCDataChannelEvent::OnOpen(RTCDataChannelId(9))
                    )
                )
            ),
            "an unrelated channel must progress while the old response is backpressured"
        );
        assert!(
            peer.poll_event().is_none(),
            "OnClose must not overtake a queued application message"
        );
        assert!(matches!(
            peer.poll_read(),
            Some(TaggedRTCMessage {
                message: RTCMessage::DataChannelMessage(RTCDataChannelId(7), _),
                ..
            })
        ));
        assert!(matches!(
            peer.poll_event(),
            Some(
                crate::peer_connection::event::RTCPeerConnectionEvent::OnDataChannel(
                    RTCDataChannelEvent::OnClose(RTCDataChannelId(7))
                )
            )
        ));
    }
}
