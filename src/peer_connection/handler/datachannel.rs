use crate::data_channel::RTCDataChannelId;
use crate::data_channel::internal::RTCDataChannelInternal;
use crate::data_channel::internal::{MAX_HELD_CHARGE, MIN_HELD_MESSAGE_CHARGE};
use crate::data_channel::message::RTCDataChannelMessage;
use crate::data_channel::registry::DataChannelRegistry;
use crate::data_channel::state::RTCDataChannelState;
use crate::peer_connection::event::{
    RTCDataChannelErrorEvent, RTCDataChannelEvent, RTCError, RTCErrorDetailType, RTCEventInternal,
    RTCPeerConnectionEvent, TaggedRTCEventInternal,
};
use crate::peer_connection::message::internal::{
    ApplicationMessage, DTLSMessage, DataChannelEvent, RTCMessageInternal, TaggedRTCMessageInternal,
};
use crate::peer_connection::transport::dtls::role::RTCDtlsRole;
use crate::peer_connection::transport::sctp::SCTP_MAX_CHANNELS;
use crate::statistics::accumulator::RTCStatsAccumulator;
use log::{debug, warn};
use sctp::{PayloadProtocolIdentifier, StreamId};
use shared::TransportContext;
use shared::error::{Error, Result};
use std::collections::VecDeque;
use std::time::{Duration, Instant};

pub(crate) struct DataChannelHandlerContext {
    pub(crate) read_outs: VecDeque<TaggedRTCMessageInternal>,
    pub(crate) write_outs: VecDeque<TaggedRTCMessageInternal>,
    pub(crate) event_outs: VecDeque<TaggedRTCEventInternal>,

    /// Channels closed without a stream, already announced closed. The handle they were closed
    /// through expects them to stay registered while it lives, so they are removed on this
    /// handler's next inbound call, which cannot run while it does: closing and sending only
    /// write.
    closed_without_stream: Vec<RTCDataChannelId>,

    /// The newest instant a caller has supplied, seeded at construction.
    ///
    /// `poll_write` drains each channel's outbound queue, and a message can still be sitting
    /// there from an earlier `handle_*` — the datachannel layer buffers when SCTP back-pressures
    /// it. Stamping those with the instant of the input that caused them is the right answer;
    /// this field is what a `poll_*` has instead of a parameter.
    now: Instant,

    /// The association whose `SCTPHandshakeComplete` this handler has handled. A channel
    /// created before that is opened then; one created after it is opened at once, and only on
    /// this association: one that merely exists may not be established yet, or may never be.
    /// It is cleared when SCTP removes the association (`SCTPAssociationClosed`) or DTLS closes.
    /// `create_data_channel` also checks it against the association, which can close a while
    /// before it is removed, and whose handle a later association can reuse.
    pub(crate) connected_association: Option<usize>,
}

impl DataChannelHandlerContext {
    pub(crate) fn new(now: Instant) -> Self {
        Self {
            read_outs: VecDeque::new(),
            write_outs: VecDeque::new(),
            event_outs: VecDeque::new(),
            closed_without_stream: Vec::new(),
            now,
            connected_association: None,
        }
    }

    /// Records the newest instant a caller has supplied. See the design's §9.3 for why there is
    /// no monotonicity assert alongside the `max`.
    fn observe(&mut self, now: Instant) {
        self.now = now.max(self.now);
    }

    /// Drops the open of channel `channel_id` if it has not been handed on yet.
    pub(crate) fn drop_open(&mut self, channel_id: RTCDataChannelId) {
        self.read_outs.retain(|out| {
            !matches!(
                &out.message,
                RTCMessageInternal::Dtls(DTLSMessage::DataChannel(ApplicationMessage {
                    data_channel_id,
                    data_channel_event: DataChannelEvent::Open,
                })) if *data_channel_id == channel_id
            )
        });
    }
}

/// DataChannelHandler implements DataChannel Protocol handling
pub(crate) struct DataChannelHandler<'a> {
    ctx: &'a mut DataChannelHandlerContext,
    data_channels: &'a mut DataChannelRegistry,
    stats: &'a mut RTCStatsAccumulator,
    /// Configured DCEP handshake timeout for in-band channels. `None` disables it.
    dcep_handshake_timeout: Option<Duration>,
    /// The DTLS role this endpoint negotiated, which RFC 8832 §6 turns into the parity of the
    /// stream ids assigned at `SCTPHandshakeComplete`. Resolved by the time an association
    /// exists, so the handler never has to guess it.
    dtls_role: RTCDtlsRole,
    /// Negotiated stream limit, bounding stream-id assignment. `None` until the association
    /// reports one.
    max_channels: Option<u16>,
}

impl<'a> DataChannelHandler<'a> {
    pub(crate) fn new(
        ctx: &'a mut DataChannelHandlerContext,
        data_channels: &'a mut DataChannelRegistry,
        stats: &'a mut RTCStatsAccumulator,
        dcep_handshake_timeout: Option<Duration>,
        dtls_role: RTCDtlsRole,
        max_channels: Option<u16>,
    ) -> Self {
        DataChannelHandler {
            ctx,
            data_channels,
            stats,
            dcep_handshake_timeout,
            dtls_role,
            max_channels,
        }
    }

    pub(crate) fn name(&self) -> &'static str {
        "DataChannelHandler"
    }

    /// Whether only this side may open a data channel on `stream_id`: the DTLS client chooses even
    /// stream ids, and the server odd ones (RFC 8832 section 6). Channels that were negotiated
    /// out-of-band can have any, but aren't opened by the peer.
    fn is_local_stream_id(&self, stream_id: StreamId) -> bool {
        match self.dtls_role {
            RTCDtlsRole::Client => stream_id.is_multiple_of(2),
            RTCDtlsRole::Server => !stream_id.is_multiple_of(2),
            // Not resolved, so there are no local ids either.
            _ => false,
        }
    }

    /// Resets the stream of a channel that was refused, as closing a channel does, instead of
    /// acknowledging it.
    fn reset_stream(
        &mut self,
        now: Instant,
        data_channel_internal: &mut RTCDataChannelInternal,
    ) -> Result<()> {
        use sansio::Protocol;

        let data_channel = data_channel_internal
            .data_channel
            .as_mut()
            .ok_or(Error::ErrDataChannelNotExisted)?;
        // The DATA_CHANNEL_ACK
        while data_channel.poll_write().is_some() {}
        data_channel.close(())?;
        while let Some(output) = data_channel.poll_write() {
            self.ctx.write_outs.push_back(TaggedRTCMessageInternal {
                now,
                transport: TransportContext::default(),
                message: RTCMessageInternal::Dtls(DTLSMessage::SctpWrite(output)),
            });
        }
        Ok(())
    }

    /// Fires `OnClose` for a channel that has been removed, and counts it as closed.
    ///
    /// The event names the channel by handle, as every application-facing event does; the
    /// stream id was only how SCTP referred to it. A channel already closed by handshake timeout
    /// has already fired `OnClose` and been counted, so it is not announced twice.
    ///
    /// A channel can close in the sweep that opens it, as a negotiated channel the peer closes
    /// as it opens. Its `OnOpen`, not handed on yet, goes by the read path and would follow
    /// `OnClose`, so it is dropped: the channel goes from connecting straight to closed.
    fn announce_closed(&mut self, now: Instant, dc: RTCDataChannelInternal) {
        if dc.close_emitted {
            return;
        }
        self.emit_closed(now, dc.id, &dc.label, &dc.protocol);
    }

    /// Fires `OnClose` for a channel, drops its `OnOpen` not handed on yet, and records it as
    /// closed in stats (counted in `dataChannelsClosed` only if it was open).
    fn emit_closed(
        &mut self,
        now: Instant,
        channel_id: RTCDataChannelId,
        label: &str,
        protocol: &str,
    ) {
        self.ctx.drop_open(channel_id);
        self.stats
            .on_data_channel_closed(channel_id, label, protocol);
        self.ctx.event_outs.push_back(TaggedRTCEventInternal {
            now,
            event: RTCEventInternal::RTCPeerConnectionEvent(RTCPeerConnectionEvent::OnDataChannel(
                RTCDataChannelEvent::OnClose(channel_id),
            )),
        });
    }

    /// Fires `OnError` for a channel, which has to be closed after it.
    fn emit_error(
        &mut self,
        now: Instant,
        id: RTCDataChannelId,
        error_detail: RTCErrorDetailType,
        message: impl Into<String>,
    ) {
        let error = RTCError::new(error_detail, message);
        self.ctx.event_outs.push_back(TaggedRTCEventInternal {
            now,
            event: RTCEventInternal::RTCPeerConnectionEvent(RTCPeerConnectionEvent::OnDataChannel(
                RTCDataChannelEvent::OnError(RTCDataChannelErrorEvent::new(id, error)),
            )),
        });
    }

    /// W3C §6.1.1.3, the connected procedure: a channel that could not be given a stream id,
    /// or whose id is not below `[[MaxChannels]]`, is closed due to a failure, with an
    /// `OnError` and then an `OnClose`. The other channels are opened all the same.
    ///
    /// `unassigned` are the channels [`DataChannelRegistry::assign_stream_ids`] left without an
    /// id; a negotiated channel can hold an id past the negotiated stream count.
    fn fail_channels_without_a_stream(&mut self, now: Instant, unassigned: Vec<RTCDataChannelId>) {
        let max = self.max_channels.unwrap_or(SCTP_MAX_CHANNELS);
        let mut failed = unassigned;
        failed.extend(
            self.data_channels
                .values()
                .filter(|dc| dc.data_channel.is_none() && dc.stream_id.is_some_and(|id| id >= max))
                .map(|dc| dc.id),
        );
        failed.sort_unstable_by_key(|id| id.0);
        for id in failed {
            let Some(mut dc) = self.data_channels.remove(&id) else {
                continue;
            };
            let message = format!("no stream id below the {max} streams negotiated");
            warn!("closing data channel {}: {message}", id.0);
            dc.ready_state = RTCDataChannelState::Closed;
            self.emit_error(now, id, RTCErrorDetailType::DataChannelFailure, message);
            self.announce_closed(now, dc);
        }
    }

    /// Opens channel `id` on the association `association_handle`, which has come up: the W3C
    /// "RTCSctpTransport connected procedure" for one channel. `SCTPHandshakeComplete` runs it
    /// for the channels created before; `create_data_channel` for one created after.
    ///
    /// A negotiated channel has no DCEP handshake, so its data transport is ready at once, and it
    /// is announced open. An in-band channel stays connecting until its `DATA_CHANNEL_ACK`
    /// arrives in `handle_read`, with a deadline, so that a lost ACK cannot leave it connecting
    /// for good.
    fn open_on(
        &mut self,
        now: Instant,
        id: RTCDataChannelId,
        association_handle: usize,
    ) -> Result<()> {
        let dcep_handshake_timeout = self.dcep_handshake_timeout;
        let dc = self
            .data_channels
            .get_mut(&id)
            .ok_or(Error::ErrDataChannelNotExisted)?;
        dc.dial(association_handle)?;
        let negotiated = dc.negotiated;
        if !negotiated {
            dc.handshake_deadline = dcep_handshake_timeout.map(|timeout| now + timeout);
        }
        self.queue_writes_of(now, id)?;
        if negotiated {
            self.emit_data_channel_opened(now, TransportContext::default(), id)?;
        }
        Ok(())
    }

    /// Opens channel `id`, created once the association `association_handle` had come up; see
    /// [`Self::open_on`].
    ///
    /// `now` is the newest instant the peer connection has been given. The application creates
    /// the channel between its calls, and this handler only sees the instants that reach it, so
    /// its own may be older: a datagram for another handler, say. The handshake deadline is set
    /// from the newer of the two, so that it does not expire as soon as it is set.
    pub(crate) fn open_on_connected(
        &mut self,
        now: Instant,
        id: RTCDataChannelId,
        association_handle: usize,
    ) -> Result<()> {
        self.ctx.observe(now);
        let now = self.ctx.now;
        self.open_on(now, id, association_handle)
    }

    /// Queues what channel `id` has written for SCTP.
    fn queue_writes_of(&mut self, now: Instant, id: RTCDataChannelId) -> Result<()> {
        use sansio::Protocol;
        let data_channel = self
            .data_channels
            .get_mut(&id)
            .and_then(|dc| dc.data_channel.as_mut())
            .ok_or(Error::ErrDataChannelNotExisted)?;
        while let Some(output) = data_channel.poll_write() {
            debug!("send data channel message on opening or closing {id:?}");
            self.ctx.write_outs.push_back(TaggedRTCMessageInternal {
                now,
                transport: TransportContext::default(),
                message: RTCMessageInternal::Dtls(DTLSMessage::SctpWrite(output)),
            });
        }
        Ok(())
    }

    /// Removes the channels [`Self::close_without_stream`] closed; see
    /// `DataChannelHandlerContext::closed_without_stream`.
    fn remove_closed_without_stream(&mut self) {
        for id in std::mem::take(&mut self.ctx.closed_without_stream) {
            self.data_channels.remove(&id);
        }
    }

    /// Closes a channel that has no stream yet, as it was not opened on an association.
    ///
    /// The peer has not heard of an in-band channel, so there is nothing to reset: it is closed
    /// at once, and removed on this handler's next inbound call. The peer opens its side of a
    /// negotiated channel by itself, though, so that one stays closing until the association is
    /// up, when its stream is reset; its close completes when the peer answers, as any other.
    pub(crate) fn close_without_stream(&mut self, id: RTCDataChannelId) -> Result<()> {
        let dc = self
            .data_channels
            .get_mut(&id)
            .ok_or(Error::ErrDataChannelNotExisted)?;
        if dc.negotiated {
            dc.ready_state = RTCDataChannelState::Closing;
            return Ok(());
        }
        if dc.close_emitted {
            return Ok(());
        }
        dc.ready_state = RTCDataChannelState::Closed;
        dc.close_emitted = true;
        let (label, protocol) = (dc.label.clone(), dc.protocol.clone());
        self.ctx.closed_without_stream.push(id);
        let now = self.ctx.now;
        self.emit_closed(now, id, &label, &protocol);
        Ok(())
    }

    /// Emit the `DataChannelEvent::Open` application message and record the
    /// corresponding peer-connection and per-channel statistics.
    ///
    /// The caller must have already ensured the channel's `ready_state` is `Open`.
    fn emit_data_channel_opened(
        &mut self,
        now: Instant,
        transport: TransportContext,
        id: RTCDataChannelId,
    ) -> Result<()> {
        let dc = self
            .data_channels
            .get(&id)
            .ok_or(Error::ErrDataChannelNotExisted)?;

        self.ctx.read_outs.push_back(TaggedRTCMessageInternal {
            now,
            transport,
            message: RTCMessageInternal::Dtls(DTLSMessage::DataChannel(ApplicationMessage {
                data_channel_id: id,
                data_channel_event: DataChannelEvent::Open,
            })),
        });

        // The channel is open, so it necessarily has a stream id by now; record it as the
        // W3C `dataChannelIdentifier`, which is the wire value rather than the handle the
        // accumulator is keyed by.
        let stream_id = dc.stream_id;
        let (label, protocol) = (dc.label.clone(), dc.protocol.clone());

        self.stats.peer_connection.on_data_channel_opened();
        self.stats
            .get_or_create_data_channel(id, &label, &protocol)
            .on_state_changed(RTCDataChannelState::Open);
        if let Some(stream_id) = stream_id {
            self.stats.set_data_channel_stream_id(id, stream_id);
        }
        Ok(())
    }
}

impl<'a>
    sansio::Protocol<TaggedRTCMessageInternal, TaggedRTCMessageInternal, TaggedRTCEventInternal>
    for DataChannelHandler<'a>
{
    type Rout = TaggedRTCMessageInternal;
    type Wout = TaggedRTCMessageInternal;
    type Eout = TaggedRTCEventInternal;
    type Error = Error;
    type Time = Instant;

    fn handle_read(&mut self, msg: TaggedRTCMessageInternal) -> Result<()> {
        self.remove_closed_without_stream();
        let now = msg.now;
        self.ctx.observe(now);

        if let RTCMessageInternal::Dtls(DTLSMessage::SctpRead(message)) = msg.message {
            debug!(
                "recv SCTP DataChannelMessage from {:?}",
                msg.transport.peer_addr
            );

            let stream_id = message.stream_id;
            let transport = msg.transport;

            // SCTP addresses channels by stream id; everything leaving this handler towards
            // the application is keyed by handle instead.
            let opened = if let Some(data_channel_internal) =
                self.data_channels.get_by_stream_mut(&stream_id)
            {
                // A closed channel is terminal: ignore any late DCEP or user data.
                if data_channel_internal.ready_state == RTCDataChannelState::Closed {
                    return Ok(());
                }

                // Process the inbound message, then check whether a still-connecting
                // in-band channel just completed its DCEP handshake (initiator side).
                // If so, promote it to Open and emit the open event.
                let mut opened = false;
                // A user message for a channel still waiting for its ACK is held until it opens,
                // up to a bound.
                if data_channel_internal.ready_state == RTCDataChannelState::Connecting
                    && message.ppi != PayloadProtocolIdentifier::Dcep
                {
                    let charge = message.payload.len().max(MIN_HELD_MESSAGE_CHARGE);
                    if data_channel_internal.held_charge + charge > MAX_HELD_CHARGE {
                        debug!(
                            "drop message on stream {}: its channel already holds {} bytes awaiting the DATA_CHANNEL_ACK",
                            stream_id, data_channel_internal.held_charge
                        );
                        return Ok(());
                    }
                    data_channel_internal.held_charge += charge;
                }
                let data_channel = data_channel_internal
                    .data_channel
                    .as_mut()
                    .ok_or(Error::ErrDataChannelNotExisted)?;
                data_channel.handle_read(message)?;
                if data_channel.is_handshake_complete()
                    && data_channel_internal.ready_state == RTCDataChannelState::Connecting
                {
                    data_channel_internal.ready_state = RTCDataChannelState::Open;
                    data_channel_internal.handshake_deadline = None;
                    // What it held is delivered below.
                    data_channel_internal.held_charge = 0;
                    opened = true;
                }
                opened
            } else if message.ppi != PayloadProtocolIdentifier::Dcep {
                // User data on a stream no channel has, as when the peer sends on a negotiated
                // channel before this side has created it. W3C `RTCDataChannelInit.negotiated`:
                // "Receiving a message on an SCTP stream with no associated data channel is
                // undefined behavior, and it may be silently dropped."
                debug!("drop a message on stream {stream_id}, which no data channel has");
                return Ok(());
            } else {
                let association_handle = message.association_handle;
                let mut data_channel_internal = RTCDataChannelInternal::accept(
                    association_handle,
                    message.stream_id,
                    message.ppi,
                    &message.payload,
                )?;

                if self.is_local_stream_id(stream_id) {
                    warn!(
                        "refusing data channel: the peer may not open stream {} (RFC 8832 section 6)",
                        stream_id
                    );
                    self.reset_stream(now, &mut data_channel_internal)?;
                    return Ok(());
                }

                self.data_channels.insert(data_channel_internal);
                true
            };

            // From here on the channel is addressed by handle, which is what the application
            // and every event it receives use.
            let channel_id = self
                .data_channels
                .handle_of_stream(&stream_id)
                .ok_or(Error::ErrDataChannelNotExisted)?;

            if opened {
                self.emit_data_channel_opened(now, transport, channel_id)?;
            }

            // Only deliver application messages once the channel is Open. Messages that
            // arrive while it is still Connecting stay buffered in the underlying
            // DataChannel's read queue; they drain once the channel opens, or are
            // discarded on close/timeout.
            let is_open = self
                .data_channels
                .get(&channel_id)
                .is_some_and(|dc| dc.ready_state == RTCDataChannelState::Open);

            let data_channel = self
                .data_channels
                .get_mut(&channel_id)
                .ok_or(Error::ErrDataChannelNotExisted)?
                .data_channel
                .as_mut()
                .ok_or(Error::ErrDataChannelNotExisted)?;

            if is_open {
                while let Some(data_channel_message) = data_channel.poll_read() {
                    let payload_len = data_channel_message.payload.len();
                    debug!("recv application message {:?}", msg.transport.peer_addr);

                    // Track received message stats. The entry exists from the open on.
                    if let Some(dc_stats) = self.stats.data_channels.get_mut(&channel_id) {
                        dc_stats.on_message_received(payload_len);
                    }

                    // https://datatracker.ietf.org/doc/html/rfc8831#section-6.6
                    // When receiving an SCTP user message with one of these [Empty]
                    // PPIDs, the receiver MUST ignore the SCTP user message and
                    // process it as an empty message.
                    let message_data = if matches!(
                        data_channel_message.ppi,
                        PayloadProtocolIdentifier::StringEmpty
                            | PayloadProtocolIdentifier::BinaryEmpty
                    ) {
                        Default::default()
                    } else {
                        data_channel_message.payload
                    };

                    self.ctx.read_outs.push_back(TaggedRTCMessageInternal {
                        now: msg.now,
                        transport: msg.transport,
                        message: RTCMessageInternal::Dtls(DTLSMessage::DataChannel(
                            ApplicationMessage {
                                data_channel_id: channel_id,
                                data_channel_event: DataChannelEvent::Message(
                                    RTCDataChannelMessage {
                                        is_string: matches!(
                                            data_channel_message.ppi,
                                            PayloadProtocolIdentifier::String
                                                | PayloadProtocolIdentifier::StringEmpty
                                        ),
                                        data: message_data,
                                    },
                                ),
                            },
                        )),
                    });
                }
            }

            while let Some(output) = data_channel.poll_write() {
                debug!("send data channel message from handle_read");
                self.ctx.write_outs.push_back(TaggedRTCMessageInternal {
                    now,
                    transport: TransportContext::default(),
                    message: RTCMessageInternal::Dtls(DTLSMessage::SctpWrite(output)),
                });
            }
        } else {
            // Bypass
            debug!("bypass DataChannel read {:?}", msg.transport.peer_addr);
            self.ctx.read_outs.push_back(msg);
        }
        Ok(())
    }

    fn poll_read(&mut self) -> Option<Self::Rout> {
        self.ctx.read_outs.pop_front()
    }

    fn handle_write(&mut self, msg: TaggedRTCMessageInternal) -> Result<()> {
        let now = msg.now;
        self.ctx.observe(now);

        if let RTCMessageInternal::Dtls(DTLSMessage::DataChannel(message)) = msg.message {
            debug!("send application message {:?}", msg.transport.peer_addr);

            if let DataChannelEvent::Message(RTCDataChannelMessage { is_string, data }) =
                message.data_channel_event
            {
                let data_len = data.len();
                let channel_id = message.data_channel_id;

                let data_channel = self
                    .data_channels
                    .get_mut(&channel_id)
                    .ok_or(Error::ErrDataChannelNotExisted)?
                    .data_channel
                    .as_mut()
                    .ok_or(Error::ErrDataChannelNotExisted)?;

                let data_channel_message =
                    ::datachannel::data_channel::DataChannel::get_data_channel_message(
                        is_string, data,
                    );
                data_channel.handle_write(data_channel_message)?;

                // Track sent message stats. A closed channel's entry may be gone, and stays gone.
                if let Some(dc_stats) = self.stats.data_channels.get_mut(&channel_id) {
                    dc_stats.on_message_sent(data_len);
                }

                while let Some(output) = data_channel.poll_write() {
                    debug!("send data channel message from handle_write");
                    self.ctx.write_outs.push_back(TaggedRTCMessageInternal {
                        now,
                        transport: TransportContext::default(),
                        message: RTCMessageInternal::Dtls(DTLSMessage::SctpWrite(output)),
                    });
                }
            } else {
                warn!(
                    "drop unsupported DATACHANNEL message to {}",
                    msg.transport.peer_addr
                );
            }
        } else {
            // Bypass
            debug!("bypass DataChannel write {:?}", msg.transport.peer_addr);
            self.ctx.write_outs.push_back(msg);
        }
        Ok(())
    }

    fn poll_write(&mut self) -> Option<Self::Wout> {
        for data_channel_internal in self.data_channels.values_mut() {
            if let Some(data_channel) = data_channel_internal.data_channel.as_mut() {
                while let Some(output) = data_channel.poll_write() {
                    debug!("send data channel message from poll_write");
                    self.ctx.write_outs.push_back(TaggedRTCMessageInternal {
                        now: self.ctx.now,
                        transport: TransportContext::default(),
                        message: RTCMessageInternal::Dtls(DTLSMessage::SctpWrite(output)),
                    });
                }
            }
        }

        self.ctx.write_outs.pop_front()
    }

    fn handle_event(&mut self, evt: TaggedRTCEventInternal) -> Result<()> {
        self.remove_closed_without_stream();
        let now = evt.now;
        match evt.event {
            RTCEventInternal::SCTPHandshakeComplete(association_handle) => {
                self.ctx.connected_association = Some(association_handle);
                // The W3C "RTCSctpTransport connected procedure": the association is up, so
                // the DTLS role is resolved and the negotiated stream count is known. This is
                // the first moment a stream id can be chosen correctly, and therefore the
                // moment it is chosen at all (RFC 8832 §6).
                let unassigned = self
                    .data_channels
                    .assign_stream_ids(self.dtls_role, self.max_channels)?;
                self.fail_channels_without_a_stream(now, unassigned);

                // Only channels not dialed yet: an in-band channel stays Connecting after
                // dialing, so the ready_state alone does not exclude it from a second
                // SCTPHandshakeComplete.
                let mut to_open = Vec::new();
                let mut closed_before = Vec::new();
                for dc in self.data_channels.values() {
                    if dc.data_channel.is_some() {
                        continue;
                    }
                    match dc.ready_state {
                        RTCDataChannelState::Connecting => to_open.push(dc.id),
                        RTCDataChannelState::Closing => closed_before.push(dc.id),
                        _ => {}
                    }
                }
                to_open.sort_unstable_by_key(|id| id.0);
                closed_before.sort_unstable_by_key(|id| id.0);
                for id in to_open {
                    self.open_on(now, id, association_handle)?;
                }
                for id in closed_before {
                    // A negotiated channel closed before the association came up: the peer
                    // opens its side of the stream by itself, so the stream is reset now,
                    // and the close completes when the peer answers. It never opened here.
                    let dc = self
                        .data_channels
                        .get_mut(&id)
                        .ok_or(Error::ErrDataChannelNotExisted)?;
                    dc.dial(association_handle)?;
                    dc.close()?;
                    self.queue_writes_of(now, id)?;
                }
            }

            RTCEventInternal::SCTPStreamClosed(association_handle, stream_id) => {
                if let Some(dc) = self.data_channels.remove_by_stream(&stream_id) {
                    // The peer can reset a stream before this side has handed on the opening
                    // of its channel, as for a negotiated channel it closes as it opens. What
                    // is queued for the stream would open it again, with no channel behind it.
                    let queued = self.ctx.write_outs.len();
                    self.ctx.write_outs.retain(|out| {
                        !matches!(
                            &out.message,
                            RTCMessageInternal::Dtls(DTLSMessage::SctpWrite(output))
                                if output.stream() == (association_handle, stream_id)
                        )
                    });
                    let dropped = queued - self.ctx.write_outs.len();
                    if dropped > 0 {
                        debug!(
                            "dropped {dropped} writes queued for stream {stream_id}, which closed"
                        );
                    }
                    self.announce_closed(now, dc);
                }
            }

            // The association is gone, so a channel created from now on waits for the next
            // one to come up. Its streams were closed already, each by its own
            // `SCTPStreamClosed`.
            RTCEventInternal::SCTPAssociationClosed(association_handle) => {
                if self.ctx.connected_association == Some(association_handle) {
                    self.ctx.connected_association = None;
                }
            }

            // The DTLS transport has ended, and with it the SCTP transport every channel runs
            // over: every channel is closed now (rtc#255). If that was an error, `OnError` comes
            // first (W3C webrtc-pc, "announcing a data channel as closed").
            event @ (RTCEventInternal::DTLSClosed | RTCEventInternal::DTLSFailed) => {
                self.ctx.connected_association = None;
                for dc in self.data_channels.drain() {
                    if matches!(event, RTCEventInternal::DTLSFailed) && !dc.close_emitted {
                        self.emit_error(
                            now,
                            dc.id,
                            RTCErrorDetailType::SctpFailure,
                            "the DTLS transport has failed",
                        );
                    }
                    self.announce_closed(now, dc);
                }
                self.ctx
                    .event_outs
                    .push_back(TaggedRTCEventInternal { now, event });
            }

            RTCEventInternal::SCTPBufferReleased(_association_handle, stream_id, n_bytes) => {
                // Pure accounting: SCTP released (acked or abandoned) `n_bytes` of
                // this channel's outgoing buffer. Decrement the synchronous send
                // back-pressure counter; do NOT forward the event further.
                if let Some(dc) = self.data_channels.get_by_stream_mut(&stream_id) {
                    dc.outstanding_bytes = dc.outstanding_bytes.saturating_sub(n_bytes);
                }
            }
            // The SCTP layer knows only stream ids; the application-facing events name the
            // channel by handle, like every other event it receives. This is the layer that
            // owns the mapping, so the translation happens here.
            RTCEventInternal::SCTPBufferedAmountLow(_association_handle, stream_id) => {
                if let Some(channel_id) = self.data_channels.handle_of_stream(&stream_id) {
                    self.ctx.event_outs.push_back(TaggedRTCEventInternal {
                        now,
                        event: RTCEventInternal::RTCPeerConnectionEvent(
                            RTCPeerConnectionEvent::OnDataChannel(
                                RTCDataChannelEvent::OnBufferedAmountLow(channel_id),
                            ),
                        ),
                    });
                }
            }

            RTCEventInternal::SCTPBufferedAmountHigh(_association_handle, stream_id) => {
                if let Some(channel_id) = self.data_channels.handle_of_stream(&stream_id) {
                    self.ctx.event_outs.push_back(TaggedRTCEventInternal {
                        now,
                        event: RTCEventInternal::RTCPeerConnectionEvent(
                            RTCPeerConnectionEvent::OnDataChannel(
                                RTCDataChannelEvent::OnBufferedAmountHigh(channel_id),
                            ),
                        ),
                    });
                }
            }

            // Events propagate rather than being re-stamped: the forwarded event keeps the
            // instant at which its condition was observed, not the instant this hop ran.
            event => {
                self.ctx
                    .event_outs
                    .push_back(TaggedRTCEventInternal { now, event });
            }
        }
        Ok(())
    }

    fn poll_event(&mut self) -> Option<Self::Eout> {
        self.remove_closed_without_stream();
        self.ctx.event_outs.pop_front()
    }

    fn handle_timeout(&mut self, now: Instant) -> Result<()> {
        self.remove_closed_without_stream();
        self.ctx.observe(now);

        // Close in-band channels whose DCEP handshake did not complete in time.
        let mut timed_out = Vec::new();
        for dc in self.data_channels.values() {
            if let Some(deadline) = dc.handshake_deadline
                && dc.ready_state == RTCDataChannelState::Connecting
                && deadline <= now
            {
                timed_out.push(dc.id);
            }
        }

        for id in timed_out {
            if let Some(dc) = self.data_channels.get_mut(&id) {
                dc.handshake_deadline = None;
                dc.ready_state = RTCDataChannelState::Closed;
                if let Some(data_channel) = dc.data_channel.as_mut() {
                    data_channel.close(())?;
                    // Never delivered now: drop what the channel held.
                    while data_channel.poll_read().is_some() {}
                }
                dc.held_charge = 0;

                // Never open, so not counted in `dataChannelsClosed` (W3C webrtc-stats).
                self.stats
                    .on_data_channel_closed(id, &dc.label, &dc.protocol);

                dc.close_emitted = true;
                self.ctx.event_outs.push_back(TaggedRTCEventInternal {
                    now,
                    event: RTCEventInternal::RTCPeerConnectionEvent(
                        RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnClose(id)),
                    ),
                });
            }
        }

        Ok(())
    }

    fn poll_timeout(&mut self) -> Option<Instant> {
        self.data_channels
            .values()
            .filter_map(|dc| {
                if dc.ready_state == RTCDataChannelState::Connecting {
                    dc.handshake_deadline
                } else {
                    None
                }
            })
            .min()
    }

    fn close(&mut self, _now: Instant) -> Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    //! Timing contract for the DCEP handshake-complete signal.
    //!
    //! These drive `DataChannelHandler` directly and pin
    //! *when* the open event fires and `ready_state` flips, which the integration
    //! tests cannot see: they only require the open event to fire *eventually*, so
    //! they pass whether the channel is promoted at dial time or on the ACK.

    use super::*;
    use crate::data_channel::parameters::DataChannelParameters;
    use crate::statistics::accumulator::RTCStatsAccumulator;
    use bytes::BytesMut;
    use datachannel::data_channel::{DataChannelMessage, DataChannelOutput};
    use datachannel::message::Message;
    use datachannel::message::message_channel_ack::DataChannelAck;
    use sansio::Protocol;
    use sctp::StreamId;
    use shared::marshal::Marshal;

    /// An in-band channel that already has its stream id, i.e. one past the point where
    /// `assign_stream_ids` would have run. These tests are about DCEP open/ack timing, not
    /// about stream-id assignment.
    fn in_band_channel(stream_id: StreamId) -> RTCDataChannelInternal {
        let mut dc = RTCDataChannelInternal::new(DataChannelParameters {
            label: "timing-test".to_string(),
            protocol: String::new(),
            ordered: true,
            max_packet_life_time: None,
            max_retransmits: None,
            negotiated: None,
        });
        dc.stream_id = Some(stream_id);
        dc
    }

    fn negotiated_channel(stream_id: StreamId) -> RTCDataChannelInternal {
        RTCDataChannelInternal::new(DataChannelParameters {
            label: "timing-test".to_string(),
            protocol: String::new(),
            ordered: true,
            max_packet_life_time: None,
            max_retransmits: None,
            negotiated: Some(stream_id),
        })
    }

    /// A registry seeded with `channels`, returning it alongside their handles in the order
    /// given.
    fn registry(
        channels: Vec<RTCDataChannelInternal>,
    ) -> (DataChannelRegistry, Vec<RTCDataChannelId>) {
        let mut reg = DataChannelRegistry::new();
        let handles = channels.into_iter().map(|dc| reg.insert(dc)).collect();
        (reg, handles)
    }

    fn ack(association_handle: usize, stream_id: u16) -> DataChannelMessage {
        let ack = Message::DataChannelAck(DataChannelAck::default())
            .marshal()
            .unwrap();
        DataChannelMessage::default()
            .with_association_handle(association_handle)
            .with_stream_id(stream_id)
            .with_ppi(PayloadProtocolIdentifier::Dcep)
            .with_payload(BytesMut::from(&ack[..]))
            .with_negotiated(false)
    }

    fn data_message(association_handle: usize, stream_id: u16, data: &[u8]) -> DataChannelMessage {
        DataChannelMessage::default()
            .with_association_handle(association_handle)
            .with_stream_id(stream_id)
            .with_ppi(PayloadProtocolIdentifier::String)
            .with_payload(BytesMut::from(data))
            .with_negotiated(false)
    }

    fn message_events(ctx: &DataChannelHandlerContext) -> Vec<DataChannelEvent> {
        ctx.read_outs
            .iter()
            .filter_map(|m| match &m.message {
                RTCMessageInternal::Dtls(DTLSMessage::DataChannel(app)) => {
                    Some(app.data_channel_event.clone())
                }
                _ => None,
            })
            .collect()
    }

    /// An in-band channel is dialed at `SCTPHandshakeComplete` but stays
    /// `Connecting` with no open event; the open event fires exactly once, and
    /// `ready_state` flips to `Open`, only when the peer's `DATA_CHANNEL_ACK`
    /// is processed.
    #[test]
    fn in_band_channel_fires_open_only_when_ack_is_processed() {
        let now = Instant::now();
        let mut ctx = DataChannelHandlerContext::new(now);
        let (mut data_channels, handles) = registry(vec![in_band_channel(1)]);
        let handle = handles[0];
        let mut stats = RTCStatsAccumulator::new();

        {
            let mut handler = DataChannelHandler::new(
                &mut ctx,
                &mut data_channels,
                &mut stats,
                None,
                RTCDtlsRole::Server,
                None,
            );
            handler
                .handle_event(TaggedRTCEventInternal {
                    now,
                    event: RTCEventInternal::SCTPHandshakeComplete(0),
                })
                .unwrap();
        }

        let dc = data_channels.get(&handle).unwrap();
        assert!(
            dc.data_channel.is_some(),
            "SCTPHandshakeComplete must dial the in-band channel"
        );
        assert_eq!(
            dc.ready_state,
            RTCDataChannelState::Connecting,
            "an in-band channel must stay Connecting after the SCTP handshake"
        );
        assert!(
            ctx.read_outs.iter().all(|m| !matches!(
                &m.message,
                RTCMessageInternal::Dtls(DTLSMessage::DataChannel(app))
                    if matches!(app.data_channel_event, DataChannelEvent::Open)
            )),
            "no open event may fire at SCTPHandshakeComplete time"
        );

        {
            let mut handler = DataChannelHandler::new(
                &mut ctx,
                &mut data_channels,
                &mut stats,
                None,
                RTCDtlsRole::Server,
                None,
            );
            handler
                .handle_read(TaggedRTCMessageInternal {
                    now,
                    transport: TransportContext::default(),
                    message: RTCMessageInternal::Dtls(DTLSMessage::SctpRead(ack(0, 1))),
                })
                .unwrap();
        }

        assert_eq!(
            data_channels.get(&handle).unwrap().ready_state,
            RTCDataChannelState::Open,
            "ready_state flips to Open exactly when the ACK is processed"
        );

        let open_events: Vec<RTCDataChannelId> = ctx
            .read_outs
            .iter()
            .filter_map(|m| match &m.message {
                RTCMessageInternal::Dtls(DTLSMessage::DataChannel(app))
                    if matches!(app.data_channel_event, DataChannelEvent::Open) =>
                {
                    Some(app.data_channel_id)
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            open_events,
            vec![handle],
            "exactly one open event, fired on the ACK"
        );
        assert_eq!(
            stats.peer_connection.data_channels_opened, 1,
            "open stats recorded exactly once"
        );
    }

    /// A negotiated (out-of-band) channel has no DCEP handshake: it dials open
    /// immediately and fires the open event at `SCTPHandshakeComplete`.
    #[test]
    fn negotiated_channel_fires_open_at_handshake_complete() {
        let now = Instant::now();
        let mut ctx = DataChannelHandlerContext::new(now);
        let (mut data_channels, handles) = registry(vec![negotiated_channel(1)]);
        let handle = handles[0];
        let mut stats = RTCStatsAccumulator::new();

        let mut handler = DataChannelHandler::new(
            &mut ctx,
            &mut data_channels,
            &mut stats,
            None,
            RTCDtlsRole::Server,
            None,
        );
        handler
            .handle_event(TaggedRTCEventInternal {
                now,
                event: RTCEventInternal::SCTPHandshakeComplete(0),
            })
            .unwrap();

        let dc = data_channels.get(&handle).unwrap();
        assert_eq!(
            dc.ready_state,
            RTCDataChannelState::Open,
            "a negotiated channel is open immediately at SCTPHandshakeComplete"
        );
        assert!(
            dc.handshake_deadline.is_none(),
            "a negotiated channel has no DCEP handshake deadline"
        );

        let open_events: Vec<RTCDataChannelId> = ctx
            .read_outs
            .iter()
            .filter_map(|m| match &m.message {
                RTCMessageInternal::Dtls(DTLSMessage::DataChannel(app))
                    if matches!(app.data_channel_event, DataChannelEvent::Open) =>
                {
                    Some(app.data_channel_id)
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            open_events,
            vec![handle],
            "exactly one open event at SCTPHandshakeComplete for a negotiated channel"
        );
        assert_eq!(
            stats.peer_connection.data_channels_opened, 1,
            "open stats recorded for the negotiated channel"
        );
    }

    /// The peer can reset a negotiated channel's stream before its opening is handed on: the
    /// close arrives in the same sweep as `SCTPHandshakeComplete`. Nothing queued for the channel
    /// may follow the close, neither the write that opens its stream nor its open event.
    #[test]
    fn a_channel_closed_before_its_opening_is_handed_on_leaves_nothing_queued() {
        let now = Instant::now();
        let mut ctx = DataChannelHandlerContext::new(now);
        let (mut data_channels, handles) =
            registry(vec![negotiated_channel(1), negotiated_channel(3)]);
        let mut stats = RTCStatsAccumulator::new();

        let mut handler = DataChannelHandler::new(
            &mut ctx,
            &mut data_channels,
            &mut stats,
            None,
            RTCDtlsRole::Server,
            None,
        );
        for event in [
            RTCEventInternal::SCTPHandshakeComplete(0),
            RTCEventInternal::SCTPStreamClosed(0, 1),
        ] {
            handler
                .handle_event(TaggedRTCEventInternal { now, event })
                .unwrap();
        }

        let writes: Vec<StreamId> = ctx
            .write_outs
            .iter()
            .filter_map(|m| match &m.message {
                RTCMessageInternal::Dtls(DTLSMessage::SctpWrite(output)) => Some(output.stream().1),
                _ => None,
            })
            .collect();
        assert!(
            !writes.contains(&1) && writes.contains(&3),
            "only the open channel's stream is written to: {writes:?}"
        );
        let opens: Vec<RTCDataChannelId> = ctx
            .read_outs
            .iter()
            .filter_map(|m| match &m.message {
                RTCMessageInternal::Dtls(DTLSMessage::DataChannel(app))
                    if matches!(app.data_channel_event, DataChannelEvent::Open) =>
                {
                    Some(app.data_channel_id)
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            vec![handles[1]],
            opens,
            "no open event for the closed channel"
        );
        let closes: Vec<RTCDataChannelId> = ctx
            .event_outs
            .iter()
            .filter_map(|e| match &e.event {
                RTCEventInternal::RTCPeerConnectionEvent(
                    RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnClose(id)),
                ) => Some(*id),
                _ => None,
            })
            .collect();
        assert_eq!(vec![handles[0]], closes);
        assert!(data_channels.get(&handles[0]).is_none());
    }

    /// The peer can close the whole connection in the sweep that opens its negotiated channels.
    /// They close then without an open event, which would follow the close.
    #[test]
    fn channels_closed_with_the_transport_before_their_opening_is_handed_on_never_open() {
        let now = Instant::now();
        let mut ctx = DataChannelHandlerContext::new(now);
        let (mut data_channels, handles) =
            registry(vec![negotiated_channel(1), negotiated_channel(3)]);
        let mut stats = RTCStatsAccumulator::new();

        let mut handler = DataChannelHandler::new(
            &mut ctx,
            &mut data_channels,
            &mut stats,
            None,
            RTCDtlsRole::Server,
            None,
        );
        for event in [
            RTCEventInternal::SCTPHandshakeComplete(0),
            RTCEventInternal::DTLSClosed,
        ] {
            handler
                .handle_event(TaggedRTCEventInternal { now, event })
                .unwrap();
        }

        assert!(
            !ctx.read_outs.iter().any(|m| matches!(
                &m.message,
                RTCMessageInternal::Dtls(DTLSMessage::DataChannel(app))
                    if matches!(app.data_channel_event, DataChannelEvent::Open)
            )),
            "no open event may follow the close"
        );
        let mut closes: Vec<RTCDataChannelId> = ctx
            .event_outs
            .iter()
            .filter_map(|e| match &e.event {
                RTCEventInternal::RTCPeerConnectionEvent(
                    RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnClose(id)),
                ) => Some(*id),
                _ => None,
            })
            .collect();
        closes.sort_unstable_by_key(|id| id.0);
        assert_eq!(handles, closes);
    }

    /// A channel closed before it has a stream. The peer has not heard of an in-band one, which
    /// closes at once. A negotiated one stays closing: once the association is up its stream is
    /// reset, without it opening here, and it closes when the peer answers.
    #[test]
    fn a_channel_closed_before_it_has_a_stream_closes() {
        let now = Instant::now();
        let mut ctx = DataChannelHandlerContext::new(now);
        let mut in_band = in_band_channel(2);
        in_band.stream_id = None;
        let (mut data_channels, handles) = registry(vec![in_band, negotiated_channel(1)]);
        let mut stats = RTCStatsAccumulator::new();
        let closes = |ctx: &DataChannelHandlerContext| -> Vec<RTCDataChannelId> {
            ctx.event_outs
                .iter()
                .filter_map(|e| match &e.event {
                    RTCEventInternal::RTCPeerConnectionEvent(
                        RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnClose(id)),
                    ) => Some(*id),
                    _ => None,
                })
                .collect()
        };

        {
            let mut handler = DataChannelHandler::new(
                &mut ctx,
                &mut data_channels,
                &mut stats,
                None,
                RTCDtlsRole::Server,
                None,
            );
            handler.close_without_stream(handles[0]).unwrap();
            handler.close_without_stream(handles[1]).unwrap();
        }
        assert_eq!(
            vec![handles[0]],
            closes(&ctx),
            "the in-band channel closes at once"
        );
        assert_eq!(
            Some(RTCDataChannelState::Closed),
            data_channels.get(&handles[0]).map(|dc| dc.ready_state),
            "it stays registered for the handle it was closed through"
        );
        assert_eq!(
            Some(RTCDataChannelState::Closing),
            data_channels.get(&handles[1]).map(|dc| dc.ready_state)
        );
        ctx.event_outs.clear();

        {
            let mut handler = DataChannelHandler::new(
                &mut ctx,
                &mut data_channels,
                &mut stats,
                None,
                RTCDtlsRole::Server,
                None,
            );
            handler
                .handle_event(TaggedRTCEventInternal {
                    now,
                    event: RTCEventInternal::SCTPHandshakeComplete(0),
                })
                .unwrap();
        }
        assert!(
            data_channels.get(&handles[0]).is_none(),
            "the in-band channel is removed on the next inbound call"
        );
        let written: Vec<&DataChannelOutput> = ctx
            .write_outs
            .iter()
            .filter_map(|m| match &m.message {
                RTCMessageInternal::Dtls(DTLSMessage::SctpWrite(output))
                    if output.stream().1 == 1 =>
                {
                    Some(output)
                }
                _ => None,
            })
            .collect();
        assert!(
            matches!(
                (written.first(), written.last()),
                (
                    Some(DataChannelOutput::Message(open)),
                    Some(DataChannelOutput::Close { .. })
                ) if open.payload.first() == Some(&0x03) // DATA_CHANNEL_OPEN
            ),
            "the negotiated channel's stream is opened, then reset: {written:?}"
        );
        assert!(
            !ctx.read_outs.iter().any(|m| matches!(
                &m.message,
                RTCMessageInternal::Dtls(DTLSMessage::DataChannel(app))
                    if matches!(app.data_channel_event, DataChannelEvent::Open)
            )),
            "it does not open"
        );
        assert!(closes(&ctx).is_empty(), "it closes when the peer answers");

        {
            let mut handler = DataChannelHandler::new(
                &mut ctx,
                &mut data_channels,
                &mut stats,
                None,
                RTCDtlsRole::Server,
                None,
            );
            handler
                .handle_event(TaggedRTCEventInternal {
                    now,
                    event: RTCEventInternal::SCTPStreamClosed(0, 1),
                })
                .unwrap();
        }
        assert_eq!(vec![handles[1]], closes(&ctx));
        assert!(data_channels.get(&handles[1]).is_none());
    }

    /// W3C §6.1.1.3: with four streams negotiated, the DTLS server has ids 1 and 3. A third
    /// in-band channel, and a negotiated one pinned to id 5, close due to a failure; the
    /// others still open, and the connected procedure is not cut short.
    #[test]
    fn channels_without_a_stream_close_and_the_others_open() {
        let now = Instant::now();
        let mut ctx = DataChannelHandlerContext::new(now);
        let pending = || {
            let mut dc = in_band_channel(0);
            dc.stream_id = None;
            dc
        };
        let (mut data_channels, handles) =
            registry(vec![pending(), pending(), pending(), negotiated_channel(5)]);
        let mut stats = RTCStatsAccumulator::new();

        let mut handler = DataChannelHandler::new(
            &mut ctx,
            &mut data_channels,
            &mut stats,
            None,
            RTCDtlsRole::Server,
            Some(4),
        );
        handler
            .handle_event(TaggedRTCEventInternal {
                now,
                event: RTCEventInternal::SCTPHandshakeComplete(0),
            })
            .unwrap();

        for (handle, stream_id) in [(handles[0], 1), (handles[1], 3)] {
            let dc = data_channels.get(&handle).expect("opened");
            assert_eq!(dc.stream_id, Some(stream_id));
            assert!(dc.data_channel.is_some(), "dialed");
        }
        let failed = [handles[2], handles[3]];
        for handle in failed {
            assert!(!data_channels.contains(&handle), "removed");
        }
        let events: Vec<_> = ctx
            .event_outs
            .iter()
            .filter_map(|e| match &e.event {
                RTCEventInternal::RTCPeerConnectionEvent(
                    RTCPeerConnectionEvent::OnDataChannel(event),
                ) => Some(event.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(events.len(), 4, "{events:?}");
        for (handle, events) in failed.into_iter().zip(events.chunks(2)) {
            let [
                RTCDataChannelEvent::OnError(event),
                RTCDataChannelEvent::OnClose(closed),
            ] = events
            else {
                panic!("{handle:?} had {events:?}");
            };
            assert_eq!((event.channel_id, *closed), (handle, handle));
            assert_eq!(
                event.error.to_string(),
                "data-channel-failure: no stream id below the 4 streams negotiated"
            );
        }
    }

    /// The handler forgets its connected association once SCTP removes it, and only that one:
    /// a channel created later waits for the next association instead of being dialed on a
    /// handle that names nothing, or a later association that reused it.
    #[test]
    fn the_connected_association_is_forgotten_when_sctp_removes_it() {
        let now = Instant::now();
        let mut ctx = DataChannelHandlerContext::new(now);
        let (mut data_channels, _) = registry(vec![]);
        let mut stats = RTCStatsAccumulator::new();

        let mut handler = DataChannelHandler::new(
            &mut ctx,
            &mut data_channels,
            &mut stats,
            None,
            RTCDtlsRole::Server,
            None,
        );
        for (event, expected) in [
            (RTCEventInternal::SCTPHandshakeComplete(3), Some(3)),
            (RTCEventInternal::SCTPAssociationClosed(5), Some(3)),
            (RTCEventInternal::SCTPAssociationClosed(3), None),
        ] {
            handler
                .handle_event(TaggedRTCEventInternal { now, event })
                .unwrap();
            assert_eq!(handler.ctx.connected_association, expected);
        }
    }

    /// A channel created once the association is up is opened as the connected procedure opens
    /// the channels created before: a negotiated one is announced open at once, and an in-band
    /// one waits for its DATA_CHANNEL_ACK with a deadline, set from the newest instant the peer
    /// connection has been given.
    #[test]
    fn a_channel_created_once_connected_opens_as_by_the_connected_procedure() {
        let seen = Instant::now();
        // The peer connection has been given a later instant than this handler has seen.
        let now = seen + Duration::from_secs(3);
        let timeout = Duration::from_secs(30);
        let mut ctx = DataChannelHandlerContext::new(seen);
        let (mut data_channels, handles) =
            registry(vec![in_band_channel(2), negotiated_channel(3)]);
        let mut stats = RTCStatsAccumulator::new();
        {
            let mut handler = DataChannelHandler::new(
                &mut ctx,
                &mut data_channels,
                &mut stats,
                Some(timeout),
                RTCDtlsRole::Server,
                None,
            );
            for handle in &handles {
                handler.open_on_connected(now, *handle, 0).unwrap();
            }
        }

        let in_band = data_channels.get(&handles[0]).unwrap();
        assert_eq!(RTCDataChannelState::Connecting, in_band.ready_state);
        assert_eq!(Some(now + timeout), in_band.handshake_deadline);
        assert_eq!(
            Some(RTCDataChannelState::Open),
            data_channels.get(&handles[1]).map(|dc| dc.ready_state)
        );
        let opens: Vec<RTCDataChannelId> = ctx
            .read_outs
            .iter()
            .filter_map(|m| match &m.message {
                RTCMessageInternal::Dtls(DTLSMessage::DataChannel(app))
                    if matches!(app.data_channel_event, DataChannelEvent::Open) =>
                {
                    Some(app.data_channel_id)
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            vec![handles[1]],
            opens,
            "only the negotiated channel opens at once"
        );
        let written: Vec<StreamId> = ctx
            .write_outs
            .iter()
            .filter_map(|m| match &m.message {
                RTCMessageInternal::Dtls(DTLSMessage::SctpWrite(output)) => Some(output.stream().1),
                _ => None,
            })
            .collect();
        assert!(
            written.contains(&2) && written.contains(&3),
            "both are opened on the association: {written:?}"
        );
    }

    /// `emit_data_channel_opened` returns an error when the channel does not exist.
    #[test]
    fn emit_data_channel_opened_missing_channel_returns_error() {
        let now = Instant::now();
        let mut ctx = DataChannelHandlerContext::new(now);
        let mut data_channels = DataChannelRegistry::new();
        let mut stats = RTCStatsAccumulator::new();

        let mut handler = DataChannelHandler::new(
            &mut ctx,
            &mut data_channels,
            &mut stats,
            None,
            RTCDtlsRole::Server,
            None,
        );
        let err = handler
            .emit_data_channel_opened(now, TransportContext::default(), RTCDataChannelId(99))
            .unwrap_err();
        assert_eq!(err, Error::ErrDataChannelNotExisted);
    }

    /// A second `SCTPHandshakeComplete` must not re-dial an already-dialed
    /// in-band channel: it stays Connecting after dialing, so the
    /// `data_channel.is_none()` guard is what excludes it.
    #[test]
    fn sctp_handshake_complete_does_not_redial() {
        let now = Instant::now();
        let mut ctx = DataChannelHandlerContext::new(now);
        let (mut data_channels, handles) = registry(vec![in_band_channel(1)]);
        let _handle = handles[0];
        let mut stats = RTCStatsAccumulator::new();

        // Fire SCTPHandshakeComplete once; this dials the channel and queues its OPEN.
        {
            let mut handler = DataChannelHandler::new(
                &mut ctx,
                &mut data_channels,
                &mut stats,
                None,
                RTCDtlsRole::Server,
                None,
            );
            handler
                .handle_event(TaggedRTCEventInternal {
                    now,
                    event: RTCEventInternal::SCTPHandshakeComplete(0),
                })
                .unwrap();
        }
        let first_writes = ctx.write_outs.len();
        assert!(
            first_writes >= 1,
            "dialing must queue the DATA_CHANNEL_OPEN"
        );
        ctx.write_outs.clear();

        // Fire it again: no new dial, so nothing new is queued.
        {
            let mut handler = DataChannelHandler::new(
                &mut ctx,
                &mut data_channels,
                &mut stats,
                None,
                RTCDtlsRole::Server,
                None,
            );
            handler
                .handle_event(TaggedRTCEventInternal {
                    now,
                    event: RTCEventInternal::SCTPHandshakeComplete(0),
                })
                .unwrap();
        }
        assert_eq!(
            ctx.write_outs.len(),
            0,
            "a second SCTPHandshakeComplete must not re-dial the channel"
        );
    }

    /// A straggler `DATA_CHANNEL_ACK` on a channel that has already been closed
    /// must be ignored: it must not flip state or emit an open event.
    #[test]
    fn ack_on_closed_channel_is_ignored() {
        let now = Instant::now();
        let mut ctx = DataChannelHandlerContext::new(now);
        let mut dc = in_band_channel(1);
        dc.ready_state = RTCDataChannelState::Closed;
        let (mut data_channels, handles) = registry(vec![dc]);
        let handle = handles[0];
        let mut stats = RTCStatsAccumulator::new();

        let mut handler = DataChannelHandler::new(
            &mut ctx,
            &mut data_channels,
            &mut stats,
            None,
            RTCDtlsRole::Server,
            None,
        );
        handler
            .handle_read(TaggedRTCMessageInternal {
                now,
                transport: TransportContext::default(),
                message: RTCMessageInternal::Dtls(DTLSMessage::SctpRead(ack(0, 1))),
            })
            .unwrap();

        assert_eq!(
            data_channels.get(&handle).unwrap().ready_state,
            RTCDataChannelState::Closed,
            "a closed channel must ignore a late ACK"
        );
        assert!(
            !message_events(&ctx)
                .iter()
                .any(|e| matches!(e, DataChannelEvent::Open)),
            "no open event may fire for a closed channel"
        );
    }

    /// An in-band channel whose ACK never arrives must time out: it transitions
    /// to Closed, fires OnClose and is counted exactly once (closed without opened).
    #[test]
    fn in_band_channel_times_out_without_ack() {
        let now = Instant::now();
        let timeout = Duration::from_millis(100);
        let mut ctx = DataChannelHandlerContext::new(now);
        let (mut data_channels, handles) = registry(vec![in_band_channel(1)]);
        let handle = handles[0];
        let mut stats = RTCStatsAccumulator::new();

        // Dial the in-band channel and arm a deadline.
        {
            let mut handler = DataChannelHandler::new(
                &mut ctx,
                &mut data_channels,
                &mut stats,
                Some(timeout),
                RTCDtlsRole::Server,
                None,
            );
            handler
                .handle_event(TaggedRTCEventInternal {
                    now,
                    event: RTCEventInternal::SCTPHandshakeComplete(0),
                })
                .unwrap();
        }

        // A deadline must be reported.
        {
            let mut handler = DataChannelHandler::new(
                &mut ctx,
                &mut data_channels,
                &mut stats,
                Some(timeout),
                RTCDtlsRole::Server,
                None,
            );
            let deadline = handler
                .poll_timeout()
                .expect("a dialed in-band channel must have a deadline");
            assert!(deadline <= now + timeout);
        }

        // Advance past the deadline and let handle_timeout fire.
        let later = now + timeout + Duration::from_secs(1);
        {
            let mut handler = DataChannelHandler::new(
                &mut ctx,
                &mut data_channels,
                &mut stats,
                Some(timeout),
                RTCDtlsRole::Server,
                None,
            );
            handler.handle_timeout(later).unwrap();
        }

        let dc = data_channels.get(&handle).unwrap();
        assert_eq!(
            dc.ready_state,
            RTCDataChannelState::Closed,
            "a timed-out channel must be Closed"
        );
        assert!(
            dc.handshake_deadline.is_none(),
            "timeout must clear the deadline"
        );
        assert!(
            !message_events(&ctx)
                .iter()
                .any(|e| matches!(e, DataChannelEvent::Open)),
            "no open event for a timed-out channel"
        );

        let closes = ctx
            .event_outs
            .iter()
            .filter(|e| {
                matches!(
                    &e.event,
                    RTCEventInternal::RTCPeerConnectionEvent(
                        RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnClose(id))
                    ) if *id == handle
                )
            })
            .count();
        assert_eq!(closes, 1, "exactly one OnClose for the timed-out channel");

        // webrtc-stats counts only channels that were open in `dataChannelsClosed`.
        assert_eq!(stats.peer_connection.data_channels_opened, 0);
        assert_eq!(stats.peer_connection.data_channels_closed, 0);

        // No further deadlines remain.
        {
            let mut handler = DataChannelHandler::new(
                &mut ctx,
                &mut data_channels,
                &mut stats,
                Some(timeout),
                RTCDtlsRole::Server,
                None,
            );
            assert!(
                handler.poll_timeout().is_none(),
                "no deadline after the timeout fired"
            );
        }
    }

    /// A user message arriving before the ACK is buffered and delivered only
    /// after the channel opens, with the open event first.
    #[test]
    fn pre_open_data_is_buffered_until_open() {
        let now = Instant::now();
        let mut ctx = DataChannelHandlerContext::new(now);
        let (mut data_channels, handles) = registry(vec![in_band_channel(1)]);
        let _handle = handles[0];
        let mut stats = RTCStatsAccumulator::new();

        // Dial first.
        {
            let mut handler = DataChannelHandler::new(
                &mut ctx,
                &mut data_channels,
                &mut stats,
                None,
                RTCDtlsRole::Server,
                None,
            );
            handler
                .handle_event(TaggedRTCEventInternal {
                    now,
                    event: RTCEventInternal::SCTPHandshakeComplete(0),
                })
                .unwrap();
        }

        // A user data message arrives while the channel is still Connecting.
        {
            let mut handler = DataChannelHandler::new(
                &mut ctx,
                &mut data_channels,
                &mut stats,
                None,
                RTCDtlsRole::Server,
                None,
            );
            handler
                .handle_read(TaggedRTCMessageInternal {
                    now,
                    transport: TransportContext::default(),
                    message: RTCMessageInternal::Dtls(DTLSMessage::SctpRead(data_message(
                        0, 1, b"hello",
                    ))),
                })
                .unwrap();
        }

        // No message event yet.
        assert!(
            !message_events(&ctx)
                .iter()
                .any(|e| matches!(e, DataChannelEvent::Message(_))),
            "no message may be delivered before the channel is open"
        );

        // The ACK arrives: the channel opens and the buffered message is delivered,
        // with the open event first.
        {
            let mut handler = DataChannelHandler::new(
                &mut ctx,
                &mut data_channels,
                &mut stats,
                None,
                RTCDtlsRole::Server,
                None,
            );
            handler
                .handle_read(TaggedRTCMessageInternal {
                    now,
                    transport: TransportContext::default(),
                    message: RTCMessageInternal::Dtls(DTLSMessage::SctpRead(ack(0, 1))),
                })
                .unwrap();
        }

        let events = message_events(&ctx);
        assert!(
            matches!(events.first(), Some(DataChannelEvent::Open)),
            "open event must fire first"
        );
        assert!(
            matches!(events.get(1), Some(DataChannelEvent::Message(_))),
            "the buffered message must be delivered after the open event"
        );
    }

    /// A user message buffered before the ACK is discarded if the channel times
    /// out: it must never be delivered to the application.
    #[test]
    fn pre_open_data_is_dropped_on_timeout() {
        let now = Instant::now();
        let timeout = Duration::from_millis(100);
        let mut ctx = DataChannelHandlerContext::new(now);
        let (mut data_channels, handles) = registry(vec![in_band_channel(1)]);
        let _handle = handles[0];
        let mut stats = RTCStatsAccumulator::new();

        {
            let mut handler = DataChannelHandler::new(
                &mut ctx,
                &mut data_channels,
                &mut stats,
                Some(timeout),
                RTCDtlsRole::Server,
                None,
            );
            handler
                .handle_event(TaggedRTCEventInternal {
                    now,
                    event: RTCEventInternal::SCTPHandshakeComplete(0),
                })
                .unwrap();
        }

        // Buffer a user message while Connecting.
        {
            let mut handler = DataChannelHandler::new(
                &mut ctx,
                &mut data_channels,
                &mut stats,
                Some(timeout),
                RTCDtlsRole::Server,
                None,
            );
            handler
                .handle_read(TaggedRTCMessageInternal {
                    now,
                    transport: TransportContext::default(),
                    message: RTCMessageInternal::Dtls(DTLSMessage::SctpRead(data_message(
                        0, 1, b"bye",
                    ))),
                })
                .unwrap();
        }

        // Time out; the channel closes and the buffered message must not be delivered.
        let later = now + timeout + Duration::from_secs(1);
        {
            let mut handler = DataChannelHandler::new(
                &mut ctx,
                &mut data_channels,
                &mut stats,
                Some(timeout),
                RTCDtlsRole::Server,
                None,
            );
            handler.handle_timeout(later).unwrap();
        }

        assert!(
            !message_events(&ctx)
                .iter()
                .any(|e| matches!(e, DataChannelEvent::Message(_))),
            "a buffered message must never be delivered after the timeout"
        );
    }

    /// A DATA_CHANNEL_OPEN from the peer.
    fn open_message(stream_id: StreamId) -> DataChannelMessage {
        use datachannel::message::message_channel_open::{
            CHANNEL_PRIORITY_NORMAL, ChannelType, DataChannelOpen,
        };
        let open = Message::DataChannelOpen(DataChannelOpen::new(
            ChannelType::Reliable,
            CHANNEL_PRIORITY_NORMAL,
            0,
            b"peer".to_vec(),
            vec![],
        ))
        .marshal()
        .unwrap();
        DataChannelMessage::default()
            .with_association_handle(0)
            .with_stream_id(stream_id)
            .with_ppi(PayloadProtocolIdentifier::Dcep)
            .with_payload(BytesMut::from(&open[..]))
            .with_negotiated(false)
    }

    /// The DTLS client opens channels on even stream ids and the server on odd ones (RFC 8832
    /// section 6). The peer can't open one on an id that this side may choose for its own.
    #[test]
    fn peer_cannot_open_a_channel_on_a_local_stream_id() {
        for (role, local, remote) in [
            (RTCDtlsRole::Client, [0, 2, 65534], [1, 3, 65533]),
            (RTCDtlsRole::Server, [1, 3, 65533], [0, 2, 65534]),
        ] {
            let now = Instant::now();
            let mut ctx = DataChannelHandlerContext::new(now);
            // Out-of-band channels can have any id.
            let (mut data_channels, handles) =
                registry(vec![negotiated_channel(10), negotiated_channel(11)]);
            let mut stats = RTCStatsAccumulator::new();
            let mut handler =
                DataChannelHandler::new(&mut ctx, &mut data_channels, &mut stats, None, role, None);
            handler
                .handle_event(TaggedRTCEventInternal {
                    now,
                    event: RTCEventInternal::SCTPHandshakeComplete(0),
                })
                .unwrap();
            while handler.poll_write().is_some() {}
            while handler.poll_read().is_some() {}
            let read = |handler: &mut DataChannelHandler<'_>, message| {
                handler.handle_read(TaggedRTCMessageInternal {
                    now,
                    transport: TransportContext::default(),
                    message: RTCMessageInternal::Dtls(DTLSMessage::SctpRead(message)),
                })
            };
            let written = |handler: &mut DataChannelHandler<'_>| {
                let mut written = vec![];
                while let Some(message) = handler.poll_write() {
                    if let RTCMessageInternal::Dtls(DTLSMessage::SctpWrite(output)) =
                        message.message
                    {
                        written.push(output);
                    }
                }
                written
            };

            for stream_id in local {
                read(&mut handler, open_message(stream_id)).unwrap();
                assert!(handler.poll_read().is_none(), "{role}: {stream_id}");
                assert!(handler.poll_event().is_none(), "{role}: {stream_id}");
                // Its stream is reset, and the channel not acknowledged.
                let written = written(&mut handler);
                assert!(
                    matches!(&written[..], [DataChannelOutput::Close { stream_id: id, .. }] if *id == stream_id),
                    "{role}: {stream_id}: {written:?}"
                );
                // What follows doesn't bring it back: no channel has the stream, so it is
                // dropped.
                read(&mut handler, data_message(0, stream_id, b"data")).unwrap();
                assert!(handler.poll_read().is_none());
                assert!(handler.poll_write().is_none(), "{role}: {stream_id}");
            }
            for stream_id in remote {
                read(&mut handler, open_message(stream_id)).unwrap();
                assert!(handler.poll_read().is_some(), "{role}: {stream_id}");
                let written = written(&mut handler);
                assert!(
                    matches!(&written[..], [DataChannelOutput::Message(ack)] if ack.stream_id == stream_id && ack.payload[..] == [0x02]),
                    "{role}: {stream_id}: {written:?}"
                );
            }
            for stream_id in [10, 11] {
                read(&mut handler, data_message(0, stream_id, b"data")).unwrap();
                assert!(handler.poll_read().is_some(), "{role}: {stream_id}");
            }
            assert_eq!(data_channels.len(), handles.len() + remote.len());
            for stream_id in local {
                assert!(!data_channels.stream_id_in_use(&stream_id));
            }
        }
    }

    /// The peer can send on a negotiated channel before this side has created it. W3C allows
    /// dropping such data ("it may be silently dropped"), and it is dropped: nothing is
    /// delivered, no channel is made of it, and the stream is not reset, which would close the
    /// peer's channel.
    #[test]
    fn user_data_on_a_stream_without_a_channel_is_dropped() {
        let now = Instant::now();
        let mut ctx = DataChannelHandlerContext::new(now);
        let mut data_channels = DataChannelRegistry::new();
        let mut stats = RTCStatsAccumulator::new();
        let mut handler = DataChannelHandler::new(
            &mut ctx,
            &mut data_channels,
            &mut stats,
            None,
            RTCDtlsRole::Client,
            None,
        );
        for message in [
            data_message(0, 11, b"early"),
            data_message(0, 11, b"").with_ppi(PayloadProtocolIdentifier::BinaryEmpty),
        ] {
            handler
                .handle_read(TaggedRTCMessageInternal {
                    now,
                    transport: TransportContext::default(),
                    message: RTCMessageInternal::Dtls(DTLSMessage::SctpRead(message)),
                })
                .unwrap();
        }
        assert!(handler.poll_read().is_none());
        assert!(handler.poll_write().is_none(), "the stream is not reset");
        assert!(handler.poll_event().is_none());
        assert_eq!(data_channels.len(), 0);
    }

    fn read(handler: &mut DataChannelHandler<'_>, message: DataChannelMessage) {
        let _ = handler.handle_read(TaggedRTCMessageInternal {
            now: Instant::now(),
            transport: TransportContext::default(),
            message: RTCMessageInternal::Dtls(DTLSMessage::SctpRead(message)),
        });
    }

    /// A peer can open and close channels without end, each with a label and protocol of up to
    /// 64 KiB: only the most recently closed keep their statistics, with label and protocol cut.
    #[test]
    fn statistics_of_closed_channels_are_bounded() {
        let now = Instant::now();
        let mut ctx = DataChannelHandlerContext::new(now);
        let (mut data_channels, _) = registry(vec![]);
        let mut stats = RTCStatsAccumulator::new();
        let long = "l".repeat(60_000);
        {
            let mut handler = DataChannelHandler::new(
                &mut ctx,
                &mut data_channels,
                &mut stats,
                None,
                RTCDtlsRole::Client,
                None,
            );
            for _ in 0..1000 {
                let mut open = open_message(1);
                let marshaled = Message::DataChannelOpen(
                    datachannel::message::message_channel_open::DataChannelOpen::new(
                        datachannel::message::message_channel_open::ChannelType::Reliable,
                        datachannel::message::message_channel_open::CHANNEL_PRIORITY_NORMAL,
                        0,
                        long.as_bytes().to_vec(),
                        long.as_bytes().to_vec(),
                    ),
                )
                .marshal()
                .unwrap();
                open.payload = BytesMut::from(&marshaled[..]);
                read(&mut handler, open);
                handler
                    .handle_event(TaggedRTCEventInternal {
                        now,
                        event: RTCEventInternal::SCTPStreamClosed(0, 1),
                    })
                    .unwrap();
                while handler.poll_event().is_some() {}
                while handler.poll_read().is_some() {}
                while handler.poll_write().is_some() {}
            }
        }
        assert!(data_channels.is_empty());
        assert_eq!(
            crate::statistics::accumulator::MAX_CLOSED_DATA_CHANNEL_STATS,
            stats.data_channels.len()
        );
        for dc in stats.data_channels.values() {
            assert_eq!(RTCDataChannelState::Closed, dc.state);
            assert!(dc.label.len() <= 256 && dc.protocol.len() <= 256);
        }
    }

    /// A channel waiting for its DATA_CHANNEL_ACK holds what the peer sends on it, outside the
    /// SCTP receive window, so the peer could send without end: it holds 1 MiB at most, each
    /// message counted at least 256 bytes.
    #[test]
    fn a_channel_awaiting_its_ack_holds_a_bounded_amount() {
        for (size, count) in [(65_536usize, 1000usize), (1, 20_000)] {
            let now = Instant::now();
            let mut ctx = DataChannelHandlerContext::new(now);
            let (mut data_channels, _) = registry(vec![in_band_channel(1)]);
            let mut stats = RTCStatsAccumulator::new();
            let mut handler = DataChannelHandler::new(
                &mut ctx,
                &mut data_channels,
                &mut stats,
                None,
                RTCDtlsRole::Server,
                None,
            );
            handler
                .handle_event(TaggedRTCEventInternal {
                    now,
                    event: RTCEventInternal::SCTPHandshakeComplete(0),
                })
                .unwrap();
            while handler.poll_write().is_some() {}
            let payload = vec![7u8; size];
            for _ in 0..count {
                read(&mut handler, data_message(0, 1, &payload));
            }
            read(&mut handler, ack(0, 1));
            let (mut delivered, mut charged) = (0usize, 0usize);
            while let Some(message) = handler.poll_read() {
                if let RTCMessageInternal::Dtls(DTLSMessage::DataChannel(app)) = message.message
                    && let DataChannelEvent::Message(message) = app.data_channel_event
                {
                    delivered += 1;
                    charged += message.data.len().max(256);
                }
            }
            assert!(delivered > 0, "{size}");
            assert!(
                charged <= 1 << 20,
                "{size}: {delivered} messages, {charged} charged"
            );
        }
    }

    /// A channel whose handshake times out drops what it held instead of keeping it until its
    /// stream is reset.
    #[test]
    fn a_timed_out_channel_drops_what_it_held() {
        let now = Instant::now();
        let mut ctx = DataChannelHandlerContext::new(now);
        let (mut data_channels, handles) = registry(vec![in_band_channel(1)]);
        let mut stats = RTCStatsAccumulator::new();
        {
            let mut handler = DataChannelHandler::new(
                &mut ctx,
                &mut data_channels,
                &mut stats,
                Some(Duration::from_secs(1)),
                RTCDtlsRole::Server,
                None,
            );
            handler
                .handle_event(TaggedRTCEventInternal {
                    now,
                    event: RTCEventInternal::SCTPHandshakeComplete(0),
                })
                .unwrap();
            for _ in 0..100 {
                read(&mut handler, data_message(0, 1, &[7u8; 1000]));
            }
            handler
                .handle_timeout(now + Duration::from_secs(2))
                .unwrap();
        }
        let dc = data_channels.get_mut(&handles[0]).unwrap();
        assert_eq!(RTCDataChannelState::Closed, dc.ready_state);
        assert!(
            dc.data_channel.as_mut().unwrap().poll_read().is_none(),
            "nothing held after the timeout"
        );
    }
}
