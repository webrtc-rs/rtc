use crate::association::{
    state::{AckMode, AckState, AssociationState},
    stats::AssociationStats,
};
use crate::chunk::chunk_header::CHUNK_HEADER_SIZE;
use crate::chunk::{
    Chunk, ErrorCause, ErrorCauseCode, ErrorCauseUnrecognizedChunkType, OUT_OF_RESOURCE,
    USER_INITIATED_ABORT,
    chunk_abort::ChunkAbort,
    chunk_cookie_ack::ChunkCookieAck,
    chunk_cookie_echo::ChunkCookieEcho,
    chunk_error::ChunkError,
    chunk_forward_tsn::ChunkForwardTsn,
    chunk_forward_tsn::ChunkForwardTsnStream,
    chunk_heartbeat::ChunkHeartbeat,
    chunk_heartbeat_ack::ChunkHeartbeatAck,
    chunk_init::ChunkInit,
    chunk_init::ChunkInitAck,
    chunk_payload_data::{
        ChunkPayloadData, MessageId, MessageReliability, PayloadProtocolIdentifier,
        padded_data_size,
    },
    chunk_reconfig::ChunkReconfig,
    chunk_selective_ack::{ChunkSelectiveAck, SELECTIVE_ACK_HEADER_SIZE},
    chunk_shutdown::ChunkShutdown,
    chunk_shutdown_ack::ChunkShutdownAck,
    chunk_shutdown_complete::ChunkShutdownComplete,
    chunk_type::CT_RECONFIG,
};
use crate::config::{COMMON_HEADER_SIZE, DATA_CHUNK_HEADER_SIZE, ServerConfig, TransportConfig};
use crate::packet::{CommonHeader, Packet};
use crate::param::{
    Param,
    param_heartbeat_info::ParamHeartbeatInfo,
    param_outgoing_reset_request::ParamOutgoingResetRequest,
    param_reconfig_response::{ParamReconfigResponse, ReconfigResult},
    param_state_cookie::ParamStateCookie,
};
use crate::queue::{
    payload_queue::{MAX_TSN_AHEAD, PayloadQueue},
    pending_queue::{PendingQueue, ResetMarker},
    reassembly_queue::{MIN_CHUNK_CHARGE, chunk_charge},
};
use crate::shared::{AssociationEventInner, AssociationId, EndpointEvent, EndpointEventInner};
use crate::snap::{LocalInit, RemoteInit};
use crate::util::{constant_time_eq, sna16lt, sna32gt, sna32gte, sna32lt, sna32lte};
use crate::{AssociationEvent, Side};
use shared::error::{Error, Result};
use shared::{TransportContext, TransportMessage, TransportProtocol};
use stream::{Stream, StreamEvent, StreamId, StreamState};
use timer::{ACK_INTERVAL, RtoManager, Timer, TimerTable};

use crate::association::stream::RecvSendState;
use bytes::{Bytes, BytesMut};
use log::{debug, error, trace, warn};
use rand::random;
use rustc_hash::{FxHashMap, FxHashSet};
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use thiserror::Error;

mod reset;

pub(crate) mod rack;
pub(crate) mod state;
pub(crate) mod stats;
pub(crate) mod stream;
pub(crate) mod timer;
mod transmit;

use rack::{Delivered, Rack, Undo};

#[cfg(test)]
mod association_test;

/// Reasons why an association might be lost
#[derive(Debug, Error, Clone, PartialEq)]
#[non_exhaustive]
pub enum AssociationError {
    /// Handshake failed
    #[error("handshake failed due to {0}")]
    HandshakeFailed(String),
    /// The peer violated the QUIC specification as understood by this implementation
    #[error("transport error")]
    TransportError,
    /// The peer's QUIC stack aborted the association automatically
    #[error("aborted by peer")]
    AssociationClosed,
    /// The peer closed the association
    #[error("closed by peer")]
    ApplicationClosed,
    /// The peer is unable to continue processing this association, usually due to having restarted
    #[error("reset by peer")]
    Reset,
    /// Communication with the peer has lapsed for longer than the negotiated idle timeout
    ///
    /// If neither side is sending keep-alives, an association will time out after a long enough idle
    /// period even if the peer is still reachable
    #[error("timed out")]
    TimedOut,
    /// The local application closed the association
    #[error("closed")]
    LocallyClosed,
}

/// Events of interest to the application
#[derive(Debug)]
#[non_exhaustive]
pub enum Event {
    /// Handshake was failed
    #[non_exhaustive]
    HandshakeFailed {
        /// Reason that the association was closed
        reason: AssociationError,
    },

    /// The association was successfully established
    Connected,
    /// The association was lost
    ///
    /// Emitted if the peer closes the association or an error is encountered. With
    /// [`AssociationError::Reset`], it also reports the peer's reset of a single stream, which
    /// can be one this side has not opened yet.
    #[non_exhaustive]
    AssociationLost {
        /// Reason that the association was closed
        reason: AssociationError,
        /// The stream the loss was reported against.
        id: StreamId,
    },
    /// Stream events
    Stream(StreamEvent),
    /// One or more application datagrams have been received
    DatagramReceived,
}

#[derive(Debug, Default, PartialEq, Eq)]
enum FastRetransmit {
    /// Only the first packet on entry to fast recovery may exceed cwnd.
    FirstPacket,
    #[default]
    WithinWindow,
    /// Wait for a SACK or the first blocked message to expire.
    Blocked { expires_at: Option<Instant> },
}

/// Selection is stable even after fragments leave either queue.
#[derive(Debug, Copy, Clone)]
struct MessageToAbandon {
    id: MessageId,
    // TSN of an inflight candidate; None when selected from pending.
    // This permits a direct lookup for whole messages. Fragmented messages
    // and pending selections use the index keyed by `id`.
    sent_tsn: Option<u32>,
}

///Association represents an SCTP association
//13.2.  Parameters Necessary per Association (i.e., the TCB)
//Peer : Tag value to be sent in every packet and is received
//Verification: in the INIT or INIT ACK chunk.
//Tag :
//
//My : Tag expected in every inbound packet and sent in the
//Verification: INIT or INIT ACK chunk.
//
//Tag :
//State : A state variable indicating what state the association
// : is in, i.e., COOKIE-WAIT, COOKIE-ECHOED, ESTABLISHED,
// : SHUTDOWN-PENDING, SHUTDOWN-SENT, SHUTDOWN-RECEIVED,
// : SHUTDOWN-ACK-SENT.
//
// No Closed state is illustrated since if a
// association is Closed its TCB SHOULD be removed.
pub struct Association {
    side: Side,
    state: AssociationState,
    handshake_completed: bool,
    max_message_size: u32,
    data_channel_buffer_accounting: bool,
    inflight_queue_length: usize,
    will_send_shutdown: bool,
    bytes_received: usize,
    bytes_sent: usize,

    pub(crate) peer_verification_tag: u32,
    my_verification_tag: u32,
    pub(crate) my_next_tsn: u32,
    peer_last_tsn: u32,
    // for RTT measurement
    min_tsn2measure_rtt: u32,
    will_send_forward_tsn: bool,
    fast_retransmit: FastRetransmit,
    unchecked_retries: Vec<u32>,
    will_retransmit_reconfig: bool,
    /// True only while the in-flight queue may still hold chunks flagged for
    /// T3-rtx retransmission (set when the timer marks them, cleared once the
    /// scan has re-sent them all). Lets `gather_outbound` skip the O(in-flight)
    /// retransmit scan entirely in the steady state, where nothing is ever
    /// marked — that scan was the single hottest function in the send profile.
    t3_retransmit_pending: bool,

    will_send_shutdown_ack: bool,
    will_send_shutdown_complete: bool,

    // Reconfig
    my_next_rsn: u32,
    peer_supports_reconfig: bool,
    peer_last_rsn: u32,
    outgoing_reset: Option<reset::OutgoingReset>,
    reconfig_requests: HashMap<u32, reset::IncomingReset>,
    completed_resets: VecDeque<reset::CompletedReset>,
    /// Requests that arrived ahead of the next expected one, by sequence number.
    early_resets: HashMap<u32, ParamOutgoingResetRequest>,

    // Non-RFC internal data
    remote_addr: SocketAddr,
    local_addr: SocketAddr,
    transport_protocol: TransportProtocol,

    pub(crate) source_port: u16,
    pub(crate) destination_port: u16,
    my_max_num_inbound_streams: u16,
    my_max_num_outbound_streams: u16,
    my_cookie: Option<ParamStateCookie>,

    pub(crate) payload_queue: PayloadQueue,
    inflight_queue: PayloadQueue,
    pub(crate) pending_queue: PendingQueue,
    control_queue: VecDeque<Packet>,
    stream_queue: VecDeque<u16>,

    pub(crate) mtu: u32,
    // max DATA chunk payload size
    max_payload_size: u32,
    cumulative_tsn_ack_point: u32,
    advanced_peer_tsn_ack_point: u32,
    /// Earliest repeat of the current FORWARD TSN. Only a pending send needs a wakeup.
    forward_tsn_repeat_at: Option<Instant>,
    use_forward_tsn: bool,
    /// Max stream-sequence-number per *ordered* stream among abandoned chunks
    /// currently in the forward-TSN window `(cumulative_tsn_ack_point,
    /// advanced_peer_tsn_ack_point]`. Maintained incrementally as chunks are
    /// abandoned (the two RFC 3758 C2 loops) so that `create_forward_tsn` is
    /// O(streams) instead of rescanning the whole in-flight window — which, for
    /// PR-SCTP data channels, ran ~1000 hashmap probes per FORWARD-TSN and was
    /// ~9% of send CPU in profiles. Unordered chunks are omitted: the receiver
    /// ignores the per-stream list for them (it advances by `new_cumulative_tsn`
    /// alone), so reporting them was pure waste.
    fwd_tsn_stream_map: FxHashMap<u16, u16>,
    confirmed_reset_tsns: FxHashMap<u16, u32>,
    reset_tsn_ack_queue: VecDeque<(u32, Vec<u16>)>,

    pub(crate) rto_mgr: RtoManager,
    timers: TimerTable,

    // Congestion control parameters
    max_receive_buffer_size: u32,
    // my congestion window size
    pub(crate) cwnd: u32,
    // calculated peer's receiver windows size
    rwnd: u32,
    // slow start threshold
    pub(crate) ssthresh: u32,
    partial_bytes_acked: u32,
    // Several SACKs can drain one full flight before the next write poll.
    window_full_before_sacks: bool,
    pub(crate) in_fast_recovery: bool,
    fast_recover_exit_point: u32,

    /// Time-based loss detection, present when `TransportConfig::with_rack_tlp` turned it on.
    rack: Option<Rack>,
    /// Chunks the SACK being processed acknowledged for the first time.
    rack_delivered: Vec<Delivered>,
    /// Chunks the latest SACK acknowledged by gap blocks.
    rack_sacked: u32,
    will_send_probe: bool,

    // Chunks stored for retransmission
    stored_init: Option<ChunkInit>,
    /// An INIT received in COOKIE-ECHOED with a new Initiate Tag. Its parameters are taken only
    /// when the COOKIE ECHO of the INIT ACK it was answered with arrives (RFC 9260 section 5.2.4).
    pending_init: Option<ChunkInit>,
    /// What all streams' reassembly queues hold, by `chunk_charge`: their sum, kept as they
    /// change, so that admitting a DATA chunk need not add up every stream.
    pub(crate) reassembly_charge: usize,
    /// The receive window of the last SACK sent.
    advertised_window: Option<u32>,
    /// The receive window of the last SACK of the peer.
    peer_window: Option<u32>,
    /// TSN sent despite insufficient receive credit (RFC 9260 section 6.1).
    zero_window_probe: Option<u32>,
    /// Streams whose reassembly queue may hold unordered fragments. A FORWARD TSN does not name
    /// the streams it skips unordered chunks on (RFC 3758 section 3.6), and only these can have
    /// any. Held fragments are bounded by the receive buffer, so this is too.
    unordered_fragment_streams: FxHashSet<StreamId>,
    stored_cookie_echo: Option<ChunkCookieEcho>,
    next_stream_generation: u64,
    next_message_id: u64,
    transmit_streams: FxHashMap<StreamId, transmit::TransmitStream>,
    /// Per-chunk lookups on the receive path; SIDs are bounded by the
    /// negotiated stream count, so the faster non-SipHash hasher is safe.
    pub(crate) streams: FxHashMap<StreamId, StreamState>,

    events: VecDeque<Event>,
    endpoint_events: VecDeque<EndpointEventInner>,
    /// `Drained` has been emitted. Its owner removes the association on it, once.
    drained: bool,
    error: Option<AssociationError>,

    // per inbound packet context
    delayed_ack_triggered: bool,
    immediate_ack_triggered: bool,
    /// Whether the packet brought DATA with a TSN not received before.
    new_tsn_accepted: bool,

    pub(crate) stats: AssociationStats,
    ack_state: AckState,

    // for testing
    pub(crate) ack_mode: AckMode,
}

impl Default for Association {
    fn default() -> Self {
        Association {
            side: Side::default(),
            state: AssociationState::default(),
            handshake_completed: false,
            max_message_size: 0,
            data_channel_buffer_accounting: false,
            inflight_queue_length: 0,
            will_send_shutdown: false,
            bytes_received: 0,
            bytes_sent: 0,

            peer_verification_tag: 0,
            my_verification_tag: 0,
            my_next_tsn: 0,
            peer_last_tsn: 0,
            // for RTT measurement
            min_tsn2measure_rtt: 0,
            will_send_forward_tsn: false,
            fast_retransmit: FastRetransmit::WithinWindow,
            unchecked_retries: Vec::new(),
            will_retransmit_reconfig: false,
            t3_retransmit_pending: false,

            will_send_shutdown_ack: false,
            will_send_shutdown_complete: false,

            // Reconfig
            my_next_rsn: 0,
            peer_supports_reconfig: false,
            peer_last_rsn: 0,
            outgoing_reset: None,
            reconfig_requests: HashMap::default(),
            completed_resets: VecDeque::new(),
            early_resets: HashMap::default(),

            // Non-RFC internal data
            remote_addr: SocketAddr::from_str("0.0.0.0:0").unwrap(),
            local_addr: SocketAddr::from_str("0.0.0.0:0").unwrap(),
            transport_protocol: TransportProtocol::UDP,

            source_port: 0,
            destination_port: 0,
            my_max_num_inbound_streams: u16::MAX,
            my_max_num_outbound_streams: u16::MAX,
            my_cookie: None,

            payload_queue: PayloadQueue::default(),
            inflight_queue: PayloadQueue::default(),
            pending_queue: PendingQueue::default(),
            control_queue: VecDeque::default(),
            stream_queue: VecDeque::default(),

            mtu: 0,
            // max DATA chunk payload size
            max_payload_size: 0,
            cumulative_tsn_ack_point: 0,
            advanced_peer_tsn_ack_point: 0,
            forward_tsn_repeat_at: None,
            use_forward_tsn: false,
            fwd_tsn_stream_map: FxHashMap::default(),
            confirmed_reset_tsns: FxHashMap::default(),
            reset_tsn_ack_queue: VecDeque::default(),

            rto_mgr: RtoManager::default(),
            timers: TimerTable::default(),

            // Congestion control parameters
            max_receive_buffer_size: 0,
            // my congestion window size
            cwnd: 0,
            // calculated peer's receiver windows size
            rwnd: 0,
            // slow start threshold
            ssthresh: 0,
            partial_bytes_acked: 0,
            window_full_before_sacks: false,
            in_fast_recovery: false,
            fast_recover_exit_point: 0,

            rack: None,
            rack_delivered: Vec::new(),
            rack_sacked: 0,
            will_send_probe: false,

            // Chunks stored for retransmission
            stored_init: None,
            pending_init: None,
            reassembly_charge: 0,
            advertised_window: None,
            peer_window: None,
            zero_window_probe: None,
            unordered_fragment_streams: FxHashSet::default(),
            stored_cookie_echo: None,
            next_stream_generation: 0,
            next_message_id: 0,
            transmit_streams: FxHashMap::default(),
            streams: FxHashMap::default(),

            events: VecDeque::default(),
            endpoint_events: VecDeque::default(),
            drained: false,
            error: None,

            // per inbound packet context
            delayed_ack_triggered: false,
            immediate_ack_triggered: false,
            new_tsn_accepted: false,

            stats: AssociationStats::default(),
            ack_state: AckState::default(),

            // for testing
            ack_mode: AckMode::default(),
        }
    }
}

/// A random initial TSN, never zero: the cumulative ack point starts one below it.
///
/// RFC 4960 requires an unpredictable initial TSN. SCTP remains usable without an RTC crypto
/// provider, so this deliberately uses `rand`'s thread-local CSPRNG.
pub(crate) fn random_initial_tsn() -> u32 {
    random::<u32>().max(1)
}

impl Association {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        server_config: Option<Arc<ServerConfig>>,
        config: Arc<TransportConfig>,
        max_payload_size: u32,
        local_aid: AssociationId,
        remote_addr: SocketAddr,
        local_addr: SocketAddr,
        protocol: TransportProtocol,
        now: Instant,
    ) -> Self {
        let side = if server_config.is_some() {
            Side::Server
        } else {
            Side::Client
        };

        let mut this = Self::new_common(
            side,
            &config,
            max_payload_size,
            local_aid,
            random_initial_tsn(),
            remote_addr,
            local_addr,
            protocol,
        );

        if side.is_client() {
            let init = ChunkInit::from_transport_config(
                &config,
                this.my_verification_tag,
                this.my_next_tsn,
            );
            this.set_state(AssociationState::CookieWait);
            this.stored_init = Some(init);
            let _ = this.send_init();
            this.timers
                .start(Timer::T1Init, now, this.rto_mgr.get_rto());
        }

        this
    }

    /// An association established from birth, as if `local_init` and `remote_init` had been
    /// exchanged as INIT and INIT ACK. It queues [`Event::Connected`] and sends nothing.
    pub(crate) fn new_with_snap(
        config: Arc<TransportConfig>,
        max_payload_size: u32,
        local_init: LocalInit,
        remote_init: &RemoteInit,
        remote_addr: SocketAddr,
        local_addr: SocketAddr,
        protocol: TransportProtocol,
    ) -> Self {
        let init = local_init.into_chunk();

        // Neither peer initiated it. `Client` is the side that waits for no INIT.
        let mut this = Self::new_common(
            Side::Client,
            &config,
            max_payload_size,
            init.initiate_tag,
            init.initial_tsn,
            remote_addr,
            local_addr,
            protocol,
        );

        // The peer holds this endpoint to what the INIT advertised, which `config` need
        // not match.
        this.max_receive_buffer_size = init.advertised_receiver_window_credit;
        this.my_max_num_outbound_streams = init.num_outbound_streams;
        this.my_max_num_inbound_streams = init.num_inbound_streams;

        this.set_peer_init(remote_init.chunk());
        // No INIT packet arrives to learn the ports from.
        this.source_port = config.sctp_port();
        this.destination_port = config.remote_sctp_port();

        this.events.push_back(Event::Connected);
        this.set_state(AssociationState::Established);
        this.handshake_completed = true;

        this
    }

    /// The state common to every way an association begins, before anything is sent.
    #[allow(clippy::too_many_arguments)]
    fn new_common(
        side: Side,
        config: &TransportConfig,
        max_payload_size: u32,
        local_aid: AssociationId,
        tsn: u32,
        remote_addr: SocketAddr,
        local_addr: SocketAddr,
        protocol: TransportProtocol,
    ) -> Self {
        // It's a bit strange, but we're going backwards from the calculation in
        // config.rs to get max_payload_size from INITIAL_MTU.
        let mtu = max_payload_size.saturating_add(COMMON_HEADER_SIZE + DATA_CHUNK_HEADER_SIZE);

        // RFC 4960 Sec 7.2.1
        // The initial cwnd before DATA transmission or after a sufficiently
        // long idle period MUST be set to min(4*MTU, max (2*MTU, 4380bytes)).
        // Written in total form: the previous `(2 * mtu).clamp(4380, 4 * mtu)`
        // panicked for effective MTUs below ~1095 (`Ord::clamp` with
        // min > max) and overflowed near `u32::MAX`, both reachable through
        // `EndpointConfig::max_payload_size` and MTU-derived payload budgets.
        let cwnd = mtu.saturating_mul(2).max(4380).min(mtu.saturating_mul(4));

        Association {
            side,
            handshake_completed: false,
            max_receive_buffer_size: config.max_receive_buffer_size(),
            max_message_size: config.max_message_size(),
            data_channel_buffer_accounting: config.data_channel_buffer_accounting(),
            my_max_num_outbound_streams: config.max_num_outbound_streams(),
            my_max_num_inbound_streams: config.max_num_inbound_streams(),
            max_payload_size,

            rto_mgr: RtoManager::new(config.rto()),
            timers: TimerTable::new(config.timer_config(), config.rto()),
            pending_queue: PendingQueue::with_scheduler(config.stream_scheduler()),
            rack: config.rack_tlp().then(Rack::default),

            mtu,
            cwnd,
            remote_addr,
            local_addr,
            transport_protocol: protocol,

            my_verification_tag: local_aid,
            my_next_tsn: tsn,
            my_next_rsn: tsn,
            min_tsn2measure_rtt: tsn,
            cumulative_tsn_ack_point: tsn - 1,
            advanced_peer_tsn_ack_point: tsn - 1,
            error: None,

            ..Default::default()
        }
    }

    /// Returns application-facing event
    ///
    /// Associations should be polled for events after:
    /// - a call was made to `handle_event`
    /// - a call was made to `handle_timeout`
    #[must_use]
    pub fn poll(&mut self) -> Option<Event> {
        if let Some(x) = self.events.pop_front() {
            return Some(x);
        }

        /*TODO: if let Some(event) = self.streams.poll() {
            return Some(Event::Stream(event));
        }*/

        if let Some(err) = self.error.take() {
            return Some(Event::HandshakeFailed { reason: err });
        }

        None
    }

    /// Return endpoint-facing event
    #[must_use]
    pub fn poll_endpoint_event(&mut self) -> Option<EndpointEvent> {
        self.endpoint_events.pop_front().map(EndpointEvent)
    }

    /// Returns the next time at which `handle_timeout` should be called
    ///
    /// The value returned may change after:
    /// - the application performed some I/O on the association
    /// - a call was made to `handle_event`
    /// - a call was made to `poll_transmit`, even if a retry had to wait
    /// - a call was made to `handle_timeout`
    #[must_use]
    pub fn poll_timeout(&self) -> Option<Instant> {
        let retry_expiry = match self.fast_retransmit {
            FastRetransmit::Blocked { expires_at } if self.sends_sacks() => expires_at,
            _ => None,
        };
        self.timers
            .next_timeout()
            .into_iter()
            .chain(retry_expiry)
            .chain(self.next_reconfig_result_retry())
            .chain(
                self.forward_tsn_repeat_at
                    .filter(|_| self.will_send_forward_tsn && self.sends_sacks()),
            )
            .min()
    }

    /// Returns encoded packets to transmit, each of which goes into a datagram of its own.
    ///
    /// Associations should be polled for transmit after:
    /// - the application performed some I/O on the Association
    /// - a call was made to `handle_event`
    /// - a call was made to `handle_timeout`
    #[must_use]
    pub fn poll_transmit(&mut self, now: Instant) -> Option<TransportMessage<Vec<Bytes>>> {
        let (contents, _) = self.gather_outbound(now);
        if contents.is_empty() {
            None
        } else {
            trace!(
                "[{}] sending {} bytes (total {} datagrams)",
                self.side,
                contents.iter().fold(0, |l, c| l + c.len()),
                contents.len()
            );
            Some(TransportMessage::new(
                now,
                TransportContext::new(self.local_addr, self.remote_addr, Default::default()),
                contents,
            ))
        }
    }

    /// Process timer expirations
    ///
    /// Executes protocol logic, potentially preparing signals (including application `Event`s,
    /// `EndpointEvent`s and outgoing datagrams) that should be extracted through the relevant
    /// methods.
    ///
    /// It is most efficient to call this immediately after the system clock reaches the latest
    /// `Instant` that was output by `poll_timeout`; however spurious extra calls will simply
    /// no-op and therefore are safe.
    pub fn handle_timeout(&mut self, now: Instant) {
        if self
            .forward_tsn_repeat_at
            .is_some_and(|deadline| deadline <= now)
        {
            self.forward_tsn_repeat_at = None;
        }
        self.resume_reset_query(now);
        self.resume_expired_retries(now);
        for &timer in &Timer::VALUES {
            let (expired, failure, n_rtos) = self.timers.is_expired(timer, now);
            if !expired {
                continue;
            }
            self.timers.set(timer, None);
            //trace!("{:?} timeout", timer);

            if timer == Timer::Ack {
                self.on_ack_timeout();
            } else if timer == Timer::Reorder {
                self.timers.reset_retrans(timer);
                self.rack_detect_loss(now);
            } else if timer == Timer::Probe {
                self.timers.reset_retrans(timer);
                self.will_send_probe = true;
            } else if failure {
                self.on_retransmission_failure(timer);
            } else {
                self.on_retransmission_timeout(timer, n_rtos, now);
                if self.state() == AssociationState::Closed {
                    break;
                }
                self.timers.start(timer, now, self.rto_mgr.get_rto());
            }
        }
    }

    /// Process `AssociationEvent`s generated by the associated `Endpoint`
    ///
    /// Will execute protocol logic upon receipt of an association event, in turn preparing signals
    /// (including application `Event`s, `EndpointEvent`s and outgoing datagrams) that should be
    /// extracted through the relevant methods.
    pub fn handle_event(&mut self, event: AssociationEvent) {
        match event.0 {
            AssociationEventInner::Datagram(transmit) => {
                if self.closed_by_close() {
                    // The endpoint may still route packets here until it handles `Drained`. One
                    // of them, such as a COOKIE ECHO for an INIT answered before the close, could
                    // otherwise bring back an association its owner was told to remove.
                    trace!(
                        "[{}] discarding a packet for a closed association",
                        self.side
                    );
                    return;
                }
                // If this packet could initiate a migration and we're a client or a server that
                // forbids migration, drop the datagram. This could be relaxed to heuristically
                // permit NAT-rebinding-like migration.
                /*TODO:if remote != self.remote && self.server_config.as_ref().map_or(true, |x| !x.migration)
                {
                    trace!("discarding packet from unrecognized peer {}", remote);
                    return;
                }*/

                let partial_decode = transmit.message;
                debug!(
                    "[{}] recving {} bytes",
                    self.side,
                    COMMON_HEADER_SIZE as usize + partial_decode.remaining.len()
                );

                let pkt = match partial_decode.finish() {
                    Ok(p) => p,
                    Err(err) => {
                        warn!("[{}] unable to parse SCTP packet {}", self.side, err);
                        return;
                    }
                };

                if let Err(err) = self.handle_inbound(pkt, transmit.now) {
                    error!("handle_inbound got err: {}", err);
                    let _ = self.close(AssociationError::TransportError);
                }
            } //TODO:
        }
    }

    /// Returns Association statistics
    pub fn stats(&self) -> AssociationStats {
        self.stats
    }

    /// Whether the Association is in the process of being established
    ///
    /// If this returns `false`, the Association may be either established or closed, signaled by the
    /// emission of a `Connected` or `AssociationLost` message respectively.
    pub fn is_handshaking(&self) -> bool {
        !self.handshake_completed
    }

    /// The number of streams negotiated for this association: the smaller of the inbound and
    /// outbound counts the two endpoints agreed on in INIT/INIT ACK.
    ///
    /// `None` while the association is still handshaking. Before the peer's INIT (or INIT ACK) has
    /// been processed, the two counts still hold this endpoint's *configured* limits rather than
    /// anything agreed, so reporting them would overstate what the association can carry.
    ///
    /// This is what [RFC 8831] data channels are limited by, and what W3C
    /// `RTCSctpTransport.maxChannels` reports.
    ///
    /// [RFC 8831]: https://datatracker.ietf.org/doc/html/rfc8831
    pub fn negotiated_max_streams(&self) -> Option<u16> {
        if self.is_handshaking() {
            None
        } else {
            Some(
                self.my_max_num_inbound_streams
                    .min(self.my_max_num_outbound_streams),
            )
        }
    }

    /// Whether the Association is closed
    ///
    /// Closed Associations cannot transport any further data. An association becomes closed when
    /// either peer application intentionally closes it, or when either transport layer detects an
    /// error such as a time-out or certificate validation failure.
    ///
    /// A `AssociationLost` event is emitted with details when the association becomes closed.
    pub fn is_closed(&self) -> bool {
        self.state == AssociationState::Closed
    }

    /// Whether there is no longer any need to keep the association around
    ///
    /// Closed associations become drained after a brief timeout to absorb any remaining in-flight
    /// packets from the peer. All drained associations have been closed.
    pub fn is_drained(&self) -> bool {
        self.state.is_drained()
    }

    /// Look up whether we're the client or server of this Association
    pub fn side(&self) -> Side {
        self.side
    }

    /// The latest socket address for this Association's peer
    pub fn remote_addr(&self) -> SocketAddr {
        self.remote_addr
    }

    /// Smoothed round-trip time, or zero before the first RTT measurement.
    /// Retransmission timeout backoff does not change this estimate.
    pub fn rtt(&self) -> Duration {
        Duration::from_millis(self.rto_mgr.srtt().unwrap_or_default())
    }

    /// The local IP address which was used when the peer established
    /// the association
    ///
    /// This can be different from the address the endpoint is bound to, in case
    /// the endpoint is bound to a wildcard address like `0.0.0.0` or `::`.
    ///
    /// This will return `None` for clients.
    ///
    /// Retrieving the local IP address is currently supported on the following
    /// platforms:
    /// - Linux
    ///
    /// On all non-supported platforms the local IP address will not be available,
    /// and the method will return `None`.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Shutdown initiates the shutdown sequence. The method blocks until the
    /// shutdown sequence is completed and the association is closed, or until the
    /// passed context is done, in which case the context's error is returned.
    pub fn shutdown(&mut self) -> Result<()> {
        debug!("[{}] closing association..", self.side);

        let state = self.state();
        if state != AssociationState::Established {
            return Err(Error::ErrShutdownNonEstablished);
        }

        // Attempt a graceful shutdown.
        self.set_state(AssociationState::ShutdownPending);

        if self.inflight_queue_length == 0 {
            // No more outstanding, send shutdown.
            self.will_send_shutdown = true;
            self.awake_write_loop();
            self.set_state(AssociationState::ShutdownSent);
        }

        self.drain();

        Ok(())
    }

    /// Aborts the association (RFC 9260 §9.1): queues an ABORT chunk and closes the association.
    ///
    /// Unlike [`shutdown`](Self::shutdown) this needs no round trip, which is what closing a
    /// WebRTC peer connection calls for: W3C `close()` tears the association down "by sending an
    /// SCTP ABORT chunk". The ABORT carries a "User-Initiated Abort" error cause (RFC 9260
    /// §3.3.10.12), which a peer takes as an intentional close rather than an error.
    ///
    /// The ABORT is sent by the next [`poll_transmit`](Self::poll_transmit). Anything not handed to
    /// `poll_transmit` before this call is discarded, so drain it first if it should still go out.
    /// A no-op on a closed association.
    pub fn abort(&mut self) -> Result<()> {
        self.abort_with(USER_INITIATED_ABORT, AssociationError::LocallyClosed)
    }

    /// Queues an ABORT chunk carrying `cause` and closes the association for `reason`.
    fn abort_with(&mut self, cause: ErrorCauseCode, reason: AssociationError) -> Result<()> {
        if self.state() == AssociationState::Closed {
            return Ok(());
        }
        let abort = ChunkAbort {
            error_causes: vec![ErrorCause {
                code: cause,
                ..Default::default()
            }],
        };
        let packet = self.create_packet(vec![Box::new(abort)]);
        self.control_queue.push_back(packet);
        self.close(reason)
    }

    /// Close ends the SCTP Association and cleans up any state
    ///
    /// A closed association is also drained: its owner is told to remove it, as RFC 9260 has an
    /// endpoint do whichever way the association ended. Removed "from its record" on a peer's
    /// ABORT (§9.1, MUST), with "all knowledge of the association" on SHUTDOWN COMPLETE (§9.2),
    /// and on the failures that close it. A packet still arriving for it is then "out of the
    /// blue" (§8.4).
    pub fn close(&mut self, reason: AssociationError) -> Result<()> {
        if self.state() != AssociationState::Closed {
            self.set_state(AssociationState::Closed);
            self.drain();

            debug!("[{}] closing association..", self.side);

            self.close_all_timers();
            self.outgoing_reset = None;
            self.will_retransmit_reconfig = false;

            for si in self.streams.keys().cloned().collect::<Vec<u16>>() {
                self.unregister_stream(si, reason.clone());
            }

            debug!("[{}] association closed", self.side);
            debug!(
                "[{}] stats nDATAs (in) : {}",
                self.side,
                self.stats.num_datas()
            );
            debug!(
                "[{}] stats nSACKs (in) : {}",
                self.side,
                self.stats.num_sacks()
            );
            debug!(
                "[{}] stats nT3Timeouts : {}",
                self.side,
                self.stats.num_t3timeouts()
            );
            debug!(
                "[{}] stats nAckTimeouts: {}",
                self.side,
                self.stats.num_ack_timeouts()
            );
            debug!(
                "[{}] stats nFastRetrans: {}",
                self.side,
                self.stats.num_fast_retrans()
            );
        }

        Ok(())
    }

    /// open_stream opens a stream
    pub fn open_stream(
        &mut self,
        stream_identifier: StreamId,
        default_payload_type: PayloadProtocolIdentifier,
    ) -> Result<Stream<'_>> {
        if self.streams.contains_key(&stream_identifier) {
            return Err(Error::ErrStreamAlreadyExist);
        }

        if let Some(s) = self.create_stream(stream_identifier, false, default_payload_type) {
            Ok(s)
        } else {
            Err(Error::ErrStreamCreateFailed)
        }
    }

    /// accept_stream accepts a stream
    pub fn accept_stream(&mut self) -> Option<Stream<'_>> {
        self.stream_queue
            .pop_front()
            .map(move |stream_identifier| Stream {
                stream_identifier,
                association: self,
            })
    }

    /// stream returns a stream
    pub fn stream(&mut self, stream_identifier: StreamId) -> Result<Stream<'_>> {
        if !self.streams.contains_key(&stream_identifier) {
            Err(Error::ErrStreamNotExisted)
        } else {
            Ok(Stream {
                stream_identifier,
                association: self,
            })
        }
    }

    /// The identifiers of every stream currently open on this association.
    pub fn stream_ids(&self) -> Vec<StreamId> {
        self.streams.keys().cloned().collect()
    }

    /// bytes_sent returns the number of bytes sent
    pub(crate) fn bytes_sent(&self) -> usize {
        self.bytes_sent
    }

    /// bytes_received returns the number of bytes received
    pub(crate) fn bytes_received(&self) -> usize {
        self.bytes_received
    }

    /// max_message_size returns the maximum message size you can send.
    pub(crate) fn max_message_size(&self) -> u32 {
        self.max_message_size
    }

    /// set_max_message_size sets the maximum message size you can send.
    pub(crate) fn set_max_message_size(&mut self, max_message_size: u32) {
        self.max_message_size = max_message_size;
    }

    /// unregister_stream un-registers a stream from the association
    /// The caller should hold the association write lock.
    fn unregister_stream(&mut self, stream_identifier: StreamId, reason: AssociationError) {
        if let Some(mut s) = self.streams.remove(&stream_identifier) {
            debug!("[{}] unregister_stream {}", self.side, stream_identifier);
            self.reassembly_charge = self
                .reassembly_charge
                .saturating_sub(s.reassembly_queue.get_charge());
            self.unordered_fragment_streams.remove(&stream_identifier);
            self.events.push_back(Event::AssociationLost {
                reason,
                id: stream_identifier,
            });
            s.state = RecvSendState::Closed;
        }
    }

    /// Re-run any reset request that was answered In Progress because
    /// `stream_identifier` still had data the application had not collected
    /// Called when that stream drains.
    ///
    /// Only a completed request is answered here, so empty reads cannot repeat
    /// In progress. A request naming several streams retains only its
    /// unfinished selection, so retries cannot reset a completed SID that the
    /// application has already reused.
    pub(crate) fn retry_deferred_resets(&mut self, stream_identifier: StreamId) {
        let pending: Vec<u32> = self
            .reconfig_requests
            .iter()
            .filter(|(_, p)| p.remaining.contains(&stream_identifier))
            .map(|(&sequence, _)| sequence)
            .collect();
        if pending.is_empty() {
            return;
        }

        let mut reply = vec![];
        for sequence in pending {
            if let Err(err) = self.reset_streams_if_any(sequence, false, &mut reply) {
                self.fail_message_queue(err);
                return;
            }
        }
        for packet in reply {
            self.control_queue.push_back(packet);
        }
        self.awake_write_loop();
    }

    /// set_state atomically sets the state of the Association.
    fn set_state(&mut self, new_state: AssociationState) {
        if new_state != self.state {
            debug!(
                "[{}] state change: '{}' => '{}'",
                self.side, self.state, new_state,
            );
        }
        self.state = new_state;
    }

    /// state atomically returns the state of the Association.
    pub(crate) fn state(&self) -> AssociationState {
        self.state
    }

    /// caller must hold self.lock
    fn send_init(&mut self) -> Result<()> {
        if let Some(stored_init) = &self.stored_init {
            debug!("[{}] sending INIT", self.side);

            self.source_port = 5000; // Spec??
            self.destination_port = 5000; // Spec??

            let outbound = Packet {
                common_header: CommonHeader {
                    source_port: self.source_port,
                    destination_port: self.destination_port,
                    // RFC 9260 section 8.5.1 A; the peer's tag may already be known from its INIT.
                    verification_tag: 0,
                },
                chunks: vec![Box::new(stored_init.clone())],
            };

            self.control_queue.push_back(outbound);
            self.awake_write_loop();

            Ok(())
        } else {
            Err(Error::ErrInitNotStoredToSend)
        }
    }

    /// caller must hold self.lock
    fn send_cookie_echo(&mut self) -> Result<()> {
        if let Some(stored_cookie_echo) = &self.stored_cookie_echo {
            debug!("[{}] sending COOKIE-ECHO", self.side);

            let outbound = Packet {
                common_header: CommonHeader {
                    source_port: self.source_port,
                    destination_port: self.destination_port,
                    verification_tag: self.peer_verification_tag,
                },
                chunks: vec![Box::new(stored_cookie_echo.clone())],
            };

            self.control_queue.push_back(outbound);
            self.awake_write_loop();

            Ok(())
        } else {
            Err(Error::ErrCookieEchoNotStoredToSend)
        }
    }

    /// handle_inbound parses incoming raw packets
    fn handle_inbound(&mut self, p: Packet, now: Instant) -> Result<()> {
        if let Err(err) = p.check_packet() {
            warn!("[{}] failed validating packet {}", self.side, err);
            return Ok(());
        }

        self.handle_chunk_start();

        for c in &p.chunks {
            self.handle_chunk(&p, c, now)?;
        }

        self.handle_chunk_end(now);

        Ok(())
    }

    fn handle_chunk_start(&mut self) {
        self.delayed_ack_triggered = false;
        self.immediate_ack_triggered = false;
        self.new_tsn_accepted = false;
    }

    fn handle_chunk_end(&mut self, now: Instant) {
        if self.immediate_ack_triggered {
            self.timers.stop(Timer::Ack);
            if self.new_tsn_accepted && self.sends_sacks() {
                // RFC 9260 section 6.2: SACK every second packet, also within a burst handed over
                // before the next transmit poll. Packets with no new DATA share one SACK per poll.
                self.ack_state = AckState::Idle;
                let sack = self.create_selective_ack_chunk();
                debug!("[{}] sending SACK: {}", self.side, sack);
                let packet = self.create_packet(vec![Box::new(sack)]);
                self.control_queue.push_back(packet);
            } else {
                self.ack_state = AckState::Immediate;
            }
            self.awake_write_loop();
        } else if self.delayed_ack_triggered {
            // Will send delayed ack in the next ack timeout
            self.ack_state = AckState::Delay;
            self.timers.start(Timer::Ack, now, ACK_INTERVAL);
        }
    }

    #[allow(clippy::borrowed_box)]
    fn handle_chunk(&mut self, p: &Packet, chunk: &Box<dyn Chunk>, now: Instant) -> Result<()> {
        chunk.check()?;
        let chunk_any = chunk.as_any();
        let packets = if let Some(c) = chunk_any.downcast_ref::<ChunkInit>() {
            if c.is_ack {
                self.handle_init_ack(p, c, now)?
            } else {
                self.handle_init(p, c)?
            }
        } else if let Some(c) = chunk_any.downcast_ref::<ChunkAbort>() {
            let mut err_str = String::new();
            for e in &c.error_causes {
                if matches!(e.code, USER_INITIATED_ABORT) {
                    debug!("User initiated abort received");
                    let _ = self.close(AssociationError::Reset);
                    return Ok(());
                }
                err_str += &format!("({})", e);
            }
            return Err(Error::ErrAbortChunk(err_str));
        } else if let Some(c) = chunk_any.downcast_ref::<ChunkError>() {
            // RFC 9260 §3.3.10 (RFC 4960 §3.3.10): "An Operation Error is not considered fatal
            // in and of itself". Only an ABORT ends the association, so report the causes and
            // carry on with the rest of the packet.
            let mut err_str = String::new();
            for e in &c.error_causes {
                err_str += &format!("({})", e);
            }
            warn!(
                "[{}] received ERROR chunk, with following errors: {}",
                self.side, err_str
            );
            vec![]
        } else if let Some(c) = chunk_any.downcast_ref::<ChunkHeartbeat>() {
            self.handle_heartbeat(c)?
        } else if let Some(c) = chunk_any.downcast_ref::<ChunkCookieEcho>() {
            self.handle_cookie_echo(c)?
        } else if chunk_any.downcast_ref::<ChunkCookieAck>().is_some() {
            self.handle_cookie_ack()?
        } else if let Some(c) = chunk_any.downcast_ref::<ChunkPayloadData>() {
            // Before COOKIE-ECHOED the peer's initial TSN is not known, so nothing can be placed.
            if matches!(
                self.state(),
                AssociationState::Closed | AssociationState::CookieWait
            ) {
                debug!("[{}] discard DATA before the handshake", self.side);
                vec![]
            } else {
                self.handle_data(c)?
            }
        } else if let Some(c) = chunk_any.downcast_ref::<ChunkSelectiveAck>() {
            self.handle_sack(c, now)?
        } else if let Some(c) = chunk_any.downcast_ref::<ChunkReconfig>() {
            self.handle_reconfig(now, c)?
        } else if let Some(c) = chunk_any.downcast_ref::<ChunkForwardTsn>() {
            self.handle_forward_tsn(c)?
        } else if let Some(c) = chunk_any.downcast_ref::<ChunkShutdown>() {
            self.handle_shutdown(c)?
        } else if let Some(c) = chunk_any.downcast_ref::<ChunkShutdownAck>() {
            self.handle_shutdown_ack(c)?
        } else if let Some(c) = chunk_any.downcast_ref::<ChunkShutdownComplete>() {
            self.handle_shutdown_complete(c)?
        } else {
            return Err(Error::ErrChunkTypeUnhandled);
        };

        if !packets.is_empty() {
            let mut buf: VecDeque<_> = packets.into_iter().collect();
            self.control_queue.append(&mut buf);
            self.awake_write_loop();
        }

        Ok(())
    }

    /// Takes the peer's half of the association parameters from its INIT or INIT ACK.
    fn set_peer_init(&mut self, i: &ChunkInit) {
        // A new initial TSN from the peer: nothing received under the old TSN, SSN or reset
        // sequence numbers may stay, or it would be held against a cumulative TSN it never meets.
        self.reset_receive_state();
        self.limit_streams(i);
        self.peer_verification_tag = i.initiate_tag;

        // 13.2 This is the last TSN received in sequence.  This value
        // is set initially by taking the peer's initial TSN,
        // received in the INIT or INIT ACK chunk, and
        // subtracting one from it.
        self.peer_last_tsn = i.initial_tsn.wrapping_sub(1);
        self.peer_last_rsn = i.initial_tsn.wrapping_sub(1);
        self.early_resets.clear();
        self.peer_supports_reconfig = i.lists_extension(CT_RECONFIG);

        // RFC 4960 §7.2.1 (Slow-Start) permits initialising ssthresh to the advertised
        // receiver window. Left at its initial 0, cwnd never starts below it, slow-start
        // never runs, and cwnd only grows linearly under congestion avoidance (§7.2.2).
        self.rwnd = i.advertised_receiver_window_credit;
        debug!("[{}] initial rwnd={}", self.side, self.rwnd);
        self.ssthresh = self.rwnd;

        self.use_forward_tsn |= i.supports_forward_tsn();
        if self.use_forward_tsn {
            debug!("[{}] use ForwardTSN", self.side);
        } else {
            warn!("[{}] not using ForwardTSN", self.side);
        }
    }

    /// Empties what was received under the peer's current initial TSN.
    fn reset_receive_state(&mut self) {
        self.payload_queue = PayloadQueue::default();
        for s in self.streams.values_mut() {
            s.reassembly_queue =
                crate::queue::reassembly_queue::ReassemblyQueue::new(s.stream_identifier);
        }
        self.reassembly_charge = 0;
        self.unordered_fragment_streams.clear();
        self.reconfig_requests.clear();
        self.completed_resets.clear();
        self.early_resets.clear();
    }

    fn handle_init(&mut self, p: &Packet, i: &ChunkInit) -> Result<Vec<Packet>> {
        let state = self.state();
        debug!("[{}] chunkInit received in state '{}'", self.side, state);

        // https://tools.ietf.org/html/rfc4960#section-5.2.1
        // Upon receipt of an INIT in the COOKIE-WAIT state, an endpoint MUST
        // respond with an INIT ACK using the same parameters it sent in its
        // original INIT chunk (including its Initiate Tag, unchanged).  When
        // responding, the endpoint MUST send the INIT ACK back to the same
        // address that the original INIT (sent by this endpoint) was sent.

        if state == AssociationState::ShutdownAckSent {
            // RFC 9260 section 9.2: discard the INIT and retransmit the SHUTDOWN ACK.
            debug!("[{}] discarding INIT in state '{}'", self.side, state);
            self.will_send_shutdown_ack = true;
            self.awake_write_loop();
            return Ok(vec![]);
        }

        if state != AssociationState::Closed
            && state != AssociationState::CookieWait
            && state != AssociationState::CookieEchoed
        {
            // 5.2.2.  Unexpected INIT in States Other than CLOSED, COOKIE-ECHOED,
            //        COOKIE-WAIT, and SHUTDOWN-ACK-SENT
            // Section 5.2.2 answers with an INIT ACK carrying Tie-Tags and changes nothing; a
            // restart follows only if the peer echoes that cookie (Section 5.2.4, action A).
            // Restart is not supported, so the INIT is discarded, a deviation from 5.2.2.
            debug!("[{}] discarding INIT in state '{}'", self.side, state);
            return Ok(vec![]);
        }

        if state == AssociationState::CookieEchoed {
            // RFC 9260 section 5.2.1: answer with the parameters of the original INIT, and change
            // nothing. A new peer's parameters are taken only when its COOKIE ECHO returns the
            // cookie (section 5.2.4): the INIT itself proves nothing.
            if i.initiate_tag != self.peer_verification_tag
                && self
                    .pending_init
                    .as_ref()
                    .is_none_or(|pending| pending.initiate_tag != i.initiate_tag)
            {
                self.pending_init = Some(i.clone());
            }
        } else {
            self.set_peer_init(i);
            self.source_port = p.common_header.destination_port;
            self.destination_port = p.common_header.source_port;
        }

        // The INIT ACK carries the Initiate Tag of the INIT it answers (section 3.3.2), which in
        // COOKIE-ECHOED need not be the tag of the INIT ACK this side received.
        let mut outbound = Packet {
            common_header: CommonHeader {
                verification_tag: i.initiate_tag,
                source_port: self.source_port,
                destination_port: self.destination_port,
            },
            chunks: vec![],
        };

        let mut init_ack = ChunkInit {
            is_ack: true,
            initial_tsn: self.my_next_tsn,
            num_outbound_streams: self.my_max_num_outbound_streams,
            num_inbound_streams: self.my_max_num_inbound_streams,
            initiate_tag: self.my_verification_tag,
            advertised_receiver_window_credit: self.max_receive_buffer_size,
            ..Default::default()
        };

        if self.my_cookie.is_none() {
            self.my_cookie = Some(ParamStateCookie::new());
        }

        if let Some(my_cookie) = &self.my_cookie {
            init_ack.params = vec![Box::new(my_cookie.clone())];
        }

        init_ack.set_supported_extensions();

        outbound.chunks = vec![Box::new(init_ack)];

        Ok(vec![outbound])
    }

    /// Limits the number of streams in each direction to what its receiver takes, and its sender
    /// asks for (RFC 9260 section 5.1.1).
    fn limit_streams(&mut self, peer: &ChunkInit) {
        self.my_max_num_inbound_streams =
            std::cmp::min(peer.num_outbound_streams, self.my_max_num_inbound_streams);
        self.my_max_num_outbound_streams =
            std::cmp::min(peer.num_inbound_streams, self.my_max_num_outbound_streams);
    }

    fn handle_init_ack(
        &mut self,
        p: &Packet,
        i: &ChunkInitAck,
        now: Instant,
    ) -> Result<Vec<Packet>> {
        let state = self.state();
        debug!("[{}] chunkInitAck received in state '{}'", self.side, state);
        if state != AssociationState::CookieWait {
            // RFC 4960
            // 5.2.3.  Unexpected INIT ACK
            //   If an INIT ACK is received by an endpoint in any state other than the
            //   COOKIE-WAIT state, the endpoint should discard the INIT ACK chunk.
            //   An unexpected INIT ACK usually indicates the processing of an old or
            //   duplicated INIT chunk.
            return Ok(vec![]);
        }

        if self.source_port != p.common_header.destination_port
            || self.destination_port != p.common_header.source_port
        {
            warn!("[{}] handle_init_ack: port mismatch", self.side);
            return Ok(vec![]);
        }

        // After the port check, so that an INIT ACK this association ignores changes nothing.
        self.set_peer_init(i);
        trace!(
            "[{}] updated cwnd={} ssthresh={} inflight={} (INI)",
            self.side,
            self.cwnd,
            self.ssthresh,
            self.inflight_queue.get_num_bytes()
        );

        self.timers.stop(Timer::T1Init);
        self.stored_init = None;

        let cookie_param = i
            .params
            .iter()
            .filter_map(|param| param.as_any().downcast_ref::<ParamStateCookie>())
            .next_back();

        if let Some(v) = cookie_param {
            self.stored_cookie_echo = Some(ChunkCookieEcho {
                cookie: v.cookie.clone(),
            });

            self.send_cookie_echo()?;

            self.timers
                .start(Timer::T1Cookie, now, self.rto_mgr.get_rto());

            self.set_state(AssociationState::CookieEchoed);

            Ok(vec![])
        } else {
            Err(Error::ErrInitAckNoCookie)
        }
    }

    fn handle_heartbeat(&self, c: &ChunkHeartbeat) -> Result<Vec<Packet>> {
        trace!("[{}] chunkHeartbeat", self.side);
        if let Some(p) = c.params.first() {
            if let Some(hbi) = p.as_any().downcast_ref::<ParamHeartbeatInfo>() {
                return Ok(vec![Packet {
                    common_header: CommonHeader {
                        verification_tag: self.peer_verification_tag,
                        source_port: self.source_port,
                        destination_port: self.destination_port,
                    },
                    chunks: vec![Box::new(ChunkHeartbeatAck {
                        params: vec![Box::new(ParamHeartbeatInfo {
                            heartbeat_information: hbi.heartbeat_information.clone(),
                        })],
                    })],
                }]);
            } else {
                warn!(
                    "[{}] failed to handle Heartbeat, no ParamHeartbeatInfo",
                    self.side,
                );
            }
        }

        Ok(vec![])
    }

    fn handle_cookie_echo(&mut self, c: &ChunkCookieEcho) -> Result<Vec<Packet>> {
        let state = self.state();
        debug!("[{}] COOKIE-ECHO received in state '{}'", self.side, state);

        if let Some(my_cookie) = &self.my_cookie {
            match state {
                AssociationState::Established => {
                    if !constant_time_eq(&my_cookie.cookie, &c.cookie) {
                        return Ok(vec![]);
                    }
                }
                AssociationState::Closed
                | AssociationState::CookieWait
                | AssociationState::CookieEchoed => {
                    if !constant_time_eq(&my_cookie.cookie, &c.cookie) {
                        return Ok(vec![]);
                    }

                    self.timers.stop(Timer::T1Init);
                    self.stored_init = None;

                    self.timers.stop(Timer::T1Cookie);
                    self.stored_cookie_echo = None;

                    // The peer that sent a new INIT in COOKIE-ECHOED completes with it.
                    if let Some(init) = self.pending_init.take() {
                        self.set_peer_init(&init);
                    }

                    self.events.push_back(Event::Connected);
                    self.set_state(AssociationState::Established);
                    self.handshake_completed = true;
                }
                _ => return Ok(vec![]),
            };
        } else {
            debug!("[{}] COOKIE-ECHO received before initialization", self.side);
            return Ok(vec![]);
        }

        Ok(vec![Packet {
            common_header: CommonHeader {
                verification_tag: self.peer_verification_tag,
                source_port: self.source_port,
                destination_port: self.destination_port,
            },
            chunks: vec![Box::new(ChunkCookieAck {})],
        }])
    }

    fn handle_cookie_ack(&mut self) -> Result<Vec<Packet>> {
        let state = self.state();
        debug!("[{}] COOKIE-ACK received in state '{}'", self.side, state);
        if state != AssociationState::CookieEchoed {
            // RFC 4960
            // 5.2.5.  Handle Duplicate COOKIE-ACK.
            //   At any state other than COOKIE-ECHOED, an endpoint should silently
            //   discard a received COOKIE ACK chunk.
            return Ok(vec![]);
        }

        self.timers.stop(Timer::T1Cookie);
        self.stored_cookie_echo = None;

        self.events.push_back(Event::Connected);
        self.set_state(AssociationState::Established);
        self.handshake_completed = true;

        Ok(vec![])
    }

    fn handle_data(&mut self, d: &ChunkPayloadData) -> Result<Vec<Packet>> {
        debug!(
            "[{}] DATA: tsn={} peer_last_tsn={} immediateSack={} len={}, unordered={}",
            self.side,
            d.tsn,
            self.peer_last_tsn,
            d.immediate_sack,
            d.user_data.len(),
            d.unordered,
        );
        self.stats.inc_datas();

        // The receiver window only bounds how much DATA is held, not how far apart it is.
        if sna32gt(d.tsn, self.peer_last_tsn)
            && d.tsn.wrapping_sub(self.peer_last_tsn) > MAX_TSN_AHEAD
        {
            debug!("[{}] discard DATA too far ahead: {}", self.side, d.tsn);
            return self.handle_peer_last_tsn_and_acknowledgement(true);
        }

        let can_push = self.payload_queue.can_push(d, self.peer_last_tsn);
        // The payload queue only tracks which TSNs arrived: the reassembly queue holds, and is
        // charged for, the bytes. A copy with them would keep them past a read that releases
        // the charge, for as long as a gap below it stays open.
        let received = || ChunkPayloadData {
            user_data: Bytes::new(),
            ..d.clone()
        };
        let mut stream_handle_data = false;
        if can_push && !self.is_acceptable_data(d) {
            debug!(
                "[{}] discard undeliverable DATA: tsn={} si={} len={}",
                self.side,
                d.tsn,
                d.stream_identifier,
                d.user_data.len()
            );
            // Acknowledged all the same (RFC 9260 section 6.5), or its sender would repeat it, and
            // whatever follows it would be held back.
            self.payload_queue.push(received(), self.peer_last_tsn);
        } else if can_push {
            if self.get_or_create_stream(d.stream_identifier).is_some() {
                if self.get_my_receiver_window_credit() > 0 {
                    // Pass the new chunk to stream level as soon as it arrives
                    self.payload_queue.push(received(), self.peer_last_tsn);
                    stream_handle_data = true;
                } else {
                    // Receive buffer is full. Two kinds of chunk are still worth taking,
                    // because refusing them is not something the application can relieve by
                    // draining.
                    //
                    // The first fills a gap below the highest TSN already queued.
                    let fills_gap = self
                        .payload_queue
                        .get_last_tsn_received()
                        .is_some_and(|last_tsn| sna32lt(d.tsn, *last_tsn));

                    // The second is the next in-sequence chunk when nothing is readable at
                    // all, and it is what keeps a full buffer from becoming permanent. Bytes
                    // are released only when the application reads; `is_readable()` is
                    // head-of-line blocked by an incomplete chunk set; and the chunk that
                    // would complete that set is exactly `peer_last_tsn + 1`. Dropping it
                    // leaves the window at zero with no way to reopen — every retransmission
                    // is refused for the same reason, forever.
                    // See <https://github.com/webrtc-rs/webrtc/issues/822>.
                    //
                    // Guarded on nothing being readable so this stays an escape from deadlock
                    // rather than a licence to overrun the bound. A merely slow receiver has
                    // data to take and must be made to take it. Without the guard, the chunk
                    // accepted here is `peer_last_tsn + 1` — precisely the one that advances
                    // the cumulative ack — so every chunk would qualify and
                    // `max_receive_buffer_size` would stop bounding anything.
                    let unblocks_reassembly =
                        d.tsn == self.peer_last_tsn.wrapping_add(1) && !self.has_readable_data();

                    // Either kind may take the receiver past `max_receive_buffer_size`, which
                    // is what lets a message larger than the buffer be reassembled at all. But
                    // the headroom this needs is one message, so neither kind is taken past
                    // one `max_message_size` beyond the buffer.
                    let held_now = self.bytes_in_reassembly_queues();
                    let buffer = self.max_receive_buffer_size as usize;
                    let within_headroom = held_now + chunk_charge(d)
                        <= buffer.saturating_add(self.max_message_size as usize);

                    if (fills_gap || unblocks_reassembly) && within_headroom {
                        debug!(
                            "[{}] receive buffer full, but accepted {} with tsn={} ssn={}",
                            self.side,
                            if fills_gap {
                                "as this is a missing chunk"
                            } else {
                                "as the in-sequence chunk that unblocks reassembly"
                            },
                            d.tsn,
                            d.stream_sequence_number
                        );
                        self.payload_queue.push(received(), self.peer_last_tsn);
                        stream_handle_data = true;
                    } else if unblocks_reassembly && held_now > 0 {
                        // The headroom is spent, by gap fills or by the message this chunk
                        // continues. Refusing it would leave the window shut for good, so it is
                        // still taken while that message is within `max_message_size`. Each
                        // chunk taken here continues the one message at the cumulative TSN
                        // (DATA does not interleave messages), but a peer may say otherwise, so
                        // past one more message of headroom nothing is taken.
                        let message_limit = self.max_message_size as usize + MIN_CHUNK_CHARGE;
                        let message = self
                            .streams
                            .get(&d.stream_identifier)
                            .map_or(0, |s| s.reassembly_queue.charge_of_message_continued_by(d));
                        let within_ceiling = held_now + chunk_charge(d)
                            <= buffer.saturating_add(message_limit.saturating_mul(2));
                        if message <= message_limit && within_ceiling {
                            debug!(
                                "[{}] receive buffer full, but accepted tsn={} ssn={} \
                                 past the headroom, as it continues a message",
                                self.side, d.tsn, d.stream_sequence_number
                            );
                            self.payload_queue.push(received(), self.peer_last_tsn);
                            stream_handle_data = true;
                        } else {
                            // A message longer than `max_message_size`, or a peer that ignores
                            // the window: nothing will drain, and the chunk that could make
                            // something readable is refused. End the association with an Out
                            // of Resource cause (RFC 9260 section 3.3.10.4), and let it be
                            // dropped with all it holds.
                            warn!(
                                "[{}] incomplete message exceeds the receive buffer, aborting: \
                                 tsn={} si={} ssn={} message={message} held={held_now}",
                                self.side, d.tsn, d.stream_identifier, d.stream_sequence_number
                            );
                            self.abort_with(OUT_OF_RESOURCE, AssociationError::TransportError)?;
                            self.drain();
                            return Err(Error::ErrOutOfResource);
                        }
                    } else {
                        debug!(
                            "[{}] receive buffer full. dropping DATA with tsn={} ssn={}",
                            self.side, d.tsn, d.stream_sequence_number
                        );
                    }
                }
            } else {
                // silently discard the data. (sender will retry on T3-rtx timeout)
                debug!("[{}] discard {}", self.side, d.stream_sequence_number);
                return Ok(vec![]);
            }
        } else {
            self.payload_queue.record_duplicate(d.tsn);
        }

        // A TSN not received before lets the packet have a SACK of its own when one is due
        // (`handle_chunk_end`); a first in-order packet still waits for its pair or the timer.
        self.new_tsn_accepted |= can_push && self.payload_queue.get(d.tsn).is_some();

        // RFC 9260 section 6.2: a repeat is listed in a SACK sent at once.
        let immediate_sack = d.immediate_sack || !can_push;

        if stream_handle_data && let Some(s) = self.streams.get_mut(&d.stream_identifier) {
            self.events.push_back(Event::DatagramReceived);
            let before = s.reassembly_queue.get_charge();
            let complete = s.handle_data(d);
            self.reassembly_charge = self
                .reassembly_charge
                .saturating_sub(before)
                .saturating_add(s.reassembly_queue.get_charge());
            if d.unordered && !s.reassembly_queue.unordered_chunks.is_empty() {
                self.unordered_fragment_streams.insert(s.stream_identifier);
            }
            if complete && s.reassembly_queue.is_readable() {
                self.events.push_back(Event::Stream(StreamEvent::Readable {
                    id: s.stream_identifier,
                }));
            }
        }

        self.handle_peer_last_tsn_and_acknowledgement(immediate_sack)
    }

    /// Whether DATA may be passed to its stream, creating it if there is none.
    fn is_acceptable_data(&self, d: &ChunkPayloadData) -> bool {
        // The streams that were agreed on, so that their number is bounded as well.
        d.stream_identifier < self.my_max_num_inbound_streams
            // There has to be some user data (RFC 9260 section 3.3.1). As the receiver window is
            // counted in bytes of it, any amount of DATA without would fit.
            && !d.user_data.is_empty()
            // After stop() nothing reads the stream until the peer's reset retires it.
            && self
                .streams
                .get(&d.stream_identifier)
                .is_none_or(StreamState::is_read_open)
    }

    fn handle_sack(&mut self, d: &ChunkSelectiveAck, now: Instant) -> Result<Vec<Packet>> {
        trace!(
            "[{}] {}, SACK: cumTSN={} a_rwnd={}",
            self.side,
            self.cumulative_tsn_ack_point,
            d.cumulative_tsn_ack,
            d.advertised_receiver_window_credit
        );
        let state = self.state();
        if state != AssociationState::Established
            && state != AssociationState::ShutdownPending
            && state != AssociationState::ShutdownReceived
        {
            return Ok(vec![]);
        }

        self.stats.inc_sacks();

        if sna32gt(self.cumulative_tsn_ack_point, d.cumulative_tsn_ack) {
            // RFC 4960 sec 6.2.1.  Processing a Received SACK
            // D)
            //   i) If Cumulative TSN Ack is less than the Cumulative TSN Ack
            //      Point, then drop the SACK.  Since Cumulative TSN Ack is
            //      monotonically increasing, a SACK whose Cumulative TSN Ack is
            //      less than the Cumulative TSN Ack Point indicates an out-of-
            //      order SACK.

            debug!(
                "[{}] SACK Cumulative ACK {} is older than ACK point {}",
                self.side, d.cumulative_tsn_ack, self.cumulative_tsn_ack_point
            );
            // Only the duplicate evidence can still be useful. Keep the current ACK point.
            if !d.duplicate_tsn.is_empty() {
                self.rack_ack_evidence(self.cumulative_tsn_ack_point, &d.duplicate_tsn, now);
            }

            return Ok(vec![]);
        }

        // A SACK that ends recovery still reports holes under the recovery rules.
        let was_in_recovery = self.in_fast_recovery;
        let previous_cwnd = self.cwnd;
        let (bytes_acked_per_stream, total_bytes_acked, htna) =
            self.process_selective_ack(d, now)?;
        let window_full = total_bytes_acked > 0 && self.window_full_before_sacks;
        self.rack_on_sack(d, now);

        let mut cum_tsn_ack_point_advanced = false;
        if sna32lt(self.cumulative_tsn_ack_point, d.cumulative_tsn_ack) {
            trace!(
                "[{}] SACK: cumTSN advanced: {} -> {}",
                self.side, self.cumulative_tsn_ack_point, d.cumulative_tsn_ack
            );

            self.cumulative_tsn_ack_point = d.cumulative_tsn_ack;
            while self
                .reset_tsn_ack_queue
                .front()
                .is_some_and(|(tsn, _)| sna32lte(*tsn, d.cumulative_tsn_ack))
            {
                if let Some((tsn, streams)) = self.reset_tsn_ack_queue.pop_front() {
                    for si in streams {
                        if self.confirmed_reset_tsns.get(&si) == Some(&tsn) {
                            self.confirmed_reset_tsns.remove(&si);
                        }
                    }
                }
            }
            cum_tsn_ack_point_advanced = true;
            self.on_cumulative_tsn_ack_point_advanced(now);
            self.grow_congestion_window(total_bytes_acked, window_full);
        }

        self.release_stream_buffers(&bytes_acked_per_stream);

        // New rwnd value
        // RFC 4960 sec 6.2.1.  Processing a Received SACK
        // D)
        //   ii) Set rwnd equal to the newly received a_rwnd minus the number
        //       of bytes still outstanding after processing the Cumulative
        //       TSN Ack and the Gap Ack Blocks.

        // acknowledged payload bytes were already released from the in-flight queue
        let bytes_outstanding = self.inflight_queue.get_num_bytes() as u32;
        if bytes_outstanding >= d.advertised_receiver_window_credit {
            self.rwnd = 0;
        } else {
            self.rwnd = d.advertised_receiver_window_credit - bytes_outstanding;
        }

        // A SACK can cancel every pending retry before the next write poll.
        if self.inflight_queue.first_retry().is_none() {
            self.fast_retransmit = FastRetransmit::WithinWindow;
        }
        self.process_fast_retransmission(d, htna, cum_tsn_ack_point_advanced, was_in_recovery)?;
        self.rack_detect_loss(now);
        self.tlp_on_sack(d.cumulative_tsn_ack);
        // A duplicate SACK alone cannot make room for a blocked retry.
        if total_bytes_acked > 0 || self.cwnd > previous_cwnd {
            self.unblock_retries();
        }

        // RFC 9260 section 7.2.4 orders growth before loss detection only
        // when the cumulative acknowledgment also advances.
        if !cum_tsn_ack_point_advanced && total_bytes_acked > 0 {
            self.grow_congestion_window(total_bytes_acked, window_full);
        }
        self.clear_idle_congestion_credit();
        // Retained retry payloads still consume receive credit, but cannot
        // carry congestion window utilization into the next SACK.
        if self.inflight_queue.flight_size() == 0 {
            self.window_full_before_sacks = false;
        }

        if self.use_forward_tsn {
            // RFC 3758 Sec 3.5 C1
            if sna32lt(
                self.advanced_peer_tsn_ack_point,
                self.cumulative_tsn_ack_point,
            ) {
                self.advanced_peer_tsn_ack_point = self.cumulative_tsn_ack_point;
                // Window reset: everything previously tracked is now at/below
                // the cumulative ack point, so start the stream map fresh.
                self.fwd_tsn_stream_map.clear();
            }

            self.advance_peer_ack_point();
            self.awake_write_loop();
        }

        // A window update is not a loss report. Only retry DATA sent as a zero-window
        // probe, leaving ordinary in-flight DATA and its retransmission budget intact.
        if let Some(tsn) = self.zero_window_probe
            && !self
                .inflight_queue
                .get(tsn)
                .is_some_and(ChunkPayloadData::is_outstanding)
        {
            self.zero_window_probe = None;
        }
        let window = d.advertised_receiver_window_credit;
        let previous = self.peer_window.replace(window);
        // The advertised credit includes space for the probe itself. Our rwnd
        // already subtracts outstanding DATA, so using it would count the probe twice.
        if total_bytes_acked == 0
            && !cum_tsn_ack_point_advanced
            && let Some(tsn) = self.zero_window_probe
            && let Some(probe) = self.inflight_queue.get_mut(tsn)
            && previous.is_some_and(|credit| credit < probe.user_data.len() as u32)
            && window >= probe.user_data.len() as u32
        {
            self.zero_window_probe = None;
            probe.retransmit = true;
            self.inflight_queue.mark_t3_retry(tsn);
            self.t3_retransmit_pending = true;
            self.timers.stop(Timer::T3RTX);
            self.awake_write_loop();
        }

        self.postprocess_sack(state, cum_tsn_ack_point_advanced, now);
        self.schedule_probe(now, cum_tsn_ack_point_advanced);

        Ok(vec![])
    }

    fn handle_reconfig(&mut self, now: Instant, c: &ChunkReconfig) -> Result<Vec<Packet>> {
        trace!("[{}] handle_reconfig", self.side);

        let mut pp = vec![];

        if let Some(param_a) = &c.param_a {
            self.handle_reconfig_param(now, param_a, &mut pp)?;
        }

        if let Some(param_b) = &c.param_b {
            self.handle_reconfig_param(now, param_b, &mut pp)?;
        }

        Ok(pp)
    }

    fn handle_forward_tsn(&mut self, c: &ChunkForwardTsn) -> Result<Vec<Packet>> {
        trace!("[{}] FwdTSN: {}", self.side, c);

        if !self.use_forward_tsn {
            warn!("[{}] received FwdTSN but not enabled", self.side);
            // Return an error chunk
            let cerr = ChunkError {
                error_causes: vec![ErrorCauseUnrecognizedChunkType::default()],
            };

            let outbound = Packet {
                common_header: CommonHeader {
                    verification_tag: self.peer_verification_tag,
                    source_port: self.source_port,
                    destination_port: self.destination_port,
                },
                chunks: vec![Box::new(cerr)],
            };
            return Ok(vec![outbound]);
        }

        // From RFC 3758 Sec 3.6:
        //   Note, if the "New Cumulative TSN" value carried in the arrived
        //   FORWARD TSN chunk is found to be behind or at the current cumulative
        //   TSN point, the data receiver MUST treat this FORWARD TSN as out-of-
        //   date and MUST NOT update its Cumulative TSN.  The receiver SHOULD
        //   send a SACK to its peer (the sender of the FORWARD TSN) since such a
        //   duplicate may indicate the previous SACK was lost in the network.

        trace!(
            "[{}] should send ack? newCumTSN={} peer_last_tsn={}",
            self.side, c.new_cumulative_tsn, self.peer_last_tsn
        );
        if !sna32lt(self.peer_last_tsn, c.new_cumulative_tsn) {
            trace!("[{}] sending ack on Forward TSN", self.side);
            self.ack_state = AckState::Immediate;
            self.timers.stop(Timer::Ack);
            self.awake_write_loop();
            return Ok(vec![]);
        }

        // From RFC 3758 Sec 3.6:
        //   the receiver MUST perform the same TSN handling, including duplicate
        //   detection, gap detection, SACK generation, cumulative TSN
        //   advancement, etc. as defined in RFC 2960 [2]---with the following
        //   exceptions and additions.

        //   When a FORWARD TSN chunk arrives, the data receiver MUST first update
        //   its cumulative TSN point to the value carried in the FORWARD TSN
        //   chunk,

        let before = self.peer_last_tsn;
        // Advance peer_last_tsn at once. The peer says how far, so counting up to it could take
        // 2^31 steps.
        self.payload_queue.pop_up_to(c.new_cumulative_tsn);
        self.peer_last_tsn = c.new_cumulative_tsn;

        // The largest SSN of each stream is all that counts, so one that is listed over and over
        // takes no longer than one that isn't.
        let mut largest_sequences: FxHashMap<StreamId, u16> = FxHashMap::default();
        for forwarded in &c.streams {
            largest_sequences
                .entry(forwarded.identifier)
                .and_modify(|largest| {
                    if sna16lt(*largest, forwarded.sequence) {
                        *largest = forwarded.sequence;
                    }
                })
                .or_insert(forwarded.sequence);
        }

        // Report new peer_last_tsn value and abandoned largest SSN value to
        // corresponding streams so that the abandoned chunks can be removed
        // from the reassemblyQueue.
        for (identifier, sequence) in largest_sequences {
            if let Some(s) = self.streams.get_mut(&identifier) {
                let before = s.reassembly_queue.get_charge();
                s.handle_forward_tsn_for_ordered(sequence);
                self.reassembly_charge = self
                    .reassembly_charge
                    .saturating_sub(before)
                    .saturating_add(s.reassembly_queue.get_charge());
                if s.reassembly_queue.is_readable() {
                    self.events.push_back(Event::Stream(StreamEvent::Readable {
                        id: s.stream_identifier,
                    }));
                }
            }
        }

        // TSN may be forwarded for unordered chunks. ForwardTSN chunk does not
        // report which stream identifier it skipped for unordered chunks, so every
        // stream that may hold unordered fragments is visited.
        let mut visited: Vec<StreamId> = self.unordered_fragment_streams.iter().copied().collect();
        visited.sort_unstable();
        for identifier in visited {
            let Some(s) = self.streams.get_mut(&identifier) else {
                self.unordered_fragment_streams.remove(&identifier);
                continue;
            };
            let before = s.reassembly_queue.get_charge();
            s.handle_forward_tsn_for_unordered(c.new_cumulative_tsn);
            self.reassembly_charge = self
                .reassembly_charge
                .saturating_sub(before)
                .saturating_add(s.reassembly_queue.get_charge());
            if s.reassembly_queue.unordered_chunks.is_empty() {
                self.unordered_fragment_streams.remove(&identifier);
            }
            if s.reassembly_queue.is_readable() {
                self.events.push_back(Event::Stream(StreamEvent::Readable {
                    id: s.stream_identifier,
                }));
            }
        }

        // A reset waiting for the cumulative TSN may be reached by its being forwarded.
        let mut reply = vec![];
        self.reset_streams_reached(before, &mut reply)?;
        reply.extend(self.handle_peer_last_tsn_and_acknowledgement(false)?);
        Ok(reply)
    }

    fn handle_shutdown(&mut self, _: &ChunkShutdown) -> Result<Vec<Packet>> {
        let state = self.state();

        if state == AssociationState::Established {
            if !self.inflight_queue.is_empty() {
                self.set_state(AssociationState::ShutdownReceived);
            } else {
                // No more outstanding, send shutdown ack.
                self.will_send_shutdown_ack = true;
                self.set_state(AssociationState::ShutdownAckSent);

                self.awake_write_loop();
            }
        } else if state == AssociationState::ShutdownSent {
            // self.cumulative_tsn_ack_point = c.cumulative_tsn_ack

            self.will_send_shutdown_ack = true;
            self.set_state(AssociationState::ShutdownAckSent);

            self.awake_write_loop();
        }

        Ok(vec![])
    }

    fn handle_shutdown_ack(&mut self, _: &ChunkShutdownAck) -> Result<Vec<Packet>> {
        let state = self.state();
        if state == AssociationState::ShutdownSent || state == AssociationState::ShutdownAckSent {
            self.timers.stop(Timer::T2Shutdown);
            self.will_send_shutdown_complete = true;

            self.awake_write_loop();
        }

        Ok(vec![])
    }

    fn handle_shutdown_complete(&mut self, _: &ChunkShutdownComplete) -> Result<Vec<Packet>> {
        let state = self.state();
        if state == AssociationState::ShutdownAckSent {
            self.timers.stop(Timer::T2Shutdown);
            self.close(AssociationError::AssociationClosed)?;
        }

        Ok(vec![])
    }

    /// A common routine for handle_data and handle_forward_tsn routines
    fn handle_peer_last_tsn_and_acknowledgement(
        &mut self,
        sack_immediately: bool,
    ) -> Result<Vec<Packet>> {
        let mut reply = vec![];

        // Try to advance peer_last_tsn

        // From RFC 3758 Sec 3.6:
        //   .. and then MUST further advance its cumulative TSN point locally
        //   if possible
        // Meaning, if peer_last_tsn+1 points to a chunk that is received,
        // advance peer_last_tsn until peer_last_tsn+1 points to unreceived chunk.
        //debug!("[{}] peer_last_tsn = {}", self.side, self.peer_last_tsn);
        let before = self.peer_last_tsn;
        while self
            .payload_queue
            .pop(self.peer_last_tsn.wrapping_add(1))
            .is_some()
        {
            self.peer_last_tsn = self.peer_last_tsn.wrapping_add(1);
            //debug!("[{}] peer_last_tsn = {}", self.side, self.peer_last_tsn);
        }
        self.reset_streams_reached(before, &mut reply)?;

        let has_packet_loss = !self.payload_queue.is_empty();
        if has_packet_loss {
            trace!(
                "[{}] packetloss: {}",
                self.side,
                self.payload_queue
                    .get_gap_ack_blocks_string(self.peer_last_tsn)
            );
        }

        if (self.ack_state != AckState::Immediate
            && !sack_immediately
            && !has_packet_loss
            && self.ack_mode == AckMode::Normal)
            || self.ack_mode == AckMode::AlwaysDelay
        {
            if self.ack_state == AckState::Idle {
                self.delayed_ack_triggered = true;
            } else {
                self.immediate_ack_triggered = true;
            }
        } else {
            self.immediate_ack_triggered = true;
        }

        Ok(reply)
    }

    #[allow(clippy::borrowed_box)]
    fn handle_reconfig_param(
        &mut self,
        now: Instant,
        raw: &Box<dyn Param>,
        reply: &mut Vec<Packet>,
    ) -> Result<()> {
        if let Some(p) = raw.as_any().downcast_ref::<ParamOutgoingResetRequest>() {
            let action = self.accept_incoming_reset(p);
            // Invalid/reused RSNs must not acknowledge another procedure.
            if !matches!(
                action,
                reset::ReceiveResetAction::Reply(ReconfigResult::ErrorBadSequenceNumber)
            ) {
                self.acknowledge_reconfig(p.reconfig_response_sequence_number, now);
            }
            let sequence = p.reconfig_request_sequence_number;
            match action {
                reset::ReceiveResetAction::Reply(result) => {
                    reply.push(self.reconfig_response_packet(sequence, result));
                }
                reset::ReceiveResetAction::Hold => {}
                reset::ReceiveResetAction::Apply => {
                    self.reset_streams_if_any(sequence, true, reply)?;
                    // Requests held because they arrived before this one can
                    // now be processed, in order.
                    while let Some(next) = self.take_next_early_reset() {
                        let sequence = next.reconfig_request_sequence_number;
                        // One not taken because too many wait is retransmitted by the peer.
                        if let reset::ReceiveResetAction::Apply = self.accept_incoming_reset(&next)
                        {
                            self.reset_streams_if_any(sequence, true, reply)?;
                        }
                    }
                }
            }
            self.immediate_ack_triggered = true;
            Ok(())
        } else if let Some(p) = raw.as_any().downcast_ref::<ParamReconfigResponse>() {
            self.handle_reset_response(now, p)
        } else {
            Err(Error::ErrParameterType)
        }
    }

    fn process_selective_ack(
        &mut self,
        d: &ChunkSelectiveAck,
        now: Instant,
    ) -> Result<(FxHashMap<u16, i64>, i64, u32)> {
        let mut bytes_acked_per_stream = FxHashMap::default();
        let mut total_bytes_acked = 0;
        let mut newly_acked_data = false;
        // Abandoned DATA can precede the earliest outstanding TSN. RFC 9260
        // 6.3.2 R3 applies to that outstanding DATA, including gap acknowledgments.
        let earliest_outstanding = self.inflight_queue.first_outstanding();

        // A cumulative or gap ACK can remove the retry that limited the
        // flight. Take the snapshot before the first payload release. For
        // gap-only SACKs, defer it until the existing walk finds new DATA.
        let mut full = if self.in_fast_recovery
            && sna32lt(d.cumulative_tsn_ack, self.fast_recover_exit_point)
        {
            Some(false)
        } else if sna32lt(self.cumulative_tsn_ack_point, d.cumulative_tsn_ack) {
            Some(self.congestion_window_full(now))
        } else {
            None
        };

        // New ack point, so pop all ACKed packets from inflight_queue
        // We add 1 because the "currentAckPoint" has already been popped from the inflight queue
        // For the first SACK we take care of this by setting the ackpoint to cumAck - 1
        let mut i = self.cumulative_tsn_ack_point.wrapping_add(1);
        //log::debug!("[{}] i={} d={}", self.name, i, d.cumulative_tsn_ack);
        while sna32lte(i, d.cumulative_tsn_ack) {
            if let Some(mut c) = self.inflight_queue.pop(i) {
                if c.acknowledge() {
                    newly_acked_data |= c.nsent > 0;
                    if self.rack.is_some()
                        && !c.abandoned()
                        && let Some(xmit_ts) = c.since
                    {
                        self.rack_delivered.push(Delivered {
                            tsn: c.tsn,
                            xmit_ts,
                            nsent: c.nsent,
                            cumulative: true,
                        });
                    }

                    let payload_bytes = c.user_data.len();
                    total_bytes_acked += c.padded_size() as i64;
                    // A late SACK for a retired stream must not release bytes
                    // belonging to a new channel that reused its SID.
                    if self.is_buffered_stream_data(&c) {
                        *bytes_acked_per_stream
                            .entry(c.stream_identifier)
                            .or_default() += payload_bytes as i64;
                    }

                    // RFC 4960 sec 6.3.1.  RTO Calculation
                    //   C4)  When data is in flight and when allowed by rule C5 below, a new
                    //        RTT measurement MUST be made each round trip.  Furthermore, new
                    //        RTT measurements SHOULD be made no more than once per round trip
                    //        for a given destination transport address.
                    //   C5)  Karn's algorithm: RTT measurements MUST NOT be made using
                    //        packets that were retransmitted (and thus for which it is
                    //        ambiguous whether the reply was for the first instance of the
                    //        chunk or for a later instance)
                    if !c.abandoned() && c.nsent == 1 && sna32gte(c.tsn, self.min_tsn2measure_rtt) {
                        self.min_tsn2measure_rtt = self.my_next_tsn;
                        if let Some(since) = &c.since {
                            let rtt = now.duration_since(*since);
                            let srtt = self.rto_mgr.set_new_rtt(rtt.as_millis() as u64);
                            trace!(
                                "[{}] SACK: measured-rtt={} srtt={} new-rto={}",
                                self.side,
                                rtt.as_millis(),
                                srtt,
                                self.rto_mgr.get_rto()
                            );
                        } else {
                            error!("[{}] invalid c.since", self.side);
                        }
                    }
                }

                if self.in_fast_recovery && c.tsn == self.fast_recover_exit_point {
                    debug!("[{}] exit fast-recovery", self.side);
                    self.in_fast_recovery = false;
                    self.fast_retransmit = FastRetransmit::WithinWindow;
                    if let Some(rack) = self.rack.as_mut() {
                        rack.on_recovery_exit();
                    }
                }
            } else {
                return Err(Error::ErrInflightQueueTsnPop);
            }

            i = i.wrapping_add(1);
        }

        let mut htna = d.cumulative_tsn_ack;

        // Record peer acknowledgments independently of local payload release.
        for g in &d.gap_ack_blocks {
            for i in g.start..=g.end {
                let tsn = d.cumulative_tsn_ack.wrapping_add(i as u32);

                let newly_acknowledged = self.inflight_queue.acknowledge(tsn);
                let payload_bytes = if newly_acknowledged {
                    full.get_or_insert_with(|| self.congestion_window_full(now));
                    self.inflight_queue.release_payload(tsn)
                } else {
                    0
                };
                let n_bytes_acked = padded_data_size(payload_bytes) as i64;

                if let Some(c) = self.inflight_queue.get(tsn) {
                    if newly_acknowledged {
                        newly_acked_data |= c.nsent > 0;
                        if self.rack.is_some()
                            && !c.abandoned()
                            && let Some(xmit_ts) = c.since
                        {
                            self.rack_delivered.push(Delivered {
                                tsn,
                                xmit_ts,
                                nsent: c.nsent,
                                cumulative: false,
                            });
                        }
                        total_bytes_acked += n_bytes_acked;
                        if self.is_buffered_stream_data(c) {
                            *bytes_acked_per_stream
                                .entry(c.stream_identifier)
                                .or_default() += payload_bytes as i64;
                        }

                        trace!("[{}] tsn={} has been sacked", self.side, c.tsn);

                        // Share the cumulative ACK sampling boundary (RFC 9260 §6.3.1 C4).
                        if !c.abandoned()
                            && c.nsent == 1
                            && sna32gte(c.tsn, self.min_tsn2measure_rtt)
                        {
                            self.min_tsn2measure_rtt = self.my_next_tsn;
                            if let Some(since) = &c.since {
                                let rtt = now.duration_since(*since);
                                let srtt = self.rto_mgr.set_new_rtt(rtt.as_millis() as u64);
                                trace!(
                                    "[{}] SACK: measured-rtt={} srtt={} new-rto={}",
                                    self.side,
                                    rtt.as_millis(),
                                    srtt,
                                    self.rto_mgr.get_rto()
                                );
                            } else {
                                error!("[{}] invalid c.since", self.side);
                            }
                        }

                        if sna32lt(htna, tsn) {
                            htna = tsn;
                        }
                    }
                } else {
                    return Err(Error::ErrTsnRequestNotExist);
                }
            }
        }

        // RFC 9260 8.1-8.2: an acknowledgment of new DATA clears the error
        // counter, including a late SACK after local abandonment. Payload
        // release does not acknowledge DATA; duplicates and never-sent TSNs
        // assigned only for FORWARD TSN do not count as newly acknowledged DATA.
        // RFC 6525 5.1.1 counts RE-CONFIG expirations against the same
        // association limit, so a reset still pending cannot outlive this.
        if newly_acked_data {
            self.timers.reset_retrans(Timer::T3RTX);
            self.timers.reset_retrans(Timer::Reconfig);
        }
        if earliest_outstanding.is_some_and(|tsn| {
            sna32lte(tsn, d.cumulative_tsn_ack)
                || self.inflight_queue.get(tsn).is_some_and(|c| c.acknowledged)
        }) {
            // Postprocessing restarts T3 with the current RTO if DATA/FORWARD
            // TSN remains outstanding.
            self.timers.set(Timer::T3RTX, None);
        }
        if total_bytes_acked > 0 {
            self.window_full_before_sacks = full.unwrap_or(false);
        }
        Ok((bytes_acked_per_stream, total_bytes_acked, htna))
    }

    fn on_cumulative_tsn_ack_point_advanced(&mut self, now: Instant) {
        // RFC 9260 section 6.3.2. Retransmission timer rules.
        //   R2)  Whenever all outstanding data sent to an address have been
        //        acknowledged, turn off the T3-rtx timer of that address.
        if self.inflight_queue.is_empty() {
            trace!(
                "[{}] SACK: no more packet in-flight (pending={})",
                self.side,
                self.pending_queue.len()
            );
            self.timers.stop(Timer::T3RTX);
        } else {
            trace!("[{}] T3-rtx timer start (pt2)", self.side);
            self.timers
                .start_if_idle(Timer::T3RTX, now, self.rto_mgr.get_rto());
        }
    }

    fn congestion_window_full(&self, now: Instant) -> bool {
        let flight = self.inflight_queue.flight_size();
        let window = self.cwnd as usize;
        // A whole DATA chunk must fit. A receive window that blocks it
        // does not show that the sender has filled its congestion window.
        if flight >= window {
            return true;
        }
        let room = window - flight;
        // During slow start, a batch of SACKs can arrive before the driver
        // lets us refill a full flight. Retain that utilization only while
        // both the peer's window and the pending DATA allow a refill.
        // Congestion avoidance uses the flight before this SACK (§7.2.2).
        if self.window_full_before_sacks
            && self.cwnd <= self.ssthresh
            && !self.inflight_queue.has_retries()
            && self.rwnd as usize >= room
            && self.pending_queue.get_num_bytes() >= room
            && self.pending_queue.peek().is_some_and(|chunk| {
                chunk.user_data.len() <= self.rwnd as usize
                    && !self.pending_message_expired(chunk, now)
            })
        {
            return true;
        }
        if padded_data_size(self.rwnd.min(self.max_payload_size) as usize) <= room {
            return false;
        }
        let next = self
            .inflight_queue
            .next_retry(|chunk| !self.retransmission_policy_exhausted(chunk, now, true))
            .or_else(|| {
                self.pending_queue
                    .peek_eligible(|chunk| !self.pending_message_expired(chunk, now))
            });
        next.is_some_and(|chunk| {
            chunk.user_data.len() <= self.rwnd as usize && chunk.padded_size() > room
        })
    }

    fn reset_congestion_window(&mut self, window: u32) {
        self.cwnd = window;
        self.window_full_before_sacks = false;
        self.partial_bytes_acked = 0;
    }

    fn grow_congestion_window(&mut self, total_bytes_acked: i64, window_full: bool) {
        if self.in_fast_recovery {
            return;
        }
        if self.cwnd <= self.ssthresh {
            if window_full {
                self.cwnd = self
                    .cwnd
                    .saturating_add(std::cmp::min(total_bytes_acked as u32, self.cwnd));
                trace!(
                    "[{}] updated cwnd={} ssthresh={} acked={} (SS)",
                    self.side, self.cwnd, self.ssthresh, total_bytes_acked
                );
            } else {
                trace!(
                    "[{}] cwnd did not grow: cwnd={} ssthresh={} acked={} FR={} full={}",
                    self.side,
                    self.cwnd,
                    self.ssthresh,
                    total_bytes_acked,
                    self.in_fast_recovery,
                    window_full
                );
            }
        } else {
            // The sum can exceed u32 before we subtract the old window.
            let mut credit = u64::from(self.partial_bytes_acked) + total_bytes_acked as u64;
            if total_bytes_acked > 0 && credit >= u64::from(self.cwnd) && window_full {
                credit -= u64::from(self.cwnd);
                // RFC 9260 §7.2.2 allows one maximum DATA chunk. Exclude
                // the common header and leave room for four-byte alignment.
                let pmdcs = self.mtu.saturating_sub(COMMON_HEADER_SIZE) & !3;
                self.cwnd = self.cwnd.saturating_add(pmdcs);
                self.window_full_before_sacks = false;
                trace!(
                    "[{}] updated cwnd={} ssthresh={} acked={} (CA)",
                    self.side, self.cwnd, self.ssthresh, total_bytes_acked
                );
            }
            // RFC 9260 section 7.2.2 limits unused credit to one window.
            self.partial_bytes_acked = credit.min(u64::from(self.cwnd)) as u32;
        }
    }

    fn clear_idle_congestion_credit(&mut self) {
        // RFC 9260 §7.2.2 resets credit once all transmitted DATA is
        // acknowledged. Unsent DATA has not earned credit. A pending
        // retry still retains its payload even while outside the flight.
        if self.inflight_queue.get_num_bytes() == 0 {
            self.partial_bytes_acked = 0;
        }
    }

    fn process_fast_retransmission(
        &mut self,
        sack: &ChunkSelectiveAck,
        htna: u32,
        cumulative_ack_advanced: bool,
        was_in_recovery: bool,
    ) -> Result<()> {
        // RFC 8985 section 6.2 leaves loss detection to RACK after reordering.
        if self.rack.as_ref().is_some_and(|rack| rack.reordering_seen) {
            return Ok(());
        }

        // RFC 9260 section 7.2.4 counts holes below the highest newly
        // acknowledged TSN even when the cumulative acknowledgment stalls.
        // During recovery an advancing SACK reports all holes through its
        // last gap block, including blocks the peer already reported.
        let upper_bound = if was_in_recovery && cumulative_ack_advanced {
            let offset = sack
                .gap_ack_blocks
                .iter()
                .map(|block| block.end)
                .max()
                .unwrap_or(0);
            sack.cumulative_tsn_ack.wrapping_add(u32::from(offset))
        } else {
            htna
        };

        let mut tsn = sack.cumulative_tsn_ack.wrapping_add(1);
        while sna32lt(tsn, upper_bound) {
            let chunk = self
                .inflight_queue
                .get_mut(tsn)
                .ok_or(Error::ErrTsnRequestNotExist)?;
            if chunk.is_outstanding()
                && chunk.nsent == 1
                && !chunk.retransmit
                && chunk.miss_indicator < 3
            {
                chunk.miss_indicator += 1;
                if chunk.miss_indicator == 3 {
                    if !self.in_fast_recovery {
                        // The exit point covers the whole original flight. A hole
                        // beyond it belongs to DATA sent after recovery began.
                        self.enter_fast_recovery(self.my_next_tsn.wrapping_sub(1));
                        self.fast_retransmit = FastRetransmit::FirstPacket;
                    }
                    self.queue_retry(tsn);
                }
            }
            tsn = tsn.wrapping_add(1);
        }
        Ok(())
    }

    fn queue_retry(&mut self, tsn: u32) {
        self.inflight_queue.mark_retry(tsn);
        if self.use_forward_tsn {
            self.unchecked_retries.push(tsn);
        }
        self.unblock_retries();
    }

    fn unblock_retries(&mut self) {
        if matches!(self.fast_retransmit, FastRetransmit::Blocked { .. }) {
            self.fast_retransmit = FastRetransmit::WithinWindow;
        }
    }

    /// RFC 9260 section 7.2.3: halves the window on a loss a SACK revealed. With time-based
    /// detection on, the window before the cut is kept for an undo, joined with any pending one.
    fn enter_fast_recovery(&mut self, exit_point: u32) {
        self.in_fast_recovery = true;
        self.fast_recover_exit_point = exit_point;
        if let Some(rack) = self.rack.as_mut() {
            rack.on_cut(self.cwnd, self.ssthresh);
            self.will_send_probe = false;
            self.timers.stop(Timer::Probe);
        }
        self.ssthresh = std::cmp::max(self.cwnd / 2, 4 * self.mtu);
        self.reset_congestion_window(self.ssthresh);
        self.stats.inc_cwnd_cuts();

        trace!(
            "[{}] updated cwnd={} ssthresh={} inflight={} (FR)",
            self.side,
            self.cwnd,
            self.ssthresh,
            self.inflight_queue.get_num_bytes()
        );
    }

    /// Restores the window and threshold from before the cuts an undo record holds.
    fn undo_cut(&mut self, undo: Undo) {
        self.window_full_before_sacks = false;
        self.cwnd = self.cwnd.max(undo.cwnd);
        self.ssthresh = self.ssthresh.max(undo.ssthresh);
        for _ in 0..undo.cuts {
            self.stats.inc_cwnd_cuts_undone();
        }
        trace!(
            "[{}] undid {} cut(s): cwnd={} ssthresh={}",
            self.side, undo.cuts, self.cwnd, self.ssthresh
        );
    }

    /// Applies a SACK's deliveries and duplicate TSNs to time-based detection; a duplicate of
    /// every resend since a cut proves the cut needless.
    fn rack_on_sack(&mut self, d: &ChunkSelectiveAck, now: Instant) {
        let Some(rack) = self.rack.as_mut() else {
            return;
        };
        rack.on_delivered(&mut self.rack_delivered, now);
        self.rack_delivered.clear();
        self.rack_sacked = d
            .gap_ack_blocks
            .iter()
            .map(|g| u32::from(g.end.wrapping_sub(g.start)) + 1)
            .sum();
        self.rack_ack_evidence(d.cumulative_tsn_ack, &d.duplicate_tsn, now);
    }

    fn rack_ack_evidence(&mut self, cumulative_tsn: u32, duplicates: &[u32], now: Instant) {
        let Some(rack) = self.rack.as_mut() else {
            return;
        };
        // Expire the undo record before duplicate processing can remove the
        // last outstanding resend, even when an older SACK arrives after a lull.
        rack.on_cumulative_ack(
            cumulative_tsn,
            now,
            Duration::from_millis(self.rto_mgr.get_rto()),
        );
        rack.on_ack(cumulative_tsn, !duplicates.is_empty(), self.my_next_tsn);
        rack.on_duplicates(duplicates);
        // RFC 3708 step B: a later gap in this recovery can still require a
        // resend. Decide only after processing the entire SACK that ends
        // recovery, or when a delayed duplicate completes the evidence.
        if !self.in_fast_recovery
            && let Some(undo) = rack.take_proven_undo()
        {
            self.undo_cut(undo);
        }
    }

    /// RFC 8985 section 6.2 step 5: marks for resend each chunk sent more than the reordering
    /// window before the latest delivered one, and arms the timer for the next deadline.
    fn rack_detect_loss(&mut self, now: Instant) {
        let Some(rack) = self.rack.as_ref() else {
            return;
        };
        let reo_wnd = rack.reo_wnd(self.in_fast_recovery, self.rack_sacked);
        let queue = &self.inflight_queue;
        let end = self.my_next_tsn;
        let mut tsn = self.cumulative_tsn_ack_point.wrapping_add(1);
        let outstanding = std::iter::from_fn(move || {
            while sna32lt(tsn, end) {
                let current = tsn;
                tsn = tsn.wrapping_add(1);
                if let Some(c) = queue.get(current)
                    && c.is_outstanding()
                    && !c.retransmit
                    && !c.is_fast_retransmit_candidate()
                    && let Some(xmit_ts) = c.since
                {
                    return Some((current, xmit_ts, c.nsent));
                }
            }
            None
        });
        let detection = rack.detect_loss(outstanding, reo_wnd, now);

        self.timers.set(
            Timer::Reorder,
            detection.timeout.map(|timeout| now + timeout),
        );
        if detection.lost.is_empty() {
            return;
        }
        for tsn in &detection.lost {
            if let Some(c) = self.inflight_queue.get_mut(*tsn) {
                c.retransmit = true;
            }
            if self.t3_retransmit_pending {
                self.inflight_queue.mark_t3_retry(*tsn);
            } else {
                self.queue_retry(*tsn);
            }
        }
        trace!(
            "[{}] RACK: {} chunk(s) lost, reo_wnd={:?}",
            self.side,
            detection.lost.len(),
            reo_wnd
        );
        if !self.in_fast_recovery {
            self.enter_fast_recovery(self.my_next_tsn.wrapping_sub(1));
            // T3 owns its own retries. They cannot grant a later hole a free packet.
            if !self.t3_retransmit_pending {
                self.fast_retransmit = FastRetransmit::FirstPacket;
            }
        }
    }

    /// RFC 8985 section 7.4.2: a resent probe acknowledged past the TSNs it covered, with no
    /// duplicate report, repaired a loss, and the window is cut for it.
    fn tlp_on_sack(&mut self, cumulative_tsn: u32) {
        let Some(rack) = self.rack.as_mut() else {
            return;
        };
        let Some(end) = rack.tlp_end_tsn else {
            return;
        };
        if !sna32gte(cumulative_tsn, end) {
            return;
        }
        if rack.tlp_resent_tsn.is_none() {
            rack.tlp_end_tsn = None;
        } else if sna32gt(cumulative_tsn, end) {
            rack.tlp_end_tsn = None;
            rack.tlp_resent_tsn = None;
            if !self.in_fast_recovery {
                self.ssthresh = std::cmp::max(self.cwnd / 2, 4 * self.mtu);
                self.reset_congestion_window(self.ssthresh);
                self.stats.inc_cwnd_cuts();
            }
        }
    }

    /// RFC 8985 §7.2: only new DATA or cumulative ACK progress restarts the PTO.
    /// A gap report can still disqualify a probe without advancing the ACK point.
    fn schedule_probe(&mut self, now: Instant, progress: bool) {
        let Some(rack) = self.rack.as_ref() else {
            return;
        };
        let eligible = !self.inflight_queue.is_empty()
            && !self.in_fast_recovery
            && !self.t3_retransmit_pending
            && self.inflight_queue.first_retry().is_none()
            && self.rack_sacked == 0
            && rack.tlp_end_tsn.is_none()
            && self.timers.get(Timer::Reorder).is_none();
        if eligible && !progress {
            return;
        }

        // A PTO can expire before the host drains output. Cancelling or
        // replacing that timer also supersedes its queued transmission.
        self.will_send_probe = false;
        if !eligible {
            self.timers.stop(Timer::Probe);
            return;
        }
        let at = now + rack.pto(self.inflight_queue.len() == 1);
        let before_t3 = self.timers.get(Timer::T3RTX).is_none_or(|t3| at < t3);
        self.timers.set(Timer::Probe, before_t3.then_some(at));
    }

    /// The caller must hold the lock. This method was only added because the
    /// linter was complaining about the "cognitive complexity" of handle_sack.
    fn postprocess_sack(
        &mut self,
        state: AssociationState,
        mut should_awake_write_loop: bool,
        now: Instant,
    ) {
        if !self.inflight_queue.is_empty() {
            // Start timer. (noop if already started)
            trace!("[{}] T3-rtx timer start (pt3)", self.side);
            self.timers
                .start_if_idle(Timer::T3RTX, now, self.rto_mgr.get_rto());
        } else if state == AssociationState::ShutdownPending {
            // No more outstanding, send shutdown.
            should_awake_write_loop = true;
            self.will_send_shutdown = true;
            self.set_state(AssociationState::ShutdownSent);
        } else if state == AssociationState::ShutdownReceived {
            // No more outstanding, send shutdown ack.
            should_awake_write_loop = true;
            self.will_send_shutdown_ack = true;
            self.set_state(AssociationState::ShutdownAckSent);
        }

        if should_awake_write_loop {
            self.awake_write_loop();
        }
    }

    /// Streams named by `p` that still hold a complete message the application
    /// has not collected, so a reset naming them cannot be performed yet.
    ///
    /// Only *readable* data counts: an incomplete fragment set can never be
    /// completed once the peer has reset, so it is discardable and must not
    /// hold the reset open forever.
    fn streams_awaiting_drain(&self, streams: &[StreamId]) -> Vec<StreamId> {
        streams
            .iter()
            .copied()
            .filter(|id| {
                self.streams
                    .get(id)
                    .is_some_and(|s| s.reassembly_queue.is_readable())
            })
            .collect()
    }

    /// RFC 8831 6.7: a reset incoming direction is answered by resetting the
    /// outgoing one, unless `stop()` already did, which also closed the read
    /// half. A reset of the id still awaiting its result is no reason not to:
    /// it belongs to an earlier stream on the id, and ends only what was sent
    /// before this one was created. A stream not opened here, within the agreed
    /// ones, is answered too, or the peer's close would wait for good. Each such
    /// reset is: it cannot be told apart from a close of the id the peer made
    /// again, and only costs a reset more against rtc 0.21.1 and earlier, which
    /// reset the stream again in reply to the reciprocal reset.
    fn needs_reciprocal_reset(&self, id: StreamId) -> bool {
        self.peer_supports_reconfig
            && match self.streams.get(&id) {
                Some(stream) => stream.is_read_open(),
                None => self.is_agreed_stream(id),
            }
    }

    /// Whether `id` is within the streams agreed on in both directions.
    fn is_agreed_stream(&self, id: StreamId) -> bool {
        id < self.my_max_num_inbound_streams && id < self.my_max_num_outbound_streams
    }

    /// `answer` is set when replying to a received request. Re-evaluation after
    /// DATA or an application read reports only completion (RFC 6525 E2, E5).
    /// Performs the incoming reset requests whose Sender's Last Assigned TSN the cumulative TSN
    /// reached since it was `before` (RFC 6525 section 5.2.2, E2), in sequence order. Only these:
    /// one waiting for its streams to drain is retried when they do.
    fn reset_streams_reached(&mut self, before: u32, reply: &mut Vec<Packet>) -> Result<()> {
        if before == self.peer_last_tsn || self.reconfig_requests.is_empty() {
            return Ok(());
        }
        let mut reached: Vec<u32> = self
            .reconfig_requests
            .iter()
            .filter(|(_, reset)| {
                let last = reset.original.sender_last_tsn;
                sna32gt(last, before) && sna32lte(last, self.peer_last_tsn)
            })
            .map(|(&sequence, _)| sequence)
            .collect();
        // Oldest first: the newest is `peer_last_rsn`.
        let newest = self.peer_last_rsn;
        reached.sort_by_key(|sequence| std::cmp::Reverse(newest.wrapping_sub(*sequence)));
        for sequence in reached {
            self.reset_streams_if_any(sequence, false, reply)?;
        }
        Ok(())
    }

    fn reset_streams_if_any(
        &mut self,
        sequence: u32,
        answer: bool,
        reply: &mut Vec<Packet>,
    ) -> Result<()> {
        let Some(reset) = self.reconfig_requests.get(&sequence) else {
            return Ok(());
        };
        let sender_last_tsn = reset.original.sender_last_tsn;
        let mut streams = reset.remaining.clone();
        // An id named twice is reset once: a second reciprocal reset of a stream not
        // opened here would find none on the peer either, which would answer it in turn.
        let mut named = FxHashSet::default();
        streams.retain(|id| named.insert(*id));
        let mut result = ReconfigResult::SuccessPerformed;

        if sna32lte(sender_last_tsn, self.peer_last_tsn) {
            debug!(
                "[{}] resetStream(): senderLastTSN={} <= peer_last_tsn={}",
                self.side, sender_last_tsn, self.peer_last_tsn
            );

            let draining = self.streams_awaiting_drain(&streams);
            // Queueing a reciprocal boundary can fail. Validate the whole
            // group before unregistering any API stream or changing a gate.
            let reset_count = streams
                .iter()
                .filter(|id| !draining.contains(id) && self.needs_reciprocal_reset(**id))
                .count() as u64;
            self.pending_queue.check_reset_capacity(reset_count)?;

            for id in &streams {
                if draining.contains(id) {
                    continue;
                }
                let unopened = !self.streams.contains_key(id) && self.is_agreed_stream(*id);
                if self.needs_reciprocal_reset(*id) {
                    self.pending_queue.push_reset(ResetMarker {
                        stream_identifier: *id,
                    })?;
                }
                self.unregister_stream(*id, AssociationError::Reset);
                if unopened {
                    // Not opened here yet, as a negotiated channel the peer closes as
                    // it opens. Reported all the same, so that a channel about to be
                    // opened on it is closed instead.
                    self.events.push_back(Event::AssociationLost {
                        reason: AssociationError::Reset,
                        id: *id,
                    });
                }
            }

            if draining.is_empty() {
                self.complete_incoming_reset(sequence);
            } else {
                debug!(
                    "[{}] resetStream(): deferring reset of {:?}, application has not drained",
                    self.side, draining
                );
                if let Some(reset) = self.reconfig_requests.get_mut(&sequence) {
                    reset.remaining = draining;
                }
                result = ReconfigResult::InProgress;
            }
        } else {
            debug!(
                "[{}] resetStream(): senderLastTSN={} > peer_last_tsn={}",
                self.side, sender_last_tsn, self.peer_last_tsn
            );
            result = ReconfigResult::InProgress;
        }

        if answer || result != ReconfigResult::InProgress {
            let packet = self.reconfig_response_packet(sequence, result);
            debug!("[{}] RESET RESPONSE: {}", self.side, packet);
            reply.push(packet);
        }

        Ok(())
    }

    /// create_packet wraps chunks in a packet.
    /// The caller should hold the read lock.
    pub(crate) fn create_packet(&self, chunks: Vec<Box<dyn Chunk>>) -> Packet {
        Packet {
            common_header: CommonHeader {
                verification_tag: self.peer_verification_tag,
                source_port: self.source_port,
                destination_port: self.destination_port,
            },
            chunks,
        }
    }

    /// Marshal a single control chunk into one SCTP packet, bypassing the
    /// `Vec<Box<dyn Chunk>>` + `Packet` allocations of `create_packet(..).marshal()`.
    /// Feeds the borrowed chunk straight to the shared framing path
    /// ([`Packet::write_framed`]). Used for the SACKs built at transmit time (on the
    /// ack timer, or for packets that brought no new DATA) and for FORWARD-TSN.
    /// The caller holds the lock.
    fn marshal_control_chunk(&self, chunk: &dyn Chunk) -> Result<Bytes> {
        let common_header = CommonHeader {
            verification_tag: self.peer_verification_tag,
            source_port: self.source_port,
            destination_port: self.destination_port,
        };
        // common header + chunk header + value + up to 3 bytes of trailing padding.
        let mut buf = BytesMut::with_capacity(
            COMMON_HEADER_SIZE as usize + CHUNK_HEADER_SIZE + chunk.value_length() + 3,
        );
        Packet::write_framed(&common_header, std::iter::once(chunk), &mut buf)?;
        Ok(buf.freeze())
    }

    /// create_stream creates a stream. The caller should hold the lock and check no stream exists for this id.
    fn create_stream(
        &mut self,
        stream_identifier: StreamId,
        accept: bool,
        default_payload_type: PayloadProtocolIdentifier,
    ) -> Option<Stream<'_>> {
        let mut s = StreamState::new(
            self.side,
            stream_identifier,
            self.max_payload_size,
            default_payload_type,
        );

        s.generation = self.next_stream_generation;
        self.next_stream_generation = self.next_stream_generation.wrapping_add(1);

        if accept {
            self.stream_queue.push_back(stream_identifier);
            self.events.push_back(Event::Stream(StreamEvent::Opened {
                id: stream_identifier,
            }));
        }

        self.streams.insert(stream_identifier, s);

        Some(Stream {
            stream_identifier,
            association: self,
        })
    }

    /// get_or_create_stream gets or creates a stream. The caller should hold the lock.
    fn get_or_create_stream(&mut self, stream_identifier: StreamId) -> Option<Stream<'_>> {
        if self.streams.contains_key(&stream_identifier) {
            Some(Stream {
                stream_identifier,
                association: self,
            })
        } else {
            self.create_stream(
                stream_identifier,
                true,
                PayloadProtocolIdentifier::default(),
            )
        }
    }

    /// Whether any stream currently holds a complete message the application could read.
    ///
    /// Distinguishes a receiver that is merely slow — it has data to take, and back-pressure
    /// should make it take it — from one wedged behind an incomplete chunk set, which cannot
    /// drain anything however attentive it is. Only the second justifies accepting a chunk
    /// into a full receive buffer.
    fn has_readable_data(&self) -> bool {
        self.streams
            .values()
            .any(|s| s.reassembly_queue.is_readable())
    }

    /// The receive buffer in use: every stream's held chunks, by
    /// [`chunk_charge`](crate::queue::reassembly_queue::chunk_charge).
    fn bytes_in_reassembly_queues(&self) -> usize {
        debug_assert_eq!(
            self.reassembly_charge,
            self.streams
                .values()
                .map(|s| s.get_num_bytes_in_reassembly_queue())
                .sum::<usize>(),
            "reassembly charge out of step"
        );
        self.reassembly_charge
    }

    pub(crate) fn get_my_receiver_window_credit(&self) -> u32 {
        let bytes_queued = u32::try_from(self.bytes_in_reassembly_queues()).unwrap_or(u32::MAX);
        self.max_receive_buffer_size.saturating_sub(bytes_queued)
    }

    /// Whether a receive window is too small to keep a sender going.
    fn is_closed_window(&self, window: u32) -> bool {
        window < 2 * self.mtu
    }

    /// Sends a SACK if reading has opened a window that was closed in the last one. The peer sends
    /// nothing that would be acknowledged, except probes that are up to RTO.Max apart.
    pub(crate) fn announce_open_window(&mut self) {
        let credit = self.get_my_receiver_window_credit();
        if self
            .advertised_window
            .is_some_and(|last| self.is_closed_window(last) && credit > last)
            && credit >= self.max_receive_buffer_size / 4
        {
            self.ack_state = AckState::Immediate;
            self.timers.stop(Timer::Ack);
        }
    }

    /// gather_outbound gathers outgoing packets. The returned bool value set to
    /// false means the association should be closed down after the final send.
    fn gather_outbound(&mut self, now: Instant) -> (Vec<Bytes>, bool) {
        self.window_full_before_sacks = false;
        let mut raw_packets = vec![];

        if !self.control_queue.is_empty() {
            for p in self.control_queue.drain(..) {
                if let Ok(raw) = p.marshal() {
                    raw_packets.push(raw);
                } else {
                    warn!("[{}] failed to serialize a control packet", self.side);
                    continue;
                }
            }
        }

        let state = self.state();
        match state {
            AssociationState::Established => {
                raw_packets = self.gather_data_packets_to_retransmit(raw_packets, now);
                if self.state() == AssociationState::Closed {
                    return (vec![], false);
                }
                raw_packets = self.gather_outbound_fast_retransmission_packets(raw_packets, now);
                if self.state() == AssociationState::Closed {
                    return (vec![], false);
                }
                raw_packets = self.gather_outbound_data_and_reconfig_packets(raw_packets, now);
                if self.state() == AssociationState::Closed {
                    return (vec![], false);
                }
                raw_packets = self.gather_outbound_probe_packets(raw_packets, now);
                if self.state() == AssociationState::Closed {
                    return (vec![], false);
                }
                raw_packets = self.gather_outbound_sack_packets(raw_packets);
                raw_packets = self.gather_outbound_forward_tsn_packets(raw_packets, now);
                (raw_packets, true)
            }
            AssociationState::ShutdownPending
            | AssociationState::ShutdownSent
            | AssociationState::ShutdownReceived => {
                raw_packets = self.gather_data_packets_to_retransmit(raw_packets, now);
                if self.state() == AssociationState::Closed {
                    return (vec![], false);
                }
                // An unresolved reset can hold FORWARD-TSN at its boundary.
                // Keep its existing recovery procedure live while draining.
                self.resume_reset_query(now);
                if let Err(err) = self.emit_reconfig(now, &mut raw_packets) {
                    self.fail_message_queue(err);
                    return (vec![], false);
                }
                raw_packets = self.gather_outbound_fast_retransmission_packets(raw_packets, now);
                if self.state() == AssociationState::Closed {
                    return (vec![], false);
                }
                raw_packets = self.gather_outbound_sack_packets(raw_packets);
                raw_packets = self.gather_outbound_forward_tsn_packets(raw_packets, now);
                self.gather_outbound_shutdown_packets(raw_packets, now)
            }
            AssociationState::ShutdownAckSent => {
                self.gather_outbound_shutdown_packets(raw_packets, now)
            }
            _ => (raw_packets, true),
        }
    }

    fn gather_data_packets_to_retransmit(
        &mut self,
        mut raw_packets: Vec<Bytes>,
        now: Instant,
    ) -> Vec<Bytes> {
        // Nothing is ever flagged for T3-rtx in the steady state, so skip the
        // full in-flight scan unless the T3-rtx timer has actually marked chunks.
        if self.t3_retransmit_pending
            && let Err(err) = self.get_data_packets_to_retransmit(now, &mut raw_packets)
        {
            self.fail_message_queue(err);
            raw_packets.clear();
        }
        raw_packets
    }

    fn gather_outbound_data_and_reconfig_packets(
        &mut self,
        mut raw_packets: Vec<Bytes>,
        now: Instant,
    ) -> Vec<Bytes> {
        self.resume_reset_query(now);
        // Pop unsent data chunks from the pending queue to send as much as
        // cwnd and rwnd allow.
        let (chunks, sis_to_reset) = self.pop_pending_data_chunks_to_send(now);
        if self.state() == AssociationState::Closed {
            return vec![];
        }
        if !chunks.is_empty() {
            // Start timer. (noop if already started)
            trace!("[{}] T3-rtx timer start (pt1)", self.side);
            self.timers
                .start_if_idle(Timer::T3RTX, now, self.rto_mgr.get_rto());

            self.bundle_data_chunks_into_packets(chunks, &mut raw_packets);
            self.schedule_probe(now, true);
        }

        let result = self.emit_reconfig(now, &mut raw_packets).and_then(|()| {
            if sis_to_reset.is_empty() {
                Ok(())
            } else {
                self.start_reconfig(now, sis_to_reset, &mut raw_packets)
            }
        });
        if let Err(err) = result {
            self.fail_message_queue(err);
            raw_packets.clear();
        }

        raw_packets
    }

    fn resume_expired_retries(&mut self, now: Instant) {
        if let FastRetransmit::Blocked {
            expires_at: Some(deadline),
        } = self.fast_retransmit
            && deadline <= now
        {
            self.fast_retransmit = FastRetransmit::WithinWindow;
        }
    }

    fn gather_outbound_fast_retransmission_packets(
        &mut self,
        mut raw_packets: Vec<Bytes>,
        now: Instant,
    ) -> Vec<Bytes> {
        if self.inflight_queue.first_retry().is_none() {
            self.unchecked_retries.clear();
            return raw_packets;
        }
        self.resume_expired_retries(now);
        if matches!(self.fast_retransmit, FastRetransmit::Blocked { .. }) {
            return raw_packets;
        }

        match self.take_fast_retries(now) {
            Ok(retries) => {
                // RFC 9260 §7.2.4 step 4. Retries are in TSN order, so only
                // the first one sent can restart T3. Marking a hole or
                // waiting for window space must not postpone the deadline.
                if let Some(first) = retries.first()
                    && self.inflight_queue.first_outstanding() == Some(first.tsn)
                {
                    self.timers.start(Timer::T3RTX, now, self.rto_mgr.get_rto());
                }
                self.bundle_data_chunks_into_packets(retries, &mut raw_packets);
            }
            Err(err) => {
                self.fail_message_queue(err);
                return vec![];
            }
        }
        raw_packets
    }

    // A newly marked fragment can exhaust the budget for its whole message.
    // Retire those messages before committing a retry of an earlier sibling.
    fn check_new_retries(&mut self, now: Instant) -> Result<()> {
        let mut unchecked = std::mem::take(&mut self.unchecked_retries);
        for tsn in unchecked.drain(..) {
            if self.inflight_queue.is_marked(tsn) {
                self.abandon_retransmit_candidate(tsn, now)?;
            }
        }
        self.unchecked_retries = unchecked;
        Ok(())
    }

    // Expire other DATA only while it prevents a retry from fitting. An
    // unsent tail can still own a prefix whose TSNs were already released.
    fn wait_for_retry_space(&mut self, now: Instant) -> Result<bool> {
        let mut expires_at = None;
        if self.use_forward_tsn {
            let tail = self.pending_tail_expiry();
            if tail.is_some_and(|deadline| deadline <= now) {
                self.abandon_pending_message(now)?;
                return Ok(false);
            }
            let timed = self.inflight_queue.first_expiry();
            if let Some((deadline, tsn)) = timed
                && deadline <= now
            {
                self.abandon_retransmit_candidate(tsn, now)?;
                return Ok(false);
            }
            expires_at = tail
                .into_iter()
                .chain(timed.map(|(deadline, _)| deadline))
                .min();
        }
        self.fast_retransmit = FastRetransmit::Blocked { expires_at };
        Ok(true)
    }

    fn take_fast_retries(&mut self, now: Instant) -> Result<Vec<ChunkPayloadData>> {
        self.check_new_retries(now)?;
        let mut first_packet =
            std::mem::take(&mut self.fast_retransmit) == FastRetransmit::FirstPacket;
        let mut packet_bytes = COMMON_HEADER_SIZE as usize;
        let mut retries = Vec::new();
        while let Some(tsn) = self.inflight_queue.first_retry() {
            if self.abandon_retransmit_candidate(tsn, now)? {
                continue;
            }
            let size = self
                .inflight_queue
                .get(tsn)
                .ok_or(Error::ErrTsnRequestNotExist)?
                .padded_size();
            if first_packet {
                packet_bytes += size;
                first_packet = packet_bytes <= self.mtu as usize;
            }
            if !first_packet && self.inflight_queue.flight_size() + size > self.cwnd as usize {
                if self.wait_for_retry_space(now)? {
                    break;
                }
                continue;
            }
            let chunk = self
                .inflight_queue
                .retransmit(tsn)
                .ok_or(Error::ErrTsnRequestNotExist)?;
            chunk.nsent += 1;
            if let Some(rack) = self.rack.as_mut() {
                rack.on_resent(tsn, chunk.nsent, now);
            }
            chunk.since = Some(now);
            if chunk.retransmit && !self.t3_retransmit_pending {
                chunk.retransmit = false;
            } else {
                self.stats.inc_fast_retrans();
            }
            retries.push(chunk.clone());
        }
        Ok(retries)
    }

    /// Whether the association acknowledges DATA in its state, as `gather_outbound` does.
    fn sends_sacks(&self) -> bool {
        matches!(
            self.state(),
            AssociationState::Established
                | AssociationState::ShutdownPending
                | AssociationState::ShutdownSent
                | AssociationState::ShutdownReceived
        )
    }

    /// RFC 8985 section 7.3: the due loss probe sends the next new chunk the peer's window
    /// admits, or else resends the highest outstanding one, and re-arms the T3-rtx timer.
    fn gather_outbound_probe_packets(
        &mut self,
        mut raw_packets: Vec<Bytes>,
        now: Instant,
    ) -> Vec<Bytes> {
        if !std::mem::take(&mut self.will_send_probe) {
            return raw_packets;
        }
        let Some(rack) = self.rack.as_ref() else {
            return raw_packets;
        };
        if self.inflight_queue.is_empty() || self.in_fast_recovery {
            return raw_packets;
        }
        // RFC 8985 §7.3: even a skipped probe falls back to the retransmission timer.
        self.timers.start(Timer::T3RTX, now, self.rto_mgr.get_rto());
        if rack.tlp_end_tsn.is_some() || !rack.sampled_since_probe {
            return raw_packets;
        }

        let new_chunk = self.pending_queue.peek().and_then(|c| {
            (c.user_data.len() <= self.rwnd as usize && !self.pending_message_expired(c, now))
                .then_some((c.beginning_fragment, c.unordered, c.user_data.len()))
        });
        let probe = match new_chunk {
            Some((beginning_fragment, unordered, len)) => {
                match self.move_pending_data_chunk_to_inflight_queue(
                    beginning_fragment,
                    unordered,
                    now,
                ) {
                    Ok(chunk) => {
                        self.rwnd -= len as u32;
                        Some((chunk, false))
                    }
                    Err(err) => {
                        self.fail_message_queue(err);
                        return vec![];
                    }
                }
            }
            None => self.resend_highest_outstanding(now),
        };
        let Some((chunk, resent)) = probe else {
            return raw_packets;
        };

        let end_tsn = self.my_next_tsn.wrapping_sub(1);
        if let Some(rack) = self.rack.as_mut() {
            rack.tlp_end_tsn = Some(end_tsn);
            rack.tlp_resent_tsn = resent.then_some(chunk.tsn);
            rack.sampled_since_probe = false;
        }
        self.stats.inc_loss_probes();
        trace!(
            "[{}] loss probe: tsn={} resent={}",
            self.side, chunk.tsn, resent
        );
        self.bundle_data_chunks_into_packets(vec![chunk], &mut raw_packets);
        raw_packets
    }

    /// Takes the highest outstanding chunk for a loss probe, unless its policy retires it.
    fn resend_highest_outstanding(&mut self, now: Instant) -> Option<(ChunkPayloadData, bool)> {
        let mut tsn = self.my_next_tsn.wrapping_sub(1);
        while sna32gt(tsn, self.cumulative_tsn_ack_point) {
            if self
                .inflight_queue
                .get(tsn)
                .is_some_and(ChunkPayloadData::is_outstanding)
            {
                match self.abandon_retransmit_candidate(tsn, now) {
                    Ok(false) => {}
                    Ok(true) => return None,
                    Err(err) => {
                        self.fail_message_queue(err);
                        return None;
                    }
                }
                let c = self.inflight_queue.retransmit(tsn)?;
                c.nsent += 1;
                if let Some(rack) = self.rack.as_mut() {
                    rack.on_resent(c.tsn, c.nsent, now);
                }
                c.since = Some(now);
                c.retransmit = false;
                return Some((c.clone(), true));
            }
            tsn = tsn.wrapping_sub(1);
        }
        None
    }

    fn gather_outbound_sack_packets(&mut self, mut raw_packets: Vec<Bytes>) -> Vec<Bytes> {
        if self.ack_state == AckState::Immediate {
            self.ack_state = AckState::Idle;
            let sack = self.create_selective_ack_chunk();
            debug!("[{}] sending SACK: {}", self.side, sack);
            if let Ok(raw) = self.marshal_control_chunk(&sack) {
                raw_packets.push(raw);
            } else {
                warn!("[{}] failed to serialize a SACK packet", self.side);
            }
        }

        raw_packets
    }

    fn gather_outbound_forward_tsn_packets(
        &mut self,
        mut raw_packets: Vec<Bytes>,
        now: Instant,
    ) -> Vec<Bytes> {
        if !self.will_send_forward_tsn
            || self
                .forward_tsn_repeat_at
                .is_some_and(|deadline| now < deadline)
        {
            return raw_packets;
        }

        self.will_send_forward_tsn = false;
        if let Ok(raw) = self.marshal_control_chunk(&self.create_forward_tsn()) {
            raw_packets.push(raw);
            // RFC 3758 §3.5 F2/F3 permits waiting one RTT. A measured RTT
            // below one millisecond rounds to zero in the RTO estimator.
            let delay = self
                .rto_mgr
                .srtt()
                .unwrap_or(ACK_INTERVAL)
                .clamp(1, ACK_INTERVAL);
            self.forward_tsn_repeat_at = Some(now + Duration::from_millis(delay));
        } else {
            warn!("[{}] failed to serialize a Forward TSN packet", self.side);
        }

        raw_packets
    }

    fn gather_outbound_shutdown_packets(
        &mut self,
        mut raw_packets: Vec<Bytes>,
        now: Instant,
    ) -> (Vec<Bytes>, bool) {
        let mut ok = true;

        if self.will_send_shutdown {
            self.will_send_shutdown = false;

            let shutdown = ChunkShutdown {
                cumulative_tsn_ack: self.peer_last_tsn,
            };

            if let Ok(raw) = self.create_packet(vec![Box::new(shutdown)]).marshal() {
                self.timers
                    .start(Timer::T2Shutdown, now, self.rto_mgr.get_rto());
                raw_packets.push(raw);
            } else {
                warn!("[{}] failed to serialize a Shutdown packet", self.side);
            }
        } else if self.will_send_shutdown_ack {
            self.will_send_shutdown_ack = false;

            let shutdown_ack = ChunkShutdownAck {};

            if let Ok(raw) = self.create_packet(vec![Box::new(shutdown_ack)]).marshal() {
                self.timers
                    .start(Timer::T2Shutdown, now, self.rto_mgr.get_rto());
                raw_packets.push(raw);
            } else {
                warn!("[{}] failed to serialize a ShutdownAck packet", self.side);
            }
        } else if self.will_send_shutdown_complete {
            self.will_send_shutdown_complete = false;

            let shutdown_complete = ChunkShutdownComplete {};

            if let Ok(raw) = self
                .create_packet(vec![Box::new(shutdown_complete)])
                .marshal()
            {
                raw_packets.push(raw);
                ok = false;
            } else {
                warn!(
                    "[{}] failed to serialize a ShutdownComplete packet",
                    self.side
                );
            }
        }

        (raw_packets, ok)
    }

    /// get_data_packets_to_retransmit is called when T3-rtx is timed out and retransmit outstanding data chunks
    /// that are not acked or abandoned yet.
    fn get_data_packets_to_retransmit(
        &mut self,
        now: Instant,
        raw_packets: &mut Vec<Bytes>,
    ) -> Result<()> {
        let mut chunks: Vec<ChunkPayloadData> = vec![];
        let mut payload_bytes = 0;
        let mut padded_bytes = 0;
        let mut done = false;
        let mut i = 0;
        // Assume we will re-send every flagged chunk; flip back on if we stop
        // early (a marked chunk that doesn't fit either window, or a zero-window probe)
        // so the next gather_outbound still scans.
        let mut chunks_remaining = false;
        while !done {
            let tsn = self.cumulative_tsn_ack_point.wrapping_add(i + 1);
            if let Some(c) = self.inflight_queue.get(tsn) {
                if !c.retransmit {
                    i += 1;
                    continue;
                }

                // A T3-marked candidate can expire while waiting for the send
                // window. Recheck it now (RFC 3758 TR4), without a window scan.
                if self.abandon_retransmit_candidate(tsn, now)? {
                    chunks.retain(|chunk| {
                        self.inflight_queue
                            .get(chunk.tsn)
                            .is_some_and(|c| !c.abandoned())
                    });
                    payload_bytes = chunks.iter().map(|c| c.user_data.len()).sum();
                    padded_bytes = chunks.iter().map(ChunkPayloadData::padded_size).sum();
                    i += 1;
                    continue;
                }
                let Some(c) = self.inflight_queue.get(tsn) else {
                    break;
                };

                if i == 0 && self.rwnd < c.user_data.len() as u32 {
                    // Send it as a zero window probe.
                    self.zero_window_probe = Some(tsn);
                    done = true;
                    chunks_remaining = true;
                } else if payload_bytes + c.user_data.len() > self.rwnd as usize
                    || padded_bytes + c.padded_size() > self.cwnd as usize
                {
                    chunks_remaining = true;
                    break;
                }

                payload_bytes += c.user_data.len();
                padded_bytes += c.padded_size();
            } else {
                break; // end of pending data
            }

            if let Some(c) = self.inflight_queue.get(tsn) {
                chunks.push(c.clone());
            }
            i += 1;
        }

        // Cleared once the whole in-flight window has been rescanned with nothing
        // left flagged; kept set while awnd/zero-window left chunks behind.
        self.t3_retransmit_pending = chunks_remaining;

        // A later candidate can abandon an earlier fragment already selected
        // into this batch. Commit attempts only after whole-message retirement.
        for chunk in &mut chunks {
            if let Some(c) = self.inflight_queue.retransmit(chunk.tsn) {
                c.retransmit = false;
                c.nsent += 1;
                if let Some(rack) = self.rack.as_mut() {
                    rack.on_resent(c.tsn, c.nsent, now);
                }
                c.since = Some(now);
                chunk.nsent = c.nsent;
                trace!(
                    "[{}] retransmitting tsn={} ssn={} sent={}",
                    self.side, c.tsn, c.stream_sequence_number, c.nsent
                );
            }
        }
        self.bundle_data_chunks_into_packets(chunks, raw_packets);
        Ok(())
    }

    fn release_stream_buffers(&mut self, bytes_acked_per_stream: &FxHashMap<u16, i64>) {
        for (si, n_bytes_acked) in bytes_acked_per_stream {
            if *n_bytes_acked > 0 {
                // Report the exact bytes released for this stream (acknowledged OR
                // abandoned — both funnel through bytes_acked_per_stream) so upper
                // layers can decrement their own send-buffer accounting. Unlike the
                // edge-triggered BufferedAmountLow advisory below, this fires on
                // every release with the byte delta.
                self.events
                    .push_back(Event::Stream(StreamEvent::BufferedAmountReleased {
                        id: *si,
                        n_bytes: *n_bytes_acked as usize,
                    }));
            }
            if let Some(s) = self.streams.get_mut(si)
                && s.on_buffer_released(*n_bytes_acked)
            {
                trace!("StreamEvent::BufferedAmountLow");
                self.events
                    .push_back(Event::Stream(StreamEvent::BufferedAmountLow { id: *si }))
            }
        }
    }

    /// RFC 3758 section 3.5 C2-C4. Retain the stream map until the peer catches up.
    fn advance_peer_ack_point(&mut self) {
        let mut tsn = self.advanced_peer_tsn_ack_point.wrapping_add(1);
        while let Some(c) = self.inflight_queue.get(tsn) {
            // Keep an unresolved reset's old SSN information at its original
            // TSN boundary while unrelated streams continue transmitting.
            if self
                .outgoing_reset
                .as_ref()
                .is_some_and(|reset| sna32gt(tsn, reset.request.sender_last_tsn))
            {
                break;
            }
            if !c.abandoned() {
                break;
            }
            let (unordered, si, ssn) = (c.unordered, c.stream_identifier, c.stream_sequence_number);
            self.advanced_peer_tsn_ack_point = tsn;
            self.forward_tsn_repeat_at = None;
            if self
                .confirmed_reset_tsns
                .get(&si)
                .is_none_or(|last_reset_tsn| sna32gt(tsn, *last_reset_tsn))
            {
                self.note_abandoned_for_forward_tsn(unordered, si, ssn);
            }
            tsn = tsn.wrapping_add(1);
        }
        self.will_send_forward_tsn = sna32gt(
            self.advanced_peer_tsn_ack_point,
            self.cumulative_tsn_ack_point,
        );
        if !self.will_send_forward_tsn {
            self.forward_tsn_repeat_at = None;
            self.fwd_tsn_stream_map.clear();
        }
    }

    fn timed_data_expired(&self, c: &ChunkPayloadData, now: Instant) -> bool {
        self.use_forward_tsn
            && c.reliability
                .deadline()
                .is_some_and(|deadline| now >= deadline)
    }

    // A single SACK can release control and application messages on the same
    // stream. Filter each chunk before summing, without changing transport credit.
    fn counts_toward_buffer(&self, payload_type: PayloadProtocolIdentifier) -> bool {
        !self.data_channel_buffer_accounting
            || !matches!(
                payload_type,
                PayloadProtocolIdentifier::Dcep
                    | PayloadProtocolIdentifier::BinaryEmpty
                    | PayloadProtocolIdentifier::StringEmpty
            )
    }

    fn is_buffered_stream_data(&self, chunk: &ChunkPayloadData) -> bool {
        self.counts_for_stream(
            chunk.stream_identifier,
            chunk.stream_generation,
            chunk.payload_type,
        )
    }

    fn counts_for_stream(
        &self,
        stream_id: u16,
        generation: u64,
        payload_type: PayloadProtocolIdentifier,
    ) -> bool {
        self.counts_toward_buffer(payload_type)
            && self
                .streams
                .get(&stream_id)
                .is_some_and(|stream| stream.generation == generation)
    }

    /// A positive deadline can expire at any time. Timed(0) and Rexmit limits
    /// instead apply when this particular DATA is considered for retransmission.
    fn retransmission_policy_exhausted(
        &self,
        c: &ChunkPayloadData,
        now: Instant,
        is_candidate: bool,
    ) -> bool {
        if !self.use_forward_tsn {
            return false;
        }
        match c.reliability {
            MessageReliability::Reliable => false,
            MessageReliability::Timed { deadline } => {
                now >= deadline && (Some(deadline) != c.created_at || is_candidate)
            }
            // RFC 7496 3.1: the limit excludes the first transmission and counts
            // both fast and timer-based retries. nsent includes that first send.
            MessageReliability::Rexmit { max_retransmits } => {
                is_candidate && c.nsent > max_retransmits
            }
        }
    }

    fn abandon_retransmit_candidate(&mut self, tsn: u32, now: Instant) -> Result<bool> {
        let c = self
            .inflight_queue
            .get(tsn)
            .ok_or_else(|| Error::OtherSctpErr("missing retransmission candidate".into()))?;
        if !self.retransmission_policy_exhausted(c, now, true) {
            return Ok(false);
        }
        let message = MessageToAbandon {
            id: c.message_id.ok_or_else(|| {
                Error::OtherSctpErr("outbound DATA has no message identity".into())
            })?,
            sent_tsn: Some(tsn),
        };
        if self.abandon_message(message)? {
            self.on_messages_abandoned(now);
        }
        Ok(true)
    }

    /// Select identities without changing ACK, retry or buffer state. Only a
    /// fragment selected for recovery can exhaust that message's retry budget.
    fn unretransmittable_messages(
        &self,
        now: Instant,
        is_candidate: impl Fn(&ChunkPayloadData) -> bool,
    ) -> Result<Vec<MessageToAbandon>> {
        let mut messages = vec![];
        let mut selected = FxHashSet::default();
        for &tsn in &self.inflight_queue.sorted {
            let c = self
                .inflight_queue
                .get(tsn)
                .ok_or_else(|| Error::OtherSctpErr("missing inflight message fragment".into()))?;
            if c.is_outstanding()
                && self.retransmission_policy_exhausted(c, now, is_candidate(c))
                && let Some(id) = c.message_id
                && selected.insert(id)
            {
                messages.push(MessageToAbandon {
                    id,
                    sent_tsn: Some(tsn),
                });
            }
        }
        Ok(messages)
    }

    /// RFC 3758 A2/A3: abandon all fragments by identity, including Gap-ACKed
    /// siblings and an unsent tail. Each payload is released at most once.
    /// FORWARD TSN and timers are updated after the complete operation.
    fn abandon_message(&mut self, message: MessageToAbandon) -> Result<bool> {
        let whole_tsn = message.sent_tsn.filter(|&tsn| {
            self.inflight_queue.get(tsn).is_some_and(|c| {
                c.message_id == Some(message.id) && c.beginning_fragment && c.ending_fragment
            })
        });
        let mut inflight = whole_tsn.map_or_else(
            || self.inflight_queue.message_tsns(message.id),
            |tsn| vec![tsn],
        );
        let mut released_per_stream = FxHashMap::default();
        let mut changed = false;
        // Prepare TX state before retiring a pending tail. Even when its sent
        // prefix was cumulatively ACKed, it still belongs to the active SSN.
        let tail_state = if let Some(c) = self.pending_queue.peek()
            && c.message_id == Some(message.id)
            && !c.beginning_fragment
        {
            let mut tx = self
                .transmit_streams
                .get(&c.stream_identifier)
                .copied()
                .ok_or_else(|| Error::OtherSctpErr("missing transmit stream".into()))?;
            let ssn = tx.abandon_tail(message.id)?;
            Some((c.stream_identifier, tx, ssn))
        } else {
            None
        };
        let tail = self.pending_queue.drain_message(message.id)?;
        if let Some((si, tx, _)) = tail_state {
            self.transmit_streams.insert(si, tx);
        }
        for mut c in tail {
            if let Some((_, _, ssn)) = tail_state {
                c.stream_sequence_number = ssn;
                c.tsn = self.generate_next_tsn();
                inflight.push(c.tsn);
                self.inflight_queue.push_no_check(c);
            } else {
                if self.is_buffered_stream_data(&c) {
                    *released_per_stream.entry(c.stream_identifier).or_default() +=
                        c.user_data.len() as i64;
                }
                changed = true;
            }
        }
        for tsn in inflight {
            if let Some(c) = self.inflight_queue.get_mut(tsn) {
                changed |= !c.abandoned();
                c.mark_abandoned();
                let (si, generation) = (c.stream_identifier, c.stream_generation);
                let payload_type = c.payload_type;
                let released = self.inflight_queue.release_payload(tsn) as i64;
                if released > 0 && self.counts_for_stream(si, generation, payload_type) {
                    *released_per_stream.entry(si).or_default() += released;
                }
            }
        }
        self.release_stream_buffers(&released_per_stream);
        Ok(changed)
    }

    fn fail_message_queue(&mut self, err: Error) {
        error!("[{}] inconsistent message queue: {err}", self.side);
        if let Err(err) = self.close(AssociationError::TransportError) {
            error!("[{}] failed to close association: {err}", self.side);
        }
        self.control_queue.clear();
        self.drain();
    }

    /// Whether `close()` ended the association: it is CLOSED and `Drained` has been emitted.
    ///
    /// A new server association is CLOSED too, waiting for its first INIT, but not drained. A
    /// `shutdown()` emits `Drained` before the SHUTDOWN exchange that still needs inbound packets.
    fn closed_by_close(&self) -> bool {
        self.drained && self.state() == AssociationState::Closed
    }

    /// Tells the owner to remove the association. Only the first call does: a second `Drained`
    /// would have the endpoint remove a handle it no longer holds.
    fn drain(&mut self) {
        if !self.drained {
            self.drained = true;
            self.endpoint_events.push_back(EndpointEventInner::Drained);
        }
    }

    fn on_messages_abandoned(&mut self, now: Instant) {
        self.clear_idle_congestion_credit();
        self.advance_peer_ack_point();
        // RFC 3758 C5: recovery must continue even with no DATA left to retry.
        if sna32gt(
            self.advanced_peer_tsn_ack_point,
            self.cumulative_tsn_ack_point,
        ) {
            self.timers
                .start_if_idle(Timer::T3RTX, now, self.rto_mgr.get_rto());
        }
    }

    fn abandon_unretransmittable_messages(
        &mut self,
        now: Instant,
        is_candidate: impl Fn(&ChunkPayloadData) -> bool,
    ) -> Result<()> {
        let mut changed = false;
        for message in self.unretransmittable_messages(now, is_candidate)? {
            changed |= self.abandon_message(message)?;
        }
        if changed {
            self.on_messages_abandoned(now);
        }
        Ok(())
    }

    /// An unstarted message can be dropped without assigning SSNs or TSNs.
    /// A selected fragment tail instead needs the whole-message abandonment path.
    /// Timed(0) permits first transmissions until an actual retry is considered.
    fn pending_message_expired(&self, c: &ChunkPayloadData, now: Instant) -> bool {
        c.reliability.deadline() != c.created_at && self.timed_data_expired(c, now)
    }

    fn pending_tail_expiry(&self) -> Option<Instant> {
        let chunk = self.pending_queue.peek()?;
        if !self.use_forward_tsn || chunk.beginning_fragment {
            return None;
        }
        // Timed(0) still permits the initial transmission of every fragment.
        chunk
            .reliability
            .deadline()
            .filter(|&deadline| Some(deadline) != chunk.created_at)
    }

    fn abandon_pending_message(&mut self, now: Instant) -> Result<()> {
        let message = self.pending_message_to_abandon()?;
        if self.abandon_message(message)? {
            self.on_messages_abandoned(now);
        }
        Ok(())
    }

    fn pending_message_to_abandon(&self) -> Result<MessageToAbandon> {
        Ok(MessageToAbandon {
            id: self
                .pending_queue
                .peek()
                .and_then(|c| c.message_id)
                .ok_or_else(|| {
                    Error::OtherSctpErr("outbound DATA has no message identity".into())
                })?,
            sent_tsn: None,
        })
    }

    /// pop_pending_data_chunks_to_send pops chunks from the pending queues as many as
    /// the cwnd and rwnd allows to send.
    fn pop_pending_data_chunks_to_send(
        &mut self,
        now: Instant,
    ) -> (Vec<ChunkPayloadData>, Vec<u16>) {
        let mut chunks = vec![];
        let mut sis_to_reset = vec![]; // stream identifiers to reset
        if !self.pending_queue.is_empty() {
            // Evaluate the procedure gate once per drain. Leave excess reset
            // markers queued so the padded RE-CONFIG stays within the MTU.
            let can_start_reconfig = self.can_start_reconfig();
            let max_reset_streams = (self
                .mtu
                .min(COMMON_HEADER_SIZE + u16::MAX as u32)
                .saturating_sub(COMMON_HEADER_SIZE + 20)
                / 4
                * 2)
            .max(1) as usize;
            // RFC 4960 sec 6.1.  Transmission of DATA Chunks
            //   A) At any given time, the data sender MUST NOT transmit new data to
            //      any destination transport address if its peer's rwnd indicates
            //      that the peer has no buffer space (i.e., rwnd is 0; see Section
            //      6.2.1).  However, regardless of the value of rwnd (including if it
            //      is 0), the data sender can always have one DATA chunk in flight to
            //      the receiver if allowed by cwnd (see rule B, below).

            loop {
                if can_start_reconfig {
                    while sis_to_reset.len() < max_reset_streams {
                        let Some(reset) = self.pending_queue.pop_ready_reset() else {
                            break;
                        };
                        sis_to_reset.push(reset.stream_identifier);
                    }
                }
                // Freeze the wire boundary before sending later DATA.
                if !sis_to_reset.is_empty() {
                    break;
                }
                let Some(c) = self.pending_queue.peek() else {
                    break;
                };
                let (beginning_fragment, unordered, data_len) =
                    (c.beginning_fragment, c.unordered, c.user_data.len());

                if data_len == 0 {
                    self.fail_message_queue(Error::OtherSctpErr(
                        "outbound DATA has no user data".into(),
                    ));
                    return (vec![], vec![]);
                }

                // RFC 3758 timed reliability: a message whose lifetime has run
                // out must be abandoned even if it was never transmitted. Doing
                // this here, ahead of the window checks and before a TSN is
                // allocated, means there is no gap for the peer to reconcile and
                // no ForwardTSN to send.
                if self.pending_message_expired(c, now) {
                    if let Err(error) = self.abandon_pending_message(now) {
                        self.fail_message_queue(error);
                        return (vec![], vec![]);
                    }
                    continue;
                }

                // RFC 9260 section 6.1 C gives retransmissions priority over new DATA.
                if self.inflight_queue.has_retries()
                    || self.inflight_queue.flight_size() + c.padded_size() > self.cwnd as usize
                {
                    break;
                }

                if data_len > self.rwnd as usize {
                    break; // no more rwnd
                }

                match self.move_pending_data_chunk_to_inflight_queue(
                    beginning_fragment,
                    unordered,
                    now,
                ) {
                    Ok(chunk) => {
                        self.rwnd -= data_len as u32;
                        chunks.push(chunk);
                    }
                    Err(err) => {
                        self.fail_message_queue(err);
                        return (vec![], vec![]);
                    }
                }
            }

            // the data sender can always have one DATA chunk in flight to the receiver
            if chunks.is_empty() && sis_to_reset.is_empty() && self.inflight_queue.is_empty() {
                // Send zero window probe
                if let Some(c) = self.pending_queue.peek() {
                    let (beginning_fragment, unordered) = (c.beginning_fragment, c.unordered);

                    match self.move_pending_data_chunk_to_inflight_queue(
                        beginning_fragment,
                        unordered,
                        now,
                    ) {
                        Ok(chunk) => {
                            if self.rwnd < chunk.user_data.len() as u32 {
                                self.zero_window_probe = Some(chunk.tsn);
                            }
                            chunks.push(chunk);
                        }
                        Err(err) => {
                            self.fail_message_queue(err);
                            return (vec![], vec![]);
                        }
                    }
                }
            }
        }

        (chunks, sis_to_reset)
    }

    /// bundle_data_chunks_into_packets packs DATA chunks into packets. It tries to bundle
    /// DATA chunks into a packet so long as the resulting packet size does not exceed
    /// the path MTU.
    fn bundle_data_chunks_into_packets(
        &self,
        chunks: Vec<ChunkPayloadData>,
        raw_packets: &mut Vec<Bytes>,
    ) {
        // RFC 4960 sec 6.1.  Transmission of DATA Chunks
        //   Multiple DATA chunks committed for transmission MAY be bundled in a
        //   single packet.  Furthermore, DATA chunks being retransmitted MAY be
        //   bundled with new DATA chunks, as long as the resulting packet size
        //   does not exceed the path MTU.
        //
        // Marshal each bundle straight into `raw_packets` from the borrowed
        // chunks: no intermediate `Vec<Packet>`, no `Box<dyn Chunk>` per chunk.
        // The chunks are already retained in the in-flight queue, so this send
        // copy is throwaway.
        if chunks.is_empty() {
            return;
        }
        let common_header = CommonHeader {
            verification_tag: self.peer_verification_tag,
            source_port: self.source_port,
            destination_port: self.destination_port,
        };

        // First pass: split the chunks into MTU-bounded datagrams and total up
        // their marshalled (4-byte-padded) length. The whole burst is then
        // written into ONE buffer and `split_to` hands out each datagram as a
        // zero-copy `Bytes` view sharing that single allocation — one malloc per
        // burst instead of one per packet on the hot send path. The bundle
        // boundaries are computed once here and reused below, so the MTU-split
        // rule lives in exactly one place.
        let hdr = COMMON_HEADER_SIZE as usize;
        let mut bundles: Vec<(usize, usize)> = Vec::new();
        let mut total_len = 0usize;
        let mut bundle_start = 0;
        let mut bundle_len = hdr;
        for (i, chunk) in chunks.iter().enumerate() {
            // Marshalled chunk size: header + payload, padded up to the SCTP
            // 4-byte boundary. Bundle decisions must use this wire size —
            // deciding on raw payload sizes admitted bundles that marshalled
            // past the MTU (e.g. payloads of 1147 + 16 pass a payload-only
            // check at an MTU of 1191 but serialize to a 1208-byte packet).
            let wire = chunk.padded_size();
            // Close the current bundle before a chunk whose padded wire size
            // would push the datagram past the MTU.
            if bundle_len + wire > self.mtu as usize && i > bundle_start {
                bundles.push((bundle_start, i));
                total_len += bundle_len;
                bundle_start = i;
                bundle_len = hdr;
            }
            bundle_len += wire;
        }
        bundles.push((bundle_start, chunks.len()));
        total_len += bundle_len;

        // Second pass: marshal each datagram into the shared buffer.
        let mut buf = BytesMut::with_capacity(total_len);
        for (start, end) in bundles {
            match Packet::write_framed(
                &common_header,
                chunks[start..end].iter().map(|c| c as &dyn Chunk),
                &mut buf,
            ) {
                Ok(_) => {
                    let plen = buf.len();
                    raw_packets.push(buf.split_to(plen).freeze());
                }
                Err(_) => {
                    warn!("[{}] failed to serialize a DATA packet", self.side);
                    buf.clear();
                }
            }
        }
    }

    /// generate_next_tsn returns the my_next_tsn and increases it. The caller should hold the lock.
    fn generate_next_tsn(&mut self) -> u32 {
        let tsn = self.my_next_tsn;
        self.my_next_tsn = self.my_next_tsn.wrapping_add(1);
        tsn
    }

    /// generate_next_rsn returns the my_next_rsn and increases it. The caller should hold the lock.
    fn generate_next_rsn(&mut self) -> u32 {
        let rsn = self.my_next_rsn;
        self.my_next_rsn = self.my_next_rsn.wrapping_add(1);
        rsn
    }

    /// Builds the SACK, keeping the gap blocks nearest the cumulative TSN and then the repeats
    /// that fit, so the packet carrying it stays within the MTU.
    fn create_selective_ack_chunk(&mut self) -> ChunkSelectiveAck {
        let fixed = COMMON_HEADER_SIZE as usize + CHUNK_HEADER_SIZE + SELECTIVE_ACK_HEADER_SIZE;
        let room = (self.mtu as usize).saturating_sub(fixed) / 4;
        let gap_ack_blocks = self
            .payload_queue
            .get_gap_ack_blocks(self.peer_last_tsn, room);
        let mut duplicate_tsn = self.payload_queue.pop_duplicates();
        duplicate_tsn.truncate(room - gap_ack_blocks.len());
        let window = self.get_my_receiver_window_credit();
        self.advertised_window = Some(window);
        ChunkSelectiveAck {
            cumulative_tsn_ack: self.peer_last_tsn,
            advertised_receiver_window_credit: window,
            gap_ack_blocks,
            duplicate_tsn,
        }
    }

    /// Record an abandoned chunk into the forward-TSN stream map (RFC 3758 C4),
    /// called from the two C2 loops as `advanced_peer_tsn_ack_point` advances
    /// over each newly-abandoned in-flight chunk. Only *ordered* streams are
    /// tracked: the receiver ignores the per-stream SSN list for unordered
    /// chunks (it advances purely by `new_cumulative_tsn`). Keeps the greatest
    /// SSN seen per stream, which is the value RFC 3758 C4 requires to report.
    ///
    /// A stream's entry may briefly outlive the chunk that set it (until the
    /// window closes and the map is cleared), so a stale SSN can be re-reported;
    /// that is safe because the receiver only advances a stream forward and the
    /// SSN always corresponds to a really-abandoned chunk. The `u16` SSN compare
    /// (`sna16lt`) is sound because the window span is bounded by rwnd — a
    /// stream cannot lap the full 65536-sequence space before the window closes.
    fn note_abandoned_for_forward_tsn(&mut self, unordered: bool, si: u16, ssn: u16) {
        if unordered {
            return;
        }
        self.fwd_tsn_stream_map
            .entry(si)
            .and_modify(|cur| {
                if sna16lt(*cur, ssn) {
                    *cur = ssn;
                }
            })
            .or_insert(ssn);
    }

    /// Test-only observer for the incremental forward-TSN stream map, so the
    /// endpoint tests can assert it is cleared once the forward-TSN window
    /// closes (the C1/C3 clear paths, which the unit tests can't reach).
    #[cfg(test)]
    pub(crate) fn fwd_tsn_stream_map_is_empty(&self) -> bool {
        self.fwd_tsn_stream_map.is_empty()
    }

    #[cfg(test)]
    pub(crate) fn expected_reset_sequence(&self) -> u32 {
        self.peer_last_rsn.wrapping_add(1)
    }

    /// create_forward_tsn generates ForwardTSN chunk.
    /// This method will be be called if use_forward_tsn is set to false.
    fn create_forward_tsn(&self) -> ChunkForwardTsn {
        // RFC 3758 Sec 3.5 C4: report, once per ordered stream, the greatest
        // stream-sequence-number among abandoned chunks in the forward-TSN
        // window. This is maintained incrementally in `fwd_tsn_stream_map` (see
        // its declaration and the two C2 loops that feed it), so we no longer
        // rescan `(cumulative_tsn_ack_point, advanced_peer_tsn_ack_point]` with
        // a per-TSN hashmap probe on every FORWARD-TSN — that scan was O(rwnd)
        // (~1000 probes/call for a 1 MB window) and dominated the send profile.
        let mut fwd_tsn = ChunkForwardTsn {
            new_cumulative_tsn: self.advanced_peer_tsn_ack_point,
            streams: Vec::with_capacity(self.fwd_tsn_stream_map.len()),
        };
        for (si, ssn) in &self.fwd_tsn_stream_map {
            fwd_tsn.streams.push(ChunkForwardTsnStream {
                identifier: *si,
                sequence: *ssn,
            });
        }
        // `trace!` evaluates its arguments lazily, so the stream list is only
        // formatted when trace logging is enabled -- no per-FORWARD-TSN string
        // allocation on the hot send path (this fires often for PR-SCTP data
        // channels, which is exactly where it was showing up in profiles).
        trace!(
            "[{}] building fwd_tsn: newCumulativeTSN={} cumTSN={} streams={:?}",
            self.side, fwd_tsn.new_cumulative_tsn, self.cumulative_tsn_ack_point, fwd_tsn.streams
        );

        fwd_tsn
    }

    /// Move the chunk peeked with self.pending_queue.peek() to the inflight_queue.
    fn move_pending_data_chunk_to_inflight_queue(
        &mut self,
        beginning_fragment: bool,
        unordered: bool,
        now: Instant,
    ) -> Result<ChunkPayloadData> {
        let first = self
            .pending_queue
            .peek()
            .ok_or_else(|| Error::OtherSctpErr("missing pending DATA".into()))?;
        let si = first.stream_identifier;
        let slot = self.transmit_streams.get_mut(&si);
        let mut tx = slot.as_deref().copied().unwrap_or_default();
        let ssn = tx.assign_ssn(first)?;
        if let Some(mut c) = self.pending_queue.pop(beginning_fragment, unordered) {
            if let Some(slot) = slot {
                *slot = tx;
            } else {
                self.transmit_streams.insert(si, tx);
            }
            c.stream_sequence_number = ssn;
            c.tsn = self.generate_next_tsn();

            // RTT baseline only; maxPacketLifeTime measures from `created_at`.
            c.since = Some(now);
            c.nsent = 1; // being sent for the first time

            trace!(
                "[{}] sending ppi={} tsn={} ssn={} sent={} len={} ({},{})",
                self.side,
                c.payload_type as u32,
                c.tsn,
                c.stream_sequence_number,
                c.nsent,
                c.user_data.len(),
                c.beginning_fragment,
                c.ending_fragment
            );

            self.inflight_queue.push_no_check(c.clone());

            Ok(c)
        } else {
            Err(Error::OtherSctpErr("failed to pop pending DATA".into()))
        }
    }

    /// Queues an outgoing stream-reset marker (RFC 6525). Its retransmission
    /// timer starts when the RE-CONFIG request is emitted, not when queued.
    pub(crate) fn send_reset_request(
        &mut self,
        _now: Instant,
        stream_identifier: StreamId,
    ) -> Result<()> {
        let state = self.state();
        if state != AssociationState::Established {
            return Err(Error::ErrResetPacketInStateNotExist);
        }
        if !self.peer_supports_reconfig {
            return Err(Error::OtherSctpErr(
                "peer does not support SCTP stream reconfiguration".into(),
            ));
        }

        self.pending_queue
            .push_reset(ResetMarker { stream_identifier })?;
        self.awake_write_loop();

        Ok(())
    }

    /// Allocate an identity before consuming input or changing stream state.
    pub(crate) fn allocate_message_id(&mut self) -> Result<MessageId> {
        let state = self.state();
        if state != AssociationState::Established {
            return Err(Error::ErrPayloadDataStateNotExist);
        }

        let id = MessageId::new(self.next_message_id)
            .ok_or_else(|| Error::OtherSctpErr("message identity exhausted".into()))?;
        // MessageId::new has already checked that this increment cannot overflow.
        self.next_message_id += 1;
        Ok(id)
    }

    /// send_payload_data sends the data chunks with their allocated identity.
    ///
    /// The queueing instant is already recorded on each chunk by `Stream::packetize`, so this
    /// does not need one of its own.
    pub(crate) fn send_payload_data(&mut self, id: MessageId, mut chunks: Vec<ChunkPayloadData>) {
        for c in &mut chunks {
            c.message_id = Some(id);
        }
        self.pending_queue.push_message(chunks);

        self.awake_write_loop();
    }

    /// buffered_amount returns total amount (in bytes) of currently buffered user data.
    /// This is used only by testing.
    pub(crate) fn buffered_amount(&self) -> usize {
        self.pending_queue.get_num_bytes() + self.inflight_queue.get_num_bytes()
    }

    fn awake_write_loop(&self) {
        // No Op on Purpose
    }

    fn close_all_timers(&mut self) {
        // Close all retransmission & ack timers
        for timer in Timer::VALUES {
            self.timers.stop(timer);
        }
    }

    fn on_ack_timeout(&mut self) {
        trace!(
            "[{}] ack timed out (ack_state: {})",
            self.side, self.ack_state
        );
        self.stats.inc_ack_timeouts();
        self.ack_state = AckState::Immediate;
        self.awake_write_loop();
    }

    fn on_retransmission_timeout(&mut self, timer_id: Timer, n_rtos: usize, now: Instant) {
        match timer_id {
            Timer::T1Init => {
                if let Err(err) = self.send_init() {
                    debug!(
                        "[{}] failed to retransmit init (n_rtos={}): {:?}",
                        self.side, n_rtos, err
                    );
                }
            }

            Timer::T1Cookie => {
                if let Err(err) = self.send_cookie_echo() {
                    debug!(
                        "[{}] failed to retransmit cookie-echo (n_rtos={}): {:?}",
                        self.side, n_rtos, err
                    );
                }
            }

            Timer::T2Shutdown => {
                debug!(
                    "[{}] retransmission of shutdown timeout (n_rtos={})",
                    self.side, n_rtos
                );
                let state = self.state();
                match state {
                    AssociationState::ShutdownSent => {
                        self.will_send_shutdown = true;
                        self.awake_write_loop();
                    }
                    AssociationState::ShutdownAckSent => {
                        self.will_send_shutdown_ack = true;
                        self.awake_write_loop();
                    }
                    _ => {}
                }
            }

            Timer::T3RTX => {
                self.stats.inc_t3timeouts();
                self.rto_mgr.backoff();
                // Refresh before C2 or mark_all_to_retrasmit reads abandoned().
                if let Err(err) =
                    self.abandon_unretransmittable_messages(now, ChunkPayloadData::is_outstanding)
                {
                    self.fail_message_queue(err);
                    return;
                }

                // RFC 4960 sec 6.3.3
                //  E1)  For the destination address for which the timer expires, adjust
                //       its ssthresh with rules defined in Section 7.2.3 and set the
                //       cwnd <- MTU.
                // RFC 4960 sec 7.2.3
                //   When the T3-rtx timer expires on an address, SCTP should perform slow
                //   start by:
                //      ssthresh = max(cwnd/2, 4*MTU)
                //      cwnd = 1*MTU

                self.ssthresh = std::cmp::max(self.cwnd / 2, 4 * self.mtu);
                self.reset_congestion_window(self.mtu);
                if let Some(rack) = self.rack.as_mut() {
                    rack.forget_cuts();
                    self.will_send_probe = false;
                    self.timers.stop(Timer::Reorder);
                    self.timers.stop(Timer::Probe);
                }
                trace!(
                    "[{}] updated cwnd={} ssthresh={} inflight={} (RTO)",
                    self.side,
                    self.cwnd,
                    self.ssthresh,
                    self.inflight_queue.get_num_bytes()
                );

                // RFC 3758 sec 3.5
                //  A5) Any time the T3-rtx timer expires, on any destination, the sender
                //  SHOULD try to advance the "Advanced.Peer.Ack.Point" by following
                //  the procedures outlined in C2 - C5.
                if self.use_forward_tsn {
                    self.forward_tsn_repeat_at = None;
                    self.advance_peer_ack_point();
                }

                debug!(
                    "[{}] T3-rtx timed out: n_rtos={} cwnd={} ssthresh={}",
                    self.side, n_rtos, self.cwnd, self.ssthresh
                );

                // The timeout now owns all outstanding retransmissions.
                self.unchecked_retries.clear();
                self.fast_retransmit = FastRetransmit::WithinWindow;
                self.inflight_queue.mark_all_to_retrasmit();
                self.t3_retransmit_pending = true;
                self.awake_write_loop();
            }

            Timer::Reconfig => {
                self.will_retransmit_reconfig = true;
                self.awake_write_loop();
            }

            _ => {}
        }
    }

    fn on_retransmission_failure(&mut self, id: Timer) {
        match id {
            // RFC 9260 §5.1 steps 2 and 3: after 'Max.Init.Retransmits' the endpoint "MUST abort
            // the initialization process and report the error to the SCTP user".
            Timer::T1Init | Timer::T1Cookie => {
                error!("[{}] retransmission failure: {id:?}", self.side);
                let failed = if id == Timer::T1Init {
                    Error::ErrHandshakeInitAck
                } else {
                    Error::ErrHandshakeCookieEcho
                };
                let reason = AssociationError::HandshakeFailed(failed.to_string());
                self.error = Some(reason.clone());
                if let Err(err) = self.close(reason) {
                    error!("[{}] failed to close association: {err}", self.side);
                }
            }

            // RFC 9260 §9.2: once SHUTDOWN or SHUTDOWN ACK has been sent 'Association.Max.Retrans'
            // times, the endpoint "SHOULD destroy the TCB".
            Timer::T2Shutdown => {
                error!("[{}] retransmission failure: T2-shutdown", self.side);
                if let Err(err) = self.close(AssociationError::TimedOut) {
                    error!("[{}] failed to close association: {err}", self.side);
                }
            }

            Timer::T3RTX => {
                // Only an explicit T3 limit can expire. Leaving the association open
                // without a running timer would strand outstanding reliable DATA.
                if let Err(err) = self.close(AssociationError::TimedOut) {
                    error!(
                        "[{}] failed to close association after DATA timeout: {err}",
                        self.side
                    );
                }
            }

            Timer::Reconfig => {
                if let Err(err) = self.close(AssociationError::TimedOut) {
                    error!(
                        "[{}] failed to close association after reset timeout: {err}",
                        self.side
                    );
                }
            }

            _ => {}
        }
    }

    /// Whether no timers are running
    #[cfg(test)]
    pub(crate) fn is_idle(&self) -> bool {
        Timer::VALUES
            .iter()
            //.filter(|&&t| t != Timer::KeepAlive && t != Timer::PushNewCid)
            .filter_map(|&t| Some((t, self.timers.get(t)?)))
            .min_by_key(|&(_, time)| time)
            //.map_or(true, |(timer, _)| timer == Timer::Idle)
            .is_none()
    }
}
