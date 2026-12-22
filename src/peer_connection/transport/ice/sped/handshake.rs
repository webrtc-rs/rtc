//! The DTLS handshake handed to ICE: the only SPED code that touches the DTLS transport.

use crate::peer_connection::handler::ice::IceHandlerContext;
use crate::peer_connection::message::internal::{
    DTLSMessage, RTCMessageInternal, TaggedRTCMessageInternal,
};
use crate::peer_connection::transport::dtls::DtlsTransport;
use crate::peer_connection::transport::dtls::client_start::DtlsClientStart;
use crate::peer_connection::transport::dtls::role::RTCDtlsRole;
use crate::peer_connection::transport::dtls::state::RTCDtlsTransportState;
use crate::peer_connection::transport::ice::IceTransport;
use crate::peer_connection::transport::ice::sped::negotiation::{
    Decision, HandshakePath, IceSped, pending_at_conclusion,
};
use bytes::{Bytes, BytesMut};
use dtls::carrier::HandshakeRetransmission;
use dtls::content::ContentType;
use ice::Event;
use ice::agent::TaggedEvent;
use log::{trace, warn};
use sansio::Protocol;
use shared::TransportContext;
use shared::error::Result;
use std::collections::VecDeque;
use std::time::Instant;
use stun::dtls_in_stun::DtlsPacket;

/// A bound on the DTLS records held for a pair: SCTP sends a handful before it hears back.
const MAX_HELD_WRITES: usize = 64;

/// Starts SPED on the agent if both descriptions decided so, before any check is built.
/// Returns when the DTLS handshake is to start.
pub(crate) fn start(now: Instant, ice_transport: &mut IceTransport) -> DtlsClientStart {
    ice_transport.sped = ice_transport.sped.decide();
    match ice_transport.sped {
        IceSped::Decided {
            decision: Decision::Embed(mode),
            ..
        } => {
            ice_transport.agent.start_sped(now, mode);
            DtlsClientStart::WithIce
        }
        IceSped::Disabled
        | IceSped::Configured { .. }
        | IceSped::Decided {
            decision: Decision::PeerDidNotAdvertise,
            ..
        }
        | IceSped::Concluded { .. } => DtlsClientStart::OnSelectedPair,
    }
}

/// Hands the DTLS endpoint's handshake to ICE: carrier-owned retransmission, and for a client
/// the ClientHello queued on the agent at once, before the first check is built.
pub(crate) fn start_handshake_with_ice(
    now: Instant,
    ice: &mut IceHandlerContext,
    dtls_transport: &mut DtlsTransport,
) -> Result<()> {
    let Some(endpoint) = dtls_transport.dtls_endpoint.as_mut() else {
        return Ok(());
    };
    endpoint.set_handshake_retransmission(now, HandshakeRetransmission::Carrier);
    if dtls_transport.dtls_role == RTCDtlsRole::Client
        && let Some(config) = dtls_transport.dtls_handshake_config.take()
    {
        // Always the default for the transport, to make DTLS tunneled.
        endpoint.connect(now, TransportContext::default().peer_addr, config, None)?;
    }
    carry_handshake(now, ice, dtls_transport);
    Ok(())
}

/// Runs after every datagram the pipeline reads, once ICE has carried the handshake. The
/// flights DTLS wrote in reply go to the agent before anything else can poll it, so the Binding
/// response held for an embedded packet carries the reply whatever the caller does next.
/// Retransmission goes back to the DTLS timer once ICE selects a pair, even if the handshake
/// completed first. When the handshake completes, the agent is told, once, what to do with our
/// packets still unacknowledged.
pub(crate) fn carry_handshake(
    now: Instant,
    ice: &mut IceHandlerContext,
    dtls_transport: &mut DtlsTransport,
) {
    match ice.ice_transport.sped {
        IceSped::Decided {
            decision: Decision::Embed(_),
            ..
        }
        | IceSped::Concluded { .. } => {}
        IceSped::Disabled
        | IceSped::Configured { .. }
        | IceSped::Decided {
            decision: Decision::PeerDidNotAdvertise,
            ..
        } => return,
    }
    let Some(endpoint) = dtls_transport.dtls_endpoint.as_mut() else {
        return;
    };
    while let Some(flight) = endpoint.poll_handshake_flight() {
        send_handshake_flight(flight.now, ice, flight.message);
    }
    // Only at selection: before it a retransmission has no path, even after an InBand
    // fallback, whose flight the agent sends at selection. Only the first call changes
    // anything; the timer then owns retransmission, re-armed from `now`.
    if ice
        .ice_transport
        .agent
        .get_selected_candidate_pair()
        .is_some()
    {
        endpoint.set_handshake_retransmission(now, HandshakeRetransmission::Timer);
    }
    if matches!(ice.ice_transport.sped, IceSped::Decided { .. })
        && dtls_transport.state == RTCDtlsTransportState::Connected
    {
        ice.ice_transport
            .agent
            .conclude_sped(now, pending_at_conclusion(dtls_transport.dtls_role));
        ice.ice_transport.sped = ice.ice_transport.sped.concluded();
    }
}

/// Gives the agent one DTLS handshake flight to embed. DTLS writes only records, so a datagram
/// that is not a DTLS packet is a bug there; it is dropped, as a lost datagram would be.
fn send_handshake_flight(now: Instant, ice: &mut IceHandlerContext, datagrams: Vec<BytesMut>) {
    let packets = datagrams
        .into_iter()
        .filter_map(|datagram| {
            DtlsPacket::new(datagram.freeze())
                .inspect_err(|err| warn!("dropping a datagram from DTLS ICE cannot carry: {err}"))
                .ok()
        })
        .collect();
    ice.ice_transport.agent.send_handshake_flight(now, packets);
}

/// Whether ICE carries the handshake now.
fn handshake_path(ice_transport: &IceTransport) -> HandshakePath {
    ice_transport
        .sped
        .handshake_path(ice_transport.agent.sped_status())
}

/// Takes the agent's events after it read a STUN message, while ICE carries the handshake.
/// Each embedded DTLS packet goes up to DTLS in the same read pass; the other events
/// wait in `events` for `poll_event`.
pub(crate) fn take_agent_events(
    ice_transport: &mut IceTransport,
    read_outs: &mut VecDeque<TaggedRTCMessageInternal>,
    events: &mut VecDeque<TaggedEvent>,
) {
    match handshake_path(ice_transport) {
        HandshakePath::Ice => {}
        HandshakePath::Direct => return,
    }
    while let Some(TaggedEvent { now, event, .. }) = ice_transport.agent.poll_event() {
        match event {
            Event::EmbeddedDtlsPacket(packet) => {
                read_outs.push_back(TaggedRTCMessageInternal {
                    now,
                    // Always the default for the transport, to make DTLS tunneled.
                    transport: TransportContext::default(),
                    message: RTCMessageInternal::Dtls(DTLSMessage::Raw(BytesMut::from(
                        packet.as_bytes(),
                    ))),
                });
            }
            event => events.push_back(TaggedEvent::new(now, event)),
        }
    }
}

/// A non-STUN datagram that arrived before ICE selected a pair. While ICE carries the
/// handshake, a DTLS datagram from an authenticated remote goes up to DTLS and is
/// acknowledged: the peer may have selected a pair first and sent it direct. Anything else
/// is dropped, as without SPED.
pub(crate) fn read_before_selection(
    ice_transport: &mut IceTransport,
    read_outs: &mut VecDeque<TaggedRTCMessageInternal>,
    mut msg: TaggedRTCMessageInternal,
) {
    let accepted = handshake_path(ice_transport) == HandshakePath::Ice
        && matches!(msg.message, RTCMessageInternal::Dtls(DTLSMessage::Raw(_)))
        && ice_transport
            .agent
            .is_authenticated_remote(msg.transport.peer_addr);
    if !accepted {
        trace!(
            "drop message from {:?} to {:?} before ICE connection is connected",
            msg.transport.peer_addr, msg.transport.local_addr
        );
        return;
    }
    read_direct(msg.now, ice_transport, &msg.message);
    msg.transport = TransportContext::default();
    read_outs.push_back(msg);
}

/// A message written before ICE selected a pair. While ICE carries the handshake, DTLS can
/// complete first; what it then writes (the SCTP association's first chunks) waits in `held`
/// for the pair, rather than being lost to the peer's retransmission timer. Anything else is
/// dropped, as without SPED.
pub(crate) fn write_before_selection(
    ice_transport: &IceTransport,
    held: &mut VecDeque<TaggedRTCMessageInternal>,
    msg: TaggedRTCMessageInternal,
) {
    let holds = handshake_path(ice_transport) == HandshakePath::Ice
        && matches!(msg.message, RTCMessageInternal::Dtls(_))
        && held.len() < MAX_HELD_WRITES;
    if holds {
        held.push_back(msg);
    } else {
        trace!(
            "drop message from {:?} to {:?} before ICE connection is connected",
            msg.transport.local_addr, msg.transport.peer_addr,
        );
    }
}

/// Reads a DTLS datagram that arrived outside STUN while ICE carries the handshake. A
/// handshake or ChangeCipherSpec record is acknowledged by the next checks (draft -01 §4.4).
/// Application data shows the peer's handshake completed, so a last flight of ours still
/// riding checks has arrived and stops (libwebrtc's rule).
pub(crate) fn read_direct(
    now: Instant,
    ice_transport: &mut IceTransport,
    message: &RTCMessageInternal,
) {
    let RTCMessageInternal::Dtls(DTLSMessage::Raw(datagram)) = message else {
        return;
    };
    match handshake_path(ice_transport) {
        HandshakePath::Ice => {}
        HandshakePath::Direct => return,
    }
    match datagram.first().copied().map(ContentType::from) {
        Some(ContentType::ChangeCipherSpec | ContentType::Handshake) => {
            if let Ok(packet) = DtlsPacket::new(Bytes::copy_from_slice(datagram)) {
                ice_transport
                    .agent
                    .acknowledge_direct_dtls_packet(now, &packet);
            }
        }
        Some(ContentType::ApplicationData) => ice_transport.agent.discard_handshake_flight(now),
        _ => {}
    }
}
