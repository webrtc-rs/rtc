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
        let leftover = pending_at_conclusion(dtls_transport.dtls_role, dtls_transport.version());
        ice.ice_transport.agent.conclude_sped(now, leftover);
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

/// What the first record of a DTLS datagram shows without decrypting it.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
enum FirstRecord {
    /// A part of the handshake.
    Handshake,
    /// A record with the handshake keys of DTLS 1.3, until the epochs start over from 4.
    EncryptedHandshake,
    /// Application data of DTLS 1.2.
    ApplicationData12,
    /// Anything else, such as a record with the application keys of DTLS 1.3.
    Other,
}

impl FirstRecord {
    fn of(datagram: &[u8]) -> Self {
        match datagram.first().copied() {
            // DTLS 1.3 encrypts the type, but the header has the low bits of the epoch, and epoch 2
            // is the handshake's (RFC 9147 §4 and §6.1).
            Some(0b0010_0000..=0b0011_1111) if datagram[0] & 0b11 == 2 => Self::EncryptedHandshake,
            Some(first) => match ContentType::from(first) {
                ContentType::ChangeCipherSpec | ContentType::Handshake => Self::Handshake,
                ContentType::ApplicationData => Self::ApplicationData12,
                _ => Self::Other,
            },
            None => Self::Other,
        }
    }
}

/// Reads a DTLS datagram that arrived outside STUN while ICE carries the handshake. A part of
/// the handshake is acknowledged by the next checks (draft -01 §4.4).
///
/// Application data of DTLS 1.2 shows the peer's handshake completed, so a last flight of ours
/// still riding checks has arrived and stops (libwebrtc's rule). That of DTLS 1.3 does not show it:
/// a server may send some before it has the client's last flight.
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
    let is_concluded = matches!(ice_transport.sped, IceSped::Concluded { .. });
    match FirstRecord::of(datagram) {
        // It can be application data after some key updates, and a peer that still embeds its last
        // flight gets the acknowledgement for that.
        FirstRecord::EncryptedHandshake if is_concluded => {}
        FirstRecord::Handshake | FirstRecord::EncryptedHandshake => {
            if let Ok(packet) = DtlsPacket::new(Bytes::copy_from_slice(datagram)) {
                ice_transport
                    .agent
                    .acknowledge_direct_dtls_packet(now, &packet);
            }
        }
        FirstRecord::ApplicationData12 => ice_transport.agent.discard_handshake_flight(now),
        FirstRecord::Other => {}
    }
}

#[cfg(test)]
mod tests {
    use super::FirstRecord::{self, ApplicationData12, EncryptedHandshake, Handshake, Other};

    #[test]
    fn the_first_byte_shows_what_a_datagram_is() {
        for (first, expected) in [
            (20, Handshake),
            (21, Other),
            (22, Handshake),
            (23, ApplicationData12),
            (26, Other),
            (0b0010_1110, EncryptedHandshake),
            (0b0011_0010, EncryptedHandshake),
            (0b0010_1101, Other),
            (0b0010_1111, Other),
            (0b0010_1100, Other),
        ] {
            assert_eq!(FirstRecord::of(&[first, 0]), expected, "{first}");
        }
        assert_eq!(FirstRecord::of(&[]), Other);
    }
}
