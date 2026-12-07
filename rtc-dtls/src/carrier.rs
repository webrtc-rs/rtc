#[cfg(test)]
mod carrier_test;

use bytes::BytesMut;
use shared::{TransportContext, TransportMessage};
use std::collections::VecDeque;
use std::time::Instant;

/// Who resends a handshake flight the peer has not answered.
///
/// Exhaustive: the owner is DTLS itself or something outside it, a binary choice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeRetransmission {
    /// The DTLS retransmission timer (RFC 6347 §4.2.4), as without a carrier.
    Timer,
    /// A carrier outside DTLS, such as ICE connectivity checks under SPED, resends each flight
    /// until the peer acknowledges it. The timer is idle, and the endpoint hands the datagrams
    /// each read or connect produced to
    /// [`Endpoint::poll_handshake_flight`](crate::endpoint::Endpoint::poll_handshake_flight)
    /// instead of [`Endpoint::poll_transmit`](crate::endpoint::Endpoint::poll_transmit).
    Carrier,
}

/// The datagrams one read or connect produced for one peer, in sending order.
type HandshakeFlight = TransportMessage<Vec<BytesMut>>;

/// The endpoint's retransmission owner, with the flights only a carrier has.
pub(crate) enum Retransmission {
    Timer,
    Carrier { flights: VecDeque<HandshakeFlight> },
}

impl Retransmission {
    /// Changes the owner. Handing back to the timer returns the flights the carrier has not
    /// taken, for the endpoint to send as ordinary transmits.
    pub(crate) fn set(
        &mut self,
        owner: HandshakeRetransmission,
    ) -> Option<VecDeque<HandshakeFlight>> {
        match (std::mem::replace(self, Self::Timer), owner) {
            (Self::Timer, HandshakeRetransmission::Timer) => None,
            (Self::Timer, HandshakeRetransmission::Carrier) => {
                *self = Self::Carrier {
                    flights: VecDeque::new(),
                };
                None
            }
            (carrier @ Self::Carrier { .. }, HandshakeRetransmission::Carrier) => {
                *self = carrier;
                None
            }
            (Self::Carrier { flights }, HandshakeRetransmission::Timer) => Some(flights),
        }
    }

    /// Takes the next flight for the carrier; none under the timer.
    pub(crate) fn poll_flight(&mut self) -> Option<HandshakeFlight> {
        match self {
            Self::Timer => None,
            Self::Carrier { flights } => flights.pop_front(),
        }
    }

    /// The deadline the endpoint should report for a connection whose own timer says `timer`:
    /// none while the carrier owns retransmission.
    pub(crate) fn timer_deadline(&self, timer: Option<Instant>) -> Option<Instant> {
        match self {
            Self::Timer => timer,
            Self::Carrier { .. } => None,
        }
    }

    /// Queues the datagrams one read or connect produced: as ordinary transmits under the
    /// timer, as one flight under a carrier.
    pub(crate) fn route(
        &mut self,
        transmits: &mut VecDeque<TransportMessage<BytesMut>>,
        now: Instant,
        transport: TransportContext,
        datagrams: Vec<BytesMut>,
    ) {
        match self {
            Self::Timer => route_to(transmits, now, transport, datagrams),
            Self::Carrier { .. } if datagrams.is_empty() => {}
            Self::Carrier { flights } => flights.push_back(TransportMessage {
                now,
                transport,
                message: datagrams,
            }),
        }
    }
}

/// Queues datagrams as ordinary transmits, as without a carrier.
pub(crate) fn route_to(
    transmits: &mut VecDeque<TransportMessage<BytesMut>>,
    now: Instant,
    transport: TransportContext,
    datagrams: Vec<BytesMut>,
) {
    transmits.extend(datagrams.into_iter().map(|message| TransportMessage {
        now,
        transport,
        message,
    }));
}
