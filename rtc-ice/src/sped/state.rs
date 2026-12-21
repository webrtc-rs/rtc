use super::incoming::Received;
use super::outgoing::SpedAttributes;
use super::pending::{PendingPackets, Removed};
use stun::dtls_in_stun::{AckList, DtlsPacket, EmbeddedDtls, PacketDigest};

/// How the caller, having read both session descriptions, wants SPED run. An agent whose
/// caller neither prepares an offer nor starts SPED sends and reads no SPED attribute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SpedMode {
    /// Both peers advertised SPED: embed and acknowledge from the first check, and never read
    /// a message without SPED attributes as the peer turning it off.
    Agreed,
    /// Non-standard interoperability mode. Probe without SDP agreement, contrary to
    /// draft-hancke-webrtc-sped-01 §3.3.2.1. Use only with peers known to support
    /// this behavior. For draft negotiation, start [`Self::Agreed`] only after
    /// both descriptions advertise `sped`.
    InBand,
}

/// What happens, when the caller's handshake completes, to its packets the peer has not yet
/// acknowledged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PendingAtConclusion {
    /// Keep embedding them until they are acknowledged or a pair is selected: the peer still
    /// needs them (a DTLS 1.2 server's last flight, any DTLS 1.3 final flight).
    Deliver,
    /// Drop them: the peer has already completed (a DTLS 1.2 client).
    Discard,
}

/// What SPED has done on this agent so far.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SpedStatus {
    /// SPED was never started.
    NotStarted,
    /// In-band SPED ended: the peer's first authenticated message carried no SPED attribute.
    PeerDidNotRespond,
    /// Active or ended, and no DTLS packet has crossed in STUN.
    NothingEmbedded,
    /// A DTLS packet crossed in STUN: one arrived embedded, or the peer acknowledged one
    /// this agent embedded.
    Embedded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OffReason {
    NotStarted,
    PeerDidNotRespond,
}

/// Whether a DTLS packet has crossed in STUN; never goes back to `NothingEmbedded`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum History {
    NothingEmbedded,
    Embedded,
}

impl History {
    /// The history after a message from the peer that acknowledged `removed` of our packets
    /// and embedded `delivered`.
    fn after(self, removed: Removed, delivered: Option<&DtlsPacket>) -> Self {
        match (self, removed, delivered) {
            (Self::NothingEmbedded, Removed::None, None) => Self::NothingEmbedded,
            (Self::Embedded, _, _) | (_, Removed::Any, _) | (_, _, Some(_)) => Self::Embedded,
        }
    }
}

/// An input to [`SpedState::on`].
#[derive(Debug)]
pub(crate) enum Input {
    Start(SpedMode),
    /// The caller's new flight, replacing any pending packets.
    Flight(Vec<DtlsPacket>),
    /// An authenticated Binding message's SPED attributes.
    Received(Received),
    /// A DTLS packet the caller received outside STUN, to acknowledge.
    ReceivedDirect(PacketDigest),
    PairSelected,
    /// The caller's handshake completed.
    Conclude(PendingAtConclusion),
    /// The peer's handshake completed too: what is left of the last flight need not arrive.
    DiscardPending,
}

/// What the agent must do after a transition.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Effect {
    /// Surface a packet that arrived embedded.
    Deliver(DtlsPacket),
    /// Send these packets on the direct path.
    SendDirect(Vec<DtlsPacket>),
    /// A new flight waits to be embedded: run a check soon rather than at the next pacing slot.
    CheckSoon,
}

/// The SPED phase of one agent. Each variant holds only what that phase uses.
#[derive(Debug)]
pub(crate) enum SpedState {
    Off(OffReason),
    /// In-band: embedding before the peer has shown it speaks SPED.
    Tentative {
        pending: PendingPackets,
        acks: AckList,
    },
    Embedding {
        pending: PendingPackets,
        acks: AckList,
        history: History,
    },
    /// The caller's handshake completed; its last packets still ride checks until acknowledged.
    Draining {
        pending: PendingPackets,
        acks: AckList,
        history: History,
    },
    /// A pair is selected: acknowledge and accept embedded packets, embed none.
    Direct {
        acks: AckList,
        history: History,
    },
    /// Done: embed nothing; accept embedded packets and acknowledge them until the peer stops
    /// embedding (draft -01 §4.3, §4.5). `acks` is what is still owed; empty, nothing is.
    Concluded {
        history: History,
        acks: AckList,
    },
}

impl Default for SpedState {
    fn default() -> Self {
        Self::Off(OffReason::NotStarted)
    }
}

impl SpedState {
    /// The transition for `input`, and the effects the agent must then perform.
    pub(crate) fn on(self, input: Input) -> (Self, Vec<Effect>) {
        match input {
            Input::Start(mode) => (self.started(mode), vec![]),
            Input::Flight(packets) => self.on_flight(packets),
            Input::Received(received) => self.on_received(received),
            Input::ReceivedDirect(digest) => (self.acknowledged(digest), vec![]),
            Input::PairSelected => self.on_pair_selected(),
            Input::Conclude(leftover) => self.concluded(leftover),
            Input::DiscardPending => (self.discarded(), vec![]),
        }
    }

    /// The summary [`SpedStatus`] reports.
    pub(crate) fn status(&self) -> SpedStatus {
        match self {
            Self::Off(OffReason::NotStarted) => SpedStatus::NotStarted,
            Self::Off(OffReason::PeerDidNotRespond) => SpedStatus::PeerDidNotRespond,
            Self::Tentative { .. } => SpedStatus::NothingEmbedded,
            Self::Embedding { history, .. }
            | Self::Draining { history, .. }
            | Self::Direct { history, .. }
            | Self::Concluded { history, .. } => match history {
                History::NothingEmbedded => SpedStatus::NothingEmbedded,
                History::Embedded => SpedStatus::Embedded,
            },
        }
    }

    /// Takes the attributes for the next outgoing Binding message, advancing the rotation of
    /// pending packets. While SPED is active this always includes an acknowledgement, possibly
    /// empty, so the peer never reads the message as SPED being off.
    pub(crate) fn next_attributes(&mut self) -> SpedAttributes {
        match self {
            Self::Tentative { pending, acks }
            | Self::Embedding { pending, acks, .. }
            | Self::Draining { pending, acks, .. } => SpedAttributes::Embed {
                acks: acks.clone(),
                candidates: pending.rotation(),
                budget: usize::MAX,
            },
            Self::Direct { acks, .. } => SpedAttributes::Acknowledge(acks.clone()),
            Self::Concluded { acks, .. } if acks.iter().next().is_some() => {
                SpedAttributes::Acknowledge(acks.clone())
            }
            Self::Off(_) | Self::Concluded { .. } => SpedAttributes::Nothing,
        }
    }

    fn started(self, mode: SpedMode) -> Self {
        match (self, mode) {
            (Self::Off(OffReason::NotStarted), SpedMode::Agreed) => Self::Embedding {
                pending: PendingPackets::default(),
                acks: AckList::default(),
                history: History::NothingEmbedded,
            },
            (Self::Off(OffReason::NotStarted), SpedMode::InBand) => Self::Tentative {
                pending: PendingPackets::default(),
                acks: AckList::default(),
            },
            (
                state @ (Self::Off(OffReason::PeerDidNotRespond)
                | Self::Tentative { .. }
                | Self::Embedding { .. }
                | Self::Draining { .. }
                | Self::Direct { .. }
                | Self::Concluded { .. }),
                SpedMode::Agreed | SpedMode::InBand,
            ) => state,
        }
    }

    fn on_flight(self, packets: Vec<DtlsPacket>) -> (Self, Vec<Effect>) {
        let pending = PendingPackets::new(packets);
        let embed = if pending.is_empty() {
            vec![]
        } else {
            vec![Effect::CheckSoon]
        };
        match self {
            Self::Tentative { acks, .. } => (Self::Tentative { pending, acks }, embed),
            Self::Embedding { acks, history, .. } => (
                Self::Embedding {
                    pending,
                    acks,
                    history,
                },
                embed,
            ),
            Self::Draining { acks, history, .. } if pending.is_empty() => {
                (Self::Concluded { history, acks }, vec![])
            }
            Self::Draining { acks, history, .. } => (
                Self::Draining {
                    pending,
                    acks,
                    history,
                },
                embed,
            ),
            state @ (Self::Off(_) | Self::Direct { .. } | Self::Concluded { .. }) => {
                (state, direct(pending))
            }
        }
    }

    fn on_received(self, received: Received) -> (Self, Vec<Effect>) {
        match (self, received) {
            (Self::Tentative { pending, .. }, Received::Nothing) => {
                (Self::Off(OffReason::PeerDidNotRespond), direct(pending))
            }
            (
                Self::Tentative { pending, acks },
                Received::Sped {
                    acks: peer_acks,
                    data,
                },
            ) => Self::Embedding {
                pending,
                acks,
                history: History::NothingEmbedded,
            }
            .on_sped(peer_acks, data),
            (Self::Concluded { history, .. }, Received::Nothing) => (
                Self::Concluded {
                    history,
                    acks: AckList::default(),
                },
                vec![],
            ),
            (state, Received::Nothing) => (state, vec![]),
            (state, Received::Sped { acks, data }) => state.on_sped(acks, data),
        }
    }

    fn on_sped(self, peer_acks: AckList, data: EmbeddedDtls) -> (Self, Vec<Effect>) {
        let (state, delivered) = match self {
            Self::Embedding {
                mut pending,
                mut acks,
                history,
            } => {
                let removed = pending.remove_acked(&peer_acks);
                let delivered = accept(&mut acks, data);
                let history = history.after(removed, delivered.as_ref());
                let state = Self::Embedding {
                    pending,
                    acks,
                    history,
                };
                (state, delivered)
            }
            Self::Draining {
                mut pending,
                mut acks,
                history,
            } => {
                let removed = pending.remove_acked(&peer_acks);
                let delivered = accept(&mut acks, data);
                let history = history.after(removed, delivered.as_ref());
                let state = if pending.is_empty() {
                    Self::Concluded {
                        history,
                        acks: still_owed(acks, delivered.as_ref()),
                    }
                } else {
                    Self::Draining {
                        pending,
                        acks,
                        history,
                    }
                };
                (state, delivered)
            }
            Self::Direct { mut acks, history } => {
                let delivered = accept(&mut acks, data);
                let history = history.after(Removed::None, delivered.as_ref());
                (Self::Direct { acks, history }, delivered)
            }
            Self::Concluded { history, mut acks } => {
                let delivered = accept(&mut acks, data);
                let state = Self::Concluded {
                    history: history.after(Removed::None, delivered.as_ref()),
                    acks: still_owed(acks, delivered.as_ref()),
                };
                (state, delivered)
            }
            state @ (Self::Off(_) | Self::Tentative { .. }) => (state, None),
        };
        (state, delivered.into_iter().map(Effect::Deliver).collect())
    }

    pub(crate) fn clear_acknowledgements(&mut self) {
        if let Some(acks) = self.acks_mut() {
            *acks = AckList::default();
        }
    }

    fn acknowledged(mut self, digest: PacketDigest) -> Self {
        if let Some(acks) = self.acks_mut() {
            acks.record(digest);
        }
        self
    }

    /// The acknowledgements this phase sends; none while off.
    fn acks_mut(&mut self) -> Option<&mut AckList> {
        match self {
            Self::Tentative { acks, .. }
            | Self::Embedding { acks, .. }
            | Self::Draining { acks, .. }
            | Self::Direct { acks, .. }
            | Self::Concluded { acks, .. } => Some(acks),
            Self::Off(_) => None,
        }
    }

    fn on_pair_selected(self) -> (Self, Vec<Effect>) {
        match self {
            // Unreachable from the agent, which reads the selecting message's SPED attributes
            // first: the peer never showed SPED, so this is the in-band verdict.
            Self::Tentative { pending, .. } => {
                (Self::Off(OffReason::PeerDidNotRespond), direct(pending))
            }
            Self::Embedding {
                pending,
                acks,
                history,
            } => (Self::Direct { acks, history }, direct(pending)),
            Self::Draining {
                pending,
                acks,
                history,
            } => (Self::Concluded { history, acks }, direct(pending)),
            state @ (Self::Off(_) | Self::Direct { .. } | Self::Concluded { .. }) => {
                (state, vec![])
            }
        }
    }

    fn concluded(self, leftover: PendingAtConclusion) -> (Self, Vec<Effect>) {
        let (pending, acks, history) = match self {
            // Before the in-band verdict: end SPED as the verdict would, so that the flight is
            // not embedded towards a peer that may never answer it.
            Self::Tentative { pending, .. } => {
                let effects = match leftover {
                    PendingAtConclusion::Deliver => direct(pending),
                    PendingAtConclusion::Discard => vec![],
                };
                return (Self::Off(OffReason::PeerDidNotRespond), effects);
            }
            Self::Embedding {
                pending,
                acks,
                history,
            } => (pending, acks, history),
            Self::Direct { acks, history } => return (Self::Concluded { history, acks }, vec![]),
            state @ (Self::Off(_) | Self::Draining { .. } | Self::Concluded { .. }) => {
                return (state, vec![]);
            }
        };
        let state = match (leftover, pending.is_empty()) {
            (PendingAtConclusion::Deliver, false) => Self::Draining {
                pending,
                acks,
                history,
            },
            (PendingAtConclusion::Deliver, true) | (PendingAtConclusion::Discard, _) => {
                Self::Concluded { history, acks }
            }
        };
        (state, vec![])
    }

    fn discarded(self) -> Self {
        match self {
            Self::Draining { acks, history, .. } => Self::Concluded { history, acks },
            state @ (Self::Off(_)
            | Self::Tentative { .. }
            | Self::Embedding { .. }
            | Self::Direct { .. }
            | Self::Concluded { .. }) => state,
        }
    }
}

/// Acknowledges the packet `data` embeds, if any, and returns it for delivery.
fn accept(acks: &mut AckList, data: EmbeddedDtls) -> Option<DtlsPacket> {
    match data {
        EmbeddedDtls::Packet(packet) => {
            acks.record(packet.digest());
            Some(packet)
        }
        EmbeddedDtls::Absent | EmbeddedDtls::Empty | EmbeddedDtls::Malformed => None,
    }
}

/// What a concluded agent still acknowledges after a message from the peer: the packets
/// that message embedded, and nothing once the peer embeds nothing more.
fn still_owed(acks: AckList, delivered: Option<&DtlsPacket>) -> AckList {
    match delivered {
        Some(_) => acks,
        None => AckList::default(),
    }
}

fn direct(pending: PendingPackets) -> Vec<Effect> {
    let packets = pending.into_packets();
    if packets.is_empty() {
        vec![]
    } else {
        vec![Effect::SendDirect(packets)]
    }
}
