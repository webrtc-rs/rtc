//! SPED on one peer connection through its whole lifecycle: what both descriptions decide,
//! whether ICE carries the handshake, its conclusion, and the outcome that follows; plus the
//! glue that writes and reads the `sped` ICE option in session descriptions.

#[cfg(test)]
mod negotiation_test;

use crate::peer_connection::configuration::setting_engine::IceSpedMode;
use crate::peer_connection::sdp::DescriptionRole;
use crate::peer_connection::transport::dtls::role::RTCDtlsRole;
use crate::peer_connection::transport::ice::IceTransport;
use crate::peer_connection::transport::ice::ice_options::{IceOption, IceOptions};
use crate::peer_connection::transport::ice::sped::{RTCIceSpedOutcome, RTCIceSpedUnusedReason};
use dtls::config::DtlsVersion;
use ice::sped::{PendingAtConclusion, SpedMode, SpedStatus};
use sdp::description::session::SessionDescription;

/// A mode that advertises SPED.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(crate) enum ActiveMode {
    Negotiated,
    InBand,
}

/// What the peer's latest applied description said about SPED.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(crate) enum PeerSped {
    Advertised,
    NotAdvertised,
}

/// What both descriptions decided when the transports started.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(crate) enum Decision {
    /// Handshake packets ride in connectivity checks, with the agent in this mode:
    /// [`SpedMode::Agreed`] when both descriptions have `sped`, [`SpedMode::InBand`] when only
    /// ours has it and the peer's first reply decides.
    Embed(SpedMode),
    /// `Negotiated`, and the peer did not advertise `sped`.
    PeerDidNotAdvertise,
}

/// What the agent does, once our handshake completes as `role`, with our packets the peer has
/// not acknowledged. The last flight has no answer that completes a handshake, so it is still
/// delivered: the server's in DTLS 1.2, and the client's in DTLS 1.3. The other side completes
/// with the answer to its own last flight, which shows that it has arrived.
pub(crate) fn pending_at_conclusion(
    role: RTCDtlsRole,
    version: Option<DtlsVersion>,
) -> PendingAtConclusion {
    let is_client = role == RTCDtlsRole::Client;
    let client_is_last = version == Some(DtlsVersion::V1_3);
    if is_client == client_is_last {
        PendingAtConclusion::Deliver
    } else {
        PendingAtConclusion::Discard
    }
}

/// Whether ICE carries the DTLS handshake now.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(crate) enum HandshakePath {
    /// The agent embeds or still accepts embedded packets: bare DTLS before selection is
    /// taken and acknowledged, and DTLS output waits for the pair.
    Ice,
    /// As without SPED.
    Direct,
}

/// SPED on one peer connection, from configuration to the decision at transport start.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(crate) enum IceSped {
    /// The mode is [`IceSpedMode::Disabled`]: nothing is advertised, sent or read.
    Disabled,
    /// Advertised; the transports have not started. `peer` is `None` until a remote
    /// description has been applied.
    Configured {
        mode: ActiveMode,
        peer: Option<PeerSped>,
    },
    /// The transports started with this decision.
    Decided { peer: PeerSped, decision: Decision },
    /// The DTLS handshake completed under an `Embed` decision; entered once.
    Concluded { peer: PeerSped },
}

impl IceSped {
    /// SPED as `mode` configures it.
    pub(crate) fn new(mode: IceSpedMode) -> Self {
        let mode = match mode {
            IceSpedMode::Disabled => return Self::Disabled,
            IceSpedMode::Negotiated => ActiveMode::Negotiated,
            IceSpedMode::InBand => ActiveMode::InBand,
        };
        Self::Configured { mode, peer: None }
    }

    /// Records what the peer's newly applied description advertises.
    pub(crate) fn record_peer(self, options: &IceOptions) -> Self {
        let peer = if options.contains(IceOption::Sped) {
            PeerSped::Advertised
        } else {
            PeerSped::NotAdvertised
        };
        match self {
            Self::Disabled => Self::Disabled,
            Self::Configured { mode, .. } => Self::Configured {
                mode,
                peer: Some(peer),
            },
            Self::Decided { decision, .. } => Self::Decided { peer, decision },
            Self::Concluded { .. } => Self::Concluded { peer },
        }
    }

    /// Decides, once, from the configured mode and the peer's description; a peer whose
    /// description was never applied advertised nothing. Later calls keep the first decision.
    pub(crate) fn decide(self) -> Self {
        let (mode, peer) = match self {
            Self::Configured { mode, peer } => (mode, peer.unwrap_or(PeerSped::NotAdvertised)),
            Self::Disabled | Self::Decided { .. } | Self::Concluded { .. } => return self,
        };
        let decision = match (mode, peer) {
            (_, PeerSped::Advertised) => Decision::Embed(SpedMode::Agreed),
            (ActiveMode::InBand, PeerSped::NotAdvertised) => Decision::Embed(SpedMode::InBand),
            (ActiveMode::Negotiated, PeerSped::NotAdvertised) => Decision::PeerDidNotAdvertise,
        };
        Self::Decided { peer, decision }
    }

    /// Ends embedding once the DTLS handshake completed; only an `Embed` decision changes.
    pub(crate) fn concluded(self) -> Self {
        match self {
            Self::Decided {
                peer,
                decision: Decision::Embed(_),
            } => Self::Concluded { peer },
            state @ (Self::Disabled
            | Self::Configured { .. }
            | Self::Decided {
                decision: Decision::PeerDidNotAdvertise,
                ..
            }
            | Self::Concluded { .. }) => state,
        }
    }

    /// Whether ICE carries the handshake, given what the agent reports.
    pub(crate) fn handshake_path(&self, agent: SpedStatus) -> HandshakePath {
        let embedding = match self {
            Self::Decided {
                decision: Decision::Embed(_),
                ..
            }
            | Self::Concluded { .. } => true,
            Self::Disabled
            | Self::Configured { .. }
            | Self::Decided {
                decision: Decision::PeerDidNotAdvertise,
                ..
            } => false,
        };
        if embedding && agent != SpedStatus::PeerDidNotRespond {
            HandshakePath::Ice
        } else {
            HandshakePath::Direct
        }
    }

    /// The ICE options our next description of `role` lists: `sped` in every offer while
    /// configured, and in an answer only if the offer had it (draft -01 §5).
    pub(crate) fn local_ice_options(&self, role: DescriptionRole) -> IceOptions {
        let peer = match self {
            Self::Disabled => return IceOptions::default(),
            Self::Configured { peer, .. } => *peer,
            Self::Decided { peer, .. } | Self::Concluded { peer } => Some(*peer),
        };
        let mut options = IceOptions::default();
        match (role, peer) {
            (DescriptionRole::Offer, _) | (DescriptionRole::Answer, Some(PeerSped::Advertised)) => {
                options.insert(IceOption::Sped)
            }
            (DescriptionRole::Answer, None | Some(PeerSped::NotAdvertised)) => {}
        }
        options
    }

    /// The outcome to report, given what the agent has done. It no longer changes once the
    /// handshake concluded, except to record a packet that crossed in STUN after all.
    pub(crate) fn outcome(&self, agent: SpedStatus) -> RTCIceSpedOutcome {
        match self {
            Self::Disabled => RTCIceSpedOutcome::NotUsed(RTCIceSpedUnusedReason::Disabled),
            Self::Configured { .. } => RTCIceSpedOutcome::Pending,
            Self::Decided {
                decision: Decision::PeerDidNotAdvertise,
                ..
            } => RTCIceSpedOutcome::NotUsed(RTCIceSpedUnusedReason::PeerDidNotAdvertise),
            Self::Decided {
                decision: Decision::Embed(_),
                ..
            } => match agent {
                SpedStatus::PeerDidNotRespond => {
                    RTCIceSpedOutcome::NotUsed(RTCIceSpedUnusedReason::PeerDidNotRespond)
                }
                _ => RTCIceSpedOutcome::Pending,
            },
            Self::Concluded { .. } => concluded_outcome(agent),
        }
    }
}

/// The outcome once the handshake completed while embedding. The agent's status only moves
/// forward, so neither does this.
fn concluded_outcome(agent: SpedStatus) -> RTCIceSpedOutcome {
    match agent {
        SpedStatus::Embedded => RTCIceSpedOutcome::Embedded,
        SpedStatus::NothingEmbedded => RTCIceSpedOutcome::Direct,
        SpedStatus::PeerDidNotRespond => {
            RTCIceSpedOutcome::NotUsed(RTCIceSpedUnusedReason::PeerDidNotRespond)
        }
        // An agent that was never started cannot follow an `Embed` decision.
        SpedStatus::NotStarted => RTCIceSpedOutcome::Pending,
        // `SpedStatus` is foreign and non-exhaustive: a status this crate does not know yet
        // reports as not known rather than as a claim about what crossed.
        _ => RTCIceSpedOutcome::Pending,
    }
}

/// Adds our ICE options to a description of `role` we generated.
pub(crate) fn write_local_ice_options(
    ice_transport: &IceTransport,
    role: DescriptionRole,
    description: SessionDescription,
) -> SessionDescription {
    ice_transport
        .sped
        .local_ice_options(role)
        .write_to(description)
}

/// Records what a newly applied remote description advertises.
pub(crate) fn record_remote_description(
    ice_transport: &mut IceTransport,
    description: &SessionDescription,
) {
    let options = IceOptions::from_description(description);
    ice_transport.sped = ice_transport.sped.record_peer(&options);
}
