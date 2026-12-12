//! SNAP: SCTP INIT chunks exchanged in SDP, so the association starts without a handshake.
//!
//! Each peer may put its INIT in an `a=sctp-init` attribute of the data section
//! ([draft-hancke-tsvwg-snap]). Only when both did is the association started established,
//! once DTLS is up. [`SnapNegotiation`] is the one owner of where that exchange stands, and
//! [`RTCSctpSnapOutcome`] is what the application reads of it.
//!
//! [draft-hancke-tsvwg-snap]: https://datatracker.ietf.org/doc/draft-hancke-tsvwg-snap/

use crate::peer_connection::configuration::setting_engine::SctpSnapMode;
use crate::peer_connection::sdp::DescriptionRole;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use sctp::{LocalInit, RemoteInit, TransportConfig};
use sdp::MediaDescription;
use shared::error::{Error, Result};

/// The SDP attribute that carries a base64-encoded INIT chunk in the data section.
pub(crate) const ATTR_KEY_SCTP_INIT: &str = "sctp-init";

/// Whether the SCTP handshake is skipped for this transport.
///
/// Read from [`RTCSctpTransport::snap_outcome`](crate::peer_connection::transport::RTCSctpTransport::snap_outcome).
/// This reports the decision only; whether the association is up is
/// [`RTCSctpTransportState`](crate::peer_connection::transport::RTCSctpTransportState).
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RTCSctpSnapOutcome {
    /// Not decided yet: the offer and answer that start the SCTP transport have not both been
    /// applied.
    Pending,

    /// The association comes up through the SCTP handshake.
    NotNegotiated(RTCSctpSnapNotNegotiatedReason),

    /// Both descriptions carried an INIT, so the association is started from them once DTLS
    /// is up, and no SCTP handshake runs. Reported from the moment the transport starts.
    Negotiated,
}

/// Why the SCTP handshake is not skipped.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RTCSctpSnapNotNegotiatedReason {
    /// This endpoint has [`SctpSnapMode::Disabled`].
    Disabled,

    /// The remote description carried no `a=sctp-init` attribute.
    RemoteDidNotAdvertise,
}

/// The value of the `a=sctp-init` attribute this endpoint writes: its INIT chunk in base64.
///
/// Only built from a [`LocalInit`], so a description can never carry an INIT the association
/// will not be started from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SctpInitAttribute(String);

impl SctpInitAttribute {
    fn of(init: &LocalInit) -> Self {
        Self(STANDARD.encode(init.chunk_bytes()))
    }

    pub(crate) fn into_value(self) -> String {
        self.0
    }
}

/// How the transport is to bring its association up, decided when it starts.
#[derive(Debug)]
pub(crate) enum SctpStart {
    /// By the SCTP handshake, with this config.
    Handshake(TransportConfig),
    /// From the exchanged INITs once DTLS is up, with no INIT sent or accepted. The config
    /// is held for that by [`SnapNegotiation`].
    ExchangedInits,
}

/// What an association started from the exchanged INITs is built from.
pub(crate) struct AgreedInits {
    pub(crate) local: LocalInit,
    pub(crate) remote: RemoteInit,
    pub(crate) config: TransportConfig,
}

/// Whether this endpoint exchanges INITs in SDP, and if so where that exchange stands.
///
/// The INIT written is fixed when SNAP is enabled and repeated in every description that
/// carries one (draft section 5.6), so it is encoded once, as `advertised`, outside the stage.
#[derive(Debug)]
#[allow(clippy::large_enum_variant)] // One per transport, held in place
pub(crate) enum SnapNegotiation {
    /// [`SctpSnapMode::Disabled`]: nothing is written and the remote attribute is not read.
    Disabled,
    /// [`SctpSnapMode::Enabled`].
    Enabled {
        advertised: SctpInitAttribute,
        stage: SnapStage,
    },
}

/// Where an enabled exchange of INITs stands, from the first description to the started
/// association.
#[derive(Debug)]
pub(crate) enum SnapStage {
    /// The transport has not started. The two halves are independent: either peer may offer
    /// first, and an offer may be rolled back. `remote` is from the remote description last
    /// applied, if that carried one.
    Negotiating {
        local: LocalInit,
        remote: Option<RemoteInit>,
    },
    /// Both descriptions carried an INIT, and the transport is started and waits for DTLS.
    AwaitingDtls {
        local: LocalInit,
        remote: RemoteInit,
        config: TransportConfig,
    },
    /// The association was started from both INITs.
    Established { remote: RemoteInit },
    /// The remote description carried no INIT when the transport started, so the SCTP
    /// handshake runs.
    NotNegotiated,
}

impl SnapNegotiation {
    /// Whether SNAP was chosen ([`SctpSnapMode::Enabled`]).
    pub(crate) fn is_enabled(&self) -> bool {
        matches!(self, Self::Enabled { .. })
    }

    /// `config` is what the INIT advertises: it is written before the remote description is
    /// known, so only what does not depend on the negotiation.
    pub(crate) fn new(mode: SctpSnapMode, config: &TransportConfig) -> Self {
        match mode {
            SctpSnapMode::Disabled => Self::Disabled,
            SctpSnapMode::Enabled => {
                let local = LocalInit::generate(config);
                Self::Enabled {
                    advertised: SctpInitAttribute::of(&local),
                    stage: SnapStage::Negotiating {
                        local,
                        remote: None,
                    },
                }
            }
        }
    }

    /// The `a=sctp-init` value for the data section of a description this endpoint is
    /// writing, if it is to carry one.
    ///
    /// An offer carries one. An answer carries one only if the offer did, as an answer must
    /// not introduce it. Every description repeats the same INIT.
    pub(crate) fn local_sctp_init(&self, role: DescriptionRole) -> Option<SctpInitAttribute> {
        let Self::Enabled { advertised, stage } = self else {
            return None;
        };
        match stage {
            SnapStage::Negotiating { remote: None, .. } if role == DescriptionRole::Answer => None,
            SnapStage::Negotiating { .. }
            | SnapStage::AwaitingDtls { .. }
            | SnapStage::Established { .. } => Some(advertised.clone()),
            SnapStage::NotNegotiated => None,
        }
    }

    /// Reads the remote INIT from the data section of a remote description and checks it
    /// against the exchange so far. Changes nothing: the description may yet be refused for
    /// another reason, so the result is handed to [`Self::on_remote_description_applied`] once
    /// it is applied.
    ///
    /// `None` when the section carries no INIT, when this endpoint has SNAP disabled (the
    /// attribute is then not looked at, valid or not), and when there is no data section. A
    /// description without one, a rollback included, says nothing about the INIT: data
    /// sections are rejected, never removed, so a real description always has one once the
    /// transport has started.
    ///
    /// # Errors
    ///
    /// The attribute is an error when it appears twice, is not base64, or does not decode
    /// to a valid INIT chunk. Once the transport has started it is also an error to change
    /// or drop the INIT the association was agreed on, and to add one to an association
    /// that came up by handshake. Replacing the association to negotiate a new INIT is not
    /// supported.
    pub(crate) fn check_remote_sctp_init(
        &self,
        data_section: Option<&MediaDescription>,
    ) -> Result<Option<RemoteInit>> {
        let Self::Enabled { stage, .. } = self else {
            return Ok(None);
        };
        let Some(data_section) = data_section else {
            return Ok(None);
        };
        match (stage, parse_sctp_init(data_section)?) {
            (SnapStage::Negotiating { .. }, remote) => Ok(remote),
            (SnapStage::NotNegotiated, None) => Ok(None),
            (SnapStage::NotNegotiated, Some(_)) => Err(Error::ErrSDPSctpInitUnexpected),
            (
                SnapStage::AwaitingDtls { remote: agreed, .. }
                | SnapStage::Established { remote: agreed },
                Some(repeated),
            ) if *agreed == repeated => Ok(Some(repeated)),
            (SnapStage::AwaitingDtls { .. } | SnapStage::Established { .. }, _) => {
                Err(Error::ErrSDPSctpInitChanged)
            }
        }
    }

    /// Records what [`Self::check_remote_sctp_init`] found, once the remote description is
    /// applied. After the transport starts a description can only repeat what is held, so
    /// only a negotiating exchange takes it.
    pub(crate) fn on_remote_description_applied(&mut self, remote: Option<RemoteInit>) {
        let Self::Enabled {
            stage: SnapStage::Negotiating { remote: held, .. },
            ..
        } = self
        else {
            return;
        };
        *held = remote;
    }

    /// Decides how the association comes up, as the transport starts. `config` is what the
    /// association runs with, whichever way it comes up.
    pub(crate) fn on_transport_start(&mut self, config: TransportConfig) -> SctpStart {
        let Self::Enabled { stage, .. } = self else {
            return SctpStart::Handshake(config);
        };
        match std::mem::replace(stage, SnapStage::NotNegotiated) {
            SnapStage::Negotiating {
                local,
                remote: Some(remote),
            } => {
                *stage = SnapStage::AwaitingDtls {
                    local,
                    remote,
                    config,
                };
                SctpStart::ExchangedInits
            }
            SnapStage::Negotiating { remote: None, .. } | SnapStage::NotNegotiated => {
                SctpStart::Handshake(config)
            }
            // The transport starts once, so these are not reached.
            started @ (SnapStage::AwaitingDtls { .. } | SnapStage::Established { .. }) => {
                *stage = started;
                SctpStart::ExchangedInits
            }
        }
    }

    /// Moves to [`SnapStage::Established`] and hands over what to start the association
    /// from, if it waits for DTLS. `None` in every other state, so the caller may ask on each
    /// sign that DTLS is up.
    pub(crate) fn take_agreed_inits(&mut self) -> Option<AgreedInits> {
        let Self::Enabled { stage, .. } = self else {
            return None;
        };
        match std::mem::replace(stage, SnapStage::NotNegotiated) {
            SnapStage::AwaitingDtls {
                local,
                remote,
                config,
            } => {
                *stage = SnapStage::Established {
                    remote: remote.clone(),
                };
                Some(AgreedInits {
                    local,
                    remote,
                    config,
                })
            }
            current => {
                *stage = current;
                None
            }
        }
    }

    pub(crate) fn outcome(&self) -> RTCSctpSnapOutcome {
        let Self::Enabled { stage, .. } = self else {
            return RTCSctpSnapOutcome::NotNegotiated(RTCSctpSnapNotNegotiatedReason::Disabled);
        };
        match stage {
            SnapStage::Negotiating { .. } => RTCSctpSnapOutcome::Pending,
            SnapStage::AwaitingDtls { .. } | SnapStage::Established { .. } => {
                RTCSctpSnapOutcome::Negotiated
            }
            SnapStage::NotNegotiated => RTCSctpSnapOutcome::NotNegotiated(
                RTCSctpSnapNotNegotiatedReason::RemoteDidNotAdvertise,
            ),
        }
    }
}

/// The INIT a data section advertises, if it advertises one.
fn parse_sctp_init(data_section: &MediaDescription) -> Result<Option<RemoteInit>> {
    let mut attributes = data_section
        .attributes
        .iter()
        .filter(|attribute| attribute.key == ATTR_KEY_SCTP_INIT);
    let Some(attribute) = attributes.next() else {
        return Ok(None);
    };
    if attributes.next().is_some() {
        return Err(Error::ErrSDPSctpInitDuplicated);
    }
    let chunk = STANDARD
        .decode(attribute.value.as_deref().unwrap_or_default())
        .map_err(|_| Error::ErrSDPSctpInitNotBase64)?;
    RemoteInit::parse(&chunk).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A valid INIT to stand for the remote one.
    fn remote_init() -> RemoteInit {
        let init = LocalInit::generate(&TransportConfig::default());
        RemoteInit::parse(&init.chunk_bytes()).expect("a generated INIT is valid")
    }

    // A peer connection starts its transports on the first remote offer and takes no other
    // before it answers, so the offer that withdraws an INIT is only reachable here.
    #[test]
    fn an_offer_that_carries_no_init_withdraws_the_one_before_it() {
        let config = TransportConfig::default();
        let mut snap = SnapNegotiation::new(SctpSnapMode::Enabled, &config);
        snap.on_remote_description_applied(Some(remote_init()));

        // The offer was rolled back, or replaced by one without an INIT.
        snap.on_remote_description_applied(None);

        assert!(
            snap.local_sctp_init(DescriptionRole::Answer).is_none(),
            "an answer must not introduce an INIT"
        );
        assert!(matches!(
            snap.on_transport_start(config),
            SctpStart::Handshake(_)
        ));
    }

    // A remote rollback has no data section, and must not read as a dropped INIT; a data
    // section without the INIT still is one.
    #[test]
    fn a_rollback_after_the_transport_starts_is_not_a_changed_init() {
        let config = TransportConfig::default();
        let mut snap = SnapNegotiation::new(SctpSnapMode::Enabled, &config);
        snap.on_remote_description_applied(Some(remote_init()));
        snap.on_transport_start(config);

        assert_eq!(snap.check_remote_sctp_init(None), Ok(None));
        assert_eq!(
            snap.check_remote_sctp_init(Some(&MediaDescription::default())),
            Err(Error::ErrSDPSctpInitChanged)
        );
    }
}
