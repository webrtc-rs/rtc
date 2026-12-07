//! The SPED outcome reported on the DTLS transport.

#[cfg(doc)]
use crate::peer_connection::configuration::setting_engine::IceSpedMode;

/// Whether DTLS handshake packets rode in ICE connectivity checks, as configured by
/// [`IceSpedMode`].
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RTCIceSpedOutcome {
    /// Handshake packets were not carried in STUN, for the reason given.
    NotUsed(RTCIceSpedUnusedReason),
    /// It is not yet known: the descriptions are not both applied, or the handshake has not
    /// completed.
    Pending,
    /// The handshake completed with packets carried in STUN.
    Embedded,
    /// SPED was active, but the handshake completed on the direct path.
    Direct,
}

/// Why handshake packets were not carried in STUN.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RTCIceSpedUnusedReason {
    /// The mode is [`IceSpedMode::Disabled`].
    Disabled,
    /// [`IceSpedMode::Negotiated`], and the peer's description had no `sped` ICE option.
    PeerDidNotAdvertise,
    /// [`IceSpedMode::InBand`], and the peer's first authenticated reply carried no SPED
    /// attribute.
    PeerDidNotRespond,
}
