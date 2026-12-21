//! When the DTLS handshake starts relative to ICE.

/// The DTLS handshake MTU while handshake packets may ride in connectivity checks, leaving
/// room for the STUN message around them (draft -01 §6.1; libwebrtc and Pion use it too).
const SPED_DTLS_MTU: usize = 900;

/// When the DTLS handshake starts, and so whether ICE carries it.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(crate) enum DtlsClientStart {
    /// When the transports start, before the first connectivity check is built, so the
    /// ClientHello rides it. Flights go to ICE, which retransmits them until a pair is
    /// selected, and the handshake MTU leaves room for the STUN message around them.
    WithIce,
    /// When ICE selects a pair, as without SPED.
    OnSelectedPair,
}

impl DtlsClientStart {
    /// The handshake MTU for a DTLS configuration built for this start; `None` keeps the DTLS
    /// default.
    pub(crate) fn handshake_mtu(self) -> Option<usize> {
        match self {
            Self::WithIce => Some(SPED_DTLS_MTU),
            Self::OnSelectedPair => None,
        }
    }
}
