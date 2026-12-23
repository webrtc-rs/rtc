//! Transport statistics.
//!
//! This module contains the [`RTCTransportStats`] type which provides
//! information about the underlying transport (ICE, DTLS, SRTP).

use super::RTCStats;
use crate::peer_connection::transport::{
    RTCDtlsRole, RTCDtlsTransportState, RTCIceRole, RTCIceTransportState,
};
use serde::{Deserialize, Serialize};

/// Statistics for the transport layer.
///
/// This struct corresponds to the `RTCTransportStats` dictionary in the
/// W3C WebRTC Statistics API. It provides information about the underlying
/// transport, including ICE connectivity, DTLS security, and packet counters.
///
/// # Specification
///
/// See [RTCTransportStats](https://www.w3.org/TR/webrtc-stats/#transportstats-dict*)
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct RTCTransportStats {
    /// Base statistics fields (timestamp, type, id).
    #[serde(flatten)]
    pub stats: RTCStats,

    /// Total number of packets sent over this transport.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packets_sent: Option<u64>,

    /// Total number of packets received over this transport.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packets_received: Option<u64>,

    /// Total number of bytes sent over this transport.
    ///
    /// This includes all protocol overhead (STUN, DTLS, SRTP headers).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes_sent: Option<u64>,

    /// Total number of bytes received over this transport.
    ///
    /// This includes all protocol overhead (STUN, DTLS, SRTP headers).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes_received: Option<u64>,

    /// The ICE role of this peer.
    ///
    /// Either "controlling" or "controlled". `None` while it is not known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ice_role: Option<RTCIceRole>,

    /// The local ICE username fragment.
    ///
    /// Used to identify this peer in ICE connectivity checks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ice_local_username_fragment: Option<String>,

    /// The current state of the ICE transport. `None` before ICE reports one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ice_state: Option<RTCIceTransportState>,

    /// The current state of the DTLS transport.
    pub dtls_state: RTCDtlsTransportState,

    /// The DTLS role of this peer.
    ///
    /// Either "client" or "server". `None` while it is not known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dtls_role: Option<RTCDtlsRole>,

    /// The negotiated TLS version, as four upper case hexadecimal digits.
    ///
    /// `FEFD` is DTLS 1.2, and `FEFC` is DTLS 1.3. `None` until the DTLS handshake is complete.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_version: Option<String>,

    /// The negotiated DTLS cipher suite.
    ///
    /// For example: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256". `None` until the DTLS
    /// handshake is complete.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dtls_cipher: Option<String>,

    /// The negotiated SRTP cipher suite.
    ///
    /// For example: "AES_CM_128_HMAC_SHA1_80". `None` until the DTLS handshake is complete.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub srtp_cipher: Option<String>,

    /// The ID of the selected ICE candidate pair. `None` while no pair is selected.
    ///
    /// References an [`RTCIceCandidatePairStats`](super::ice_candidate_pair::RTCIceCandidatePairStats) object.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_candidate_pair_id: Option<String>,

    /// Number of times the selected candidate pair has changed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_candidate_pair_changes: Option<u32>,

    /// The ID of the local certificate stats.
    ///
    /// References an [`RTCCertificateStats`](super::certificate::RTCCertificateStats) object.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_certificate_id: Option<String>,

    /// The ID of the remote certificate stats.
    ///
    /// References an [`RTCCertificateStats`](super::certificate::RTCCertificateStats) object.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_certificate_id: Option<String>,

    /// Number of RTCP congestion control feedback messages sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ccfb_messages_sent: Option<u32>,

    /// Number of RTCP congestion control feedback messages received.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ccfb_messages_received: Option<u32>,
}
