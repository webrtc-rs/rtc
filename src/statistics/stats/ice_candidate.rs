//! ICE candidate statistics.
//!
//! This module contains the [`RTCIceCandidateStats`] type which provides
//! information about ICE candidates.

use super::RTCStats;
use crate::peer_connection::transport::RTCIceCandidateType;
use crate::peer_connection::transport::ice::candidate::{
    RTCIceServerTransportProtocol, RTCIceTcpCandidateType,
};
use serde::{Deserialize, Serialize};

/// Statistics for an ICE candidate.
///
/// This struct corresponds to the `RTCIceCandidateStats` dictionary in the
/// W3C WebRTC Statistics API. It provides information about a local or
/// remote ICE candidate discovered during ICE gathering.
///
/// # Specification
///
/// See [RTCIceCandidateStats](https://www.w3.org/TR/webrtc-stats/#icecandidate-dict*)
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct RTCIceCandidateStats {
    /// Base statistics fields (timestamp, type, id).
    #[serde(flatten)]
    pub stats: RTCStats,

    /// The ID of the transport this candidate belongs to.
    pub transport_id: String,

    /// The IP address of the candidate.
    ///
    /// `None` if the application has not been given the address, as for a peer-reflexive remote
    /// candidate. The JSON then has null, as the specification asks for.
    #[serde(default)]
    pub address: Option<String>,

    /// The port number of the candidate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,

    /// The transport protocol used ("udp" or "tcp").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,

    /// The type of ICE candidate.
    ///
    /// Values: host, srflx (server-reflexive), prflx (peer-reflexive), relay.
    pub candidate_type: RTCIceCandidateType,

    /// The priority of the candidate.
    ///
    /// Higher values indicate higher priority candidates. This is the full 32-bit priority of
    /// RFC 8445 section 5.1.2, as in the candidate's SDP line.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<u32>,

    /// The URL of the ICE server used to gather this candidate.
    ///
    /// Only for local server-reflexive and relay candidates.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,

    /// The protocol used to communicate with the TURN server.
    ///
    /// Only for local relay candidates.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_protocol: Option<RTCIceServerTransportProtocol>,

    /// The foundation string for the candidate.
    ///
    /// Candidates with the same foundation can potentially be
    /// used for candidate pair pruning.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub foundation: Option<String>,

    /// The related address for derived candidates.
    ///
    /// For server-reflexive candidates, this is the host address.
    /// For relay candidates, this is the server-reflexive address.
    /// `None` for host candidates.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub related_address: Option<String>,

    /// The related port for derived candidates. `None` for host candidates.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub related_port: Option<u16>,

    /// The username fragment from ICE credentials.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username_fragment: Option<String>,

    /// The TCP candidate type.
    ///
    /// Only for candidates whose protocol is "tcp".
    /// Values: active, passive, so (simultaneous-open).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_type: Option<RTCIceTcpCandidateType>,
}
