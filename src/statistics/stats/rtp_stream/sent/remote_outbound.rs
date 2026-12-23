//! Remote outbound RTP stream statistics.
//!
//! This module contains the [`RTCRemoteOutboundRtpStreamStats`] type which provides
//! statistics about streams sent by the remote peer, derived from RTCP reports.

use super::RTCSentRtpStreamStats;
use ::serde::{Deserialize, Serialize};
use shared::serde::instant_to_epoch;
use shared::time::SystemInstant;

/// Statistics for a remote outbound RTP stream.
///
/// This struct corresponds to the `RTCRemoteOutboundRtpStreamStats` dictionary in the
/// W3C WebRTC Statistics API. It represents the remote endpoint's view of the
/// stream it is sending, derived from RTCP Sender Reports.
///
/// This provides insight into the remote peer's transmission characteristics.
///
/// # Specification
///
/// See [RTCRemoteOutboundRtpStreamStats](https://www.w3.org/TR/webrtc-stats/#remoteoutboundrtpstats-dict*)
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct RTCRemoteOutboundRtpStreamStats {
    /// Base sent RTP stream statistics.
    #[serde(flatten)]
    pub sent_rtp_stream_stats: RTCSentRtpStreamStats,

    /// The ID of the corresponding local inbound stats.
    ///
    /// References an [`RTCInboundRtpStreamStats`](super::super::received::inbound::RTCInboundRtpStreamStats) object.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_id: Option<String>,

    /// The remote timestamp from the RTCP SR.
    ///
    /// This is the NTP timestamp from the sender report, on the remote peer's clock. `None` if
    /// the remote peer does not report wall-clock time.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "instant_to_epoch::option"
    )]
    pub remote_timestamp: Option<SystemInstant>,

    /// Number of RTCP Sender Reports received from the remote peer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reports_sent: Option<u64>,

    /// The most recent round trip time in seconds.
    ///
    /// Needs RTCP extended reports (RFC 3611), which are not evaluated: always `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub round_trip_time: Option<f64>,

    /// Cumulative round trip time in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_round_trip_time: Option<f64>,

    /// Number of round trip time measurements.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub round_trip_time_measurements: Option<u64>,
}
