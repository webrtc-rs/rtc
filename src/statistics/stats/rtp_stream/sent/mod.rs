//! Sent RTP stream statistics.
//!
//! This module contains statistics types for sent RTP streams:
//!
//! - [`RTCSentRtpStreamStats`] - Base statistics for sent streams
//! - [`outbound::RTCOutboundRtpStreamStats`] - Local outbound stream statistics
//! - [`remote_outbound::RTCRemoteOutboundRtpStreamStats`] - Remote outbound stream statistics

use super::RTCRtpStreamStats;
use serde::{Deserialize, Serialize};

pub mod outbound;
pub mod remote_outbound;

/// Base statistics for a sent RTP stream.
///
/// This struct corresponds to the `RTCSentRtpStreamStats` dictionary in the
/// W3C WebRTC Statistics API. It provides common fields for streams sent
/// over the network.
///
/// This type is typically not used directly; instead, use
/// [`RTCOutboundRtpStreamStats`](outbound::RTCOutboundRtpStreamStats) or
/// [`RTCRemoteOutboundRtpStreamStats`](remote_outbound::RTCRemoteOutboundRtpStreamStats).
///
/// # Specification
///
/// See [RTCSentRtpStreamStats](https://www.w3.org/TR/webrtc-stats/#sentrtpstats-dict*)
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct RTCSentRtpStreamStats {
    /// Base RTP stream statistics.
    #[serde(flatten)]
    pub rtp_stream_stats: RTCRtpStreamStats,

    /// Total number of RTP packets sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packets_sent: Option<u64>,

    /// Total number of bytes sent (excluding headers and padding).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes_sent: Option<u64>,
}
