//! Received RTP stream statistics.
//!
//! This module contains statistics types for received RTP streams:
//!
//! - [`RTCReceivedRtpStreamStats`] - Base statistics for received streams
//! - [`inbound::RTCInboundRtpStreamStats`] - Local inbound stream statistics
//! - [`remote_inbound::RTCRemoteInboundRtpStreamStats`] - Remote inbound stream statistics

use super::RTCRtpStreamStats;
use serde::{Deserialize, Serialize};

pub mod inbound;
pub mod remote_inbound;

/// Base statistics for a received RTP stream.
///
/// This struct corresponds to the `RTCReceivedRtpStreamStats` dictionary in the
/// W3C WebRTC Statistics API. It provides common fields for streams received
/// from the network, including packet counts and jitter measurements.
///
/// This type is typically not used directly; instead, use
/// [`RTCInboundRtpStreamStats`](inbound::RTCInboundRtpStreamStats) or
/// [`RTCRemoteInboundRtpStreamStats`](remote_inbound::RTCRemoteInboundRtpStreamStats).
///
/// # Specification
///
/// See [RTCReceivedRtpStreamStats](https://www.w3.org/TR/webrtc-stats/#receivedrtpstats-dict*)
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct RTCReceivedRtpStreamStats {
    /// Base RTP stream statistics.
    #[serde(flatten)]
    pub rtp_stream_stats: RTCRtpStreamStats,

    /// Total number of RTP packets received.
    ///
    /// For a remote inbound stream, this is worked out from the sequence number and the loss of
    /// the remote peer's latest report (RFC 3550 section 6.4.1 and appendix A.3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packets_received: Option<u64>,

    /// Number of packets received with ECT(1) marking.
    ///
    /// ECT (ECN-Capable Transport) indicates congestion-aware transport.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packets_received_with_ect1: Option<u64>,

    /// Number of packets received with CE (Congestion Experienced) marking.
    ///
    /// CE indicates network congestion was experienced.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packets_received_with_ce: Option<u64>,

    /// Number of packets reported as lost in congestion control feedback (RFC 8888).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packets_reported_as_lost: Option<u64>,

    /// Number of packets reported lost but later recovered.
    ///
    /// The packet was reported as not received, and a later report has it as received.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packets_reported_as_lost_but_recovered: Option<u64>,

    /// Total number of packets lost.
    ///
    /// This value can be negative if more packets are received
    /// than expected (e.g., due to duplicates).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packets_lost: Option<i64>,

    /// Inter-arrival jitter in seconds.
    ///
    /// The interarrival jitter of RFC 3550 section 6.4.1, divided by the clock rate of the codec.
    /// `None` before the first RTCP report with it, and while the codec is not known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jitter: Option<f64>,
}
