//! Data channel statistics.
//!
//! This module contains the [`RTCDataChannelStats`] type which provides
//! information about data channels.

use super::RTCStats;
use crate::data_channel::RTCDataChannelState;
use sctp::StreamId;
use serde::{Deserialize, Serialize};

/// Statistics for a data channel.
///
/// This struct corresponds to the `RTCDataChannelStats` dictionary in the
/// W3C WebRTC Statistics API. It provides information about a data channel,
/// including message and byte counters.
///
/// # Specification
///
/// See [RTCDataChannelStats](https://www.w3.org/TR/webrtc-stats/#dcstats-dict*)
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct RTCDataChannelStats {
    /// Base statistics fields (timestamp, type, id).
    #[serde(flatten)]
    pub stats: RTCStats,

    /// The data channel identifier.
    ///
    /// This is the SCTP stream ID used for this data channel. `None` while the channel has
    /// not been assigned one, which per RFC 8832 section 6 cannot happen before the DTLS role
    /// is resolved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_channel_identifier: Option<StreamId>,

    /// The label assigned to the data channel.
    ///
    /// This is the label specified when creating the data channel.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,

    /// The sub-protocol negotiated for this data channel.
    ///
    /// Empty string if no protocol was specified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,

    /// The current state of the data channel.
    pub state: RTCDataChannelState,

    /// Total number of messages sent on this data channel.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub messages_sent: Option<u32>,

    /// Total number of bytes sent on this data channel.
    ///
    /// This counts application data bytes, not including any protocol overhead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes_sent: Option<u64>,

    /// Total number of messages received on this data channel.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub messages_received: Option<u32>,

    /// Total number of bytes received on this data channel.
    ///
    /// This counts application data bytes, not including any protocol overhead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes_received: Option<u64>,
}
