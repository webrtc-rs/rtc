//! Media source statistics.
//!
//! This module contains the [`RTCMediaSourceStats`] type which provides
//! base statistics for audio and video sources.

use super::super::RTCStats;
use crate::rtp_transceiver::rtp_sender::RtpCodecKind;
use serde::{Deserialize, Serialize};

/// Base statistics for a media source.
///
/// This struct corresponds to the `RTCMediaSourceStats` dictionary in the
/// W3C WebRTC Statistics API. It provides common fields shared by both
/// audio and video source statistics.
///
/// This type is typically not used directly; instead, use
/// [`RTCAudioSourceStats`](super::audio_source::RTCAudioSourceStats) or
/// [`RTCVideoSourceStats`](super::video_source::RTCVideoSourceStats).
///
/// # Specification
///
/// See [RTCMediaSourceStats](https://www.w3.org/TR/webrtc-stats/#mediasourcestats-dict*)
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct RTCMediaSourceStats {
    /// Base statistics fields (timestamp, type, id).
    #[serde(flatten)]
    pub stats: RTCStats,

    /// The identifier of the media track.
    pub track_identifier: String,

    /// The kind of media source (audio or video).
    pub kind: RtpCodecKind,
}
