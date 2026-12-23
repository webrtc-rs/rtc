//! Outbound RTP stream statistics.
//!
//! This module contains the [`RTCOutboundRtpStreamStats`] type which provides
//! detailed statistics about locally sent RTP streams.

use super::super::super::RTCQualityLimitationReason;
use super::RTCSentRtpStreamStats;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Statistics for a locally sent outbound RTP stream.
///
/// This struct corresponds to the `RTCOutboundRtpStreamStats` dictionary in the
/// W3C WebRTC Statistics API. It provides comprehensive statistics about media
/// sent to a remote peer, including encoding, quality, and bandwidth metrics.
///
/// # Specification
///
/// See [RTCOutboundRtpStreamStats](https://www.w3.org/TR/webrtc-stats/#outboundrtpstats-dict*)
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct RTCOutboundRtpStreamStats {
    /// Base sent RTP stream statistics.
    #[serde(flatten)]
    pub sent_rtp_stream_stats: RTCSentRtpStreamStats,

    /// The media ID (mid) from SDP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mid: Option<String>,

    /// The ID of the media source stats.
    ///
    /// References an [`RTCAudioSourceStats`](super::super::super::media::audio_source::RTCAudioSourceStats)
    /// or [`RTCVideoSourceStats`](super::super::super::media::video_source::RTCVideoSourceStats) object.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_source_id: Option<String>,

    /// The ID of the corresponding remote inbound stats. `None` before the first RTCP report of
    /// the remote peer about this stream.
    ///
    /// References an [`RTCRemoteInboundRtpStreamStats`](super::super::received::remote_inbound::RTCRemoteInboundRtpStreamStats) object.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_id: Option<String>,

    /// The RTP stream identifier (RID) for simulcast.
    ///
    /// Only for video.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rid: Option<String>,

    /// Index of this encoding in the encoding parameters.
    ///
    /// Only for video.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encoding_index: Option<u32>,

    /// Total bytes sent in RTP headers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header_bytes_sent: Option<u64>,

    /// Number of retransmitted packets sent. `None` without an RTX stream.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retransmitted_packets_sent: Option<u64>,

    /// Bytes sent via retransmission. `None` without an RTX stream.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retransmitted_bytes_sent: Option<u64>,

    /// SSRC of the RTX (retransmission) stream. `None` without one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtx_ssrc: Option<u32>,

    /// Target bitrate in bits per second. `None` without a bandwidth estimate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_bitrate: Option<f64>,

    /// Width of the last encoded frame in pixels.
    ///
    /// Only for video.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame_width: Option<u32>,

    /// Height of the last encoded frame in pixels.
    ///
    /// Only for video.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame_height: Option<u32>,

    /// Current encoding frame rate in frames per second.
    ///
    /// Only for video.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frames_per_second: Option<f64>,

    /// Total video frames sent.
    ///
    /// Only for video.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frames_sent: Option<u32>,

    /// Number of huge frames sent.
    ///
    /// Huge frames are frames significantly larger than average.
    ///
    /// Only for video.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub huge_frames_sent: Option<u32>,

    /// Number of frames encoded.
    ///
    /// Only for video.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frames_encoded: Option<u32>,

    /// Number of key frames encoded.
    ///
    /// Only for video.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_frames_encoded: Option<u32>,

    /// Sum of quantization parameters for encoded frames.
    ///
    /// Used to estimate video quality (lower QP = higher quality).
    ///
    /// Only for video.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qp_sum: Option<u64>,

    /// PSNR (Peak Signal-to-Noise Ratio) measurements by component.
    ///
    /// Keys are typically "y", "u", "v" for YUV components.
    ///
    /// Only for video.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub psnr_sum: Option<HashMap<String, f64>>,

    /// Number of PSNR measurements taken.
    ///
    /// Only for video.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub psnr_measurements: Option<u64>,

    /// Total time spent encoding frames in seconds.
    ///
    /// Only for video.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_encode_time: Option<f64>,

    /// Total delay from encoding to sending in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_packet_send_delay: Option<f64>,

    /// The current quality limitation reason.
    ///
    /// Only for video.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quality_limitation_reason: Option<RTCQualityLimitationReason>,

    /// Time spent in each quality limitation state.
    ///
    /// Keys are limitation reasons ("none", "cpu", "bandwidth", "other").
    ///
    /// Only for video.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quality_limitation_durations: Option<HashMap<String, f64>>,

    /// Number of resolution changes due to quality limitations.
    ///
    /// Only for video.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quality_limitation_resolution_changes: Option<u32>,

    /// Number of NACK (Negative Acknowledgement) packets received.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nack_count: Option<u32>,

    /// Number of FIR (Full Intra Request) packets received.
    ///
    /// Only for video.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fir_count: Option<u32>,

    /// Number of PLI (Picture Loss Indication) packets received.
    ///
    /// Only for video.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pli_count: Option<u32>,

    /// Name of the encoder implementation.
    ///
    /// Only for video.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encoder_implementation: Option<String>,

    /// Whether the encoder is power efficient.
    ///
    /// Only for video.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub power_efficient_encoder: Option<bool>,

    /// Whether this stream is currently active.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active: Option<bool>,

    /// The SVC (Scalable Video Coding) scalability mode.
    ///
    /// For example: "L1T1", "L1T2", "L1T3", "L2T1", etc.
    ///
    /// Only for video.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scalability_mode: Option<String>,

    /// Packets sent with ECT(1) marking.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packets_sent_with_ect1: Option<u64>,
}
