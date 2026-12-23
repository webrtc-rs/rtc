//! Inbound RTP stream statistics.
//!
//! This module contains the [`RTCInboundRtpStreamStats`] type which provides
//! detailed statistics about locally received RTP streams.

use super::RTCReceivedRtpStreamStats;
use ::serde::{Deserialize, Serialize};
use shared::serde::instant_to_epoch;
use shared::time::SystemInstant;

/// Statistics for a locally received inbound RTP stream.
///
/// This struct corresponds to the `RTCInboundRtpStreamStats` dictionary in the
/// W3C WebRTC Statistics API. It provides comprehensive statistics about media
/// received from a remote peer, including decoding, rendering, and quality metrics.
///
/// # Specification
///
/// See [RTCInboundRtpStreamStats](https://www.w3.org/TR/webrtc-stats/#inboundrtpstats-dict*)
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct RTCInboundRtpStreamStats {
    /// Base received RTP stream statistics.
    #[serde(flatten)]
    pub received_rtp_stream_stats: RTCReceivedRtpStreamStats,

    /// The track identifier associated with this stream.
    pub track_identifier: String,

    /// The media ID (mid) from SDP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mid: Option<String>,

    /// The ID of the corresponding remote outbound stats. `None` before the first RTCP sender
    /// report of the remote peer.
    ///
    /// References an [`RTCRemoteOutboundRtpStreamStats`](super::super::sent::remote_outbound::RTCRemoteOutboundRtpStreamStats) object.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_id: Option<String>,

    /// Number of frames successfully decoded.
    ///
    /// Only for video.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frames_decoded: Option<u32>,

    /// Number of key frames decoded.
    ///
    /// Only for video.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_frames_decoded: Option<u32>,

    /// Number of frames rendered to the display.
    ///
    /// Only for video.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frames_rendered: Option<u32>,

    /// Number of frames dropped before rendering.
    ///
    /// Only for video.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frames_dropped: Option<u32>,

    /// Width of the last decoded frame in pixels.
    ///
    /// Only for video.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame_width: Option<u32>,

    /// Height of the last decoded frame in pixels.
    ///
    /// Only for video.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame_height: Option<u32>,

    /// Current frame rate in frames per second.
    ///
    /// Only for video.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frames_per_second: Option<f64>,

    /// Sum of quantization parameters for decoded frames.
    ///
    /// Used to estimate video quality (lower QP = higher quality).
    ///
    /// Only for video.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qp_sum: Option<u64>,

    /// Total time spent decoding frames in seconds.
    ///
    /// Only for video.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_decode_time: Option<f64>,

    /// Sum of inter-frame delays in seconds.
    ///
    /// Only for video.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_inter_frame_delay: Option<f64>,

    /// Sum of squared inter-frame delays.
    ///
    /// Used to calculate jitter variance.
    ///
    /// Only for video.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_squared_inter_frame_delay: Option<f64>,

    /// Number of times playback was paused.
    ///
    /// Only for video.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pause_count: Option<u32>,

    /// Total duration of pauses in seconds.
    ///
    /// Only for video.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_pauses_duration: Option<f64>,

    /// Number of video freezes detected.
    ///
    /// A freeze occurs when a frame is displayed for significantly
    /// longer than expected.
    ///
    /// Only for video.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub freeze_count: Option<u32>,

    /// Total duration of freezes in seconds.
    ///
    /// Only for video.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_freezes_duration: Option<f64>,

    /// Timestamp of the last received packet. `None` before the first.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "instant_to_epoch::option"
    )]
    pub last_packet_received_timestamp: Option<SystemInstant>,

    /// Total bytes received in RTP headers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header_bytes_received: Option<u64>,

    /// Number of packets discarded by the jitter buffer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packets_discarded: Option<u64>,

    /// Total bytes received for forward error correction. `None` without a FEC stream.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fec_bytes_received: Option<u64>,

    /// Number of FEC packets received. `None` without a FEC stream.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fec_packets_received: Option<u64>,

    /// Number of FEC packets discarded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fec_packets_discarded: Option<u64>,

    /// Total payload bytes received (excluding headers).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes_received: Option<u64>,

    /// Number of NACK (Negative Acknowledgement) packets sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nack_count: Option<u32>,

    /// Number of FIR (Full Intra Request) packets sent.
    ///
    /// Only for video.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fir_count: Option<u32>,

    /// Number of PLI (Picture Loss Indication) packets sent.
    ///
    /// Only for video.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pli_count: Option<u32>,

    /// Total processing delay in seconds.
    ///
    /// Time from packet reception to frame rendering.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_processing_delay: Option<f64>,

    /// Estimated playout timestamp for synchronization.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "instant_to_epoch::option"
    )]
    pub estimated_playout_timestamp: Option<SystemInstant>,

    /// Cumulative jitter buffer delay in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jitter_buffer_delay: Option<f64>,

    /// Target jitter buffer delay in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jitter_buffer_target_delay: Option<f64>,

    /// Number of samples/frames emitted from the jitter buffer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jitter_buffer_emitted_count: Option<u64>,

    /// Minimum jitter buffer delay in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jitter_buffer_minimum_delay: Option<f64>,

    /// Total audio samples received.
    ///
    /// Only for audio.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_samples_received: Option<u64>,

    /// Number of audio samples synthesized for concealment.
    ///
    /// Only for audio.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub concealed_samples: Option<u64>,

    /// Number of silent samples used for concealment.
    ///
    /// Only for audio.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub silent_concealed_samples: Option<u64>,

    /// Number of concealment events.
    ///
    /// Only for audio.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub concealment_events: Option<u64>,

    /// Samples inserted to slow down playback.
    ///
    /// Only for audio.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inserted_samples_for_deceleration: Option<u64>,

    /// Samples removed to speed up playback.
    ///
    /// Only for audio.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removed_samples_for_acceleration: Option<u64>,

    /// Current audio level (0.0 to 1.0).
    ///
    /// Only for audio.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audio_level: Option<f64>,

    /// Total audio energy in the signal.
    ///
    /// Only for audio.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_audio_energy: Option<f64>,

    /// Total duration of received audio samples in seconds.
    ///
    /// Only for audio.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_samples_duration: Option<f64>,

    /// Total video frames received.
    ///
    /// Only for video.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frames_received: Option<u32>,

    /// Name of the decoder implementation.
    ///
    /// Only for video.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decoder_implementation: Option<String>,

    /// ID of the audio playout device stats.
    ///
    /// References an [`RTCAudioPlayoutStats`](super::super::super::media::audio_playout::RTCAudioPlayoutStats) object.
    ///
    /// Only for audio.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub playout_id: Option<String>,

    /// Whether the decoder is power efficient.
    ///
    /// Only for video.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub power_efficient_decoder: Option<bool>,

    /// Frames assembled from multiple packets.
    ///
    /// Only for video.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frames_assembled_from_multiple_packets: Option<u32>,

    /// Total time to assemble frames from packets.
    ///
    /// Only for video.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_assembly_time: Option<f64>,

    /// Number of retransmitted packets received. `None` without an RTX stream.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retransmitted_packets_received: Option<u64>,

    /// Bytes received via retransmission. `None` without an RTX stream.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retransmitted_bytes_received: Option<u64>,

    /// SSRC of the RTX (retransmission) stream. `None` without one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtx_ssrc: Option<u32>,

    /// SSRC of the FEC stream. `None` without one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fec_ssrc: Option<u32>,

    /// Total corruption probability estimate.
    ///
    /// Only for video.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_corruption_probability: Option<f64>,

    /// Sum of squared corruption probabilities.
    ///
    /// Only for video.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_squared_corruption_probability: Option<f64>,

    /// Number of corruption measurements.
    ///
    /// Only for video.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub corruption_measurements: Option<u64>,
}
