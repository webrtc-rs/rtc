use crate::rtp_transceiver::RTCRtpTransceiverId;
use crate::rtp_transceiver::SSRC;
use crate::rtp_transceiver::rtp_sender::RtpCodecKind;
use crate::statistics::accumulator::{
    AudioReceiverStatsUpdate, DecoderStatsUpdate, jitter_in_seconds, text,
};
use crate::statistics::stats::rtp_stream::RTCRtpStreamStats;
use crate::statistics::stats::rtp_stream::received::RTCReceivedRtpStreamStats;
use crate::statistics::stats::rtp_stream::received::inbound::RTCInboundRtpStreamStats;
use crate::statistics::stats::rtp_stream::sent::RTCSentRtpStreamStats;
use crate::statistics::stats::rtp_stream::sent::remote_outbound::RTCRemoteOutboundRtpStreamStats;
use crate::statistics::stats::{RTCStats, RTCStatsType};
use shared::time::SystemInstant;
use std::time::{Duration, Instant};

/// Accumulated statistics for an inbound RTP stream.
///
/// This struct tracks packet counters, RTCP feedback, FEC stats,
/// and video frame metrics for an incoming RTP stream.
///
/// An `Option` is a value that nothing has reported yet. That stays so for the ones that no code of
/// this crate reports.
#[derive(Debug, Default)]
pub struct InboundRtpStreamAccumulator {
    // Base identification
    /// The SSRC identifier for this stream.
    pub ssrc: SSRC,
    /// The media kind (audio/video).
    pub kind: RtpCodecKind,
    /// Reference to the transport stats.
    pub transport_id: String,
    /// Reference to the codec stats.
    pub codec_id: String,
    /// The track identifier from the MediaStreamTrack.
    pub track_identifier: String,
    /// The media stream identification tag from SDP.
    pub mid: String,
    /// The transceiver ID that owns this stream (for filtering).
    pub transceiver_id: RTCRtpTransceiverId,

    // Packet counters
    /// Total RTP packets received.
    pub packets_received: u64,
    /// Total payload bytes received (excluding headers).
    pub bytes_received: u64,
    /// Total RTP header bytes received.
    pub header_bytes_received: u64,
    /// Cumulative packets lost (can be negative due to duplication).
    pub packets_lost: i64,
    /// Interarrival jitter of the last report, in RTP timestamp units.
    pub jitter: Option<u32>,
    /// The clock rate of the codec in Hz, once the codec is known.
    pub clock_rate: Option<u32>,
    /// Discarded packets count.
    pub packets_discarded: Option<u64>,
    /// Timestamp of the last RTP packet received.
    pub last_packet_received_timestamp: Option<Instant>,

    // ECN support
    /// Packets received with ECT(1) marking.
    pub packets_received_with_ect1: Option<u64>,
    /// Packets received with CE (Congestion Experienced) marking.
    pub packets_received_with_ce: Option<u64>,
    /// Packets reported as lost in RTCP.
    pub packets_reported_as_lost: Option<u64>,
    /// Packets reported lost but later recovered via retransmission.
    pub packets_reported_as_lost_but_recovered: Option<u64>,

    // RTCP feedback sent
    /// Number of NACKs sent for this stream.
    pub nack_count: u32,
    /// Number of FIRs sent for this stream.
    pub fir_count: u32,
    /// Number of PLIs sent for this stream.
    pub pli_count: u32,

    // FEC stats
    /// FEC packets received.
    pub fec_packets_received: u64,
    /// FEC bytes received.
    pub fec_bytes_received: u64,
    /// FEC packets discarded.
    pub fec_packets_discarded: Option<u64>,

    // Retransmission
    /// Retransmitted packets received (RTX).
    pub retransmitted_packets_received: u64,
    /// Retransmitted bytes received.
    pub retransmitted_bytes_received: u64,
    /// RTX SSRC if available.
    pub rtx_ssrc: Option<u32>,
    /// FEC SSRC if available.
    pub fec_ssrc: Option<u32>,

    // Video frame tracking (RTP-level)
    /// Frames received (detected from RTP marker bit).
    pub frames_received: Option<u32>,
    /// Frames dropped before decoding.
    pub frames_dropped: Option<u32>,
    /// Current frame rate.
    pub frames_per_second: Option<f64>,

    // Pause/freeze detection (RTP-level)
    /// Number of pause events detected.
    pub pause_count: Option<u32>,
    /// Total duration of pauses in seconds.
    pub total_pauses_duration: Option<f64>,
    /// Number of freeze events detected.
    pub freeze_count: Option<u32>,
    /// Total duration of freezes in seconds.
    pub total_freezes_duration: Option<f64>,

    // Frame assembly
    /// Frames assembled from multiple RTP packets.
    pub frames_assembled_from_multiple_packets: Option<u32>,
    /// Total time spent assembling frames.
    pub total_assembly_time: Option<f64>,

    // Remote sender info (from RTCP SR)
    /// Packets sent by the remote sender (from SR).
    pub remote_packets_sent: u64,
    /// Bytes sent by the remote sender (from SR).
    pub remote_bytes_sent: u64,
    /// The NTP time in the last sender report, on the remote sender's clock.
    pub remote_ntp_time: Option<u64>,
    /// Number of RTCP SR reports received.
    pub reports_received: u64,

    // Application-provided stats (decoder/audio)
    /// Decoder statistics provided by the application.
    pub decoder_stats: Option<DecoderStatsUpdate>,
    /// Audio receiver statistics provided by the application.
    pub audio_receiver_stats: Option<AudioReceiverStatsUpdate>,
}

impl InboundRtpStreamAccumulator {
    /// Called when an RTP packet is received.
    pub fn on_rtp_received(&mut self, header_bytes: usize, payload_bytes: usize, now: Instant) {
        self.packets_received += 1;
        self.header_bytes_received += header_bytes as u64;
        self.bytes_received += payload_bytes as u64;
        self.last_packet_received_timestamp = Some(now);
    }

    /// Called when RTCP Receiver Report is generated.
    pub fn on_rtcp_rr_generated(&mut self, packets_lost: i64, jitter: u32) {
        self.packets_lost = packets_lost;
        self.jitter = Some(jitter);
    }

    /// Called when a NACK is sent.
    pub fn on_nack_sent(&mut self) {
        self.nack_count += 1;
    }

    /// Called when a FIR is sent.
    pub fn on_fir_sent(&mut self) {
        self.fir_count += 1;
    }

    /// Called when a PLI is sent.
    pub fn on_pli_sent(&mut self) {
        self.pli_count += 1;
    }

    /// Called when RTCP Sender Report is received from remote.
    pub fn on_rtcp_sr_received(&mut self, packets_sent: u64, bytes_sent: u64, ntp_time: u64) {
        self.remote_packets_sent = packets_sent;
        self.remote_bytes_sent = bytes_sent;
        self.remote_ntp_time = Some(ntp_time);
        self.reports_received += 1;
    }

    /// Called when a video frame is received (marker bit set).
    pub fn on_frame_received(&mut self) {
        *self.frames_received.get_or_insert(0) += 1;
    }

    /// Called when a frame is dropped.
    pub fn on_frame_dropped(&mut self) {
        *self.frames_dropped.get_or_insert(0) += 1;
    }

    /// Called when an RTX packet is received.
    pub fn on_rtx_received(&mut self, bytes: usize) {
        self.retransmitted_packets_received += 1;
        self.retransmitted_bytes_received += bytes as u64;
    }

    /// Called when a FEC packet is received.
    pub fn on_fec_received(&mut self, bytes: usize) {
        self.fec_packets_received += 1;
        self.fec_bytes_received += bytes as u64;
    }

    /// Creates a snapshot of the accumulated stats at the given timestamp.
    pub fn snapshot(&self, now: Instant, id: &str) -> RTCInboundRtpStreamStats {
        let timestamp = SystemInstant::now(now);
        let is_video = self.kind == RtpCodecKind::Video;
        let decoder = self.decoder_stats.as_ref().filter(|_| is_video);
        let audio = self
            .audio_receiver_stats
            .as_ref()
            .filter(|_| self.kind == RtpCodecKind::Audio);
        let has_rtx = self.rtx_ssrc.is_some();
        let has_fec = self.fec_ssrc.is_some();

        RTCInboundRtpStreamStats {
            received_rtp_stream_stats: RTCReceivedRtpStreamStats {
                rtp_stream_stats: RTCRtpStreamStats {
                    stats: RTCStats {
                        timestamp,
                        typ: RTCStatsType::InboundRTP,
                        id: id.to_string(),
                    },
                    ssrc: self.ssrc,
                    kind: self.kind,
                    transport_id: text(&self.transport_id),
                    codec_id: text(&self.codec_id),
                },
                packets_received: Some(self.packets_received),
                packets_received_with_ect1: self.packets_received_with_ect1,
                packets_received_with_ce: self.packets_received_with_ce,
                packets_reported_as_lost: self.packets_reported_as_lost,
                packets_reported_as_lost_but_recovered: self.packets_reported_as_lost_but_recovered,
                packets_lost: Some(self.packets_lost),
                jitter: jitter_in_seconds(self.jitter, self.clock_rate),
            },
            track_identifier: self.track_identifier.clone(),
            mid: text(&self.mid),
            remote_id: self.has_remote().then(|| self.remote_id()),
            frames_decoded: decoder.map(|s| s.frames_decoded),
            key_frames_decoded: decoder.map(|s| s.key_frames_decoded),
            frames_rendered: decoder.map(|s| s.frames_rendered),
            frames_dropped: self.frames_dropped.filter(|_| is_video),
            frame_width: decoder.map(|s| s.frame_width),
            frame_height: decoder.map(|s| s.frame_height),
            frames_per_second: self.frames_per_second.filter(|_| is_video),
            qp_sum: decoder.map(|s| s.qp_sum),
            total_decode_time: decoder.map(|s| s.total_decode_time),
            total_inter_frame_delay: decoder.map(|s| s.total_inter_frame_delay),
            total_squared_inter_frame_delay: decoder.map(|s| s.total_squared_inter_frame_delay),
            pause_count: self.pause_count.filter(|_| is_video),
            total_pauses_duration: self.total_pauses_duration.filter(|_| is_video),
            freeze_count: self.freeze_count.filter(|_| is_video),
            total_freezes_duration: self.total_freezes_duration.filter(|_| is_video),
            last_packet_received_timestamp: self
                .last_packet_received_timestamp
                .map(|last| timestamp.at(last)),
            header_bytes_received: Some(self.header_bytes_received),
            packets_discarded: self.packets_discarded,
            fec_bytes_received: has_fec.then_some(self.fec_bytes_received),
            fec_packets_received: has_fec.then_some(self.fec_packets_received),
            fec_packets_discarded: self.fec_packets_discarded.filter(|_| has_fec),
            bytes_received: Some(self.bytes_received),
            nack_count: Some(self.nack_count),
            fir_count: is_video.then_some(self.fir_count),
            pli_count: is_video.then_some(self.pli_count),
            total_processing_delay: None,
            estimated_playout_timestamp: None,
            jitter_buffer_delay: audio.map(|s| s.jitter_buffer_delay),
            jitter_buffer_target_delay: audio.map(|s| s.jitter_buffer_target_delay),
            jitter_buffer_emitted_count: audio.map(|s| s.jitter_buffer_emitted_count),
            jitter_buffer_minimum_delay: None,
            total_samples_received: audio.map(|s| s.total_samples_received),
            concealed_samples: audio.map(|s| s.concealed_samples),
            silent_concealed_samples: audio.map(|s| s.silent_concealed_samples),
            concealment_events: audio.map(|s| s.concealment_events),
            inserted_samples_for_deceleration: audio.map(|s| s.inserted_samples_for_deceleration),
            removed_samples_for_acceleration: audio.map(|s| s.removed_samples_for_acceleration),
            audio_level: audio.map(|s| s.audio_level),
            total_audio_energy: audio.map(|s| s.total_audio_energy),
            total_samples_duration: audio.map(|s| s.total_samples_duration),
            frames_received: self.frames_received.filter(|_| is_video),
            decoder_implementation: decoder.map(|s| s.decoder_implementation.clone()),
            playout_id: None,
            power_efficient_decoder: decoder.map(|s| s.power_efficient_decoder),
            frames_assembled_from_multiple_packets: self
                .frames_assembled_from_multiple_packets
                .filter(|_| is_video),
            total_assembly_time: self.total_assembly_time.filter(|_| is_video),
            retransmitted_packets_received: has_rtx.then_some(self.retransmitted_packets_received),
            retransmitted_bytes_received: has_rtx.then_some(self.retransmitted_bytes_received),
            rtx_ssrc: self.rtx_ssrc,
            fec_ssrc: self.fec_ssrc,
            total_corruption_probability: None,
            total_squared_corruption_probability: None,
            corruption_measurements: None,
        }
    }

    /// Whether the remote peer has sent a sender report about this stream.
    pub fn has_remote(&self) -> bool {
        self.reports_received != 0
    }

    fn remote_id(&self) -> String {
        format!("RTCRemoteOutboundRTPStream_{}_{}", self.kind, self.ssrc)
    }

    /// Creates a snapshot of remote outbound stats from RTCP SR data, once there is a report.
    pub fn snapshot_remote(&self, now: Instant) -> Option<RTCRemoteOutboundRtpStreamStats> {
        if !self.has_remote() {
            return None;
        }
        let timestamp = SystemInstant::now(now);
        Some(RTCRemoteOutboundRtpStreamStats {
            sent_rtp_stream_stats: RTCSentRtpStreamStats {
                rtp_stream_stats: RTCRtpStreamStats {
                    stats: RTCStats {
                        timestamp,
                        typ: RTCStatsType::RemoteOutboundRTP,
                        id: self.remote_id(),
                    },
                    ssrc: self.ssrc,
                    kind: self.kind,
                    transport_id: text(&self.transport_id),
                    codec_id: text(&self.codec_id),
                },
                packets_sent: Some(self.remote_packets_sent),
                bytes_sent: Some(self.remote_bytes_sent),
            },
            local_id: Some(format!("RTCInboundRTPStream_{}_{}", self.kind, self.ssrc)),
            remote_timestamp: self
                .remote_ntp_time
                .and_then(wall_clock_time)
                .map(|unix| timestamp.at_unix(unix)),
            reports_sent: Some(self.reports_received),
            // Without the DLRR block of RFC 3611 there is no round trip time in this direction.
            round_trip_time: None,
            total_round_trip_time: None,
            round_trip_time_measurements: None,
        })
    }
}

/// The time in a sender report as a duration since the Unix epoch.
///
/// `None` if it is earlier than that. A sender without wall-clock time reports zero, or the time
/// since it joined (RFC 3550 section 6.4.1).
fn wall_clock_time(ntp_time: u64) -> Option<Duration> {
    let unix_epoch = SystemInstant::unix2ntp(Duration::ZERO);
    (ntp_time >= unix_epoch).then(|| SystemInstant::ntp2unix(ntp_time))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default() {
        let acc = InboundRtpStreamAccumulator::default();
        assert_eq!(acc.ssrc, 0);
        assert_eq!(acc.packets_received, 0);
        assert_eq!(acc.bytes_received, 0);
        assert_eq!(acc.header_bytes_received, 0);
        assert_eq!(acc.packets_lost, 0);
        assert_eq!(acc.jitter, None);
        assert_eq!(acc.nack_count, 0);
        assert_eq!(acc.fir_count, 0);
        assert_eq!(acc.pli_count, 0);
        assert_eq!(acc.frames_received, None);
        assert_eq!(acc.frames_dropped, None);
        assert_eq!(acc.fec_packets_received, 0);
        assert_eq!(acc.retransmitted_packets_received, 0);
    }

    #[test]
    fn test_on_rtp_received() {
        let mut acc = InboundRtpStreamAccumulator::default();
        let now = Instant::now();

        acc.on_rtp_received(12, 1188, now);
        assert_eq!(acc.packets_received, 1);
        assert_eq!(acc.header_bytes_received, 12);
        assert_eq!(acc.bytes_received, 1188);
        assert_eq!(acc.last_packet_received_timestamp, Some(now));

        let later = now + std::time::Duration::from_millis(20);
        acc.on_rtp_received(12, 1000, later);
        assert_eq!(acc.packets_received, 2);
        assert_eq!(acc.header_bytes_received, 24);
        assert_eq!(acc.bytes_received, 2188);
        assert_eq!(acc.last_packet_received_timestamp, Some(later));
    }

    #[test]
    fn test_on_rtcp_rr_generated() {
        let mut acc = InboundRtpStreamAccumulator::default();

        acc.on_rtcp_rr_generated(10, 450);
        assert_eq!(acc.packets_lost, 10);
        assert_eq!(acc.jitter, Some(450));

        // Update with new values
        acc.on_rtcp_rr_generated(15, 720);
        assert_eq!(acc.packets_lost, 15);
        assert_eq!(acc.jitter, Some(720));
    }

    #[test]
    fn test_rtcp_feedback_counters() {
        let mut acc = InboundRtpStreamAccumulator::default();

        acc.on_nack_sent();
        acc.on_nack_sent();
        assert_eq!(acc.nack_count, 2);

        acc.on_fir_sent();
        assert_eq!(acc.fir_count, 1);

        acc.on_pli_sent();
        acc.on_pli_sent();
        acc.on_pli_sent();
        assert_eq!(acc.pli_count, 3);
    }

    #[test]
    fn test_on_rtcp_sr_received() {
        let mut acc = InboundRtpStreamAccumulator::default();

        acc.on_rtcp_sr_received(1000, 1_000_000, 7);
        assert_eq!(acc.remote_packets_sent, 1000);
        assert_eq!(acc.remote_bytes_sent, 1_000_000);
        assert_eq!(acc.remote_ntp_time, Some(7));
        assert_eq!(acc.reports_received, 1);

        acc.on_rtcp_sr_received(2000, 2_000_000, 8);
        assert_eq!(acc.remote_packets_sent, 2000);
        assert_eq!(acc.remote_bytes_sent, 2_000_000);
        assert_eq!(acc.remote_ntp_time, Some(8));
        assert_eq!(acc.reports_received, 2);
    }

    #[test]
    fn test_frame_tracking() {
        let mut acc = InboundRtpStreamAccumulator::default();

        acc.on_frame_received();
        acc.on_frame_received();
        acc.on_frame_received();
        assert_eq!(acc.frames_received, Some(3));

        acc.on_frame_dropped();
        assert_eq!(acc.frames_dropped, Some(1));
    }

    #[test]
    fn test_rtx_and_fec_received() {
        let mut acc = InboundRtpStreamAccumulator::default();

        acc.on_rtx_received(500);
        acc.on_rtx_received(600);
        assert_eq!(acc.retransmitted_packets_received, 2);
        assert_eq!(acc.retransmitted_bytes_received, 1100);

        acc.on_fec_received(200);
        acc.on_fec_received(300);
        acc.on_fec_received(250);
        assert_eq!(acc.fec_packets_received, 3);
        assert_eq!(acc.fec_bytes_received, 750);
    }

    #[test]
    fn test_full_inbound_stream_flow() {
        let mut acc = InboundRtpStreamAccumulator {
            ssrc: 12345678,
            kind: RtpCodecKind::Video,
            transport_id: "RTCTransport_0".to_string(),
            codec_id: "RTCCodec_video_96".to_string(),
            track_identifier: "video-track-1".to_string(),
            mid: "0".to_string(),
            rtx_ssrc: Some(12345679),
            ..Default::default()
        };

        let now = Instant::now();

        // Receive RTP packets
        for i in 0..100 {
            acc.on_rtp_received(12, 1200, now + std::time::Duration::from_millis(i * 33));
        }

        // Some frames received
        for _ in 0..30 {
            acc.on_frame_received();
        }

        // A few packets lost, generate RR
        acc.on_rtcp_rr_generated(5, 270);

        // Request retransmission
        acc.on_nack_sent();

        // Receive RTX
        acc.on_rtx_received(1200);

        // Receive SR from remote
        acc.on_rtcp_sr_received(100, 120000, 0);

        assert_eq!(acc.packets_received, 100);
        assert_eq!(acc.bytes_received, 120000);
        assert_eq!(acc.frames_received, Some(30));
        assert_eq!(acc.packets_lost, 5);
        assert_eq!(acc.jitter, Some(270));
        assert_eq!(acc.nack_count, 1);
        assert_eq!(acc.retransmitted_packets_received, 1);
        assert_eq!(acc.retransmitted_bytes_received, 1200);
        assert_eq!(acc.remote_packets_sent, 100);
        assert_eq!(acc.reports_received, 1);
    }

    #[test]
    fn test_snapshot() {
        let now = Instant::now();
        let mut acc = InboundRtpStreamAccumulator {
            ssrc: 11111111,
            kind: RtpCodecKind::Audio,
            transport_id: "RTCTransport_0".to_string(),
            codec_id: "RTCCodec_audio_111".to_string(),
            track_identifier: "audio-track".to_string(),
            mid: "1".to_string(),
            ..Default::default()
        };

        acc.on_rtp_received(12, 160, now);
        acc.on_rtp_received(12, 160, now);
        acc.on_rtcp_rr_generated(0, 48);
        assert_eq!(
            acc.snapshot(now, "id").received_rtp_stream_stats.jitter,
            None,
            "the clock rate is not known"
        );
        acc.clock_rate = Some(48_000);

        let stats = acc.snapshot(now, "RTCInboundRTPStream_audio_11111111");

        assert_eq!(
            stats.received_rtp_stream_stats.rtp_stream_stats.stats.id,
            "RTCInboundRTPStream_audio_11111111"
        );
        assert_eq!(
            stats.received_rtp_stream_stats.rtp_stream_stats.stats.typ,
            RTCStatsType::InboundRTP
        );
        assert_eq!(
            stats.received_rtp_stream_stats.rtp_stream_stats.ssrc,
            11111111
        );
        assert_eq!(
            stats.received_rtp_stream_stats.rtp_stream_stats.kind,
            RtpCodecKind::Audio
        );
        assert_eq!(stats.received_rtp_stream_stats.packets_received, Some(2));
        assert_eq!(stats.bytes_received, Some(320));
        assert_eq!(stats.header_bytes_received, Some(24));
        assert_eq!(stats.received_rtp_stream_stats.jitter, Some(0.001));
        assert_eq!(stats.track_identifier, "audio-track");
        assert_eq!(stats.mid, Some("1".to_string()));
    }

    #[test]
    fn test_snapshot_remote() {
        let now = Instant::now();
        let mut acc = InboundRtpStreamAccumulator {
            ssrc: 22222222,
            kind: RtpCodecKind::Video,
            transport_id: "RTCTransport_0".to_string(),
            codec_id: "RTCCodec_video_96".to_string(),
            ..Default::default()
        };

        assert!(acc.snapshot_remote(now).is_none());
        assert_eq!(acc.snapshot(now, "id").remote_id, None);

        acc.on_rtcp_sr_received(500, 600000, 0);
        acc.on_rtcp_sr_received(1000, 1200000, 0);

        let remote_stats = acc.snapshot_remote(now).expect("reports arrived");
        assert_eq!(
            acc.snapshot(now, "id").remote_id.as_ref(),
            Some(&remote_stats.sent_rtp_stream_stats.rtp_stream_stats.stats.id)
        );

        assert_eq!(
            remote_stats
                .sent_rtp_stream_stats
                .rtp_stream_stats
                .stats
                .typ,
            RTCStatsType::RemoteOutboundRTP
        );
        assert_eq!(
            remote_stats.sent_rtp_stream_stats.rtp_stream_stats.ssrc,
            22222222
        );
        assert_eq!(remote_stats.sent_rtp_stream_stats.packets_sent, Some(1000));
        assert_eq!(remote_stats.sent_rtp_stream_stats.bytes_sent, Some(1200000));
        assert_eq!(remote_stats.reports_sent, Some(2));
        assert_eq!(
            remote_stats.local_id.as_deref(),
            Some("RTCInboundRTPStream_video_22222222")
        );
    }

    /// The time in the report, not the time it arrived.
    #[test]
    fn test_remote_timestamp() {
        let now = Instant::now();
        let remote_timestamp = |ntp_time| {
            let mut acc = InboundRtpStreamAccumulator::default();
            acc.on_rtcp_sr_received(1, 1, ntp_time);
            acc.snapshot_remote(now)
                .expect("a report arrived")
                .remote_timestamp
                .map(|time| time.duration_since_unix_epoch())
        };
        let unix = Duration::from_secs(1_700_000_000);
        assert_eq!(
            remote_timestamp(SystemInstant::unix2ntp(unix)),
            Some(unix),
            "another day than today"
        );
        assert_eq!(remote_timestamp(0), None);
        assert_eq!(
            remote_timestamp(3600 << 32),
            None,
            "a sender without wall-clock time"
        );
        assert!(remote_timestamp(u64::MAX).is_some());
    }

    /// In JSON, a packet has the wall-clock time at which it arrived.
    #[test]
    fn test_last_packet_received_timestamp() {
        let now = Instant::now() + Duration::from_secs(10);
        let mut acc = InboundRtpStreamAccumulator::default();
        assert_eq!(acc.snapshot(now, "id").last_packet_received_timestamp, None);

        acc.on_rtp_received(12, 160, now - Duration::from_millis(1500));
        let json = serde_json::to_value(acc.snapshot(now, "id")).expect("should serialize");
        let time = |name: &str| json[name].as_f64().expect("a number");
        let age = time("timestamp") - time("lastPacketReceivedTimestamp");
        assert!((age - 1500.0).abs() < 0.01, "{age} ms");
        assert!(time("timestamp") > 1.7e12, "not milliseconds: {json}");
    }

    /// Per webrtc-stats, some members do not exist for audio, and others not for video.
    #[test]
    fn test_members_of_the_other_kind() {
        let mut acc = InboundRtpStreamAccumulator {
            decoder_stats: Some(DecoderStatsUpdate::default()),
            audio_receiver_stats: Some(AudioReceiverStatsUpdate::default()),
            frames_per_second: Some(0.0),
            pause_count: Some(0),
            total_pauses_duration: Some(0.0),
            freeze_count: Some(0),
            total_freezes_duration: Some(0.0),
            frames_assembled_from_multiple_packets: Some(0),
            total_assembly_time: Some(0.0),
            ..Default::default()
        };
        acc.on_frame_received();
        acc.on_frame_dropped();
        let video_only = [
            "framesDecoded",
            "keyFramesDecoded",
            "framesRendered",
            "framesDropped",
            "frameWidth",
            "frameHeight",
            "framesPerSecond",
            "qpSum",
            "totalDecodeTime",
            "totalInterFrameDelay",
            "totalSquaredInterFrameDelay",
            "pauseCount",
            "totalPausesDuration",
            "freezeCount",
            "totalFreezesDuration",
            "firCount",
            "pliCount",
            "framesReceived",
            "decoderImplementation",
            "powerEfficientDecoder",
            "framesAssembledFromMultiplePackets",
            "totalAssemblyTime",
        ];
        let audio_only = [
            "totalSamplesReceived",
            "concealedSamples",
            "silentConcealedSamples",
            "concealmentEvents",
            "insertedSamplesForDeceleration",
            "removedSamplesForAcceleration",
            "audioLevel",
            "totalAudioEnergy",
            "totalSamplesDuration",
        ];
        for kind in [RtpCodecKind::Audio, RtpCodecKind::Video] {
            acc.kind = kind;
            let stats = acc.snapshot(Instant::now(), "id");
            let members = serde_json::to_value(&stats).expect("should serialize");
            for (names, of) in [
                (&video_only[..], RtpCodecKind::Video),
                (&audio_only[..], RtpCodecKind::Audio),
            ] {
                for name in names {
                    assert_eq!(members.get(name).is_some(), kind == of, "{kind}: {name}");
                }
            }
        }
    }

    /// Without an RTX or FEC stream there is nothing to count.
    #[test]
    fn test_repair_counters_need_a_repair_stream() {
        let now = Instant::now();
        let mut acc = InboundRtpStreamAccumulator::default();
        let stats = acc.snapshot(now, "id");
        assert_eq!(stats.rtx_ssrc, None);
        assert_eq!(stats.fec_ssrc, None);
        assert_eq!(stats.retransmitted_packets_received, None);
        assert_eq!(stats.fec_packets_received, None);

        acc.rtx_ssrc = Some(2);
        acc.fec_ssrc = Some(3);
        let stats = acc.snapshot(now, "id");
        assert_eq!(stats.rtx_ssrc, Some(2));
        assert_eq!(stats.fec_ssrc, Some(3));
        assert_eq!(stats.retransmitted_packets_received, Some(0));
        assert_eq!(stats.fec_packets_received, Some(0));
    }

    #[test]
    fn test_snapshot_json_serialization() {
        let now = Instant::now();
        let mut acc = InboundRtpStreamAccumulator {
            ssrc: 33333333,
            kind: RtpCodecKind::Video,
            ..Default::default()
        };

        acc.on_rtp_received(12, 1200, now);
        acc.on_frame_received();
        acc.on_nack_sent();

        let stats = acc.snapshot(now, "RTCInboundRTPStream_video_33333333");

        let json = serde_json::to_string(&stats).expect("should serialize");
        assert!(json.contains("\"ssrc\":33333333"));
        assert!(json.contains("\"packetsReceived\":1"));
        assert!(json.contains("\"bytesReceived\":1200"));
        assert!(json.contains("\"framesReceived\":1"));
        assert!(json.contains("\"nackCount\":1"));
        assert!(json.contains("\"type\":\"inbound-rtp\""));
    }
}
