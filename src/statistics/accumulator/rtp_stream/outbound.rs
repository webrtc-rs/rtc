use crate::rtp_transceiver::rtp_sender::RtpCodecKind;
use crate::rtp_transceiver::{PayloadType, RTCRtpTransceiverId, SSRC};
use crate::statistics::accumulator::{EncoderStatsUpdate, jitter_in_seconds, text};
use crate::statistics::stats::rtp_stream::RTCRtpStreamStats;
use crate::statistics::stats::rtp_stream::received::RTCReceivedRtpStreamStats;
use crate::statistics::stats::rtp_stream::received::remote_inbound::RTCRemoteInboundRtpStreamStats;
use crate::statistics::stats::rtp_stream::sent::RTCSentRtpStreamStats;
use crate::statistics::stats::rtp_stream::sent::outbound::RTCOutboundRtpStreamStats;
use crate::statistics::stats::{RTCQualityLimitationReason, RTCStats, RTCStatsType};
use rtcp::reception_report::ReceptionReport;
use shared::time::SystemInstant;
use std::collections::VecDeque;
use std::time::Instant;

/// How many of the last sender reports a receiver report is matched with.
///
/// It names the last one that arrived (RFC 3550 section 6.4.1), so this covers a round trip time of
/// several report intervals.
const MAX_SENDER_REPORTS: usize = 8;

/// Accumulated statistics for an outbound RTP stream.
///
/// This struct tracks packet counters, RTCP feedback received,
/// and video frame metrics for an outgoing RTP stream.
///
/// An `Option` is a value that nothing has reported yet. That stays so for the ones that no code of
/// this crate reports.
#[derive(Debug, Default)]
pub struct OutboundRtpStreamAccumulator {
    // Base identification
    /// The SSRC identifier for this stream.
    pub ssrc: SSRC,
    /// The media kind (audio/video).
    pub kind: RtpCodecKind,
    /// Reference to the transport stats.
    pub transport_id: String,
    /// Reference to the codec stats.
    pub codec_id: String,
    /// The media stream identification tag from SDP.
    pub mid: String,
    /// The RTP stream ID (RID) for simulcast.
    pub rid: String,
    /// The encoding index in simulcast.
    pub encoding_index: u32,
    /// Reference to the media source stats.
    pub media_source_id: String,
    /// The transceiver ID that owns this stream (for filtering).
    pub transceiver_id: RTCRtpTransceiverId,

    // Packet counters
    /// Total RTP packets sent.
    pub packets_sent: u64,
    /// Total payload bytes sent.
    pub bytes_sent: u64,
    /// Total RTP header bytes sent.
    pub header_bytes_sent: u64,
    /// Timestamp of the last RTP packet sent.
    pub last_packet_sent_timestamp: Option<Instant>,

    // Retransmission
    /// Retransmitted packets sent (RTX).
    pub retransmitted_packets_sent: u64,
    /// Retransmitted bytes sent.
    pub retransmitted_bytes_sent: u64,
    /// RTX SSRC if available.
    pub rtx_ssrc: Option<u32>,

    // Frame tracking (RTP-level)
    /// Frames sent.
    pub frames_sent: Option<u32>,
    /// Huge frames sent (larger than average).
    pub huge_frames_sent: Option<u32>,
    /// Current frame rate.
    pub frames_per_second: Option<f64>,

    // RTCP feedback received
    /// Number of NACKs received for this stream.
    pub nack_count: u32,
    /// Number of FIRs received for this stream.
    pub fir_count: u32,
    /// Number of PLIs received for this stream.
    pub pli_count: u32,

    // Timing
    /// Total packet send delay in seconds.
    pub total_packet_send_delay: Option<f64>,

    // State
    /// Whether the stream is actively sending.
    pub active: bool,

    // Quality limitation (from BWE/interceptor)
    /// Current quality limitation reason.
    pub quality_limitation_reason: Option<RTCQualityLimitationReason>,
    /// Number of resolution changes due to quality limitations.
    pub quality_limitation_resolution_changes: Option<u32>,
    /// Target bitrate from bandwidth estimation.
    pub target_bitrate: Option<f64>,

    /// The sequence number of the first RTP packet sent.
    pub first_sequence_number: Option<u16>,
    /// The payload type of the last RTP packet sent.
    pub last_payload_type: Option<PayloadType>,
    /// The clock rate of the codec in Hz, once the codec is known.
    pub clock_rate: Option<u32>,

    // Remote receiver info (from the report blocks of RTCP RR and SR)
    /// Number of reports of the remote receiver about this stream.
    pub remote_reports: u64,
    /// Packets received by the remote receiver, worked out from its last report.
    pub remote_packets_received: Option<u64>,
    /// Packets lost at the remote receiver. Negative if it got more duplicates.
    pub remote_packets_lost: i64,
    /// Interarrival jitter at the remote receiver, in RTP timestamp units.
    pub remote_jitter: u32,
    /// Fraction lost at the remote receiver.
    pub remote_fraction_lost: f64,
    /// The last round trip time measurement in seconds.
    pub remote_round_trip_time: Option<f64>,
    /// The sum of all round trip time measurements in seconds.
    pub remote_total_round_trip_time: f64,
    /// Number of RTT measurements.
    pub rtt_measurements: u64,
    /// The last sender reports sent: the middle 32 bits of the NTP time, and when.
    pub sender_reports: VecDeque<(u32, Instant)>,

    // Application-provided stats (encoder)
    /// Encoder statistics provided by the application.
    pub encoder_stats: Option<EncoderStatsUpdate>,
}

impl OutboundRtpStreamAccumulator {
    /// Called when an RTP packet is sent.
    pub fn on_rtp_sent(&mut self, header_bytes: usize, payload_bytes: usize, now: Instant) {
        self.packets_sent += 1;
        self.header_bytes_sent += header_bytes as u64;
        self.bytes_sent += payload_bytes as u64;
        self.last_packet_sent_timestamp = Some(now);
    }

    /// Called when a NACK is received.
    pub fn on_nack_received(&mut self) {
        self.nack_count += 1;
    }

    /// Called when a FIR is received.
    pub fn on_fir_received(&mut self) {
        self.fir_count += 1;
    }

    /// Called when a PLI is received.
    pub fn on_pli_received(&mut self) {
        self.pli_count += 1;
    }

    /// Called when an RTX packet is sent.
    pub fn on_rtx_sent(&mut self, bytes: usize) {
        self.retransmitted_packets_sent += 1;
        self.retransmitted_bytes_sent += bytes as u64;
    }

    /// Called when an RTCP Sender Report about this stream is sent.
    pub fn on_rtcp_sr_sent(&mut self, ntp_time: u64, now: Instant) {
        if self.sender_reports.len() == MAX_SENDER_REPORTS {
            self.sender_reports.pop_front();
        }
        self.sender_reports
            .push_back((middle_of_ntp_time(ntp_time), now));
    }

    /// Called when a report block about this stream is received from remote.
    pub fn on_rtcp_report_received(&mut self, report: &ReceptionReport, now: Instant) {
        self.remote_reports += 1;
        self.remote_packets_lost = i64::from(report.total_lost);
        self.remote_jitter = report.jitter;
        self.remote_fraction_lost = f64::from(report.fraction_lost) / 256.0;
        self.remote_packets_received = self.packets_received_by_remote(report);
        if let Some(rtt) = self.round_trip_time(report, now) {
            self.remote_round_trip_time = Some(rtt);
            self.remote_total_round_trip_time += rtt;
            self.rtt_measurements += 1;
        }
    }

    /// The packets the remote receiver expected, less the ones it lost (RFC 3550 appendix A.3).
    ///
    /// The expected ones are counted from the first packet sent. The receiver counts from the
    /// first one it got.
    fn packets_received_by_remote(&self, report: &ReceptionReport) -> Option<u64> {
        let first = i64::from(self.first_sequence_number?);
        let mut highest = i64::from(report.last_sequence_number);
        if highest < first {
            // The sequence number wrapped before the first packet that arrived, so the receiver
            // has not counted that cycle.
            highest += 1 << 16;
        }
        let received = highest - first + 1 - i64::from(report.total_lost);
        Some(received.max(0) as u64)
    }

    /// The time since the sender report that `report` names, less the time the remote receiver
    /// held it (RFC 3550 section 6.4.1).
    ///
    /// `None` if the remote receiver has not got a sender report, or one that is not known here.
    fn round_trip_time(&self, report: &ReceptionReport, now: Instant) -> Option<f64> {
        if report.last_sender_report == 0 || report.delay == 0 {
            return None;
        }
        let (_, sent) = self
            .sender_reports
            .iter()
            .rfind(|(ntp_time, _)| *ntp_time == report.last_sender_report)?;
        let elapsed = now.saturating_duration_since(*sent).as_secs_f64();
        let held = f64::from(report.delay) / 65536.0;
        Some((elapsed - held).max(0.0))
    }

    /// Called when a video frame is sent (marker bit set).
    pub fn on_frame_sent(&mut self, is_huge: bool) {
        *self.frames_sent.get_or_insert(0) += 1;
        *self.huge_frames_sent.get_or_insert(0) += u32::from(is_huge);
    }

    /// Creates a snapshot of the accumulated stats at the given timestamp.
    pub fn snapshot(&self, now: Instant, id: &str) -> RTCOutboundRtpStreamStats {
        let is_video = self.kind == RtpCodecKind::Video;
        let encoder = self.encoder_stats.as_ref().filter(|_| is_video);
        let has_rtx = self.rtx_ssrc.is_some();

        RTCOutboundRtpStreamStats {
            sent_rtp_stream_stats: RTCSentRtpStreamStats {
                rtp_stream_stats: RTCRtpStreamStats {
                    stats: RTCStats {
                        timestamp: SystemInstant::now(now),
                        typ: RTCStatsType::OutboundRTP,
                        id: id.to_string(),
                    },
                    ssrc: self.ssrc,
                    kind: self.kind,
                    transport_id: text(&self.transport_id),
                    codec_id: text(&self.codec_id),
                },
                packets_sent: Some(self.packets_sent),
                bytes_sent: Some(self.bytes_sent),
            },
            mid: text(&self.mid),
            media_source_id: text(&self.media_source_id),
            remote_id: self.has_remote().then(|| self.remote_id()),
            rid: text(&self.rid).filter(|_| is_video),
            encoding_index: is_video.then_some(self.encoding_index),
            header_bytes_sent: Some(self.header_bytes_sent),
            retransmitted_packets_sent: has_rtx.then_some(self.retransmitted_packets_sent),
            retransmitted_bytes_sent: has_rtx.then_some(self.retransmitted_bytes_sent),
            rtx_ssrc: self.rtx_ssrc,
            target_bitrate: self.target_bitrate,
            frame_width: encoder.map(|s| s.frame_width),
            frame_height: encoder.map(|s| s.frame_height),
            frames_per_second: self.frames_per_second.filter(|_| is_video),
            frames_sent: self.frames_sent.filter(|_| is_video),
            huge_frames_sent: self.huge_frames_sent.filter(|_| is_video),
            frames_encoded: encoder.map(|s| s.frames_encoded),
            key_frames_encoded: encoder.map(|s| s.key_frames_encoded),
            qp_sum: encoder.map(|s| s.qp_sum),
            psnr_sum: None,
            psnr_measurements: None,
            total_encode_time: encoder.map(|s| s.total_encode_time),
            total_packet_send_delay: self.total_packet_send_delay,
            quality_limitation_reason: self.quality_limitation_reason.filter(|_| is_video),
            quality_limitation_durations: None,
            quality_limitation_resolution_changes: self
                .quality_limitation_resolution_changes
                .filter(|_| is_video),
            nack_count: Some(self.nack_count),
            fir_count: is_video.then_some(self.fir_count),
            pli_count: is_video.then_some(self.pli_count),
            encoder_implementation: encoder.map(|s| s.encoder_implementation.clone()),
            power_efficient_encoder: encoder.map(|s| s.power_efficient_encoder),
            active: Some(self.active),
            scalability_mode: encoder.map(|s| s.scalability_mode.clone()),
            packets_sent_with_ect1: None,
        }
    }

    /// Whether the remote peer has reported on this stream.
    pub fn has_remote(&self) -> bool {
        self.remote_reports != 0
    }

    fn remote_id(&self) -> String {
        format!("RTCRemoteInboundRTPStream_{}_{}", self.kind, self.ssrc)
    }

    /// Creates a snapshot of remote inbound stats from RTCP report blocks, once there is one.
    pub fn snapshot_remote(&self, now: Instant) -> Option<RTCRemoteInboundRtpStreamStats> {
        self.has_remote().then(|| RTCRemoteInboundRtpStreamStats {
            received_rtp_stream_stats: RTCReceivedRtpStreamStats {
                rtp_stream_stats: RTCRtpStreamStats {
                    stats: RTCStats {
                        timestamp: SystemInstant::now(now),
                        typ: RTCStatsType::RemoteInboundRTP,
                        id: self.remote_id(),
                    },
                    ssrc: self.ssrc,
                    kind: self.kind,
                    transport_id: text(&self.transport_id),
                    codec_id: text(&self.codec_id),
                },
                packets_received: self.remote_packets_received,
                packets_received_with_ect1: None,
                packets_received_with_ce: None,
                packets_reported_as_lost: None,
                packets_reported_as_lost_but_recovered: None,
                packets_lost: Some(self.remote_packets_lost),
                jitter: jitter_in_seconds(Some(self.remote_jitter), self.clock_rate),
            },
            local_id: Some(format!("RTCOutboundRTPStream_{}_{}", self.kind, self.ssrc)),
            round_trip_time: self.remote_round_trip_time,
            total_round_trip_time: Some(self.remote_total_round_trip_time),
            fraction_lost: Some(self.remote_fraction_lost),
            round_trip_time_measurements: Some(self.rtt_measurements),
            packets_with_bleached_ect1_marking: None,
        })
    }
}

/// The part of an NTP time that a report block repeats (RFC 3550 section 6.4.1, LSR).
fn middle_of_ntp_time(ntp_time: u64) -> u32 {
    (ntp_time >> 16) as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default() {
        let acc = OutboundRtpStreamAccumulator::default();
        assert_eq!(acc.ssrc, 0);
        assert_eq!(acc.packets_sent, 0);
        assert_eq!(acc.bytes_sent, 0);
        assert_eq!(acc.header_bytes_sent, 0);
        assert_eq!(acc.retransmitted_packets_sent, 0);
        assert_eq!(acc.retransmitted_bytes_sent, 0);
        assert_eq!(acc.frames_sent, None);
        assert_eq!(acc.huge_frames_sent, None);
        assert_eq!(acc.nack_count, 0);
        assert_eq!(acc.fir_count, 0);
        assert_eq!(acc.pli_count, 0);
        assert!(!acc.active);
    }

    #[test]
    fn test_on_rtp_sent() {
        let mut acc = OutboundRtpStreamAccumulator::default();
        let now = Instant::now();

        acc.on_rtp_sent(12, 1188, now);
        assert_eq!(acc.packets_sent, 1);
        assert_eq!(acc.header_bytes_sent, 12);
        assert_eq!(acc.bytes_sent, 1188);
        assert_eq!(acc.last_packet_sent_timestamp, Some(now));

        let later = now + std::time::Duration::from_millis(20);
        acc.on_rtp_sent(12, 1000, later);
        assert_eq!(acc.packets_sent, 2);
        assert_eq!(acc.header_bytes_sent, 24);
        assert_eq!(acc.bytes_sent, 2188);
        assert_eq!(acc.last_packet_sent_timestamp, Some(later));
    }

    #[test]
    fn test_rtcp_feedback_counters() {
        let mut acc = OutboundRtpStreamAccumulator::default();

        acc.on_nack_received();
        acc.on_nack_received();
        assert_eq!(acc.nack_count, 2);

        acc.on_fir_received();
        assert_eq!(acc.fir_count, 1);

        acc.on_pli_received();
        acc.on_pli_received();
        acc.on_pli_received();
        assert_eq!(acc.pli_count, 3);
    }

    #[test]
    fn test_on_rtx_sent() {
        let mut acc = OutboundRtpStreamAccumulator::default();

        acc.on_rtx_sent(500);
        acc.on_rtx_sent(600);
        assert_eq!(acc.retransmitted_packets_sent, 2);
        assert_eq!(acc.retransmitted_bytes_sent, 1100);
    }

    /// A report block that names no sender report.
    fn report(last_sequence_number: u32, total_lost: i32, jitter: u32) -> ReceptionReport {
        ReceptionReport::default()
            .with_last_sequence_number(last_sequence_number)
            .with_total_lost(total_lost)
            .with_jitter(jitter)
    }

    fn sending_from(first_sequence_number: u16) -> OutboundRtpStreamAccumulator {
        OutboundRtpStreamAccumulator {
            kind: RtpCodecKind::Video,
            first_sequence_number: Some(first_sequence_number),
            clock_rate: Some(90_000),
            ..Default::default()
        }
    }

    #[test]
    fn test_no_remote_stats_before_a_report() {
        let now = Instant::now();
        let mut acc = sending_from(1);
        assert!(acc.snapshot_remote(now).is_none());
        assert_eq!(acc.snapshot(now, "id").remote_id, None);

        acc.on_rtcp_report_received(&report(1, 0, 0), now);
        let remote = acc.snapshot_remote(now).expect("a report arrived");
        assert_eq!(
            acc.snapshot(now, "id").remote_id,
            Some(remote.received_rtp_stream_stats.rtp_stream_stats.stats.id)
        );
    }

    /// The packets that arrived, not the sequence number of the last one.
    #[test]
    fn test_packets_received_by_the_remote() {
        // The first sequence number sent, and the last one and the loss in the report.
        for (first, last, lost, expected) in [
            (1, 100, 0, 100),
            (5000, 5099, 10, 90),
            // Duplicates make the loss negative (RFC 3550 section 6.4.1).
            (1, 100, -1, 101),
            // Wrapped: the receiver counts the cycles in the upper 16 bits.
            (65_530, (1 << 16) + 9, 0, 16),
            (65_530, (3 << 16) + 9, 6, 2 * 65_536 + 10),
            // Wrapped before the first packet that arrived, so the receiver has no cycle yet.
            (65_530, 9, 0, 16),
            // More lost than sent, which only a wrong report can say.
            (1, 10, 50, 0),
        ] {
            let mut acc = sending_from(first);
            acc.on_rtcp_report_received(&report(last, lost, 0), Instant::now());
            assert_eq!(
                acc.remote_packets_received,
                Some(expected),
                "first {first}, last {last}, lost {lost}"
            );
            assert_eq!(acc.remote_packets_lost, i64::from(lost));
        }

        // Nothing to count from.
        let mut acc = OutboundRtpStreamAccumulator::default();
        acc.on_rtcp_report_received(&report(100, 0, 0), Instant::now());
        assert_eq!(acc.remote_packets_received, None);
    }

    /// The jitter is in seconds, whatever the clock rate of the codec.
    #[test]
    fn test_remote_jitter_in_seconds() {
        let now = Instant::now();
        for (clock_rate, expected) in [
            (Some(90_000), Some(0.01)),
            (Some(48_000), Some(0.01875)),
            (Some(0), None),
            (None, None),
        ] {
            let mut acc = sending_from(1);
            acc.clock_rate = clock_rate;
            acc.on_rtcp_report_received(&report(1, 0, 900), now);
            let remote = acc.snapshot_remote(now).expect("a report arrived");
            assert_eq!(remote.received_rtp_stream_stats.jitter, expected);
        }
    }

    /// RFC 3550 section 6.4.1: arrival time, less LSR, less DLSR.
    #[test]
    fn test_round_trip_time() {
        const SECOND: u32 = 65536;
        let start = Instant::now();
        let at = |millis| start + std::time::Duration::from_millis(millis);
        let ntp = |second: u64| (second << 32) | 0x8000_1234;
        // LSR is the middle of the NTP time: the low half of the seconds, the high half of the
        // fraction.
        let lsr = |second: u32| (second << 16) | 0x8000;
        let answer = |lsr, delay| {
            ReceptionReport::default()
                .with_last_sender_report(lsr)
                .with_delay(delay)
        };

        let mut acc = sending_from(1);
        acc.on_rtcp_sr_sent(ntp(100), at(0));
        acc.on_rtcp_sr_sent(ntp(101), at(1000));

        // No sender report arrived there, an unknown one did, or it was not held.
        for report in [
            answer(0, SECOND),
            answer(lsr(99), SECOND),
            answer(lsr(101), 0),
        ] {
            acc.on_rtcp_report_received(&report, at(1100));
        }
        assert_eq!(acc.remote_round_trip_time, None);
        let remote = acc.snapshot_remote(at(1100)).expect("reports arrived");
        assert_eq!(remote.round_trip_time, None);
        assert_eq!(remote.round_trip_time_measurements, Some(0));
        assert_eq!(remote.total_round_trip_time, Some(0.0));

        // 750 ms after the second report, which was held for 500 ms.
        acc.on_rtcp_report_received(&answer(lsr(101), SECOND / 2), at(1750));
        assert_eq!(acc.remote_round_trip_time, Some(0.25));

        // The first one arrived later than the second one: its own time counts.
        acc.on_rtcp_report_received(&answer(lsr(100), SECOND), at(2125));
        assert_eq!(acc.remote_round_trip_time, Some(1.125));

        // Held for longer than it has been away. The clocks run at different rates.
        acc.on_rtcp_report_received(&answer(lsr(101), 2 * SECOND), at(2999));
        let remote = acc.snapshot_remote(at(2999)).expect("reports arrived");
        assert_eq!(remote.round_trip_time, Some(0.0));
        assert_eq!(remote.round_trip_time_measurements, Some(3));
        assert_eq!(remote.total_round_trip_time, Some(1.375));
    }

    #[test]
    fn test_only_the_last_sender_reports_are_kept() {
        let now = Instant::now();
        let mut acc = sending_from(1);
        for second in 1..=100 {
            acc.on_rtcp_sr_sent(second << 32, now);
        }
        assert_eq!(acc.sender_reports.len(), MAX_SENDER_REPORTS);
        assert_eq!(acc.sender_reports.back(), Some(&(100 << 16, now)));
    }

    /// Per webrtc-stats, these members do not exist for audio.
    #[test]
    fn test_audio_has_no_video_members() {
        let mut acc = OutboundRtpStreamAccumulator {
            rid: "h".to_string(),
            encoder_stats: Some(EncoderStatsUpdate::default()),
            quality_limitation_reason: Some(RTCQualityLimitationReason::None),
            quality_limitation_resolution_changes: Some(0),
            frames_per_second: Some(0.0),
            ..Default::default()
        };
        acc.on_frame_sent(true);
        let members = |acc: &OutboundRtpStreamAccumulator| {
            let stats = acc.snapshot(Instant::now(), "id");
            serde_json::to_value(&stats).expect("should serialize")
        };
        let video_only = [
            "rid",
            "encodingIndex",
            "frameWidth",
            "frameHeight",
            "framesPerSecond",
            "framesSent",
            "hugeFramesSent",
            "framesEncoded",
            "keyFramesEncoded",
            "qpSum",
            "totalEncodeTime",
            "qualityLimitationReason",
            "qualityLimitationResolutionChanges",
            "firCount",
            "pliCount",
            "encoderImplementation",
            "powerEfficientEncoder",
            "scalabilityMode",
        ];
        for kind in [RtpCodecKind::Audio, RtpCodecKind::Video] {
            acc.kind = kind;
            let members = members(&acc);
            for name in video_only {
                let is_there = members.get(name).is_some();
                assert_eq!(is_there, kind == RtpCodecKind::Video, "{kind}: {name}");
            }
        }
    }

    #[test]
    fn test_on_frame_sent() {
        let mut acc = OutboundRtpStreamAccumulator::default();

        acc.on_frame_sent(false);
        acc.on_frame_sent(false);
        acc.on_frame_sent(true); // huge frame
        acc.on_frame_sent(false);
        acc.on_frame_sent(true); // huge frame

        assert_eq!(acc.frames_sent, Some(5));
        assert_eq!(acc.huge_frames_sent, Some(2));
    }

    #[test]
    fn test_full_outbound_stream_flow() {
        let mut acc = OutboundRtpStreamAccumulator {
            ssrc: 87654321,
            kind: RtpCodecKind::Video,
            transport_id: "RTCTransport_0".to_string(),
            codec_id: "RTCCodec_video_96".to_string(),
            mid: "0".to_string(),
            rid: "h".to_string(),
            rtx_ssrc: Some(87654322),
            active: true,
            ..Default::default()
        };

        let now = Instant::now();

        // Send RTP packets
        for i in 0..100 {
            acc.on_rtp_sent(12, 1200, now + std::time::Duration::from_millis(i * 33));
        }

        // Send frames
        for _ in 0..30 {
            acc.on_frame_sent(false);
        }
        acc.on_frame_sent(true); // One huge frame

        // Receive NACK and resend
        acc.on_nack_received();
        acc.on_rtx_sent(1200);

        // Receive RR from remote
        acc.first_sequence_number = Some(1);
        acc.on_rtcp_report_received(&report(100, 5, 180), now);

        assert_eq!(acc.packets_sent, 100);
        assert_eq!(acc.bytes_sent, 120000);
        assert_eq!(acc.frames_sent, Some(31));
        assert_eq!(acc.huge_frames_sent, Some(1));
        assert_eq!(acc.nack_count, 1);
        assert_eq!(acc.retransmitted_packets_sent, 1);
        assert_eq!(acc.retransmitted_bytes_sent, 1200);
        assert_eq!(acc.remote_packets_received, Some(95));
        assert_eq!(acc.remote_packets_lost, 5);
        assert_eq!(acc.remote_reports, 1);
    }

    #[test]
    fn test_snapshot() {
        let now = Instant::now();
        let mut acc = OutboundRtpStreamAccumulator {
            ssrc: 44444444,
            kind: RtpCodecKind::Audio,
            transport_id: "RTCTransport_0".to_string(),
            codec_id: "RTCCodec_audio_111".to_string(),
            mid: "1".to_string(),
            active: true,
            ..Default::default()
        };

        acc.on_rtp_sent(12, 160, now);
        acc.on_rtp_sent(12, 160, now);

        let stats = acc.snapshot(now, "RTCOutboundRTPStream_audio_44444444");

        assert_eq!(
            stats.sent_rtp_stream_stats.rtp_stream_stats.stats.id,
            "RTCOutboundRTPStream_audio_44444444"
        );
        assert_eq!(
            stats.sent_rtp_stream_stats.rtp_stream_stats.stats.typ,
            RTCStatsType::OutboundRTP
        );
        assert_eq!(stats.sent_rtp_stream_stats.rtp_stream_stats.ssrc, 44444444);
        assert_eq!(
            stats.sent_rtp_stream_stats.rtp_stream_stats.kind,
            RtpCodecKind::Audio
        );
        assert_eq!(stats.sent_rtp_stream_stats.packets_sent, Some(2));
        assert_eq!(stats.sent_rtp_stream_stats.bytes_sent, Some(320));
        assert_eq!(stats.header_bytes_sent, Some(24));
        assert_eq!(stats.mid, Some("1".to_string()));
        assert_eq!(stats.active, Some(true));
    }

    #[test]
    fn test_snapshot_remote() {
        let now = Instant::now();
        let mut acc = OutboundRtpStreamAccumulator {
            ssrc: 55555555,
            kind: RtpCodecKind::Video,
            transport_id: "RTCTransport_0".to_string(),
            codec_id: "RTCCodec_video_96".to_string(),
            clock_rate: Some(90_000),
            first_sequence_number: Some(1),
            ..Default::default()
        };

        acc.on_rtcp_report_received(&report(510, 10, 450), now);
        acc.on_rtcp_report_received(&report(1020, 20, 360).with_fraction_lost(64), now);

        let remote_stats = acc.snapshot_remote(now).expect("reports arrived");

        assert_eq!(
            remote_stats
                .received_rtp_stream_stats
                .rtp_stream_stats
                .stats
                .typ,
            RTCStatsType::RemoteInboundRTP
        );
        assert_eq!(
            remote_stats.received_rtp_stream_stats.rtp_stream_stats.ssrc,
            55555555
        );
        assert_eq!(
            remote_stats.received_rtp_stream_stats.packets_received,
            Some(1000)
        );
        assert_eq!(
            remote_stats.received_rtp_stream_stats.packets_lost,
            Some(20)
        );
        assert_eq!(remote_stats.received_rtp_stream_stats.jitter, Some(0.004));
        assert_eq!(remote_stats.fraction_lost, Some(0.25));
        assert_eq!(
            remote_stats.local_id.as_deref(),
            Some("RTCOutboundRTPStream_video_55555555")
        );
    }

    #[test]
    fn test_snapshot_json_serialization() {
        let now = Instant::now();
        let mut acc = OutboundRtpStreamAccumulator {
            ssrc: 66666666,
            kind: RtpCodecKind::Video,
            active: true,
            ..Default::default()
        };

        acc.on_rtp_sent(12, 1200, now);
        acc.on_frame_sent(false);
        acc.on_nack_received();

        let stats = acc.snapshot(now, "RTCOutboundRTPStream_video_66666666");

        let json = serde_json::to_string(&stats).expect("should serialize");
        assert!(json.contains("\"ssrc\":66666666"));
        assert!(json.contains("\"packetsSent\":1"));
        assert!(json.contains("\"bytesSent\":1200"));
        assert!(json.contains("\"framesSent\":1"));
        assert!(json.contains("\"nackCount\":1"));
        assert!(json.contains("\"active\":true"));
        assert!(json.contains("\"type\":\"outbound-rtp\""));
    }

    #[test]
    fn test_quality_limitation_tracking() {
        let mut acc = OutboundRtpStreamAccumulator {
            kind: RtpCodecKind::Video,
            ..Default::default()
        };

        acc.quality_limitation_reason = Some(RTCQualityLimitationReason::Bandwidth);
        acc.quality_limitation_resolution_changes = Some(3);
        acc.target_bitrate = Some(1_500_000.0);

        let now = Instant::now();
        let stats = acc.snapshot(now, "test");

        assert_eq!(
            stats.quality_limitation_reason,
            Some(RTCQualityLimitationReason::Bandwidth)
        );
        assert_eq!(stats.quality_limitation_resolution_changes, Some(3));
        assert_eq!(stats.target_bitrate, Some(1_500_000.0));
    }
}
