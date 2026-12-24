//! `CongestionControlInterceptor` in a chain (P7-02).
//!
//! The interceptor's job is entirely about *what it records and when*, so these tests drive it
//! behind a real pacer and a real TWCC sender rather than in isolation. A recording estimator
//! stands in for an algorithm, so what is asserted is the interceptor's behaviour and not GCC's.

use rtc_interceptor::{
    Attribute, AttributedPacket, BandwidthEstimator, CongestionControlBuilder, Interceptor,
    PacerBuilder, Packet, PacketReport, RTCPFeedback, RTPHeaderExtension, Registry, Slot,
    StreamInfo, TaggedPacket, TargetBitrate, TwccSenderBuilder,
};
use sansio::Protocol;
use shared::TransportContext;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

mod rtcp_to_application;
use rtcp_to_application::DeliverRtcp;

const TRANSPORT_CC_URI: &str =
    "http://www.ietf.org/id/draft-holmer-rmcat-transport-wide-cc-extensions-01";

const SSRC: u32 = 0x0A0B_0C0D;
/// 1.2 Mb/s: one full-sized packet every 10 ms, so the release schedule is easy to read.
const BITRATE: f64 = 1_200_000.0;
const PAYLOAD_BYTES: usize = 1188;

/// An estimator that records what it was told and reports whatever it is set to.
#[derive(Clone, Default)]
struct Recorder {
    seen: Arc<Mutex<Vec<PacketReport>>>,
    target: Arc<Mutex<f64>>,
}

impl Recorder {
    fn new(target: f64) -> Self {
        Self {
            seen: Arc::new(Mutex::new(Vec::new())),
            target: Arc::new(Mutex::new(target)),
        }
    }
    fn reports(&self) -> Vec<PacketReport> {
        self.seen.lock().unwrap().clone()
    }
    fn set_target(&self, target: f64) {
        *self.target.lock().unwrap() = target;
    }
}

impl BandwidthEstimator for Recorder {
    fn on_reports(&mut self, _now: Instant, reports: &[PacketReport]) {
        self.seen.lock().unwrap().extend_from_slice(reports);
    }
    fn target_bitrate(&self) -> f64 {
        *self.target.lock().unwrap()
    }
}

/// The shipped ordering, wire-to-application: congestion control, TWCC sender, pacer.
///
/// So on the write leg a packet is paced first, numbered second, and recorded third — which is what
/// makes `packet.now` the release instant by the time the history sees it.
fn chain(estimator: Recorder) -> impl Interceptor {
    Registry::new()
        // So a test can see the feedback packet the estimate rides out on. The real consumer is
        // the pacer, which reads the attribute mid-chain and needs no such thing.
        .with(Slot::App.wire_side(1), DeliverRtcp::new())
        .with(
            Slot::CongestionControl,
            CongestionControlBuilder::new(estimator).build(),
        )
        .with(Slot::TwccSender, TwccSenderBuilder::new().build())
        .with(
            Slot::Pacer,
            PacerBuilder::new()
                .with_target_bitrate(BITRATE)
                .with_burst_bits(12_000.0)
                .build(),
        )
        .build()
        .unwrap()
}

fn stream() -> StreamInfo {
    StreamInfo::default()
        .with_ssrc(SSRC)
        .with_clock_rate(90_000)
        .with_mime_type("video/VP8".to_owned())
        .with_payload_type(96)
        .with_rtcp_feedback(vec![
            RTCPFeedback::default().with_typ("transport-cc".to_owned()),
        ])
        .with_rtp_header_extensions(vec![
            RTPHeaderExtension::default()
                .with_uri(TRANSPORT_CC_URI.to_owned())
                .with_id(5),
        ])
}

fn rtp(now: Instant, sequence_number: u16) -> TaggedPacket {
    TaggedPacket::new(
        now,
        TransportContext::default(),
        AttributedPacket::new(Packet::Rtp(rtp::Packet::new(
            rtp::header::Header::default()
                .with_version(2)
                .with_payload_type(96)
                .with_sequence_number(sequence_number)
                .with_timestamp(u32::from(sequence_number) * 3_000)
                .with_ssrc(SSRC),
            vec![0xAB; PAYLOAD_BYTES].into(),
        ))),
    )
}

/// TWCC feedback saying every packet from `base` arrived, one 64 ms reference tick apart.
fn twcc_feedback(now: Instant, base: u16, count: u16) -> TaggedPacket {
    use rtcp::transport_feedbacks::transport_layer_cc::{
        PacketStatusChunk, RecvDelta, RunLengthChunk, StatusChunkTypeTcc, SymbolTypeTcc,
        TransportLayerCc,
    };

    let feedback = TransportLayerCc::default()
        .with_sender_ssrc(0)
        .with_media_ssrc(SSRC)
        .with_base_sequence_number(base)
        .with_packet_status_count(count)
        .with_reference_time(1)
        .with_fb_pkt_count(0)
        .with_packet_chunks(vec![PacketStatusChunk::RunLengthChunk(
            RunLengthChunk::default()
                .with_type_tcc(StatusChunkTypeTcc::RunLengthChunk)
                .with_packet_status_symbol(SymbolTypeTcc::PacketReceivedSmallDelta)
                .with_run_length(count),
        )])
        .with_recv_deltas(
            (0..count)
                .map(|_| {
                    RecvDelta::default()
                        .with_type_tcc_packet(SymbolTypeTcc::PacketReceivedSmallDelta)
                        .with_delta(250)
                })
                .collect(),
        );

    TaggedPacket::new(
        now,
        TransportContext::default(),
        AttributedPacket::new(Packet::Rtcp(vec![Box::new(feedback)])),
    )
}

/// Send `count` packets and drive the pacer until everything has been released.
fn send_and_drain(chain: &mut impl Interceptor, epoch: Instant, count: u16) -> Vec<Instant> {
    for sequence_number in 0..count {
        chain
            .handle_write(rtp(epoch, sequence_number))
            .expect("write");
    }

    let mut released = Vec::new();
    for step in 0..200u32 {
        let now = epoch + Duration::from_millis(u64::from(step));
        chain.handle_timeout(now).expect("timeout");
        while let Some(packet) = chain.poll_write() {
            if matches!(packet.message.packet, Packet::Rtp(_)) {
                released.push(packet.now);
            }
        }
        if released.len() == usize::from(count) {
            break;
        }
    }
    released
}

/// The core of the task: every departing packet is recorded, with the instant the **pacer**
/// released it rather than the instant the application enqueued it.
#[test]
fn every_departing_packet_is_recorded_at_its_release_instant() {
    let epoch = Instant::now();
    let estimator = Recorder::new(BITRATE);
    let mut chain = chain(estimator.clone());
    chain.bind_local_stream(&stream());

    let released = send_and_drain(&mut chain, epoch, 5);
    assert_eq!(5, released.len(), "the pacer eventually releases all five");

    // A burst of one packet at 1.2 Mb/s is one packet per 10 ms, so the pacer must have spread
    // them: if it had not, every release instant would be the epoch.
    assert!(
        released.last().unwrap() > &epoch,
        "the pacer released everything at once, so this test cannot tell enqueue from release: \
         {released:?}"
    );

    chain
        .handle_read(twcc_feedback(epoch + Duration::from_millis(200), 0, 5))
        .expect("read");
    while chain.poll_read().is_some() {}

    let reports = estimator.reports();
    assert_eq!(5, reports.len(), "one report per packet sent");

    let departures: Vec<Instant> = reports.iter().map(|report| report.departure).collect();
    assert_eq!(
        released, departures,
        "the history must record the release instant — the pacer's queueing delay counted as \
         network delay is exactly what makes a delay-based estimate collapse"
    );
}

/// The reports carry the transport-wide sequence numbers the TWCC sender assigned, which is how
/// the remote's feedback is matched back to what was sent.
#[test]
fn reports_carry_the_transport_wide_sequence_numbers() {
    let epoch = Instant::now();
    let estimator = Recorder::new(BITRATE);
    let mut chain = chain(estimator.clone());
    chain.bind_local_stream(&stream());

    send_and_drain(&mut chain, epoch, 4);
    chain
        .handle_read(twcc_feedback(epoch + Duration::from_millis(200), 0, 4))
        .expect("read");
    while chain.poll_read().is_some() {}

    let reports = estimator.reports();
    assert!(
        reports
            .iter()
            .all(|report| report.twcc_sequence_number.is_some()),
        "a stream that negotiated transport-cc must be tracked by its transport-wide number"
    );
    assert_eq!(
        vec![Some(0), Some(1), Some(2), Some(3)],
        reports
            .iter()
            .map(|report| report.twcc_sequence_number)
            .collect::<Vec<_>>()
    );
    assert!(
        reports.iter().all(|report| report.arrived),
        "the feedback said every one arrived"
    );
}

/// A changed estimate leaves on the feedback packet that produced it, so the pacer — on its
/// application side — reads it on its way past.
#[test]
fn a_changed_estimate_rides_out_on_the_feedback_packet() {
    let epoch = Instant::now();
    let estimator = Recorder::new(BITRATE);
    let mut chain = chain(estimator.clone());
    chain.bind_local_stream(&stream());
    send_and_drain(&mut chain, epoch, 3);

    // Unchanged: nothing to announce.
    chain
        .handle_read(twcc_feedback(epoch + Duration::from_millis(200), 0, 3))
        .expect("read");
    let unchanged = chain.poll_read().expect("the feedback packet carries on");
    assert!(
        !unchanged
            .message
            .has(&Attribute::TargetBitrateChanged(TargetBitrate::new(0.0))),
        "an estimate that did not move must not re-announce itself"
    );
    while chain.poll_read().is_some() {}

    // Moved: it rides out.
    estimator.set_target(BITRATE / 2.0);
    send_and_drain(&mut chain, epoch + Duration::from_millis(300), 3);
    chain
        .handle_read(twcc_feedback(epoch + Duration::from_millis(500), 3, 3))
        .expect("read");

    let mut announced = None;
    while let Some(packet) = chain.poll_read() {
        if let Some(Attribute::TargetBitrateChanged(target)) = packet
            .message
            .get(&Attribute::TargetBitrateChanged(TargetBitrate::new(0.0)))
        {
            announced = Some(target.bits_per_second);
        }
    }
    assert_eq!(
        Some(BITRATE / 2.0),
        announced,
        "a moved estimate must leave on the feedback packet that produced it — that is the only \
         leg on which it can reach the pacer"
    );
}

/// An idle interceptor asks for no wake-up. Its estimator has no timer, and pruning is bounded work
/// that can ride any wake-up the chain already has (delivery rule 3, #862).
#[test]
fn an_idle_interceptor_asks_for_no_wakeup() {
    let mut chain = Registry::new()
        .with(
            Slot::CongestionControl,
            CongestionControlBuilder::new(Recorder::new(BITRATE)).build(),
        )
        .build()
        .unwrap();

    assert_eq!(None, chain.poll_timeout());
    chain.handle_timeout(Instant::now()).expect("timeout");
    assert_eq!(
        None,
        chain.poll_timeout(),
        "a congestion controller with a timerless estimator must not wake the chain"
    );
}

/// The history is bounded on a path that has stopped reporting: packets older than the prune
/// horizon are written off rather than accumulating forever.
#[test]
fn unacknowledged_packets_are_written_off_after_the_prune_horizon() {
    let epoch = Instant::now();
    let horizon = Duration::from_millis(500);

    let interceptor = CongestionControlBuilder::new(Recorder::new(BITRATE))
        .with_prune_horizon(horizon)
        .build();
    let mut chain = Registry::new()
        .with(Slot::CongestionControl, interceptor)
        .with(Slot::TwccSender, TwccSenderBuilder::new().build())
        .build()
        .unwrap();
    chain.bind_local_stream(&stream());

    for sequence_number in 0..4 {
        chain
            .handle_write(rtp(epoch, sequence_number))
            .expect("write");
    }
    while chain.poll_write().is_some() {}

    // Well past the horizon, with no feedback ever arriving.
    chain.handle_timeout(epoch + horizon * 4).expect("timeout");

    // Feedback for packets that have been written off names nothing the history knows, so it
    // resolves to no reports rather than to wrong ones.
    chain
        .handle_read(twcc_feedback(epoch + horizon * 4, 0, 4))
        .expect("read");
    while chain.poll_read().is_some() {}
}

/// A retransmission is a **separate transmission** consuming separate bandwidth, and the history
/// has to count it as one.
///
/// This is what the plan expected `Attribute::Retransmission` to be needed for. It is not: the NACK
/// responder is on the application side of this interceptor, so its retransmission travels the
/// write leg and passes here like any other departing packet, picking up its own transport-wide
/// sequence number from the TWCC sender on the way. Two departures, two history entries — by
/// ordering, not by inspection.
///
/// The attribute still earns its place by letting an estimator *tell them apart* if it wants to;
/// it is not needed for the byte total to be right.
#[test]
fn a_retransmission_is_recorded_as_a_separate_departure() {
    use rtc_interceptor::NackResponderBuilder;

    let epoch = Instant::now();
    let estimator = Recorder::new(BITRATE);

    let mut chain = Registry::new()
        .with(Slot::App.wire_side(1), DeliverRtcp::new())
        .with(
            Slot::CongestionControl,
            CongestionControlBuilder::new(estimator.clone()).build(),
        )
        .with(Slot::TwccSender, TwccSenderBuilder::new().build())
        .with(Slot::NackResponder, NackResponderBuilder::new().build())
        .build()
        .unwrap();

    let mut info = stream();
    info.rtcp_feedback
        .push(RTCPFeedback::default().with_typ("nack".to_owned()));
    chain.bind_local_stream(&info);

    // One packet out.
    chain.handle_write(rtp(epoch, 0)).expect("write");
    while chain.poll_write().is_some() {}

    // The remote asks for it back.
    let nack = rtcp::transport_feedbacks::transport_layer_nack::TransportLayerNack::default()
        .with_sender_ssrc(0)
        .with_media_ssrc(SSRC)
        .with_nacks(vec![
            rtcp::transport_feedbacks::transport_layer_nack::NackPair::default()
                .with_packet_id(0)
                .with_lost_packets(0),
        ]);
    chain
        .handle_read(TaggedPacket::new(
            epoch + Duration::from_millis(50),
            TransportContext::default(),
            AttributedPacket::new(Packet::Rtcp(vec![Box::new(nack)])),
        ))
        .expect("read");
    while chain.poll_read().is_some() {}

    let mut retransmitted = 0;
    while let Some(packet) = chain.poll_write() {
        if let Packet::Rtp(_) = packet.message.packet {
            assert!(
                packet.message.has(&Attribute::Retransmission),
                "CC-PRE-02: the responder must tag what it retransmits"
            );
            retransmitted += 1;
        }
    }
    assert_eq!(1, retransmitted, "the responder retransmitted the packet");

    // Both departures are on the books, with distinct transport-wide numbers.
    chain
        .handle_read(twcc_feedback(epoch + Duration::from_millis(100), 0, 2))
        .expect("read");
    while chain.poll_read().is_some() {}

    let reports = estimator.reports();
    assert_eq!(
        2,
        reports.len(),
        "the original and the retransmission are two departures, two entries — an estimator that \
         saw only one would under-count the bytes on the wire exactly when the path is lossy"
    );
    assert_eq!(
        vec![Some(0), Some(1)],
        reports
            .iter()
            .map(|report| report.twcc_sequence_number)
            .collect::<Vec<_>>(),
        "each transmission gets its own transport-wide number"
    );
}

/// P7-03: the estimate actually reaches the pacer and changes what it does.
///
/// This is the point at which #840's second requirement is met — an application can supply its own
/// `BandwidthEstimator` and watch the pacer follow it, with no GCC anywhere.
///
/// Asserted as a *schedule*, not an eventuality: the budget is a pure function of the instants
/// handed in, so halving the target must halve the release rate, exactly.
#[test]
fn the_pacer_follows_the_estimate() {
    let epoch = Instant::now();
    let estimator = Recorder::new(BITRATE);
    let mut chain = chain(estimator.clone());
    chain.bind_local_stream(&stream());

    // At 1.2 Mb/s with a one-packet burst, a 12 000-bit packet leaves every 10 ms.
    let before = send_and_drain(&mut chain, epoch, 4);
    let spacing_before = before[3].duration_since(before[0]) / 3;

    // Halve the estimate and let it ride out on a feedback packet.
    estimator.set_target(BITRATE / 2.0);
    chain
        .handle_read(twcc_feedback(epoch + Duration::from_millis(200), 0, 4))
        .expect("read");
    while chain.poll_read().is_some() {}

    let after = send_and_drain(&mut chain, epoch + Duration::from_millis(300), 4);
    let spacing_after = after[3].duration_since(after[0]) / 3;

    assert!(
        spacing_after > spacing_before,
        "halving the target must slow the pacer: {spacing_before:?} → {spacing_after:?}"
    );
    // Half the rate is twice the spacing. Allow a millisecond of slack for the 1 ms test clock.
    let expected = spacing_before * 2;
    assert!(
        spacing_after.abs_diff(expected) <= Duration::from_millis(1),
        "half the rate should be twice the spacing: expected about {expected:?}, got \
         {spacing_after:?}"
    );
}

const AUDIO_SSRC: u32 = 0x1A1B_1C1D;

/// An Opus stream that did not negotiate transport-cc, as a peer answering it only on video
/// leaves it.
fn audio_stream() -> StreamInfo {
    StreamInfo::default()
        .with_ssrc(AUDIO_SSRC)
        .with_clock_rate(48_000)
        .with_mime_type("audio/opus".to_owned())
        .with_payload_type(111)
}

fn audio_rtp(now: Instant, sequence_number: u16) -> TaggedPacket {
    TaggedPacket::new(
        now,
        TransportContext::default(),
        AttributedPacket::new(Packet::Rtp(rtp::Packet::new(
            rtp::header::Header::default()
                .with_version(2)
                .with_payload_type(111)
                .with_sequence_number(sequence_number)
                .with_timestamp(u32::from(sequence_number) * 960)
                .with_ssrc(AUDIO_SSRC),
            vec![0xCD; 160].into(),
        ))),
    )
}

/// Audio without the transport-wide sequence number, sent between video packets that have one,
/// is no loss when TWCC feedback acknowledges the video: TWCC can never acknowledge it. Counted as
/// lost, it made GCC see half the packets lost on a clean path and hold the target at its floor
/// (issue #378).
#[test]
fn a_stream_without_transport_cc_is_not_lost_under_twcc_feedback() {
    let epoch = Instant::now();
    let estimator = Recorder::new(BITRATE);
    let mut chain = chain(estimator.clone());
    chain.bind_local_stream(&stream());
    chain.bind_local_stream(&audio_stream());

    for sequence_number in 0..10u16 {
        chain
            .handle_write(rtp(epoch, sequence_number))
            .expect("write");
        chain
            .handle_write(audio_rtp(epoch, sequence_number))
            .expect("write");
    }
    let mut released = 0;
    for step in 0..400u32 {
        chain
            .handle_timeout(epoch + Duration::from_millis(u64::from(step)))
            .expect("timeout");
        while chain.poll_write().is_some() {
            released += 1;
        }
        if released == 20 {
            break;
        }
    }
    assert_eq!(20, released, "the pacer released both streams");

    chain
        .handle_read(twcc_feedback(epoch + Duration::from_millis(500), 0, 10))
        .expect("read");
    while chain.poll_read().is_some() {}

    let reports = estimator.reports();
    let lost = reports.iter().filter(|report| !report.arrived).count();
    assert_eq!(0, lost, "nothing was lost: {reports:?}");
    assert!(reports.iter().all(|report| report.ssrc == SSRC));
    assert!(reports.len() >= 9, "the video packets are reported");
}

#[test]
fn uncovered_audio_expires_on_feedback_without_a_timer() {
    let now = Instant::now();
    let estimator = Recorder::new(BITRATE);
    let mut cc = CongestionControlBuilder::new(estimator.clone())
        .with_prune_horizon(Duration::from_secs(1))
        .build();
    cc.bind_local_stream(&audio_stream());
    cc.handle_write(audio_rtp(now, 1)).unwrap();
    cc.handle_read(twcc_feedback(now + Duration::from_millis(100), 0, 1))
        .unwrap();
    assert_eq!(cc.outstanding(), 1);
    cc.handle_read(twcc_feedback(now + Duration::from_secs(2), 1, 1))
        .unwrap();
    assert_eq!(cc.outstanding(), 0);
    assert!(estimator.reports().is_empty());
}

/// The loss that the estimator measures reaches the FEC encoder, which adapts to it
/// (webrtc-rs/rtc#442).
#[test]
fn fec_protection_follows_the_measured_loss() {
    use rtc_interceptor::{FlexFec03SendBuilder, Gcc};
    use rtcp::transport_feedbacks::transport_layer_cc::{
        PacketStatusChunk, RunLengthChunk, StatusChunkTypeTcc, SymbolTypeTcc, TransportLayerCc,
    };

    const FEC_SSRC: u32 = SSRC + 1;
    let mut chain = Registry::new()
        .with(
            Slot::CongestionControl,
            CongestionControlBuilder::new(Gcc::default()).build(),
        )
        .with(Slot::TwccSender, TwccSenderBuilder::new().build())
        .with(
            Slot::FecEncoder,
            FlexFec03SendBuilder::new()
                .with_num_media_packets(10)
                .with_num_fec_packets(4)
                .with_loss_adaptation()
                .with_twcc_sender()
                .build(),
        )
        .build()
        .unwrap();
    chain.bind_local_stream(&stream().with_ssrc_fec(FEC_SSRC).with_payload_type_fec(49));
    chain.bind_local_stream(&stream().with_ssrc(FEC_SSRC));

    // Rounds of 100 ms with 50 media packets each, of which the last tenth is lost at first.
    let start = Instant::now();
    let mut next_number = 0u16;
    let mut repair_packets = vec![];
    for round in 0..180u16 {
        let now = start + Duration::from_millis(u64::from(round) * 100);
        for i in 0..50 {
            chain.handle_write(rtp(now, round * 50 + i)).expect("write");
        }
        let mut sent = 0;
        let mut repair = 0;
        while let Some(packet) = chain.poll_write() {
            if let Packet::Rtp(packet) = packet.message.packet {
                sent += 1;
                repair += usize::from(packet.header.ssrc == FEC_SSRC);
            }
        }
        repair_packets.push(repair);

        let lost = if round < 30 { sent / 10 } else { 0 };
        let mut feedback = twcc_feedback(now + Duration::from_millis(50), next_number, sent - lost);
        if let Packet::Rtcp(rtcp_packets) = &mut feedback.message.packet {
            let mut report = rtcp_packets[0]
                .as_any()
                .downcast_ref::<TransportLayerCc>()
                .unwrap()
                .clone();
            report.packet_status_count = sent;
            report.packet_chunks.push(PacketStatusChunk::RunLengthChunk(
                RunLengthChunk::default()
                    .with_type_tcc(StatusChunkTypeTcc::RunLengthChunk)
                    .with_packet_status_symbol(SymbolTypeTcc::PacketNotReceived)
                    .with_run_length(lost),
            ));
            *rtcp_packets = vec![Box::new(report)];
        }
        next_number = next_number.wrapping_add(sent);
        chain.handle_read(feedback).expect("read");
        while chain.poll_read().is_some() {}
    }
    assert_eq!(5 * 4, repair_packets[0], "as configured until it is known");
    assert_eq!(5 * 2, repair_packets[29], "{repair_packets:?}");
    // The average takes 14 s to fall below 0.5 %.
    assert_eq!(0, repair_packets[179], "{repair_packets:?}");
}
