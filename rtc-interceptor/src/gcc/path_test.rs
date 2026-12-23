//! The delay stages of [`Gcc`](crate::Gcc) over the paths of `tests/path_simulator`.

#[path = "../../tests/path_simulator/mod.rs"]
mod path_simulator;

use super::overuse::{OveruseDetector, Usage};
use super::slope::SlopeEstimator;
use crate::PacketReport;
use path_simulator::{Path, PathProfile};
use std::time::{Duration, Instant};

const SSRC: u32 = 0x00C0_FFEE;
/// One packet every 10 ms makes 1.2 Mb/s.
const PACKET_BITS: f64 = 12_000.0;

// ---------------------------------------------------------------------------------------
// P7-04 — the delay trend, against the fixtures
// ---------------------------------------------------------------------------------------

/// The delay trend must separate the two fixtures: flat on a steady path, clearly positive on a
/// queueing one. Everything P7-05 and P7-06 do rests on that separation being real.
///
/// Note what this does **not** cover: the fixture offers one packet every 10 ms, well outside the
/// 5 ms burst interval, so every packet is its own group and the accumulator's grouping is a no-op
/// here. Widening or disabling the burst interval leaves this test green. Grouping is pinned by
/// `gcc::arrival_group`'s own tests instead, against hand-built bursts.
#[test]
fn the_delay_trend_separates_a_steady_path_from_a_queueing_one() {
    let trend_over = |profile: PathProfile| -> f64 {
        let epoch = Instant::now();
        let mut path = Path::new(profile, epoch);
        let mut slope = SlopeEstimator::new();
        let mut offered = Vec::new();

        for step in 0..150u64 {
            let at = epoch + Duration::from_millis(step * 10);
            path.offer(at, step as u16, PACKET_BITS);
            offered.push(at);
            path.drain_to(at);
        }
        path.drain_to(epoch + Duration::from_secs(60));

        for arrival in path.take_arrivals() {
            let Some(at) = arrival.at else { continue };
            let index = usize::from(arrival.twcc_sequence_number);
            slope.accumulate(
                &PacketReport::new(index as u64, offered[index])
                    .with_ssrc(SSRC)
                    .with_rtp_sequence_number(arrival.twcc_sequence_number)
                    .with_twcc_sequence_number(arrival.twcc_sequence_number)
                    .with_size((PACKET_BITS / 8.0) as usize)
                    .with_arrived(true)
                    // The far end's clock: an offset from the run's start.
                    .with_arrival(at.duration_since(epoch)),
            );
        }
        slope.flush();
        slope.estimate_ms()
    };

    let steady = trend_over(PathProfile::steady());
    let queueing = trend_over(PathProfile::queue_building());

    assert!(
        steady.abs() < 1.0,
        "a steady path must read flat, got {steady}"
    );
    assert!(
        queueing > 5.0,
        "a queue building must read clearly positive, got {queueing}"
    );
    assert!(
        queueing > steady + 5.0,
        "the two fixtures must be separable: steady {steady}, queueing {queueing}"
    );
}

// ---------------------------------------------------------------------------------------
// P7-05 — overuse detection, against the fixtures
// ---------------------------------------------------------------------------------------

/// Run a fixture through grouping → filtering → detection, and report what the detector concluded.
fn usage_over(profile: PathProfile) -> Vec<Usage> {
    let epoch = Instant::now();
    let mut path = Path::new(profile, epoch);
    let mut slope = SlopeEstimator::new();
    let mut detector = OveruseDetector::new();
    let mut offered = Vec::new();

    for step in 0..150u64 {
        let at = epoch + Duration::from_millis(step * 10);
        path.offer(at, step as u16, PACKET_BITS);
        offered.push(at);
        path.drain_to(at);
    }
    path.drain_to(epoch + Duration::from_secs(60));

    let mut usages = Vec::new();
    for arrival in path.take_arrivals() {
        let Some(at) = arrival.at else { continue };
        let index = usize::from(arrival.twcc_sequence_number);
        let report = PacketReport::new(index as u64, offered[index])
            .with_ssrc(SSRC)
            .with_rtp_sequence_number(arrival.twcc_sequence_number)
            .with_twcc_sequence_number(arrival.twcc_sequence_number)
            .with_size((PACKET_BITS / 8.0) as usize)
            .with_arrived(true)
            .with_arrival(at.duration_since(epoch));
        if let Some(trend) = slope.accumulate(&report) {
            usages.push(detector.update(trend.at, trend.estimate_ms));
        }
    }
    usages
}

/// The whole point of the delay half of GCC: a queue building is noticed, and a healthy path is
/// left alone. Both halves matter — a detector that fires on everything is as useless as one that
/// fires on nothing.
#[test]
fn overuse_is_detected_on_a_queueing_path_and_not_on_a_steady_one() {
    let steady = usage_over(PathProfile::steady());
    let queueing = usage_over(PathProfile::queue_building());

    assert!(!steady.is_empty(), "the steady run produced no readings");
    assert!(
        !steady.iter().any(|usage| *usage == Usage::Over),
        "a healthy path must never be declared congested: {steady:?}"
    );

    assert!(
        queueing.iter().any(|usage| *usage == Usage::Over),
        "a queue building must be detected, got {queueing:?}"
    );
}
