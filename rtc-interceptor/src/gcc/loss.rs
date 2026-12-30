//! The loss-based half: what to do when packets vanish without the queue growing.

use std::time::{Duration, Instant};

/// Below this loss fraction the path is considered healthy and the rate may climb.
pub const DEFAULT_LOW_LOSS: f64 = 0.02;

/// Above this the path is considered congested and the rate must fall.
pub const DEFAULT_HIGH_LOSS: f64 = 0.10;

/// How long between increases, so each is observed before the next.
pub const DEFAULT_LOSS_INTERVAL: Duration = Duration::from_millis(200);

/// The time over which loss is measured, before it is judged.
const LOSS_WINDOW: Duration = Duration::from_secs(1);

/// The packets over which loss is measured at least. With fewer, a single one is over 5 % of them.
const MIN_LOSS_WINDOW_PACKETS: usize = 20;

/// Loss-based congestion control, per draft-ietf-rmcat-gcc-02 §5.5.
///
/// # Why delay is not enough
///
/// A path can drop packets without ever queueing them — a wireless link with interference, or a
/// bottleneck whose buffer is so shallow that it overflows before the delay signal moves. The
/// delay-based half sees nothing there, so without this a sender keeps pushing into a link that is
/// discarding a tenth of what it sends.
///
/// Between the two thresholds nothing happens. That band is deliberate: a few per cent loss is
/// normal on a wireless link and reacting to it would give up capacity permanently.
///
/// # Loss is judged over a second, not per report
///
/// A report covers about 100 ms, so it has few packets, and the loss in it is far from that of the
/// path: with 30 packets and 7 % loss, one report in seven has more than 10 %. Judged one by one,
/// some of them lower the target, and as nothing raises it again between the thresholds, it ends
/// at the minimum. The loss of a second is much closer to that of the path. A target that is lowered
/// because of loss alone therefore follows after a second, not at once.
///
/// # Divergence from upstream (D4)
///
/// **This controller may move the target on its own.** Upstream's cannot: its `latestBitrate` is
/// only written inside `onDelayUpdate` (`send_side_bwe.go:304`), so on a lossy link *without*
/// queueing delay its loss estimate is computed and then never applied — exactly the case this
/// exists for. That is a bug rather than a design choice, and it is not inherited.
#[derive(Debug, Clone)]
pub struct LossController {
    /// Current loss-based target, in bits per second.
    target: f64,
    initial: f64,
    min: f64,
    max: f64,
    low: f64,
    high: f64,
    interval: Duration,
    /// Exponentially-weighted average loss, so one bad window does not swing the target.
    average_loss: Option<f64>,
    /// Whether the last window had so little loss that the target may climb.
    is_healthy: bool,
    /// The current window: its start, and the packets lost and sent in it so far.
    window: Option<Instant>,
    lost: usize,
    total: usize,
    last_increase: Option<Instant>,
}

impl LossController {
    /// A controller starting at `initial`, clamped to `min..=max`.
    pub fn new(initial: f64, min: f64, max: f64) -> Self {
        let initial = initial.clamp(min, max);
        Self {
            target: initial,
            initial,
            min,
            max,
            low: DEFAULT_LOW_LOSS,
            high: DEFAULT_HIGH_LOSS,
            interval: DEFAULT_LOSS_INTERVAL,
            average_loss: None,
            is_healthy: true,
            window: None,
            lost: 0,
            total: 0,
            last_increase: None,
        }
    }

    /// The current loss-based target, in bits per second.
    pub fn target(&self) -> f64 {
        self.target
    }

    /// The smoothed loss fraction, if any feedback has arrived.
    pub fn average_loss(&self) -> Option<f64> {
        self.average_loss.or_else(|| self.window_loss())
    }

    /// The loss in the current window so far.
    fn window_loss(&self) -> Option<f64> {
        (self.total > 0).then(|| self.lost as f64 / self.total as f64)
    }

    /// Fold in one batch of feedback: `lost` of `total` packets did not arrive.
    pub fn update(&mut self, now: Instant, lost: usize, total: usize) -> f64 {
        if total == 0 {
            return self.target;
        }
        self.lost += lost;
        self.total += total;
        let start = *self.window.get_or_insert(now);

        if now.saturating_duration_since(start) >= LOSS_WINDOW
            && self.total >= MIN_LOSS_WINDOW_PACKETS
        {
            let sample = self.lost as f64 / self.total as f64;
            // Smoothed, but the raw sample still has a say below — a sudden collapse should not
            // have to wait for the average to catch up.
            let average = match self.average_loss {
                Some(previous) => 0.8 * previous + 0.2 * sample,
                None => sample,
            };
            self.average_loss = Some(average);
            self.is_healthy = average.max(sample) < self.low;
            self.window = Some(now);
            self.lost = 0;
            self.total = 0;

            if average.min(sample) > self.high {
                // Losing badly: back off in proportion to how badly.
                self.target = (self.target * (1.0 - 0.5 * average)).clamp(self.min, self.max);
            } else if self.target < self.initial && average <= self.high {
                // Recovered out of heavy loss into normal/moderate loss: climb back toward `initial`.
                self.target = (self.target * 1.05)
                    .min(self.initial)
                    .clamp(self.min, self.max);
            }
        }
        // Between the thresholds: hold. A few per cent loss is normal, and reacting to it would
        // give up capacity permanently.

        if self.is_healthy
            && self.window_loss().is_none_or(|loss| loss < self.low)
            && self
                .last_increase
                .is_none_or(|last| now.saturating_duration_since(last) >= self.interval)
        {
            // Healthy, and still so: probe for more.
            self.target = (self.target * 1.05).clamp(self.min, self.max);
            self.last_increase = Some(now);
        }

        self.target
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIN: f64 = 100_000.0;
    const MAX: f64 = 10_000_000.0;

    fn controller() -> LossController {
        LossController::new(1_000_000.0, MIN, MAX)
    }

    /// Heavy loss brings the target down — and does so on its own, with no delay signal anywhere.
    /// This is D4: upstream computes this and then never applies it.
    #[test]
    fn heavy_loss_lowers_the_target_on_its_own() {
        let epoch = Instant::now();
        let mut controller = controller();
        let before = controller.target();

        let mut at = epoch;
        for _ in 0..10 {
            at += DEFAULT_LOSS_INTERVAL;
            controller.update(at, 20, 100);
        }

        assert!(
            controller.target() < before,
            "20% loss must lower the target: {before} → {}",
            controller.target()
        );
    }

    /// A healthy path climbs.
    #[test]
    fn a_clean_path_raises_the_target() {
        let epoch = Instant::now();
        let mut controller = controller();
        let before = controller.target();

        let mut at = epoch;
        for _ in 0..10 {
            at += DEFAULT_LOSS_INTERVAL;
            controller.update(at, 0, 100);
        }

        assert!(
            controller.target() > before,
            "a lossless path should be probed: {before} → {}",
            controller.target()
        );
    }

    /// The band between the thresholds is where nothing happens. A few per cent loss is normal on a
    /// wireless link, and reacting to it would give up capacity for good.
    #[test]
    fn moderate_loss_changes_nothing() {
        let epoch = Instant::now();
        let mut controller = controller();
        let before = controller.target();

        let mut at = epoch;
        for _ in 0..20 {
            at += DEFAULT_LOSS_INTERVAL;
            // 5%: above the 2% floor, below the 10% ceiling.
            controller.update(at, 5, 100);
        }

        assert_eq!(
            before,
            controller.target(),
            "loss inside the band must not move the target"
        );
    }

    /// Worse loss backs off harder — the reaction is proportional, not a fixed step.
    #[test]
    fn the_backoff_is_proportional_to_the_loss() {
        let epoch = Instant::now();
        let mut mild = controller();
        let mut severe = controller();

        let mut at = epoch;
        for _ in 0..10 {
            at += DEFAULT_LOSS_INTERVAL;
            mild.update(at, 12, 100);
            severe.update(at, 50, 100);
        }

        assert!(
            severe.target() < mild.target(),
            "50% loss should back off further than 12%: {} vs {}",
            severe.target(),
            mild.target()
        );
    }

    /// Empty feedback says nothing, and must not be read as a perfect path.
    #[test]
    fn empty_feedback_changes_nothing() {
        let epoch = Instant::now();
        let mut controller = controller();
        let before = controller.target();

        assert_eq!(before, controller.update(epoch, 0, 0));
        assert_eq!(None, controller.average_loss());
    }

    /// One clamp, from configuration (D3). Upstream clamps this controller to a hard-coded
    /// 100 kb/s–100 Mb/s that ignores the configured range entirely.
    #[test]
    fn the_target_stays_within_configured_bounds() {
        let epoch = Instant::now();
        let mut controller = LossController::new(MIN, MIN, 400_000.0);

        let mut at = epoch;
        for _ in 0..500 {
            at += DEFAULT_LOSS_INTERVAL;
            controller.update(at, 0, 100);
        }
        assert!(
            controller.target() <= 400_000.0,
            "ceiling breached: {}",
            controller.target()
        );

        for _ in 0..500 {
            at += DEFAULT_LOSS_INTERVAL;
            controller.update(at, 90, 100);
        }
        assert!(
            controller.target() >= MIN,
            "floor breached: {}",
            controller.target()
        );
    }

    /// The target after `seconds` of random loss, from 3 Mb/s, with a report every `report_ms`.
    fn after_random_loss(
        percent: u64,
        packets_per_second: u64,
        report_ms: u64,
        seconds: u64,
    ) -> f64 {
        let mut total = 0.0;
        for seed in 1..=4 {
            let mut controller = LossController::new(3_000_000.0, MIN, 6_000_000.0);
            let start = Instant::now();
            let mut state: u64 = seed;
            let packets = packets_per_second * report_ms / 1000;
            for report in 1..=seconds * 1000 / report_ms {
                let lost = (0..packets)
                    .filter(|_| {
                        // Knuth's MMIX generator.
                        state = state
                            .wrapping_mul(6_364_136_223_846_793_005)
                            .wrapping_add(1_442_695_040_888_963_407);
                        (state >> 33) % 100 < percent
                    })
                    .count();
                let now = start + Duration::from_millis(report * report_ms);
                controller.update(now, lost, packets as usize);
            }
            total += controller.target();
        }
        total / 4.0
    }

    /// Loss that is moderate on average stays so, however it falls into reports (webrtc-rs/rtc#439).
    #[test]
    fn moderate_random_loss_holds_the_target() {
        for report_ms in [50, 100, 1000] {
            for packets_per_second in [100, 300] {
                let target = after_random_loss(7, packets_per_second, report_ms, 600);
                assert!(
                    (2_500_000.0..3_500_000.0).contains(&target),
                    "{packets_per_second} packets/s, a report per {report_ms} ms: {target}"
                );
            }
        }
    }

    /// Heavy loss still brings the target down, though not with the first report.
    #[test]
    fn heavy_random_loss_lowers_the_target() {
        for (percent, seconds, at_most) in [(15, 60, 300_000.0), (30, 5, 1_600_000.0)] {
            let target = after_random_loss(percent, 300, 100, seconds);
            assert!(target < at_most, "{percent} %: {target}");
        }
    }

    /// Without loss, the target climbs by 5 % every 200 ms, however often a report comes.
    #[test]
    fn a_clean_path_climbs_at_every_interval() {
        let start = Instant::now();
        let mut controller = controller();
        for report in 0..=40 {
            controller.update(start + report * Duration::from_millis(50), 0, 10);
        }
        let expected = 1_000_000.0 * 1.05f64.powi(11);
        assert!((controller.target() - expected).abs() < 1.0);

        // It stops as soon as there is loss.
        let target = controller.target();
        controller.update(start + Duration::from_millis(2300), 1, 10);
        assert_eq!(target, controller.target());
    }

    /// With few packets, one that is lost is not a sign of heavy loss.
    #[test]
    fn a_few_packets_are_not_judged() {
        let start = Instant::now();
        let mut controller = controller();
        controller.update(start, 1, 2);
        let before = controller.target();
        for second in 1..=8 {
            controller.update(start + Duration::from_secs(second), 1, 2);
        }
        assert_eq!(before, controller.target());
        controller.update(start + Duration::from_secs(9), 1, 2);
        assert!(controller.target() < before);
    }
}
