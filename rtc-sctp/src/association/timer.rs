use std::time::{Duration, Instant};

pub(crate) const ACK_INTERVAL: u64 = 200;
const MAX_INIT_RETRANS: usize = 8;
const PATH_MAX_RETRANS: usize = 5;
const NO_MAX_RETRANS: usize = usize::MAX;
const TIMER_COUNT: usize = 8;

#[derive(Debug, Copy, Clone)]
/// Retransmission limits for the association's timers.
///
/// A limit of `usize::MAX` allows unlimited retries.
#[non_exhaustive]
pub struct TimerConfig {
    /// How many times INIT may be retransmitted (T1-init) before the association fails.
    pub max_t1_init_retrans: usize,
    /// How many times COOKIE-ECHO may be retransmitted (T1-cookie).
    pub max_t1_cookie_retrans: usize,
    /// How many times SHUTDOWN may be retransmitted (T2-shutdown).
    pub max_t2_shutdown_retrans: usize,
    /// How many consecutive T3-rtx retries are allowed before the association times out.
    ///
    /// Defaults to unlimited, leaving reliability to the per-stream partial-reliability settings.
    pub max_t3_rtx_retrans: usize,
    /// How many times a RE-CONFIG chunk (stream reset) may be retransmitted.
    pub max_reconfig_retrans: usize,
    /// How many times a delayed SACK may be retransmitted.
    pub max_ack_retrans: usize,
}

impl Default for TimerConfig {
    fn default() -> Self {
        Self {
            max_t1_init_retrans: MAX_INIT_RETRANS,
            max_t1_cookie_retrans: MAX_INIT_RETRANS,
            max_t2_shutdown_retrans: NO_MAX_RETRANS,
            max_t3_rtx_retrans: NO_MAX_RETRANS,
            max_reconfig_retrans: PATH_MAX_RETRANS,
            max_ack_retrans: PATH_MAX_RETRANS,
        }
    }
}

/// Bounds of the retransmission timeout (RTO): RFC 9260's protocol parameters RTO.Initial,
/// RTO.Min and RTO.Max (Sections 6.3.1 and 16).
///
/// `Default` is RFC 9260's recommendation: 1 s, 1 s and 60 s. An interactive data channel that
/// sends small, sparse messages rarely has enough in flight for fast retransmit, so a lost
/// message waits for the RTO, and repeated losses double it up to the maximum. Lower bounds
/// can reduce recovery time. Here, one maximum caps both the RTT-based estimate and backoff.
///
/// For comparison, libwebrtc's [dcSCTP options] use 500 ms initial, 400 ms minimum and
/// 60 s maximum. Its [WebRTC transport] separately caps timer backoff at 3 s.
///
/// [dcSCTP options]: https://webrtc.googlesource.com/src/+/refs/heads/main/net/dcsctp/public/dcsctp_options.h
/// [WebRTC transport]: https://webrtc.googlesource.com/src/+/refs/heads/main/media/sctp/dcsctp_transport.cc
///
/// RFC 9260 says RTO.Min SHOULD be 1 s, because a low minimum causes needless retransmissions
/// (Section 6.3.1, rule C6). A minimum below the peer's delayed acknowledgement, 200 ms by
/// default, retransmits a message the peer has simply not acknowledged yet.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct RtoConfig {
    initial_ms: u64,
    min_ms: u64,
    max_ms: u64,
}

impl Default for RtoConfig {
    fn default() -> Self {
        Self {
            initial_ms: RTO_INITIAL,
            min_ms: RTO_MIN,
            max_ms: RTO_MAX,
        }
    }
}

impl RtoConfig {
    /// The RTO starts at `initial`, and stays within `min` and `max`, backoff included.
    ///
    /// The bounds are kept consistent: `min` is at least 1 ms, `max` at least `min`, and
    /// `initial` between the two. Timeouts have millisecond resolution; a finer part is dropped.
    pub fn new(initial: Duration, min: Duration, max: Duration) -> Self {
        let millis = |d: Duration| u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
        let min_ms = millis(min).max(1);
        let max_ms = millis(max).max(min_ms);
        let initial_ms = millis(initial).clamp(min_ms, max_ms);
        let config = Self {
            initial_ms,
            min_ms,
            max_ms,
        };
        if (config.initial(), config.min(), config.max()) != (initial, min, max) {
            log::warn!(
                "sctp rto bounds adjusted from initial {initial:?}, min {min:?}, max {max:?} to \
                 {:?}, {:?}, {:?}",
                config.initial(),
                config.min(),
                config.max()
            );
        }
        config
    }

    /// The RTO before a round trip has been measured (RTO.Initial).
    pub fn initial(&self) -> Duration {
        Duration::from_millis(self.initial_ms)
    }

    /// The lowest RTO (RTO.Min).
    pub fn min(&self) -> Duration {
        Duration::from_millis(self.min_ms)
    }

    /// The highest RTO, backoff included (RTO.Max).
    pub fn max(&self) -> Duration {
        Duration::from_millis(self.max_ms)
    }
}

#[derive(Debug, Copy, Clone, Ord, PartialOrd, Eq, PartialEq)]
pub(crate) enum Timer {
    T1Init = 0,
    T1Cookie = 1,
    T2Shutdown = 2,
    T3RTX = 3,
    Reconfig = 4,
    Ack = 5,
    Reorder = 6,
    Probe = 7,
}

impl Timer {
    pub(crate) const VALUES: [Self; TIMER_COUNT] = [
        Timer::T1Init,
        Timer::T1Cookie,
        Timer::T2Shutdown,
        Timer::T3RTX,
        Timer::Reconfig,
        Timer::Ack,
        Timer::Reorder,
        Timer::Probe,
    ];
}

/// A table of data associated with each distinct kind of `Timer`
#[derive(Debug, Copy, Clone)]
pub(crate) struct TimerTable {
    data: [Option<Instant>; TIMER_COUNT],
    retrans: [usize; TIMER_COUNT],
    max_retrans: [usize; TIMER_COUNT],
    shutdown_interval: Option<u64>,
    reconfig_interval: Option<u64>,
    reconfig_in_progress: bool,
    /// RTO.Max: the cap on the backoff of the timers this table doubles itself.
    rto_max: u64,
}

impl Default for TimerTable {
    fn default() -> Self {
        Self {
            data: Default::default(),
            retrans: Default::default(),
            max_retrans: Default::default(),
            shutdown_interval: None,
            reconfig_interval: None,
            reconfig_in_progress: false,
            rto_max: RTO_MAX,
        }
    }
}

impl TimerTable {
    pub fn new(time_config: TimerConfig, rto: RtoConfig) -> Self {
        TimerTable {
            rto_max: rto.max_ms,
            max_retrans: [
                time_config.max_t1_init_retrans,     //T1Init
                time_config.max_t1_cookie_retrans,   //T1Cookie
                time_config.max_t2_shutdown_retrans, //T2Shutdown
                time_config.max_t3_rtx_retrans,      //T3RTX
                time_config.max_reconfig_retrans,    //Reconfig
                time_config.max_ack_retrans,         //Ack
                NO_MAX_RETRANS,                      //Reorder
                NO_MAX_RETRANS,                      //Probe
            ],
            ..Default::default()
        }
    }

    pub fn set(&mut self, timer: Timer, time: Option<Instant>) {
        self.data[timer as usize] = time;
    }

    pub fn get(&self, timer: Timer) -> Option<Instant> {
        self.data[timer as usize]
    }

    pub fn next_timeout(&self) -> Option<Instant> {
        self.data.iter().filter_map(|&x| x).min()
    }

    fn control_interval(&mut self, timer: Timer) -> Option<&mut Option<u64>> {
        match timer {
            Timer::T2Shutdown => Some(&mut self.shutdown_interval),
            Timer::Reconfig => Some(&mut self.reconfig_interval),
            _ => None,
        }
    }

    pub fn start(&mut self, timer: Timer, now: Instant, interval: u64) {
        // T3 uses the destination's current RTO, which already includes backoff.
        // Successful DATA acknowledgments reset its error counter independently.
        let interval = if let Some(current) = self.control_interval(timer) {
            // Seed T2/RECONFIG from the current DATA RTO, then double their own
            // interval on expiry. Rearming after serialization must neither
            // compound T3 backoff nor apply this control timer's backoff twice.
            // See RFC 9260 9.2 and RFC 6525 5.1.1.
            *current.get_or_insert(interval)
        } else if matches!(timer, Timer::Ack | Timer::T3RTX) {
            interval
        } else {
            calculate_next_timeout(interval, self.retrans[timer as usize], self.rto_max)
        };

        let time = now + Duration::from_millis(interval);
        self.data[timer as usize] = Some(time);
    }

    /// Start an idle timer without hiding an unhandled expiration. A due
    /// deadline stays armed until timeout processing consumes it, unless an
    /// explicit protocol restart first clears it (for T3, acknowledgment of
    /// the earliest outstanding TSN under RFC 9260 section 6.3.2 R3).
    pub fn start_if_idle(&mut self, timer: Timer, now: Instant, interval: u64) {
        if self.data[timer as usize].is_none() {
            self.start(timer, now, interval);
        }
    }

    pub fn stop(&mut self, timer: Timer) {
        self.data[timer as usize] = None;
        self.reset_retrans(timer);
        if let Some(interval) = self.control_interval(timer) {
            *interval = None;
        }
        if timer == Timer::Reconfig {
            self.reconfig_in_progress = false;
        }
    }

    pub fn restart_reconfig_in_progress(&mut self, now: Instant, interval: u64) {
        self.reset_retrans(Timer::Reconfig);
        self.reconfig_in_progress = true;
        self.start(Timer::Reconfig, now, interval);
    }

    pub fn is_reconfig_in_progress(&self) -> bool {
        self.reconfig_in_progress
    }

    pub fn reset_retrans(&mut self, timer: Timer) {
        self.retrans[timer as usize] = 0;
    }

    pub fn is_expired(&mut self, timer: Timer, after: Instant) -> (bool, bool, usize) {
        let expired = self.data[timer as usize].is_some_and(|x| x <= after);
        let mut failure = false;
        let rto_max = self.rto_max;
        if expired && let Some(interval) = self.control_interval(timer) {
            *interval = interval.map(|previous| calculate_next_timeout(previous, 1, rto_max));
        }
        if expired && !(timer == Timer::Reconfig && self.reconfig_in_progress) {
            let retries = &mut self.retrans[timer as usize];
            *retries = retries.saturating_add(1);
            failure = *retries > self.max_retrans[timer as usize];
        }

        (expired, failure, self.retrans[timer as usize])
    }
}

// RFC 9260 §16 recommends a one-second initial RTO.  This value is used by
// both T1-init and T1-cookie before an RTT measurement is available.
const RTO_INITIAL: u64 = 1000; // msec
const RTO_MIN: u64 = 1000; // msec
const RTO_MAX: u64 = 60000; // msec
const RTO_ALPHA: f64 = 1.0 / 8.0;
const RTO_BETA: f64 = 1.0 / 4.0;
const RTT_CLOCK_GRANULARITY_MS: f64 = 1.0;

/// rtoManager manages Rtx timeout values.
/// This is an implementation of RFC 9260 sec 6.3.1.
#[derive(Debug)]
pub(crate) struct RtoManager {
    // Keep fractional milliseconds between samples. Rounding each update
    // can pin the estimate at zero on a low-latency path.
    srtt_ms: Option<f64>,
    pub(crate) rttvar: f64,
    pub(crate) rto: u64,
    pub(crate) no_update: bool,
    bounds: RtoConfig,
}

impl Default for RtoManager {
    /// The RFC 9260 bounds, with the RTO at zero until set: a placeholder for an association
    /// that is not built from a config.
    fn default() -> Self {
        RtoManager {
            srtt_ms: None,
            rttvar: 0.0,
            rto: 0,
            no_update: false,
            bounds: RtoConfig::default(),
        }
    }
}

impl RtoManager {
    /// newRTOManager creates a new rtoManager.
    pub(crate) fn new(bounds: RtoConfig) -> Self {
        RtoManager {
            rto: bounds.initial_ms,
            bounds,
            ..Default::default()
        }
    }

    pub(crate) fn srtt(&self) -> Option<u64> {
        self.srtt_ms.map(|value| value.round() as u64)
    }

    /// Update RTTVAR from the previous estimate before updating SRTT.
    pub(crate) fn set_new_rtt(&mut self, rtt: u64) -> u64 {
        if self.no_update {
            return self.srtt().unwrap_or_default();
        }

        let sample = rtt as f64;
        let estimate = if let Some(previous) = self.srtt_ms {
            let error = sample - previous;
            self.rttvar += RTO_BETA * (error.abs() - self.rttvar);
            previous + RTO_ALPHA * error
        } else {
            self.rttvar = sample / 2.0;
            sample
        };
        // RFC 9260 §6.3.1 G1 applies only when RTTVAR is exactly zero.
        if self.rttvar == 0.0 {
            self.rttvar = RTT_CLOCK_GRANULARITY_MS;
        }
        self.srtt_ms = Some(estimate);
        self.rto =
            ((estimate + 4.0 * self.rttvar) as u64).clamp(self.bounds.min_ms, self.bounds.max_ms);
        estimate.round() as u64
    }

    /// get_rto simply returns the current RTO in msec.
    pub(crate) fn get_rto(&self) -> u64 {
        self.rto
    }

    /// RFC 9260 6.3.3 E2: retain backoff until a new RTT measurement updates RTO.
    pub(crate) fn backoff(&mut self) {
        if !self.no_update {
            self.rto = self.rto.saturating_mul(2).min(self.bounds.max_ms);
        }
    }

    /// reset resets the RTO variables to the initial values.
    pub(crate) fn reset(&mut self) {
        if self.no_update {
            return;
        }

        self.srtt_ms = None;
        self.rttvar = 0.0;
        self.rto = self.bounds.initial_ms;
    }

    /// set RTO value for testing
    pub(crate) fn set_rto(&mut self, rto: u64, no_update: bool) {
        self.rto = rto;
        self.no_update = no_update;
    }
}

fn calculate_next_timeout(rto: u64, n_rtos: usize, rto_max: u64) -> u64 {
    // All configured RTOs are at least 1 ms. Beyond 63 doublings even
    // the smallest interval exceeds u64::MAX, so the cap always applies.
    if n_rtos >= u64::BITS as usize {
        return rto_max;
    }
    rto.saturating_mul(1u64 << n_rtos).min(rto_max)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_backoff_saturates_without_wrapping_or_capping_early() {
        let high = 1u64 << 63;
        assert_eq!(calculate_next_timeout(high, 1, high), high);
        assert_eq!(calculate_next_timeout(high + 1, 1, u64::MAX), u64::MAX);
        assert_eq!(calculate_next_timeout(1, 31, u64::MAX), 1u64 << 31);
        assert_eq!(calculate_next_timeout(1, 63, u64::MAX), high);
        for retries in [64, usize::MAX] {
            assert_eq!(calculate_next_timeout(1, retries, u64::MAX), u64::MAX);
            assert_eq!(calculate_next_timeout(1, retries, 3000), 3000);
        }
    }

    #[test]
    fn zero_rtt_variation_uses_the_clock_granularity() {
        let mut rto = RtoManager::new(RtoConfig::default());
        // A submillisecond RTT reaches the estimator as zero milliseconds.
        rto.set_new_rtt(0);
        assert_eq!(rto.srtt(), Some(0));
        assert_eq!(rto.rttvar, 1.0);

        // The minimum RTO masks the adjustment until a larger sample arrives.
        rto.set_new_rtt(960);
        assert_eq!(rto.srtt(), Some(120));
        assert_eq!(rto.get_rto(), 1083);

        rto.reset();
        rto.set_new_rtt(1);
        assert_eq!(rto.rttvar, 0.5, "preserve nonzero fractional variation");
    }

    #[test]
    fn rto_backoff_respects_pinned_rto() {
        let mut rto = RtoManager::new(RtoConfig::default());
        rto.set_rto(1000, true);
        rto.backoff();
        assert_eq!(1000, rto.get_rto());
        rto.set_rto(1000, false);
        rto.backoff();
        assert_eq!(2000, rto.get_rto());
        rto.set_rto(RTO_MAX - 1, false);
        rto.backoff();
        assert_eq!(RTO_MAX, rto.get_rto());
    }

    #[test]
    fn rto_manager_uses_rfc9260_initial_rto() {
        assert_eq!(RTO_INITIAL, 1000);
        assert_eq!(RtoManager::new(RtoConfig::default()).get_rto(), RTO_INITIAL);
    }

    #[test]
    fn t1_init_starts_at_initial_rto_before_an_rtt_is_measured() {
        let now = Instant::now();
        let mut timers = TimerTable::new(TimerConfig::default(), RtoConfig::default());

        timers.start(
            Timer::T1Init,
            now,
            RtoManager::new(RtoConfig::default()).get_rto(),
        );

        assert_eq!(timers.next_timeout(), Some(now + Duration::from_secs(1)));
    }

    #[test]
    fn control_backoff_uses_one_interval_until_stopped() {
        for timer in [Timer::T2Shutdown, Timer::Reconfig] {
            let mut timers = TimerTable::new(
                TimerConfig {
                    max_reconfig_retrans: usize::MAX,
                    ..TimerConfig::default()
                },
                RtoConfig::default(),
            );
            let mut now = Instant::now();
            // A new procedure uses the current RTO, including previous DATA
            // backoff. Later DATA RTT updates/backoffs cannot compound it.
            timers.start(timer, now, 8000);
            assert_eq!(Some(now + Duration::from_secs(8)), timers.get(timer));
            for interval in [16, 32, 60, 60] {
                now = timers.get(timer).unwrap();
                assert_eq!((true, false), {
                    let (expired, failed, _) = timers.is_expired(timer, now);
                    (expired, failed)
                });
                timers.set(timer, None);
                for data_rto in [60_000, 1000] {
                    timers.start(timer, now, data_rto);
                    assert_eq!(Some(now + Duration::from_secs(interval)), timers.get(timer));
                }
            }
            timers.stop(timer);
            timers.start(timer, now, 3000);
            assert_eq!(Some(now + Duration::from_secs(3)), timers.get(timer));
            assert_eq!((false, false, 0), timers.is_expired(timer, now));
        }
    }
}
