//! When to repeat a NACK: the round-trip time, and the packets that are waiting for one.

use super::receive_log::ReceiveLog;
use std::collections::HashMap;
use std::time::{Duration, Instant};

/// How long to wait before a request is repeated, until the round-trip time is known.
const INITIAL_RETRY: Duration = Duration::from_millis(100);
/// The responder does not send a packet again sooner than this.
const MIN_RETRY: Duration = Duration::from_millis(20);
const MAX_RETRY: Duration = Duration::from_secs(1);
/// The least time a retransmission may be later than the smoothed round-trip time.
const MIN_MARGIN: Duration = Duration::from_millis(10);
/// After so many losses in a row whose request had to be repeated, the wait is taken to be too short.
const REPEATED_ROUNDS: u32 = 5;

/// The round-trip time, smoothed as in RFC 6298 section 2.
///
/// It is the time from a NACK to the RTX packet that answers it (RFC 4588 section 6.3), which also
/// works on a connection that sends no media of its own.
#[derive(Default)]
pub(super) struct RoundTripTime {
    /// The smoothed time and its variation.
    estimate: Option<(Duration, Duration)>,
    /// The latest losses, if the request for each of them was repeated.
    repeated: Option<Repeated>,
}

/// Losses in a row that were requested more than once.
///
/// Which request was answered is not known then, so they do not count for the estimate (Karn's
/// algorithm, RFC 6298 section 3). It was the first or a later one, though, so the time since the
/// first is never less than the round-trip time.
struct Repeated {
    /// How many, where those first requested at the same time are one.
    rounds: u32,
    /// When the last of them was first requested.
    requested: Instant,
    /// The shortest time since the first request.
    at_most: Duration,
}

impl RoundTripTime {
    /// How long to wait for the answer to a request before repeating it.
    pub(super) fn retry_after(&self) -> Duration {
        match self.estimate {
            Some((smoothed, variation)) => {
                (smoothed + (variation * 4).max(MIN_MARGIN)).clamp(MIN_RETRY, MAX_RETRY)
            }
            None => INITIAL_RETRY,
        }
    }

    /// The packet requested by `request` has arrived as RTX.
    pub(super) fn answered(&mut self, request: &Request, now: Instant) {
        let elapsed = now.saturating_duration_since(request.first);
        let Some((smoothed, variation)) = self.estimate else {
            self.start_with(elapsed);
            return;
        };
        if request.count == 1 {
            self.repeated = None;
            self.estimate = Some((
                (smoothed * 7 + elapsed) / 8,
                (variation * 3 + smoothed.abs_diff(elapsed)) / 4,
            ));
            return;
        }

        let repeated = self.repeated.get_or_insert(Repeated {
            rounds: 1,
            requested: request.first,
            at_most: elapsed,
        });
        repeated.at_most = repeated.at_most.min(elapsed);
        if repeated.requested != request.first {
            repeated.requested = request.first;
            repeated.rounds += 1;
        }
        if repeated.rounds >= REPEATED_ROUNDS {
            let at_most = repeated.at_most;
            self.start_with(at_most);
        }
    }

    fn start_with(&mut self, round_trip_time: Duration) {
        self.estimate = Some((round_trip_time, round_trip_time / 2));
        self.repeated = None;
    }
}

/// The requests made for one missing packet.
pub(super) struct Request {
    first: Instant,
    last: Instant,
    count: u16,
}

/// The missing packets of one stream that are still requested.
pub(super) struct MissingPackets {
    /// The last sequence number that was looked at. Those after it may be missing too.
    checked: u16,
    requests: HashMap<u16, Request>,
}

impl MissingPackets {
    /// A stream that starts with `sequence_number`.
    pub(super) fn new(sequence_number: u16) -> Self {
        Self {
            checked: sequence_number,
            requests: HashMap::new(),
        }
    }

    /// A packet has arrived. Returns the requests that were made for it.
    pub(super) fn arrived(&mut self, sequence_number: u16) -> Option<Request> {
        self.requests.remove(&sequence_number)
    }

    /// The packets that have become missing, which are to be requested now.
    pub(super) fn request_new(
        &mut self,
        log: &ReceiveLog,
        skip_last_n: u16,
        max_requests: u16,
        now: Instant,
    ) -> Vec<u16> {
        let until = log.end().wrapping_sub(skip_last_n);
        let ahead = until.wrapping_sub(self.checked);
        if ahead == 0 || ahead >= 1 << 15 {
            return Vec::new();
        }
        let first = until.wrapping_sub(ahead.min(log.size()) - 1);
        self.checked = until;

        let missing: Vec<u16> = (0..ahead.min(log.size()))
            .map(|i| first.wrapping_add(i))
            .filter(|&sequence_number| log.is_in_window(sequence_number))
            .filter(|&sequence_number| !log.get(sequence_number))
            .collect();
        if max_requests != 1 {
            for &sequence_number in &missing {
                let request = Request {
                    first: now,
                    last: now,
                    count: 1,
                };
                self.requests.insert(sequence_number, request);
            }
        }
        missing
    }

    /// The packets whose request is to be repeated now. Those too old for `log` are given up, as
    /// are those that have been requested `max_requests` times (0 = no limit).
    pub(super) fn request_again(
        &mut self,
        log: &ReceiveLog,
        retry_after: Duration,
        max_requests: u16,
        now: Instant,
    ) -> Vec<u16> {
        let mut again = Vec::new();
        self.requests.retain(|&sequence_number, request| {
            if !log.is_in_window(sequence_number) {
                return false;
            }
            if request.last + retry_after > now {
                return true;
            }
            request.last = now;
            request.count = request.count.saturating_add(1);
            again.push(sequence_number);
            max_requests == 0 || request.count < max_requests
        });
        again.sort_unstable_by_key(|&seq| std::cmp::Reverse(log.end().wrapping_sub(seq)));
        again
    }

    /// When the next request is to be repeated.
    pub(super) fn next_retry(&self, retry_after: Duration) -> Option<Instant> {
        self.requests
            .values()
            .map(|request| request.last + retry_after)
            .min()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: Duration = Duration::from_millis(1);

    impl RoundTripTime {
        /// A packet is requested at `now`, and the first `lost` requests get no answer.
        fn loss(&mut self, now: Instant, rtt: Duration, lost: u32) {
            let wait = self.retry_after();
            let answered = now + wait * lost + rtt;
            let repeats = ((answered - now).as_nanos() - 1) / wait.as_nanos();
            let request = Request {
                first: now,
                last: now + wait * repeats as u32,
                count: 1 + repeats as u16,
            };
            self.answered(&request, answered);
        }
    }

    #[test]
    fn the_wait_is_a_little_longer_than_the_round_trip_time() {
        let start = Instant::now();
        for rtt in [5, 30, 300] {
            let mut time = RoundTripTime::default();
            assert_eq!(INITIAL_RETRY, time.retry_after());
            for i in 0..50 {
                time.loss(start + i * 1000 * MS, rtt * MS, 0);
            }
            let wait = time.retry_after();
            assert!(wait >= MIN_RETRY.max((rtt + 9) * MS), "{rtt}: {wait:?}");
            assert!(wait <= MIN_RETRY.max((rtt + 15) * MS), "{rtt}: {wait:?}");
        }
    }

    /// Half of all requests get no answer. That does not make the round-trip time longer.
    #[test]
    fn lost_requests_do_not_make_the_wait_longer() {
        let start = Instant::now();
        let mut time = RoundTripTime::default();
        for i in 0..200 {
            let lost = [0, 1, 0, 2, 0, 1, 0, 4][i as usize % 8];
            time.loss(start + i * 1000 * MS, 50 * MS, lost);
        }
        assert!(time.retry_after() < 70 * MS, "{:?}", time.retry_after());
        // Packets lost together are requested together, and so is their request lost.
        for _ in 0..20 {
            time.loss(start, 50 * MS, 1);
        }
        assert!(time.retry_after() < 70 * MS, "{:?}", time.retry_after());
    }

    /// The round-trip time becomes longer than the wait, so that every packet is requested several
    /// times before the answer to the first request is there.
    #[test]
    fn a_longer_round_trip_time_is_learned() {
        let start = Instant::now();
        for longer in [60, 100, 300, 900] {
            let mut time = RoundTripTime::default();
            for i in 0..100 {
                let rtt = if i < 50 { 30 } else { longer };
                time.loss(start + i * 5000 * MS, rtt * MS, 0);
            }
            let wait = time.retry_after();
            assert!(wait > longer * MS, "{longer}: {wait:?}");
            assert!(wait < (longer + 50) * MS, "{longer}: {wait:?}");
        }
    }
}
