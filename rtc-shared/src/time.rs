//! Monotonic, Unix and NTP time.
//!
//! Protocol logic measures time with a monotonic [`Instant`](std::time::Instant), which cannot go
//! backwards but has no absolute meaning. RTCP timestamps need the opposite: wall-clock time in
//! NTP format. [`SystemInstant`](crate::time::SystemInstant) captures both once, so either can be derived from the other later
//! without re-reading a clock that may have been adjusted in between.
use std::ops::Add;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
/// A monotonic [`Instant`] paired with the wall-clock time it was taken at.
///
/// Sans-I/O protocol code measures time with a monotonic [`Instant`], but RTCP timestamps
/// and NTP fields need wall-clock time. Capturing both once lets either be derived from the
/// other later without re-reading the (non-monotonic) system clock.
pub struct SystemInstant {
    instant: Instant,
    duration_since_unix_epoch: Duration,
}

impl SystemInstant {
    /// Captures the current monotonic instant together with the current wall-clock time.
    pub fn now(now: Instant) -> Self {
        Self {
            instant: now,
            duration_since_unix_epoch: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_else(|_| Duration::from_secs(0)),
        }
    }

    /// Only used for deserialization
    ///
    /// # Panics
    ///
    /// If the time is too far away for this platform's clocks. See [`Self::checked_from_epoch`].
    pub fn from_epoch(duration_since_unix_epoch: Duration) -> Self {
        Self::checked_from_epoch(duration_since_unix_epoch)
            .expect("the time is out of range for this platform's clocks")
    }

    /// Only used for deserialization
    ///
    /// `None` if the time is too far away for this platform's clocks.
    pub fn checked_from_epoch(duration_since_unix_epoch: Duration) -> Option<Self> {
        let system_now = SystemTime::now(); // Exemption: wall-clock is correct here to deserialization only
        let instant_now = Instant::now(); // Exemption: Instant-now is correct here to deserialization only

        let duration_since_approx = system_now
            .duration_since(UNIX_EPOCH.checked_add(duration_since_unix_epoch)?)
            .unwrap_or_else(|_| Duration::from_secs(0));

        Some(Self {
            instant: instant_now.checked_sub(duration_since_approx)?,
            duration_since_unix_epoch,
        })
    }

    /// The same clock reading moved to the monotonic `instant`, before or after this one.
    ///
    /// For the wall-clock time of an event that was recorded as an [`Instant`] only.
    pub fn at(&self, instant: Instant) -> Self {
        let earlier = self.instant.saturating_duration_since(instant);
        let later = instant.saturating_duration_since(self.instant);
        Self {
            instant,
            duration_since_unix_epoch: self
                .duration_since_unix_epoch
                .saturating_add(later)
                .saturating_sub(earlier),
        }
    }

    /// The same clock reading moved to a wall-clock time, given as a duration since the Unix epoch.
    ///
    /// The time can come from another host. If it is too far away for this platform's monotonic
    /// clock, only the wall-clock half moves.
    pub fn at_unix(&self, duration_since_unix_epoch: Duration) -> Self {
        let instant = if duration_since_unix_epoch >= self.duration_since_unix_epoch {
            self.instant
                .checked_add(duration_since_unix_epoch - self.duration_since_unix_epoch)
        } else {
            self.instant
                .checked_sub(self.duration_since_unix_epoch - duration_since_unix_epoch)
        };
        Self {
            instant: instant.unwrap_or(self.instant),
            duration_since_unix_epoch,
        }
    }

    /// Converts a Unix-epoch duration back into the monotonic [`Instant`] it corresponds to.
    pub fn instant(&self, duration_since_unix_epoch: Duration) -> Instant {
        self.instant + duration_since_unix_epoch - self.duration_since_unix_epoch
    }

    /// The wall-clock time, as a duration since the Unix epoch, captured at construction.
    pub fn duration_since_unix_epoch(&self) -> Duration {
        self.duration_since_unix_epoch
    }

    /// Converts the monotonic `now` into wall-clock time as a duration since the Unix epoch.
    pub fn unix(&self, now: Instant) -> Duration {
        now.duration_since(self.instant)
            .add(self.duration_since_unix_epoch)
    }

    /// Converts the monotonic `now` into a 64-bit NTP timestamp, as RTCP Sender Reports carry.
    pub fn ntp(&self, now: Instant) -> u64 {
        SystemInstant::unix2ntp(self.unix(now))
    }

    /// Converts a Unix-epoch duration into a 64-bit NTP timestamp.
    ///
    /// The result is seconds since the NTP epoch (1900-01-01) in the high 32 bits and a binary
    /// fraction of a second in the low 32.
    pub fn unix2ntp(duration_since_unix_epoch: Duration) -> u64 {
        let u = duration_since_unix_epoch.as_nanos() as u64;

        let mut s = u / 1_000_000_000;
        s += 0x83AA7E80; //offset in seconds between unix epoch and ntp epoch
        let mut f = u % 1_000_000_000;
        f <<= 32;
        f /= 1_000_000_000;
        s <<= 32;

        s | f
    }

    /// Converts a 64-bit NTP timestamp into a duration since the Unix epoch.
    ///
    /// The inverse of [`Self::unix2ntp`].
    pub fn ntp2unix(ntp: u64) -> Duration {
        let mut s = ntp >> 32;
        let mut f = ntp & 0xFFFFFFFF;
        f *= 1_000_000_000;
        f >>= 32;
        s -= 0x83AA7E80;
        let u = s * 1_000_000_000 + f;

        /*let duration_since_unix_epoch =*/
        Duration::new(u / 1_000_000_000, (u % 1_000_000_000) as u32)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_event_keeps_its_distance_to_the_reading() {
        let now = Instant::now() + Duration::from_secs(10);
        let reading = SystemInstant::now(now);
        let unix = reading.duration_since_unix_epoch();
        let step = Duration::from_secs(3);

        assert_eq!(
            unix - step,
            reading.at(now - step).duration_since_unix_epoch()
        );
        assert_eq!(
            unix + step,
            reading.at(now + step).duration_since_unix_epoch()
        );
        assert_eq!(reading.at(now - step), reading.at_unix(unix - step));
        assert_eq!(reading.at(now + step), reading.at_unix(unix + step));
    }

    /// The time of another host is not bound to this host's clocks.
    #[test]
    fn an_extreme_time_does_not_panic() {
        let reading = SystemInstant::now(Instant::now());
        for unix in [Duration::ZERO, Duration::MAX] {
            assert_eq!(unix, reading.at_unix(unix).duration_since_unix_epoch());
        }
        assert!(SystemInstant::checked_from_epoch(Duration::MAX).is_none());
    }
}
