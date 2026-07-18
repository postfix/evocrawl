//! Injectable monotonic clock / RTT seam (OAST-01, P47-ready).
//!
//! The P47 time-based blind oracles confirm injection by a calibrated response-time dose-response
//! differential. To keep those tests **net-free + deterministic** (no real sleeps, no timing flake),
//! the elapsed-time measurement is taken through this seam: production uses [`SystemClock`] (a real
//! monotonic `Instant`); tests inject a [`MockClock`] scripted with synthetic durations so a probe's
//! "elapsed" is exactly what the fixture dictates while the in-process fixture server responds
//! instantly.

use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// A monotonic clock read as a `Duration` since some fixed base. An oracle records `now()` before and
/// after a probe and takes the delta as the round-trip elapsed.
pub trait Clock: Send + Sync {
    /// Monotonic elapsed since this clock's base. Strictly non-decreasing for [`SystemClock`];
    /// [`MockClock`] returns the next scripted value.
    fn now(&self) -> Duration;
}

/// The real monotonic clock (production). `now()` is the elapsed since construction.
pub struct SystemClock {
    base: Instant,
}

impl SystemClock {
    /// Construct a clock whose base is the current instant.
    pub fn new() -> Self {
        Self {
            base: Instant::now(),
        }
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for SystemClock {
    fn now(&self) -> Duration {
        self.base.elapsed()
    }
}

/// A scripted clock for net-free deterministic timing tests. Each `now()` pops the next scripted
/// value; when the script is exhausted it repeats the last value (so an over-read never panics).
pub struct MockClock {
    ticks: Mutex<VecDeque<Duration>>,
    last: Mutex<Duration>,
}

impl MockClock {
    /// Construct with a scripted sequence of monotonic readings (must be non-decreasing for a
    /// realistic before/after pairing; not enforced).
    pub fn new(ticks: impl IntoIterator<Item = Duration>) -> Self {
        Self {
            ticks: Mutex::new(ticks.into_iter().collect()),
            last: Mutex::new(Duration::ZERO),
        }
    }

    /// Convenience: script a sequence of before/after pairs from millisecond elapsed values.
    pub fn from_millis(values: impl IntoIterator<Item = u64>) -> Self {
        Self::new(values.into_iter().map(Duration::from_millis))
    }

    /// Script a clock from per-probe **elapsed** durations: a time-based oracle reads `now()` twice
    /// per probe (before/after), so this expands `[e0, e1, …]` into the absolute monotonic sequence
    /// `[0, e0, e0, e0+e1, …]` where probe `i` measures exactly `e_i`. The primary net-free driver
    /// for the P47 timing tests. When the oracle reads past the script the last value repeats (extra
    /// probes measure `0`, i.e. below any dose ⇒ never a false fire).
    pub fn from_elapsed(elapsed: impl IntoIterator<Item = Duration>) -> Self {
        let mut seq: Vec<Duration> = Vec::new();
        let mut acc = Duration::ZERO;
        for e in elapsed {
            seq.push(acc);
            acc += e;
            seq.push(acc);
        }
        Self::new(seq)
    }
}

impl Clock for MockClock {
    fn now(&self) -> Duration {
        let mut ticks = self.ticks.lock().expect("mock clock lock");
        match ticks.pop_front() {
            Some(d) => {
                *self.last.lock().expect("mock clock last") = d;
                d
            }
            None => *self.last.lock().expect("mock clock last"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mock_clock_scripts_deltas() {
        let c = MockClock::from_millis([0, 2500, 2500, 5000]);
        // A time-based oracle pairs before/after: (0 -> 2500) = 2.5s, (2500 -> 5000) = 2.5s.
        let t0 = c.now();
        let t1 = c.now();
        assert_eq!(t1 - t0, Duration::from_millis(2500));
        let t2 = c.now();
        let t3 = c.now();
        assert_eq!(t3 - t2, Duration::from_millis(2500));
    }

    #[test]
    fn mock_clock_repeats_last_when_exhausted() {
        let c = MockClock::from_millis([100]);
        assert_eq!(c.now(), Duration::from_millis(100));
        assert_eq!(c.now(), Duration::from_millis(100)); // repeats last, no panic
    }

    #[test]
    fn system_clock_is_monotonic() {
        let c = SystemClock::new();
        let a = c.now();
        let b = c.now();
        assert!(b >= a, "system clock must be non-decreasing");
    }
}
