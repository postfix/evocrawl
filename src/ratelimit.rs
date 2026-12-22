//! Per-host request rate limiting (CRAWL-05, politeness).
//!
//! A [`governor`] keyed GCRA limiter keyed on the URL authority (`host:port`) — distinct from the
//! concurrency cap (which bounds total in-flight fetches). A rate of `0` disables it entirely
//! (`wait` becomes a no-op), so politeness is fully toggleable.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use governor::{Quota, RateLimiter, clock::DefaultClock, state::keyed::DefaultKeyedStateStore};

/// A per-host rate limiter, or a disabled pass-through.
pub struct HostRateLimiter {
    limiter: Option<RateLimiter<String, DefaultKeyedStateStore<String>, DefaultClock>>,
    /// Nanoseconds that callers have spent inside [`HostRateLimiter::wait`], all hosts together.
    waited_nanos: AtomicU64,
}

impl HostRateLimiter {
    /// Build a limiter permitting `per_sec` requests/second per host, enforcing even spacing
    /// (burst of 1). `0` disables rate limiting.
    pub fn new(per_sec: u32) -> Self {
        let limiter = (per_sec > 0).then(|| {
            // One cell replenished every 1/per_sec seconds, max burst 1 → strict spacing.
            // Above 1e9 requests/second the division is 0 ns, which `Quota` rejects: 1 ns is the finest spacing.
            let period = Duration::from_nanos((1_000_000_000u64 / u64::from(per_sec)).max(1));
            let quota = Quota::with_period(period).expect("non-zero period");
            RateLimiter::keyed(quota)
        });
        Self {
            limiter,
            waited_nanos: AtomicU64::new(0),
        }
    }
    /// Whether rate limiting is active.
    pub fn enabled(&self) -> bool {
        self.limiter.is_some()
    }

    /// Await until the limiter permits another request to `authority`. No-op when disabled.
    pub async fn wait(&self, authority: &str) {
        if let Some(limiter) = &self.limiter {
            let started = Instant::now();
            limiter.until_key_ready(&authority.to_string()).await;
            self.waited_nanos.fetch_add(
                u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX),
                Ordering::Relaxed,
            );
        }
    }

    /// The sum of the time that callers have waited in [`HostRateLimiter::wait`] so far. A caller
    /// that times a request reads it before and after, and takes the difference off its sample, so
    /// the limiter's pause is not taken for the target's delay. It counts the waits of every caller
    /// at once: the difference is only the caller's own when no other caller waits meanwhile. Exactly
    /// zero, and no clock read, when the limit is off.
    pub fn waited(&self) -> Duration {
        Duration::from_nanos(self.waited_nanos.load(Ordering::Relaxed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[tokio::test]
    async fn throttles_same_host_to_configured_rate() {
        // 5 req/s → GCRA lets the first through immediately, then ~200ms apart.
        let rl = HostRateLimiter::new(5);
        assert!(rl.enabled());
        let start = Instant::now();
        for _ in 0..3 {
            rl.wait("127.0.0.1:8080").await;
        }
        // 3 requests at 5/s ⇒ ≥ 2 intervals ≈ 400ms; assert a conservative floor.
        assert!(
            start.elapsed().as_millis() >= 350,
            "expected throttling ≥350ms, got {:?}",
            start.elapsed()
        );
    }

    #[tokio::test]
    async fn disabled_limiter_is_instant() {
        let rl = HostRateLimiter::new(0);
        assert!(!rl.enabled());
        let start = Instant::now();
        for _ in 0..50 {
            rl.wait("127.0.0.1:8080").await;
        }
        assert!(start.elapsed().as_millis() < 100);
    }

    #[tokio::test]
    async fn waited_adds_up_what_the_callers_waited_and_is_zero_when_off() {
        let off = HostRateLimiter::new(0);
        for _ in 0..5 {
            off.wait("a:1").await;
        }
        assert_eq!(off.waited(), Duration::ZERO);

        // 5 req/s: the first call passes at once, the next two wait about 200 ms each.
        let rl = HostRateLimiter::new(5);
        assert_eq!(rl.waited(), Duration::ZERO);
        for _ in 0..3 {
            rl.wait("a:1").await;
        }
        let w = rl.waited();
        assert!(w >= Duration::from_millis(300), "waited {w:?}");
        // never more than the time that really passed
        assert!(w <= Duration::from_secs(5), "waited {w:?}");
        // the counter only grows
        rl.wait("a:1").await;
        assert!(rl.waited() >= w);
    }

    /// The contract the callers rely on: however many callers wait at once, two releases to one host
    /// are never closer than the period (burst 1, no catch-up for a caller that was late).
    #[tokio::test]
    async fn releases_to_one_host_are_never_closer_than_the_period() {
        // 20 req/s: the period is 50 ms
        let rl = std::sync::Arc::new(HostRateLimiter::new(20));
        let released = std::sync::Arc::new(parking_lot::Mutex::new(Vec::new()));
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let (rl, released) = (rl.clone(), released.clone());
            tasks.push(tokio::spawn(async move {
                rl.wait("h:1").await;
                released.lock().push(Instant::now());
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
        let mut at = released.lock().clone();
        at.sort();
        assert_eq!(at.len(), 8);
        // a small allowance for the clock read after the release
        let epsilon = Duration::from_millis(5);
        for w in at.windows(2) {
            let gap = w[1].duration_since(w[0]);
            assert!(
                gap + epsilon >= Duration::from_millis(50),
                "two releases {gap:?} apart"
            );
        }
    }
}
