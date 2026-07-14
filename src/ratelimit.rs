//! Per-host request rate limiting (CRAWL-05, politeness).
//!
//! A [`governor`] keyed GCRA limiter keyed on the URL authority (`host:port`) — distinct from the
//! concurrency cap (which bounds total in-flight fetches). A rate of `0` disables it entirely
//! (`wait` becomes a no-op), so politeness is fully toggleable.

use std::time::Duration;

use governor::{Quota, RateLimiter, clock::DefaultClock, state::keyed::DefaultKeyedStateStore};

/// A per-host rate limiter, or a disabled pass-through.
pub struct HostRateLimiter {
    limiter: Option<RateLimiter<String, DefaultKeyedStateStore<String>, DefaultClock>>,
}

impl HostRateLimiter {
    /// Build a limiter permitting `per_sec` requests/second per host, enforcing even spacing
    /// (burst of 1). `0` disables rate limiting.
    pub fn new(per_sec: u32) -> Self {
        let limiter = (per_sec > 0).then(|| {
            // One cell replenished every 1/per_sec seconds, max burst 1 → strict spacing.
            let period = Duration::from_nanos(1_000_000_000u64 / u64::from(per_sec));
            let quota = Quota::with_period(period).expect("non-zero period");
            RateLimiter::keyed(quota)
        });
        Self { limiter }
    }
    /// Whether rate limiting is active.
    pub fn enabled(&self) -> bool {
        self.limiter.is_some()
    }

    /// Await until the limiter permits another request to `authority`. No-op when disabled.
    pub async fn wait(&self, authority: &str) {
        if let Some(limiter) = &self.limiter {
            limiter.until_key_ready(&authority.to_string()).await;
        }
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
}
