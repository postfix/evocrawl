//! A rate limit must not change what the time-based detector measures (`scan --rate`).
//!
//! The limiter's wait happens inside the request call that the detector times. Real clock, real
//! limiter (1 request a second), a target that sleeps when the injected value asks for it. Margins:
//! the sleeps are 2 s and 4 s and the verdict needs a median of at least half of that, the baseline
//! of a target that answers at once is far below the 1 s cap even on a loaded machine.
//! Runs with: cargo test --features oast --test rate_timing

#![cfg(feature = "oast")]

mod common;

use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use url::Url;

use evocrawl::capability::CapabilityStatus;
use evocrawl::crawl::StopReason;
use evocrawl::detect::blind_time::BlindTimeDetector;
use evocrawl::detect::harness::{Identity, ScanConfig};
use evocrawl::detect::{DetectorRegistry, ScanReport, run_scan};
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::report::{AttackSurface, PageEntry};
use evocrawl::scope::Scope;

fn surface(base: &str) -> AttackSurface {
    AttackSurface {
        seed: base.to_string(),
        target_revision: Default::default(),
        #[cfg(feature = "proto")]
        rest_operations: Vec::new(),
        #[cfg(feature = "proto")]
        graphql_operations: Vec::new(),
        #[cfg(feature = "proto")]
        ws_endpoints: Vec::new(),
        #[cfg(feature = "proto")]
        soap_operations: Vec::new(),
        #[cfg(feature = "proto")]
        grpcweb_endpoints: Vec::new(),
        #[cfg(feature = "proto")]
        asyncapi_channels: Vec::new(),
        stopped_reason: StopReason::MaxPages,
        pages: vec![PageEntry {
            url: format!("{base}/probe?id=1"),
            status: 200,
            auth_state: "unauthenticated".to_string(),
        }],
        forms: vec![],
        endpoints: vec![],
        discovered_endpoints: vec![],
        evo: Default::default(),
        evo_fidelity: None,
        #[cfg(feature = "proto")]
        declared_invariants: Vec::new(),
        #[cfg(feature = "multistep")]
        declared_flows: Vec::new(),
        #[cfg(feature = "secretscan")]
        secret_findings: Vec::new(),
        #[cfg(feature = "secretscan")]
        secret_coverage: Default::default(),
        #[cfg(feature = "secretscan")]
        secret_scanned_bodies: 0,
        #[cfg(feature = "secretscan")]
        secret_literal_scripts: 0,
        #[cfg(feature = "secretscan")]
        secret_literal_incomplete: false,
    }
}

/// A target that sleeps the seconds that a `SLEEP(n)` in the value asks for, if `delaying`.
async fn target(delaying: bool) -> common::FixtureServer {
    let server = common::FixtureServer::new().await;
    server.register_fallback(Arc::new(move |req| {
        let value = url::form_urlencoded::parse(req.query.as_bytes())
            .find(|(k, _)| k == "id")
            .map(|(_, v)| v.into_owned())
            .unwrap_or_default();
        if delaying
            && value.contains("OR SLEEP(")
            && let Some(n) = value
                .split("SLEEP(")
                .nth(1)
                .and_then(|r| r.split(')').next())
                .and_then(|n| n.parse::<u64>().ok())
        {
            std::thread::sleep(std::time::Duration::from_secs(n));
        }
        (200, "text/html".to_string(), "<html>ok</html>".to_string())
    }));
    server
}

async fn scan_at(per_sec: u32, base: &str) -> ScanReport {
    let seed = Url::parse(base).unwrap();
    let config = Arc::new(ScanConfig {
        scope: Scope::new(&seed, &[], &[], &[]),
        allow_destructive: false,
        destructive_blocklist: vec![],
        rate_limiter: HostRateLimiter::new(per_sec),
        budget: Arc::new(AtomicUsize::new(usize::MAX)),
        budget_max: 0,
    });
    let mut registry = DetectorRegistry::new();
    registry.register(Box::new(BlindTimeDetector::sqli()));
    run_scan(
        surface(base),
        registry,
        config,
        Arc::new(Identity::anonymous().unwrap()),
    )
    .await
    .unwrap()
}

fn status(report: &ScanReport) -> CapabilityStatus {
    report
        .family_coverage
        .iter()
        .find(|r| r.family == "sqli-blind-time")
        .expect("the family row")
        .status
}

/// A real delay is found at one request a second, as at 0 and 2: the wait is not a sample.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_delay_is_found_at_one_request_a_second() {
    for per_sec in [0, 2, 1] {
        let server = target(true).await;
        let report = scan_at(per_sec, &server.base_url()).await;
        assert_eq!(
            report.findings.len(),
            1,
            "rate {per_sec}: {:?}",
            report.findings
        );
        assert_eq!(
            status(&report),
            CapabilityStatus::Supported,
            "rate {per_sec}"
        );
    }
}

/// A target that never delays gives a clean result at one request a second, not "degraded".
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_delay_is_not_observed_and_not_degraded_at_one_request_a_second() {
    let server = target(false).await;
    let report = scan_at(1, &server.base_url()).await;
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    assert_eq!(status(&report), CapabilityStatus::NotObserved);
}

/// A rate above one request per nanosecond is a legal number (`--rate 2000000000`): the limiter
/// takes it as the fastest spacing it can express (1 ns), it does not panic, and it never waits long.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rate_above_one_per_nanosecond_does_not_panic() {
    for per_sec in [1_000_000_001u32, 2_000_000_000, u32::MAX] {
        let limiter = HostRateLimiter::new(per_sec);
        assert!(limiter.enabled(), "rate {per_sec}");
        let started = std::time::Instant::now();
        for _ in 0..3 {
            limiter.wait("127.0.0.1:1").await;
        }
        assert!(started.elapsed() < std::time::Duration::from_secs(1), "rate {per_sec}");
    }
}
