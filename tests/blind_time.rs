//! v8.0 time-based blind injection — net-free integration (P47, SQLI-02, CMDI-02, BUILD-16).
//!
//! Gated on `oast`. Runs:  cargo test --features oast --test blind_time
//!
//! Proves the `BlindTimeDetector` wires the harness + the injectable `MockClock` to the pinned
//! [RT:M6] contract: it FIRES on a scripted monotonic dose-response and does NOT fire on a
//! uniform-latency endpoint (the firing negative control), all with SYNTHETIC timings (no real
//! sleeps). The pure contract itself is exhaustively unit-tested in `src/oast/timing.rs`.

#![cfg(feature = "oast")]

mod common;

use std::sync::atomic::AtomicUsize;
use std::sync::Arc;
use std::time::Duration;

use url::Url;

use evocrawl::capability::CapabilityStatus;
use evocrawl::detect::blind_time::BlindTimeDetector;
use evocrawl::detect::harness::{Identity, ScanConfig};
use evocrawl::detect::{run_scan, DetectorRegistry, ScanReport};
use evocrawl::oast::clock::MockClock;
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::report::{AttackSurface, PageEntry};
use evocrawl::scope::Scope;

fn ms(v: u64) -> Duration {
    Duration::from_millis(v)
}

fn surface_one_param(base: &str) -> AttackSurface {
    use evocrawl::crawl::StopReason;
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
            url: format!("{base}/echo?id=1"),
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
    }
}

async fn scan_with(detector: BlindTimeDetector, base: &str) -> ScanReport {
    let seed = Url::parse(base).unwrap();
    let scope = Scope::new(&seed, &[], &[], &[]);
    let config = Arc::new(ScanConfig {
        scope,
        allow_destructive: false,
        destructive_blocklist: vec![],
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(usize::MAX)),
        budget_max: 0,
    });
    let identity = Arc::new(Identity::anonymous().unwrap());
    let mut registry = DetectorRegistry::new();
    registry.register(Box::new(detector));
    run_scan(surface_one_param(base), registry, config, identity)
        .await
        .unwrap()
}

fn status(report: &ScanReport, family: &str) -> CapabilityStatus {
    report
        .family_coverage
        .iter()
        .find(|r| r.family == family)
        .unwrap_or_else(|| panic!("family {family} present"))
        .status
}

/// SQLi fires on a clean scripted dose-response over the injectable clock (baseline 50ms → SLEEP(2)
/// ~2s → SLEEP(4) ~4s, false control ~55ms). One candidate, one primitive fires first.
#[tokio::test]
async fn sqli_fires_on_scripted_dose_response() {
    let server = common::FixtureServer::new().await;
    // Probe order: baseline(5) → mysql dose1(5)@2s → dose2(5)@4s → false(5)@55ms = 20 elapsed values.
    let mut script = Vec::new();
    script.extend([ms(50); 5]); // baseline
    script.extend([ms(2000); 5]); // dose1 @ N1=2s
    script.extend([ms(4000); 5]); // dose2 @ N2=4s
    script.extend([ms(55); 5]); // false control at baseline
    let clock = Arc::new(MockClock::from_elapsed(script));
    let detector = BlindTimeDetector::sqli().with_clock(clock);

    let report = scan_with(detector, &server.base_url()).await;
    assert_eq!(report.findings.len(), 1, "one time-based SQLi finding");
    let f = &report.findings[0];
    assert_eq!(f.kind, "sqli-blind-time");
    assert_eq!(f.cwe, Some(89));
    assert!(f.evidence.contains("dose-response"));
    assert_eq!(status(&report, "sqli-blind-time"), CapabilityStatus::Supported);
}

/// Firing negative control: a uniform-latency endpoint MUST NOT fire (every measurement ~baseline).
#[tokio::test]
async fn uniform_latency_does_not_fire() {
    let server = common::FixtureServer::new().await;
    // Every probe ~50ms regardless of dose ⇒ no dose-response ⇒ no fire (tries all 3 primitives).
    let clock = Arc::new(MockClock::from_elapsed(vec![ms(50); 60]));
    let detector = BlindTimeDetector::sqli().with_clock(clock);

    let report = scan_with(detector, &server.base_url()).await;
    assert_eq!(report.findings.len(), 0, "uniform latency must not fire");
    assert_eq!(
        status(&report, "sqli-blind-time"),
        CapabilityStatus::NotObserved,
        "probed but no dose-response ⇒ NotObserved, never clean"
    );
}

/// cmdi fires on the same scripted dose-response (shares the generic oracle).
#[tokio::test]
async fn cmdi_fires_on_scripted_dose_response() {
    let server = common::FixtureServer::new().await;
    let mut script = Vec::new();
    script.extend([ms(40); 5]);
    script.extend([ms(2000); 5]);
    script.extend([ms(4000); 5]);
    script.extend([ms(45); 5]);
    let clock = Arc::new(MockClock::from_elapsed(script));
    let detector = BlindTimeDetector::cmdi().with_clock(clock);

    let report = scan_with(detector, &server.base_url()).await;
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].kind, "cmdi-blind-time");
    assert_eq!(report.findings[0].cwe, Some(78));
    assert_eq!(status(&report, "cmdi-blind-time"), CapabilityStatus::Supported);
}

/// An erratic target (baseline jitter above the cap) ⇒ honest `Degraded`, never a false fire.
#[tokio::test]
async fn erratic_baseline_is_degraded() {
    let server = common::FixtureServer::new().await;
    // Baseline p95 ~2s > max_jitter 1s ⇒ Degraded (only the baseline is probed).
    let clock = Arc::new(MockClock::from_elapsed(vec![ms(2000); 5]));
    let detector = BlindTimeDetector::sqli().with_clock(clock);

    let report = scan_with(detector, &server.base_url()).await;
    assert_eq!(report.findings.len(), 0, "erratic target must not fire");
    assert_eq!(status(&report, "sqli-blind-time"), CapabilityStatus::Degraded);
}
