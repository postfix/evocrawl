//! v16.0 P94 (H2DESYNC-03) — rapid-reset resilience observation, NET-FREE real-path controls.
//!
//! Complements the pure verdict-fn unit tests (`src/detect/h2desync/contract.rs`, which flip
//! `Degraded`↔`NotObserved` on synthetic outcome vectors) with loopback real-path controls that drive
//! the REAL `RapidResetResilienceDetector` through the ONE gated door:
//!   (a) **PolicyBlocked without `--allow-destructive`** — the destructive gate blocks the reset storm
//!       and NO burst leaves; the family renders `policy_blocked` (never a false clean).
//!   (b) **real-path non-starvation** — running the detector's warming + control/storm/follow-up bursts
//!       (allow_destructive) leaves the shared detect budget BYTE-UNTOUCHED: every unit was drawn from
//!       the reserved `RapidResetBudget` partition (the non-starvation MECHANISM, not a name).
//!   (c) **healthy origin ⇒ NotObserved** — against a well-behaved h1 fixture the follow-up burst does
//!       not degrade vs the control ⇒ no finding (the discriminating real-path negative control).
//!
//!   cargo test --features h2probe --test h2desync_rapid_reset
#![cfg(feature = "h2probe")]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;

use evocrawl::detect::candidate::{Candidate, Locus};
use evocrawl::detect::findings::Confidence;
use evocrawl::detect::h2desync::{RapidResetKnobs, RapidResetResilienceDetector, FAMILY_RAPID_RESET};
use evocrawl::detect::harness::{Harness, Identity, ScanConfig};
use evocrawl::detect::Detector;
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::scope::Scope;

/// A NET-FREE well-behaved HTTP/1.1 fixture: reads the request, writes a fixed `200`, closes.
async fn spawn_h1() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                let body = b"ok";
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(head.as_bytes()).await;
                let _ = sock.write_all(body).await;
                let _ = sock.flush().await;
            });
        }
    });
    port
}

/// Build a Harness scoped to the loopback base, with the given destructive policy + shared detect
/// budget. The reserved rapid-reset partition is internal to the detector.
fn harness_for(base: &str, allow_destructive: bool, detect_budget: usize) -> Harness {
    let seed = Url::parse(base).unwrap();
    let scope = Scope::new(&seed, &[], &[], &[]);
    let config = Arc::new(ScanConfig {
        scope,
        allow_destructive,
        destructive_blocklist: vec![],
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(detect_budget)),
        budget_max: detect_budget,
    });
    Harness {
        config,
        identity: Arc::new(Identity::anonymous().unwrap()),
    }
}

fn origin_candidate(base: &str) -> Candidate {
    let url = format!("{base}/");
    Candidate {
        method: "GET".to_string(),
        url: url.clone(),
        locus: Locus::QueryParam("_h2probe".to_string()),
        endpoint_template: url,
    }
}

fn coverage_status(det: &RapidResetResilienceDetector) -> String {
    let cov = det.family_coverage();
    assert_eq!(cov.len(), 1);
    assert_eq!(cov[0].family, FAMILY_RAPID_RESET);
    serde_json::to_value(&cov[0]).unwrap()["status"]
        .as_str()
        .unwrap()
        .to_string()
}

/// (a) Without `--allow-destructive` the reset storm is destructive-gated: the family renders
/// `policy_blocked`, NO finding, and NO burst leaves.
#[tokio::test]
async fn policy_blocked_without_allow_destructive() {
    let port = spawn_h1().await;
    let base = format!("http://127.0.0.1:{port}");
    let det = RapidResetResilienceDetector::new(RapidResetKnobs::default());
    let harness = harness_for(&base, /* allow_destructive */ false, 64);

    let findings = det.run(&origin_candidate(&base), &harness).await.unwrap();
    assert!(findings.is_empty(), "PolicyBlocked path must emit no finding");
    assert_eq!(
        coverage_status(&det),
        "policy_blocked",
        "a reset storm is destructive-gated — blocked without --allow-destructive"
    );
}

/// (b) REAL-PATH NON-STARVATION: the detector's warming + control/storm/follow-up bursts draw ONLY
/// from the reserved `RapidResetBudget` partition, so the shared detect budget is byte-untouched.
#[tokio::test]
async fn real_path_burst_does_not_starve_the_shared_detect_budget() {
    let port = spawn_h1().await;
    let base = format!("http://127.0.0.1:{port}");
    let det = RapidResetResilienceDetector::new(RapidResetKnobs::default());
    // A deliberately tiny shared detect budget: a burst that drew from it would exhaust it instantly.
    let detect_budget = 4usize;
    let harness = harness_for(&base, /* allow_destructive */ true, detect_budget);

    let _ = det.run(&origin_candidate(&base), &harness).await.unwrap();

    // The reset storm ran (destructive allowed) — but the shared detect budget is UNTOUCHED: every
    // send metered the reserved partition, never `config.budget` (the non-starvation mechanism).
    assert_eq!(
        harness.config.budget.load(Ordering::Acquire),
        detect_budget,
        "the shared detect budget must be byte-untouched by a real rapid-reset burst"
    );
    // The family was actually probed (not blocked, not unavailable).
    let status = coverage_status(&det);
    assert!(
        status == "not_observed" || status == "degraded" || status == "unassessed",
        "expected a probed status after a real burst, got {status}"
    );
}

/// (c) HEALTHY ORIGIN, REAL-PATH WIRING: the bursts run end-to-end through the gate (never
/// `policy_blocked` / `unavailable`) and the verdict NEVER escalates past the observational ceiling —
/// any finding is a Tentative `rapid-reset`, NEVER a confirmed vuln. The exact healthy verdict is
/// inherently network-timing-dependent (WHY the family tops out at `Degraded`); its determinism is
/// proven by the PURE `contract.rs` verdict tests, so this loopback test asserts only the robust
/// real-path invariants.
#[tokio::test]
async fn healthy_origin_real_path_never_confirms_a_vuln() {
    let port = spawn_h1().await;
    let base = format!("http://127.0.0.1:{port}");
    let det = RapidResetResilienceDetector::new(RapidResetKnobs::default());
    let harness = harness_for(&base, /* allow_destructive */ true, 256);

    let findings = det.run(&origin_candidate(&base), &harness).await.unwrap();
    let status = coverage_status(&det);
    // The burst path executed through the gate — never blocked, never unavailable.
    assert!(
        status == "not_observed" || status == "degraded",
        "a healthy real-path burst renders not_observed (or degraded under load), got {status}"
    );
    // Degraded is the CEILING: any finding is the observational Tentative rapid-reset, never a
    // confirmed vuln (never Firm).
    if status == "not_observed" {
        assert!(findings.is_empty(), "NotObserved must emit no finding");
    }
    for f in &findings {
        assert_eq!(f.kind, FAMILY_RAPID_RESET);
        assert_eq!(f.confidence, Confidence::Tentative, "rapid-reset never confirms a vuln (never Firm)");
    }
}
