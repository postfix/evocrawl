//! v14.0 RACE-03 / RACE-06 / SEC-16-redaction — the `race-limit-overrun` firing oracle (net-free).
//!
//! The discriminating fixture is a **deterministic two-phase logical rendezvous** redeem-once server
//! (constraint 6 — no wall-clock). Each redeem request, keyed on its coupon: (1) ARRIVES and parks
//! until `w` peers (the `_evo_rv` cohort-width hint the burst carries) have arrived; (2) CHECKs the
//! redeemed count, then parks until all `w` have checked; (3) USEs. In the VULNERABLE fixture the USE
//! is a non-atomic check-then-use, so all `w` (each having read `redeemed < limit` before any wrote)
//! accept ⇒ over-limit (TOCTOU, CWE-367). In the LOCKED control the USE is an atomic CAS ⇒ exactly 1
//! accepts. The spaced baseline issues width-1 sends (a cohort of 1 releases immediately) ⇒ exactly 1
//! redeemed = the enforced limit. Release conditions are LOGICAL arrival/check counts
//! (`AtomicUsize` + `watch`), never `Instant`. A real server ignores the unknown `_evo_rv` param
//! and races physically; the fixture uses it only to reproduce the concurrency window
//! deterministically.
#![cfg(feature = "race")]

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;
use url::Url;

use evocrawl::capability::CapabilityStatus;
use evocrawl::detect::candidate::{Candidate, Locus};
use evocrawl::detect::harness::{Harness, Identity, ScanConfig};
use evocrawl::detect::race::{RaceKnobs, RaceLimitOverrunDetector};
use evocrawl::detect::Detector;
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::scope::Scope;

/// Redeem-once limit (a coupon legitimately redeems once).
const LIMIT: usize = 1;

// ── The deterministic two-phase rendezvous redeem-once fixture ──────────────────

struct CouponState {
    arrived: AtomicUsize,
    checked: AtomicUsize,
    redeemed: AtomicUsize,
    arrive_tx: watch::Sender<bool>,
    check_tx: watch::Sender<bool>,
}

impl CouponState {
    fn new() -> Self {
        Self {
            arrived: AtomicUsize::new(0),
            checked: AtomicUsize::new(0),
            redeemed: AtomicUsize::new(0),
            arrive_tx: watch::channel(false).0,
            check_tx: watch::channel(false).0,
        }
    }
}

/// Handles returned by the fixture for post-run assertions.
#[derive(Clone)]
struct Fixture {
    port: u16,
    warm_at_first_post: Arc<AtomicUsize>,
}

/// Spawn the fixture. `locked` ⇒ atomic USE (firing negative control). `secret` ⇒ planted into the
/// accept body (redaction firing test).
async fn spawn_redeem_once(locked: bool, secret: Option<String>) -> Fixture {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let coupons: Arc<Mutex<HashMap<String, Arc<CouponState>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let warm_count = Arc::new(AtomicUsize::new(0));
    let warm_at_first_post = Arc::new(AtomicUsize::new(0));
    let first_post_seen = Arc::new(AtomicBool::new(false));

    let fx = Fixture {
        port,
        warm_at_first_post: warm_at_first_post.clone(),
    };
    let secret = Arc::new(secret);

    tokio::spawn(async move {
        loop {
            let (mut sock, _) = match listener.accept().await {
                Ok(v) => v,
                Err(_) => break,
            };
            let coupons = coupons.clone();
            let warm_count = warm_count.clone();
            let warm_at_first_post = warm_at_first_post.clone();
            let first_post_seen = first_post_seen.clone();
            let secret = secret.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]);
                let reqline = head.lines().next().unwrap_or("").to_string();
                let method = reqline.split_whitespace().next().unwrap_or("");
                // Connection warming is a non-destructive GET (FP-mode c); the redeem burst is a POST
                // carrying the coupon in the form body. `_evo_warm` is belt-and-suspenders.
                let is_warm = method == "GET" || query_param(&reqline, "_evo_warm").is_some();

                if is_warm {
                    warm_count.fetch_add(1, Ordering::SeqCst);
                    write_resp(&mut sock, 200, "warm").await;
                    return;
                }

                // First real (redeem) POST: snapshot how many warms preceded it.
                if !first_post_seen.swap(true, Ordering::SeqCst) {
                    warm_at_first_post.store(warm_count.load(Ordering::SeqCst), Ordering::SeqCst);
                }

                // The coupon rides the POST form body (`coupon=<value>`); the rendezvous cohort hint
                // rides the URL query (`_evo_rv=<w>`).
                let body = head.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
                let coupon = form_field(body, "coupon")
                    .or_else(|| query_param(&reqline, "coupon"))
                    .unwrap_or_else(|| "?".to_string());
                let w = query_param(&reqline, "_evo_rv")
                    .and_then(|s| s.parse::<usize>().ok())
                    .unwrap_or(1)
                    .max(1);

                let state = {
                    let mut m = coupons.lock();
                    m.entry(coupon)
                        .or_insert_with(|| Arc::new(CouponState::new()))
                        .clone()
                };

                // Phase 1 — ARRIVE: park until `w` peers have arrived (logical count).
                let mut arrive_rx = state.arrive_tx.subscribe();
                if state.arrived.fetch_add(1, Ordering::SeqCst) + 1 >= w {
                    let _ = state.arrive_tx.send(true);
                }
                wait_release(&mut arrive_rx).await;

                // CHECK: read the redeemed count (time-of-check).
                let seen = state.redeemed.load(Ordering::SeqCst);

                // Phase 2 — CHECKED: park until all `w` have read (opens the check-then-use window).
                let mut check_rx = state.check_tx.subscribe();
                if state.checked.fetch_add(1, Ordering::SeqCst) + 1 >= w {
                    let _ = state.check_tx.send(true);
                }
                wait_release(&mut check_rx).await;

                // USE (time-of-use).
                let accept = if locked {
                    // Atomic CAS-style: only the first past the limit wins.
                    let prev = state.redeemed.fetch_add(1, Ordering::SeqCst);
                    if prev < LIMIT {
                        true
                    } else {
                        state.redeemed.fetch_sub(1, Ordering::SeqCst);
                        false
                    }
                } else {
                    // Non-atomic check-then-use: decide on the STALE `seen` value (TOCTOU).
                    if seen < LIMIT {
                        state.redeemed.fetch_add(1, Ordering::SeqCst);
                        true
                    } else {
                        false
                    }
                };

                if accept {
                    let body = match &*secret {
                        Some(s) => format!(
                            "{{\"status\":\"redeemed\",\"Set-Cookie\":\"session={s}\",\"user\":\"alice@example.com\"}}"
                        ),
                        None => "{\"status\":\"redeemed\"}".to_string(),
                    };
                    write_resp(&mut sock, 200, &body).await;
                } else {
                    write_resp(&mut sock, 409, "{\"status\":\"rejected\"}").await;
                }
            });
        }
    });
    fx
}

async fn wait_release(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow_and_update() {
            break;
        }
        if rx.changed().await.is_err() {
            break;
        }
    }
}

async fn write_resp(sock: &mut tokio::net::TcpStream, status: u16, body: &str) {
    let reason = if (200..300).contains(&status) {
        "OK"
    } else {
        "Conflict"
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = sock.write_all(head.as_bytes()).await;
    let _ = sock.write_all(body.as_bytes()).await;
    let _ = sock.flush().await;
}

/// Extract a query param value from an HTTP request line ("POST /p?a=1&b=2 HTTP/1.1").
fn query_param(reqline: &str, key: &str) -> Option<String> {
    let target = reqline.split_whitespace().nth(1)?;
    let query = target.split_once('?')?.1;
    for pair in query.split('&') {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if k == key {
            return Some(v.to_string());
        }
    }
    None
}

/// Extract a form field value from a urlencoded POST body ("coupon=abc&x=1").
fn form_field(body: &str, key: &str) -> Option<String> {
    for pair in body.trim().split('&') {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if k == key {
            return Some(v.to_string());
        }
    }
    None
}

// ── Harness / detector helpers ──────────────────────────────────────────────────

fn harness_for(base: &str, allow_destructive: bool, rate: u32, detect_budget: usize) -> Harness {
    let seed = Url::parse(base).unwrap();
    let scope = Scope::new(&seed, &[], &[], &[]);
    let config = Arc::new(ScanConfig {
        scope,
        allow_destructive,
        destructive_blocklist: vec![],
        rate_limiter: HostRateLimiter::new(rate),
        budget: Arc::new(AtomicUsize::new(detect_budget)),
        budget_max: detect_budget,
    });
    Harness {
        config,
        identity: Arc::new(Identity::anonymous().unwrap()),
    }
}

fn identities(n: usize) -> Vec<Arc<Identity>> {
    (0..n)
        .map(|i| {
            let mut id = Identity::anonymous().unwrap();
            id.label = format!("id{i}");
            Arc::new(id)
        })
        .collect()
}

fn redeem_candidate(port: u16) -> Candidate {
    let url = format!("http://127.0.0.1:{port}/redeem");
    Candidate {
        method: "POST".to_string(),
        url: url.clone(),
        locus: Locus::QueryParam("coupon".to_string()),
        endpoint_template: url,
    }
}

// ── SC1: Firm + discriminating controls ─────────────────────────────────────────

#[tokio::test]
async fn firm_on_reproducible_over_limit_rendezvous() {
    let fx = spawn_redeem_once(false, None).await;
    let k = 3;
    let det = RaceLimitOverrunDetector::new(RaceKnobs::clamped(k, 2, 1), identities(k));
    let harness = harness_for(
        &format!("http://127.0.0.1:{}/", fx.port),
        true,
        0,
        1000,
    );
    let cand = redeem_candidate(fx.port);
    let findings = det.run(&cand, &harness).await.unwrap();
    assert_eq!(findings.len(), 1, "expected exactly one limit-overrun finding");
    let f = &findings[0];
    assert_eq!(f.kind, "race-limit-overrun");
    assert_eq!(f.confidence, evocrawl::detect::findings::Confidence::Firm);
    assert_eq!(f.cwe, Some(367));
    // Coverage Supported (≥K identities, no rate limit).
    let cov = det.family_coverage();
    assert_eq!(cov[0].status, CapabilityStatus::Supported);
}

#[tokio::test]
async fn locked_endpoint_does_not_fire() {
    // FIRING NEGATIVE CONTROL: a properly locked (atomic) redeem never over-runs ⇒ NO finding.
    let fx = spawn_redeem_once(true, None).await;
    let k = 3;
    let det = RaceLimitOverrunDetector::new(RaceKnobs::clamped(k, 2, 1), identities(k));
    let harness = harness_for(&format!("http://127.0.0.1:{}/", fx.port), true, 0, 1000);
    let findings = det.run(&redeem_candidate(fx.port), &harness).await.unwrap();
    assert!(findings.is_empty(), "locked endpoint must NOT fire: {findings:?}");
    let cov = det.family_coverage();
    assert_eq!(
        cov[0].status,
        CapabilityStatus::NotObserved,
        "locked endpoint: burst sent, no over-limit ⇒ NotObserved (≠ clean)"
    );
}

#[tokio::test]
async fn spaced_control_reproduces_baseline_on_same_fixture() {
    // On the VULNERABLE fixture: a spaced (width-1, sequential) control redeems exactly the limit
    // (1); a concurrent burst (width-K) over-runs. Both asserted on the SAME fixture instance.
    let fx = spawn_redeem_once(false, None).await;
    let k = 4;
    let budget = evocrawl::detect::harness::EnumBudget::new(0);
    let harness = harness_for(&format!("http://127.0.0.1:{}/", fx.port), true, 0, 1000);
    let ids = identities(k);

    // Spaced control: K sequential width-1 sends on coupon "ctrl".
    let mut spaced_accepted = 0usize;
    for _ in 0..k {
        let cand = with_rv(fx.port, 1);
        let resp = harness.race_burst(&ids, &cand, "ctrl", 1, 0, &budget).await;
        spaced_accepted += resp.iter().filter(|r| accepted(r)).count();
    }
    assert_eq!(spaced_accepted, LIMIT, "spaced control must reproduce the baseline limit");

    // Concurrent burst: K width-K sends on a fresh coupon "burst".
    let cand = with_rv(fx.port, k);
    let resp = harness.race_burst(&ids, &cand, "burst", k, 0, &budget).await;
    let burst_accepted = resp.iter().filter(|r| accepted(r)).count();
    assert!(
        burst_accepted > LIMIT,
        "concurrent burst must over-run the limit (got {burst_accepted})"
    );
    assert_eq!(burst_accepted, k, "the redeem-once TOCTOU over-redeems the whole cohort");
}

fn accepted(r: &evocrawl::detect::harness::RaceResponse) -> bool {
    matches!(&r.result, Ok(res) if (200..300).contains(&res.status))
}

fn with_rv(port: u16, w: usize) -> Candidate {
    let url = format!("http://127.0.0.1:{port}/redeem?_evo_rv={w}");
    Candidate {
        method: "POST".to_string(),
        url: url.clone(),
        locus: Locus::FormField {
            field: "coupon".to_string(),
            other_fields: Vec::new(),
        },
        endpoint_template: format!("http://127.0.0.1:{port}/redeem"),
    }
}

// ── SC2: destructive gate + knobs + rate-limit + warming + single-identity ───────

#[tokio::test]
async fn destructive_post_blocked_without_allow_destructive() {
    let fx = spawn_redeem_once(false, None).await;
    let k = 3;
    let det = RaceLimitOverrunDetector::new(RaceKnobs::clamped(k, 2, 1), identities(k));
    // allow_destructive = false ⇒ the burst is method-gated (PolicyBlocked), NO finding.
    let harness = harness_for(&format!("http://127.0.0.1:{}/", fx.port), false, 0, 1000);
    let findings = det.run(&redeem_candidate(fx.port), &harness).await.unwrap();
    assert!(findings.is_empty(), "no burst without --allow-destructive");
    let cov = det.family_coverage();
    assert_eq!(cov[0].status, CapabilityStatus::PolicyBlocked);
}

#[test]
fn knob_clamps() {
    let k = RaceKnobs::clamped(99, 1, 0);
    assert_eq!(k.k, 30, "--race-k hard-capped at 30");
    assert_eq!(k.rounds, 2, "--race-rounds floored at 2");
    assert_eq!(k.margin, 1, "--race-margin floored at 1");
}

#[tokio::test]
async fn rate_limit_degraded_and_no_stall() {
    // MI-1: a non-trivial rate limit drives Degraded AND the K burst sends do not stall the outer
    // scan loop — the whole run completes under a generous timeout, and the SHARED detect budget is
    // untouched (only the reserved race budget is metered).
    let fx = spawn_redeem_once(false, None).await;
    let k = 3;
    let det = RaceLimitOverrunDetector::new(RaceKnobs::clamped(k, 2, 1), identities(k));
    let harness = harness_for(&format!("http://127.0.0.1:{}/", fx.port), true, 200, 500);
    let detect_budget_before = harness.config.budget.load(Ordering::SeqCst);
    let cand = redeem_candidate(fx.port);

    let run = det.run(&cand, &harness);
    let out = tokio::time::timeout(Duration::from_secs(30), run).await;
    assert!(out.is_ok(), "K burst sends stalled the run under --rate-limit (MI-1)");
    out.unwrap().unwrap();

    let cov = det.family_coverage();
    assert_eq!(
        cov[0].status,
        CapabilityStatus::Degraded,
        "a non-trivial --rate-limit ⇒ Degraded (observable proxy)"
    );
    assert_eq!(
        harness.config.budget.load(Ordering::SeqCst),
        detect_budget_before,
        "the burst must NOT decrement the shared detect budget (non-starvation, MI-4)"
    );
}

#[tokio::test]
async fn connection_warming_precedes_burst() {
    let fx = spawn_redeem_once(false, None).await;
    let k = 3;
    let det = RaceLimitOverrunDetector::new(RaceKnobs::clamped(k, 2, 1), identities(k));
    let harness = harness_for(&format!("http://127.0.0.1:{}/", fx.port), true, 0, 1000);
    det.run(&redeem_candidate(fx.port), &harness).await.unwrap();
    // The default warm count is 2 (FP-mode c). All warms must precede the FIRST redeem POST.
    let warm_at_first = fx.warm_at_first_post.load(Ordering::SeqCst);
    assert!(
        warm_at_first >= 2,
        "connection warming ({warm_at_first}) must precede the burst (expected ≥ 2)"
    );
}

#[tokio::test]
async fn single_identity_reports_degraded() {
    // FORK 2 Option A: fewer than K supplied identities ⇒ shared-identity burst ⇒ Degraded note.
    let fx = spawn_redeem_once(false, None).await;
    let det = RaceLimitOverrunDetector::new(RaceKnobs::clamped(4, 2, 1), Vec::new());
    let harness = harness_for(&format!("http://127.0.0.1:{}/", fx.port), true, 0, 1000);
    det.run(&redeem_candidate(fx.port), &harness).await.unwrap();
    let cov = det.family_coverage();
    assert_eq!(
        cov[0].status,
        CapabilityStatus::Degraded,
        "single/shared identity (< K) ⇒ Degraded"
    );
    assert!(
        cov[0].note.to_lowercase().contains("identit"),
        "the Degraded note must cite the shared-identity proxy: {}",
        cov[0].note
    );
}

// ── SC3: redaction firing test (SEC-16 / MA-5) ───────────────────────────────────

#[tokio::test]
async fn redaction_firing_test() {
    // A fixture response carrying a planted secret/cookie/PII must be REDACTED in the emitted diff.
    let secret = "S3cr3tSess10nV4lue".to_string();
    let fx = spawn_redeem_once(false, Some(secret.clone())).await;
    let k = 3;
    let det = RaceLimitOverrunDetector::new(RaceKnobs::clamped(k, 2, 1), identities(k));
    let harness = harness_for(&format!("http://127.0.0.1:{}/", fx.port), true, 0, 1000);
    let findings = det.run(&redeem_candidate(fx.port), &harness).await.unwrap();
    assert_eq!(findings.len(), 1, "expected a Firm finding to carry the diff");
    let ev = &findings[0].evidence;
    assert!(
        !ev.contains(&secret),
        "planted session secret leaked into the before/after diff: {ev}"
    );
    assert!(
        !ev.contains("alice@example.com"),
        "planted PII (email) leaked into the diff: {ev}"
    );
    assert!(
        ev.contains("REDACTED"),
        "the diff must show the redaction placeholder: {ev}"
    );
}
