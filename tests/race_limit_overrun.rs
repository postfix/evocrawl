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

#[path = "cut_server/mod.rs"]
mod cut_server;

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
    spawn_redeem_once_max(locked, secret, None).await
}

/// `spawn_redeem_once`; with `max_len` the target rejects (400) a coupon longer than that, as a column
/// with a length limit does.
async fn spawn_redeem_once_max(locked: bool, secret: Option<String>, max_len: Option<usize>) -> Fixture {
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
                if max_len.is_some_and(|m| coupon.len() > m) {
                    write_resp(&mut sock, 400, "{\"error\":\"too long\"}").await;
                    return;
                }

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
            controls: Default::default(),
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

// ── detector-v1-1: a POST form and a PUT form with one action are both raced ──

/// A server that answers every request with 200 and counts the methods it saw.
async fn spawn_method_counter() -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let log: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let l = log.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else { break };
            let l = l.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let Ok(n) = s.read(&mut buf).await else { return };
                let text = String::from_utf8_lossy(&buf[..n]).to_string();
                if let Some(m) = text.split_whitespace().next() {
                    l.lock().push(m.to_string());
                }
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                    .await;
            });
        }
    });
    (port, log)
}

#[tokio::test]
async fn a_post_form_and_a_put_form_with_one_action_are_both_raced() {
    use evocrawl::crawl::StopReason;
    use evocrawl::surface::{Form, PageForm};
    let (port, log) = spawn_method_counter().await;
    let base = format!("http://127.0.0.1:{port}/");
    let form = |method: &str| PageForm {
        url: base.as_str().into(),
        form: Form { method: method.to_string(), action: "/act".into(), inputs: vec![], enctype: None },
    };
    let surface = evocrawl::report::AttackSurface {
        seed: base.clone(),
        stopped_reason: StopReason::Completed,
        pages: vec![],
        forms: vec![form("POST"), form("PUT")],
        endpoints: vec![],
        discovered_endpoints: vec![],
        evo: Default::default(),
        evo_fidelity: None,
        target_revision: Default::default(),
        #[cfg(feature = "proto")]
        rest_operations: vec![],
        #[cfg(feature = "proto")]
        graphql_operations: vec![],
        #[cfg(feature = "proto")]
        ws_endpoints: vec![],
        #[cfg(feature = "proto")]
        soap_operations: vec![],
        #[cfg(feature = "proto")]
        grpcweb_endpoints: vec![],
        #[cfg(feature = "proto")]
        asyncapi_channels: vec![],
        #[cfg(feature = "proto")]
        declared_invariants: vec![],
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
    };
    let det = RaceLimitOverrunDetector::new(RaceKnobs::default(), identities(8));
    let harness = harness_for(&base, true, 0, 1000);
    let cands = det.candidates(&surface);
    assert_eq!(cands.len(), 2, "{cands:?}");
    for c in &cands {
        let _ = det.run(c, &harness).await;
    }
    let sent = log.lock().clone();
    let count = |m: &str| sent.iter().filter(|x| x.as_str() == m).count();
    assert_eq!((count("POST"), count("PUT")), (32, 32), "{sent:?}");
}

// ── siblings-3: a branch that failed after it was sent may have been committed ──

/// A server that decides per request: `script(method, rv, post_index, burst_index)` gives the answer,
/// or `None` to close the connection without one (the write is then committed or not, unseen).
async fn spawn_scripted(script: impl Fn(&str, &str, usize, usize) -> Option<(u16, String)> + Send + Sync + 'static) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let script = Arc::new(script);
    let posts = Arc::new(AtomicUsize::new(0));
    let bursts = Arc::new(AtomicUsize::new(0));
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else { break };
            let (script, posts, bursts) = (script.clone(), posts.clone(), bursts.clone());
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let Ok(n) = s.read(&mut buf).await else { return };
                let text = String::from_utf8_lossy(&buf[..n]).to_string();
                let line = text.lines().next().unwrap_or("").to_string();
                let method = line.split_whitespace().next().unwrap_or("").to_string();
                let rv = query_param(&line, "_evo_rv").unwrap_or_default();
                let (post_idx, burst_idx) = if method == "GET" {
                    (0, 0)
                } else {
                    let p = posts.fetch_add(1, Ordering::SeqCst);
                    let b = if rv != "1" { bursts.fetch_add(1, Ordering::SeqCst) } else { 0 };
                    (p, b)
                };
                let answer = if method == "GET" { Some((200, "{}".to_string())) } else { script(&method, &rv, post_idx, burst_idx) };
                if let Some((status, body)) = answer {
                    write_resp(&mut s, status, &body).await;
                }
            });
        }
    });
    port
}

/// Every write is committed, one answer in three comes back: the answered view looks like the
/// limit/uniqueness holds, but the lost answers could change the verdict. Not "not observed".
#[tokio::test]
async fn committed_writes_without_an_answer_are_not_reported_as_not_observed() {
    let port = spawn_scripted(|_m, rv, post_idx, burst_idx| Some(if rv == "1" { if post_idx == 0 { (200, "{}".to_string()) } else { (409, "{}".to_string()) } } else if burst_idx % 3 == 0 { (200, "{}".to_string()) } else { return None })).await;
    let base = format!("http://127.0.0.1:{port}/");
    let det = RaceLimitOverrunDetector::new(RaceKnobs::clamped(3, 2, 1), identities(3));
    let findings = det.run(&redeem_candidate(port), &harness_for(&base, true, 0, 1000)).await.unwrap();
    assert!(findings.is_empty(), "{findings:?}");
    let c = det.family_coverage().remove(0);
    assert_eq!(c.status, CapabilityStatus::Unassessed, "{c:?}");
    assert!(c.note.contains("got no answer"), "{c:?}");
}

/// Only one write is committed and the rest get no answer: no finding, and not "not observed".
#[tokio::test]
async fn one_committed_write_and_no_answers_gives_no_finding() {
    let port = spawn_scripted(|_m, _rv, post_idx, _b| if post_idx == 0 { Some((200, "{}".to_string())) } else { None }).await;
    let base = format!("http://127.0.0.1:{port}/");
    let det = RaceLimitOverrunDetector::new(RaceKnobs::clamped(3, 2, 1), identities(3));
    let findings = det.run(&redeem_candidate(port), &harness_for(&base, true, 0, 1000)).await.unwrap();
    assert!(findings.is_empty(), "{findings:?}");
    let c = det.family_coverage().remove(0);
    assert_eq!(c.status, CapabilityStatus::Unassessed, "{c:?}");
    assert!(c.note.contains("got no answer"), "{c:?}");
}

// ── unique-scan-values: a second scan never meets the coupons of the first ────────────────────────
//
// A scan is one process. The test binary runs the scan as a CHILD process (`child_scan`, selected by
// the env var `EVO_CHILD_PORT`), so each scan has its own random value, as two real scans have. The
// parent keeps the target, with the coupons the first scan used up, between the two scans.

/// Child side: one scan against the fixture on `EVO_CHILD_PORT`; prints one `RESULT:` line per finding.
#[tokio::test]
async fn child_scan() {
    let Ok(port) = std::env::var("EVO_CHILD_PORT") else { return };
    let port: u16 = port.parse().unwrap();
    let k = 3;
    let det = RaceLimitOverrunDetector::new(RaceKnobs::clamped(k, 2, 1), identities(k));
    let harness = harness_for(&format!("http://127.0.0.1:{port}/"), true, 0, 1000);
    for f in det.run(&redeem_candidate(port), &harness).await.unwrap() {
        println!(
            "RESULT:{:?}|{}|{}|{}",
            f.confidence,
            f.payload,
            f.request.body.clone().unwrap_or_default(),
            f.evidence.contains(&f.payload)
        );
    }
}

fn scan_in_new_process(port: u16) -> Vec<String> {
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["child_scan", "--exact", "--nocapture", "--test-threads=1"])
        .env("EVO_CHILD_PORT", port.to_string())
        .output()
        .unwrap();
    assert!(out.status.success(), "child scan failed: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).lines().filter_map(|l| l.split_once("RESULT:").map(|(_, r)| r.to_string())).collect()
}

/// The target is vulnerable in both scans and keeps the coupons the first scan redeemed. Both scans
/// find it (before, the second scan met used-up coupons and found nothing). The reported payload is
/// the coupon that was sent, it is in the reported request and in the evidence, and differs per scan.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_scan_finds_the_same_target_again_with_its_own_coupons() {
    let fx = spawn_redeem_once(false, None).await;
    let first = scan_in_new_process(fx.port);
    let second = scan_in_new_process(fx.port);
    for scan in [&first, &second] {
        assert_eq!(scan.len(), 1, "one Firm finding per scan: {first:?} / {second:?}");
        let parts: Vec<&str> = scan[0].split('|').collect();
        assert_eq!(parts[0], "Firm", "{scan:?}");
        assert!(parts[1].starts_with("evo"), "known prefix kept: {}", parts[1]);
        assert!(parts[1].chars().all(|c| c.is_ascii_alphanumeric() || c == '-'), "short and plain: {}", parts[1]);
        assert_eq!(parts[2], format!("coupon={}", parts[1]), "the request shows what was sent");
        assert_eq!(parts[3], "true", "the evidence names the coupon: {scan:?}");
    }
    let coupon = |v: &Vec<String>| v[0].split('|').nth(1).unwrap().to_string();
    assert_ne!(coupon(&first), coupon(&second), "each scan has its own coupons");
}

// ── detector-truth-4: an answer that says nothing, and a branch that was never sent ──────────────────

fn harness_blocking(base: &str, words: &[&str]) -> Harness {
    let mut h = harness_for(base, true, 0, 100_000);
    Arc::get_mut(&mut h.config).unwrap().destructive_blocklist = words.iter().map(|w| w.to_string()).collect();
    h
}

fn limit_det(k: usize) -> RaceLimitOverrunDetector {
    RaceLimitOverrunDetector::new(RaceKnobs::clamped(k, 3, 1), identities(k))
}

/// One baseline post gets `status` (the rest 200), every burst branch gets 200: an endpoint without a
/// limit. A 408, 429 or 5xx says nothing about the limit; it must not lower it (before: false Firm).
#[tokio::test]
async fn one_408_429_or_5xx_in_the_baseline_does_not_lower_the_limit() {
    for status in [408u16, 429, 500, 503] {
        let port = spawn_scripted(move |_m, rv, post_idx, _b| Some(if rv == "1" && post_idx == 3 { (status, "{}".to_string()) } else { (200, "{}".to_string()) })).await;
        let det = limit_det(8);
        let findings = det.run(&redeem_candidate(port), &harness_for(&format!("http://127.0.0.1:{port}/"), true, 0, 100_000)).await.unwrap();
        assert!(findings.is_empty(), "status {status}: {findings:?}");
        let c = det.family_coverage().remove(0);
        assert_eq!(c.status, CapabilityStatus::Unassessed, "status {status}: {c:?}");
    }
}

/// The limit is at most 2 (1 accepted, 1 without an answer, 6 rejected) and every burst accepts 8 of 8:
/// a real over-run, which one missing answer must not hide. The evidence says "at most 2" and names the
/// missing answer.
#[tokio::test]
async fn a_missing_baseline_answer_does_not_hide_a_real_over_run() {
    let port = spawn_scripted(|_m, rv, post_idx, _b| {
        if rv != "1" || post_idx == 0 { Some((200, "{}".to_string())) } else if post_idx == 1 { None } else { Some((409, "{}".to_string())) }
    })
    .await;
    let det = limit_det(8);
    let findings = det.run(&redeem_candidate(port), &harness_for(&format!("http://127.0.0.1:{port}/"), true, 0, 100_000)).await.unwrap();
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0].confidence, evocrawl::detect::findings::Confidence::Firm);
    assert!(findings[0].evidence.contains("at most 2"), "{}", findings[0].evidence);
    assert!(findings[0].evidence.contains("no answer"), "{}", findings[0].evidence);
}

/// An endpoint without a limit and one baseline answer missing: the missing one may have been accepted,
/// so 7 of 8 is a lower bound only. No finding (before the fix of v2-3 this was a Firm finding in the old
/// code, and an ignored missing answer would bring it back), and the family is `unassessed`.
#[tokio::test]
async fn an_unlimited_endpoint_with_one_missing_baseline_answer_gives_no_finding() {
    let port = spawn_scripted(|_m, rv, post_idx, _b| if rv == "1" && post_idx == 5 { None } else { Some((200, "{}".to_string())) }).await;
    let det = limit_det(8);
    let findings = det.run(&redeem_candidate(port), &harness_for(&format!("http://127.0.0.1:{port}/"), true, 0, 100_000)).await.unwrap();
    assert!(findings.is_empty(), "{findings:?}");
    let c = det.family_coverage().remove(0);
    assert_eq!(c.status, CapabilityStatus::Unassessed, "{c:?}");
    assert!(c.note.contains("got no answer"), "{c:?}");
}

/// Limit 1; in every burst one branch is accepted and the other seven get no answer. If they were all
/// accepted the limit would be over-run: `unassessed`, not "not observed".
#[tokio::test]
async fn every_burst_with_unanswered_branches_that_could_over_run_is_unassessed() {
    let port = spawn_scripted(|_m, rv, post_idx, burst_idx| {
        if rv == "1" { Some(if post_idx == 0 { (200, "{}".to_string()) } else { (409, "{}".to_string()) }) } else if burst_idx % 8 == 0 { Some((200, "{}".to_string())) } else { None }
    })
    .await;
    let det = limit_det(8);
    let findings = det.run(&redeem_candidate(port), &harness_for(&format!("http://127.0.0.1:{port}/"), true, 0, 100_000)).await.unwrap();
    assert!(findings.is_empty(), "{findings:?}");
    let c = det.family_coverage().remove(0);
    assert_eq!(c.status, CapabilityStatus::Unassessed, "{c:?}");
    assert!(c.note.contains("21 request(s) got no answer"), "{c:?}");
}

/// A closed port: every request fails to connect, nothing is answered. The note counts requests that got
/// no answer (detector-v2-11), says nothing of "burst sent".
#[tokio::test]
async fn a_closed_port_is_unassessed_and_counts_requests_without_answer() {
    let port = { let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap(); l.local_addr().unwrap().port() };
    let det = limit_det(2);
    let findings = det.run(&redeem_candidate(port), &harness_for(&format!("http://127.0.0.1:{port}/"), true, 0, 100_000)).await.unwrap();
    assert!(findings.is_empty());
    let c = det.family_coverage().remove(0);
    assert_eq!(c.status, CapabilityStatus::Unassessed, "{c:?}");
    assert!(c.note.contains("request(s) got no answer"), "{c:?}");
    assert!(!c.note.contains("burst sent"), "{c:?}");
}

/// Branches that were refused before sending are not "burst sent": each reason has its own text.
#[tokio::test]
async fn a_form_that_was_not_sent_is_unassessed_with_its_own_reason() {
    let port = spawn_scripted(|_m, rv, post_idx, _b| Some(if rv == "1" && post_idx > 0 { (409, "{}".to_string()) } else { (200, "{}".to_string()) })).await;
    // Another host: out of scope.
    let det = limit_det(2);
    let other = Candidate { url: "http://other.invalid:1/redeem".to_string(), endpoint_template: "http://other.invalid:1/redeem".to_string(), ..redeem_candidate(port) };
    det.run(&other, &harness_for(&format!("http://127.0.0.1:{port}/"), true, 0, 100_000)).await.unwrap();
    let c = det.family_coverage().remove(0);
    assert_eq!(c.status, CapabilityStatus::Unassessed, "{c:?}");
    assert!(c.note.contains("not tested") && c.note.contains("outside the scan scope"), "{c:?}");
    assert!(!c.note.contains("budget") && !c.note.contains("burst sent"), "{c:?}");
    // A blocked word in the address.
    let det = limit_det(2);
    let mut logout = redeem_candidate(port);
    logout.url = format!("http://127.0.0.1:{port}/logout");
    logout.endpoint_template = logout.url.clone();
    det.run(&logout, &harness_blocking(&format!("http://127.0.0.1:{port}/"), &["logout"])).await.unwrap();
    let c = det.family_coverage().remove(0);
    assert_eq!(c.status, CapabilityStatus::PolicyBlocked, "{c:?}");
    assert!(c.note.contains("not tested") && c.note.contains("blocked word"), "{c:?}");
    assert!(!c.note.contains("budget") && !c.note.contains("burst sent"), "{c:?}");
}

/// Every POST answered 503: all sent, nothing judged.
#[tokio::test]
async fn every_post_answered_503_is_unassessed() {
    let port = spawn_scripted(|_m, _rv, _p, _b| Some((503, "{}".to_string()))).await;
    let det = limit_det(2);
    det.run(&redeem_candidate(port), &harness_for(&format!("http://127.0.0.1:{port}/"), true, 0, 100_000)).await.unwrap();
    let c = det.family_coverage().remove(0);
    assert_eq!(c.status, CapabilityStatus::Unassessed, "{c:?}");
    assert!(c.note.contains("got no answer") && !c.note.contains("burst sent"), "{c:?}");
}

/// Nine forms with the default width and the default reserved budget: the later forms get no request.
/// The note says so, with the budget as the reason.
#[tokio::test]
async fn nine_forms_with_the_default_width_say_that_some_were_not_sent() {
    let port = spawn_scripted(|_m, rv, post_idx, _b| Some(if rv == "1" && post_idx % 8 != 0 { (409, "{}".to_string()) } else if rv == "1" { (200, "{}".to_string()) } else { (409, "{}".to_string()) })).await;
    let det = RaceLimitOverrunDetector::new(RaceKnobs::default(), identities(8));
    for i in 0..9 {
        let mut c = redeem_candidate(port);
        c.url = format!("http://127.0.0.1:{port}/redeem{i}");
        c.endpoint_template = c.url.clone();
        det.run(&c, &harness_for(&format!("http://127.0.0.1:{port}/"), true, 0, 100_000)).await.unwrap();
    }
    let c = det.family_coverage().remove(0);
    assert_eq!(c.status, CapabilityStatus::Degraded, "{c:?}");
    assert!(c.note.contains("not tested") && c.note.contains("--injection-budget"), "{c:?}");
}

/// Beside a finding the note names what was not tested: one form fires, the other never answers.
#[tokio::test]
async fn beside_a_finding_the_note_names_the_requests_without_answer() {
    let port = spawn_scripted(|_m, rv, post_idx, _b| Some(if rv == "1" { if post_idx == 0 { (200, "{}".to_string()) } else { (409, "{}".to_string()) } } else { (200, "{}".to_string()) })).await;
    let dead = spawn_scripted(|_m, _rv, _p, _b| None).await;
    let det = limit_det(3);
    let h = harness_for(&format!("http://127.0.0.1:{port}/"), true, 0, 100_000);
    assert_eq!(det.run(&redeem_candidate(port), &h).await.unwrap().len(), 1);
    // the second form is on the same host in scope: use the dead server's port through the same scope
    let h2 = harness_for(&format!("http://127.0.0.1:{dead}/"), true, 0, 100_000);
    let mut other = redeem_candidate(dead);
    other.endpoint_template = other.url.clone();
    det.run(&other, &h2).await.unwrap();
    let c = det.family_coverage().remove(0);
    assert_eq!(c.status, CapabilityStatus::Supported, "{c:?}");
    assert!(c.note.contains("request(s) got no answer"), "{c:?}");
}

/// detector-v2-6: the default reserved budget grows with the number of operations. Nine forms with the
/// default width all get their requests (before: the ninth got none and the note said so).
#[tokio::test]
async fn the_default_budget_grows_with_the_number_of_forms() {
    use evocrawl::crawl::StopReason;
    use evocrawl::surface::{Form, PageForm};
    let posts = Arc::new(AtomicUsize::new(0));
    let counted = posts.clone();
    let port = spawn_scripted(move |_m, rv, post_idx, burst_idx| { counted.fetch_add(1, Ordering::SeqCst); Some(if rv == "1" { (409, format!(r#"{{"id":"b{post_idx}"}}"#)) } else { (409, format!(r#"{{"id":"u{burst_idx}"}}"#)) }) }).await;
    let base = format!("http://127.0.0.1:{port}/");
    let forms: Vec<PageForm> = (0..9).map(|i| PageForm { url: base.as_str().into(), form: Form { method: "POST".to_string(), action: format!("/act{i}").into(), inputs: vec![], enctype: None } }).collect();
    let surface = evocrawl::report::AttackSurface {
        seed: base.clone(),
        stopped_reason: StopReason::Completed,
        pages: vec![],
        forms,
        endpoints: vec![],
        discovered_endpoints: vec![],
        evo: Default::default(),
        evo_fidelity: None,
        target_revision: Default::default(),
        #[cfg(feature = "proto")]
        rest_operations: vec![],
        #[cfg(feature = "proto")]
        graphql_operations: vec![],
        #[cfg(feature = "proto")]
        ws_endpoints: vec![],
        #[cfg(feature = "proto")]
        soap_operations: vec![],
        #[cfg(feature = "proto")]
        grpcweb_endpoints: vec![],
        #[cfg(feature = "proto")]
        asyncapi_channels: vec![],
        #[cfg(feature = "proto")]
        declared_invariants: vec![],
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
    };
    let det = RaceLimitOverrunDetector::new(RaceKnobs::default(), identities(8));
    let cands = det.candidates(&surface);
    assert_eq!(cands.len(), 9);
    for c in &cands {
        det.run(c, &harness_for(&base, true, 0, 100_000)).await.unwrap();
    }
    let c = det.family_coverage().remove(0);
    assert!(!c.note.contains("not tested"), "{c:?}");
    // 8 baseline + 3 x 8 burst writes for each of the 9 forms: none was cut by the budget.
    assert_eq!(posts.load(Ordering::SeqCst), 9 * 32);
}

/// own-3: `--injection-budget` also limits the race burst. 200 forms, default width (34 requests each,
/// 32 of them writes): a limit of 100 tests two addresses whole and starts no third; the default of
/// 500 tests 14; 0 (unlimited) tests all 200. The note names the number left out and the option.
#[tokio::test]
async fn the_injection_budget_limits_the_race_burst() {
    use evocrawl::crawl::StopReason;
    use evocrawl::surface::{Form, PageForm};
    for (limit, tested) in [(100usize, 2usize), (500, 14), (0, 200)] {
        let posts = Arc::new(AtomicUsize::new(0));
        let counted = posts.clone();
        let port = spawn_scripted(move |_m, rv, post_idx, burst_idx| { counted.fetch_add(1, Ordering::SeqCst); Some(if rv == "1" { (409, format!(r#"{{"id":"b{post_idx}"}}"#)) } else { (409, format!(r#"{{"id":"u{burst_idx}"}}"#)) }) }).await;
        let base = format!("http://127.0.0.1:{port}/");
        let forms: Vec<PageForm> = (0..200).map(|i| PageForm { url: base.as_str().into(), form: Form { method: "POST".to_string(), action: format!("/act{i}").into(), inputs: vec![], enctype: None } }).collect();
        let surface = evocrawl::report::AttackSurface {
            seed: base.clone(),
            stopped_reason: StopReason::Completed,
            pages: vec![],
            forms,
            endpoints: vec![],
            discovered_endpoints: vec![],
            evo: Default::default(),
            evo_fidelity: None,
            target_revision: Default::default(),
            #[cfg(feature = "proto")]
            rest_operations: vec![],
            #[cfg(feature = "proto")]
            graphql_operations: vec![],
            #[cfg(feature = "proto")]
            ws_endpoints: vec![],
            #[cfg(feature = "proto")]
            soap_operations: vec![],
            #[cfg(feature = "proto")]
            grpcweb_endpoints: vec![],
            #[cfg(feature = "proto")]
            asyncapi_channels: vec![],
            #[cfg(feature = "proto")]
            declared_invariants: vec![],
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
        };
        let det = RaceLimitOverrunDetector::new(RaceKnobs::default(), identities(8));
        let mut h = harness_for(&base, true, 0, 0);
        Arc::get_mut(&mut h.config).unwrap().budget_max = limit;
        for c in det.candidates(&surface) {
            det.run(&c, &h).await.unwrap();
        }
        assert_eq!(posts.load(Ordering::SeqCst), tested * 32, "limit {limit}");
        let c = det.family_coverage().remove(0);
        if tested < 200 {
            let want = if tested > 0 { CapabilityStatus::Degraded } else { CapabilityStatus::Unassessed };
            assert_eq!(c.status, want, "limit {limit}: {c:?}");
            assert!(c.note.contains(&format!("{} address(es) not tested", 200 - tested)) && c.note.contains("--injection-budget"), "limit {limit}: {c:?}");
        } else {
            assert!(!c.note.contains("not tested"), "{c:?}");
        }
    }
}

// ── unique-v1-1/-2/-4: one length for every token, short tokens, tokens that differ per operation ──

/// A correct (atomic) endpoint whose coupon column has a length limit never gives a finding, for any
/// limit: the baseline and the bursts send tokens of one length, so they are accepted or rejected alike
/// (before, the baseline token had 22 characters and the burst token 19: at a limit of 19 to 21 only the
/// baseline was rejected and a Firm finding followed).
#[tokio::test]
async fn a_correct_endpoint_with_a_length_limit_gives_no_finding() {
    for max in 8..=32 {
        let fx = spawn_redeem_once_max(true, None, Some(max)).await;
        let det = RaceLimitOverrunDetector::new(RaceKnobs::clamped(3, 2, 1), identities(3));
        let harness = harness_for(&format!("http://127.0.0.1:{}/", fx.port), true, 0, 1000);
        let findings = det.run(&redeem_candidate(fx.port), &harness).await.unwrap();
        assert!(findings.is_empty(), "limit {max}: {findings:?}");
    }
}

/// A racy endpoint is still found when the coupon column is short: the tokens have at most 12 characters.
#[tokio::test]
async fn a_racy_endpoint_with_a_length_limit_is_found() {
    for max in [12, 16, 18, 32] {
        let fx = spawn_redeem_once_max(false, None, Some(max)).await;
        let det = RaceLimitOverrunDetector::new(RaceKnobs::clamped(3, 2, 1), identities(3));
        let harness = harness_for(&format!("http://127.0.0.1:{}/", fx.port), true, 0, 1000);
        let findings = det.run(&redeem_candidate(fx.port), &harness).await.unwrap();
        assert_eq!(findings.len(), 1, "limit {max}: {findings:?}");
        assert_eq!(findings[0].confidence, evocrawl::detect::findings::Confidence::Firm, "limit {max}");
    }
}

/// Two racy operations on one store (one scan, one process): the second gets other coupons than the
/// first used up, and is found too. Also two methods on one address.
#[tokio::test]
async fn two_racy_operations_on_one_store_are_both_found() {
    let fx = spawn_redeem_once(false, None).await;
    let det = RaceLimitOverrunDetector::new(RaceKnobs::clamped(3, 2, 1), identities(3));
    let harness = harness_for(&format!("http://127.0.0.1:{}/", fx.port), true, 0, 1000);
    let at = |method: &str, path: &str| {
        let url = format!("http://127.0.0.1:{}{path}", fx.port);
        Candidate { method: method.to_string(), url: url.clone(), locus: Locus::QueryParam("coupon".to_string()), endpoint_template: url }
    };
    for cand in [at("POST", "/redeem"), at("POST", "/cart/apply"), at("PUT", "/redeem")] {
        let findings = det.run(&cand, &harness).await.unwrap();
        assert_eq!(findings.len(), 1, "{} {}: {findings:?}", cand.method, cand.url);
    }
}

// ── detector-truth-4, point 5: the acceptance is the status code; a cut body changes nothing ────────

/// The limit is 1 and the target over-runs it under a burst; every accepted answer is cut off. Only
/// the status counts for "accepted", so the over-run is found as before.
#[tokio::test]
async fn a_cut_body_does_not_hide_an_over_run_that_the_status_shows() {
    use cut_server::{spawn, Resp};
    let base = spawn(|r| {
        let baseline = r.query.contains("_evo_rv=1");
        if baseline && r.post_idx > 0 { Resp::Whole(409, "{}".to_string()) } else { Resp::Cut(200) }
    })
    .await;
    let port: u16 = base.rsplit(':').next().unwrap().parse().unwrap();
    let det = RaceLimitOverrunDetector::new(RaceKnobs::clamped(3, 2, 1), identities(3));
    let findings = det.run(&redeem_candidate(port), &harness_for(&format!("{base}/"), true, 0, 1000)).await.unwrap();
    assert_eq!(findings.len(), 1, "{findings:?}");
}
