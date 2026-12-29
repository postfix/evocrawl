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

/// `n` pages with one parameter each (`/echo00?id=1`, `/echo01?id=1`, ...), in that order.
fn surface_pages(base: &str, n: usize) -> AttackSurface {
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
        pages: (0..n)
            .map(|i| PageEntry {
                url: format!("{base}/echo{i:02}?id=1"),
                status: 200,
                auth_state: "unauthenticated".to_string(),
            })
            .collect(),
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

async fn scan_with(detector: BlindTimeDetector, base: &str) -> ScanReport {
    scan_with_identity(detector, base, Identity::anonymous().unwrap()).await
}

/// `scan_with` for a client whose own time limit is `limit` (so a server that never answers ends
/// the request by the client's time limit, which the oracle must treat as a sample).
async fn scan_with_limit(detector: BlindTimeDetector, base: &str, limit: Duration) -> ScanReport {
    let mut identity = Identity::anonymous().unwrap();
    let _ = rustls::crypto::ring::default_provider().install_default(); // a client built here needs one
    identity.client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(limit)
        .build()
        .unwrap();
    scan_with_identity(detector, base, identity).await
}

async fn scan_with_identity(detector: BlindTimeDetector, base: &str, identity: Identity) -> ScanReport {
    scan_pages(detector, base, identity, 1, 0).await
}

/// A scan of `pages` pages; `budget` is the explicit `--injection-budget` (0 = unlimited).
async fn scan_pages(detector: BlindTimeDetector, base: &str, identity: Identity, pages: usize, budget: usize) -> ScanReport {
    let seed = Url::parse(base).unwrap();
    let scope = Scope::new(&seed, &[], &[], &[]);
    let config = Arc::new(ScanConfig {
        scope,
        allow_destructive: false,
        destructive_blocklist: vec![],
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(if budget == 0 { usize::MAX } else { budget })),
        budget_max: budget,
    });
    let identity = Arc::new(identity);
    let mut registry = DetectorRegistry::new();
    registry.register(Box::new(detector));
    run_scan(surface_pages(base, pages), registry, config, identity)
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

// ── requests that end by the client's time limit (siblings-1) ────────────────

/// A test server that answers a request at once or never (the connection stays open until the
/// test ends), as `decide(index, id)` says for the `index`-th request with query value `id`. A
/// request the server never answers ends by the client's own time limit, whatever the load.
struct HangServer {
    base: String,
    _held: Arc<parking_lot::Mutex<Vec<tokio::net::TcpStream>>>,
}

async fn hang_server(decide: impl Fn(usize, &str) -> bool + Send + Sync + 'static) -> HangServer {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let held: Arc<parking_lot::Mutex<Vec<tokio::net::TcpStream>>> = Arc::default();
    let counter = Arc::new(AtomicUsize::new(0));
    let (decide, held2) = (Arc::new(decide), held.clone());
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else { break };
            let index = counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let (decide, held) = (decide.clone(), held2.clone());
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).to_string();
                let target = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                let id = url::Url::parse(&format!("http://x{target}"))
                    .ok()
                    .and_then(|u| u.query_pairs().find(|(k, _)| k == "id").map(|(_, v)| v.into_owned()))
                    .unwrap_or_default();
                if decide(index, &id) {
                    held.lock().push(stream); // never answered, never closed
                } else {
                    let _ = stream
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                        .await;
                }
            });
        }
    });
    HangServer { base, _held: held }
}

/// The client's time limit in these tests: far above a local answer, far below a test timeout.
const LIMIT: Duration = Duration::from_millis(400);

fn scripted(values: &[(usize, u64)], len: usize, default_ms: u64) -> Arc<MockClock> {
    let mut v = vec![ms(default_ms); len];
    for (i, m) in values {
        v[*i] = ms(*m);
    }
    Arc::new(MockClock::from_elapsed(v))
}

fn mysql_dose(id: &str) -> bool {
    id.contains("SLEEP(") && !id.contains("'1'='2'")
}

/// A server that never answers any request: every baseline sample is cut by the client's limit.
/// The result is unknown, never a hit and never a clean result, and says why.
#[tokio::test]
async fn a_server_that_hangs_on_every_request_is_not_a_clean_result() {
    let server = hang_server(|_, _| true).await;
    let clock = scripted(&[], 60, 400);
    let report = scan_with_limit(BlindTimeDetector::sqli().with_clock(clock), &server.base, LIMIT).await;
    assert!(report.findings.is_empty());
    let cov = report.family_coverage.iter().find(|r| r.family == "sqli-blind-time").unwrap();
    assert_eq!(cov.status, CapabilityStatus::Degraded, "{}", cov.note);
    assert!(cov.note.contains("time limit"), "{}", cov.note);
}

/// A time limit shorter than both sleep values: every sleeping request is cut at the same limit,
/// so the doses cannot be compared. No Firm finding, and the coverage says why.
#[tokio::test]
async fn a_time_limit_shorter_than_both_sleeps_gives_no_finding_and_says_why() {
    let server = hang_server(|_, id| mysql_dose(id)).await;
    let mut script = vec![ms(50); 5]; // baseline
    script.extend([ms(400); 5]); // dose 1: cut
    script.extend([ms(400); 5]); // dose 2: cut
    script.extend([ms(55); 5]);
    let clock = Arc::new(MockClock::from_elapsed(script));
    let report = scan_with_limit(BlindTimeDetector::sqli().with_clock(clock), &server.base, LIMIT).await;
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    let cov = report.family_coverage.iter().find(|r| r.family == "sqli-blind-time").unwrap();
    assert_eq!(cov.status, CapabilityStatus::Degraded, "{}", cov.note);
    assert!(cov.note.contains("time limit"), "{}", cov.note);
}

/// A limit between the two sleep values cuts every sample of the second dose at the same limit:
/// the dose comparison is not valid, also for a server that really is injectable.
#[tokio::test]
async fn a_time_limit_between_the_two_sleeps_cuts_every_second_dose_sample() {
    let server = hang_server(|_, id| id.contains("SLEEP(4)") && !id.contains("'1'='2'")).await;
    let mut script = vec![ms(50); 5];
    script.extend([ms(2000); 5]);
    script.extend([ms(3000); 5]); // cut at the limit
    script.extend([ms(55); 5]);
    let clock = Arc::new(MockClock::from_elapsed(script));
    let report = scan_with_limit(BlindTimeDetector::sqli().with_clock(clock), &server.base, LIMIT).await;
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    let cov = report.family_coverage.iter().find(|r| r.family == "sqli-blind-time").unwrap();
    assert_eq!(cov.status, CapabilityStatus::Degraded, "{}", cov.note);
}

/// A server that hangs now and then, with nothing injectable behind it: no Firm finding. (The
/// cut samples are a minority of each step, so the steps are valid and show no dose-response.)
#[tokio::test]
async fn a_server_that_hangs_at_random_gives_no_finding() {
    let server = hang_server(|i, _| i % 7 == 6).await;
    let cuts: Vec<(usize, u64)> = (0..60).filter(|i| i % 7 == 6).map(|i| (i, 3000)).collect();
    let report = scan_with_limit(BlindTimeDetector::sqli().with_clock(scripted(&cuts, 60, 50)), &server.base, LIMIT).await;
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    assert_ne!(status(&report, "sqli-blind-time"), CapabilityStatus::Supported);
}

/// One request of a dose ends by the client's limit on an injectable server: it is a sample with
/// the time that passed (before, the first one aborted the whole measurement), the median holds,
/// and the finding says that a sample was cut.
#[tokio::test]
async fn one_cut_sample_of_a_dose_is_a_sample_and_the_hit_stays() {
    let server = hang_server(|i, _| i == 6).await; // the second dose-1 request
    let mut script = vec![ms(50); 5];
    script.extend([ms(2000), ms(3000), ms(2000), ms(2000), ms(2000)]);
    script.extend([ms(4000); 5]);
    script.extend([ms(55); 5]);
    let clock = Arc::new(MockClock::from_elapsed(script));
    let report = scan_with_limit(BlindTimeDetector::sqli().with_clock(clock), &server.base, LIMIT).await;
    assert_eq!(report.findings.len(), 1, "{:?}", report.family_coverage);
    assert!(report.findings[0].evidence.contains("cut by the client's time limit"), "{}", report.findings[0].evidence);
    assert_eq!(status(&report, "sqli-blind-time"), CapabilityStatus::Supported);
}

// ── blind-chain-2: requests counted, unknown results, no field left out ──────────────────────────

fn cov(report: &ScanReport) -> &evocrawl::detect::inject::coverage::FamilyCoverage {
    report.family_coverage.iter().find(|r| r.family == "sqli-blind-time").unwrap()
}

/// A server that closes the connection without an answer for the requests `close(id)` selects and
/// answers the others at once: a request error that is no timeout.
async fn closing_server(close: impl Fn(&str) -> bool + Send + Sync + 'static) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let close = Arc::new(close);
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else { break };
            let close = close.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).to_string();
                let target = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                let id = url::Url::parse(&format!("http://x{target}"))
                    .ok()
                    .and_then(|u| u.query_pairs().find(|(k, _)| k == "id").map(|(_, v)| v.into_owned()))
                    .unwrap_or_default();
                if !close(&id) {
                    let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await;
                }
            });
        }
    });
    base
}

/// blind-v1-4: a server that closes every request measured nothing: unknown, never "not observed".
#[tokio::test]
async fn requests_that_all_fail_are_an_unknown_result_with_the_number_of_fields_not_measured() {
    let base = closing_server(|_| true).await;
    let report = scan_with(BlindTimeDetector::sqli().with_clock(scripted(&[], 60, 50)), &base).await;
    assert!(report.findings.is_empty());
    assert_eq!(cov(&report).status, CapabilityStatus::Unassessed, "{}", cov(&report).note);
    assert!(cov(&report).note.contains("1 of 1 field"), "{}", cov(&report).note);
}

/// blind-v1-4: only the requests with a sleep payload fail (a filter in front of the server).
#[tokio::test]
async fn a_filter_that_closes_the_sleep_payloads_is_an_unknown_result() {
    let base = closing_server(|id| id.contains("SLEEP(") || id.contains("WAITFOR") || id.contains("pg_sleep")).await;
    let report = scan_with(BlindTimeDetector::sqli().with_clock(scripted(&[], 60, 50)), &base).await;
    assert!(report.findings.is_empty());
    assert_eq!(cov(&report).status, CapabilityStatus::Unassessed, "{}", cov(&report).note);
}

/// blind-v1-4: 12 pages with one parameter each, the last one injectable. No field is left out for
/// lack of budget by default (the old family budget of 320 requests stopped after 6 fields).
#[tokio::test]
async fn the_twelfth_field_is_measured_and_its_hit_is_found() {
    let server = common::FixtureServer::new().await;
    let mut script = vec![ms(50); 11 * 50]; // eleven plain fields: baseline 5 + 3 engines x 15
    script.extend([ms(50); 5]);
    script.extend([ms(2000); 5]);
    script.extend([ms(4000); 5]);
    script.extend([ms(55); 5]);
    let detector = BlindTimeDetector::sqli().with_clock(Arc::new(MockClock::from_elapsed(script)));
    let report = scan_pages(detector, &server.base_url(), Identity::anonymous().unwrap(), 12, 0).await;
    assert_eq!(report.findings.len(), 1, "{}", cov(&report).note);
    assert!(report.findings[0].endpoint.contains("echo11"), "{}", report.findings[0].endpoint);
}

/// blind-v1-4: an explicit `--injection-budget` above 0 still limits the family, and what was left
/// out is counted and named.
#[tokio::test]
async fn an_explicit_injection_budget_limits_the_family_and_the_fields_left_out_are_counted() {
    let server = common::FixtureServer::new().await;
    let detector = BlindTimeDetector::sqli().with_clock(scripted(&[], 12 * 50, 50));
    let report = scan_pages(detector, &server.base_url(), Identity::anonymous().unwrap(), 12, 120).await;
    assert_eq!(cov(&report).status, CapabilityStatus::Unassessed, "{}", cov(&report).note);
    assert!(cov(&report).note.contains("of 12 field"), "{}", cov(&report).note);
}

/// blind-v1-8: a server that never answers: the step is decided as soon as most of its samples
/// are cut (3 of 5), so 3 requests are sent, not 5, and the result stays `Degraded`.
#[tokio::test]
async fn a_step_ends_as_soon_as_most_of_its_samples_are_cut() {
    let sent = Arc::new(AtomicUsize::new(0));
    let s = sent.clone();
    let server = hang_server(move |_, _| {
        s.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        true
    })
    .await;
    let report = scan_with_limit(BlindTimeDetector::sqli().with_clock(scripted(&[], 60, 400)), &server.base, LIMIT).await;
    assert_eq!(sent.load(std::sync::atomic::Ordering::SeqCst), 3, "requests sent");
    assert_eq!(cov(&report).status, CapabilityStatus::Degraded, "{}", cov(&report).note);
}

/// blind-v1-8: a minority of cut samples (2 of 5) still gives the right median and the hit.
#[tokio::test]
async fn two_cut_samples_of_five_still_give_the_right_median() {
    let server = hang_server(|i, _| i == 5 || i == 6).await; // the first two dose-1 requests
    let mut script = vec![ms(50); 5];
    script.extend([ms(3000), ms(3000), ms(2000), ms(2000), ms(2000)]);
    script.extend([ms(4000); 5]);
    script.extend([ms(55); 5]);
    let report = scan_with_limit(BlindTimeDetector::sqli().with_clock(Arc::new(MockClock::from_elapsed(script))), &server.base, LIMIT).await;
    assert_eq!(report.findings.len(), 1, "{}", cov(&report).note);
    assert!(report.findings[0].evidence.contains("2 sample(s) were cut"), "{}", report.findings[0].evidence);
}

// blind-v1-7: each condition that makes a step "mostly cut" has a test that fails without it. The
// clock is scripted with clean values, so without the condition the scan would fire or end clean.

/// The false control hangs while both doses fit: unknown, no finding.
#[tokio::test]
async fn a_false_control_that_hangs_gives_no_finding_and_says_why() {
    let server = hang_server(|_, id| id.contains("'1'='2'")).await;
    let mut script = vec![ms(50); 5];
    script.extend([ms(2000); 5]);
    script.extend([ms(4000); 5]);
    script.extend([ms(55); 5]);
    let report = scan_with_limit(BlindTimeDetector::sqli().with_clock(Arc::new(MockClock::from_elapsed(script))), &server.base, LIMIT).await;
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    assert_eq!(cov(&report).status, CapabilityStatus::Degraded, "{}", cov(&report).note);
    assert!(cov(&report).note.contains("time limit"), "{}", cov(&report).note);
}

/// The first dose hangs, the second answers at once: unknown, no finding.
#[tokio::test]
async fn a_first_dose_that_hangs_while_the_second_answers_gives_no_finding() {
    let server = hang_server(|_, id| id.contains("SLEEP(2)") && !id.contains("'1'='2'")).await;
    let mut script = vec![ms(50); 5];
    script.extend([ms(2000); 5]);
    script.extend([ms(4000); 5]);
    script.extend([ms(55); 5]);
    let report = scan_with_limit(BlindTimeDetector::sqli().with_clock(Arc::new(MockClock::from_elapsed(script))), &server.base, LIMIT).await;
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    assert_eq!(cov(&report).status, CapabilityStatus::Degraded, "{}", cov(&report).note);
}

/// Only the baseline hangs: the coverage names the time limit.
#[tokio::test]
async fn a_baseline_that_hangs_is_named_as_the_time_limit() {
    let server = hang_server(|_, id| !id.contains('\'')).await;
    let mut script = vec![ms(50); 5];
    script.extend([ms(2000); 5]);
    script.extend([ms(4000); 5]);
    script.extend([ms(55); 5]);
    let report = scan_with_limit(BlindTimeDetector::sqli().with_clock(Arc::new(MockClock::from_elapsed(script))), &server.base, LIMIT).await;
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    assert_eq!(cov(&report).status, CapabilityStatus::Degraded, "{}", cov(&report).note);
    assert!(cov(&report).note.contains("time limit"), "{}", cov(&report).note);
}

// ── blind-v1-2: an answer whose body ends by the time limit ────────────────────────────────────────

/// A server that answers every request with a header and the start of a body of 100 bytes, then
/// (`hold`) keeps the connection open so the client's time limit ends the transfer, or (`!hold`)
/// closes it: a body that breaks off. `only(id)` selects the requests treated this way; the others
/// are answered completely.
async fn cut_body_server(hold: bool, only: impl Fn(&str) -> bool + Send + Sync + 'static) -> HangServer {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let held: Arc<parking_lot::Mutex<Vec<tokio::net::TcpStream>>> = Arc::default();
    let (only, held2) = (Arc::new(only), held.clone());
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else { break };
            let (only, held) = (only.clone(), held2.clone());
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).to_string();
                let target = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                let id = url::Url::parse(&format!("http://x{target}"))
                    .ok()
                    .and_then(|u| u.query_pairs().find(|(k, _)| k == "id").map(|(_, v)| v.into_owned()))
                    .unwrap_or_default();
                if only(&id) {
                    let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\npartial").await;
                    if hold {
                        held.lock().push(stream);
                    }
                } else {
                    let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await;
                }
            });
        }
    });
    HangServer { base, _held: held }
}

fn sleep_payload(id: &str) -> bool {
    id.contains("SLEEP(") && !id.contains("'1'='2'")
}

/// The header comes at once and the body never ends for every sleep payload (the query runs after
/// the header): both doses are cut by the time limit. Unknown (`Degraded`, "time limit"), never
/// "no delay observed".
#[tokio::test]
async fn a_body_that_the_time_limit_ends_counts_as_cut() {
    let server = cut_body_server(true, sleep_payload).await;
    let mut script = vec![ms(50); 5];
    script.extend([ms(400); 10]);
    script.extend([ms(55); 5]);
    let report = scan_with_limit(BlindTimeDetector::sqli().with_clock(Arc::new(MockClock::from_elapsed(script))), &server.base, LIMIT).await;
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    assert_eq!(cov(&report).status, CapabilityStatus::Degraded, "{}", cov(&report).note);
    assert!(cov(&report).note.contains("time limit"), "{}", cov(&report).note);
}

/// A body that breaks off is a failed request: nothing was measured, unknown.
#[tokio::test]
async fn a_body_that_breaks_off_is_a_failed_request_not_a_clean_result() {
    let server = cut_body_server(false, sleep_payload).await;
    let report = scan_with_limit(BlindTimeDetector::sqli().with_clock(scripted(&[], 60, 50)), &server.base, LIMIT).await;
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    assert_eq!(cov(&report).status, CapabilityStatus::Unassessed, "{}", cov(&report).note);
}
