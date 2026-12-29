//! Regression tests for Phase-9 security findings.
//!
//! **F09-01 — SEC-EXHAUSTION** (High): crawl.rs must not allocate unbounded memory when a hostile
//! server returns an oversized response body. Two guards are exercised:
//!   1. Content-Length guard: bail before reading when the declared length > MAX_BODY_BYTES.
//!   2. Actual-bytes guard: bail after reading when the actual body > MAX_BODY_BYTES.
//!   3. Negative: a normal-sized body must still be parsed and produce surface.
//!
//! All tests use in-process raw-tokio HTTP/1.1 fixtures — no external network.

mod common;

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use evocrawl::auth::Auth;
use evocrawl::crawl::{CrawlOptions, crawl};
use evocrawl::destructive::default_blocklist;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Minimal valid HTML page with one link so the crawler sees navigable surface.
const SMALL_HTML: &[u8] = b"<html><body><a href='/other'>link</a></body></html>";

/// Build a test CrawlOptions with no auth and minimal scope.
fn test_opts(port: u16) -> CrawlOptions {
    CrawlOptions {
        concurrency: 1,
        max_depth: 1,
        max_pages: 5,
        crawl_timeout: None,
        request_timeout: Duration::from_secs(5),
        max_redirects: 2,
        scope_hosts: Vec::new(),
        includes: Vec::new(),
        excludes: Vec::new(),
        rate_per_sec: 0,
        respect_robots: false,
        destructive_filter: true,
        destructive_blocklist: default_blocklist(),
        user_agent: format!("evocrawl-sec-test/0.1@{port}"),
        auth: Auth::None,
        cookies_txt: None,
        cookies_json: None,
        headers_file: None,
        relogin_max_attempts: 0,
        relogin_backoff: Duration::from_millis(0),
        relogin_markers: Vec::new(),
        ladder: evocrawl::ladder::LadderConfig::default(),
        evo: None,
        deployment_id: None,
    }
}

/// Spawn a loop TCP server: for every connection, drain the request then send `response_bytes`.
/// Returns the bound port.
async fn spawn_server(response_bytes: Vec<u8>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let resp = response_bytes.clone();
            tokio::spawn(async move {
                // Drain the incoming request (enough to avoid ECONNRESET).
                let mut buf = [0u8; 4096];
                let _ =
                    tokio::time::timeout(Duration::from_millis(200), stream.read(&mut buf)).await;
                let _ = stream.write_all(&resp).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    port
}

// ---------------------------------------------------------------------------
// F09-01 Test 1: Content-Length guard — bail before reading the body
// ---------------------------------------------------------------------------

/// A hostile server declaring Content-Length > 10 MiB must NOT cause unbounded allocation.
/// The content-length guard at crawl.rs fires before bytes() is called, so the body is never
/// buffered. The crawl completes without OOM or error; the page is recorded with no surface.
#[tokio::test]
async fn f09_01_content_length_guard_rejects_oversized_declaration() {
    // Declare 20 MiB but send only a small placeholder — guard fires before resp.bytes().
    let declared_size: usize = 20 * 1024 * 1024;
    let response = format!(
        "HTTP/1.1 200 OK\r\n\
         Content-Type: text/html\r\n\
         Content-Length: {declared_size}\r\n\
         Connection: close\r\n\
         \r\n\
         <!-- placeholder -->"
    );

    let port = spawn_server(response.into_bytes()).await;
    let seed = format!("http://127.0.0.1:{port}/");

    // Must complete without panic.
    let report = crawl(&seed, test_opts(port)).await.expect("crawl failed");

    // The seed page must NOT appear in errors — oversized body is a graceful skip.
    assert!(
        !report.errors.iter().any(|e| e.0 == seed),
        "oversized Content-Length should be a graceful skip, not an error; got errors: {:?}",
        report.errors
    );
}

// ---------------------------------------------------------------------------
// F09-01 Test 2: Actual-bytes guard — bail after the body exceeds the limit
// ---------------------------------------------------------------------------

/// A hostile server that omits Content-Length and streams >10 MiB must be capped.
/// The actual-bytes guard fires after resp.bytes() returns; the crawler drops the body
/// and returns a Fetched result with no surface, without crashing.
#[tokio::test]
async fn f09_01_actual_bytes_guard_rejects_oversized_body() {
    // 11 MiB body, Transfer-Encoding: chunked (no Content-Length declared).
    let big_body = vec![b'A'; 11 * 1024 * 1024];

    let mut response = "HTTP/1.1 200 OK\r\n\
         Content-Type: text/html\r\n\
         Transfer-Encoding: chunked\r\n\
         Connection: close\r\n\
         \r\n".to_string()
    .into_bytes();
    // One large chunk in hex length format.
    let chunk_header = format!("{:x}\r\n", big_body.len());
    response.extend_from_slice(chunk_header.as_bytes());
    response.extend_from_slice(&big_body);
    response.extend_from_slice(b"\r\n0\r\n\r\n"); // end-of-chunks

    let port = spawn_server(response).await;
    let seed = format!("http://127.0.0.1:{port}/");

    let report = crawl(&seed, test_opts(port)).await.expect("crawl failed");

    // No crash; the page is a graceful skip (no error entry).
    assert!(
        !report.errors.iter().any(|e| e.0 == seed),
        "oversized body (chunked) should be gracefully skipped, not an error; got: {:?}",
        report.errors
    );
}

// ---------------------------------------------------------------------------
// F09-01 Test 3: Negative control — normal body still parsed correctly
// ---------------------------------------------------------------------------

/// A small HTML body (<< 10 MiB) MUST still produce navigable surface. The guards must not
/// incorrectly reject in-range bodies.
#[tokio::test]
async fn f09_01_normal_body_still_parsed() {
    let response = format!(
        "HTTP/1.1 200 OK\r\n\
         Content-Type: text/html\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n",
        SMALL_HTML.len()
    );
    let mut full = response.into_bytes();
    full.extend_from_slice(SMALL_HTML);

    let port = spawn_server(full).await;
    let seed = format!("http://127.0.0.1:{port}/");

    let report = crawl(&seed, test_opts(port)).await.expect("crawl failed");

    // Small page must not appear in errors, and must have been fetched.
    assert!(
        !report.errors.iter().any(|e| e.0 == seed),
        "small page should not be an error; got: {:?}",
        report.errors
    );
    // The seed itself must be in the fetched list.
    assert!(
        report
            .fetched
            .iter()
            .any(|p| p.url == seed || p.url.starts_with(&format!("http://127.0.0.1:{port}"))),
        "seed page should appear in fetched list; fetched: {:?}",
        report.fetched.iter().map(|p| &p.url).collect::<Vec<_>>()
    );
}
// ---------------------------------------------------------------------------
// REVIEW-03: send-monopoly enforcement (fireable static check)
//
// This test is the provably-fireable companion to .smtc/analyzers/send-monopoly.yaml.
// The SMTC spec captures the architectural intent; this test enforces it at build time.
// ENGINE-02 requires: no file under src/detect/ (except src/detect/harness.rs) may
// import reqwest or call send/execute directly.
//
// Phase 9 baseline: src/detect/ does not exist → PASS (vacuously).
// Phase 10+: detect/ is created; this test must still PASS (harness is the only path).
// Negative control: `echo 'use reqwest;' > src/detect/bad.rs` → test FAILS.
// ---------------------------------------------------------------------------

/// Scan one `src/detect/**` source file, returning `(real_violations, control_violations)`.
///
/// `is_harness` marks `src/detect/harness.rs` — the SANCTIONED sender, whose ordinary `reqwest`/
/// `.send(`/`.execute(` usage is the send-monopoly's single chokepoint and is therefore ignored.
/// The `#[cfg(feature = "test-bypass")]` `_bypass_direct_send` NEGATIVE CONTROL (which lives in
/// harness.rs) is still extracted so the scan can FIRE under `--features test-bypass`. Every other
/// detect file (idor.rs, xss.rs, sarif.rs, mod.rs, relation.rs, …) may NOT reach `reqwest` at all.
fn scan_detect_file(path: &std::path::Path, is_harness: bool) -> (Vec<String>, Vec<String>) {
    let source = std::fs::read_to_string(path).expect("read detect file");
    let mut real = Vec::new();
    let mut control = Vec::new();
    let mut pending = false; // saw the test-bypass cfg attr; the next fn is the control
    let mut in_control = false;
    let mut depth: i32 = 0;
    let mut opened = false;

    for (lineno, line) in source.lines().enumerate() {
        let t = line.trim();
        if t.starts_with("//") || t.starts_with("*") || t.starts_with("/*") {
            continue; // skip comments (doc comments mention reqwest in prose)
        }
        if t == "#[cfg(feature = \"test-bypass\")]" {
            pending = true;
            continue;
        }
        if pending && t.contains("fn ") {
            in_control = true;
            pending = false;
            depth = 0;
            opened = false;
        }
        let has_token = t.contains("reqwest") || t.contains(".send(") || t.contains(".execute(");
        if in_control {
            if has_token {
                control.push(format!("{}:{}: `{t}`", path.display(), lineno + 1));
            }
            let opens = t.matches('{').count() as i32;
            let closes = t.matches('}').count() as i32;
            depth += opens - closes;
            if opens > 0 {
                opened = true;
            }
            if opened && depth <= 0 {
                in_control = false;
            }
        } else if has_token && !is_harness {
            // The sanctioned sender (harness.rs) may reach reqwest freely; every other detect file
            // must not — that is the send-monopoly.
            real.push(format!("{}:{}: `{t}`", path.display(), lineno + 1));
        }
    }
    (real, control)
}

/// REVIEW-03 / ENGINE-02 / SEC-06 send-monopoly (HARDENED P31): no file anywhere under
/// `src/detect/**` reaches `reqwest` directly or calls `.send(`/`.execute(` except the sanctioned
/// sender `harness.rs`. This covers the P30 widened relational-authz matrix (all of `idor.rs`'s
/// cross-tenant / BFLA / lifecycle reads funnel through `Harness::replay_as_metered`).
///
/// **Genuinely fireable:** `--features test-bypass` compiles in harness.rs's `_bypass_direct_send`
/// NEGATIVE CONTROL, which this scan then counts as a violation (FAIL) — proving the check catches a
/// direct-send bypass inside detect::. Any real direct-reqwest line outside the control fails on
/// every build.
#[test]
fn review03_send_monopoly_no_direct_reqwest_in_detect() {
    let detect_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/detect");

    // If detect/ doesn't exist yet (Phase 9 state), the invariant holds vacuously.
    if !detect_dir.exists() {
        return;
    }
    let harness = detect_dir.join("harness.rs");

    let mut files: Vec<std::path::PathBuf> = Vec::new();
    collect_rs_files(&detect_dir, &mut files);

    // PATH-AWARE coverage assertion (P65, [RT:send-monopoly-coverage-tripwire]): match RELATIVE paths
    // (`src/detect/bizlogic/mod.rs`), NOT basenames. The previous basename match (`p.file_name()`)
    // could not extend to the bizlogic grandchild tree — `"bizlogic/mod.rs"` would match ANY `mod.rs`
    // and `"bizlogic"` matches no file. `p.strip_prefix(detect_dir)` matches each file uniquely.
    let scanned: std::collections::BTreeSet<String> = files
        .iter()
        .filter_map(|p| {
            p.strip_prefix(&detect_dir)
                .ok()
                .and_then(|r| r.to_str())
                .map(|s| s.replace(std::path::MAIN_SEPARATOR, "/"))
        })
        .collect();
    // Required load-bearing files by RELATIVE path: the widened-matrix + sanctioned sender (top
    // level) AND the v11 bizlogic module tree (so the scan is proven to cover the grandchild dir).
    for required in [
        "idor.rs",
        "harness.rs",
        "xss.rs",
        "sarif.rs",
        "bizlogic/mod.rs",
        "bizlogic/budget.rs",
        "bizlogic/coverage.rs",
        "bizlogic/reserved.rs",
        // v12.0 P70 ([RT:sec-regression-tripwire-not-extended]): extend the PATH-AWARE tripwire to
        // the multistep grandchild tree so silent deletion of a multistep file would fail the test.
        "multistep/mod.rs",
        "multistep/budget.rs",
        "multistep/coverage.rs",
        "multistep/reserved.rs",
        // v12.0 P71: the real workflow-bypass oracle + the flow parser are new grandchild files.
        "multistep/flows.rs",
        "multistep/workflow.rs",
        // v12.0 P72: the real source-to-sink chain oracle (5 sink classes).
        "multistep/chain.rs",
        // v14.0 P80 (SEC-16 spine): the race substrate grandchild tree — silent deletion of any
        // race file would fail this path-aware tripwire.
        "race/mod.rs",
        "race/budget.rs",
        "race/candidate.rs",
        "race/contract.rs",
        "race/duplicate_resource.rs",
        "race/coverage.rs",
        "race/knobs.rs",
        "race/limit_overrun.rs",
        "race/redact.rs",
        "race/reserved.rs",
        // v16.0 P92 (SEC-18 spine): the h2desync substrate grandchild tree — silent deletion of any
        // h2desync file would fail this path-aware tripwire.
        "h2desync/mod.rs",
        "h2desync/coverage.rs",
        "h2desync/reserved.rs",
        "h2desync/hidden.rs",
        "h2desync/downgrade.rs",
    ] {
        assert!(
            scanned.contains(required),
            "send-monopoly scan must cover src/detect/{required} (found: {scanned:?})"
        );
    }

    // Per-module control existence (P65, [RT:send-monopoly-coverage-tripwire]): the bizlogic
    // grandchild `_bizlogic_bypass_direct_send` control MUST be present in the scanned bizlogic tree —
    // not just the GLOBAL `_bypass_direct_send` (which other detect files already satisfy). Without
    // this per-module check, silently deleting the bizlogic control would leave the global control
    // assertion passing. Reads SOURCE text (the cfg-gated control is always present on disk).
    let bizlogic_control_present = files.iter().any(|p| {
        let under_bizlogic = p
            .strip_prefix(&detect_dir)
            .map(|r| r.starts_with("bizlogic"))
            .unwrap_or(false);
        under_bizlogic
            && std::fs::read_to_string(p)
                .map(|src| src.contains("_bizlogic_bypass_direct_send"))
                .unwrap_or(false)
    });
    assert!(
        bizlogic_control_present,
        "send-monopoly per-module control missing: `_bizlogic_bypass_direct_send` not found in any \
         scanned src/detect/bizlogic/** file"
    );

    // v12.0 P73 (SEC-14, [RT:sec-regression-tripwire-not-extended]): the multistep grandchild
    // `_multistep_bypass_direct_send` control MUST be present in the scanned multistep tree. The
    // global `_bypass_direct_send` and the bizlogic control above do not cover silent deletion of
    // the multistep control. Reads SOURCE text (the cfg-gated control is always present on disk).
    let multistep_control_present = files.iter().any(|p| {
        let under_multistep = p
            .strip_prefix(&detect_dir)
            .map(|r| r.starts_with("multistep"))
            .unwrap_or(false);
        under_multistep
            && std::fs::read_to_string(p)
                .map(|src| src.contains("_multistep_bypass_direct_send"))
                .unwrap_or(false)
    });
    assert!(
        multistep_control_present,
        "send-monopoly per-module control missing: `_multistep_bypass_direct_send` not found in any \
         scanned src/detect/multistep/** file"
    );

    // v14.0 P80 (SEC-16 spine): the race grandchild `_race_bypass_direct_send` control MUST be
    // present in the scanned race tree (the global + bizlogic + multistep controls do not cover
    // silent deletion of the race control). Reads SOURCE text (the cfg-gated control is on disk).
    let race_control_present = files.iter().any(|p| {
        let under_race = p
            .strip_prefix(&detect_dir)
            .map(|r| r.starts_with("race"))
            .unwrap_or(false);
        under_race
            && std::fs::read_to_string(p)
                .map(|src| src.contains("_race_bypass_direct_send"))
                .unwrap_or(false)
    });
    assert!(
        race_control_present,
        "send-monopoly per-module control missing: `_race_bypass_direct_send` not found in any \
         scanned src/detect/race/** file"
    );

    // v16.0 P92 (SEC-18 spine): the h2desync grandchild `_h2desync_bypass_direct_send` control MUST
    // be present in the scanned h2desync tree (the global + bizlogic + multistep + race controls do
    // not cover silent deletion of the h2desync control). Reads SOURCE text (the cfg-gated control is
    // on disk regardless of feature flags).
    let h2desync_control_present = files.iter().any(|p| {
        let under_h2desync = p
            .strip_prefix(&detect_dir)
            .map(|r| r.starts_with("h2desync"))
            .unwrap_or(false);
        under_h2desync
            && std::fs::read_to_string(p)
                .map(|src| src.contains("_h2desync_bypass_direct_send"))
                .unwrap_or(false)
    });
    assert!(
        h2desync_control_present,
        "send-monopoly per-module control missing: `_h2desync_bypass_direct_send` not found in any \
         scanned src/detect/h2desync/** file"
    );

    let mut real: Vec<String> = Vec::new();
    let mut control: Vec<String> = Vec::new();
    for path in &files {
        let (r, c) = scan_detect_file(path, *path == harness);
        real.extend(r);
        control.extend(c);
    }

    // SEC-22: the credential scanner analyzes bytes it was handed and sends nothing, so no file under
    // `src/secretscan/**` may reach an HTTP client. It has no sanctioned sender.
    let secretscan_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/secretscan");
    let mut secretscan_files: Vec<std::path::PathBuf> = Vec::new();
    collect_rs_files(&secretscan_dir, &mut secretscan_files);
    for required in ["mod.rs", "json.rs", "providers.rs", "entropy.rs"] {
        assert!(
            secretscan_files.contains(&secretscan_dir.join(required)),
            "send-monopoly scan must cover src/secretscan/{required} (found: {secretscan_files:?})"
        );
    }
    let mut secretscan_control: Vec<String> = Vec::new();
    for path in &secretscan_files {
        let (r, c) = scan_detect_file(path, false);
        real.extend(r);
        secretscan_control.extend(c);
    }
    // the scan is not vacuous: it sees the send of `_secretscan_bypass_direct_send`
    assert!(
        !secretscan_control.is_empty(),
        "send-monopoly negative control missing: `_secretscan_bypass_direct_send` not found under \
         src/secretscan/**"
    );
    control.extend(secretscan_control);

    // Sanity: the negative-control function must exist so this test can fire.
    assert!(
        !control.is_empty(),
        "expected the `_bypass_direct_send` control in src/detect/harness.rs"
    );

    // Real violations always fail; the control counts ONLY under `--features test-bypass`, making
    // the check genuinely fireable on a deliberate bypass.
    let mut violations = real;
    if cfg!(feature = "test-bypass") {
        violations.extend(control);
    }
    assert!(
        violations.is_empty(),
        "send-monopoly violated — detect:: code outside harness.rs reaches reqwest:\n{}",
        violations.join("\n")
    );
}

// ---------------------------------------------------------------------------
// SEC-16 (a) / red-team MA-1: the race_burst-BODY-SCOPED send-monopoly assertion.
//
// The recursive `src/detect/**` scan above EXEMPTS harness.rs (`is_harness`), so it is BLIND to a
// second egress introduced INSIDE `Harness::race_burst`. This assertion closes that gap: extract the
// `race_burst` fn body and assert it reaches no HTTP client directly — no `reqwest::Client` /
// `TcpStream` / `.connect(` / `.send(` / `.execute(` on any non-control line; the burst delegates
// K times to the private `inject_as_gated` and nothing else.
//
// Genuinely fireable: race_burst carries an in-body `#[cfg(feature = "test-bypass")]`
// `reqwest::Client::new()` NEGATIVE CONTROL, which this scan counts ONLY under
// `--features test-bypass` — proving the body-scan catches a direct-send bypass in the method.
// ---------------------------------------------------------------------------

/// SEC-16 (a): the `race_burst` fn body reaches no HTTP client directly (harness.rs-exempt method).
#[test]
fn race_burst_body_no_direct_egress() {
    let harness = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/detect/harness.rs");
    let src = std::fs::read_to_string(&harness).expect("read harness.rs");
    let lines: Vec<&str> = src.lines().collect();

    let start = lines
        .iter()
        .position(|l| l.contains("async fn race_burst"))
        .expect("race_burst must be present in harness.rs");
    // Brace-balance from the signature line to the end of the fn body.
    let mut depth: i32 = 0;
    let mut saw_brace = false;
    let mut end = start;
    for (i, l) in lines.iter().enumerate().skip(start) {
        depth += l.matches('{').count() as i32 - l.matches('}').count() as i32;
        if l.contains('{') {
            saw_brace = true;
        }
        if saw_brace && depth <= 0 {
            end = i;
            break;
        }
    }
    assert!(end > start, "could not delimit the race_burst body");

    let banned = |t: &str| {
        t.contains("reqwest::Client")
            || t.contains("TcpStream")
            || t.contains(".connect(")
            || t.contains(".send(")
            || t.contains(".execute(")
    };
    let mut real: Vec<String> = Vec::new();
    let mut control: Vec<String> = Vec::new();
    let mut pending_control = false;
    for l in &lines[start..=end] {
        let t = l.trim();
        if t.starts_with("//") {
            continue;
        }
        if t == "#[cfg(feature = \"test-bypass\")]" {
            pending_control = true;
            continue;
        }
        let is_control = pending_control;
        pending_control = false;
        // Delegating to the sanctioned private gate chain is the ONLY sanctioned egress path.
        if t.contains("inject_as_gated") {
            continue;
        }
        if banned(t) {
            if is_control {
                control.push(t.to_string());
            } else {
                real.push(t.to_string());
            }
        }
    }

    // Sanity: the in-body control must exist so this body-scan can fire.
    assert!(
        !control.is_empty(),
        "expected the `#[cfg(feature = \"test-bypass\")]` reqwest::Client control inside race_burst"
    );

    let mut violations = real;
    if cfg!(feature = "test-bypass") {
        violations.extend(control);
    }
    assert!(
        violations.is_empty(),
        "race_burst body reaches an HTTP client directly (must delegate to inject_as_gated):\n{}",
        violations.join("\n")
    );
}

// ---------------------------------------------------------------------------
// SEC-18 (b) / P94: the rapid_reset_burst-BODY-SCOPED no-new-egress assertion.
//
// The recursive `src/detect/**` scan (`review03_…`) EXEMPTS harness.rs (`is_harness`), so it is
// BLIND to a second egress introduced INSIDE the H2DESYNC-03 burst twin `Harness::rapid_reset_burst`.
// This assertion closes that gap: extract the `rapid_reset_burst` fn body and assert it reaches no
// HTTP client directly — no `reqwest::Client` / `TcpStream` / `.connect(` / `.send(` / `.execute(` on
// any non-control line; the burst delegates K times to the private `inject_as_gated` and nothing else
// (the open+immediate-cancel storm is a future-drop of the same gated send — NO raw codec).
//
// Genuinely fireable: rapid_reset_burst carries an in-body `#[cfg(feature = "test-bypass")]`
// `reqwest::Client::new()` NEGATIVE CONTROL, which this scan counts ONLY under `--features
// test-bypass`. Mirrors `race_burst_body_no_direct_egress`.
// ---------------------------------------------------------------------------

/// SEC-18 (b): the `rapid_reset_burst` fn body reaches no HTTP client directly (harness.rs-exempt
/// method) — it delegates to the sanctioned private `inject_as_gated` chain only.
#[test]
fn rapid_reset_burst_body_no_direct_egress() {
    let harness = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/detect/harness.rs");
    let src = std::fs::read_to_string(&harness).expect("read harness.rs");
    let lines: Vec<&str> = src.lines().collect();

    let start = lines
        .iter()
        .position(|l| l.contains("async fn rapid_reset_burst"))
        .expect("rapid_reset_burst must be present in harness.rs");
    // Brace-balance from the signature line to the end of the fn body.
    let mut depth: i32 = 0;
    let mut saw_brace = false;
    let mut end = start;
    for (i, l) in lines.iter().enumerate().skip(start) {
        depth += l.matches('{').count() as i32 - l.matches('}').count() as i32;
        if l.contains('{') {
            saw_brace = true;
        }
        if saw_brace && depth <= 0 {
            end = i;
            break;
        }
    }
    assert!(end > start, "could not delimit the rapid_reset_burst body");

    let banned = |t: &str| {
        t.contains("reqwest::Client")
            || t.contains("TcpStream")
            || t.contains(".connect(")
            || t.contains(".send(")
            || t.contains(".execute(")
    };
    let mut real: Vec<String> = Vec::new();
    let mut control: Vec<String> = Vec::new();
    let mut pending_control = false;
    for l in &lines[start..=end] {
        let t = l.trim();
        if t.starts_with("//") {
            continue;
        }
        if t == "#[cfg(feature = \"test-bypass\")]" {
            pending_control = true;
            continue;
        }
        let is_control = pending_control;
        pending_control = false;
        if t.contains("inject_as_gated") {
            continue;
        }
        if banned(t) {
            if is_control {
                control.push(t.to_string());
            } else {
                real.push(t.to_string());
            }
        }
    }

    assert!(
        !control.is_empty(),
        "expected the `#[cfg(feature = \"test-bypass\")]` reqwest::Client control inside rapid_reset_burst"
    );

    let mut violations = real;
    if cfg!(feature = "test-bypass") {
        violations.extend(control);
    }
    assert!(
        violations.is_empty(),
        "rapid_reset_burst body reaches an HTTP client directly (must delegate to inject_as_gated):\n{}",
        violations.join("\n")
    );
}

// ---------------------------------------------------------------------------
// SEC-17 (b) / P87: the inject_proto_metered-BODY-SCOPED no-new-egress assertion.
//
// The recursive `src/detect/**` scan (`review03_…`) EXEMPTS harness.rs (`is_harness`), so it is
// BLIND to a second egress introduced INSIDE the NEW SOAP metered door `Harness::inject_proto_metered`
// (FORK 3). This assertion closes that gap: extract the `inject_proto_metered` fn body and assert it
// reaches no HTTP client directly — no `reqwest::Client` / `TcpStream` / `.connect(` / `.send(` /
// `.execute(` on any non-control line; the door delegates to the private `inject_as_gated` and nothing
// else (routing the reserved partition through the SAME gated chain — no new send-class).
//
// Genuinely fireable: inject_proto_metered carries an in-body `#[cfg(feature = "test-bypass")]`
// `reqwest::Client::new()` NEGATIVE CONTROL, which this scan counts ONLY under `--features test-bypass`
// — proving the body-scan catches a direct-send bypass in the method. Mirrors
// `race_burst_body_no_direct_egress`.
// ---------------------------------------------------------------------------

/// SEC-17 (b): the `inject_proto_metered` fn body reaches no HTTP client directly (harness.rs-exempt
/// method) — it delegates to the sanctioned private `inject_as_gated` chain only.
#[cfg(feature = "discover")]
#[test]
fn inject_proto_metered_body_no_direct_egress() {
    let harness = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/detect/harness.rs");
    let src = std::fs::read_to_string(&harness).expect("read harness.rs");
    let lines: Vec<&str> = src.lines().collect();

    let start = lines
        .iter()
        .position(|l| l.contains("async fn inject_proto_metered"))
        .expect("inject_proto_metered must be present in harness.rs");
    // Brace-balance from the signature line to the end of the fn body.
    let mut depth: i32 = 0;
    let mut saw_brace = false;
    let mut end = start;
    for (i, l) in lines.iter().enumerate().skip(start) {
        depth += l.matches('{').count() as i32 - l.matches('}').count() as i32;
        if l.contains('{') {
            saw_brace = true;
        }
        if saw_brace && depth <= 0 {
            end = i;
            break;
        }
    }
    assert!(end > start, "could not delimit the inject_proto_metered body");

    let banned = |t: &str| {
        t.contains("reqwest::Client")
            || t.contains("TcpStream")
            || t.contains(".connect(")
            || t.contains(".send(")
            || t.contains(".execute(")
    };
    let mut real: Vec<String> = Vec::new();
    let mut control: Vec<String> = Vec::new();
    let mut pending_control = false;
    for l in &lines[start..=end] {
        let t = l.trim();
        if t.starts_with("//") {
            continue;
        }
        if t == "#[cfg(feature = \"test-bypass\")]" {
            pending_control = true;
            continue;
        }
        let is_control = pending_control;
        pending_control = false;
        // Delegating to the sanctioned private gate chain is the ONLY sanctioned egress path.
        if t.contains("inject_as_gated") {
            continue;
        }
        if banned(t) {
            if is_control {
                control.push(t.to_string());
            } else {
                real.push(t.to_string());
            }
        }
    }

    // Sanity: the in-body control must exist so this body-scan can fire.
    assert!(
        !control.is_empty(),
        "expected the `#[cfg(feature = \"test-bypass\")]` reqwest::Client control inside inject_proto_metered"
    );

    let mut violations = real;
    if cfg!(feature = "test-bypass") {
        violations.extend(control);
    }
    assert!(
        violations.is_empty(),
        "inject_proto_metered body reaches an HTTP client directly (must delegate to inject_as_gated):\n{}",
        violations.join("\n")
    );
}

// ---------------------------------------------------------------------------
// SEC-17 (b) / P88: the ws_send_metered-BODY-SCOPED no-new-egress assertion.
//
// The recursive `src/detect/**` scan (`review03_…`) EXEMPTS harness.rs (`is_harness`), so it is
// BLIND to a second egress introduced INSIDE the NEW AsyncAPI ws-publish metered door
// `Harness::ws_send_metered` (FORK 3). This assertion closes that gap: extract the ws_send_metered
// fn body and assert it reaches no HTTP client directly — no `reqwest::Client` / `TcpStream` /
// `.connect(` / `.send(` / `.execute(` on any non-control line; the door delegates to the private
// `ws_send_gated` (the ONE hand-rolled WS gate chain, threading the reserved partition into gate 4)
// and nothing else — NO new send-class.
//
// Genuinely fireable: ws_send_metered carries an in-body `#[cfg(feature = "test-bypass")]`
// `reqwest::Client::new()` NEGATIVE CONTROL, which this scan counts ONLY under `--features test-bypass`
// — proving the body-scan catches a direct-send bypass in the method. Mirrors
// `inject_proto_metered_body_no_direct_egress`.
// ---------------------------------------------------------------------------

/// SEC-17 (b): the `ws_send_metered` fn body reaches no HTTP client directly (harness.rs-exempt
/// method) — it delegates to the sanctioned private `ws_send_gated` chain only.
#[cfg(feature = "discover")]
#[test]
fn ws_send_metered_body_no_direct_egress() {
    let harness = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/detect/harness.rs");
    let src = std::fs::read_to_string(&harness).expect("read harness.rs");
    let lines: Vec<&str> = src.lines().collect();

    let start = lines
        .iter()
        .position(|l| l.contains("async fn ws_send_metered"))
        .expect("ws_send_metered must be present in harness.rs");
    // Brace-balance from the signature line to the end of the fn body.
    let mut depth: i32 = 0;
    let mut saw_brace = false;
    let mut end = start;
    for (i, l) in lines.iter().enumerate().skip(start) {
        depth += l.matches('{').count() as i32 - l.matches('}').count() as i32;
        if l.contains('{') {
            saw_brace = true;
        }
        if saw_brace && depth <= 0 {
            end = i;
            break;
        }
    }
    assert!(end > start, "could not delimit the ws_send_metered body");

    let banned = |t: &str| {
        t.contains("reqwest::Client")
            || t.contains("TcpStream")
            || t.contains(".connect(")
            || t.contains(".send(")
            || t.contains(".execute(")
    };
    let mut real: Vec<String> = Vec::new();
    let mut control: Vec<String> = Vec::new();
    let mut pending_control = false;
    for l in &lines[start..=end] {
        let t = l.trim();
        if t.starts_with("//") {
            continue;
        }
        if t == "#[cfg(feature = \"test-bypass\")]" {
            pending_control = true;
            continue;
        }
        let is_control = pending_control;
        pending_control = false;
        // Delegating to the sanctioned private WS gate chain is the ONLY sanctioned egress path.
        if t.contains("ws_send_gated") {
            continue;
        }
        if banned(t) {
            if is_control {
                control.push(t.to_string());
            } else {
                real.push(t.to_string());
            }
        }
    }

    // Sanity: the in-body control must exist so this body-scan can fire.
    assert!(
        !control.is_empty(),
        "expected the `#[cfg(feature = \"test-bypass\")]` reqwest::Client control inside ws_send_metered"
    );

    let mut violations = real;
    if cfg!(feature = "test-bypass") {
        violations.extend(control);
    }
    assert!(
        violations.is_empty(),
        "ws_send_metered body reaches an HTTP client directly (must delegate to ws_send_gated):\n{}",
        violations.join("\n")
    );
}

// ---------------------------------------------------------------------------
// EVO-09: evo send-monopoly enforcement (fireable static check, Phase 15)
//
// Companion to the .smtc/analyzers/send-monopoly.yaml spec (extended to evo:: in P15).
// ENGINE-02/EVO-09: no file under src/evo/ may import reqwest or call send/execute directly,
// EXCEPT the `#[cfg(feature = "test-bypass")]` `_evo_bypass_direct_send` control in execute.rs.
//
// The scan is feature-aware so it is genuinely FIREABLE: on a normal build the cfg-gated control
// is dead code and excluded (PASS); with `--features test-bypass` the control is compiled in and
// counts as a violation (FAIL) — proving the monopoly check catches an evo bypass. Any real
// direct-reqwest line outside the control fails on every build.
// ---------------------------------------------------------------------------

/// Scan one evo source file, returning `(real_violations, control_violations)` where the control
/// is the `#[cfg(feature = "test-bypass")]`-guarded function.
///
/// **Token set (v13.0 P74 update):** bans `reqwest` ONLY (not `.send(`/`.execute(`). This matches
/// the protocol-adapter scan (`scan_protocol_file`) precedent: `.execute(` collides with the §9.2
/// `ProtocolAdapter::execute` method vocabulary (the discover substrate's sanctioned
/// adapter→harness path calls `adapter.execute(msg, harness)`) and CANNOT cause egress without a
/// `reqwest` client — which the `reqwest` token already catches. `.send(` is similarly redundant
/// (a `.send(` without `reqwest` on the line reaches no HTTP client). The v12 `.send(`/`.execute(`
/// ban was defense-in-depth that is now actively harmful (false-positive on the sanctioned path).
fn scan_evo_file(path: &std::path::Path) -> (Vec<String>, Vec<String>) {
    let source = std::fs::read_to_string(path).expect("read evo file");
    let mut real = Vec::new();
    let mut control = Vec::new();
    let mut pending = false; // saw the test-bypass cfg attr; the next fn is the control
    let mut in_control = false;
    let mut depth: i32 = 0;
    let mut opened = false;

    for (lineno, line) in source.lines().enumerate() {
        let t = line.trim();
        if t.starts_with("//") || t.starts_with("*") || t.starts_with("/*") {
            continue; // skip comments (doc comments mention reqwest in prose)
        }
        if t == "#[cfg(feature = \"test-bypass\")]" {
            pending = true;
            continue;
        }
        if pending && t.contains("fn ") {
            in_control = true;
            pending = false;
            depth = 0;
            opened = false;
        }
        // v13.0 P74: `reqwest`-tuned ONLY — see the function doc for the rationale
        // (`.execute(` collides with `ProtocolAdapter::execute`, the sanctioned adapter→harness path).
        let has_token = t.contains("reqwest");
        if in_control {
            if has_token {
                control.push(format!("{}:{}: `{t}`", path.display(), lineno + 1));
            }
            let opens = t.matches('{').count() as i32;
            let closes = t.matches('}').count() as i32;
            depth += opens - closes;
            if opens > 0 {
                opened = true;
            }
            if opened && depth <= 0 {
                in_control = false;
            }
        } else if has_token {
            real.push(format!("{}:{}: `{t}`", path.display(), lineno + 1));
        }
    }
    (real, control)
}

/// Recursively collect every `.rs` file under `dir` (hardened P20: covers ALL of `src/evo/**`,
/// including any future subdirectory, not just the top level).
fn collect_rs_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read evo dir") {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

/// EVO-09 / ENGINE-02 (HARDENED P20): no file anywhere under `src/evo/**` reaches `reqwest`
/// directly except the `test-bypass` control — INCLUDING `sidecar_executor.rs` (must drive the
/// browser purely via `tokio::process` IPC) AND `discover.rs` (v13.0 P74 — must route through
/// `ProtocolAdapter::execute` → Harness, not a direct reqwest client). Token set is `reqwest`-tuned
/// ONLY (v13.0 P74 — `.execute(` collides with the `ProtocolAdapter::execute` method; see
/// `scan_evo_file` doc). Fireable: `--features test-bypass` makes this FAIL.
#[test]
fn evo_send_monopoly_no_direct_reqwest_in_evo() {
    let evo_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/evo");
    let mut files: Vec<std::path::PathBuf> = Vec::new();
    collect_rs_files(&evo_dir, &mut files);

    // Coverage assertion (HARDEN): the scan MUST include the load-bearing egress paths — the shared
    // default executor AND the Tier-5 sidecar executor (the P19 IPC boundary) AND the v13.0 discover
    // substrate (P74 — the Invoke-gene realization path). If any is renamed/moved out of src/evo/,
    // this fails loudly rather than silently un-covering it.
    let scanned: std::collections::BTreeSet<String> = files
        .iter()
        .filter_map(|p| p.file_name().and_then(|n| n.to_str()).map(String::from))
        .collect();
    for required in ["sidecar_executor.rs", "default_executor.rs", "execute.rs", "discover.rs"] {
        assert!(
            scanned.contains(required),
            "send-monopoly scan must cover src/evo/**/{required} (found: {scanned:?})"
        );
    }

    // v13.0 P74 per-module control (RT:sec-regression-tripwire-not-extended): the discover substrate
    // `_discover_bypass_direct_send` control MUST be present in `src/evo/discover.rs`. Without this
    // per-module check, silently deleting the discover control would leave the global
    // `_evo_bypass_direct_send` assertion passing. Reads SOURCE text (cfg-gated control is always
    // present on disk).
    let discover_control_present = files.iter().any(|p| {
        p.file_name().and_then(|n| n.to_str()) == Some("discover.rs")
            && std::fs::read_to_string(p)
                .map(|src| src.contains("_discover_bypass_direct_send"))
                .unwrap_or(false)
    });
    assert!(
        discover_control_present,
        "send-monopoly per-module control missing: `_discover_bypass_direct_send` not found in \
         src/evo/discover.rs"
    );

    let mut real: Vec<String> = Vec::new();
    let mut control: Vec<String> = Vec::new();
    for path in &files {
        let (r, c) = scan_evo_file(path);
        real.extend(r);
        control.extend(c);
    }

    // Sanity: the negative-control function must exist in the source (so this test can fire).
    assert!(
        !control.is_empty(),
        "expected `_evo_bypass_direct_send` in execute.rs AND/OR `_discover_bypass_direct_send` \
         in discover.rs"
    );

    // The monopoly check: real violations always fail; the control counts ONLY when compiled in
    // (`--features test-bypass`), making the check genuinely fireable on a deliberate bypass.
    let mut violations = real;
    if cfg!(feature = "test-bypass") {
        violations.extend(control);
    }
    assert!(
        violations.is_empty(),
        "send-monopoly violated — evo:: code reaches reqwest directly:\n{}",
        violations.join("\n")
    );
}

// ---------------------------------------------------------------------------
// SEND-04 / §9.2: protocol-adapter send-monopoly enforcement (fireable static check, Phase 33)
//
// RT:M-A — the LOAD-BEARING guardrail extension: no file under `src/protocol/**` (the v6
// `ProtocolAdapter` seam + adapters) may reach an HTTP client directly. Every send an adapter's
// §9.2 `execute` causes MUST flow through the sanctioned `src/detect/harness.rs` doors
// (`inject_json` P34 / WS send P37). This lands BEFORE any real adapter (esp. the P37 WS egress).
//
// Token set is intentionally `reqwest`-tuned ONLY (not `.send(`/`.execute(`): those two collide with
// the §9.2 adapter-method vocabulary (`execute`) and CANNOT cause egress without a `reqwest` (or, at
// P37, a WS-client) crate — which the `reqwest` token already catches. P37 adds the WS-client
// connect token once the client design-fork is resolved (ROADMAP P37 SC4).
//
// Fireable: each adapter carries a `#[cfg(feature = "test-bypass")]` `_bypass_direct_send` control;
// `--features test-bypass` makes this FAIL, proving the scan catches a direct-reqwest bypass in an
// adapter module.
// ---------------------------------------------------------------------------

/// Scan one `src/protocol/**` source file, returning `(real_violations, control_violations)`.
///
/// Bans the `reqwest` token only (see the block comment): the `#[cfg(feature = "test-bypass")]`
/// `_bypass_direct_send` control is extracted separately so the scan can FIRE under
/// `--features test-bypass`.
fn scan_protocol_file(path: &std::path::Path) -> (Vec<String>, Vec<String>) {
    let source = std::fs::read_to_string(path).expect("read protocol file");
    let mut real = Vec::new();
    let mut control = Vec::new();
    let mut pending = false; // saw the test-bypass cfg attr; the next fn is the control
    let mut in_control = false;
    let mut depth: i32 = 0;
    let mut opened = false;

    for (lineno, line) in source.lines().enumerate() {
        let t = line.trim();
        if t.starts_with("//") || t.starts_with("*") || t.starts_with("/*") {
            continue; // skip comments (doc comments mention reqwest in prose)
        }
        if t == "#[cfg(feature = \"test-bypass\")]" {
            pending = true;
            continue;
        }
        if pending && t.contains("fn ") {
            in_control = true;
            pending = false;
            depth = 0;
            opened = false;
        }
        // `reqwest` (incl. `reqwest_websocket`) catches direct HTTP/WS clients; the WS-client-specific
        // tokens (P37, RT:M-C) catch a direct WebSocket connect/upgrade inside an adapter — every WS
        // egress MUST go through `Harness::ws_send`, never a socket opened in `src/protocol/**`.
        // v10 [RT:scan-token] (SEC-12): the bespoke-client tokens (`hyper` / ` h2` / `TcpStream` /
        // `std::net`) catch a hand-rolled HTTP/2 or raw-socket client — the temptation a reqwest-only
        // token set misses (esp. the hand-rolled-codec gRPC-Web adapter). No file under
        // `src/protocol/**` may open ANY client/socket; every send funnels through `Harness`.
        let has_token = t.contains("reqwest")
            || t.contains(".upgrade(")
            || t.contains("into_websocket")
            || t.contains("connect_async")
            || t.contains("tokio_tungstenite")
            || t.contains("tungstenite")
            || t.contains("hyper")
            || t.contains(" h2")
            || t.contains("TcpStream")
            || t.contains("std::net");
        if in_control {
            if has_token {
                control.push(format!("{}:{}: `{t}`", path.display(), lineno + 1));
            }
            let opens = t.matches('{').count() as i32;
            let closes = t.matches('}').count() as i32;
            depth += opens - closes;
            if opens > 0 {
                opened = true;
            }
            if opened && depth <= 0 {
                in_control = false;
            }
        } else if has_token {
            real.push(format!("{}:{}: `{t}`", path.display(), lineno + 1));
        }
    }
    (real, control)
}

/// SEND-04 / §9.2 (RT:M-A): no file anywhere under `src/protocol/**` reaches an HTTP client
/// directly — every adapter send funnels through the harness. Fireable: `--features test-bypass`
/// makes this FAIL. Covers the seam BEFORE any real adapter lands.
#[test]
fn protocol_send_monopoly_no_direct_reqwest_in_protocol() {
    let protocol_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/protocol");

    // The protocol tree is created at P33; if it were ever removed, fail loudly rather than pass
    // vacuously (the seam + its guardrail are load-bearing for the whole milestone).
    assert!(
        protocol_dir.exists(),
        "src/protocol/ must exist from P33 onward (the ProtocolAdapter seam)"
    );

    let mut files: Vec<std::path::PathBuf> = Vec::new();
    collect_rs_files(&protocol_dir, &mut files);

    // Coverage assertion: the scan MUST include the seam + every stub adapter. If any is renamed or
    // moved out of src/protocol/, this fails loudly rather than silently un-covering it.
    let scanned: std::collections::BTreeSet<String> = files
        .iter()
        .filter_map(|p| p.file_name().and_then(|n| n.to_str()).map(String::from))
        .collect();
    // `capability.rs` was RELOCATED to `src/capability.rs` (v7.0, INJ-03) so it compiles under
    // any(proto,inject); it is pure data + serde (no I/O, no send) and no longer lives under
    // src/protocol/. The seam + the six adapters remain the send-monopoly coverage set here (v10
    // appends soap/grpcweb/asyncapi — SEC-12; each ships a `_bypass_direct_send` firing control).
    for required in [
        "mod.rs", "graphql.rs", "openapi.rs", "ws.rs", "soap.rs", "grpcweb.rs", "asyncapi.rs",
    ] {
        assert!(
            scanned.contains(required),
            "protocol send-monopoly scan must cover src/protocol/**/{required} (found: {scanned:?})"
        );
    }

    let mut real: Vec<String> = Vec::new();
    let mut control: Vec<String> = Vec::new();
    for path in &files {
        let (r, c) = scan_protocol_file(path);
        real.extend(r);
        control.extend(c);
    }

    // Sanity: the negative-control function must exist in the source (so this test can fire).
    assert!(
        !control.is_empty(),
        "expected a `_bypass_direct_send` control under src/protocol/** (graphql/openapi/ws)"
    );

    // SEC-12: PER-ADAPTER firing negative control — each of the six adapters MUST carry its own
    // `#[cfg(feature = "test-bypass")]` `_bypass_direct_send` control that the scan catches, so a
    // rogue direct send in ANY adapter provably fires (never a vacuous pass from a missing control).
    for adapter in [
        "graphql.rs",
        "openapi.rs",
        "ws.rs",
        "soap.rs",
        "grpcweb.rs",
        "asyncapi.rs",
    ] {
        assert!(
            control.iter().any(|c| c.contains(adapter)),
            "send-monopoly negative control missing for src/protocol/{adapter} \
             (each adapter ships a `_bypass_direct_send` that the scan MUST catch): {control:?}"
        );
    }

    // The monopoly check: real violations always fail; the control counts ONLY when compiled in
    // (`--features test-bypass`), making the check genuinely fireable on a deliberate bypass.
    let mut violations = real;
    if cfg!(feature = "test-bypass") {
        violations.extend(control);
    }
    assert!(
        violations.is_empty(),
        "send-monopoly violated — protocol:: adapter code reaches reqwest directly:\n{}",
        violations.join("\n")
    );
}

// ---------------------------------------------------------------------------
// BUILD-06: browser-isolation source guard (fireable static check, Phase 19)
//
// The deterministic companion to scripts/isolation-gate.sh (which does the full transitive
// `cargo tree` + `ldd` proof). This asserts at the SOURCE level that the DEFAULT `evocrawl`
// package manifest lists NO browser / OpenSSL / native-tls dependency, and — critically — does
// NOT depend on the `evocrawl-sidecar` crate (the two graphs must stay physically disjoint). The
// Tier-5 sidecar is a workspace MEMBER, never a dependency of the core (RT:MAJOR-9).
//
// Negative control (mirrors the send-monopoly discipline): add `chromiumoxide = ...` to the root
// [dependencies] -> this test FAILS; `scripts/isolation-gate.sh --negative-control` documents the
// transitive-graph version.
// ---------------------------------------------------------------------------

/// BUILD-06: the default `evocrawl` manifest declares no browser/OpenSSL/native-tls dep and never
/// lists `evocrawl-sidecar`. Only the pure-serde `evocrawl-sidecar-proto` is an allowed shared dep.
#[test]
fn build06_default_manifest_has_no_browser_dependency() {
    let manifest = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml"),
    )
    .expect("read root Cargo.toml");

    // Scan the [dependencies] / [dev-dependencies] tables' dependency KEYS (a key is `name = ...`
    // or `name.foo = ...` at column 0), ignoring comments so the doc prose mentioning chromiumoxide
    // in the [workspace] header does not trip the guard.
    const FORBIDDEN: &[&str] = &[
        "chromiumoxide",
        "thirtyfour",
        "fantoccini",
        "headless_chrome",
        "openssl-sys",
        "native-tls",
        "hyper-tls",
        "aws-lc-sys",
        "evocrawl-sidecar", // the core must NEVER depend on the sidecar crate itself
    ];
    let mut in_deps = false;
    let mut violations: Vec<String> = Vec::new();
    for line in manifest.lines() {
        let t = line.trim_start();
        if t.starts_with('#') {
            continue; // skip comments (the [workspace] doc prose mentions chromiumoxide)
        }
        if line.starts_with('[') {
            in_deps = line.starts_with("[dependencies")
                || line.starts_with("[dev-dependencies")
                || line.starts_with("[build-dependencies");
            continue;
        }
        if !in_deps {
            continue;
        }
        // The dependency key is the token before the first '=' or '.'.
        let key = t.split(['=', '.', ' ']).next().unwrap_or("").trim();
        // `evocrawl-sidecar-proto` is the ALLOWED pure-serde wire crate; exclude it from the
        // `evocrawl-sidecar` match so only a dep on the browser crate itself is forbidden.
        if key == "evocrawl-sidecar-proto" {
            continue;
        }
        if FORBIDDEN.contains(&key) {
            violations.push(key.to_string());
        }
    }
    assert!(
        violations.is_empty(),
        "BUILD-06 violated — the default evocrawl manifest lists a browser/TLS-C dep: {violations:?}"
    );

    // Positive sanity: the shared pure-serde wire crate IS a dependency (proves the scan sees deps).
    assert!(
        manifest.contains("evocrawl-sidecar-proto = { path = \"proto\" }"),
        "expected the pure-serde proto crate as a dependency"
    );
}

/// BUILD-06: the sidecar is a workspace MEMBER (physically-disjoint graph), not a core dependency.
#[test]
fn build06_sidecar_is_a_workspace_member() {
    let manifest = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml"),
    )
    .expect("read root Cargo.toml");
    assert!(
        manifest.contains("members = [\"proto\", \"sidecar\"]"),
        "expected `sidecar` (+ proto) as workspace members"
    );
    // The sidecar manifest exists and is the browser crate.
    let sidecar = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("sidecar/Cargo.toml"),
    )
    .expect("read sidecar/Cargo.toml");
    assert!(
        sidecar.contains("chromiumoxide"),
        "the sidecar crate should own the chromiumoxide dependency"
    );
}

// ---------------------------------------------------------------------------
// SEC-17 (c) / v15.0 P90: credential/PII hygiene — no captured secret/cookie/token reaches ANY
// discovered-op output or `EffectLink` (dedicated redaction test).
//
// Hygiene is STRUCTURAL: `RecoveredOperation` stores id/method/endpoint/evidence-tags/provenance/
// schema; `EffectLink` stores producer/consumer/identifier NAME — never a captured cookie/token
// VALUE (the run-scoped discriminator token is minted, sent, checked, DISCARDED, never stored). This
// test observes a server secret + a transient token, builds the discovered-op surface + an EffectLink
// from ONLY structural metadata, serializes JSON/NDJSON/SARIF, and asserts NEITHER value appears. A
// FIRING control (an op deliberately carrying the token) proves the substring check is not vacuous.
// ---------------------------------------------------------------------------

#[cfg(feature = "discover")]
fn p90_empty_surface() -> evocrawl::report::AttackSurface {
    crate::common::blank_surface("https://target.test/".to_string())
}

#[cfg(feature = "discover")]
fn p90_report(
    ops: Vec<evocrawl::protocol::RecoveredOperation>,
    links: Vec<evocrawl::protocol::EffectLink>,
) -> evocrawl::detect::ScanReport {
    evocrawl::detect::ScanReport {
        discovered_operations: ops,
        discovery_links: links,
        discovery_coverage: evocrawl::evo::discovery_coverage_table(),
        ..crate::common::blank_report(p90_empty_surface())
    }
}

/// All three serialized forms of a discovery report, concatenated.
#[cfg(feature = "discover")]
fn p90_all_formats(report: &evocrawl::detect::ScanReport) -> String {
    let json = serde_json::to_string(report).unwrap();
    let mut nd = Vec::new();
    report.write_ndjson(&mut nd).unwrap();
    let nd = String::from_utf8(nd).unwrap();
    let sarif = serde_json::to_string(&evocrawl::detect::sarif::to_sarif(report)).unwrap();
    format!("{json}\n{nd}\n{sarif}")
}

#[cfg(feature = "discover")]
#[test]
fn discovered_output_and_effectlink_redact_captured_secrets() {
    use evocrawl::protocol::{DiscoveryEvidence, DiscoveryProvenance, EffectLink, RecoveredOperation};

    // A discovery run OBSERVED these (a server session cookie value + a transient discriminator
    // token). NEITHER may reach any serialized discovered-op output or EffectLink.
    const SERVER_SECRET: &str = "SUPERSECRET_session_value_a1b2c3d4";
    const DISC_TOKEN: &str = "esmtaintdisc0deadbeefcafef00dbaadf00d";

    // The honest surface: only structural metadata. The EffectLink's identifier is the param NAME
    // ("session_id"), never the captured VALUE.
    let clean_ops = vec![RecoveredOperation {
        adapter: "soap".to_string(),
        id: "soap Login".to_string(),
        method: "POST".to_string(),
        endpoint: "https://target.test/soap".to_string(),
        evidence: vec!["soap-observed".to_string()],
        reachable: false,
        provenance: DiscoveryProvenance::Observed,
        evidence_status: DiscoveryEvidence::Unconfirmed,
        inferred_schema: None,
    }];
    let clean_links = vec![EffectLink {
        producer: "soap Login".to_string(),
        consumer: "GET /account".to_string(),
        identifier: "session_id".to_string(),
    }];
    let clean = p90_all_formats(&p90_report(clean_ops, clean_links));
    assert!(!clean.contains(SERVER_SECRET), "a captured server secret leaked into discovery output (SEC-17c)");
    assert!(!clean.contains(DISC_TOKEN), "a transient discriminator token leaked into discovery output (SEC-17c)");

    // FIRING control: an op whose evidence deliberately carries the token IS caught by the SAME
    // substring check — proving the redaction assertion above is not vacuous.
    let leaky_ops = vec![RecoveredOperation {
        adapter: "soap".to_string(),
        id: format!("soap Login {DISC_TOKEN}"),
        method: "POST".to_string(),
        endpoint: "https://target.test/soap".to_string(),
        evidence: vec![format!("token={DISC_TOKEN}")],
        reachable: false,
        provenance: DiscoveryProvenance::Observed,
        evidence_status: DiscoveryEvidence::Unconfirmed,
        inferred_schema: None,
    }];
    let leaky = p90_all_formats(&p90_report(leaky_ops, Vec::new()));
    assert!(
        leaky.contains(DISC_TOKEN),
        "the redaction control FAILED to fire — the substring check is vacuous"
    );
}

// ---------------------------------------------------------------------------
// SEC-17 (d) / v15.0 P90: per-request gate denial — every discovery probe passes the per-request
// gate; an out-of-scope / destructive-blocklisted URL is FULLY denied on BOTH metered doors, with no
// egress and no reserved-budget spend. Net-free: gate 1 (scope) + gate 3 (destructive-URL) precede
// gate 4 (budget) + the send, so the denial happens before any connection.
// ---------------------------------------------------------------------------

// Runtime test — NOT run under `test-bypass`: the metered doors' `#[cfg(feature="test-bypass")]`
// negative control eagerly constructs a `reqwest::Client::new()` (to make the STATIC body-scans
// above FIRE), which panics at runtime without a crypto provider. This runtime gate-denial assertion
// belongs to normal builds; the door-body no-new-egress guarantee under test-bypass is covered by the
// static scans (inject_proto_metered_body/ws_send_metered_body).
#[cfg(all(feature = "discover", not(feature = "test-bypass")))]
fn p90_harness(
    seed: &str,
    allow_destructive: bool,
    blocklist: Vec<String>,
) -> evocrawl::detect::harness::Harness {
    use std::sync::Arc;
    use std::sync::atomic::AtomicUsize;
    let url = url::Url::parse(seed).unwrap();
    let scope = evocrawl::scope::Scope::new(&url, &[], &[], &[]);
    let config = Arc::new(evocrawl::detect::harness::ScanConfig {
        scope,
        allow_destructive,
        destructive_blocklist: blocklist,
        rate_limiter: evocrawl::ratelimit::HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(1000)),
        budget_max: 1000,
    });
    let identity = Arc::new(evocrawl::detect::harness::Identity::anonymous().unwrap());
    evocrawl::detect::harness::Harness { config, identity }
}

#[cfg(all(feature = "discover", not(feature = "test-bypass")))]
#[tokio::test]
async fn discovery_probe_gate_denies_out_of_scope_and_blocklisted() {
    use evocrawl::detect::harness::{EnumBudget, HarnessError, Identity};

    let id = Identity::anonymous().unwrap();

    // ── Out-of-scope: the SCOPE gate (gate 1) denies an origin-B URL, regardless of the door. ──
    let h = p90_harness("http://127.0.0.1:1/", /* allow_destructive */ true, vec![]);
    let eb = EnumBudget::new(5);
    let out = h
        .inject_proto_metered(&id, "http://evil.example:9/soap", "text/xml", &[], "<x/>", &eb)
        .await;
    assert!(
        matches!(out, Err(HarnessError::OutOfScope(_))),
        "inject_proto_metered must DENY an out-of-scope URL at the scope gate, got {out:?}"
    );
    let out = h
        .ws_send_metered(&id, "ws://evil.example:9/live", "hi", &eb)
        .await;
    assert!(
        matches!(out, Err(HarnessError::OutOfScope(_))),
        "ws_send_metered must DENY an out-of-scope URL at the scope gate, got {out:?}"
    );
    assert_eq!(eb.remaining(), 5, "no reserved-budget spend on a scope-denied probe (gate 1 precedes gate 4)");

    // ── Destructive-URL blocklist: in-scope, allow_destructive=true (gate 2 passes) ⇒ gate 3 fires. ──
    let h = p90_harness("http://127.0.0.1:1/", /* allow_destructive */ true, vec!["delete".to_string()]);
    let eb = EnumBudget::new(5);
    let out = h
        .inject_proto_metered(&id, "http://127.0.0.1:1/orders?action=delete", "text/xml", &[], "<x/>", &eb)
        .await;
    assert!(
        matches!(out, Err(HarnessError::DestructiveUrl(_))),
        "inject_proto_metered must DENY a destructive-blocklisted URL at gate 3, got {out:?}"
    );
    assert_eq!(eb.remaining(), 5, "no reserved-budget spend on a destructive-URL-denied probe");
}

// ---------------------------------------------------------------------------
// BLOCKER-1 / SEC-19 (v18.0 P101): the src/transport/** send-monopoly coverage extension + the
// caller-scope control for the walled native-h2 reflection SECOND socket.
//
// v18 Leg 1 adds a SECOND physical egress socket (the tonic-free raw `h2` reflection client in
// src/transport/h2grpc.rs), disclosed not hidden, reached ONLY through the gated
// `Harness::inject_h2_reflect` read door (finalized P105 — returns a NON-transport type). BLOCKER-1
// requires this be MACHINE-enforced, not code-review discipline:
//   (A) src/transport/** joins the send-monopoly coverage set — no file there may reach the ordinary
//       `reqwest` client (the transport's egress is the raw h2 socket through the door, never a third
//       reqwest client). Structural spine; passes trivially at the reserved stub + under Branch-B.
//   (B) a caller-scope scan bans the bare `h2grpc` identifier across src/** EXCEPT {harness.rs,
//       src/transport/**}, so no non-door caller can name the walled module. Passes trivially now
//       (only the reserved transport module references it — and that is exempt).
// Each ships a `#[cfg(feature = "test-bypass")]` firing negative control that FIRES (mirrors the
// existing `_bypass_direct_send` / `_race_bypass_direct_send` / `_discover_bypass_direct_send`).
// ---------------------------------------------------------------------------

/// Scan one source file for any banned `tokens`, returning `(real, control)` violation lines. A
/// `#[cfg(feature = "test-bypass")]`-guarded fn is the NEGATIVE CONTROL: its banned tokens go to
/// `control` (so the scan FIRES under `test-bypass` and is inert otherwise). Comment lines skipped.
/// Mirrors `tests/h2desync_no_smuggle.rs::scan_file`.
fn v18_scan_tokens(path: &std::path::Path, tokens: &[&str]) -> (Vec<String>, Vec<String>) {
    let source = std::fs::read_to_string(path).expect("read source file");
    let mut real = Vec::new();
    let mut control = Vec::new();
    let mut pending = false;
    let mut in_control = false;
    let mut depth: i32 = 0;
    let mut opened = false;
    for (lineno, line) in source.lines().enumerate() {
        let t = line.trim();
        if t.starts_with("//") || t.starts_with("*") || t.starts_with("/*") {
            continue;
        }
        if t == "#[cfg(feature = \"test-bypass\")]" {
            pending = true;
            continue;
        }
        if pending && t.contains("fn ") {
            in_control = true;
            pending = false;
            depth = 0;
            opened = false;
        }
        let hit = tokens.iter().any(|tok| t.contains(tok));
        if in_control {
            if hit {
                control.push(format!("{}:{}: `{t}`", path.display(), lineno + 1));
            }
            let opens = t.matches('{').count() as i32;
            let closes = t.matches('}').count() as i32;
            depth += opens - closes;
            if opens > 0 {
                opened = true;
            }
            if opened && depth <= 0 {
                in_control = false;
            }
        } else if hit {
            real.push(format!("{}:{}: `{t}`", path.display(), lineno + 1));
        }
    }
    (real, control)
}

/// BLOCKER-1 (A): no file under `src/transport/**` reaches the ordinary `reqwest` client — the
/// transport's egress is the raw h2 socket through the gated harness door, never a third reqwest
/// client. Fireable: `--features test-bypass` compiles the `_transport_bypass_direct_send` control,
/// which this scan then counts. Passes trivially at the reserved stub.
#[test]
fn transport_send_monopoly_no_direct_reqwest_in_transport() {
    let transport_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/transport");
    assert!(
        transport_dir.exists(),
        "src/transport must exist by P101 (the walled native-h2 second socket)"
    );
    let mut files = Vec::new();
    collect_rs_files(&transport_dir, &mut files);
    let scanned: std::collections::BTreeSet<String> = files
        .iter()
        .filter_map(|p| {
            p.strip_prefix(&transport_dir)
                .ok()
                .and_then(|r| r.to_str())
                .map(|s| s.replace(std::path::MAIN_SEPARATOR, "/"))
        })
        .collect();
    // Required load-bearing files by RELATIVE path — silent deletion of either fails this tripwire.
    for required in ["mod.rs", "h2grpc.rs"] {
        assert!(
            scanned.contains(required),
            "transport send-monopoly scan must cover src/transport/{required} (found: {scanned:?})"
        );
    }
    let tokens = ["reqwest"];
    let mut real = Vec::new();
    let mut control = Vec::new();
    for p in &files {
        let (r, c) = v18_scan_tokens(p, &tokens);
        real.extend(r);
        control.extend(c);
    }
    // Sanity: the `_transport_bypass_direct_send` control must exist so this test can fire.
    assert!(
        !control.is_empty(),
        "expected the `_transport_bypass_direct_send` control in src/transport/mod.rs"
    );
    let mut violations = real;
    if cfg!(feature = "test-bypass") {
        violations.extend(control);
    }
    assert!(
        violations.is_empty(),
        "send-monopoly violated — src/transport/** reaches reqwest directly (its egress must be the \
         raw h2 socket through the harness door):\n{}",
        violations.join("\n")
    );
}

/// BLOCKER-1 (B): the caller-scope control — the bare identifier `h2grpc` may appear ONLY in
/// {src/detect/harness.rs, src/transport/**} (the gated door + the walled module). No other src file
/// may name the walled transport directly; the door returns a NON-transport type (finalized P105).
/// Fireable: `--features test-bypass` compiles the `_h2grpc_caller_scope_control` (in
/// src/detect/grpcweb_mutate.rs, a NON-exempt caller), which this scan then counts. Passes trivially
/// now (only the reserved transport module references h2grpc — and it is exempt).
#[test]
fn h2grpc_caller_scope_no_bare_identifier_outside_door_and_transport() {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let harness = src.join("detect/harness.rs");
    let transport = src.join("transport");
    let mut files = Vec::new();
    collect_rs_files(&src, &mut files);
    let mut real = Vec::new();
    let mut control = Vec::new();
    for p in &files {
        // EXEMPT: the gated door (harness.rs) + the walled module (transport/**) may name h2grpc.
        if *p == harness || p.starts_with(&transport) {
            continue;
        }
        let (r, c) = v18_scan_tokens(p, &["h2grpc"]);
        real.extend(r);
        control.extend(c);
    }
    // Sanity: the `_h2grpc_caller_scope_control` must exist (in a non-exempt caller) so this fires.
    assert!(
        !control.is_empty(),
        "expected the `_h2grpc_caller_scope_control` in src/detect/grpcweb_mutate.rs (a non-exempt caller)"
    );
    let mut violations = real;
    if cfg!(feature = "test-bypass") {
        violations.extend(control);
    }
    assert!(
        violations.is_empty(),
        "caller-scope violated — a non-door caller names the walled `h2grpc` transport module \
         directly (reach it ONLY through Harness::inject_h2_reflect):\n{}",
        violations.join("\n")
    );
}

/// BLOCKER-1 (C) / LOW-01 hardening: the bare-`h2grpc`-token ban (test B) is evadable by an
/// alias/re-export placed INSIDE an exempt file — e.g. `pub use h2grpc::reflect as recon;` in
/// `src/transport/mod.rs`, which lets a non-exempt file call `crate::transport::recon(..)` and reach
/// the raw h2 socket WITHOUT ever writing the token `h2grpc`, bypassing the harness door + its whole
/// gate chain. This control closes that gap: inside the exempt files {harness.rs, transport/**} it
/// bans any `use`/`pub use` line that RE-EXPORTS or ALIASES a `h2grpc` item outward (a line naming
/// `h2grpc` together with `pub use` or ` as `). The legit `pub mod h2grpc;` declaration and the
/// door's fully-qualified `crate::transport::h2grpc::reflect(..)` CALL are untouched (neither is a
/// `pub use` nor an ` as ` alias). Fireable: `--features test-bypass` compiles the
/// `_h2grpc_reflect_alias_control` re-export in `src/transport/mod.rs`, which this scan then counts.
#[test]
fn h2grpc_caller_scope_no_reexport_or_alias_from_exempt_files() {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let exempt_files = {
        let mut v = vec![src.join("detect/harness.rs")];
        collect_rs_files(&src.join("transport"), &mut v);
        v
    };
    // A line SMUGGLES the walled transport out iff it re-exports/aliases an `h2grpc` item: it names
    // `h2grpc` AND is a `pub use` re-export OR an ` as ` alias. `pub mod h2grpc;` and the door's
    // fully-qualified call are neither.
    let is_smuggle = |t: &str| t.contains("h2grpc") && (t.contains("pub use") || t.contains(" as "));
    let mut real = Vec::new();
    let mut control = Vec::new();
    for p in &exempt_files {
        let source = std::fs::read_to_string(p).expect("read exempt source file");
        let mut pending_bypass = false;
        for (lineno, line) in source.lines().enumerate() {
            let t = line.trim();
            if t.starts_with("//") || t.starts_with("*") || t.starts_with("/*") {
                continue;
            }
            if t == "#[cfg(feature = \"test-bypass\")]" {
                pending_bypass = true;
                continue;
            }
            if is_smuggle(t) {
                let entry = format!("{}:{}: `{t}`", p.display(), lineno + 1);
                if pending_bypass {
                    control.push(entry);
                } else {
                    real.push(entry);
                }
            }
            // Any non-comment, non-cfg line resolves the pending test-bypass attribute.
            pending_bypass = false;
        }
    }
    // Sanity: the planted `_h2grpc_reflect_alias_control` re-export must exist so this gate can fire.
    assert!(
        !control.is_empty(),
        "expected the `_h2grpc_reflect_alias_control` test-bypass re-export in src/transport/mod.rs"
    );
    let mut violations = real;
    if cfg!(feature = "test-bypass") {
        violations.extend(control);
    }
    assert!(
        violations.is_empty(),
        "caller-scope re-export smuggle — an exempt file re-exports/aliases the walled `h2grpc` \
         transport outward, letting a non-door caller reach it under a different name (reach it ONLY \
         through Harness::inject_h2_reflect):\n{}",
        violations.join("\n")
    );
}
