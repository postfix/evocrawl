//! `scan` takes the limits of `crawl`: `--rate`, `--no-rate-limit`, `--include`, `--exclude` and
//! `--destructive`. The tests run the built binary against an in-process fixture server (offline) and
//! look at what the server received.

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use common::FixtureServer;

/// One request that reached the fixture server.
#[derive(Clone, Debug)]
struct Hit {
    at: Instant,
    method: String,
    path: String,
    query: String,
}

/// The surface of the target: GET forms on several path prefixes, and two pages with a query key.
fn surface_json(base: &str) -> String {
    let form = |prefix: &str| {
        serde_json::json!({
            "url": format!("{base}/"),
            "method": "GET",
            "action": format!("{base}{prefix}/search"),
            "inputs": [{ "name": "q", "type": "text" }]
        })
    };
    serde_json::json!({
        "seed": base,
        "stopped_reason": "max_pages",
        "pages": [
            { "url": format!("{base}/items?name=a"), "status": 200, "auth_state": "authenticated" },
            { "url": format!("{base}/admin/items?name=a"), "status": 200, "auth_state": "authenticated" }
        ],
        "forms": [form("/shop"), form("/blog"), form("/admin"), form("/pay"), form("/logout")],
        "endpoints": [
            { "template": format!("{base}/items?name"), "params": ["name"] },
            { "template": format!("{base}/admin/items?name"), "params": ["name"] }
        ],
        "discovered_endpoints": []
    })
    .to_string()
}

/// A server that answers every path with 200 and records the request.
async fn recording_server() -> (FixtureServer, Arc<parking_lot::Mutex<Vec<Hit>>>) {
    recording_server_with_late_first_arrival(Duration::ZERO).await
}

/// The same server, but the first request is stamped `late` after it really arrived: the arrival of a
/// request that stalled on its way (a busy machine, a first connection) as the server sees it.
async fn recording_server_with_late_first_arrival(
    late: Duration,
) -> (FixtureServer, Arc<parking_lot::Mutex<Vec<Hit>>>) {
    let server = FixtureServer::new().await;
    let hits: Arc<parking_lot::Mutex<Vec<Hit>>> = Arc::default();
    let seen = hits.clone();
    server.register_fallback(Arc::new(move |req| {
        let mut seen = seen.lock();
        let delay = if seen.is_empty() { late } else { Duration::ZERO };
        seen.push(Hit {
            at: Instant::now() + delay,
            method: req.method.clone(),
            path: req.path.clone(),
            query: req.query.clone(),
        });
        (200, "text/html".to_string(), "<html>ok</html>".to_string())
    }));
    (server, hits)
}

/// Run `evocrawl scan <surface> --scan xss <args>`; returns the exit status and the report.
async fn scan(
    base: &str,
    args: &[&str],
) -> (
    std::process::ExitStatus,
    serde_json::Value,
    std::process::Output,
) {
    let dir = std::path::PathBuf::from(
        std::env::var("TMPDIR")
            .unwrap_or_else(|_| std::env::temp_dir().to_string_lossy().into_owned()),
    );
    let tag = format!(
        "{}_{}",
        std::process::id(),
        base.rsplit(':').next().unwrap()
    );
    let surface = dir.join(format!("scan_options_{tag}.json"));
    let out = dir.join(format!("scan_options_{tag}.out.json"));
    std::fs::write(&surface, surface_json(base)).unwrap();
    let mut argv: Vec<String> = vec![
        "scan".into(),
        surface.to_string_lossy().into_owned(),
        "--scan".into(),
        "xss".into(),
        "--format".into(),
        "json".into(),
        "-o".into(),
        out.to_string_lossy().into_owned(),
    ];
    argv.extend(args.iter().map(|a| a.to_string()));
    let bin = env!("CARGO_BIN_EXE_evocrawl").to_string();
    let output = tokio::task::spawn_blocking(move || {
        std::process::Command::new(bin)
            .args(&argv)
            .env("RUST_LOG", "off")
            .env("TOKIO_WORKER_THREADS", "4")
            .output()
            .expect("spawn evocrawl")
    })
    .await
    .unwrap();
    let report = std::fs::read_to_string(&out)
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or(serde_json::Value::Null);
    let _ = std::fs::remove_file(&surface);
    let _ = std::fs::remove_file(&out);
    (output.status, report, output)
}

fn paths(hits: &[Hit]) -> Vec<String> {
    hits.iter().map(|h| h.path.clone()).collect()
}

fn assert_ok(status: std::process::ExitStatus, output: &std::process::Output) {
    assert!(
        status.success(),
        "scan failed: {status:?}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exclude_keeps_scan_away_from_the_addresses_it_names() {
    let (server, hits) = recording_server().await;
    let (status, _, output) = scan(&server.base_url(), &["--exclude", "/admin"]).await;
    assert_ok(status, &output);
    let paths = paths(&hits.lock());
    assert!(
        paths.iter().any(|p| p.starts_with("/shop")),
        "the scan must still send: {paths:?}"
    );
    assert!(paths.iter().any(|p| p == "/items"), "{paths:?}");
    assert!(
        !paths.iter().any(|p| p.starts_with("/admin")),
        "a request reached /admin: {paths:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn include_limits_scan_to_the_addresses_that_contain_a_pattern() {
    let (server, hits) = recording_server().await;
    let (status, _, output) = scan(&server.base_url(), &["--include", "/shop"]).await;
    assert_ok(status, &output);
    let paths = paths(&hits.lock());
    assert!(paths.iter().any(|p| p.starts_with("/shop")), "{paths:?}");
    assert!(
        paths.iter().all(|p| p.starts_with("/shop")),
        "a request left the include pattern: {paths:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn destructive_replaces_the_blocked_words_as_it_does_for_crawl() {
    // without the option the default words apply: /logout is blocked, /pay is not
    let (server, hits) = recording_server().await;
    let (status, _, output) = scan(&server.base_url(), &[]).await;
    assert_ok(status, &output);
    let before = paths(&hits.lock());
    assert!(before.iter().any(|p| p.starts_with("/pay")), "{before:?}");
    assert!(
        !before.iter().any(|p| p.starts_with("/logout")),
        "{before:?}"
    );
    // with `--destructive pay` only that word applies
    let (server, hits) = recording_server().await;
    let (status, _, output) = scan(&server.base_url(), &["--destructive", "pay"]).await;
    assert_ok(status, &output);
    let after = paths(&hits.lock());
    assert!(
        !after.iter().any(|p| p.starts_with("/pay")),
        "a request reached /pay: {after:?}"
    );
    assert!(
        after.iter().any(|p| p.starts_with("/logout")),
        "the default words are replaced: {after:?}"
    );
}

/// The requests the server received are spaced by the rate. The server stamps ARRIVAL, which is the
/// limiter's release plus the time the request needed to get there; that time differs from request to
/// request (the first one opens the connection), so one gap can be shorter than the period although the
/// limiter released the sends a full period apart. The test therefore bounds the span from the first
/// arrival to the last, where that difference enters once and not once per gap. The release spacing
/// itself is tested on the limiter, in `src/ratelimit.rs`.
fn assert_spaced(hits: &[Hit], period: Duration) {
    assert!(hits.len() >= 3, "{hits:?}");
    let span = hits[hits.len() - 1].at.duration_since(hits[0].at);
    let least = period.mul_f64(0.5) * u32::try_from(hits.len() - 1).unwrap();
    assert!(
        span >= least,
        "{} requests arrived within {span:?}, but the rate puts {:?} between them (floor {least:?})",
        hits.len(),
        period
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rate_spaces_the_requests_to_a_host() {
    let (server, hits) = recording_server().await;
    let (status, _, output) =
        scan(&server.base_url(), &["--include", "/search", "--rate", "4"]).await;
    assert_ok(status, &output);
    let hits = hits.lock().clone();
    // the period is 250 ms
    assert_spaced(&hits, Duration::from_millis(250));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_first_request_that_arrives_late_does_not_fail_the_rate_check() {
    // the first arrival is stamped 150 ms late: the gap after it is about 100 ms, the limiter's spacing
    // was still 250 ms
    let (server, hits) = recording_server_with_late_first_arrival(Duration::from_millis(150)).await;
    let (status, _, output) =
        scan(&server.base_url(), &["--include", "/search", "--rate", "4"]).await;
    assert_ok(status, &output);
    let hits = hits.lock().clone();
    assert_spaced(&hits, Duration::from_millis(250));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_rate_limit_wins_over_rate() {
    let (server, hits) = recording_server().await;
    let (status, _, output) = scan(
        &server.base_url(),
        &["--include", "/search", "--rate", "1", "--no-rate-limit"],
    )
    .await;
    assert_ok(status, &output);
    let hits = hits.lock().clone();
    assert!(hits.len() >= 3, "{hits:?}");
    // four requests at one a second would need three seconds
    let total = hits.last().unwrap().at.duration_since(hits[0].at);
    assert!(total < Duration::from_millis(2500), "{total:?}");
}

/// What `scan --scan xss` sends with no option: the requests it sent before it had these options
/// (captured on the baseline build), one for each field in this order, then one plant of the stored
/// pass for each field in the same order, then the stored pass's read of the two page addresses
/// (planted GET query fields, so they are read with their recorded value). None goes to `/logout`
/// (a default blocked word).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_an_option_scan_sends_the_requests_it_sent_before_in_the_same_order() {
    let (server, hits) = recording_server().await;
    let (status, _, output) = scan(&server.base_url(), &[]).await;
    assert_ok(status, &output);
    let sent: Vec<String> = hits
        .lock()
        .iter()
        .map(|h| format!("{} {}?{}", h.method, h.path, h.query))
        .collect();
    // the same six requests in the same order, again for the stored pass, then its two page reads; the
    // probe values carry the characters of the scan (`scan_marker`), whose width this test does not
    // assume
    let paths: Vec<&str> = sent.iter().map(|s| s.split('=').next().unwrap()).collect();
    let fields = [
        "GET /items?name",
        "GET /admin/items?name",
        "GET /shop/search?q",
        "GET /blog/search?q",
        "GET /admin/search?q",
        "GET /pay/search?q",
    ];
    let pages = ["GET /items?name", "GET /admin/items?name"];
    assert_eq!(paths, [fields.as_slice(), &fields, &pages].concat());
    let values: Vec<&str> = sent.iter().map(|s| s.split('=').nth(1).unwrap()).collect();
    let (probes, reads) = values.split_at(2 * fields.len());
    assert_eq!(reads, ["a", "a"], "a page is read with its recorded value");
    let (canaries, plants) = probes.split_at(fields.len());
    assert!(canaries.iter().all(|v| v.starts_with("evo")), "{values:?}");
    assert!(plants.iter().all(|v| v.starts_with("%3Cimg") && v.contains("data-evo%3Devo")), "{values:?}");
    assert_eq!(
        probes.iter().collect::<std::collections::HashSet<_>>().len(),
        probes.len(),
        "{values:?}"
    );
}

/// With no option there is still no rate limit: the requests are not spaced.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_an_option_scan_has_no_rate_limit() {
    let (server, hits) = recording_server().await;
    let (status, _, output) = scan(&server.base_url(), &[]).await;
    assert_ok(status, &output);
    let hits = hits.lock().clone();
    let total = hits.last().unwrap().at.duration_since(hits[0].at);
    // fourteen requests at the default crawl rate of 4 a second would need 3.25 s; a limit that the
    // default did not have would show here (a loose bound: nothing about speed, only about spacing)
    assert!(total < Duration::from_millis(1200), "{total:?}");
}

// ── time-based detectors under `--rate` ──────────────────────────────────────────────────────────

/// The value of the field `q` of a request, decoded.
#[cfg(feature = "oast")]
fn q_of(query: &str) -> String {
    url::form_urlencoded::parse(query.as_bytes())
        .find(|(k, _)| k == "q")
        .map(|(_, v)| v.into_owned())
        .unwrap_or_default()
}

/// A target with one field `q`. With `delaying` it sleeps the seconds that a MySQL `SLEEP(n)` in the
/// value asks for (unless the value is the false-guarded control), as a real injection point would.
#[cfg(feature = "oast")]
async fn timing_target(delaying: bool) -> FixtureServer {
    let server = FixtureServer::new().await;
    server.register_fallback(Arc::new(move |req| {
        let q = q_of(&req.query);
        if delaying && q.contains("OR SLEEP(") {
            let n: u64 = q
                .split("SLEEP(")
                .nth(1)
                .and_then(|r| r.split(')').next())
                .and_then(|n| n.parse().ok())
                .unwrap_or(0);
            std::thread::sleep(Duration::from_secs(n));
        }
        (200, "text/html".to_string(), "<html>ok</html>".to_string())
    }));
    server
}

#[cfg(any(feature = "oast", feature = "authvuln"))]
fn timing_surface(base: &str) -> String {
    serde_json::json!({
        "seed": base,
        "stopped_reason": "max_pages",
        // a page with no field: an address that passes `--exclude /shop` and has nothing to measure
        // (a scan whose address options leave no address at all is an error, scanopt-v1-3)
        "pages": [{ "url": format!("{base}/about"), "status": 200, "auth_state": "authenticated" }],
        "forms": [{ "url": format!("{base}/"), "method": "GET", "action": format!("{base}/shop/search"),
                    "inputs": [{ "name": "q", "type": "text" }] }],
        "endpoints": [],
        "discovered_endpoints": []
    })
    .to_string()
}

#[cfg(feature = "oast")]
async fn scan_time_based(base: &str, args: &[&str]) -> serde_json::Value {
    let dir = std::env::temp_dir();
    let tag = format!(
        "{}_{}",
        std::process::id(),
        base.rsplit(':').next().unwrap()
    );
    let surface = dir.join(format!("scan_options_t_{tag}.json"));
    let out = dir.join(format!("scan_options_t_{tag}.out.json"));
    std::fs::write(&surface, timing_surface(base)).unwrap();
    let mut argv: Vec<String> = [
        "scan",
        surface.to_str().unwrap(),
        "--scan",
        "sqli-blind-time",
        "--format",
        "json",
        "-o",
        out.to_str().unwrap(),
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    argv.extend(args.iter().map(|a| a.to_string()));
    let bin = env!("CARGO_BIN_EXE_evocrawl").to_string();
    let output = tokio::task::spawn_blocking(move || {
        std::process::Command::new(bin)
            .args(&argv)
            .env("RUST_LOG", "off")
            .env("TOKIO_WORKER_THREADS", "4")
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report = serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    let _ = std::fs::remove_file(&surface);
    let _ = std::fs::remove_file(&out);
    report
}

/// The coverage row of the time-based SQL injection family.
#[cfg(feature = "oast")]
fn sqli_time_row(report: &serde_json::Value) -> serde_json::Value {
    report["family_coverage"]
        .as_array()
        .and_then(|rows| rows.iter().find(|r| r["family"] == "sqli-blind-time"))
        .cloned()
        .expect("a coverage row for sqli-blind-time")
}

/// A target that never delays gives no finding at a rate that spaces the samples by half a second
/// and at one that spaces them by a second (whether the family then says "not observed" or
/// "degraded" is the business of tests/rate_timing.rs).
#[cfg(feature = "oast")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rate_does_not_make_a_target_that_never_delays_look_delayed() {
    for rate in ["2", "1"] {
        let server = timing_target(false).await;
        let report = scan_time_based(&server.base_url(), &["--rate", rate]).await;
        assert_eq!(
            report["findings"].as_array().unwrap().len(),
            0,
            "rate {rate}: {}",
            report["findings"]
        );
        assert_ne!(sqli_time_row(&report)["status"], "supported", "rate {rate}");
    }
}

/// And a target that does delay is still found with a rate (the delay doses are longer, the
/// baseline being the spacing).
#[cfg(feature = "oast")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rate_does_not_hide_a_delay_the_injection_causes() {
    let server = timing_target(true).await;
    let report = scan_time_based(&server.base_url(), &["--rate", "2"]).await;
    assert_eq!(
        report["findings"].as_array().unwrap().len(),
        1,
        "{}",
        report["findings"]
    );
    assert_eq!(sqli_time_row(&report)["status"], "supported");
}

/// An excluded field is not measured, and the family says so (result unknown), not "no delay seen".
#[cfg(feature = "oast")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_excluded_field_is_named_in_the_family_coverage_as_not_measured() {
    let server = timing_target(true).await;
    let report = scan_time_based(&server.base_url(), &["--exclude", "/shop"]).await;
    assert_eq!(report["findings"].as_array().unwrap().len(), 0);
    let row = sqli_time_row(&report);
    assert_eq!(row["status"], "unassessed", "{row}");
    assert!(
        row["note"].as_str().unwrap().contains("not measured"),
        "{row}"
    );
}

// ── the session-fixation test logs in with its own client ────────────────────────────────────────

#[cfg(feature = "authvuln")]
async fn scan_session_fixation(base: &str, args: &[&str]) -> serde_json::Value {
    scan_session_fixation_at(base, "/login", args).await
}

#[cfg(feature = "authvuln")]
async fn scan_session_fixation_at(base: &str, login_path: &str, args: &[&str]) -> serde_json::Value {
    let dir = std::env::temp_dir();
    let tag = format!(
        "{}_{}",
        std::process::id(),
        base.rsplit(':').next().unwrap()
    );
    let surface = dir.join(format!("scan_options_s_{tag}.json"));
    let out = dir.join(format!("scan_options_s_{tag}.out.json"));
    std::fs::write(&surface, timing_surface(base)).unwrap();
    let login = format!("{base}{login_path}");
    let mut argv: Vec<String> = [
        "scan",
        surface.to_str().unwrap(),
        "--scan",
        "session-fixation",
        "--format",
        "json",
        "-o",
        out.to_str().unwrap(),
        "--form-login-url",
        &login,
        "--form-username",
        "u",
        "--form-password",
        "p",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    argv.extend(args.iter().map(|a| a.to_string()));
    let bin = env!("CARGO_BIN_EXE_evocrawl").to_string();
    let output = tokio::task::spawn_blocking(move || {
        std::process::Command::new(bin)
            .args(&argv)
            .env("RUST_LOG", "off")
            .env("TOKIO_WORKER_THREADS", "4")
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report = serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    let _ = std::fs::remove_file(&surface);
    let _ = std::fs::remove_file(&out);
    report
}

#[cfg(feature = "authvuln")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_session_fixation_test_does_not_log_in_to_an_excluded_address() {
    let (server, hits) = recording_server().await;
    // control: without the option the test logs in
    scan_session_fixation(&server.base_url(), &[]).await;
    assert!(
        hits.lock().iter().any(|h| h.path == "/login"),
        "the control must log in"
    );
    hits.lock().clear();
    let report = scan_session_fixation(&server.base_url(), &["--exclude", "/login"]).await;
    let sent = paths(&hits.lock());
    assert!(
        sent.is_empty(),
        "a request reached an excluded address: {sent:?}"
    );
    let row = report["family_coverage"]
        .as_array()
        .and_then(|rows| rows.iter().find(|r| r["family"] == "session-fixation"))
        .expect("a coverage row for session-fixation");
    assert_ne!(
        row["status"], "not_observed",
        "an untested login must not read as a clean result: {row}"
    );
}

// ── security-v6-33/36/37: what a scan writes, and when ───────────────────────────────────────────

/// Run `scan` on `surface_text` with `args`: the exit status, the report (when one was written) and
/// the stderr text. Does not require success.
async fn run_cli(
    surface_text: String,
    args: &[&str],
) -> (std::process::ExitStatus, Option<serde_json::Value>, String) {
    let dir = std::env::temp_dir();
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let tag = format!(
        "{}_{}",
        std::process::id(),
        N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    );
    let surface = dir.join(format!("scan_options_e_{tag}.json"));
    let out = dir.join(format!("scan_options_e_{tag}.out.json"));
    std::fs::write(&surface, surface_text).unwrap();
    let mut argv: Vec<String> = [
        "scan",
        surface.to_str().unwrap(),
        "--format",
        "json",
        "-o",
        out.to_str().unwrap(),
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    argv.extend(args.iter().map(|a| a.to_string()));
    let bin = env!("CARGO_BIN_EXE_evocrawl").to_string();
    let output = tokio::task::spawn_blocking(move || {
        std::process::Command::new(bin)
            .args(&argv)
            .env("RUST_LOG", "off")
            .env("TOKIO_WORKER_THREADS", "4")
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    let report = std::fs::read_to_string(&out)
        .ok()
        .map(|t| serde_json::from_str(&t).unwrap());
    let _ = std::fs::remove_file(&surface);
    let _ = std::fs::remove_file(&out);
    (
        output.status,
        report,
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// `run_cli` on the plain surface of this file; the run must succeed.
async fn scan_with_stderr(base: &str, args: &[&str]) -> (serde_json::Value, String) {
    let (status, report, stderr) = run_cli(surface_json(base), args).await;
    assert!(status.success(), "{stderr}");
    (report.expect("a report"), stderr)
}

/// A scan that can plant or inject says at the start which marker prefix it uses, so that an operator
/// can find what it left behind, with or without `--allow-destructive`. A scan with no detector that
/// sends markers says nothing of the kind.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn allow_destructive_prints_the_marker_prefix_of_the_scan() {
    let (server, _) = recording_server().await;
    let (_, quiet) = scan_with_stderr(&server.base_url(), &["--scan", "idor"]).await;
    assert!(!quiet.contains("marks what it writes"), "{quiet}");
    let (_, plants) = scan_with_stderr(&server.base_url(), &["--scan", "xss"]).await;
    assert_eq!(plants.lines().filter(|l| l.contains("marks what it writes with the characters")).count(), 1, "{plants}");
    let (_, stderr) = scan_with_stderr(
        &server.base_url(),
        &["--scan", "xss", "--allow-destructive"],
    )
    .await;
    let line = stderr
        .lines()
        .find(|l| l.contains("marks what it writes with the characters"))
        .unwrap_or_else(|| panic!("no marker line in: {stderr}"));
    assert!(line.ends_with("; markup it stores on the website is not removed."), "{line}");
    let shown = line.split("with the characters ").nth(1).unwrap().split_whitespace().next().unwrap();
    let prefix = line.split("(usually ").nth(1).unwrap().split(')').next().unwrap();
    assert_eq!(prefix, format!("evo{shown}"), "{line}");
    // the contract: "evo", then the 4 lower-case base-36 characters of the scan (its tag)
    let tag = prefix
        .strip_prefix("evo")
        .unwrap_or_else(|| panic!("the prefix starts with evo: {prefix}"));
    assert!(
        tag.len() == 4
            && tag
                .chars()
                .all(|c| c.is_ascii_digit() || c.is_ascii_lowercase()),
        "evo and 4 lower-case base-36 characters: {prefix}"
    );
}

/// A surface of this file that also holds one gRPC-Web endpoint (a page with a `/pkg.Service/Method`
/// path: the scan derives its gRPC-Web endpoints from the pages).
#[cfg(feature = "proto-grpcweb-mutate")]
fn surface_with_grpcweb(base: &str) -> String {
    let mut v: serde_json::Value = serde_json::from_str(&surface_json(base)).unwrap();
    v["pages"].as_array_mut().unwrap().push(serde_json::json!({
        "url": format!("{base}/pkg.Svc/Get"), "status": 200, "auth_state": "authenticated"
    }));
    v.to_string()
}

/// `--scan xss` leaves the gRPC-Web mutation out; when the surface holds a gRPC-Web endpoint its
/// status row says so, and with the name in the list there is no such row. A surface without an
/// endpoint gets no row about something that is not there.
#[cfg(feature = "proto-grpcweb-mutate")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scan_list_without_grpcweb_mutate_leaves_it_out_and_says_so() {
    let (server, _) = recording_server().await;
    let base = server.base_url();
    let rows_of = |r: &serde_json::Value| {
        r["grpcweb_mutate_status"]
            .as_array()
            .cloned()
            .unwrap_or_default()
    };
    let (_, report, _) = run_cli(
        surface_json(&base),
        &["--scan", "xss", "--allow-destructive"],
    )
    .await;
    assert!(rows_of(&report.unwrap()).is_empty(), "no endpoint, no row");
    let (_, report, _) = run_cli(
        surface_with_grpcweb(&base),
        &["--scan", "xss", "--allow-destructive"],
    )
    .await;
    let rows = rows_of(&report.unwrap());
    // two rows, one for each test that `--scan` left out: the mutation (no `check`) and the access
    // test (`check` = grpcweb-bola); the label is in `status`, the reason in `note`
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert!(rows.iter().all(|r| r["endpoint"] == "*" && r["status"] == "unassessed" && r["note"] == "not selected by --scan"), "{rows:?}");
    assert_eq!(rows.iter().filter(|r| r["check"] == "grpcweb-bola").count(), 1, "{rows:?}");
    assert_eq!(rows.iter().filter(|r| r.get("check").is_none()).count(), 1, "{rows:?}");
    let (_, report, _) = run_cli(
        surface_with_grpcweb(&base),
        &["--scan", "xss,grpcweb-mutate", "--allow-destructive"],
    )
    .await;
    let rows = rows_of(&report.unwrap());
    // the mutation is in the list: only the access test's row is left
    assert!(
        rows.iter()
            .all(|r| r["note"] != "not selected by --scan" || r["check"] == "grpcweb-bola"),
        "{rows:?}"
    );
}

/// The two probes that can change the role of the scan's own account come after every other family.
#[cfg(all(
    feature = "authvuln",
    feature = "bizlogic",
    feature = "race",
    feature = "h2probe"
))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mass_assignment_and_enum_role_are_registered_last() {
    let (server, _) = recording_server().await;
    let (report, _) = scan_with_stderr(&server.base_url(), &[]).await;
    let names: Vec<&str> = report["family_coverage"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["family"].as_str())
        .collect();
    let pos = |n: &str| {
        names
            .iter()
            .position(|x| *x == n)
            .unwrap_or_else(|| panic!("no row {n} in {names:?}"))
    };
    let writers = [pos("mass-assignment"), pos("enum-role")];
    for other in [
        "race-limit-overrun",
        "race-duplicate-resource",
        "hidden-h2",
        "downgrade",
        "rapid-reset",
        "numeric-bounds",
        "jwt",
    ] {
        if names.contains(&other) {
            for w in writers {
                assert!(
                    w > pos(other),
                    "{other} must come before the writers: {names:?}"
                );
            }
        }
    }
}

// ── `--scan` names ───────────────────────────────────────────────────────────────────────────────

/// A list with no known name is an error that names the detectors that exist; nothing is sent to
/// the scanned paths and no report is written.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_scan_list_without_a_known_name_is_an_error_that_names_the_available_ones() {
    let (server, hits) = recording_server().await;
    let (status, report, stderr) =
        run_cli(surface_json(&server.base_url()), &["--scan", "xxs"]).await;
    assert!(!status.success(), "{stderr}");
    assert!(report.is_none(), "no report for a scan that did not run");
    // a name is quoted in the message; the random tag of a scan can hold the same letters unquoted
    let line = stderr.lines().find(|l| l.contains("`xxs`")).unwrap_or_else(|| panic!("{stderr}"));
    assert!(line.contains("xss"), "{stderr}");
    assert!(hits.lock().is_empty(), "{:?}", paths(&hits.lock()));
}

/// One unknown name next to a known one: the known one runs, one warning, exit as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unknown_name_next_to_a_known_one_warns_once_and_the_scan_runs() {
    let (server, hits) = recording_server().await;
    let (status, report, stderr) =
        run_cli(surface_json(&server.base_url()), &["--scan", "xss,xxs"]).await;
    assert!(status.success(), "{stderr}");
    assert!(report.is_some());
    assert_eq!(stderr.matches("`xxs`").count(), 1, "{stderr}");
    assert!(!hits.lock().is_empty(), "xss must have run");
}

/// A list with no name at all (`--scan ""`, `,`, a blank: an unset shell variable) tests nothing, so
/// it is an error like an unknown name: nothing is sent and no report is written.
/// (Changed from `an_empty_scan_list_is_unchanged`, which asserted exit 0: scanopt-v1-3, triage-19.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_empty_scan_list_is_an_error() {
    for list in ["", ",", " ", " , "] {
        let (server, hits) = recording_server().await;
        let (status, report, stderr) =
            run_cli(surface_json(&server.base_url()), &["--scan", list]).await;
        assert!(!status.success(), "list {list:?}: {stderr}");
        assert!(report.is_none(), "list {list:?}: no report for a scan that tested nothing");
        assert!(stderr.contains("--scan"), "list {list:?}: {stderr}");
        assert!(hits.lock().is_empty(), "list {list:?}");
    }
}

/// Address options that leave no address of the surface mean nothing would be tested: an error with
/// one line on stderr, before the first request.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn address_options_that_leave_no_address_are_an_error() {
    for args in [
        &["--include", "/no-such-prefix"][..],
        &["--exclude", "http"][..],
        &["--include", "/shop", "--exclude", "/shop"][..],
    ] {
        let (server, hits) = recording_server().await;
        let mut argv = vec!["--scan", "xss"];
        argv.extend_from_slice(args);
        let (status, report, stderr) = run_cli(surface_json(&server.base_url()), &argv).await;
        assert!(!status.success(), "{args:?}: {stderr}");
        assert!(report.is_none(), "{args:?}");
        assert_eq!(
            stderr.lines().filter(|l| l.contains("no address")).count(),
            1,
            "{args:?}: {stderr}"
        );
        assert!(hits.lock().is_empty(), "{args:?}");
    }
}

/// Every unknown name is reported, in one message (scanopt-v1-11).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn all_unknown_names_are_named_in_one_message() {
    let (server, _) = recording_server().await;
    let (status, _, stderr) = run_cli(
        surface_json(&server.base_url()),
        &["--scan", "xss,aaa,bbb"],
    )
    .await;
    assert!(status.success(), "{stderr}");
    let line = stderr.lines().find(|l| l.contains("`aaa`")).unwrap_or_else(|| panic!("{stderr}"));
    assert!(line.contains("`bbb`"), "both names in the one line: {stderr}");
    let (status, _, stderr) = run_cli(
        surface_json(&server.base_url()),
        &["--scan", "aaa,bbb"],
    )
    .await;
    assert!(!status.success());
    assert!(stderr.contains("`aaa`") && stderr.contains("`bbb`"), "{stderr}");
}

/// The gRPC-Web mutation is a name of its own: accepted where the build has it, unknown where not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn grpcweb_mutate_alone_is_accepted_only_in_a_build_that_has_it() {
    let (server, _) = recording_server().await;
    let (status, _, stderr) = run_cli(
        surface_json(&server.base_url()),
        &["--scan", "grpcweb-mutate"],
    )
    .await;
    assert_eq!(
        status.success(),
        cfg!(feature = "proto-grpcweb-mutate"),
        "{stderr}"
    );
}

/// `scan` takes the undocumented-operation options of `crawl` and ignores them; it says so.
#[cfg(feature = "discover")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_option_that_only_crawl_uses_is_reported_when_given_to_scan() {
    let (server, _) = recording_server().await;
    let base = server.base_url();
    let (_, quiet) = scan_with_stderr(&base, &["--scan", "xss"]).await;
    assert!(!quiet.contains("only has an effect in `crawl`"), "{quiet}");
    for opt in [
        &["--undoc-discovery"][..],
        &["--undoc-probe-budget", "5"][..],
    ] {
        let mut args = vec!["--scan", "xss"];
        args.extend_from_slice(opt);
        let (_, stderr) = scan_with_stderr(&base, &args).await;
        assert_eq!(
            stderr.matches("only has an effect in `crawl`").count(),
            1,
            "{opt:?}: {stderr}"
        );
    }
}

// ── `--oast-listen` ──────────────────────────────────────────────────────────────────────────────

/// A value that cannot be read ends the scan before the first request: no listener, no report.
#[cfg(feature = "oast-listener")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unreadable_oast_listen_value_ends_the_scan_at_the_start() {
    for value in ["a b", "z.example=999.1.1.1", ""] {
        let (server, hits) = recording_server().await;
        let (status, report, stderr) = run_cli(
            surface_json(&server.base_url()),
            &["--scan", "xss", "--oast-listen", value],
        )
        .await;
        assert!(!status.success(), "{value:?}: {stderr}");
        assert!(report.is_none(), "{value:?}");
        assert!(stderr.contains("oast-listen"), "{value:?}: {stderr}");
        assert!(hits.lock().is_empty(), "{value:?}: {:?}", paths(&hits.lock()));
    }
}

/// A readable value that binds (to random ports; a test has no privilege for 53 and 80) runs.
#[cfg(feature = "oast-listener")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_readable_oast_listen_value_runs_the_scan() {
    let (server, hits) = recording_server().await;
    let (status, report, stderr) = run_cli(
        surface_json(&server.base_url()),
        &["--scan", "xss", "--oast-listen", "oast.example.test"],
    )
    .await;
    assert!(status.success(), "{stderr}");
    assert!(report.is_some());
    assert!(!hits.lock().is_empty());
}

// ── help texts ───────────────────────────────────────────────────────────────────────────────────

/// What `rapid-reset` sends at most with the default knobs: 2 warm-up requests and 3 bursts of 8.
#[cfg(feature = "h2probe")]
const RAPID_RESET_REQUESTS: usize = 26;

async fn scan_help() -> String {
    let bin = env!("CARGO_BIN_EXE_evocrawl").to_string();
    let out = tokio::task::spawn_blocking(move || {
        std::process::Command::new(bin).args(["scan", "--help"]).env("TOKIO_WORKER_THREADS", "4").output().unwrap()
    })
    .await
    .unwrap();
    String::from_utf8_lossy(&out.stdout).replace('\n', " ").split_whitespace().collect::<Vec<_>>().join(" ")
}

/// `--injection-budget` names the access test (IDOR) with its own count and the multiplier per
/// identity (idor-v2-11), and the fixed number of requests of `rapid-reset` (scanopt-v1-5).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn injection_budget_help_names_the_idor_count_and_the_rapid_reset_number() {
    let help = scan_help().await;
    let at = help.find("Max injection requests").expect("the option is in the help");
    let text = &help[at..help[at..].find("--rate").map_or(help.len(), |i| at + i)];
    assert!(text.contains("access test (IDOR)") && text.contains("identit"), "{text}");
    #[cfg(feature = "h2probe")]
    assert!(
        text.contains(&format!("{RAPID_RESET_REQUESTS} requests")) && text.contains("rapid-reset"),
        "{text}"
    );
    assert!(text.contains("race"), "the race families keep their sentence: {text}");
}

/// The number that the help names follows from the knobs of `rapid-reset`: the warm-up requests
/// and three bursts (control, reset storm, follow-up) of the burst width.
#[cfg(feature = "h2probe")]
#[test]
fn the_rapid_reset_number_of_the_help_follows_from_its_knobs() {
    let knobs = evocrawl::detect::h2desync::RapidResetKnobs::default();
    assert_eq!(knobs.warm + 3 * knobs.k, RAPID_RESET_REQUESTS);
}

/// `--rate` says that the login of the session-fixation test is not spaced by it (scanopt-v1-13).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rate_help_says_the_session_fixation_login_is_not_spaced() {
    let help = scan_help().await;
    let at = help.find("Per-host request rate").expect("the option is in the help");
    let text = &help[at..(at + 700).min(help.len())];
    assert!(text.contains("session-fixation") && text.contains("not spaced"), "{text}");
}

// ── the session-fixation test and the address options ────────────────────────────────────────────

/// A login page whose form posts to `/admin/dologin`, a login page that redirects to
/// `/admin/loginpage`, and a server that records every request.
#[cfg(feature = "authvuln")]
async fn login_server() -> (FixtureServer, Arc<parking_lot::Mutex<Vec<Hit>>>) {
    let server = FixtureServer::new().await;
    let hits: Arc<parking_lot::Mutex<Vec<Hit>>> = Arc::default();
    let seen = hits.clone();
    server.register_fallback(Arc::new(move |req| {
        seen.lock().push(Hit {
            at: Instant::now(),
            method: req.method.clone(),
            path: req.path.clone(),
            query: req.query.clone(),
        });
        let page = r#"<html><body><form action="/admin/dologin" method="post">
            <input name="username"><input type="password" name="password"></form></body></html>"#;
        (200, "text/html".to_string(), page.to_string())
    }));
    let seen = hits.clone();
    server.register_raw(
        "/login2",
        Arc::new(move |req| {
            seen.lock().push(Hit {
                at: Instant::now(),
                method: req.method.clone(),
                path: req.path.clone(),
                query: req.query.clone(),
            });
            (302, vec![("Location".to_string(), "/admin/loginpage".to_string())], String::new())
        }),
    );
    (server, hits)
}

#[cfg(feature = "authvuln")]
fn fixation_row(report: &serde_json::Value) -> serde_json::Value {
    report["family_coverage"]
        .as_array()
        .and_then(|rows| rows.iter().find(|r| r["family"] == "session-fixation"))
        .cloned()
        .expect("a coverage row for session-fixation")
}

/// The form of the login page posts to an address that `--exclude` names: the page may be read (its
/// address passes), the POST is not sent, and the row says why nothing was tested.
#[cfg(feature = "authvuln")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_session_fixation_login_does_not_post_to_an_excluded_form_action() {
    let (server, hits) = login_server().await;
    scan_session_fixation(&server.base_url(), &[]).await;
    assert!(
        hits.lock().iter().any(|h| h.method == "POST" && h.path == "/admin/dologin"),
        "the control must post to the action"
    );
    hits.lock().clear();
    let report = scan_session_fixation(&server.base_url(), &["--exclude", "/admin"]).await;
    let sent = paths(&hits.lock());
    assert!(sent.iter().any(|p| p == "/login"), "the page itself may be read: {sent:?}");
    assert!(!sent.iter().any(|p| p.starts_with("/admin")), "a request reached /admin: {sent:?}");
    let row = fixation_row(&report);
    assert_eq!(row["status"], "unavailable", "{row}");
    let note = row["note"].as_str().unwrap();
    assert!(note.contains("--exclude") && !note.contains("supply --form-login-url"), "{note}");
}

/// A redirect of the login page into an excluded address is not followed.
#[cfg(feature = "authvuln")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_session_fixation_login_does_not_follow_a_redirect_into_an_excluded_address() {
    let (server, hits) = login_server().await;
    scan_session_fixation_at(&server.base_url(), "/login2", &[]).await;
    assert!(
        hits.lock().iter().any(|h| h.path == "/admin/loginpage"),
        "the control must follow the redirect"
    );
    hits.lock().clear();
    let report = scan_session_fixation_at(&server.base_url(), "/login2", &["--exclude", "/admin"]).await;
    let sent = paths(&hits.lock());
    assert_eq!(sent, vec!["/login2".to_string()], "{sent:?}");
    assert_eq!(fixation_row(&report)["status"], "unavailable");
}

/// An address that `--destructive` words block is not requested either.
#[cfg(feature = "authvuln")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_session_fixation_login_does_not_post_to_a_blocked_word_address() {
    let (server, hits) = login_server().await;
    let report = scan_session_fixation(&server.base_url(), &["--destructive", "dologin"]).await;
    let sent = paths(&hits.lock());
    assert!(!sent.iter().any(|p| p.contains("dologin")), "{sent:?}");
    assert_eq!(fixation_row(&report)["status"], "unavailable");
}

// ── the gRPC-Web mutation runs behind the other detectors ────────────────────────────────────────

/// A `FileDescriptorSet` with `store.Store/Update(UpdateRequest { int64 id; bool is_admin; })`.
#[cfg(all(feature = "proto-grpcweb-mutate", feature = "proto-grpcweb-import"))]
fn store_descriptor_set() -> Vec<u8> {
    use prost_reflect::prost::Message;
    use prost_reflect::prost_types::{
        field_descriptor_proto::{Label, Type},
        DescriptorProto, FieldDescriptorProto, FileDescriptorProto, FileDescriptorSet,
        MethodDescriptorProto, ServiceDescriptorProto,
    };
    let field = |name: &str, number: i32, ty: Type| FieldDescriptorProto {
        name: Some(name.to_string()),
        number: Some(number),
        label: Some(Label::Optional as i32),
        r#type: Some(ty as i32),
        ..Default::default()
    };
    let fdp = FileDescriptorProto {
        name: Some("store.proto".to_string()),
        package: Some("store".to_string()),
        message_type: vec![
            DescriptorProto {
                name: Some("UpdateRequest".to_string()),
                field: vec![field("id", 1, Type::Int64), field("is_admin", 2, Type::Bool)],
                ..Default::default()
            },
            DescriptorProto {
                name: Some("Reply".to_string()),
                field: vec![field("id", 1, Type::Int64)],
                ..Default::default()
            },
        ],
        service: vec![ServiceDescriptorProto {
            name: Some("Store".to_string()),
            method: vec![MethodDescriptorProto {
                name: Some("Update".to_string()),
                input_type: Some(".store.UpdateRequest".to_string()),
                output_type: Some(".store.Reply".to_string()),
                ..Default::default()
            }],
            ..Default::default()
        }],
        syntax: Some("proto3".to_string()),
        ..Default::default()
    };
    FileDescriptorSet { file: vec![fdp] }.encode_to_vec()
}

/// The first message of the mutation arrives after the last request of the other detectors: no
/// detector runs on an account that the mutation has changed (scanopt-v1-2, security-v6-36).
#[cfg(all(feature = "proto-grpcweb-mutate", feature = "proto-grpcweb-import"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_grpcweb_mutation_runs_after_the_other_detectors() {
    let (server, hits) = recording_server().await;
    let base = server.base_url();
    let dir = std::env::temp_dir();
    let fds = dir.join(format!("scan_options_fds_{}.pb", std::process::id()));
    std::fs::write(&fds, store_descriptor_set()).unwrap();
    let mut v: serde_json::Value = serde_json::from_str(&surface_json(&base)).unwrap();
    v["pages"].as_array_mut().unwrap().push(serde_json::json!({
        "url": format!("{base}/store.Store/Update"), "status": 200, "auth_state": "authenticated"
    }));
    let (status, _, stderr) = run_cli(
        v.to_string(),
        &[
            "--scan",
            "xss,grpcweb-mutate",
            "--allow-destructive",
            "--grpc-descriptor",
            fds.to_str().unwrap(),
        ],
    )
    .await;
    let _ = std::fs::remove_file(&fds);
    assert!(status.success(), "{stderr}");
    let hits = hits.lock().clone();
    let last_xss = hits.iter().rposition(|h| h.method == "GET");
    let first_mutation = hits.iter().position(|h| h.path == "/store.Store/Update");
    let (Some(last_xss), Some(first_mutation)) = (last_xss, first_mutation) else {
        panic!("both must send: {:?}", hits.iter().map(|h| (&h.method, &h.path)).collect::<Vec<_>>());
    };
    assert!(
        first_mutation > last_xss,
        "the mutation started before the last other request: {:?}",
        hits.iter().map(|h| (&h.method, &h.path)).collect::<Vec<_>>()
    );
}
