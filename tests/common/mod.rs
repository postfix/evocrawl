//! In-process HTTP/1.1 fixture server for integration tests (MAJOR-5).
//!
//! Pattern follows `tests/sec_regression.rs`: raw `tokio::net::TcpListener`, no external deps.
//! The server dispatches requests to registered route handlers via a shared `parking_lot::Mutex`
//! map so tests can add routes after construction.

// Each test crate uses a part of this module, and under a feature set that leaves a part out the rest
// is unused there.
#![allow(dead_code)]

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Installs, once per test binary, a global subscriber that discards everything. `tracing` caches for
/// each callsite whether a subscriber wants it; while a single subscriber is registered, that cache
/// is filled from the subscriber of the thread that first reaches the callsite. A test thread with no
/// subscriber then stores "never", and a test that captures the warning on another thread through
/// `set_default`/`with_default` sees an empty log. With a global subscriber registered, the cache is
/// filled from every subscriber, the scoped ones included. Call it before every scoped capture.
pub fn init_tracing() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let sub = tracing_subscriber::fmt().with_writer(std::io::sink).with_max_level(tracing::Level::WARN).finish();
        let _ = tracing::subscriber::set_global_default(sub);
    });
}

// ── Public types ──────────────────────────────────────────────────────────────

/// Parsed HTTP/1.1 request (minimal — enough for injection tests).
#[allow(dead_code)] // some fields are public API for custom handlers registered per test
pub struct FixtureRequest {
    pub method: String,
    pub path: String,
    pub query: String,
    /// Raw request headers (name, value) in arrival order.
    pub headers: Vec<(String, String)>,
    /// Raw request body (everything after the blank line); empty for bodyless requests.
    pub body: String,
}

/// Handler: `(request) → (status_code, content_type, body)`.
pub type Handler = Arc<dyn Fn(&FixtureRequest) -> (u16, String, String) + Send + Sync>;

/// Raw handler: `(request) → (status_code, headers, body)` — full control over response headers so a
/// test can emit a real `Location:` on a 3xx (open-redirect) or arbitrary headers. Additive; the
/// plain [`Handler`] path is unchanged.
pub type RawHandler = Arc<dyn Fn(&FixtureRequest) -> (u16, Vec<(String, String)>, String) + Send + Sync>;

/// An in-process HTTP/1.1 server with a routing table that can be extended after construction.
pub struct FixtureServer {
    pub port: u16,
    _handle: tokio::task::JoinHandle<()>,
    routes: Arc<Mutex<HashMap<String, Handler>>>,
    raw_routes: Arc<Mutex<HashMap<String, RawHandler>>>,
    /// Catch-all handler used when no exact route matches — lets a test serve a TRUE soft-404-
    /// everything / blanket-echo-everything (v19.0 P108 oracle firing controls). `None` ⇒ the
    /// default 404 (existing behavior preserved for every test that does not register one).
    fallback: Arc<Mutex<Option<Handler>>>,
}

impl FixtureServer {
    /// Spawn a fixture server on a random port with the built-in routes pre-registered.
    ///
    /// Pre-registered routes:
    /// - `/echo?q=VALUE` — reflects `q` and echoes received headers in the response body
    /// - `/safe` — static page with no reflection
    pub async fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let routes: Arc<Mutex<HashMap<String, Handler>>> = Arc::new(Mutex::new(HashMap::new()));
        let raw_routes: Arc<Mutex<HashMap<String, RawHandler>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let fallback: Arc<Mutex<Option<Handler>>> = Arc::new(Mutex::new(None));

        // Pre-register /echo — reflects q param + all received headers.
        {
            let mut r = routes.lock();
            r.insert(
                "/echo".to_string(),
                Arc::new(|req: &FixtureRequest| {
                    let q = query_param(&req.query, "q").unwrap_or_default();
                    // Embed received headers so tests can assert on Cookie / Authorization presence.
                    let hdrs = req
                        .headers
                        .iter()
                        .map(|(k, v)| format!("{k}: {v}"))
                        .collect::<Vec<_>>()
                        .join("\n");
                    let body = format!(
                        "<html><body>\
                         <p class=\"reflected\">{q}</p>\
                         <pre id=\"recv-headers\">{hdrs}</pre>\
                         </body></html>"
                    );
                    (200, "text/html".to_string(), body)
                }),
            );

            // Pre-register /safe — static, no reflection.
            r.insert(
                "/safe".to_string(),
                Arc::new(|_req: &FixtureRequest| {
                    (
                        200,
                        "text/html".to_string(),
                        "<html><body><p>safe page</p></body></html>".to_string(),
                    )
                }),
            );
        }

        let routes_task = routes.clone();
        let raw_routes_task = raw_routes.clone();
        let fallback_task = fallback.clone();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let routes = routes_task.clone();
                let raw_routes = raw_routes_task.clone();
                let fallback = fallback_task.clone();
                tokio::spawn(async move {
                    // Read the whole request (headers, and the body its Content-Length names).
                    let Some(buf) = read_request(&mut stream).await else {
                        return;
                    };
                    let raw = String::from_utf8_lossy(&buf);
                    let req = parse_http_request(&raw);

                    // Raw handlers (full header control) take precedence, then plain handlers.
                    let (status, headers, body) = {
                        let raw_r = raw_routes.lock();
                        if let Some(handler) = raw_r.get(&req.path) {
                            handler(&req)
                        } else {
                            drop(raw_r);
                            let r = routes.lock();
                            if let Some(handler) = r.get(&req.path) {
                                let (status, content_type, body) = handler(&req);
                                (status, vec![("Content-Type".to_string(), content_type)], body)
                            } else {
                                let fb = fallback.lock();
                                if let Some(handler) = fb.as_ref() {
                                    let (status, content_type, body) = handler(&req);
                                    (
                                        status,
                                        vec![("Content-Type".to_string(), content_type)],
                                        body,
                                    )
                                } else {
                                    (
                                        404,
                                        vec![("Content-Type".to_string(), "text/plain".to_string())],
                                        "Not Found".to_string(),
                                    )
                                }
                            }
                        }
                    };

                    let mut header_block = String::new();
                    for (k, v) in &headers {
                        header_block.push_str(&format!("{k}: {v}\r\n"));
                    }
                    let response = format!(
                        "HTTP/1.1 {status} OK\r\n\
                         {header_block}\
                         Content-Length: {len}\r\n\
                         Connection: close\r\n\
                         \r\n\
                         {body}",
                        len = body.len()
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        Self {
            port,
            _handle: handle,
            routes,
            raw_routes,
            fallback,
        }
    }

    #[allow(dead_code)] // used only by test crates that need the raw port
    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    /// Register (or replace) a handler for the given exact path.
    pub fn register(&self, path: &str, handler: Handler) {
        self.routes.lock().insert(path.to_string(), handler);
    }

    /// Register (or replace) a RAW handler (full response-header control) for the given exact path.
    /// Raw handlers take precedence over plain [`Handler`]s on the same path.
    #[allow(dead_code)] // used only by test crates that need custom response headers (open-redirect)
    pub fn register_raw(&self, path: &str, handler: RawHandler) {
        self.raw_routes.lock().insert(path.to_string(), handler);
    }

    /// Register (or replace) the CATCH-ALL fallback handler used when no exact route matches — a
    /// TRUE soft-404-everything / blanket-echo-everything for the P108 oracle firing controls.
    #[allow(dead_code)] // used only by the v19 undoc-oracle test crate
    pub fn register_fallback(&self, handler: Handler) {
        *self.fallback.lock() = Some(handler);
    }
}

// ── Request parsing ───────────────────────────────────────────────────────────

/// Parse a minimal HTTP/1.1 request from raw bytes.
fn parse_http_request(raw: &str) -> FixtureRequest {
    let mut lines = raw.lines();

    // Request line: `METHOD /path?query HTTP/1.1`
    let request_line = lines.next().unwrap_or("");
    let mut rl_parts = request_line.splitn(3, ' ');
    let method = rl_parts.next().unwrap_or("GET").to_string();
    let full_path = rl_parts.next().unwrap_or("/").to_string();

    let (path, query) = match full_path.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (full_path, String::new()),
    };

    // Headers until blank line
    let mut headers: Vec<(String, String)> = Vec::new();
    for line in &mut lines {
        if line.is_empty() || line == "\r" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }

    // Body: everything after the header/body separator (small fixture requests only).
    let body = raw
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();

    FixtureRequest {
        method,
        path,
        query,
        headers,
        body,
    }
}

/// Backstop against a client that never finishes its request: not part of the normal path, which
/// ends when the request is complete.
const READ_BACKSTOP: Duration = Duration::from_secs(10);

/// Read one request: until the end of the headers (`\r\n\r\n`), then, when they carry
/// `Content-Length: N`, until N body bytes are in. A request that arrives in several segments is
/// read whole; `None` when the peer closes or errors before the headers end, or the backstop runs out.
async fn read_request<R: tokio::io::AsyncRead + Unpin>(stream: &mut R) -> Option<Vec<u8>> {
    let read = async {
        let mut buf: Vec<u8> = Vec::with_capacity(16384);
        let mut chunk = [0u8; 4096];
        let mut needed: Option<usize> = None; // total length once the headers are in
        loop {
            if needed.is_none()
                && let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
            {
                let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
                let body_len = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .and_then(|v| v.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                needed = Some(end + body_len);
            }
            if needed.is_some_and(|n| buf.len() >= n) {
                return Some(buf);
            }
            match stream.read(&mut chunk).await {
                Ok(0) | Err(_) => return None,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
        }
    };
    tokio::time::timeout(READ_BACKSTOP, read).await.ok().flatten()
}

/// Extract a named query parameter from a query string.
pub fn query_param(query: &str, name: &str) -> Option<String> {
    for pair in query.split('&') {
        match pair.split_once('=') {
            Some((k, v)) if k == name => return Some(v.to_string()),
            _ => {}
        }
    }
    None
}

// ── SMTC analyzer-spec outcome classification (F-2) ─────────────────────────────
//
// Two send-monopoly tests shell out to `smtc spec run`. The original code collapsed three real
// outcomes into two: a missing binary degraded gracefully, but a tool that ANSWERED WITH AN ERROR
// took the same branch as a reported violation and panicked with wording indistinguishable from a
// genuine send-monopoly breach. Observed 2026-08-29: a cold index made the daemon exceed its client
// read timeout after ~600s and the test failed as if the invariant were broken.
//
// A check that fails for the wrong reason trains people to ignore it, so the three outcomes are
// separated here. The ordering is load-bearing: a REPORTED FINDING IS DETECTED FIRST, so an
// unavailable tool can never mask a real violation.

/// How an SMTC analyzer-spec invocation actually turned out.
#[derive(Debug, PartialEq, Eq)]
#[allow(dead_code)] // not every test binary that includes `common` uses this
pub enum SpecOutcome {
    /// The spec ran and reported zero findings.
    Clean,
    /// The spec ran and reported at least one finding — a real invariant violation.
    Findings(String),
    /// The spec produced no verdict (absent binary, daemon timeout, cold index, crash).
    Unavailable(String),
}

/// Every count rendered before a `finding(s)` token, in order of appearance.
///
/// Scanning ALL occurrences is security-relevant, and this is the second time that lesson has been
/// paid for here. The original code used `combined.contains("0 finding(s)")`, which is ALSO true of
/// `"10 finding(s)"` — ten real violations read as clean. That was replaced by an integer read of
/// the FIRST occurrence, which carries its own masking hole: output where a zero count precedes a
/// non-zero one (a per-module breakdown, or a summary line before details) read as clean again.
/// Only looking at every count closes both.
#[allow(dead_code)]
fn finding_counts(combined: &str) -> Vec<String> {
    combined
        .match_indices(" finding(s)")
        .filter_map(|(idx, _)| {
            let digits: String = combined[..idx]
                .chars()
                .rev()
                .take_while(|c| c.is_ascii_digit())
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();
            if digits.is_empty() { None } else { Some(digits) }
        })
        .collect()
}

/// Default client-side bound on a spec invocation, in milliseconds, as a string for the child env.
///
/// The daemon self-limits at its own 100 000 ms deadline and returns an error frame; raising the
/// client wait does not lift that (verified 2026-09-01: `SMTC_CLIENT_TIMEOUT_MS=0` still returned
/// `error [timeout]` at 100 s). So the cost of an unanswerable analyser is ~100 s PER CALL, twice
/// per suite run. A maintainer who pays that learns to stop running the gate, which is exactly how a
/// project ends up with checks that only run when someone remembers.
///
/// 20 s is chosen to sit far above a warm answer and far below the daemon's own limit. It is a
/// reasoned number, not a measured one: the index has not been warm at any point in this work.
#[allow(dead_code)]
const DEFAULT_SPEC_TIMEOUT_MS: &str = "20000";

/// The bound to apply, honouring an operator override.
///
/// An explicit `SMTC_CLIENT_TIMEOUT_MS` always wins, including `0`, which the tool reads as "no
/// client bound". Someone debugging a genuinely slow analysis must be able to wait for it; this
/// default exists to stop an UNANSWERABLE call costing a hundred seconds, not to cap deliberate work.
/// Pure so it can be tested without mutating process environment. `std::env::set_var` is racy
/// across libtest's threads and unsafe in newer editions; a test that has to serialise the whole
/// binary to assert a default is a test people delete.
#[allow(dead_code)]
fn spec_timeout_from(env: Option<&str>) -> String {
    match env {
        Some(v) if !v.trim().is_empty() => v.to_string(),
        _ => DEFAULT_SPEC_TIMEOUT_MS.to_string(),
    }
}

#[allow(dead_code)]
fn spec_timeout_ms() -> String {
    spec_timeout_from(std::env::var("SMTC_CLIENT_TIMEOUT_MS").ok().as_deref())
}

/// Run the send-monopoly spec and classify the result.
///
/// This exists because the invocation was DUPLICATED in tests/idor_integration.rs and
/// tests/xss_integration.rs, each building its own `Command` with no bound at all. Two copies of an
/// external-process call is the same duplication this feature polices one directory over, and it
/// meant the bound had to be applied in two places or neither.
///
/// The bound cannot weaken the verdict: expiry produces no rendered count, so `classify_spec_output`
/// takes the Unavailable branch. A reported finding is still detected first, so a bounded wait can
/// never turn a violation into a clean result — it can only turn a long wait into an earlier
/// "cannot answer".
#[allow(dead_code)]
pub fn run_send_monopoly_spec() -> SpecOutcome {
    let spec =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(".smtc/analyzers/send-monopoly.yaml");
    match std::process::Command::new("smtc")
        .args(["spec", "run", "--spec-file"])
        .arg(&spec)
        .args(["--format", "pretty"])
        .env("SMTC_CLIENT_TIMEOUT_MS", spec_timeout_ms())
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
    {
        Ok(out) => {
            let combined = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            classify_spec_output(out.status.success(), &combined)
        }
        Err(_) => SpecOutcome::Unavailable("smtc not installed".to_string()),
    }
}

/// Classify an SMTC spec invocation. `exited_ok` is the process exit status; `combined` is stdout
/// and stderr concatenated.
#[allow(dead_code)]
pub fn classify_spec_output(exited_ok: bool, combined: &str) -> SpecOutcome {
    // (1) A rendered verdict always wins. Checking this FIRST is the security-relevant ordering:
    //     a body that reports findings is a violation even if it also carries error text.
    let counts = finding_counts(combined);
    if !counts.is_empty() {
        // ANY non-zero count is a violation, wherever it appears. Only an all-zero report is clean —
        // an earlier `0 finding(s)` must never mask a later non-zero one. A count too large to parse
        // is still a REPORTED count, so it fails toward violation.
        let violation = counts.iter().find(|d| !matches!(d.parse::<u64>(), Ok(0)));
        return match violation {
            None => SpecOutcome::Clean,
            Some(d) => SpecOutcome::Findings(format!(
                "{d} finding(s) reported by the send-monopoly spec"
            )),
        };
    }

    // (2) No verdict was rendered. An explicit tool-level error means the spec did not answer.
    let errored = combined.contains("\"ok\": false")
        || combined.contains("\"ok\":false")
        || combined.contains("\"error\"");
    if errored {
        return SpecOutcome::Unavailable(
            "smtc reported a tool-level error instead of a spec verdict".to_string(),
        );
    }

    // (3) A non-zero exit with no verdict is likewise no answer.
    if !exited_ok {
        return SpecOutcome::Unavailable("smtc exited non-zero without a verdict".to_string());
    }

    // (4) Exited cleanly but rendered nothing recognisable. Fail safe: this is NOT a clean bill.
    SpecOutcome::Unavailable("smtc produced no recognisable spec verdict".to_string())
}

// ── Report builders ───────────────────────────────────────────────────────────

/// An attack surface with nothing found, for every feature set. `AttackSurface` and `ScanReport`
/// have a field for each feature, so a test that wrote the struct literal broke in each build with a
/// feature it did not name. The literal is written here, once: a test starts from this and sets what
/// it checks (`let mut s = blank_surface(seed); s.pages = ...;`), and a field added for a new
/// feature is added here only.
pub fn blank_surface(seed: impl Into<String>) -> evocrawl::report::AttackSurface {
    evocrawl::report::AttackSurface {
        seed: seed.into(),
        stopped_reason: evocrawl::crawl::StopReason::Completed,
        pages: Vec::new(),
        forms: Vec::new(),
        endpoints: Vec::new(),
        discovered_endpoints: Vec::new(),
        evo: Default::default(),
        evo_fidelity: None,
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

/// A scan report over `surface` with no findings and every table empty, for every feature set; the
/// same reason as [`blank_surface`].
pub fn blank_report(surface: evocrawl::report::AttackSurface) -> evocrawl::detect::ScanReport {
    evocrawl::detect::ScanReport {
        surface,
        findings: Vec::new(),
        notes: Vec::new(),
        finding_fidelity: Vec::new(),
        coverage: Vec::new(),
        #[cfg(feature = "proto")]
        adapter_capabilities: Vec::new(),
        #[cfg(feature = "inject")]
        family_coverage: Vec::new(),
        #[cfg(feature = "discover")]
        discovered_operations: Vec::new(),
        #[cfg(feature = "discover")]
        discovery_links: Vec::new(),
        #[cfg(feature = "discover")]
        discovery_coverage: Vec::new(),
        #[cfg(feature = "proto-grpcweb-mutate")]
        grpcweb_mutate_status: Vec::new(),
        #[cfg(feature = "secretscan")]
        secret_coverage: Vec::new(),
    }
}

#[cfg(test)]
mod spec_outcome_tests {
    use super::{SpecOutcome, classify_spec_output};

    #[test]
    fn spec_zero_findings_is_clean() {
        assert_eq!(
            classify_spec_output(true, "send-monopoly: 0 finding(s)\n"),
            SpecOutcome::Clean
        );
    }

    #[test]
    fn spec_reported_findings_is_findings() {
        match classify_spec_output(true, "send-monopoly: 3 finding(s)\n") {
            SpecOutcome::Findings(detail) => assert!(detail.contains('3'), "detail: {detail}"),
            other => panic!("a reported violation must classify as Findings, got {other:?}"),
        }
    }

    /// The F-2 regression test. This exact body was recorded on 2026-08-29: a cold whole-workspace
    /// index made the daemon exceed the client read timeout. Before this change it reached the
    /// `0 finding(s)` assertion and panicked with wording indistinguishable from a real
    /// send-monopoly violation. It must now classify as Unavailable.
    #[test]
    fn spec_timeout_is_bounded_by_default() {
        assert_eq!(super::spec_timeout_from(None), "20000");
        assert_eq!(super::spec_timeout_from(Some("   ")), "20000");
    }

    #[test]
    fn spec_timeout_env_override_is_honoured() {
        // An explicit override always wins, including "0", which the tool reads as "no client
        // bound". Someone debugging a genuinely slow analysis must still be able to wait for it.
        assert_eq!(super::spec_timeout_from(Some("0")), "0");
        assert_eq!(super::spec_timeout_from(Some("120000")), "120000");
    }

    #[test]
    fn spec_expiry_is_unavailable_not_clean() {
        // The whole risk of bounding the wait: a cut-short check must never read as a passing one.
        let expired = r#"{"command":"smtc","error":{"code":"timeout","message":"the daemon did not reply within the client read timeout"}}"#;
        match classify_spec_output(false, expired) {
            SpecOutcome::Unavailable(_) => {}
            other => panic!("an expired call must be Unavailable, never {other:?}"),
        }
        // And a bound must not suppress a verdict that DID render before expiry.
        match classify_spec_output(false, "3 finding(s)\nerror [timeout]: gave up") {
            SpecOutcome::Findings(_) => {}
            other => panic!("a rendered finding must outrank expiry, got {other:?}"),
        }
    }

    #[test]
    fn spec_timeout_body_is_unavailable() {
        let body = r#"{
  "ok": false,
  "command": "smtc",
  "error": {
    "code": "timeout",
    "message": "the daemon did not reply within the client read timeout (a cold whole-workspace index can exceed it)."
  }
}"#;
        match classify_spec_output(false, body) {
            SpecOutcome::Unavailable(_) => {}
            other => panic!("a daemon timeout must not read as a violation, got {other:?}"),
        }
    }

    #[test]
    fn spec_nonzero_exit_without_findings_is_unavailable() {
        match classify_spec_output(false, "smtc: segmentation fault\n") {
            SpecOutcome::Unavailable(_) => {}
            other => panic!("a crashed tool is unavailable, not a violation, got {other:?}"),
        }
    }

    /// Adversarial regression for the substring bug in the code this replaced:
    /// `"10 finding(s)".contains("0 finding(s)")` is TRUE, so the old check read ten real
    /// violations as clean. Any count ending in zero would have slipped through.
    #[test]
    fn spec_ten_findings_is_not_clean() {
        match classify_spec_output(true, "send-monopoly: 10 finding(s)\n") {
            SpecOutcome::Findings(detail) => assert!(detail.contains("10"), "detail: {detail}"),
            other => panic!("10 findings must not read as clean, got {other:?}"),
        }
        // The same trap for any multiple of ten.
        for body in ["20 finding(s)", "100 finding(s)", "1230 finding(s)"] {
            assert!(
                matches!(classify_spec_output(true, body), SpecOutcome::Findings(_)),
                "{body} must classify as Findings"
            );
        }
    }

    /// Adversarial: a reported count too large to fit a u64 is still a REPORTED count. It must fail
    /// toward violation, never fall through to Unavailable, or a hostile tool could mask findings
    /// simply by reporting an absurd number of them.
    #[test]
    fn spec_unparseable_count_is_findings_not_unavailable() {
        let body = "send-monopoly: 99999999999999999999 finding(s)\n";
        match classify_spec_output(true, body) {
            SpecOutcome::Findings(_) => {}
            other => panic!("an unrepresentable count must not mask a finding, got {other:?}"),
        }
    }

    /// REGRESSION for the first-match masking hole: a zero count appearing BEFORE a non-zero one
    /// must not read as clean. Reproduced by adversarial re-run 2026-08-31; the previous
    /// implementation returned Clean for every case below.
    #[test]
    fn spec_zero_before_nonzero_is_findings() {
        for body in [
            "moduleA: 0 finding(s)\nmoduleB: 4 finding(s)",
            "total 0 finding(s)\n  detect/idor.rs:1 -> 2 finding(s)",
            "warning: x\n0 finding(s)\n7 finding(s)",
        ] {
            match classify_spec_output(true, body) {
                SpecOutcome::Findings(_) => {}
                other => panic!("a non-zero count after a zero one must be Findings, got {other:?} for {body:?}"),
            }
        }
        // ...and an all-zero report is still clean.
        assert_eq!(
            classify_spec_output(true, "a: 0 finding(s)\nb: 0 finding(s)"),
            SpecOutcome::Clean
        );
    }

    /// Unavailability must NEVER mask a real finding. A body that reports findings and also carries
    /// error text is a violation. If this ever regresses, a hostile or broken tool could hide a
    /// send-monopoly breach behind an error string.
    #[test]
    fn spec_findings_beat_error_text() {
        let body = "\"ok\": false\nsome error occurred\nsend-monopoly: 2 finding(s)\n";
        match classify_spec_output(false, body) {
            SpecOutcome::Findings(_) => {}
            other => panic!("findings must outrank unavailability, got {other:?}"),
        }
    }
}

#[cfg(test)]
mod read_request_tests {
    use super::{FixtureServer, read_request};
    use std::pin::Pin;
    use std::sync::Arc;
    use std::task::{Context, Poll};
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, ReadBuf};

    /// A reader that hands out one byte per read, as a request arriving in many segments would: the
    /// arrival is fixed by construction, no timing is involved.
    struct OneByteAtATime(std::io::Cursor<Vec<u8>>);

    impl AsyncRead for OneByteAtATime {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            let mut one = [0u8; 1];
            let n = std::io::Read::read(&mut self.0, &mut one)?;
            buf.put_slice(&one[..n]);
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn a_request_that_arrives_byte_by_byte_is_read_whole() {
        let request = b"GET /p0?x=1 HTTP/1.1\r\nHost: h\r\n\r\n".to_vec();
        let mut reader = OneByteAtATime(std::io::Cursor::new(request.clone()));
        assert_eq!(read_request(&mut reader).await, Some(request));
    }

    #[tokio::test]
    async fn a_post_body_after_the_headers_is_read_to_its_content_length() {
        let request =
            b"POST /p HTTP/1.1\r\nHost: h\r\ncontent-length: 11\r\n\r\n{\"a\":\"bcd\"}".to_vec();
        let mut reader = OneByteAtATime(std::io::Cursor::new(request.clone()));
        assert_eq!(read_request(&mut reader).await, Some(request));
    }

    #[tokio::test]
    async fn a_request_larger_than_the_first_buffer_is_read_whole() {
        let body = "x".repeat(40_000);
        let request =
            format!("POST /p HTTP/1.1\r\nContent-Length: {}\r\n\r\n{body}", body.len()).into_bytes();
        let mut reader = std::io::Cursor::new(request.clone());
        assert_eq!(read_request(&mut reader).await, Some(request));
    }

    #[tokio::test]
    async fn a_request_with_no_body_returns_without_waiting_for_the_close() {
        // the duplex stream stays open: only the end of the headers can end the read
        let (mut client, mut server) = tokio::io::duplex(1024);
        client.write_all(b"GET / HTTP/1.1\r\nHost: h\r\n\r\n").await.unwrap();
        let got = read_request(&mut server).await.unwrap();
        assert!(got.ends_with(b"\r\n\r\n"));
    }

    /// Through the server, over loopback: the request is written in two writes, split across the
    /// header boundary, and the body in a third; the routed response carries the whole body.
    #[tokio::test]
    async fn the_server_routes_a_request_written_in_parts() {
        let server = FixtureServer::new().await;
        server.register(
            "/parts",
            Arc::new(|req| (200, "text/plain".to_string(), format!("{}|{}", req.method, req.body))),
        );
        let mut s = tokio::net::TcpStream::connect(("127.0.0.1", server.port())).await.unwrap();
        s.write_all(b"POST /parts HTTP/1.1\r\nHost: h\r\nContent-Le").await.unwrap();
        s.flush().await.unwrap();
        s.write_all(b"ngth: 5\r\n\r\nab").await.unwrap();
        s.flush().await.unwrap();
        s.write_all(b"cde").await.unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        assert!(out.starts_with("HTTP/1.1 200"), "{out}");
        assert!(out.ends_with("POST|abcde"), "{out}");
    }
}
