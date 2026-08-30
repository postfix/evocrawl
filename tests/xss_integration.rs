//! Integration tests for the Phase-11 XSS detector (XSS-01..04, ENGINE-04b, CWE-79).
//!
//! All tests are deterministic and in-process (`FixtureServer` — no external network).
//! Vulnerable fixture endpoints are registered here via `server.register(...)`; the shared
//! `tests/common/mod.rs` is NOT edited.

mod common;

use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use parking_lot::Mutex;
use url::Url;

use evocrawl::crawl::StopReason;
use evocrawl::detect::harness::{Harness, Identity, ScanConfig};
use evocrawl::detect::xss::XssDetector;
use evocrawl::detect::{DetectorRegistry, run_scan};
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::report::{AttackSurface, PageEntry};
use evocrawl::scope::Scope;

use common::{FixtureRequest, FixtureServer};

// ── Helpers ───────────────────────────────────────────────────────────────────

/// URL-decode the `q` query parameter (a real reflection sink decodes before rendering).
fn decoded_q(query: &str) -> String {
    url::form_urlencoded::parse(query.as_bytes())
        .find(|(k, _)| k == "q")
        .map(|(_, v)| v.into_owned())
        .unwrap_or_default()
}

/// HTML-encode the five significant characters (matches the `/xss-encoded` control contract).
fn html_encode(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Build a minimal AttackSurface from a list of page URLs.
fn surface_from_urls(seed: &str, pages: &[&str]) -> AttackSurface {
    AttackSurface {
        seed: seed.to_string(),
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
        pages: pages
            .iter()
            .map(|u| PageEntry {
                url: u.to_string(),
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
    }
}

/// Default ScanConfig for the given scope, unlimited-ish budget, no rate limiting.
fn scan_config(scope: Scope, budget: usize) -> Arc<ScanConfig> {
    Arc::new(ScanConfig {
        scope,
        allow_destructive: false,
        destructive_blocklist: vec![],
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(budget)),
        budget_max: budget,
    })
}

/// Register the reflected-XSS fixtures on `server`.
fn register_reflect_fixtures(server: &FixtureServer) {
    // HTML-text sink.
    server.register(
        "/xss-reflect",
        Arc::new(|req: &FixtureRequest| {
            let q = decoded_q(&req.query);
            (
                200,
                "text/html".to_string(),
                format!("<html><body><p>{q}</p></body></html>"),
            )
        }),
    );
    // Quoted-attribute sink.
    server.register(
        "/xss-attr",
        Arc::new(|req: &FixtureRequest| {
            let q = decoded_q(&req.query);
            (
                200,
                "text/html".to_string(),
                format!("<html><body><input value=\"{q}\"></body></html>"),
            )
        }),
    );
    // Script-string sink.
    server.register(
        "/xss-script",
        Arc::new(|req: &FixtureRequest| {
            let q = decoded_q(&req.query);
            (
                200,
                "text/html".to_string(),
                format!("<html><body><script>var x='{q}';</script></body></html>"),
            )
        }),
    );
    // Encoded negative controls (one per context).
    server.register(
        "/xss-encoded",
        Arc::new(|req: &FixtureRequest| {
            let q = html_encode(&decoded_q(&req.query));
            (
                200,
                "text/html".to_string(),
                format!("<html><body><p>{q}</p></body></html>"),
            )
        }),
    );
    server.register(
        "/xss-attr-encoded",
        Arc::new(|req: &FixtureRequest| {
            let q = html_encode(&decoded_q(&req.query));
            (
                200,
                "text/html".to_string(),
                format!("<html><body><input value=\"{q}\"></body></html>"),
            )
        }),
    );
    server.register(
        "/xss-script-encoded",
        Arc::new(|req: &FixtureRequest| {
            let q = html_encode(&decoded_q(&req.query));
            (
                200,
                "text/html".to_string(),
                format!("<html><body><script>var x='{q}';</script></body></html>"),
            )
        }),
    );
}

/// Run the XSS detector (reflected pass) against a single page URL; return findings.
async fn scan_reflected(
    server: &FixtureServer,
    page_url: &str,
) -> Vec<evocrawl::detect::findings::Finding> {
    let seed = Url::parse(&server.base_url()).unwrap();
    let scope = Scope::new(&seed, &[], &[], &[]);
    let surface = surface_from_urls(&server.base_url(), &[page_url]);
    let config = scan_config(scope, 100);
    let identity = Arc::new(Identity::anonymous().unwrap());

    let mut registry = DetectorRegistry::new();
    registry.register(Box::new(XssDetector::new()));

    run_scan(surface, registry, config, identity)
        .await
        .unwrap()
        .findings
}

// ── Test 1: HTML-text context fires (Firm, structural) ──────────────────────────

#[tokio::test]
async fn reflected_xss_html_text_context_fires() {
    let server = FixtureServer::new().await;
    register_reflect_fixtures(&server);
    let url = format!("{}/xss-reflect?q=seed", server.base_url());

    let findings = scan_reflected(&server, &url).await;
    assert_eq!(findings.len(), 1, "expected exactly one XSS finding");
    let f = &findings[0];
    assert_eq!(f.kind, "xss");
    assert_eq!(f.cwe, Some(79));
    assert_eq!(f.confidence, evocrawl::detect::findings::Confidence::Firm);
    assert_eq!(f.severity, evocrawl::detect::findings::Severity::High);
    assert!(
        f.evidence.contains("html-text"),
        "context label: {}",
        f.evidence
    );
}

// ── Test 2: quoted-attribute context fires ──────────────────────────────────────

#[tokio::test]
async fn reflected_xss_quoted_attr_context_fires() {
    let server = FixtureServer::new().await;
    register_reflect_fixtures(&server);
    let url = format!("{}/xss-attr?q=seed", server.base_url());

    let findings = scan_reflected(&server, &url).await;
    assert_eq!(findings.len(), 1, "expected exactly one XSS finding");
    let f = &findings[0];
    assert_eq!(f.kind, "xss");
    assert_eq!(f.confidence, evocrawl::detect::findings::Confidence::Firm);
    assert!(
        f.evidence.contains("attr-double"),
        "context label: {}",
        f.evidence
    );
}

// ── Test 3: script-string context fires ─────────────────────────────────────────

#[tokio::test]
async fn reflected_xss_script_string_context_fires() {
    let server = FixtureServer::new().await;
    register_reflect_fixtures(&server);
    let url = format!("{}/xss-script?q=seed", server.base_url());

    let findings = scan_reflected(&server, &url).await;
    assert_eq!(findings.len(), 1, "expected exactly one XSS finding");
    let f = &findings[0];
    assert_eq!(f.kind, "xss");
    assert_eq!(f.confidence, evocrawl::detect::findings::Confidence::Firm);
    assert!(
        f.evidence.contains("script-string"),
        "context label: {}",
        f.evidence
    );
}

// ── Test 4: encoded HTML-text control → NO finding (XSS-02 FP control) ───────────

#[tokio::test]
async fn reflected_xss_encoded_no_finding() {
    let server = FixtureServer::new().await;
    register_reflect_fixtures(&server);
    let url = format!("{}/xss-encoded?q=seed", server.base_url());

    let findings = scan_reflected(&server, &url).await;
    assert!(
        findings.is_empty(),
        "encoded sink must NOT fire (structural oracle): {findings:?}"
    );
}

// ── Test 5: each context has a negative control (attr + script encoded) ──────────

#[tokio::test]
async fn each_context_has_negative_control() {
    let server = FixtureServer::new().await;
    register_reflect_fixtures(&server);

    for path in ["/xss-encoded", "/xss-attr-encoded", "/xss-script-encoded"] {
        let url = format!("{}{}?q=seed", server.base_url(), path);
        let findings = scan_reflected(&server, &url).await;
        assert!(
            findings.is_empty(),
            "encoded control {path} must yield no finding, got {findings:?}"
        );
    }
}

// ── Test 6: stored XSS end-to-end (inject at write, observe at read) ─────────────

#[tokio::test]
async fn stored_xss_end_to_end() {
    let server = FixtureServer::new().await;

    // Shared store behind the write/read pair.
    let store: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    let write_store = store.clone();
    server.register(
        "/xss-stored-write",
        Arc::new(move |req: &FixtureRequest| {
            let q = decoded_q(&req.query);
            *write_store.lock() = q;
            (200, "text/html".to_string(), "stored".to_string())
        }),
    );
    let read_store = store.clone();
    server.register(
        "/xss-stored-read",
        Arc::new(move |_req: &FixtureRequest| {
            let stored = read_store.lock().clone();
            (
                200,
                "text/html".to_string(),
                format!("<html><body><p>{stored}</p></body></html>"),
            )
        }),
    );

    let write_url = format!("{}/xss-stored-write?q=seed", server.base_url());
    let read_url = format!("{}/xss-stored-read", server.base_url());

    let seed = Url::parse(&server.base_url()).unwrap();
    let scope = Scope::new(&seed, &[], &[], &[]);
    let surface = surface_from_urls(&server.base_url(), &[&write_url, &read_url]);
    let config = scan_config(scope, 100);
    let identity = Arc::new(Identity::anonymous().unwrap());
    let harness = Harness { config, identity };

    let detector = XssDetector::new();
    let findings = detector.stored_pass(&surface, &harness).await.unwrap();

    assert_eq!(
        findings.len(),
        1,
        "expected one stored-XSS finding, got {findings:?}"
    );
    let f = &findings[0];
    assert_eq!(f.kind, "xss");
    assert_eq!(f.cwe, Some(79));
    assert_eq!(f.confidence, evocrawl::detect::findings::Confidence::Firm);
    assert_eq!(f.param, "q");
    // Both the injection-point and the observation-point are recorded.
    assert!(
        f.evidence.contains("xss-stored-write"),
        "evidence must record injection point: {}",
        f.evidence
    );
    assert!(
        f.evidence.contains("xss-stored-read"),
        "evidence must record observation point: {}",
        f.evidence
    );
}

// ── Test 7: dedup per (endpoint, param, context) ────────────────────────────────

#[tokio::test]
async fn xss_dedup_same_endpoint_param_context() {
    let server = FixtureServer::new().await;
    register_reflect_fixtures(&server);

    // Two concrete URLs collapsing to the same endpoint template + param + context.
    let u1 = format!("{}/xss-reflect?q=aaa", server.base_url());
    let u2 = format!("{}/xss-reflect?q=bbb", server.base_url());

    let seed = Url::parse(&server.base_url()).unwrap();
    let scope = Scope::new(&seed, &[], &[], &[]);
    let surface = surface_from_urls(&server.base_url(), &[&u1, &u2]);
    let config = scan_config(scope, 100);
    let identity = Arc::new(Identity::anonymous().unwrap());

    let mut registry = DetectorRegistry::new();
    registry.register(Box::new(XssDetector::new()));

    let report = run_scan(surface, registry, config, identity).await.unwrap();
    assert_eq!(
        report.findings.len(),
        1,
        "same (endpoint,param,context) must dedup to one finding, got {:?}",
        report.findings
    );
}

// ── Test 8: send-monopoly still holds (SMTC spec + text scan of xss.rs) ──────────

#[test]
fn send_monopoly_still_holds() {
    // (a) Direct, deterministic text-scan backstop: xss.rs must not reach reqwest.
    let xss = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/detect/xss.rs");
    let source = std::fs::read_to_string(&xss).expect("read src/detect/xss.rs");
    for (n, line) in source.lines().enumerate() {
        let s = line.trim();
        if s.starts_with("//") || s.starts_with('*') {
            continue;
        }
        assert!(
            !(s.contains("reqwest")
                || s.contains(".send().await")
                || s.contains(".execute().await")),
            "send-monopoly violated in xss.rs:{}: {s}",
            n + 1
        );
    }

    // (b) SMTC send-monopoly spec must report 0 findings. Three outcomes, not two: a spec that
    // cannot answer (absent binary, cold index, daemon timeout) reports itself unavailable and does
    // NOT masquerade as a violation. A reported finding still fails, and is detected first so
    // unavailability can never mask one. The text-scan backstop above plus review03 in
    // sec_regression.rs remain the load-bearing enforcement when the spec is unavailable.
    let spec =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(".smtc/analyzers/send-monopoly.yaml");
    let outcome = match std::process::Command::new("smtc")
        .args(["spec", "run", "--spec-file"])
        .arg(&spec)
        .args(["--format", "pretty"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
    {
        Ok(out) => {
            let combined = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            common::classify_spec_output(out.status.success(), &combined)
        }
        Err(_) => common::SpecOutcome::Unavailable("smtc not installed".to_string()),
    };
    match outcome {
        common::SpecOutcome::Clean => {}
        common::SpecOutcome::Findings(detail) => {
            panic!("send-monopoly SMTC spec reported findings: {detail}")
        }
        common::SpecOutcome::Unavailable(reason) => {
            eprintln!(
                "send-monopoly spec SKIPPED: {reason}; \
                 relying on text-scan + review03 for send-monopoly"
            );
        }
    }
}
