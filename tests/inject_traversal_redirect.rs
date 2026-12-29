//! v7.0 Phase 42 — open-redirect + path-traversal oracle integration tests (REDIR-01, TRAV-01).
//!
//! Gated on `inject` (a default `cargo test` sees zero tests here → default build untouched).
//! Net-free: every probe rides the in-process `FixtureServer` through the gated `Harness::inject`
//! door. Fixtures URL-decode the injected query value (the harness `append_pair` percent-encodes it)
//! and emulate a redirecting / file-serving / error / echo app to exercise each oracle and its firing
//! negative controls.

#![cfg(feature = "inject")]

mod common;

use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use url::Url;

use evocrawl::capability::CapabilityStatus;
use evocrawl::crawl::StopReason;
use evocrawl::detect::candidate::{Candidate, CandidateExtractor, Locus};
use evocrawl::detect::harness::{Harness, Identity, ScanConfig};
use evocrawl::detect::open_redirect::OpenRedirectDetector;
use evocrawl::detect::path_traversal::PathTraversalDetector;
use evocrawl::detect::Detector;
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::report::{AttackSurface, PageEntry};
use evocrawl::scope::Scope;

use common::FixtureServer;

/// URL-decode a named query param from a raw query string (the harness percent-encodes values).
fn decoded_param(query: &str, name: &str) -> Option<String> {
    url::form_urlencoded::parse(query.as_bytes())
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.into_owned())
}

fn harness_for(server: &FixtureServer) -> Harness {
    let seed = Url::parse(&server.base_url()).unwrap();
    let scope = Scope::new(&seed, &[], &[], &[]);
    let budget = 1000usize;
    let config = Arc::new(ScanConfig {
        scope,
        allow_destructive: false,
        destructive_blocklist: vec![],
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(budget)),
        budget_max: budget,
    });
    let identity = Arc::new(Identity::anonymous().unwrap());
    Harness { config, identity }
}

fn query_candidate(url: &str, param: &str) -> Candidate {
    Candidate {
        method: "GET".to_string(),
        url: url.to_string(),
        locus: Locus::QueryParam(param.to_string()),
        endpoint_template: url.to_string(),
    }
}

// ── open-redirect ─────────────────────────────────────────────────────────────

/// SC1: a server 3xx whose `Location` is the attacker-controlled off-origin canary → FIRM finding
/// (`kind:"open-redirect"` / CWE-601) + a Supported coverage row.
#[tokio::test]
async fn open_redirect_fires_on_offorigin_location_header() {
    let server = FixtureServer::new().await;
    // Vulnerable redirector: echoes the `next` param verbatim into a 302 Location.
    server.register_raw(
        "/go",
        Arc::new(|req| {
            let next = decoded_param(&req.query, "next").unwrap_or_default();
            (302, vec![("Location".to_string(), next)], String::new())
        }),
    );
    let url = format!("{}/go?next=x", server.base_url());
    let harness = harness_for(&server);
    let det = OpenRedirectDetector::new();

    let findings = det.run(&query_candidate(&url, "next"), &harness).await.unwrap();
    assert_eq!(findings.len(), 1, "off-origin Location must fire");
    let f = &findings[0];
    assert_eq!(f.kind, "open-redirect");
    assert_eq!(f.cwe, Some(601));
    assert!(f.evidence.contains(".invalid"), "evidence cites the off-origin canary host: {}", f.evidence);
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::Supported);
}

/// SC1: an off-origin `<meta http-equiv=refresh>` target also confirms FIRM.
#[tokio::test]
async fn open_redirect_fires_on_meta_refresh() {
    let server = FixtureServer::new().await;
    server.register(
        "/meta",
        Arc::new(|req| {
            let next = decoded_param(&req.query, "url").unwrap_or_default();
            let body = format!(
                "<html><head><meta http-equiv=\"refresh\" content=\"0;url={next}\"></head></html>"
            );
            (200, "text/html".to_string(), body)
        }),
    );
    let url = format!("{}/meta?url=x", server.base_url());
    let harness = harness_for(&server);
    let det = OpenRedirectDetector::new();
    let findings = det.run(&query_candidate(&url, "url"), &harness).await.unwrap();
    assert_eq!(findings.len(), 1, "off-origin meta-refresh must fire");
    assert_eq!(findings[0].kind, "open-redirect");
}

/// SC1/SC4 negative control: a same-origin RELATIVE Location MUST NOT fire.
#[tokio::test]
async fn open_redirect_same_origin_relative_does_not_fire() {
    let server = FixtureServer::new().await;
    server.register_raw(
        "/go",
        Arc::new(|_req| {
            // Always redirects to a fixed same-origin path, ignoring the param.
            (302, vec![("Location".to_string(), "/dashboard".to_string())], String::new())
        }),
    );
    let url = format!("{}/go?next=x", server.base_url());
    let harness = harness_for(&server);
    let det = OpenRedirectDetector::new();
    let findings = det.run(&query_candidate(&url, "next"), &harness).await.unwrap();
    assert!(findings.is_empty(), "a same-origin relative redirect must not fire");
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::NotObserved);
}

/// SC1/SC4 negative control: a same-origin ABSOLUTE Location MUST NOT fire.
#[tokio::test]
async fn open_redirect_same_origin_absolute_does_not_fire() {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    let loc = format!("{base}/next");
    server.register_raw(
        "/go",
        Arc::new(move |_req| (302, vec![("Location".to_string(), loc.clone())], String::new())),
    );
    let url = format!("{base}/go?next=x");
    let harness = harness_for(&server);
    let det = OpenRedirectDetector::new();
    let findings = det.run(&query_candidate(&url, "next"), &harness).await.unwrap();
    assert!(findings.is_empty(), "a same-origin absolute redirect must not fire");
}

/// SC1: a JS-navigation reflection is reported `DiscoveryOnly` (needs the opt-in browser) and emits
/// NO finding — never a fabricated redirect.
#[tokio::test]
async fn open_redirect_js_navigation_is_discovery_only() {
    let server = FixtureServer::new().await;
    server.register(
        "/jsgo",
        Arc::new(|req| {
            let next = decoded_param(&req.query, "next").unwrap_or_default();
            let body = format!("<html><body><script>location='{next}'</script></body></html>");
            (200, "text/html".to_string(), body)
        }),
    );
    let url = format!("{}/jsgo?next=x", server.base_url());
    let harness = harness_for(&server);
    let det = OpenRedirectDetector::new();
    let findings = det.run(&query_candidate(&url, "next"), &harness).await.unwrap();
    assert!(findings.is_empty(), "JS-nav must NOT be reported as a firm finding");
    assert_eq!(
        det.family_coverage()[0].status,
        CapabilityStatus::DiscoveryOnly,
        "JS-nav must be reported DiscoveryOnly, never fabricated and never clean"
    );
}

// ── path traversal ─────────────────────────────────────────────────────────────

/// SC2: a traversal payload reaching `/etc/passwd` → FIRM on the line-anchored `^root:.*:0:0:`
/// signature (`kind:"path-traversal"` / CWE-22) + a Supported coverage row.
#[tokio::test]
async fn traversal_fires_on_passwd_signature() {
    let server = FixtureServer::new().await;
    // Vulnerable file reader: serves /etc/passwd content when the decoded path references passwd.
    server.register(
        "/download",
        Arc::new(|req| {
            let file = decoded_param(&req.query, "file").unwrap_or_default();
            if file.contains("passwd") {
                (200, "text/plain".to_string(),
                 "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n".to_string())
            } else {
                (200, "text/html".to_string(), format!("<p>ok: {file}</p>"))
            }
        }),
    );
    let url = format!("{}/download?file=x", server.base_url());
    let harness = harness_for(&server);
    let det = PathTraversalDetector::new();
    let findings = det.run(&query_candidate(&url, "file"), &harness).await.unwrap();
    assert_eq!(findings.len(), 1, "traversal must fire on the passwd signature");
    let f = &findings[0];
    assert_eq!(f.kind, "path-traversal");
    assert_eq!(f.cwe, Some(22));
    assert!(f.evidence.contains("differential"), "evidence attests the baseline differential: {}", f.evidence);
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::Supported);
}

/// SC2: a Windows `win.ini` traversal → FIRM on the `[fonts]`/`[extensions]` section signature.
#[tokio::test]
async fn traversal_fires_on_winini_signature() {
    let server = FixtureServer::new().await;
    server.register(
        "/download",
        Arc::new(|req| {
            let file = decoded_param(&req.query, "file").unwrap_or_default();
            if file.contains("win.ini") {
                (200, "text/plain".to_string(),
                 "; for 16-bit app support\n[fonts]\n[extensions]\n[mci extensions]\n".to_string())
            } else {
                (200, "text/html".to_string(), format!("<p>ok: {file}</p>"))
            }
        }),
    );
    let url = format!("{}/download?file=x", server.base_url());
    let harness = harness_for(&server);
    let det = PathTraversalDetector::new();
    let findings = det.run(&query_candidate(&url, "file"), &harness).await.unwrap();
    assert_eq!(findings.len(), 1, "traversal must fire on the win.ini signature");
    assert_eq!(findings[0].kind, "path-traversal");
}

/// SC4 negative control: an error page that QUOTES the traversal path (but serves no file content)
/// MUST NOT fire — the signature is line-anchored structured content, not the path text.
#[tokio::test]
async fn traversal_error_page_quoting_path_does_not_fire() {
    let server = FixtureServer::new().await;
    server.register(
        "/download",
        Arc::new(|req| {
            let file = decoded_param(&req.query, "file").unwrap_or_default();
            // Quotes the attacker path verbatim in an error — no /etc/passwd structure.
            (404, "text/html".to_string(), format!("<h1>Error</h1><p>File not found: {file}</p>"))
        }),
    );
    let url = format!("{}/download?file=x", server.base_url());
    let harness = harness_for(&server);
    let det = PathTraversalDetector::new();
    let findings = det.run(&query_candidate(&url, "file"), &harness).await.unwrap();
    assert!(findings.is_empty(), "an error page quoting the path must not fire");
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::NotObserved);
}

/// SC2/SC4 negative control: a param that merely reflects its value MUST NOT fire.
#[tokio::test]
async fn traversal_reflect_only_does_not_fire() {
    let server = FixtureServer::new().await;
    server.register(
        "/download",
        Arc::new(|req| {
            let file = decoded_param(&req.query, "file").unwrap_or_default();
            (200, "text/html".to_string(), format!("<p>you requested: {file}</p>"))
        }),
    );
    let url = format!("{}/download?file=x", server.base_url());
    let harness = harness_for(&server);
    let det = PathTraversalDetector::new();
    let findings = det.run(&query_candidate(&url, "file"), &harness).await.unwrap();
    assert!(findings.is_empty(), "a reflect-only param must not fire");
}

/// SC2 differential: an endpoint whose BENIGN baseline already carries the passwd signature (a docs
/// page legitimately showing /etc/passwd) MUST NOT fire — the signature is not attributable to
/// traversal.
#[tokio::test]
async fn traversal_baseline_containing_signature_does_not_fire() {
    let server = FixtureServer::new().await;
    server.register(
        "/docs",
        Arc::new(|_req| {
            // ALWAYS serves the passwd example, even for the benign baseline token.
            (200, "text/plain".to_string(),
             "Example passwd line:\nroot:x:0:0:root:/root:/bin/bash\n".to_string())
        }),
    );
    let url = format!("{}/docs?file=x", server.base_url());
    let harness = harness_for(&server);
    let det = PathTraversalDetector::new();
    let findings = det.run(&query_candidate(&url, "file"), &harness).await.unwrap();
    assert!(findings.is_empty(), "a signature present in the benign baseline must not fire (differential)");
}

// ── [RT:B2] detector-local candidate widening ──────────────────────────────────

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

/// SC3 [RT:B2]: the traversal detector widens path-segment candidates in its OWN `candidates()`.
/// The shared `CandidateExtractor::extract` still yields ONLY id-like path segments (+ all query
/// params) — its shipped behavior is unchanged — while the traversal `candidates()` is a strict
/// superset adding every non-id path segment.
#[test]
fn traversal_widens_path_segments_without_touching_shared_extractor() {
    let surface = surface_from_urls(
        "http://example.com/",
        &[
            "http://example.com/files/report/data.txt?view=1",
            "http://example.com/items/42",
        ],
    );

    // Shared extractor: shipped behavior — query params + id-like path segments only.
    let base: Vec<String> = CandidateExtractor::extract(&surface)
        .iter()
        .map(|c| c.locus.key())
        .collect();
    // The only path segment the shipped extractor emits is the id-like `42` (index 1 of /items/42).
    let base_path_segs: Vec<&String> = base.iter().filter(|k| k.starts_with("p:")).collect();
    assert_eq!(base_path_segs, vec!["p:1"], "shipped extractor path-segments unchanged (id-like only)");
    assert!(base.contains(&"q:view".to_string()), "shipped extractor still yields the query param");

    // Traversal detector: strict superset adding EVERY non-id path segment.
    let det = PathTraversalDetector::new();
    let wide: Vec<(String, String)> = det
        .candidates(&surface)
        .iter()
        .map(|c| (c.url.clone(), c.locus.key()))
        .collect();
    // Every shipped candidate is preserved.
    for c in CandidateExtractor::extract(&surface) {
        assert!(
            wide.iter().any(|(u, k)| *u == c.url && *k == c.locus.key()),
            "widened set must preserve shipped candidate {}:{}",
            c.url,
            c.locus.key()
        );
    }
    // The widened set adds the NON-id path segments the shipped extractor skips.
    let page1 = "http://example.com/files/report/data.txt?view=1";
    for idx in ["p:0", "p:1", "p:2"] {
        assert!(
            wide.iter().any(|(u, k)| u == page1 && k == idx),
            "traversal candidates must widen to non-id path segment {idx} on page1"
        );
    }
    // Strictly wider than the shared extractor.
    assert!(
        det.candidates(&surface).len() > CandidateExtractor::extract(&surface).len(),
        "traversal candidate set must be a strict superset"
    );
}
