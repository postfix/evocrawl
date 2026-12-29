//! v7.0 Phase 44 — header / host injection oracle integration tests (HDR-01, honestly DEGRADED).
//!
//! Gated on `inject` (a default `cargo test` sees zero tests here → default build untouched).
//! Net-free: every probe rides the in-process `FixtureServer` through the gated `Harness::inject`
//! door. Fixtures use `common::register_raw` (full response-header control) to emit a real split
//! Set-Cookie / body-split (CWE-113) and to reflect a spoofed Host into an absolute link (CWE-644),
//! plus the firing negative controls (benign body-text reflection; a non-decoding server).

#![cfg(feature = "inject")]

mod common;

use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use url::Url;

use evocrawl::capability::CapabilityStatus;
use evocrawl::detect::candidate::{Candidate, Locus};
use evocrawl::detect::harness::{Harness, Identity, ScanConfig};
use evocrawl::detect::header_injection::HeaderInjectionDetector;
use evocrawl::detect::Detector;
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::scope::Scope;

use common::FixtureServer;

/// URL-decode a named query param from a raw query string (the harness percent-encodes values).
fn decoded_param(query: &str, name: &str) -> Option<String> {
    url::form_urlencoded::parse(query.as_bytes())
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.into_owned())
}

/// Raw (still percent-encoded) value of a named query param — for the non-decoding negative control.
fn raw_param(query: &str, name: &str) -> Option<String> {
    for pair in query.split('&') {
        let mut it = pair.splitn(2, '=');
        if it.next() == Some(name) {
            return Some(it.next().unwrap_or_default().to_string());
        }
    }
    None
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

fn header_candidate(url: &str, name: &str) -> Candidate {
    Candidate {
        method: "GET".to_string(),
        url: url.to_string(),
        locus: Locus::Header {
            name: name.to_string(),
        },
        endpoint_template: url.to_string(),
    }
}

// ── Sub-oracle A: host-header reflection (CWE-644) ──────────────────────────────

/// SC1: a spoofed `X-Forwarded-Host` reflected into a server-generated absolute `<a href>` fires a
/// Firm `kind:"host-injection"` / CWE-644 finding.
#[tokio::test]
async fn host_reflection_fires_on_absolute_link() {
    let server = FixtureServer::new().await;
    // Vulnerable app: builds a password-reset link off the (attacker-controlled) X-Forwarded-Host.
    server.register_raw(
        "/reset",
        Arc::new(|req| {
            let xfh = req
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("x-forwarded-host"))
                .map(|(_, v)| v.clone())
                .unwrap_or_default();
            let body = format!(
                "<html><body>Reset here: <a href=\"https://{xfh}/reset?t=abc\">link</a></body></html>"
            );
            (200, vec![("Content-Type".to_string(), "text/html".to_string())], body)
        }),
    );

    let harness = harness_for(&server);
    let det = HeaderInjectionDetector::new();
    let cand = header_candidate(&format!("{}/reset", server.base_url()), "X-Forwarded-Host");
    let findings = det.run(&cand, &harness).await.unwrap();

    assert_eq!(findings.len(), 1, "host reflection into an absolute link must fire");
    let f = &findings[0];
    assert_eq!(f.kind, "host-injection");
    assert_eq!(f.cwe, Some(644));
    assert!(matches!(f.severity, evocrawl::detect::findings::Severity::Medium));
    assert!(matches!(f.confidence, evocrawl::detect::findings::Confidence::Firm));
    // Ships Degraded (SC2).
    let cov = det.family_coverage();
    assert_eq!(cov[0].family, "host-injection");
    assert_eq!(cov[0].status, CapabilityStatus::Degraded);
    assert_eq!(cov[0].status.as_str(), "degraded");
}

/// SC4 negative control: the canary appears only as inert body text (not a URL host) → NO finding.
#[tokio::test]
async fn benign_host_reflection_as_body_text_does_not_fire() {
    let server = FixtureServer::new().await;
    server.register_raw(
        "/profile",
        Arc::new(|req| {
            let xfh = req
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("x-forwarded-host"))
                .map(|(_, v)| v.clone())
                .unwrap_or_default();
            // Reflected as inert text — NOT into any absolute URL.
            let body = format!("<html><body><p>Seen host: {xfh} (ignored; base URL is configured)</p></body></html>");
            (200, vec![("Content-Type".to_string(), "text/html".to_string())], body)
        }),
    );

    let harness = harness_for(&server);
    let det = HeaderInjectionDetector::new();
    let cand = header_candidate(&format!("{}/profile", server.base_url()), "X-Forwarded-Host");
    let findings = det.run(&cand, &harness).await.unwrap();
    assert!(findings.is_empty(), "benign body-text reflection must not fire: {findings:?}");
    // Still Degraded (probed), never Supported/NotObserved.
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::Degraded);
}

// ── Sub-oracle B: CRLF response splitting (CWE-113) ─────────────────────────────

/// SC1: a param value reflected verbatim into a response header, with an injected CRLF that produces
/// a distinct retained `Set-Cookie`, fires a Firm `kind:"header-injection"` / CWE-113 finding.
#[tokio::test]
async fn crlf_set_cookie_split_fires() {
    let server = FixtureServer::new().await;
    // Vulnerable app: decodes `p` and reflects it VERBATIM into a response header value → splits.
    server.register_raw(
        "/redir",
        Arc::new(|req| {
            let v = decoded_param(&req.query, "p").unwrap_or_default();
            (
                200,
                vec![
                    ("X-Reflect".to_string(), v),
                    ("Content-Type".to_string(), "text/html".to_string()),
                ],
                "<html><body>ok</body></html>".to_string(),
            )
        }),
    );

    let harness = harness_for(&server);
    let det = HeaderInjectionDetector::new();
    let cand = query_candidate(&format!("{}/redir?p=start", server.base_url()), "p");
    let findings = det.run(&cand, &harness).await.unwrap();

    assert_eq!(findings.len(), 1, "CRLF Set-Cookie split must fire");
    let f = &findings[0];
    assert_eq!(f.kind, "header-injection");
    assert_eq!(f.cwe, Some(113));
    assert!(matches!(f.severity, evocrawl::detect::findings::Severity::High));
    assert!(matches!(f.confidence, evocrawl::detect::findings::Confidence::Firm));
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::Degraded);
}

/// SC1: a full split (`\r\n\r\n<marker>`) lands the marker at the body start → Firm CWE-113 finding.
/// This fixture applies a weak filter that strips the literal `Set-Cookie` token (but NOT raw CRLF),
/// so the detector's earlier Set-Cookie probe does NOT confirm and the body-split probe is the one
/// that fires — isolating the body-split oracle.
#[tokio::test]
async fn crlf_body_split_fires() {
    let server = FixtureServer::new().await;
    server.register_raw(
        "/hdr",
        Arc::new(|req| {
            let v = decoded_param(&req.query, "p").unwrap_or_default();
            // Weak filter: neutralize the `Set-Cookie` token but leave raw CRLF intact.
            let v = v.replace("Set-Cookie", "X-Blocked");
            (
                200,
                vec![
                    ("X-Reflect".to_string(), v),
                    ("Content-Type".to_string(), "text/html".to_string()),
                ],
                "<html><body>trailing</body></html>".to_string(),
            )
        }),
    );

    let harness = harness_for(&server);
    let det = HeaderInjectionDetector::new();
    let cand = query_candidate(&format!("{}/hdr?p=start", server.base_url()), "p");
    let findings = det.run(&cand, &harness).await.unwrap();

    assert_eq!(findings.len(), 1, "CRLF body split must fire");
    let f = &findings[0];
    assert_eq!(f.kind, "header-injection");
    assert_eq!(f.cwe, Some(113));
    assert!(f.evidence.contains(&f.payload[f.payload.rfind("\r\n").map_or(0, |i| i + 2)..]), "evidence names the body-split marker: {}", f.evidence);
}

/// SC4 negative control: a server that reflects the STILL-encoded (non-decoded) value → no CRLF
/// bytes reach the header → no split → NO finding.
#[tokio::test]
async fn non_decoding_server_does_not_split() {
    let server = FixtureServer::new().await;
    server.register_raw(
        "/safe",
        Arc::new(|req| {
            // Reflect the RAW percent-encoded value (server does NOT url-decode): `%0D%0A` stays inert.
            let v = raw_param(&req.query, "p").unwrap_or_default();
            (
                200,
                vec![
                    ("X-Reflect".to_string(), v),
                    ("Content-Type".to_string(), "text/html".to_string()),
                ],
                "<html><body>safe</body></html>".to_string(),
            )
        }),
    );

    let harness = harness_for(&server);
    let det = HeaderInjectionDetector::new();
    let cand = query_candidate(&format!("{}/safe?p=start", server.base_url()), "p");
    let findings = det.run(&cand, &harness).await.unwrap();
    assert!(findings.is_empty(), "encoded (non-decoded) CRLF must not split: {findings:?}");
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::Degraded);
}

// ── Candidate synthesis (detector-local widening, [RT:B2] / D42-1) ──────────────

/// SC1/HDR-01: the detector synthesizes a `Locus::Header` candidate per host header per page in its
/// OWN `candidates()` — the shared `CandidateExtractor::extract` is not relied on for header loci.
#[test]
fn candidates_synthesize_host_header_loci_per_page() {
    use evocrawl::crawl::StopReason;
    use evocrawl::report::{AttackSurface, PageEntry};

    let surface = AttackSurface {
        seed: "http://target.example/".to_string(),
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
            url: "http://target.example/reset".to_string(),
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

    let det = HeaderInjectionDetector::new();
    let header_loci: Vec<String> = det
        .candidates(&surface)
        .into_iter()
        .filter_map(|c| match c.locus {
            Locus::Header { name } => Some(name),
            _ => None,
        })
        .collect();
    assert!(header_loci.iter().any(|n| n == "Host"), "must synthesize a Host locus");
    assert!(
        header_loci.iter().any(|n| n == "X-Forwarded-Host"),
        "must synthesize an X-Forwarded-Host locus"
    );
    assert_eq!(header_loci.len(), 2, "exactly one Locus::Header per host header per page");
}

/// Fresh detector: `NotObserved` (never probed) — never rendered "clean".
#[test]
fn fresh_detector_not_observed() {
    let det = HeaderInjectionDetector::new();
    let cov = det.family_coverage();
    assert_eq!(cov.len(), 1);
    assert_eq!(cov[0].family, "host-injection");
    assert_eq!(cov[0].status, CapabilityStatus::NotObserved);
}
