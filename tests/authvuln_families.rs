//! v9.0 CORS + CSRF oracle integration tests (CORS-01, CSRF-01, P54).
//!
//! Gated on `authvuln` (a default `cargo test` sees zero tests here → default build untouched).
//! Net-free: every probe rides the in-process `FixtureServer` through the gated `Harness` doors
//! (`inject` for CORS, `observe` for CSRF). Fixtures use `common::register_raw` (full response-header
//! control) to emit reflecting/strict CORS headers and weak/strong Set-Cookie, plus the firing negative
//! controls (strict same-origin CORS; token-protected SameSite=Strict form).

#![cfg(feature = "authvuln")]

mod common;

use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use url::Url;

use evocrawl::capability::CapabilityStatus;
use evocrawl::crawl::StopReason;
use evocrawl::detect::Detector;
use evocrawl::detect::authvuln::cors::CorsDetector;
use evocrawl::detect::authvuln::csrf::CsrfDetector;
use evocrawl::detect::findings::Severity;
use evocrawl::detect::harness::{Harness, Identity, ScanConfig};
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::report::{AttackSurface, PageEntry};
use evocrawl::scope::Scope;
use evocrawl::surface::{Form, Input, PageForm};

use common::FixtureServer;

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

fn base_surface(seed: &str) -> AttackSurface {
    AttackSurface {
        seed: seed.to_string(),
        stopped_reason: StopReason::Completed,
        pages: vec![],
        forms: vec![],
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

fn page(url: &str) -> PageEntry {
    PageEntry {
        url: url.to_string(),
        status: 200,
        auth_state: "unauthenticated".into(),
    }
}

fn post_form(page_url: &str, action: &str, input_names: &[&str]) -> PageForm {
    PageForm {
        url: page_url.into(),
        form: Form {
            method: "POST".into(),
            action: action.into(),
            inputs: input_names
                .iter()
                .map(|n| Input {
                    name: (*n).to_string(),
                    kind: "text".into(),
                    value: None,
                    placeholder: None,
                })
                .collect(),
            enctype: None,
        },
    }
}

async fn run_all(det: &dyn Detector, surface: &AttackSurface, harness: &Harness) -> Vec<evocrawl::detect::findings::Finding> {
    let mut out = Vec::new();
    for c in det.candidates(surface) {
        out.extend(det.run(&c, harness).await.unwrap());
    }
    out
}

// ── CORS ────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn cors_reflect_with_credentials_is_firm_high() {
    let server = FixtureServer::new().await;
    server.register_raw(
        "/api",
        Arc::new(|req| {
            let origin = req
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("origin"))
                .map(|(_, v)| v.clone())
                .unwrap_or_default();
            (
                200,
                vec![
                    ("Access-Control-Allow-Origin".into(), origin),
                    ("Access-Control-Allow-Credentials".into(), "true".into()),
                    ("Content-Type".into(), "application/json".into()),
                ],
                "{}".into(),
            )
        }),
    );
    let base = server.base_url();
    let mut surface = base_surface(&base);
    surface.pages = vec![page(&format!("{base}/api"))];

    let det = CorsDetector::new();
    let findings = run_all(&det, &surface, &harness_for(&server)).await;

    assert_eq!(findings.len(), 1, "one CORS finding");
    assert_eq!(findings[0].kind, "cors");
    assert_eq!(findings[0].severity, Severity::High);
    assert_eq!(findings[0].cwe, Some(942));
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::Supported);
}

#[tokio::test]
async fn cors_reflect_without_credentials_is_low() {
    let server = FixtureServer::new().await;
    server.register_raw(
        "/api",
        Arc::new(|req| {
            let origin = req
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("origin"))
                .map(|(_, v)| v.clone())
                .unwrap_or_default();
            (200, vec![("Access-Control-Allow-Origin".into(), origin)], "{}".into())
        }),
    );
    let base = server.base_url();
    let mut surface = base_surface(&base);
    surface.pages = vec![page(&format!("{base}/api"))];

    let det = CorsDetector::new();
    let findings = run_all(&det, &surface, &harness_for(&server)).await;

    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].severity, Severity::Low, "reflected-without-credentials is report-only Low");
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::Degraded);
}

/// NEGATIVE CONTROL: a strict same-origin server that returns a FIXED trusted ACAO (never reflecting)
/// MUST NOT fire — the random unguessable injected Origin can never equal the fixed value.
#[tokio::test]
async fn cors_strict_same_origin_does_not_fire() {
    let server = FixtureServer::new().await;
    server.register_raw(
        "/strict",
        Arc::new(|_req| {
            (
                200,
                vec![
                    ("Access-Control-Allow-Origin".into(), "https://trusted.example".into()),
                    ("Access-Control-Allow-Credentials".into(), "true".into()),
                ],
                "{}".into(),
            )
        }),
    );
    let base = server.base_url();
    let mut surface = base_surface(&base);
    surface.pages = vec![page(&format!("{base}/strict"))];

    let det = CorsDetector::new();
    let findings = run_all(&det, &surface, &harness_for(&server)).await;

    assert!(findings.is_empty(), "strict fixed-origin CORS must not fire: {findings:?}");
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::NotObserved);
}

#[tokio::test]
async fn cors_unavailable_without_pages() {
    let server = FixtureServer::new().await;
    let surface = base_surface(&server.base_url());
    let det = CorsDetector::new();
    let findings = run_all(&det, &surface, &harness_for(&server)).await;
    assert!(findings.is_empty());
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::Unavailable);
}

// ── CSRF ────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn csrf_missing_token_undefended_cookie_is_firm() {
    let server = FixtureServer::new().await;
    server.register_raw(
        "/pay",
        Arc::new(|_req| {
            (
                200,
                vec![
                    ("Set-Cookie".into(), "sid=abc123; Path=/".into()),
                    ("Content-Type".into(), "text/html".into()),
                ],
                "<html><body><form method=post></form></body></html>".into(),
            )
        }),
    );
    let base = server.base_url();
    let payurl = format!("{base}/pay");
    let mut surface = base_surface(&base);
    surface.forms = vec![post_form(&payurl, &payurl, &["amount", "to"])];

    let det = CsrfDetector::new();
    let findings = run_all(&det, &surface, &harness_for(&server)).await;

    assert_eq!(findings.len(), 1, "one CSRF finding");
    assert_eq!(findings[0].kind, "csrf");
    assert_eq!(findings[0].severity, Severity::Medium);
    assert_eq!(findings[0].cwe, Some(352));
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::Supported);
}

#[tokio::test]
async fn csrf_missing_token_but_samesite_defended_is_degraded() {
    let server = FixtureServer::new().await;
    server.register_raw(
        "/pay",
        Arc::new(|_req| {
            (
                200,
                vec![
                    ("Set-Cookie".into(), "sid=abc123; Path=/; SameSite=Strict".into()),
                    ("Content-Type".into(), "text/html".into()),
                ],
                "<html></html>".into(),
            )
        }),
    );
    let base = server.base_url();
    let payurl = format!("{base}/pay");
    let mut surface = base_surface(&base);
    surface.forms = vec![post_form(&payurl, &payurl, &["amount"])];

    let det = CsrfDetector::new();
    let findings = run_all(&det, &surface, &harness_for(&server)).await;

    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].severity, Severity::Low, "SameSite-defended missing-token ceilings at Degraded");
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::Degraded);
}

/// NEGATIVE CONTROL: a token-protected form with a SameSite=Strict session cookie MUST NOT fire.
#[tokio::test]
async fn csrf_token_protected_samesite_does_not_fire() {
    let server = FixtureServer::new().await;
    server.register_raw(
        "/pay",
        Arc::new(|_req| {
            (
                200,
                vec![
                    ("Set-Cookie".into(), "sid=abc123; Path=/; SameSite=Strict; Secure".into()),
                    ("Content-Type".into(), "text/html".into()),
                ],
                "<html></html>".into(),
            )
        }),
    );
    let base = server.base_url();
    let payurl = format!("{base}/pay");
    let mut surface = base_surface(&base);
    surface.forms = vec![post_form(&payurl, &payurl, &["amount", "csrf_token"])];

    let det = CsrfDetector::new();
    let findings = run_all(&det, &surface, &harness_for(&server)).await;

    assert!(findings.is_empty(), "token+SameSite form must not fire: {findings:?}");
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::NotObserved);
}

#[tokio::test]
async fn csrf_unavailable_without_state_changing_forms() {
    let server = FixtureServer::new().await;
    let surface = base_surface(&server.base_url()); // no forms
    let det = CsrfDetector::new();
    let findings = run_all(&det, &surface, &harness_for(&server)).await;
    assert!(findings.is_empty());
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::Unavailable);
}
