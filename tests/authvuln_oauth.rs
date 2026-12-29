//! v9.0 OAuth2-flow abuse oracle integration tests (OAUTH-01/02, P56).
//!
//! Gated on `authvuln`. Net-free: an in-process authorize-endpoint fixture drives the redirect_uri probe
//! through the gated `Harness::inject` (redirects off ⇒ `Location` retained). Covers the Firm off-origin
//! redirect_uri, the firing negative control (a strict endpoint that validates redirect_uri), the
//! observational flow-integrity Degraded (implicit/state/PKCE), and honest `Unavailable`.

#![cfg(feature = "authvuln")]

mod common;

use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use url::Url;

use evocrawl::capability::CapabilityStatus;
use evocrawl::crawl::StopReason;
use evocrawl::detect::Detector;
use evocrawl::detect::authvuln::oauth::OAuthDetector;
use evocrawl::detect::findings::Severity;
use evocrawl::detect::harness::{Harness, Identity, ScanConfig};
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::report::{AttackSurface, PageEntry};
use evocrawl::scope::Scope;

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
    Harness {
        config,
        identity: Arc::new(Identity::anonymous().unwrap()),
    }
}

fn surface_with(seed: &str, page_urls: &[String]) -> AttackSurface {
    AttackSurface {
        seed: seed.to_string(),
        stopped_reason: StopReason::Completed,
        pages: page_urls
            .iter()
            .map(|u| PageEntry {
                url: u.clone(),
                status: 200,
                auth_state: "unauthenticated".into(),
            })
            .collect(),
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

fn decoded_param(query: &str, name: &str) -> Option<String> {
    url::form_urlencoded::parse(query.as_bytes())
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.into_owned())
}

/// Register a VULNERABLE authorize endpoint that honors any `redirect_uri` (echoes it into `Location`),
/// and a STRICT one that ignores `redirect_uri` and always redirects same-origin to `/error`.
fn register_authorize(server: &FixtureServer) {
    server.register_raw(
        "/authorize",
        Arc::new(|req| {
            let ru = decoded_param(&req.query, "redirect_uri").unwrap_or_default();
            (302, vec![("Location".into(), ru)], String::new())
        }),
    );
    server.register_raw(
        "/authorize-strict",
        Arc::new(|_req| (302, vec![("Location".into(), "/error".into())], String::new())),
    );
}

async fn run_all(det: &dyn Detector, surface: &AttackSurface, harness: &Harness) -> Vec<evocrawl::detect::findings::Finding> {
    let mut out = Vec::new();
    for c in det.candidates(surface) {
        out.extend(det.run(&c, harness).await.unwrap());
    }
    out
}

#[tokio::test]
async fn off_origin_redirect_uri_is_firm() {
    let server = FixtureServer::new().await;
    register_authorize(&server);
    let base = server.base_url();
    // Well-formed authorize URL (state + PKCE present ⇒ no flow-integrity noise), vulnerable path.
    let authz = format!(
        "{base}/authorize?response_type=code&client_id=abc&redirect_uri={base}/cb&state=xyz&code_challenge=chal"
    );
    let det = OAuthDetector::new();
    let findings = run_all(&det, &surface_with(&base, &[authz]), &harness_for(&server)).await;

    let redir: Vec<_> = findings.iter().filter(|f| f.kind == "oauth-redirect").collect();
    assert_eq!(redir.len(), 1, "one oauth-redirect finding: {findings:?}");
    assert_eq!(redir[0].severity, Severity::High);
    assert_eq!(redir[0].cwe, Some(601));
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::Supported);
}

/// NEGATIVE CONTROL: a strict authorize endpoint that validates redirect_uri MUST NOT fire oauth-redirect.
#[tokio::test]
async fn strict_redirect_uri_does_not_fire() {
    let server = FixtureServer::new().await;
    register_authorize(&server);
    let base = server.base_url();
    let authz = format!(
        "{base}/authorize-strict?response_type=code&client_id=abc&redirect_uri={base}/cb&state=xyz&code_challenge=chal"
    );
    let det = OAuthDetector::new();
    let findings = run_all(&det, &surface_with(&base, &[authz]), &harness_for(&server)).await;

    assert!(
        findings.iter().all(|f| f.kind != "oauth-redirect"),
        "strict redirect_uri must not fire oauth-redirect: {findings:?}"
    );
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::NotObserved);
}

#[tokio::test]
async fn flow_integrity_weaknesses_are_degraded() {
    let server = FixtureServer::new().await;
    register_authorize(&server);
    let base = server.base_url();
    // Implicit flow (response_type=token), no state, no PKCE; strict path ⇒ no redirect fire.
    let authz =
        format!("{base}/authorize-strict?response_type=token&client_id=abc&redirect_uri={base}/cb");
    let det = OAuthDetector::new();
    let findings = run_all(&det, &surface_with(&base, &[authz]), &harness_for(&server)).await;

    let flow: Vec<_> = findings.iter().filter(|f| f.kind == "oauth-flow").collect();
    assert_eq!(flow.len(), 1, "one oauth-flow finding: {findings:?}");
    assert_eq!(flow[0].severity, Severity::Low, "flow-integrity is observational Degraded");
    assert_eq!(flow[0].cwe, Some(1275));
    // No token/secret in the finding (SEC-02).
    assert!(!flow[0].evidence.to_lowercase().contains("bearer"));
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::Degraded);
}

#[tokio::test]
async fn no_authorize_endpoint_is_unavailable() {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    let det = OAuthDetector::new();
    let findings = run_all(&det, &surface_with(&base, &[format!("{base}/home")]), &harness_for(&server)).await;
    assert!(findings.is_empty());
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::Unavailable);
}
