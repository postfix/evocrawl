//! v9.0 JWT abuse oracle integration tests (JWT-01/02, P57).
//!
//! Gated on `authvuln`. Net-free: an in-process JWT-accepting fixture drives the 3-way differential
//! through the gated `Harness` doors (`inject_as`/`replay_as` via an auth-suppressed anonymous identity,
//! [RT:jwt-inject]). Covers alg:none / unverified-signature (Firm), the offline weak-HMAC-secret crack
//! (`ring::hmac`, the design-fork default), the firing negative control (a properly-verifying endpoint),
//! SEC-02 (no token/secret in the finding), and honest `Unavailable` without a baseline token.

#![cfg(feature = "authvuln")]

mod common;

use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use url::Url;

use evocrawl::capability::CapabilityStatus;
use evocrawl::crawl::StopReason;
use evocrawl::detect::Detector;
use evocrawl::detect::authvuln::jwt::JwtDetector;
use evocrawl::detect::findings::Severity;
use evocrawl::detect::harness::{Harness, Identity, ScanConfig};
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::report::{AttackSurface, PageEntry};
use evocrawl::scope::Scope;

use common::FixtureServer;

// Deterministic test JWTs (see the P57 SUMMARY for how they were generated).
const HS256_ARBITRARY: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhbGljZSIsInJvbGUiOiJ1c2VyIn0.ERERERERERERERERERERERERERERERERERERERERERE";
const WEAK_HS256: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhbGljZSIsInJvbGUiOiJ1c2VyIn0.qg1tpU84YlBF_DL_A2eAaGeC-azOwrtmS3cT8ayPt9I";
const RS256_TOKEN: &str = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhbGljZSIsInJvbGUiOiJ1c2VyIn0.IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI";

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
        // The scan's own identity: authenticated for the fixture's origin, so that the owner's token
        // may be sent there (the detector asks the owner's scope before it sends the real token).
        identity: Arc::new(
            Identity::authenticated(
                "owner",
                evocrawl::auth::Auth::Bearer(HS256_ARBITRARY.to_string()),
                evocrawl::auth::AuthScope::new(&seed),
                Default::default(),
                None,
            )
            .unwrap(),
        ),
    }
}

fn anon() -> Arc<Identity> {
    Arc::new(Identity::anonymous().unwrap())
}

fn surface_protected(seed: &str, page_url: &str) -> AttackSurface {
    AttackSurface {
        seed: seed.to_string(),
        stopped_reason: StopReason::Completed,
        pages: vec![PageEntry {
            url: page_url.to_string(),
            status: 200,
            auth_state: "bearer".into(),
        }],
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

fn bearer(req: &common::FixtureRequest) -> Option<String> {
    req.headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
        .map(|(_, v)| v.trim().to_string())
}

/// Vulnerable endpoint: accepts ANY bearer token (does not verify), rejects no-auth.
fn register_vulnerable(server: &FixtureServer, path: &str) {
    server.register_raw(
        path,
        Arc::new(|req| {
            if bearer(req).map(|v| v.starts_with("Bearer ")).unwrap_or(false) {
                (200, vec![("Content-Type".into(), "application/json".into())], "{}".into())
            } else {
                (401, vec![], "unauthorized".into())
            }
        }),
    );
}

/// Secure endpoint: accepts ONLY the exact baseline token, rejects everything else (and no-auth).
fn register_secure(server: &FixtureServer, path: &str, baseline: &'static str) {
    let expected = format!("Bearer {baseline}");
    server.register_raw(
        path,
        Arc::new(move |req| {
            if bearer(req).as_deref() == Some(expected.as_str()) {
                (200, vec![("Content-Type".into(), "application/json".into())], "{}".into())
            } else {
                (401, vec![], "unauthorized".into())
            }
        }),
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
async fn alg_none_and_unverified_sig_firm() {
    let server = FixtureServer::new().await;
    register_vulnerable(&server, "/api");
    let base = server.base_url();
    let url = format!("{base}/api");
    let det = JwtDetector::new(Some(HS256_ARBITRARY.to_string()), anon());
    let findings = run_all(&det, &surface_protected(&base, &url), &harness_for(&server)).await;

    let jwt_firm: Vec<_> = findings
        .iter()
        .filter(|f| f.kind == "jwt" && f.severity == Severity::High)
        .collect();
    assert!(!jwt_firm.is_empty(), "expected a Firm jwt finding: {findings:?}");
    assert!(jwt_firm.iter().all(|f| f.cwe == Some(347)));
    // SEC-02: the baseline token must never appear in a finding.
    for f in &findings {
        assert!(!f.evidence.contains(HS256_ARBITRARY) && !f.payload.contains(HS256_ARBITRARY));
    }
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::Supported);
}

/// NEGATIVE CONTROL: a properly-verifying endpoint (accepts only the exact baseline) MUST NOT fire.
#[tokio::test]
async fn verifying_endpoint_does_not_fire() {
    let server = FixtureServer::new().await;
    register_secure(&server, "/secure", RS256_TOKEN);
    let base = server.base_url();
    let url = format!("{base}/secure");
    let det = JwtDetector::new(Some(RS256_TOKEN.to_string()), anon());
    let findings = run_all(&det, &surface_protected(&base, &url), &harness_for(&server)).await;

    assert!(
        findings.iter().all(|f| f.severity != Severity::High),
        "verifying endpoint must not fire a Firm jwt finding: {findings:?}"
    );
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::NotObserved);
}

#[tokio::test]
async fn weak_hmac_secret_is_firm_offline() {
    let server = FixtureServer::new().await;
    // Secure fixture so the differential does NOT fire — isolating the offline weak-secret crack.
    register_secure(&server, "/secure", WEAK_HS256);
    let base = server.base_url();
    let url = format!("{base}/secure");
    let det = JwtDetector::new(Some(WEAK_HS256.to_string()), anon());
    let findings = run_all(&det, &surface_protected(&base, &url), &harness_for(&server)).await;

    let weak: Vec<_> = findings
        .iter()
        .filter(|f| f.kind == "jwt" && f.severity == Severity::High && f.evidence.contains("secret"))
        .collect();
    assert_eq!(weak.len(), 1, "expected one weak-secret jwt finding: {findings:?}");
    // SEC-02: the token must not leak.
    assert!(!weak[0].evidence.contains(WEAK_HS256));
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::Supported);
}

#[tokio::test]
async fn no_baseline_token_is_unavailable() {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    let det = JwtDetector::new(None, anon());
    let findings = run_all(&det, &surface_protected(&base, &format!("{base}/api")), &harness_for(&server)).await;
    assert!(findings.is_empty());
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::Unavailable);
}
