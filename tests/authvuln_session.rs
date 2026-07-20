//! v9.0 session-fixation oracle integration tests (SESSFIX-01, P55).
//!
//! Gated on `authvuln` (a default `cargo test` sees zero tests here → default build untouched).
//! Net-free: an in-process login fixture (GET login page + POST login endpoint) drives the shipped
//! form-login flow through `login::session_fixation_probe`. Covers the Firm (id not rotated) case, the
//! firing negative control (a rotating app), SEC-02 (the session value never reaches the finding), and
//! the honest `Unavailable` when no login is configured.

#![cfg(feature = "authvuln")]

mod common;

use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use url::Url;

use evocrawl::capability::CapabilityStatus;
use evocrawl::crawl::StopReason;
use evocrawl::detect::Detector;
use evocrawl::detect::authvuln::session_fixation::SessionFixationDetector;
use evocrawl::detect::findings::Severity;
use evocrawl::detect::harness::{Harness, Identity, ScanConfig};
use evocrawl::login::FormLogin;
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::report::AttackSurface;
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

fn empty_surface(seed: &str) -> AttackSurface {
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
    }
}

/// Register the login-page GET (serves the form + a pre-auth session cookie) and the POST endpoint
/// (`/account` — deliberately NOT login-shaped, so `login_succeeded` sees a success). `post_cookie`
/// is the Set-Cookie the POST returns (same value ⇒ fixation; new value ⇒ rotated).
fn register_login_fixture(server: &FixtureServer, pre_cookie: &str, post_cookie: &str) {
    let pre = pre_cookie.to_string();
    server.register_raw(
        "/login",
        Arc::new(move |_req| {
            (
                200,
                vec![
                    ("Set-Cookie".into(), pre.clone()),
                    ("Content-Type".into(), "text/html".into()),
                ],
                "<html><body><form method=post action=\"/account\">\
                 <input name=\"user\"><input name=\"pass\" type=\"password\">\
                 </form></body></html>"
                    .into(),
            )
        }),
    );
    let post = post_cookie.to_string();
    server.register_raw(
        "/account",
        Arc::new(move |_req| {
            (
                200,
                vec![
                    ("Set-Cookie".into(), post.clone()),
                    ("Content-Type".into(), "text/html".into()),
                ],
                "<html><body>welcome</body></html>".into(),
            )
        }),
    );
}

fn form_login(base: &str) -> FormLogin {
    FormLogin {
        login_url: format!("{base}/login"),
        user_field: "user".into(),
        pass_field: "pass".into(),
        username: "alice".into(),
        password: "s3cret".into(),
    }
}

async fn run_all(det: &dyn Detector, surface: &AttackSurface, harness: &Harness) -> Vec<evocrawl::detect::findings::Finding> {
    let mut out = Vec::new();
    for c in det.candidates(surface) {
        out.extend(det.run(&c, harness).await.unwrap());
    }
    out
}

#[tokio::test]
async fn session_id_not_rotated_is_firm() {
    let server = FixtureServer::new().await;
    // Same session id before and after auth ⇒ fixation.
    register_login_fixture(&server, "sessionid=FIXED123; Path=/", "sessionid=FIXED123; Path=/");
    let base = server.base_url();
    let det = SessionFixationDetector::new(Some(form_login(&base)));
    let findings = run_all(&det, &empty_surface(&base), &harness_for(&server)).await;

    assert_eq!(findings.len(), 1, "one session-fixation finding");
    assert_eq!(findings[0].kind, "session-fixation");
    assert_eq!(findings[0].severity, Severity::High);
    assert_eq!(findings[0].cwe, Some(384));
    // SEC-02: the session value must NEVER appear in the finding.
    assert!(
        !findings[0].evidence.contains("FIXED123") && !findings[0].payload.contains("FIXED123"),
        "SEC-02 violated: session value leaked into the finding"
    );
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::Supported);
}

/// NEGATIVE CONTROL: an app that rotates the session id across authentication MUST NOT fire.
#[tokio::test]
async fn session_id_rotated_does_not_fire() {
    let server = FixtureServer::new().await;
    register_login_fixture(&server, "sessionid=ANON1; Path=/", "sessionid=ROTATED2; Path=/");
    let base = server.base_url();
    let det = SessionFixationDetector::new(Some(form_login(&base)));
    let findings = run_all(&det, &empty_surface(&base), &harness_for(&server)).await;

    assert!(findings.is_empty(), "rotating app must not fire: {findings:?}");
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::NotObserved);
}

#[tokio::test]
async fn no_login_configured_is_unavailable() {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    let det = SessionFixationDetector::new(None);
    let findings = run_all(&det, &empty_surface(&base), &harness_for(&server)).await;
    assert!(findings.is_empty());
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::Unavailable);
}
