//! Integration tests for the Phase-12 IDOR/BOLA detector (IDOR-01..04, CWE-639).
//!
//! All tests are deterministic and in-process (`FixtureServer` — no external network).
//! IDOR fixture endpoints are registered here via `server.register(...)`; the shared
//! `tests/common/mod.rs` is NOT edited.
//!
//! Multi-identity model: each `Identity` has an isolated client + cookie jar + auth scope
//! (MAJOR-2). Bearer tokens distinguish identities server-side. The detector replays the *same*
//! concrete URL under owner / other / anonymous and reports only when a cross-identity request
//! returns the owner's object (IDOR-02) while the resource is not public (IDOR-04).

mod common;

use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use parking_lot::Mutex;
use url::Url;

use evocrawl::auth::{Auth, AuthScope};
use evocrawl::crawl::StopReason;
use evocrawl::detect::candidate::{Candidate, Locus};
use evocrawl::detect::findings::{Confidence, Finding, Severity};
use evocrawl::detect::harness::{Harness, Identity, ScanConfig};
use evocrawl::detect::idor::IdorDetector;
use evocrawl::detect::{Detector, DetectorRegistry, run_scan};
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::report::{AttackSurface, PageEntry};
use evocrawl::scope::Scope;

use common::{FixtureRequest, FixtureServer, Handler};

// ── Helpers ─────────────────────────────────────────────────────────────────────

const JSON: &str = "application/json";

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
                auth_state: "authenticated".to_string(),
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

/// ScanConfig for the given scope; unlimited rate, generous budget.
fn scan_config(scope: Scope, budget: usize, allow_destructive: bool) -> Arc<ScanConfig> {
    Arc::new(ScanConfig {
        scope,
        allow_destructive,
        destructive_blocklist: vec![],
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(budget)),
        budget_max: budget,
    })
}

/// A Bearer-authenticated identity whose auth scope is the seed origin (so credentials attach).
fn authed(label: &str, token: &str, seed: &Url) -> Arc<Identity> {
    Arc::new(
        Identity::authenticated(
            label,
            Auth::Bearer(token.to_string()),
            AuthScope::new(seed),
            Default::default(),
            None,
        )
        .unwrap(),
    )
}

/// A credential-free anonymous identity.
fn anon() -> Arc<Identity> {
    Arc::new(Identity::anonymous().unwrap())
}

/// Extract the Bearer token value from a request's headers, if any.
fn bearer_of(req: &FixtureRequest) -> Option<String> {
    req.headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
        .and_then(|(_, v)| {
            let v = v.trim();
            v.strip_prefix("Bearer ")
                .or_else(|| v.strip_prefix("bearer "))
                .map(str::to_string)
        })
}

fn has_auth(headers: &[(String, String)]) -> bool {
    headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("authorization"))
}

fn has_cookie(headers: &[(String, String)]) -> bool {
    headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("cookie"))
}

/// VULNERABLE object endpoint: any authenticated bearer gets the object for `id`; no bearer → 401.
/// (No per-object ownership check → cross-identity read succeeds → IDOR.)
fn object_handler(id: u32) -> Handler {
    Arc::new(move |req: &FixtureRequest| {
        if bearer_of(req).is_some() {
            (
                200,
                JSON.to_string(),
                format!("{{\"id\":{id},\"data\":\"secret-{id}\"}}"),
            )
        } else {
            (
                401,
                JSON.to_string(),
                "{\"error\":\"unauthorized\"}".to_string(),
            )
        }
    })
}

/// Per-request header capture shared between a recording handler and its assertions: one inner
/// `Vec<(String, String)>` of headers per request received.
type HeaderLog = Arc<Mutex<Vec<Vec<(String, String)>>>>;

/// Same as `object_handler` but records every request's headers into `rec` (for the anon/cookie
/// and read-only tests).
fn recording_object_handler(id: u32, rec: HeaderLog) -> Handler {
    Arc::new(move |req: &FixtureRequest| {
        rec.lock().push(req.headers.clone());
        if bearer_of(req).is_some() {
            (
                200,
                JSON.to_string(),
                format!("{{\"id\":{id},\"data\":\"secret-{id}\"}}"),
            )
        } else {
            (
                401,
                JSON.to_string(),
                "{\"error\":\"unauthorized\"}".to_string(),
            )
        }
    })
}

/// PROPER authz: object 1 belongs to `owner_token`; anyone else authenticated → 403; no bearer → 401.
fn private_handler(owner_token: &'static str) -> Handler {
    Arc::new(move |req: &FixtureRequest| match bearer_of(req) {
        None => (
            401,
            JSON.to_string(),
            "{\"error\":\"unauthorized\"}".to_string(),
        ),
        Some(t) if t == owner_token => (
            200,
            JSON.to_string(),
            "{\"id\":1,\"data\":\"secret-1\"}".to_string(),
        ),
        Some(_) => (
            403,
            JSON.to_string(),
            "{\"error\":\"forbidden\"}".to_string(),
        ),
    })
}

/// PUBLIC resource: identical content regardless of auth → distinctness precondition suppresses.
fn public_handler(body: &'static str) -> Handler {
    Arc::new(move |_req: &FixtureRequest| (200, JSON.to_string(), body.to_string()))
}

fn register_object_fixtures(server: &FixtureServer) {
    server.register("/idor/object/1", object_handler(1));
    server.register("/idor/object/2", object_handler(2));
}

/// Run the IDOR detector against a single page URL via `run_scan`; return findings.
async fn scan_idor(
    server: &FixtureServer,
    owner: Arc<Identity>,
    others: Vec<Arc<Identity>>,
    anonymous: Arc<Identity>,
    page_url: &str,
    allow_destructive: bool,
) -> Vec<Finding> {
    let seed = Url::parse(&server.base_url()).unwrap();
    let scope = Scope::new(&seed, &[], &[], &[]);
    let surface = surface_from_urls(&server.base_url(), &[page_url]);
    let config = scan_config(scope, 1000, allow_destructive);

    let mut registry = DetectorRegistry::new();
    registry.register(Box::new(IdorDetector::new(others, anonymous)));

    run_scan(surface, registry, config, owner)
        .await
        .unwrap()
        .findings
}

// ── Test 1: cross-identity IDOR fires (IDOR-02) ───────────────────────────────────

#[tokio::test]
async fn idor_cross_identity_fires() {
    let server = FixtureServer::new().await;
    register_object_fixtures(&server);
    let seed = Url::parse(&server.base_url()).unwrap();

    let owner = authed("owner-a", "owner-a", &seed);
    let other = authed("owner-b", "owner-b", &seed);
    // owner-a replays object/2 (which belongs to owner-b) → cross-identity read succeeds.
    let url = format!("{}/idor/object/2", server.base_url());

    let findings = scan_idor(&server, owner, vec![other], anon(), &url, false).await;
    assert_eq!(findings.len(), 1, "expected exactly one IDOR finding");
    let f = &findings[0];
    assert_eq!(f.kind, "idor");
    assert_eq!(f.cwe, Some(639));
    assert_eq!(f.severity, Severity::High);
    assert_eq!(f.confidence, Confidence::Firm);
    assert!(f.evidence.contains("object/2"), "evidence: {}", f.evidence);
}

// ── Test 2: both directions fire, distinct-per-owner (IDOR-02, MINOR-3) ────────────

#[tokio::test]
async fn idor_both_directions() {
    let server = FixtureServer::new().await;
    register_object_fixtures(&server);
    let seed = Url::parse(&server.base_url()).unwrap();
    let base = server.base_url();

    let a = authed("owner-a", "owner-a", &seed);
    let b = authed("owner-b", "owner-b", &seed);

    // A reads B's object (object/2).
    let f1 = scan_idor(
        &server,
        a.clone(),
        vec![b.clone()],
        anon(),
        &format!("{base}/idor/object/2"),
        false,
    )
    .await;
    // B reads A's object (object/1).
    let f2 = scan_idor(
        &server,
        b.clone(),
        vec![a.clone()],
        anon(),
        &format!("{base}/idor/object/1"),
        false,
    )
    .await;

    assert_eq!(f1.len(), 1, "A-reads-B must fire");
    assert_eq!(f2.len(), 1, "B-reads-A must fire");
    assert!(f1[0].evidence.contains("/idor/object/2"));
    assert!(f2[0].evidence.contains("/idor/object/1"));
    // Distinct-per-owner: the two findings reference different concrete objects.
    assert_ne!(f1[0].request.url, f2[0].request.url);
}

// ── Test 3: public resource → NO finding (IDOR-04 control) ─────────────────────────

#[tokio::test]
async fn idor_public_resource_no_finding() {
    let server = FixtureServer::new().await;
    server.register(
        "/idor/public/1",
        public_handler("{\"id\":1,\"data\":\"public-info\"}"),
    );
    let seed = Url::parse(&server.base_url()).unwrap();

    let owner = authed("owner-a", "owner-a", &seed);
    let other = authed("owner-b", "owner-b", &seed);
    let url = format!("{}/idor/public/1", server.base_url());

    let findings = scan_idor(&server, owner, vec![other], anon(), &url, false).await;
    assert!(
        findings.is_empty(),
        "public resource must not be an IDOR: {findings:?}"
    );
}

// ── Test 4: proper authz / denied baseline → NO finding ────────────────────────────

#[tokio::test]
async fn idor_proper_authz_no_finding() {
    let server = FixtureServer::new().await;
    server.register("/idor/private/1", private_handler("owner-a"));
    let seed = Url::parse(&server.base_url()).unwrap();

    let owner = authed("owner-a", "owner-a", &seed);
    let other = authed("owner-b", "owner-b", &seed);
    let url = format!("{}/idor/private/1", server.base_url());

    let findings = scan_idor(&server, owner, vec![other], anon(), &url, false).await;
    assert!(
        findings.is_empty(),
        "denied (403) other identity must not fire: {findings:?}"
    );
}

// ── Test 5: anonymous leg sends no Cookie header ───────────────────────────────────

#[tokio::test]
async fn idor_anon_leg_no_cookies() {
    let server = FixtureServer::new().await;
    let rec: HeaderLog = Arc::new(Mutex::new(Vec::new()));
    server.register("/idor/object/1", recording_object_handler(1, rec.clone()));
    let seed = Url::parse(&server.base_url()).unwrap();

    let owner = authed("owner-a", "owner-a", &seed);
    let other = authed("owner-b", "owner-b", &seed);
    let url = format!("{}/idor/object/1", server.base_url());

    let _ = scan_idor(&server, owner, vec![other], anon(), &url, false).await;

    let captured = rec.lock();
    assert!(!captured.is_empty(), "expected recorded requests");

    // The anonymous leg = the request(s) with no Authorization header.
    let anon_reqs: Vec<&Vec<(String, String)>> = captured.iter().filter(|h| !has_auth(h)).collect();
    assert!(
        !anon_reqs.is_empty(),
        "anonymous leg must have sent a request"
    );
    for h in &anon_reqs {
        assert!(
            !has_cookie(h),
            "anonymous identity must send no Cookie header: {h:?}"
        );
    }
    // Sanity: authenticated legs DO carry a Bearer token (identity separation is real).
    assert!(
        captured.iter().any(|h| has_auth(h)),
        "authenticated legs must carry Authorization"
    );
}

// ── Test 6: read-only default — POST candidate is denied and never sent (IDOR-03) ──

#[tokio::test]
async fn idor_read_only_default() {
    let server = FixtureServer::new().await;
    let rec: HeaderLog = Arc::new(Mutex::new(Vec::new()));
    server.register("/idor/object/1", recording_object_handler(1, rec.clone()));
    let seed = Url::parse(&server.base_url()).unwrap();

    let owner = authed("owner-a", "owner-a", &seed);
    let other = authed("owner-b", "owner-b", &seed);
    let url = format!("{}/idor/object/1", server.base_url());

    // A POST candidate: with allow_destructive=false the method gate denies it → skipped, no send.
    let candidate = Candidate {
        method: "POST".to_string(),
        url: url.clone(),
        locus: Locus::PathSegment(2),
        endpoint_template: "/idor/object/{id}".to_string(),
    };
    let scope = Scope::new(&seed, &[], &[], &[]);
    let config = scan_config(scope, 1000, false);
    let harness = Harness {
        config,
        identity: owner,
    };
    let detector = IdorDetector::new(vec![other], anon());

    let findings = detector.run(&candidate, &harness).await.unwrap();
    assert!(
        findings.is_empty(),
        "POST candidate must be skipped (read-only default)"
    );
    assert!(
        rec.lock().is_empty(),
        "no request may be sent for a method-denied POST candidate"
    );
}

// ── Test 7: distinctness precondition (identical owner/anon content → no finding) ──

#[tokio::test]
async fn idor_distinctness_precondition() {
    let server = FixtureServer::new().await;
    // Identical body for authenticated AND anonymous callers → public → precondition suppresses.
    server.register(
        "/idor/shared/5",
        public_handler("{\"id\":5,\"data\":\"shared-constant\"}"),
    );
    let seed = Url::parse(&server.base_url()).unwrap();

    let owner = authed("owner-a", "owner-a", &seed);
    let other = authed("owner-b", "owner-b", &seed);
    let url = format!("{}/idor/shared/5", server.base_url());

    let findings = scan_idor(&server, owner, vec![other], anon(), &url, false).await;
    assert!(
        findings.is_empty(),
        "owner≈anon content is a public resource — distinctness precondition must suppress"
    );
}

// ── Test 8: send-monopoly still holds (idor.rs no reqwest + SMTC spec) ─────────────

#[test]
fn send_monopoly_still_holds() {
    // (a) Text-scan backstop: idor.rs must not reach reqwest.
    let idor = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/detect/idor.rs");
    let source = std::fs::read_to_string(&idor).expect("read src/detect/idor.rs");
    for (n, line) in source.lines().enumerate() {
        let s = line.trim();
        if s.starts_with("//") || s.starts_with('*') {
            continue;
        }
        assert!(
            !(s.contains("reqwest")
                || s.contains(".send().await")
                || s.contains(".execute().await")),
            "send-monopoly violated in idor.rs:{}: {s}",
            n + 1
        );
    }

    // (b) SMTC send-monopoly spec must report 0 findings. Three outcomes, not two: a spec that
    // cannot answer (absent binary, cold index, daemon timeout) reports itself unavailable and does
    // NOT masquerade as a violation. A reported finding still fails, and is detected first so
    // unavailability can never mask one.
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
