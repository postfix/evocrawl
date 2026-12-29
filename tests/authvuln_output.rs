//! v9.0 honest output + credential hygiene (OUT-12 / SEC-10, P59).
//!
//! Gated on `authvuln`. OUT-12: the eight v9 finding kinds + the per-family `CapabilityStatus` table
//! serialize across JSON / NDJSON / SARIF 2.1.0 relying only on the shipped `rule_for` auto-derivation;
//! Unavailable/Degraded/PolicyBlocked/NotObserved rows are never silently omitted; no `not_present`/
//! `clean`. SEC-10: a distinctive baseline token / session cookie fed to the real detectors never
//! reaches ANY serialized output (JSON/NDJSON/SARIF).

#![cfg(feature = "authvuln")]

mod common;

use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use url::Url;

use evocrawl::capability::CapabilityStatus;
use evocrawl::crawl::StopReason;
use evocrawl::detect::Detector;
use evocrawl::detect::authvuln::jwt::JwtDetector;
use evocrawl::detect::authvuln::session_fixation::SessionFixationDetector;
use evocrawl::detect::findings::{Confidence, Finding, ReproducibleRequest, Severity};
use evocrawl::detect::harness::{Harness, Identity, ScanConfig};
use evocrawl::detect::inject::coverage::FamilyCoverage;
use evocrawl::detect::sarif::to_sarif;
use evocrawl::detect::ScanReport;
use evocrawl::login::FormLogin;
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::report::{AttackSurface, PageEntry};
use evocrawl::scope::Scope;

const SEED: &str = "https://target.test/";

/// The eight v9 finding kinds + their CWEs (OUT-12).
const KIND_CWE: [(&str, u32); 8] = [
    ("cors", 942),
    ("csrf", 352),
    ("session-fixation", 384),
    ("oauth-redirect", 601),
    ("oauth-flow", 1275),
    ("jwt", 347),
    ("jwt-alg-confusion", 347),
    ("mass-assignment", 915),
];

/// The six v9 families.
const FAMILIES: [&str; 6] = ["jwt", "oauth", "session-fixation", "csrf", "cors", "mass-assignment"];

fn empty_surface() -> AttackSurface {
    AttackSurface {
        seed: SEED.to_string(),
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
        stopped_reason: StopReason::Completed,
        pages: vec![],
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

fn finding(kind: &str, cwe: u32) -> Finding {
    Finding {
        kind: kind.to_string(),
        severity: Severity::High,
        confidence: Confidence::Firm,
        cwe: Some(cwe),
        endpoint: format!("/{kind}"),
        param: "p".to_string(),
        payload: String::new(),
        evidence: "confirmed (secret redacted)".to_string(),
        request: ReproducibleRequest::build("GET", "https://target.test/x", Vec::new(), None),
    }
}

/// A per-family table exercising the full honest lattice (Supported/Degraded/Unavailable/
/// PolicyBlocked/NotObserved) — every family present, none rendered "clean".
fn family_table() -> Vec<FamilyCoverage> {
    vec![
        FamilyCoverage::new("cors", CapabilityStatus::Supported, "reflection+creds confirmed"),
        FamilyCoverage::new("csrf", CapabilityStatus::Degraded, "SameSite-defended ceiling"),
        FamilyCoverage::new("session-fixation", CapabilityStatus::Unavailable, "no auth flow"),
        FamilyCoverage::new("oauth", CapabilityStatus::Degraded, "flow-integrity observational"),
        FamilyCoverage::new("jwt", CapabilityStatus::NotObserved, "signatures verified"),
        FamilyCoverage::new("mass-assignment", CapabilityStatus::PolicyBlocked, "write gated off"),
    ]
}

fn synthetic_report() -> ScanReport {
    ScanReport {
        findings: KIND_CWE.iter().map(|(k, c)| finding(k, *c)).collect(),
        notes: Vec::new(),
        family_coverage: family_table(),
        ..crate::common::blank_report(empty_surface())
    }
}

fn ndjson(report: &ScanReport) -> String {
    let mut buf = Vec::new();
    report.write_ndjson(&mut buf).unwrap();
    String::from_utf8(buf).unwrap()
}

#[test]
fn v9_kinds_and_coverage_render_in_every_format() {
    let report = synthetic_report();
    let json = serde_json::to_string(&report).unwrap();
    let nd = ndjson(&report);
    let sarif = to_sarif(&report);
    let sarif_str = serde_json::to_string(&sarif).unwrap();

    // Coverage table present in JSON + NDJSON + SARIF, every family, no format leaking not_present/clean.
    assert!(json.contains("\"family_coverage\""));
    let rules = sarif["runs"][0]["tool"]["driver"]["rules"].as_array().unwrap();
    let table = sarif["runs"][0]["properties"]["evocrawl/family_coverage"].as_array().unwrap().clone();
    for fam in FAMILIES {
        assert!(json.contains(&format!("\"{fam}\"")), "JSON missing family {fam}");
        assert!(nd.contains(&format!("\"family\":\"{fam}\"")), "NDJSON missing family {fam}");
        assert!(table.iter().any(|r| r["family"] == fam), "SARIF missing family {fam}");
    }
    // Every honest status renders and is never omitted.
    for status in ["supported", "degraded", "unavailable", "policy_blocked", "not_observed"] {
        assert!(nd.contains(status), "NDJSON missing status {status}");
        assert!(table.iter().any(|r| r["status"] == status), "SARIF missing status {status}");
    }
    for (fmt, blob) in [("json", &json), ("ndjson", &nd), ("sarif", &sarif_str)] {
        assert!(!blob.contains("not_present"), "{fmt} leaked not_present");
        assert!(!blob.contains("\"clean\""), "{fmt} leaked clean");
    }

    // OUT-12: every v9 kind auto-derives a SARIF rule with its CWE helpUri (shipped rule_for, no edits).
    for (kind, cwe) in KIND_CWE {
        let rule = rules
            .iter()
            .find(|r| r["id"] == kind)
            .unwrap_or_else(|| panic!("SARIF missing auto-derived rule for {kind}"));
        assert_eq!(
            rule["helpUri"],
            format!("https://cwe.mitre.org/data/definitions/{cwe}.html"),
            "rule {kind} MUST carry CWE-{cwe} helpUri"
        );
    }
}

// ── SEC-10 credential hygiene: no secret reaches any serialized output ──────────

fn harness_for(server: &common::FixtureServer) -> Harness {
    let seed = Url::parse(&server.base_url()).unwrap();
    let config = Arc::new(ScanConfig {
        scope: Scope::new(&seed, &[], &[], &[]),
        allow_destructive: false,
        destructive_blocklist: vec![],
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(1000)),
        budget_max: 1000,
    });
    Harness {
        config,
        identity: Arc::new(Identity::anonymous().unwrap()),
    }
}

fn report_of(findings: Vec<Finding>, cov: Vec<FamilyCoverage>) -> ScanReport {
    ScanReport {
        findings,
        notes: Vec::new(),
        family_coverage: cov,
        ..crate::common::blank_report(empty_surface())
    }
}

async fn collect(det: &dyn Detector, surface: &AttackSurface, h: &Harness) -> Vec<Finding> {
    let mut out = Vec::new();
    for c in det.candidates(surface) {
        out.extend(det.run(&c, h).await.unwrap());
    }
    out
}

/// SEC-10: a distinctive JWT baseline token fed to the real detector never appears in JSON/NDJSON/SARIF.
#[tokio::test]
async fn sec10_baseline_token_never_reaches_output() {
    const SECRET_TOKEN: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJTUEVDSUFMU0VDUkVUIn0.SUPERSECRETSIGNATUREZZZ";
    let server = common::FixtureServer::new().await;
    server.register_raw(
        "/api",
        Arc::new(|req| {
            let has = req.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("authorization"));
            if has {
                (200, vec![], "{}".into())
            } else {
                (401, vec![], "no".into())
            }
        }),
    );
    let base = server.base_url();
    let mut surface = empty_surface();
    surface.seed = base.clone();
    surface.pages = vec![PageEntry { url: format!("{base}/api"), status: 200, auth_state: "bearer".into() }];

    let det = JwtDetector::new(Some(SECRET_TOKEN.to_string()), Arc::new(Identity::anonymous().unwrap()));
    let findings = collect(&det, &surface, &harness_for(&server)).await;
    let report = report_of(findings, det.family_coverage());

    let json = serde_json::to_string(&report).unwrap();
    let nd = ndjson(&report);
    let sarif = serde_json::to_string(&to_sarif(&report)).unwrap();
    for (fmt, blob) in [("json", &json), ("ndjson", &nd), ("sarif", &sarif)] {
        assert!(!blob.contains(SECRET_TOKEN), "SEC-10: baseline token leaked into {fmt} output");
        assert!(!blob.contains("SPECIALSECRET"), "SEC-10: token payload leaked into {fmt}");
    }
}

/// SEC-10: a distinctive session cookie value fed to the real detector never appears in the output.
#[tokio::test]
async fn sec10_session_cookie_never_reaches_output() {
    const SECRET_COOKIE_VALUE: &str = "SIDVALUE_SUPERSECRET_ZZZ";
    let server = common::FixtureServer::new().await;
    let cookie = format!("sessionid={SECRET_COOKIE_VALUE}; Path=/");
    let c1 = cookie.clone();
    server.register_raw(
        "/login",
        Arc::new(move |_req| {
            (
                200,
                vec![("Set-Cookie".into(), c1.clone()), ("Content-Type".into(), "text/html".into())],
                "<form method=post action=\"/account\"><input name=\"user\"><input name=\"pass\" type=\"password\"></form>".into(),
            )
        }),
    );
    let c2 = cookie.clone();
    server.register_raw(
        "/account",
        Arc::new(move |_req| (200, vec![("Set-Cookie".into(), c2.clone())], "ok".into())),
    );
    let base = server.base_url();
    let login = FormLogin {
        login_url: format!("{base}/login"),
        user_field: "user".into(),
        pass_field: "pass".into(),
        username: "u".into(),
        password: "p".into(),
    };
    let mut surface = empty_surface();
    surface.seed = base.clone();

    let det = SessionFixationDetector::new(Some(login));
    let findings = collect(&det, &surface, &harness_for(&server)).await;
    // Fixation IS present (id not rotated) — so there IS a finding; assert the VALUE is still redacted.
    let report = report_of(findings, det.family_coverage());
    let json = serde_json::to_string(&report).unwrap();
    let nd = ndjson(&report);
    let sarif = serde_json::to_string(&to_sarif(&report)).unwrap();
    for (fmt, blob) in [("json", &json), ("ndjson", &nd), ("sarif", &sarif)] {
        assert!(!blob.contains(SECRET_COOKIE_VALUE), "SEC-10: session cookie value leaked into {fmt}");
    }
}
