//! v11.0 honest output + value hygiene (OUT-14 / SEC-13, P69).
//!
//! Gated on `bizlogic`. OUT-14: the four bizlogic finding kinds + their CWEs (20/1284/681 —
//! NEVER CWE-840) + the per-family `CapabilityStatus` table serialize across JSON / NDJSON /
//! SARIF 2.1.0 relying only on the shipped `rule_for` auto-derivation; every §9.3 status incl.
//! `PolicyBlocked` (money-moving) + `Unassessed` (budget cap) + `Unassessed`/`DiscoveryOnly`
//! renders and is never silently omitted; no `not_present`/`clean`. SEC-13: a target-supplied
//! secret echoed by the server never reaches ANY serialized output (the probe sentinels ARE
//! self-identifying boundary markers in evidence by design — they are NOT captured secrets);
//! sentinels are deterministic (fixed exact values, not RNG-derived).

#![cfg(feature = "bizlogic")]

mod common;

use std::sync::atomic::AtomicUsize;
use std::sync::Arc;

use url::Url;

use evocrawl::capability::CapabilityStatus;
use evocrawl::crawl::StopReason;
use evocrawl::detect::Detector;
use evocrawl::detect::bizlogic::NumericBoundsDetector;
use evocrawl::detect::findings::{Confidence, Finding, ReproducibleRequest, Severity};
use evocrawl::detect::harness::{Harness, Identity, ScanConfig};
use evocrawl::detect::sarif::to_sarif;
use evocrawl::detect::ScanReport;
use evocrawl::detect::inject::coverage::FamilyCoverage;
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::report::AttackSurface;
use evocrawl::scope::Scope;
use evocrawl::surface::{DeclaredInvariant, InvariantKind, InvariantSource, RestOperation, RestParam};

use common::FixtureServer;

const SEED: &str = "https://target.test/";

/// OUT-14: the four bizlogic finding kinds + their CWEs. The CWE set is EXACTLY {20, 1284, 681}
/// (never CWE-840 — mapping-prohibited for black-box). CWE-681 binds non-negative (sign-conversion);
/// CWE-1284 binds numeric-bounds (quantity-out-of-bounds); CWE-20 binds enum/role + cross-field
/// (improper input validation).
const KIND_CWE: [(&str, u32); 4] = [
    ("numeric-bounds-violation", 1284),
    ("non-negative-violation", 681),
    ("enum-or-role-violation", 20),
    ("cross-field-violation", 20),
];

/// The four v11 families (their `--scan` selectors / detector `name()`s).
const FAMILIES: [&str; 4] = ["numeric-bounds", "non-negative", "enum-role", "cross-field"];

fn empty_surface() -> AttackSurface {
    AttackSurface {
        seed: SEED.to_string(),
        target_revision: Default::default(),
        rest_operations: Vec::new(),
        graphql_operations: Vec::new(),
        ws_endpoints: Vec::new(),
        soap_operations: Vec::new(),
        grpcweb_endpoints: Vec::new(),
        asyncapi_channels: Vec::new(),
        stopped_reason: StopReason::Completed,
        pages: vec![],
        forms: vec![],
        endpoints: vec![],
        discovered_endpoints: vec![],
        evo: Default::default(),
        evo_fidelity: None,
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
        severity: Severity::Medium,
        confidence: Confidence::Tentative,
        cwe: Some(cwe),
        endpoint: format!("/{kind}"),
        param: "count".to_string(),
        payload: "boundary probe (sentinels self-identifying)".to_string(),
        evidence: "acceptance-only violation (Tentative); Firm deferred to v11.x".to_string(),
        request: ReproducibleRequest::build(
            "GET",
            "https://target.test/x",
            Vec::new(),
            None,
        ),
    }
}

/// A per-family table exercising the FULL honest lattice — every §9.3 status present (incl.
/// `PolicyBlocked` for money-moving + `Unassessed` for budget cap + `DiscoveryOnly`), none
/// rendered "clean"/"not_present". This is the OUT-14 "every status renders" proof.
fn family_table() -> Vec<FamilyCoverage> {
    vec![
        FamilyCoverage::new("numeric-bounds", CapabilityStatus::Supported, "violation confirmed"),
        FamilyCoverage::new("non-negative", CapabilityStatus::Degraded, "acceptance-only on POST"),
        FamilyCoverage::new("enum-role", CapabilityStatus::PolicyBlocked, "money-moving gated"),
        FamilyCoverage::new("cross-field", CapabilityStatus::Unavailable, "no body skeleton"),
        FamilyCoverage::new("numeric-bounds", CapabilityStatus::NotObserved, "probed, no violation"),
        FamilyCoverage::new("non-negative", CapabilityStatus::Unassessed, "budget cap"),
        FamilyCoverage::new("cross-field", CapabilityStatus::DiscoveryOnly, "relation unparseable"),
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

// ── OUT-14: kinds + coverage render in every format ─────────────────────────────

#[test]
fn bizlogic_kinds_and_coverage_render_in_every_format() {
    let report = synthetic_report();
    let json = serde_json::to_string(&report).unwrap();
    let nd = ndjson(&report);
    let sarif = to_sarif(&report);
    let sarif_str = serde_json::to_string(&sarif).unwrap();

    // Coverage table present in JSON + NDJSON + SARIF, every family present, no format leaking
    // not_present/clean (OUT-14 honesty floor).
    assert!(json.contains("\"family_coverage\""));
    let rules = sarif["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .unwrap();
    let table = sarif["runs"][0]["properties"]["evocrawl/family_coverage"]
        .as_array()
        .unwrap()
        .clone();
    for fam in FAMILIES {
        assert!(json.contains(&format!("\"{fam}\"")), "JSON missing family {fam}");
        assert!(
            nd.contains(&format!("\"family\":\"{fam}\"")),
            "NDJSON missing family {fam}"
        );
        assert!(
            table.iter().any(|r| r["family"] == fam),
            "SARIF missing family {fam}"
        );
    }

    // OUT-14: EVERY §9.3 status renders and is never silently omitted — incl. PolicyBlocked
    // (money-moving) + Unassessed (budget cap) + DiscoveryOnly, the three the close phase
    // specifically calls out.
    for status in [
        "supported",
        "degraded",
        "policy_blocked",
        "unavailable",
        "not_observed",
        "unassessed",
        "discovery_only",
    ] {
        assert!(nd.contains(status), "NDJSON missing status {status}");
        assert!(
            table.iter().any(|r| r["status"] == status),
            "SARIF missing status {status}"
        );
    }
    for (fmt, blob) in [("json", &json), ("ndjson", &nd), ("sarif", &sarif_str)] {
        assert!(!blob.contains("not_present"), "{fmt} leaked not_present");
        assert!(!blob.contains("\"clean\""), "{fmt} leaked clean");
        assert!(!blob.contains("840"), "{fmt} leaked CWE-840 (mapping-prohibited)");
    }

    // OUT-14: every bizlogic kind auto-derives a SARIF rule with its CWE helpUri (shipped
    // `rule_for`, zero SARIF edits). The CWE set is EXACTLY {20, 1284, 681}.
    let cwes: std::collections::HashSet<u32> = KIND_CWE.iter().map(|(_, c)| *c).collect();
    assert!(cwes.contains(&20) && cwes.contains(&1284) && cwes.contains(&681));
    assert!(!cwes.contains(&840), "CWE-840 is mapping-prohibited for black-box");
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

    // Acceptance-only ⇒ Tentative (no Firm without the destructive-gated readback witness).
    for f in &report.findings {
        assert_eq!(
            f.confidence,
            Confidence::Tentative,
            "OUT-14: {} must be Tentative (acceptance-only; Firm deferred to v11.x)",
            f.kind
        );
    }
}

// ── SEC-13: value hygiene — no captured secret/PII reaches any serialized output ──

fn harness_for(server: &FixtureServer) -> Harness {
    let seed = Url::parse(&server.base_url()).unwrap();
    let budget = 1000usize;
    let config = Arc::new(ScanConfig {
        scope: Scope::new(&seed, &[], &[], &[]),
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

/// A GET endpoint with a `count` query param + a declared `max=100` numeric-bounds invariant.
fn surface_with_get(base: &str, path: &str) -> AttackSurface {
    let op = RestOperation {
        method: "GET".into(),
        path: path.into(),
        server: base.to_string(),
        params: vec![RestParam {
            name: "count".into(),
            location: "query".into(),
            required: false,
        }],
        has_request_body: false,
        request_body_media_types: vec![],
        security: vec![],
        provenance: vec!["observed".into()],
        reachable: true,
        mutating: false,
        request_body_schema: None,
        answer_fields: Default::default(),
    };
    let inv = DeclaredInvariant {
        method: "GET".into(),
        path: path.into(),
        server: String::new(),
        field: "count".into(),
        kind: InvariantKind::NumericBounds,
        source: InvariantSource::Declared,
        constraint: serde_json::json!({"max": "100"}),
    };
    AttackSurface {
        seed: base.to_string(),
        stopped_reason: StopReason::Completed,
        pages: vec![],
        forms: vec![],
        endpoints: vec![],
        discovered_endpoints: vec![],
        evo: Default::default(),
        evo_fidelity: None,
        target_revision: Default::default(),
        rest_operations: vec![op],
        graphql_operations: vec![],
        ws_endpoints: vec![],
        soap_operations: vec![],
        grpcweb_endpoints: vec![],
        asyncapi_channels: vec![],
        declared_invariants: vec![inv],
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

/// A VIOLATING fixture that also ECHOES a distinctive server-side secret/PII marker in its
/// response body — simulating a target that leaks a credential in its 200 response. The bizlogic
/// oracle must NOT capture/relay this server-side value into any finding field.
fn register_violating_with_leak(server: &FixtureServer, path: &str, leaked_secret: &str) {
    let secret = leaked_secret.to_string();
    server.register_raw(
        path,
        Arc::new(move |req| {
            let count = common::query_param(&req.query, "count").unwrap_or_default();
            // Echo the count distinctly (sentinel-asymmetry holds) AND leak a server-side secret.
            let body = format!(r#"{{"count":{count},"internal_token":"{secret}"}}"#);
            (
                200,
                vec![("Content-Type".into(), "application/json".into())],
                body,
            )
        }),
    );
}

async fn collect(det: &dyn Detector, surface: &AttackSurface, h: &Harness) -> Vec<Finding> {
    let mut out = Vec::new();
    for c in det.candidates(surface) {
        out.extend(det.run(&c, h).await.unwrap());
    }
    out
}

/// SEC-13: a target-supplied secret echoed by the server in its response body NEVER reaches any
/// serialized output (JSON/NDJSON/SARIF). The probe sentinels ARE in evidence by design (they are
/// deterministic self-identifying boundary markers the ATTACKER sends — NOT captured secrets);
/// the server's `internal_token` is captured data and must stay out of findings.
#[tokio::test]
async fn sec13_server_secret_never_reaches_output() {
    const LEAKED_SECRET: &str = "ZZZ_SERVER_PII_LEAKED_TOKEN_42ZZZ";
    let server = FixtureServer::new().await;
    let base = server.base_url();
    register_violating_with_leak(&server, "/api/count", LEAKED_SECRET);

    let det = NumericBoundsDetector::new();
    let surface = surface_with_get(&base, "/api/count");
    let findings = collect(&det, &surface, &harness_for(&server)).await;

    // The detector FIRED (violation confirmed) — so there IS a finding; assert the secret is absent.
    assert!(!findings.is_empty(), "expected a numeric-bounds violation finding");
    let report = ScanReport {
        findings: findings.clone(),
        notes: Vec::new(),
        family_coverage: det.family_coverage(),
        ..crate::common::blank_report(surface)
    };
    let json = serde_json::to_string(&report).unwrap();
    let nd = ndjson(&report);
    let sarif = serde_json::to_string(&to_sarif(&report)).unwrap();
    for (fmt, blob) in [("json", &json), ("ndjson", &nd), ("sarif", &sarif)] {
        assert!(
            !blob.contains(LEAKED_SECRET),
            "SEC-13: server-side secret leaked into {fmt} output"
        );
    }
    // The per-finding fields must not carry the secret either.
    for f in &findings {
        assert!(!f.evidence.contains(LEAKED_SECRET), "SEC-13: secret in evidence");
        assert!(!f.payload.contains(LEAKED_SECRET), "SEC-13: secret in payload");
    }
}

/// SEC-13: the probe sentinels are DETERMINISTIC self-identifying boundary markers (fixed exact
/// values: the numeric-bounds oracle sends `hi+1` / `hi+2` — NOT RNG-derived, NOT captured data).
/// Two independent runs over the same fixture produce the SAME sentinel-derived evidence.
#[tokio::test]
async fn sec13_sentinels_are_deterministic_self_identifying() {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    // Accept any count + echo distinctly (sentinel-asymmetry holds).
    register_violating_with_leak(&server, "/api/det", "not-a-secret");

    let det = NumericBoundsDetector::new();
    let surface = surface_with_get(&base, "/api/det");
    let h = harness_for(&server);

    let run1 = collect(&det, &surface, &h).await;
    let run2 = collect(&det, &surface, &h).await;
    assert!(!run1.is_empty() && !run2.is_empty(), "expected violations on both runs");

    // The breach sentinels (101 / 102 for max=100) are fixed literals ⇒ identical evidence across
    // runs (deterministic — no RNG, no captured data).
    assert_eq!(
        run1[0].payload, run2[0].payload,
        "SEC-13: sentinels must be deterministic across runs (same fixture ⇒ same probe set)"
    );
    // The sentinels are self-identifying boundary markers in evidence (by design — they are the
    // attacker-sent values, proving the field is effective, NOT a captured secret).
    assert!(
        run1[0].evidence.contains("sentinel-asymmetry"),
        "SEC-13: evidence must document the self-identifying sentinel-asymmetry guard"
    );
}
