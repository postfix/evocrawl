//! v12.0 honest output + state/credential hygiene (OUT-15 / SEC-14, P73).
//!
//! Gated on `multistep`. OUT-15: the 8 v12 finding kinds + their CWEs
//! (841/837/841/89/78/918/601/639 — NEVER CWE-840, NEVER `chain-xss`) + the per-family
//! `CapabilityStatus` table serialize across JSON / NDJSON / SARIF 2.1.0 relying only on the
//! shipped `rule_for` auto-derivation; every §9.3 status incl. `PolicyBlocked` (mutating-source
//! chain plant) + `Unassessed` (budget cap) + `DiscoveryOnly` renders and is never silently
//! omitted; no `not_present`/`clean`. SEC-14: a target-supplied secret echoed by the server
//! never reaches ANY serialized output (the probe sentinels ARE self-identifying boundary
//! markers in evidence by design — they are NOT captured secrets); state-changing probe classes
//! stay `PolicyBlocked` unless user-declared; sentinels are deterministic (seeded ChaCha +
//! AtomicUsize).

#![cfg(feature = "multistep")]

mod common;

use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use url::Url;

use evocrawl::capability::CapabilityStatus;
use evocrawl::crawl::StopReason;
use evocrawl::detect::Detector;
use evocrawl::detect::findings::{Confidence, Finding, ReproducibleRequest, Severity};
use evocrawl::detect::harness::{Harness, Identity, ScanConfig};
use evocrawl::detect::multistep::{ChainClass, ChainDetector};
use evocrawl::detect::sarif::to_sarif;
use evocrawl::detect::ScanReport;
use evocrawl::detect::inject::coverage::FamilyCoverage;
use evocrawl::evo::default_executor::TaintGen;
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::report::AttackSurface;
use evocrawl::scope::Scope;
use evocrawl::surface::{DeclaredFlow, FlowSource, Step, WitnessSpec};

use common::FixtureServer;

const SEED: &str = "https://target.test/";

const KIND_CWE: [(&str, u32); 8] = [
    ("workflow-step-skip", 841),
    ("workflow-step-replay", 837),
    ("workflow-step-reorder", 841),
    ("chain-sqli", 89),
    ("chain-cmdi", 78),
    ("chain-ssrf", 918),
    ("chain-redirect", 601),
    ("chain-authz", 639),
];

const FAMILIES: [&str; 6] = [
    "workflow-bypass",
    "chain-sqli",
    "chain-cmdi",
    "chain-ssrf",
    "chain-redirect",
    "chain-authz",
];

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
        param: "data".to_string(),
        payload: "self-identifying boundary marker (deterministic)".to_string(),
        evidence: "acceptance-only or reflection-only (Tentative/Degraded); Firm needs the effect/sink-execution witness".to_string(),
        request: ReproducibleRequest::build(
            "POST",
            "https://target.test/x",
            Vec::new(),
            None,
        ),
    }
}

fn family_table() -> Vec<FamilyCoverage> {
    vec![
        FamilyCoverage::new("workflow-bypass", CapabilityStatus::Supported, "violation confirmed with effect witness"),
        FamilyCoverage::new("chain-sqli", CapabilityStatus::Degraded, "reflection-only"),
        FamilyCoverage::new("chain-cmdi", CapabilityStatus::PolicyBlocked, "mutating-source chain plant gated"),
        FamilyCoverage::new("chain-ssrf", CapabilityStatus::Unavailable, "no declared chain topology"),
        FamilyCoverage::new("chain-redirect", CapabilityStatus::NotObserved, "probed, marker did not surface"),
        FamilyCoverage::new("chain-authz", CapabilityStatus::Unassessed, "budget cap"),
        FamilyCoverage::new("workflow-bypass", CapabilityStatus::DiscoveryOnly, "witness unparseable"),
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
fn multistep_kinds_and_coverage_render_in_every_format() {
    let report = synthetic_report();
    let json = serde_json::to_string(&report).unwrap();
    let nd = ndjson(&report);
    let sarif = to_sarif(&report);
    let sarif_str = serde_json::to_string(&sarif).unwrap();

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
        assert!(!blob.contains("840"), "{fmt} leaked CWE-840 (PROHIBITED category)");
    }

    let cwes: std::collections::HashSet<u32> = KIND_CWE.iter().map(|(_, c)| *c).collect();
    for expected in [841, 837, 89, 78, 918, 601, 639] {
        assert!(cwes.contains(&expected), "CWE-{expected} missing from the v12 CWE set");
    }
    assert!(!cwes.contains(&840), "CWE-840 is MITRE-PROHIBITED — NEVER bind it");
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

    for f in &report.findings {
        assert!(
            f.confidence == Confidence::Tentative,
            "OUT-15: {} must be Tentative/Degraded in the synthetic report (Firm needs the effect witness)",
            f.kind
        );
    }
}

#[test]
fn chain_xss_is_not_a_finding_kind() {
    let report = synthetic_report();
    let json = serde_json::to_string(&report).unwrap();
    let nd = ndjson(&report);
    let sarif = serde_json::to_string(&to_sarif(&report)).unwrap();

    for (fmt, blob) in [("json", &json), ("ndjson", &nd), ("sarif", &sarif)] {
        assert!(
            !blob.contains("chain-xss"),
            "OUT-15: `chain-xss` leaked into {fmt} — it is NOT a v12 finding kind (v2 xss.rs owns stored-XSS)"
        );
    }
    for f in &report.findings {
        assert_ne!(f.kind, "chain-xss");
    }
}

fn harness_for(server: &FixtureServer) -> Harness {
    let seed = Url::parse(&server.base_url()).unwrap();
    let budget = 1000usize;
    let config = Arc::new(ScanConfig {
        scope: Scope::new(&seed, &[], &[], &[]),
        allow_destructive: true,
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

fn chain_surface(base: &str, sink_class: &str) -> AttackSurface {
    AttackSurface {
        seed: base.to_string(),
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
        declared_flows: vec![DeclaredFlow {
            id: "chain".to_string(),
            source: FlowSource::Declared,
            steps: vec![Step {
                id: "plant".to_string(),
                order: 0,
                method: "POST".to_string(),
                url: "/source".to_string(),
                field: "data".to_string(),
                body: None,
                privileged: false,
                prerequisites: vec![],
                auth_transition: false,
                witness: Some(WitnessSpec {
                    readback_url: "/sink".to_string(),
                    sink_class: Some(sink_class.to_string()),
                }),
            }],
            variants: vec![],
        }],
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

async fn collect(
    det: &dyn Detector,
    surface: &AttackSurface,
    h: &Harness,
) -> Vec<Finding> {
    let mut out = Vec::new();
    for c in det.candidates(surface) {
        out.extend(det.run(&c, h).await.unwrap());
    }
    out
}

fn extract_form_field(body: &str, field: &str) -> Option<String> {
    for (k, v) in url::form_urlencoded::parse(body.as_bytes()) {
        if k == field {
            return Some(v.into_owned());
        }
    }
    None
}

#[tokio::test]
async fn sec14_server_secret_never_reaches_output() {
    const LEAKED_SECRET: &str = "ZZZ_SERVER_PII_LEAKED_TOKEN_42ZZZ";
    let server = FixtureServer::new().await;
    let base = server.base_url();

    let store = Arc::new(parking_lot::Mutex::new(String::new()));
    {
        let store = store.clone();
        server.register_raw(
            "/source",
            Arc::new(move |req| {
                let val = extract_form_field(&req.body, "data").unwrap_or_default();
                *store.lock() = val;
                (200, vec![("Content-Type".into(), "text/plain".into())], "stored".into())
            }),
        );
    }
    {
        server.register_raw(
            "/sink",
            Arc::new(move |_req| {
                let stored = store.lock().clone();
                let body = format!(
                    "{stored}\nYou have an error in your SQL syntax; check the manual\n\
                     internal_token=\"{LEAKED_SECRET}\""
                );
                (200, vec![("Content-Type".into(), "text/plain".into())], body)
            }),
        );
    }

    let det = ChainDetector::new(ChainClass::Sqli);
    let surface = chain_surface(&base, "sqli");
    let findings = collect(&det, &surface, &harness_for(&server)).await;

    assert!(!findings.is_empty(), "expected a Firm chain-sqli finding");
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
            "SEC-14: server-side secret leaked into {fmt} output"
        );
    }
    for f in &findings {
        assert!(!f.evidence.contains(LEAKED_SECRET), "SEC-14: secret in evidence");
        assert!(!f.payload.contains(LEAKED_SECRET), "SEC-14: secret in payload");
    }
}

#[test]
fn sec14_sentinels_are_deterministic_self_identifying() {
    let m1 = TaintGen::new(0x4348_494E_u64).next_marker("chain-sqli");
    let m2 = TaintGen::new(0x4348_494E_u64).next_marker("chain-sqli");
    assert_eq!(m1, m2, "same family + same seed ⇒ same marker (deterministic)");

    assert!(
        m1.contains("chain") || m1.contains("sqli") || m1.contains("chain-sqli"),
        "SEC-14: chain sentinel must carry a self-identifying family label: got {m1}"
    );

    let m3 = TaintGen::new(0x4348_494E_u64).next_marker("chain-sqli");
    let m4 = TaintGen::new(0xDEAD_BEEF_F00D_CAFE_u64).next_marker("chain-sqli");
    assert_ne!(m3, m4, "different seeds ⇒ different markers (run-scoped unguessable)");
}

#[tokio::test]
async fn sec14_mutating_source_chain_is_policy_blocked() {
    let server = FixtureServer::new().await;
    let base = server.base_url();

    server.register_raw(
        "/source",
        Arc::new(|_| (200, vec![("Content-Type".into(), "text/plain".into())], "stored".into())),
    );
    server.register_raw(
        "/sink",
        Arc::new(move |_| (200, vec![("Content-Type".into(), "text/plain".into())], String::new())),
    );

    let seed = Url::parse(&base).unwrap();
    let budget = 1000usize;
    let config = Arc::new(ScanConfig {
        scope: Scope::new(&seed, &[], &[], &[]),
        allow_destructive: false,
        destructive_blocklist: vec![],
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(budget)),
        budget_max: budget,
    });
    let harness = Harness {
        config,
        identity: Arc::new(Identity::anonymous().unwrap()),
    };

    let det = ChainDetector::new(ChainClass::Sqli);
    let surface = chain_surface(&base, "sqli");
    let findings = collect(&det, &surface, &harness).await;

    assert!(findings.is_empty(), "mutating-source plant must be gated off without --allow-destructive");

    let coverage = det.family_coverage();
    assert!(
        coverage.iter().any(|r| r.status == CapabilityStatus::PolicyBlocked),
        "SEC-14: mutating-source chain plant must report PolicyBlocked in coverage (got {coverage:?})"
    );
}
