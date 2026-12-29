//! Phase 45 (OUT-10) — honest v7 injection output rendering across JSON / NDJSON / SARIF.
//!
//! Gated on `inject`; a default `cargo test` sees zero tests here (default output untouched). Runs:
//!   cargo test --features inject --test inject_output
//!   cargo test --features inject,proto --test inject_output
//!
//! SC1 (OUT-10): the per-family §9.3 coverage table + v7 findings serialize across all three formats
//! — every applicable family present with its honest status (a never-fired family is `not_observed`,
//! never omitted), `NotObserved`/`Unavailable` rows never silently dropped, and `sarif::rule_for`
//! auto-derives each family's rule from `kind`+`cwe` (BOTH host-injection/CWE-644 and
//! header-injection/CWE-113 asserted). SC2 ([RT:M5]): the protocol injection planes render
//! `Unavailable` without `proto` (never `NotObserved`, never omitted) — threaded end-to-end through
//! `run_scan` and rendered in every format.

#![cfg(feature = "inject")]

mod common;

use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use url::Url;

use evocrawl::auth::{Auth, AuthScope};
use evocrawl::capability::CapabilityStatus;
use evocrawl::crawl::StopReason;
use evocrawl::detect::findings::{Confidence, Finding, ReproducibleRequest, Severity};
use evocrawl::detect::harness::{Identity, ScanConfig};
use evocrawl::detect::inject::coverage::FamilyCoverage;
use evocrawl::detect::sarif::to_sarif;
use evocrawl::detect::{DetectorRegistry, ScanReport, run_scan};
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::report::AttackSurface;
use evocrawl::scope::Scope;

const SEED: &str = "https://target.test/";

/// The seven v7 injection families' detector `name()`s, in `budget::INJECT_FAMILIES` order.
const FAMILIES: [&str; 7] = [
    "ssti",
    "cmdi",
    "open-redirect",
    "path-traversal",
    "sqli",
    "nosqli",
    "host-injection",
];

/// The four protocol injection planes rendered in the coverage table (INJ-05 / OUT-10 / [RT:M5]).
const PLANES: [&str; 4] = ["json_body", "rest_openapi", "graphql", "websocket"];

/// Every v7 finding `kind` + its CWE, exactly as the oracles emit them. Eight kinds for seven
/// families — the header/host family emits both `host-injection`/644 and `header-injection`/113.
const KIND_CWE: [(&str, u32); 8] = [
    ("ssti", 1336),
    ("cmdi", 78),
    ("open-redirect", 601),
    ("path-traversal", 22),
    ("sqli", 89),
    ("nosqli", 943),
    ("host-injection", 644),
    ("header-injection", 113),
];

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
        payload: "<payload>".to_string(),
        evidence: "confirmed".to_string(),
        request: ReproducibleRequest {
            method: "GET".to_string(),
            url: format!("https://target.test/{kind}?p=x"),
            headers: vec![],
            curl: "curl ...".to_string(),
            body: None,
        },
    }
}

/// A per-family coverage table exercising the honest lattice: a `Supported` fire, a `Degraded`
/// (cmdi/header ceiling), a `DiscoveryOnly` (open-redirect JS-nav), and a never-fired-but-applicable
/// `NotObserved` (nosqli) — all present, none rendered "clean".
fn family_table() -> Vec<FamilyCoverage> {
    vec![
        FamilyCoverage::new("ssti", CapabilityStatus::Supported, "arithmetic materialization confirmed"),
        FamilyCoverage::new("cmdi", CapabilityStatus::Degraded, "reflected covered; blind unassessed -> v8"),
        FamilyCoverage::new(
            "open-redirect",
            CapabilityStatus::DiscoveryOnly,
            "JS-nav confirmation needs the opt-in browser",
        ),
        FamilyCoverage::new("path-traversal", CapabilityStatus::Supported, "line-anchored known-file signature"),
        FamilyCoverage::new("sqli", CapabilityStatus::Supported, "error-fingerprint + boolean differential"),
        FamilyCoverage::new(
            "nosqli",
            CapabilityStatus::NotObserved,
            "applicable but no probe fired on this surface",
        ),
        FamilyCoverage::new("host-injection", CapabilityStatus::Degraded, "reset/cache poisoning unassessed -> v8"),
    ]
}

fn synthetic_report() -> ScanReport {
    let findings = KIND_CWE.iter().map(|(kind, cwe)| finding(kind, *cwe)).collect();
    ScanReport {
        findings,
        notes: Vec::new(),
        family_coverage: family_table(),
        ..crate::common::blank_report(empty_surface())
    }
}

/// The distinct `kind`-tagged NDJSON records of a report (`kind:"family_coverage"` etc.).
fn ndjson_records(report: &ScanReport, tag: &str) -> Vec<serde_json::Value> {
    let mut buf = Vec::new();
    report.write_ndjson(&mut buf).unwrap();
    String::from_utf8(buf)
        .unwrap()
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|v| v.get("kind").and_then(|k| k.as_str()) == Some(tag))
        .collect()
}

/// SC1 (OUT-10): the per-family coverage table renders in JSON, NDJSON, and SARIF — every family
/// present with its honest snake_case status, a never-fired family as `not_observed` (never omitted),
/// and no format leaking `not_present`/`clean`.
#[test]
fn family_coverage_table_renders_in_every_format() {
    let report = synthetic_report();

    // JSON (serde flatten): the `family_coverage` array carrying every family + honest label.
    let json = serde_json::to_string(&report).unwrap();
    assert!(json.contains("\"family_coverage\""), "JSON missing family_coverage: {json}");
    for fam in FAMILIES {
        assert!(json.contains(&format!("\"{fam}\"")), "JSON coverage table missing family {fam}");
    }
    // The never-fired-but-applicable family (nosqli) is present with its honest status, never omitted.
    assert!(json.contains("not_observed"), "never-fired family MUST render not_observed: {json}");

    // NDJSON: one `kind:"family_coverage"` record per row — every family present, none dropped.
    let fc = ndjson_records(&report, "family_coverage");
    assert_eq!(fc.len(), 7, "NDJSON MUST carry one family_coverage record per family; got {fc:?}");
    for fam in FAMILIES {
        assert!(
            fc.iter().any(|v| v.get("family").and_then(|f| f.as_str()) == Some(fam)),
            "NDJSON family_coverage missing {fam}: {fc:?}"
        );
    }
    assert!(
        fc.iter().any(|v| v.get("status").and_then(|s| s.as_str()) == Some("not_observed")),
        "NDJSON MUST carry the not_observed row (never omitted): {fc:?}"
    );

    // SARIF: the coverage table rides runs[0].properties/evocrawl/family_coverage — every family present.
    let sarif = to_sarif(&report);
    assert_eq!(sarif["version"], "2.1.0");
    let table = &sarif["runs"][0]["properties"]["evocrawl/family_coverage"];
    assert!(table.is_array(), "SARIF MUST carry evocrawl/family_coverage: {sarif}");
    let rows = table.as_array().unwrap();
    for fam in FAMILIES {
        assert!(
            rows.iter().any(|r| r["family"] == fam),
            "SARIF family_coverage missing {fam}"
        );
    }
    assert!(
        rows.iter().any(|r| r["status"] == "not_observed"),
        "SARIF MUST carry the not_observed row (never omitted)"
    );

    // §9.3 honesty string discipline across every format — no `not_present`, no misleading `clean`.
    let ndjson_all = {
        let mut buf = Vec::new();
        report.write_ndjson(&mut buf).unwrap();
        String::from_utf8(buf).unwrap()
    };
    let sarif_str = serde_json::to_string(&sarif).unwrap();
    for (fmt, blob) in [("json", &json), ("ndjson", &ndjson_all), ("sarif", &sarif_str)] {
        assert!(!blob.contains("not_present"), "{fmt} leaked `not_present` (§9.3 forbids it)");
        assert!(!blob.contains("\"clean\""), "{fmt} rendered a misleading `clean` status");
    }
}

/// SC1 (OUT-10): `sarif::rule_for` auto-derives a rule for every v7 finding kind from `kind`+`cwe`,
/// including BOTH host-injection/CWE-644 and header-injection/CWE-113 — asserted explicitly.
#[test]
fn sarif_auto_derives_a_rule_per_family_kind_including_host_and_header() {
    let sarif = to_sarif(&synthetic_report());
    let rules = sarif["runs"][0]["tool"]["driver"]["rules"].as_array().unwrap();

    for (kind, cwe) in KIND_CWE {
        let rule = rules
            .iter()
            .find(|r| r["id"] == kind)
            .unwrap_or_else(|| panic!("SARIF MUST auto-derive a rule for kind {kind}"));
        assert_eq!(
            rule["helpUri"],
            format!("https://cwe.mitre.org/data/definitions/{cwe}.html"),
            "rule {kind} MUST carry its CWE-{cwe} helpUri"
        );
    }

    // Explicit per SC1: both host/header family rules render with their distinct CWEs.
    assert!(
        rules.iter().any(|r| r["id"] == "host-injection"
            && r["helpUri"] == "https://cwe.mitre.org/data/definitions/644.html"),
        "host-injection/CWE-644 rule MUST render"
    );
    assert!(
        rules.iter().any(|r| r["id"] == "header-injection"
            && r["helpUri"] == "https://cwe.mitre.org/data/definitions/113.html"),
        "header-injection/CWE-113 rule MUST render"
    );
}

fn config() -> Arc<ScanConfig> {
    let seed = Url::parse(SEED).unwrap();
    Arc::new(ScanConfig {
        scope: Scope::new(&seed, &[], &[], &[]),
        allow_destructive: false,
        destructive_blocklist: vec![],
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(10_000)),
        budget_max: 10_000,
    })
}

fn identity() -> Arc<Identity> {
    let seed = Url::parse(SEED).unwrap();
    Arc::new(
        Identity::authenticated(
            "owner",
            Auth::Bearer("owner-t".into()),
            AuthScope::new(&seed),
            Default::default(),
            None,
        )
        .unwrap(),
    )
}

fn inject_registry() -> DetectorRegistry {
    let mut r = DetectorRegistry::new();
    r.register(Box::new(evocrawl::detect::ssti::SstiDetector::new()));
    r.register(Box::new(evocrawl::detect::cmdi::CmdiDetector::new()));
    r.register(Box::new(evocrawl::detect::open_redirect::OpenRedirectDetector::new()));
    r.register(Box::new(evocrawl::detect::path_traversal::PathTraversalDetector::new()));
    r.register(Box::new(evocrawl::detect::sqli::SqliDetector::new()));
    r.register(Box::new(evocrawl::detect::nosqli::NosqliDetector::new()));
    r.register(Box::new(evocrawl::detect::header_injection::HeaderInjectionDetector::new()));
    r
}

/// SC2 ([RT:M5], OUT-10): `run_scan` threads the protocol injection planes onto the report END-TO-END
/// — over an empty surface (no probe fires) every family reports its honest `NotObserved` and the
/// four protocol planes are present. Without `proto` they are `Unavailable` (feature absent), never
/// `NotObserved`, never omitted; with `proto` they are reachable (`NotObserved`/`PolicyBlocked`).
#[tokio::test]
async fn run_scan_threads_protocol_planes_rendered_in_every_format() {
    let report = run_scan(empty_surface(), inject_registry(), config(), identity())
        .await
        .unwrap();

    // Every family present (NotObserved — applicable but never fired) + the four planes.
    for fam in FAMILIES {
        assert!(
            report.family_coverage.iter().any(|c| c.family == fam),
            "family {fam} MUST be present in the coverage table (never omitted)"
        );
    }
    for plane in PLANES {
        let row = report
            .family_coverage
            .iter()
            .find(|c| c.family == plane)
            .unwrap_or_else(|| panic!("protocol plane {plane} MUST be present, never omitted"));
        #[cfg(not(feature = "proto"))]
        assert_eq!(
            row.status,
            CapabilityStatus::Unavailable,
            "without proto, plane {plane} MUST be Unavailable, never NotObserved"
        );
        #[cfg(feature = "proto")]
        assert_ne!(
            row.status,
            CapabilityStatus::Unavailable,
            "with proto, plane {plane} is reachable (NotObserved/PolicyBlocked), not Unavailable"
        );
    }

    // The planes render in every format with an honest label, never omitted.
    let json = serde_json::to_string(&report).unwrap();
    let fc = ndjson_records(&report, "family_coverage");
    let sarif = to_sarif(&report);
    let table = sarif["runs"][0]["properties"]["evocrawl/family_coverage"]
        .as_array()
        .expect("SARIF family_coverage array")
        .clone();
    for plane in PLANES {
        assert!(json.contains(&format!("\"{plane}\"")), "JSON missing plane {plane}");
        assert!(
            fc.iter().any(|v| v.get("family").and_then(|f| f.as_str()) == Some(plane)),
            "NDJSON missing plane {plane}"
        );
        assert!(table.iter().any(|r| r["family"] == plane), "SARIF missing plane {plane}");
    }

    #[cfg(not(feature = "proto"))]
    {
        // The no-proto planes render their honest `unavailable` label — never `not_observed`.
        let plane_rows: Vec<&serde_json::Value> =
            fc.iter().filter(|v| PLANES.contains(&v["family"].as_str().unwrap_or(""))).collect();
        assert!(
            plane_rows.iter().all(|v| v["status"] == "unavailable"),
            "without proto every plane row MUST render `unavailable`: {plane_rows:?}"
        );
    }
}
