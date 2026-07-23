//! v18.0 P106 (OUT-20) — HONEST OUTPUT round-trip for the gRPC-completion legs, NET-FREE.
//!
//!   cargo test --no-default-features --features proto-grpcweb-mutate --test grpcweb_v18_output
//!
//! Proves the v18 lifts render across ALL THREE machine formats (JSON / NDJSON / SARIF 2.1.0):
//!   * the STATIC §9.3 gRPC-Web rows discover/import/execute/mutate are ALL present (never silently
//!     omitted, no false clean);
//!   * the v18 mutation finding classes + their CWEs (SQLi 89, SSTI 1336, mass-assignment 915,
//!     robustness 20) round-trip in every format; CWE-840 appears in NONE;
//!   * the RUNTIME axes round-trip: per-endpoint `schema_coverage` (import lift) + `reflect_transport`
//!     (native-h2 second-socket auditability) + the per-endpoint mutate `OracleStatus` verdict
//!     (`supported`/`not_observed`/`degraded`/`policy_blocked`) — every status label renders;
//!   * serializing twice is byte-identical (deterministic field order).
#![cfg(feature = "proto-grpcweb-mutate")]

use evocrawl::detect::ScanReport;
use evocrawl::detect::findings::{Confidence, Finding, ReproducibleRequest, Severity};
use evocrawl::detect::grpcweb_mutate::GrpcWebMutateStatus;
use evocrawl::detect::grpcweb_oracle::OracleStatus;
use evocrawl::detect::sarif::to_sarif;
use evocrawl::protocol::adapter_capability_table;
use evocrawl::report::AttackSurface;
use evocrawl::surface::GrpcWebEndpoint;

const SEED: &str = "https://target.test";

/// The v18 mutation finding classes with the PRIMARY CWE the engine emits per class (grepped from
/// `src/detect/grpcweb_mutate.rs`): SQLi 89, SSTI 1336, mass-assignment 915, robustness 20. No class
/// maps to CWE-840 (mapping-prohibited for black-box).
const MUTATE_CLASSES: &[(&str, u32)] = &[
    ("grpcweb-mutate-sqli", 89),
    ("grpcweb-mutate-ssti", 1336),
    ("grpcweb-mutate-mass-assignment", 915),
    ("grpcweb-mutate-robustness", 20),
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
        stopped_reason: evocrawl::crawl::StopReason::Completed,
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
    }
}

fn finding(kind: &str, cwe: u32) -> Finding {
    let endpoint = format!("{SEED}/store.Store/Search");
    Finding {
        kind: kind.to_string(),
        severity: Severity::High,
        confidence: Confidence::Firm,
        cwe: Some(cwe),
        endpoint: endpoint.clone(),
        param: "q".to_string(),
        payload: "engine-authored-payload".to_string(),
        evidence: format!("{kind} verdict (CWE-{cwe}); own payload only, no decoded value (SEC-02)"),
        request: ReproducibleRequest::build("POST", &endpoint, Vec::new(), None),
    }
}

/// A report carrying: the four static §9.3 gRPC-Web rows, one fired finding per v18 mutation class,
/// two runtime-lifted endpoints (native-h2 + grpc-web-text) plus one degraded, and the four mutate
/// runtime `OracleStatus` verdicts.
fn v18_report() -> ScanReport {
    let mut surface = empty_surface();
    // Runtime reflection/import lift + native-h2 second-socket auditability.
    surface.grpcweb_endpoints.push(GrpcWebEndpoint {
        service: "store.Store".to_string(),
        method: "Search".to_string(),
        endpoint: format!("{SEED}/store.Store/Search"),
        content_subtype: "grpc-web-text".to_string(),
        schema_coverage: "supported".to_string(),
        reachable: false,
        reflect_transport: "native-h2".to_string(),
    });
    surface.grpcweb_endpoints.push(GrpcWebEndpoint {
        service: "cart.Cart".to_string(),
        method: "Add".to_string(),
        endpoint: format!("{SEED}/cart.Cart/Add"),
        content_subtype: "grpc-web-text".to_string(),
        schema_coverage: "supported".to_string(),
        reachable: false,
        reflect_transport: "grpc-web-text".to_string(),
    });
    surface.grpcweb_endpoints.push(GrpcWebEndpoint {
        service: "opaque.Svc".to_string(),
        method: "Op".to_string(),
        endpoint: format!("{SEED}/opaque.Svc/Op"),
        content_subtype: "grpc-web-text".to_string(),
        schema_coverage: "degraded".to_string(),
        reachable: false,
        reflect_transport: String::new(),
    });

    let findings = MUTATE_CLASSES.iter().map(|(k, c)| finding(k, *c)).collect();

    // The four honest mutate runtime verdicts — every OracleStatus label present, no false clean.
    let grpcweb_mutate_status = vec![
        GrpcWebMutateStatus::new(format!("{SEED}/store.Store/Search"), OracleStatus::Supported),
        GrpcWebMutateStatus::new(format!("{SEED}/cart.Cart/Add"), OracleStatus::NotObserved),
        GrpcWebMutateStatus::new(format!("{SEED}/opaque.Svc/Op"), OracleStatus::Degraded),
        GrpcWebMutateStatus::new(format!("{SEED}/lock.Svc/Do"), OracleStatus::PolicyBlocked),
    ];

    ScanReport {
        surface,
        findings,
        finding_fidelity: Vec::new(),
        coverage: Vec::new(),
        #[cfg(feature = "proto")]
        adapter_capabilities: adapter_capability_table(),
        #[cfg(feature = "inject")]
        family_coverage: Vec::new(),
        #[cfg(feature = "discover")]
        discovered_operations: Vec::new(),
        #[cfg(feature = "discover")]
        discovery_links: Vec::new(),
        #[cfg(feature = "discover")]
        discovery_coverage: Vec::new(),
        #[cfg(feature = "proto-grpcweb-mutate")]
        grpcweb_mutate_status,
    }
}

fn json_of(r: &ScanReport) -> String {
    serde_json::to_string(r).unwrap()
}

fn ndjson_of(r: &ScanReport) -> String {
    let mut buf = Vec::new();
    r.write_ndjson(&mut buf).unwrap();
    String::from_utf8(buf).unwrap()
}

fn sarif_of(r: &ScanReport) -> String {
    serde_json::to_string(&to_sarif(r)).unwrap()
}

/// The four static §9.3 gRPC-Web rows are ALL present in every format (never silently omitted).
#[test]
fn static_grpcweb_rows_render_in_all_formats() {
    let r = v18_report();
    let (json, ndjson, sarif) = (json_of(&r), ndjson_of(&r), sarif_of(&r));
    for (label, blob) in [("json", &json), ("ndjson", &ndjson), ("sarif", &sarif)] {
        for row in ["discover", "import", "execute", "mutate"] {
            assert!(
                blob.contains(&format!("\"{row}\"")),
                "{label}: §9.3 grpc-web row `{row}` MUST render"
            );
        }
    }
    // The SARIF static-capability axis is the run-level PropertyBag.
    let v = to_sarif(&r);
    let caps = v["runs"][0]["properties"]["evocrawl/adapter_capabilities"]
        .as_array()
        .expect("SARIF carries evocrawl/adapter_capabilities");
    let grpcweb_rows: Vec<_> = caps
        .iter()
        .filter(|row| row["adapter"] == "grpcweb")
        .map(|row| row["capability"].as_str().unwrap())
        .collect();
    for row in ["discover", "import", "execute", "mutate"] {
        assert!(grpcweb_rows.contains(&row), "SARIF §9.3 grpc-web `{row}` present");
    }
}

/// Every v18 mutation finding class + CWE round-trips across JSON/NDJSON/SARIF; CWE-840 nowhere.
#[test]
fn mutation_finding_classes_and_cwes_round_trip() {
    let r = v18_report();
    let (json, ndjson, sarif) = (json_of(&r), ndjson_of(&r), sarif_of(&r));
    for (label, blob) in [("json", &json), ("ndjson", &ndjson), ("sarif", &sarif)] {
        for (kind, cwe) in MUTATE_CLASSES {
            assert!(blob.contains(kind), "{label}: finding class `{kind}` MUST render");
            assert!(
                blob.contains(&format!("CWE-{cwe}")) || blob.contains(&format!("\"cwe\":{cwe}")),
                "{label}: CWE-{cwe} for `{kind}` MUST render (as `CWE-N` or `\"cwe\":N`)"
            );
        }
        assert!(
            !blob.contains("CWE-840") && !blob.contains("\"cwe\":840"),
            "{label}: CWE-840 is mapping-prohibited and MUST NOT appear"
        );
    }
}

/// The mutate RUNTIME per-endpoint status axis round-trips; every OracleStatus label renders and the
/// static `mutate` PolicyBlocked ceiling is NOT conflated with the runtime axis.
#[test]
fn mutate_runtime_status_axis_round_trips() {
    let r = v18_report();
    let (json, ndjson, sarif) = (json_of(&r), ndjson_of(&r), sarif_of(&r));
    for (label, blob) in [("json", &json), ("ndjson", &ndjson), ("sarif", &sarif)] {
        for status in ["supported", "not_observed", "degraded", "policy_blocked"] {
            assert!(
                blob.contains(status),
                "{label}: mutate runtime status `{status}` MUST render (no silent omission)"
            );
        }
    }
    // SARIF: the mutate runtime axis is its OWN PropertyBag, DISTINCT from adapter_capabilities.
    let v = to_sarif(&r);
    let axis = v["runs"][0]["properties"]["evocrawl/grpcweb_mutate_status"]
        .as_array()
        .expect("SARIF carries evocrawl/grpcweb_mutate_status");
    assert_eq!(axis.len(), 4, "four per-endpoint mutate verdicts");
    let labels: Vec<&str> = axis.iter().map(|row| row["status"].as_str().unwrap()).collect();
    for status in ["supported", "not_observed", "degraded", "policy_blocked"] {
        assert!(labels.contains(&status), "SARIF mutate axis carries `{status}`");
    }
}

/// The native-h2 SECOND-SOCKET auditability axis (`reflect_transport`) round-trips, recording WHICH
/// transport achieved each lift.
#[test]
fn native_h2_reflect_transport_axis_round_trips() {
    let r = v18_report();
    let (json, ndjson, sarif) = (json_of(&r), ndjson_of(&r), sarif_of(&r));
    for (label, blob) in [("json", &json), ("ndjson", &ndjson), ("sarif", &sarif)] {
        assert!(blob.contains("native-h2"), "{label}: native-h2 transport label MUST render");
        assert!(blob.contains("grpc-web-text"), "{label}: grpc-web-text transport label MUST render");
    }
    // The degraded endpoint carries an EMPTY reflect_transport (skip-serialized) — no false lift.
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    let eps = v["grpcweb_endpoints"].as_array().unwrap();
    let degraded = eps.iter().find(|e| e["schema_coverage"] == "degraded").unwrap();
    assert!(
        degraded.get("reflect_transport").is_none(),
        "a degraded endpoint records NO achieving transport (skip-if-empty)"
    );
}

/// Deterministic field order: serializing the same report twice is byte-identical in every format.
#[test]
fn output_is_deterministic() {
    let r = v18_report();
    assert_eq!(json_of(&r), json_of(&r), "JSON non-deterministic");
    assert_eq!(ndjson_of(&r), ndjson_of(&r), "NDJSON non-deterministic");
    assert_eq!(sarif_of(&r), sarif_of(&r), "SARIF non-deterministic");
    // And across two independently built reports (no run-to-run drift).
    assert_eq!(sarif_of(&v18_report()), sarif_of(&v18_report()), "SARIF drift across builds");
}
