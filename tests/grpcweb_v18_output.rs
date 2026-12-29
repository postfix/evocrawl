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
        notes: Vec::new(),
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

// ── grpcweb-rows: `status` is the label, `note` holds the numbers ────────────────────────────────

use evocrawl::detect::grpcweb_oracle::Untested;

/// One row for each form of the status: the numbers (label, note) each must carry.
fn rows_in_every_form() -> Vec<(GrpcWebMutateStatus, &'static str, &'static str)> {
    let some = || Untested { unit: "mutations", tested: 3, limit: 2, ..Untested::default() };
    let none = || Untested { unit: "mutations", refused: 4, ..Untested::default() };
    let nothing = || Untested { unit: "comparisons", cut: 2, ..Untested::default() };
    vec![
        (GrpcWebMutateStatus::new(format!("{SEED}/a.A/Some"), OracleStatus::Partial(some())), "degraded", "2 of 5 mutations not tested (2 not sent, the request limit was used up)"),
        (GrpcWebMutateStatus::with_counts(format!("{SEED}/a.A/None"), OracleStatus::PolicyBlocked, &none()), "policy_blocked", "4 of 4 mutations not tested (4 refused by the method or address rule (--allow-destructive lifts the method rule))"),
        (GrpcWebMutateStatus::new(format!("{SEED}/a.A/Cut"), OracleStatus::Unassessed(nothing())), "unassessed", "2 of 2 comparisons not tested (2 answer cut)"),
        (GrpcWebMutateStatus::new(format!("{SEED}/a.A/Found"), OracleStatus::SupportedPartial(some())), "supported", "2 of 5 mutations not tested (2 not sent, the request limit was used up)"),
        (GrpcWebMutateStatus::new(format!("{SEED}/a.A/Clean"), OracleStatus::Supported), "supported", ""),
        (GrpcWebMutateStatus::new(format!("{SEED}/a.A/Seen"), OracleStatus::NotObserved), "not_observed", ""),
    ]
}

#[test]
fn each_status_label_with_its_note_round_trips_in_all_three_formats() {
    let table = rows_in_every_form();
    let mut r = v18_report();
    r.grpcweb_mutate_status = table.iter().map(|(row, _, _)| row.clone()).collect();
    let check = |where_: &str, rows: Vec<&serde_json::Value>| {
        assert_eq!(rows.len(), table.len(), "{where_}");
        for (row, (want, label, note)) in rows.iter().zip(&table) {
            assert_eq!(row["endpoint"], want.endpoint, "{where_}");
            assert_eq!(row["status"], *label, "{where_}: {row}");
            if note.is_empty() {
                assert!(row.get("note").is_none(), "{where_}: a row without numbers has no note: {row}");
            } else {
                assert_eq!(row["note"], *note, "{where_}: {row}");
            }
        }
    };
    let json: serde_json::Value = serde_json::from_str(&json_of(&r)).unwrap();
    check("json", json["grpcweb_mutate_status"].as_array().unwrap().iter().collect());
    let lines: Vec<serde_json::Value> = ndjson_of(&r).lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    check("ndjson", lines.iter().filter(|l| l["kind"] == "grpcweb_mutate_status").collect());
    let sarif = to_sarif(&r);
    check("sarif", sarif["runs"][0]["properties"]["evocrawl/grpcweb_mutate_status"].as_array().unwrap().iter().collect());
    // back: the JSON loads into the same rows
    let back: ScanReport = serde_json::from_str(&json_of(&r)).unwrap();
    assert_eq!(back.grpcweb_mutate_status, r.grpcweb_mutate_status);
}

/// A report written before the `note` and `check` fields loads, and a mutation row without a note
/// is written as before (no new keys).
#[test]
fn a_report_written_before_loads_and_a_plain_row_is_unchanged() {
    let old = r#"{"endpoint":"https://t.test/a.A/B","status":"degraded: 2 of 5 mutations not tested (2 answer cut)"}"#;
    let row: GrpcWebMutateStatus = serde_json::from_str(old).unwrap();
    assert!(row.note.is_empty() && row.check.is_empty(), "{row:?}");
    assert_eq!(serde_json::to_string(&row).unwrap(), old, "the row is written back as it was");
    let plain = serde_json::to_string(&GrpcWebMutateStatus::new("e".into(), OracleStatus::Supported)).unwrap();
    assert_eq!(plain, r#"{"endpoint":"e","status":"supported"}"#);
}

/// Without a gRPC-Web endpoint there are no rows, and nothing of them is written in any format.
#[test]
fn no_endpoint_no_rows_and_no_key_in_any_format() {
    for selected in [true, false] {
        assert!(GrpcWebMutateStatus::bola_rows(Vec::new(), selected, false).is_empty());
    }
    let mut r = v18_report();
    r.grpcweb_mutate_status = GrpcWebMutateStatus::bola_rows(Vec::new(), true, false);
    for blob in [json_of(&r), ndjson_of(&r), sarif_of(&r)] {
        assert!(!blob.contains("grpcweb_mutate_status") && !blob.contains("grpcweb-bola"), "{blob}");
    }
}

// ── h2reflect-coverage-reason: why a native-h2 reflection was not tried ──────────────────────────

#[cfg(feature = "proto-h2-reflect")]
mod h2_reflect_reason {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use evocrawl::capability::CapabilityStatus;
    use evocrawl::detect::harness::{Harness, Identity, ScanConfig};
    use evocrawl::protocol::grpcweb::GrpcWebAdapter;
    use evocrawl::ratelimit::HostRateLimiter;
    use evocrawl::scope::Scope;
    use evocrawl::surface::GrpcWebEndpoint;

    const SERVICE: &str = "pkg.Svc";

    /// A TCP listener that counts the connections it accepts.
    async fn counter() -> (u16, Arc<AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let count = Arc::new(AtomicUsize::new(0));
        let counted = count.clone();
        tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                counted.fetch_add(1, Ordering::SeqCst);
                drop(sock);
            }
        });
        (port, count)
    }

    fn harness(origin: &str, excludes: &[&str], blocklist: &[&str], budget: usize) -> Harness {
        let seed = url::Url::parse(origin).unwrap();
        let excludes: Vec<String> = excludes.iter().map(|s| s.to_string()).collect();
        let config = Arc::new(ScanConfig {
            scope: Scope::new(&seed, &[], &[], &excludes),
            allow_destructive: false,
            destructive_blocklist: blocklist.iter().map(|s| s.to_string()).collect(),
            rate_limiter: HostRateLimiter::new(0),
            budget: Arc::new(AtomicUsize::new(budget)),
            budget_max: budget.max(1),
        });
        Harness { config, identity: Arc::new(Identity::anonymous().unwrap()) }
    }

    async fn run(excludes: &[&str], blocklist: &[&str], budget: usize) -> (GrpcWebAdapter, evocrawl::report::AttackSurface, usize) {
        let (port, count) = counter().await;
        let origin = format!("https://127.0.0.1:{port}");
        let mut surface = super::empty_surface();
        surface.grpcweb_endpoints.push(GrpcWebEndpoint {
            service: SERVICE.to_string(),
            method: "Echo".to_string(),
            endpoint: format!("{origin}/{SERVICE}/Echo"),
            content_subtype: "grpc-web-text".to_string(),
            schema_coverage: "degraded".to_string(),
            reachable: false,
            reflect_transport: String::new(),
        });
        let h = harness(&format!("{origin}/"), excludes, blocklist, budget);
        let adapter = GrpcWebAdapter::enrich_surface_reflect_h2(&mut surface, &h).await;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        (adapter, surface, count.load(Ordering::SeqCst))
    }

    fn row(adapter: &GrpcWebAdapter) -> Option<evocrawl::capability::AdapterCapability> {
        adapter.native_reflect_capability().into_iter().find(|r| r.capability == "reflect-native-h2")
    }

    /// An excluded service: no connection, and the row says it was not tried, why, and which service.
    #[tokio::test]
    async fn an_excluded_service_is_named_as_not_tried_with_its_reason() {
        let (adapter, surface, connections) = run(&["pkg.Svc"], &[], 100).await;
        assert_eq!(connections, 0);
        assert_eq!(surface.grpcweb_endpoints[0].schema_coverage, "degraded");
        let row = row(&adapter).expect("a row");
        assert_eq!(row.status, CapabilityStatus::PolicyBlocked, "{row:?}");
        assert!(row.note.contains("not tried") && row.note.contains("out of scope") && row.note.contains(SERVICE), "{}", row.note);
    }

    #[tokio::test]
    async fn a_blocked_word_is_named_as_destructive_gated() {
        let (adapter, _, connections) = run(&[], &["Svc"], 100).await;
        assert_eq!(connections, 0);
        let row = row(&adapter).expect("a row");
        assert_eq!(row.status, CapabilityStatus::PolicyBlocked, "{row:?}");
        assert!(row.note.contains("blocked word") && row.note.contains(SERVICE), "{}", row.note);
    }

    #[tokio::test]
    async fn an_exhausted_budget_is_named_as_the_request_limit() {
        let (adapter, _, connections) = run(&[], &[], 0).await;
        assert_eq!(connections, 0);
        let row = row(&adapter).expect("a row");
        assert_eq!(row.status, CapabilityStatus::Unassessed, "{row:?}");
        assert!(row.note.contains("request limit"), "{}", row.note);
    }

    /// The path that is not refused: the door connects (the listener does not speak TLS, so the
    /// recon fails as a transport failure). Nothing is asserted about a refusal.
    #[tokio::test]
    async fn a_service_that_is_not_excluded_is_still_tried() {
        let (adapter, surface, connections) = run(&["unrelated.pattern"], &[], 100).await;
        assert!(connections >= 1, "a connection arrived");
        assert_eq!(surface.grpcweb_endpoints[0].schema_coverage, "degraded");
        if let Some(row) = row(&adapter) {
            assert!(!row.note.contains("out of scope") && !row.note.contains("blocked word"), "{}", row.note);
        }
    }
}
