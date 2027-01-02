//! Phase 38 (OUT-09, ADAPTER-02, §9.3) — honest v6 output rendering across JSON / NDJSON / SARIF.
//!
//! Gated on `proto` (the capability table + recovered-surface fields only exist then); a default
//! `cargo test` sees zero tests here, so the default build/output is untouched.
//!   cargo test --features proto-graphql,proto-openapi,proto-ws --test protocol_output
#![cfg(feature = "proto")]

use evocrawl::crawl::StopReason;
use evocrawl::detect::ScanReport;
use evocrawl::detect::sarif::to_sarif;
use evocrawl::protocol::adapter_capability_table;
use evocrawl::protocol::capability::CapabilityStatus;
use evocrawl::report::AttackSurface;
#[cfg(feature = "proto-grpcweb")]
use evocrawl::surface::GrpcWebEndpoint;
use evocrawl::surface::{GraphQlOperation, RestOperation, WsEndpoint};

fn surface_with_v6() -> AttackSurface {
    AttackSurface {
        seed: "http://ex.com/".into(),
        stopped_reason: StopReason::Completed,
        pages: vec![],
        forms: vec![],
        endpoints: vec![],
        discovered_endpoints: vec![],
        evo: Default::default(),
        evo_fidelity: None,
        target_revision: Default::default(),
        rest_operations: vec![RestOperation {
            method: "GET".into(),
            path: "/users/{id}".into(),
            server: "http://ex.com".into(),
            params: vec![],
            has_request_body: false,
            request_body_media_types: vec![],
            security: vec![],
            provenance: vec!["openapi-spec".into()],
            reachable: false,
            mutating: false,
            #[cfg(feature = "proto")]
            request_body_schema: None,
            #[cfg(feature = "proto")]
            answer_fields: Default::default(),
        }],
        graphql_operations: vec![GraphQlOperation {
            name: "user".into(),
            op_type: "query".into(),
            endpoint: "http://ex.com/graphql".into(),
            args: vec![],
            return_type: "User".into(),
            recovery: "introspection".into(),
            schema_existence: true,
            operation_reachable: false,
            mutating: false,
        }],
        ws_endpoints: vec![WsEndpoint {
            url: "ws://ex.com/live".into(),
            discovery: "jstier2:new-websocket".into(),
            subprotocol: String::new(),
            messages: vec![],
        }],
        soap_operations: vec![],
        grpcweb_endpoints: vec![],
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

fn report_with_caps() -> ScanReport {
    ScanReport {
        surface: surface_with_v6(),
        findings: vec![],
        notes: Vec::new(),
        finding_fidelity: vec![],
        coverage: vec![],
        adapter_capabilities: adapter_capability_table(),
        #[cfg(feature = "inject")]
        family_coverage: vec![],
        #[cfg(feature = "discover")]
        discovered_operations: vec![],
        #[cfg(feature = "discover")]
        discovery_links: vec![],
        #[cfg(feature = "discover")]
        discovery_coverage: vec![],
        #[cfg(feature = "proto-grpcweb-mutate")]
        grpcweb_mutate_status: vec![],
        #[cfg(feature = "secretscan")]
        secret_coverage: Vec::new(),
    }
}

/// SC1/§9.3: the capability table lists EVERY known adapter (never silently omitted); a compiled
/// adapter reports its real status, a feature-disabled one reports `Unavailable` (present).
/// v10 (OUT-13): the six-family set — openapi, graphql, websocket, soap, grpcweb, asyncapi.
#[test]
fn capability_table_lists_every_known_adapter_honestly() {
    let t = adapter_capability_table();
    for a in [
        "openapi",
        "graphql",
        "websocket",
        "soap",
        "grpcweb",
        "asyncapi",
    ] {
        assert!(
            t.iter().any(|c| c.adapter == a),
            "adapter {a} MUST have a row (never omitted)"
        );
    }

    #[cfg(feature = "proto-openapi")]
    assert!(
        t.iter()
            .filter(|c| c.adapter == "openapi")
            .all(|c| c.status != CapabilityStatus::Unavailable)
    );
    #[cfg(not(feature = "proto-openapi"))]
    assert!(
        t.iter()
            .any(|c| c.adapter == "openapi" && c.status == CapabilityStatus::Unavailable)
    );

    #[cfg(feature = "proto-graphql")]
    assert!(
        t.iter()
            .filter(|c| c.adapter == "graphql")
            .all(|c| c.status != CapabilityStatus::Unavailable)
    );
    #[cfg(not(feature = "proto-graphql"))]
    assert!(
        t.iter()
            .any(|c| c.adapter == "graphql" && c.status == CapabilityStatus::Unavailable)
    );

    #[cfg(feature = "proto-ws")]
    assert!(
        t.iter()
            .any(|c| c.adapter == "websocket" && c.status == CapabilityStatus::Supported)
    );
    #[cfg(not(feature = "proto-ws"))]
    assert!(
        t.iter()
            .any(|c| c.adapter == "websocket" && c.status == CapabilityStatus::Unavailable)
    );

    // v10 families — same honest contract: compiled ⇒ real rows; feature-off ⇒ an `Unavailable`
    // row that is PRESENT (never silently omitted).
    #[cfg(feature = "proto-soap")]
    assert!(
        t.iter()
            .filter(|c| c.adapter == "soap")
            .all(|c| c.status != CapabilityStatus::Unavailable)
    );
    #[cfg(not(feature = "proto-soap"))]
    assert!(
        t.iter()
            .any(|c| c.adapter == "soap" && c.status == CapabilityStatus::Unavailable)
    );

    #[cfg(feature = "proto-grpcweb")]
    assert!(
        t.iter()
            .filter(|c| c.adapter == "grpcweb")
            .all(|c| c.status != CapabilityStatus::Unavailable)
    );
    #[cfg(not(feature = "proto-grpcweb"))]
    assert!(
        t.iter()
            .any(|c| c.adapter == "grpcweb" && c.status == CapabilityStatus::Unavailable)
    );

    #[cfg(feature = "proto-asyncapi")]
    assert!(
        t.iter()
            .filter(|c| c.adapter == "asyncapi")
            .all(|c| c.status != CapabilityStatus::Unavailable)
    );
    #[cfg(not(feature = "proto-asyncapi"))]
    assert!(
        t.iter()
            .any(|c| c.adapter == "asyncapi" && c.status == CapabilityStatus::Unavailable)
    );
}

/// OUT-13: the six-family table renders in DETERMINISTIC order — openapi → graphql → websocket →
/// soap → grpcweb → asyncapi (the v6 three keep their golden order; v10 appends) — regardless of
/// which adapter features are compiled.
#[test]
fn capability_table_order_is_deterministic() {
    let t = adapter_capability_table();
    let mut seen: Vec<&str> = Vec::new();
    for c in &t {
        if !seen.contains(&c.adapter.as_str()) {
            seen.push(c.adapter.as_str());
        }
    }
    assert_eq!(
        seen,
        ["openapi", "graphql", "websocket", "soap", "grpcweb", "asyncapi"],
        "first-row-per-adapter order MUST be the canonical six-family sequence"
    );
}

/// OUT-13 / [RT:unassessed]: EVERY §9.3 status variant — including `Unassessed` ("budget or
/// reachability prevented assessment") — serializes under its snake_case wire label in EACH output
/// format (JSON / NDJSON / SARIF 2.1.0) and is never silently omitted.
#[test]
fn every_capability_status_renders_in_every_format() {
    use evocrawl::protocol::AdapterCapability;
    let mut report = report_with_caps();
    report.adapter_capabilities = [
        (CapabilityStatus::Supported, "supported"),
        (CapabilityStatus::DiscoveryOnly, "discovery_only"),
        (CapabilityStatus::Degraded, "degraded"),
        (CapabilityStatus::PolicyBlocked, "policy_blocked"),
        (CapabilityStatus::Unavailable, "unavailable"),
        (CapabilityStatus::NotObserved, "not_observed"),
        (CapabilityStatus::Unassessed, "unassessed"),
    ]
    .iter()
    .map(|(status, label)| {
        AdapterCapability::new("probe", *label, *status, format!("{label} row"))
    })
    .collect();

    let json = serde_json::to_string(&report).unwrap();
    let mut ndjson_buf = Vec::new();
    report.write_ndjson(&mut ndjson_buf).unwrap();
    let ndjson = String::from_utf8(ndjson_buf).unwrap();
    let sarif = serde_json::to_string(&to_sarif(&report)).unwrap();

    for label in [
        "supported",
        "discovery_only",
        "degraded",
        "policy_blocked",
        "unavailable",
        "not_observed",
        "unassessed",
    ] {
        let needle = format!("\"{label}\"");
        assert!(json.contains(&needle), "JSON omitted status {label}");
        assert!(ndjson.contains(&needle), "NDJSON omitted status {label}");
        assert!(sarif.contains(&needle), "SARIF omitted status {label}");
    }
    // Round-trip: every rendered label parses back to its variant (no drift in the lattice).
    for status in [
        CapabilityStatus::Supported,
        CapabilityStatus::DiscoveryOnly,
        CapabilityStatus::Degraded,
        CapabilityStatus::PolicyBlocked,
        CapabilityStatus::Unavailable,
        CapabilityStatus::NotObserved,
        CapabilityStatus::Unassessed,
    ] {
        assert_eq!(
            CapabilityStatus::from_wire(status.as_str()),
            Some(status),
            "wire label round-trips"
        );
    }
}

/// SC1/SC2: recovered REST/GraphQL operations + WS endpoints appear in JSON + NDJSON; the capability
/// table renders in JSON, NDJSON (`kind:"adapter_capability"`), and the SARIF run-level PropertyBag.
#[test]
fn capability_table_and_operations_render_in_json_ndjson_sarif() {
    let report = report_with_caps();

    // JSON (serde flatten) — recovered surface + capability array.
    let json = serde_json::to_string(&report).unwrap();
    for key in [
        "rest_operations",
        "graphql_operations",
        "ws_endpoints",
        "adapter_capabilities",
    ] {
        assert!(
            json.contains(&format!("\"{key}\"")),
            "JSON missing {key}: {json}"
        );
    }
    assert!(json.contains("websocket"));

    // NDJSON — one `kind`-tagged record per operation + capability row.
    let mut buf = Vec::new();
    report.write_ndjson(&mut buf).unwrap();
    let ndjson = String::from_utf8(buf).unwrap();
    let kinds: Vec<String> = ndjson
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter_map(|v| v.get("kind").and_then(|k| k.as_str()).map(String::from))
        .collect();
    for k in [
        "rest_operation",
        "graphql_operation",
        "ws_endpoint",
        "adapter_capability",
    ] {
        assert!(
            kinds.iter().any(|x| x == k),
            "NDJSON MUST carry a {k} record; got {kinds:?}"
        );
    }

    // SARIF 2.1.0 — the capability table rides runs[0].properties (mirror the coverage PropertyBag).
    let sarif = to_sarif(&report);
    assert_eq!(sarif["version"], "2.1.0");
    let caps = &sarif["runs"][0]["properties"]["evocrawl/adapter_capabilities"];
    assert!(
        caps.is_array(),
        "SARIF MUST carry evocrawl/adapter_capabilities: {sarif}"
    );
    assert!(
        caps.as_array()
            .unwrap()
            .iter()
            .any(|c| c["adapter"] == "websocket")
    );
}

/// SC3 (§9.3 honesty string discipline): the honest statuses render as their snake_case labels; NO
/// format ever emits `not_present`, nor a misleading `clean` status — in JSON, NDJSON, or SARIF.
#[test]
fn honesty_string_discipline_across_all_formats() {
    let report = report_with_caps();
    let json = serde_json::to_string(&report).unwrap();
    let mut ndjson = Vec::new();
    report.write_ndjson(&mut ndjson).unwrap();
    let ndjson = String::from_utf8(ndjson).unwrap();
    let sarif = serde_json::to_string(&to_sarif(&report)).unwrap();

    for (fmt, blob) in [("json", &json), ("ndjson", &ndjson), ("sarif", &sarif)] {
        assert!(
            !blob.contains("not_present"),
            "{fmt} leaked `not_present` (§9.3 forbids it)"
        );
        assert!(
            !blob.contains("\"clean\""),
            "{fmt} rendered a misleading `clean` status"
        );
    }
    // The capability table carries honest §9.3 snake_case status labels. A build with a specific
    // adapter (`proto-openapi`/`-graphql`/`-ws`) renders `supported`; the bare `proto` umbrella
    // compiles no adapter, so every row is `unavailable` (present in the table, never omitted) —
    // still an honest label. Assert an honest status label renders regardless of which adapters
    // are compiled (the discipline is honest labels present, forbidden labels absent).
    const HONEST_LABELS: [&str; 7] = [
        "supported",
        "discovery_only",
        "degraded",
        "policy_blocked",
        "unavailable",
        "not_observed",
        "unassessed",
    ];
    assert!(
        HONEST_LABELS
            .iter()
            .any(|l| json.contains(&format!("\"{l}\""))),
        "capability rows must carry honest snake_case status labels: {json}"
    );
}

/// SC1 (BUILD-12): the pure recovery + capability paths are DETERMINISTIC — byte-identical output
/// across repeated runs (no `HashMap`-iteration or RNG nondeterminism; outputs sorted/deduped). The
/// stochastic-but-bounded paths (GraphQL fallback probing, WS read window) are exercised
/// deterministically by `graphql_integration` / `ws_integration` against fixed-seed in-process
/// fixtures; this pins the recovery/table serialization.
#[test]
fn recovery_and_capability_table_are_deterministic() {
    // The capability table is byte-stable across calls.
    assert_eq!(adapter_capability_table(), adapter_capability_table());

    #[cfg(feature = "proto-ws")]
    {
        use evocrawl::protocol::ws::WsAdapter;
        let s = surface_with_v6();
        assert_eq!(
            WsAdapter::discover_from_surface(&s),
            WsAdapter::discover_from_surface(&s),
            "WS discovery is deterministic"
        );
    }

    #[cfg(feature = "proto-graphql")]
    {
        use evocrawl::protocol::graphql::GraphQlAdapter;
        const DOC: &str = r#"{"data":{"__schema":{"queryType":{"name":"Query"},"mutationType":null,"subscriptionType":null,"types":[{"kind":"OBJECT","name":"Query","fields":[{"name":"zeta","args":[],"type":{"kind":"SCALAR","name":"String"}},{"name":"alpha","args":[{"name":"id","type":{"kind":"SCALAR","name":"ID"}}],"type":{"kind":"OBJECT","name":"User"}}]}]}}}"#;
        let a = GraphQlAdapter::import_introspection("http://x/graphql", DOC).unwrap();
        let b = GraphQlAdapter::import_introspection("http://x/graphql", DOC).unwrap();
        assert_eq!(
            serde_json::to_string(&a).unwrap(),
            serde_json::to_string(&b).unwrap(),
            "introspection import is byte-identical across runs"
        );
        let names: Vec<&str> = a.iter().map(|o| o.name.as_str()).collect();
        let mut sorted = names.clone();
        sorted.sort_unstable();
        assert_eq!(names, sorted, "recovered ops are in deterministic (name-sorted) order");
    }

    #[cfg(feature = "proto-openapi")]
    {
        use evocrawl::protocol::openapi::OpenApiAdapter;
        const SPEC: &str = r#"{"openapi":"3.0.0","info":{"title":"t","version":"1"},"paths":{"/zebra":{"get":{}},"/apple":{"get":{}}}}"#;
        let a = OpenApiAdapter::import_spec(SPEC).unwrap();
        let b = OpenApiAdapter::import_spec(SPEC).unwrap();
        assert_eq!(a, b, "OpenAPI spec import is deterministic");
        let paths: Vec<&str> = a.iter().map(|o| o.path.as_str()).collect();
        let mut sorted = paths.clone();
        sorted.sort_unstable();
        assert_eq!(paths, sorted, "recovered REST ops are in deterministic (path-sorted) order");
    }
}

// ══ GRPCWEB-12 (P99) Step 3b: RUNTIME per-endpoint status matrix across JSON / NDJSON / SARIF ══
//
// The §9.3 runtime axis (per-endpoint `schema_coverage`) is DISTINCT from the STATIC
// `adapter_capabilities` axis. Each of Supported / PolicyBlocked / NotObserved / Degraded must
// render honestly in every output format — no status silently dropped, no false-clean.
#[cfg(feature = "proto-grpcweb")]
#[test]
fn grpcweb_runtime_status_matrix_renders_across_json_ndjson_sarif() {
    use std::collections::BTreeSet;
    let statuses = ["supported", "policy_blocked", "not_observed", "degraded"];
    let mut report = report_with_caps();
    report.surface.grpcweb_endpoints = statuses
        .iter()
        .enumerate()
        .map(|(i, st)| GrpcWebEndpoint {
            service: format!("pkg.Svc{i}"),
            method: format!("M{i}"),
            endpoint: format!("https://api.test/pkg.Svc{i}/M{i}"),
            content_subtype: "grpc-web-text".into(),
            schema_coverage: st.to_string(),
            reachable: false,
            reflect_transport: String::new(),
        })
        .collect();
    let want: BTreeSet<String> = statuses.iter().map(|s| s.to_string()).collect();

    // ── JSON: the flattened surface carries each endpoint's runtime schema_coverage. ──
    let v = serde_json::to_value(&report).unwrap();
    let json_cov: BTreeSet<String> = v["grpcweb_endpoints"]
        .as_array()
        .expect("grpcweb_endpoints array present in JSON")
        .iter()
        .map(|e| e["schema_coverage"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(json_cov, want, "JSON renders every runtime status");

    // ── NDJSON: one grpcweb_endpoint record per endpoint, each with its runtime status. ──
    let mut buf = Vec::new();
    report.write_ndjson(&mut buf).unwrap();
    let nd = String::from_utf8(buf).unwrap();
    let nd_cov: BTreeSet<String> = nd
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|r| r["kind"] == "grpcweb_endpoint")
        .map(|r| r["schema_coverage"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(nd_cov, want, "NDJSON renders every runtime status");

    // ── SARIF: the RUNTIME axis rides its OWN property bag, DISTINCT from the STATIC one. ──
    let sarif = to_sarif(&report);
    let props = &sarif["runs"][0]["properties"];
    let sarif_cov: BTreeSet<String> = props["evocrawl/grpcweb_runtime_status"]
        .as_array()
        .expect("runtime status property bag present in SARIF")
        .iter()
        .map(|e| e["schema_coverage"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(sarif_cov, want, "SARIF runtime property bag renders every runtime status");
    // Distinct axes: the STATIC capability table is a SEPARATE property bag (runtime ≠ static).
    assert!(
        props.get("evocrawl/adapter_capabilities").is_some(),
        "the STATIC capability axis remains a distinct property bag"
    );
    assert!(
        props.get("evocrawl/grpcweb_runtime_status").is_some(),
        "the RUNTIME per-endpoint axis is its own distinct property bag"
    );
}
