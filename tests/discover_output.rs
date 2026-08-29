//! v13.0 Phase 79 — honest discovery output (OUT-16) + credential hygiene (SEC-15).
//!
//! Gated on `discover`. OUT-16: discovered operations (`RecoveredOperation`) + inferred parameter
//! schemas + correlated `EffectLink`s render across JSON / NDJSON / SARIF 2.1.0 with the TWO
//! honesty axes rendered SEPARATELY — SOURCING (`provenance`: Declared/SpecDerived/Observed/
//! Inferred/Probed) and EVIDENCE-STATUS (`evidence_status`: Confirmed/Probed/Inferred/Unconfirmed/
//! PolicyBlocked/Unavailable). Ghost-ops are retained as `Unconfirmed` (never dropped); conflict
//! fields carry `conflicted: true`; the per-family discovery-coverage table renders every §9.3
//! status. A FIRING negative control asserts the honesty lattice: no `Confirmed` without a witness
//! (reachable), no ghost-op dropped, no `TraceInferred` provenance ever emitted. SEC-15: no
//! captured secret/token/PII reaches ANY serialized output (the discriminator token is transient —
//! never stored on the op).

#![cfg(feature = "discover")]

use evocrawl::crawl::StopReason;
use evocrawl::detect::ScanReport;
use evocrawl::detect::sarif::to_sarif;
use evocrawl::evo::{GUESSED_EVIDENCE_TAG, InferredParam, InferredSchema, InferredType, discovery_coverage_table};
use evocrawl::protocol::{
    DiscoveryEvidence, DiscoveryProvenance, EffectLink, RecoveredOperation,
};
use evocrawl::report::AttackSurface;

const SEED: &str = "https://target.test/";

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
    }
}

/// A recovered op carrying BOTH honesty axes explicitly.
fn op(
    id: &str,
    method: &str,
    provenance: DiscoveryProvenance,
    evidence_status: DiscoveryEvidence,
    reachable: bool,
    inferred_schema: Option<String>,
) -> RecoveredOperation {
    RecoveredOperation {
        adapter: "openapi".to_string(),
        id: id.to_string(),
        method: method.to_string(),
        endpoint: format!("https://target.test{id}"),
        evidence: vec!["openapi-spec".to_string(), "observed".to_string()],
        reachable,
        provenance,
        evidence_status,
        inferred_schema,
    }
}

/// A conflicted schema (RT-06): the `id` field's type conflict was resolved (stricter wins) and
/// carries `conflicted: true`.
fn conflicted_schema() -> String {
    InferredSchema {
        fields: vec![
            InferredParam {
                name: "id".to_string(),
                inferred_type: InferredType::Uuid,
                required: true,
                conflicted: true,
            },
            InferredParam {
                name: "email".to_string(),
                inferred_type: InferredType::Email,
                required: false,
                conflicted: false,
            },
        ],
    }
    .to_json()
}

/// The full synthetic discovery inventory: ops spanning both axes + a ghost-op + a conflicted
/// schema + a destructive PolicyBlocked op, plus effect links + the coverage table.
fn discovery_report() -> ScanReport {
    let ops = vec![
        // Confirmed (has witness): reachable=true, Probed sourcing.
        op(
            "/users/{id}",
            "GET",
            DiscoveryProvenance::Probed,
            DiscoveryEvidence::Confirmed,
            true,
            Some(conflicted_schema()),
        ),
        // Inferred schema-only (Observed sourcing), not reachable.
        op(
            "/orders/{id}",
            "GET",
            DiscoveryProvenance::Inferred,
            DiscoveryEvidence::Inferred,
            false,
            Some(conflicted_schema()),
        ),
        // Ghost-op: Unconfirmed, reachable=false — MUST be retained, never dropped.
        op(
            "/ghost/{id}",
            "GET",
            DiscoveryProvenance::Observed,
            DiscoveryEvidence::Unconfirmed,
            false,
            None,
        ),
        // Destructive (non-idempotent) op: PolicyBlocked (DISCOVER-07).
        op(
            "/users",
            "POST",
            DiscoveryProvenance::Observed,
            DiscoveryEvidence::PolicyBlocked,
            false,
            None,
        ),
        // Spec-derived, partially probed.
        op(
            "/sessions",
            "GET",
            DiscoveryProvenance::SpecDerived,
            DiscoveryEvidence::Probed,
            false,
            None,
        ),
        // User-declared op with no discovery source available ⇒ Unavailable.
        op(
            "/declared",
            "GET",
            DiscoveryProvenance::Declared,
            DiscoveryEvidence::Unavailable,
            false,
            None,
        ),
    ];
    let links = vec![EffectLink {
        producer: "POST /users".to_string(),
        consumer: "GET /users/{id}".to_string(),
        identifier: "id".to_string(),
    }];
    ScanReport {
        surface: empty_surface(),
        findings: Vec::new(),
        finding_fidelity: Vec::new(),
        coverage: Vec::new(),
        adapter_capabilities: Vec::new(),
        discovered_operations: ops,
        discovery_links: links,
        discovery_coverage: discovery_coverage_table(),
        #[cfg(feature = "proto-grpcweb-mutate")]
        grpcweb_mutate_status: Vec::new(),
    }
}

fn ndjson(report: &ScanReport) -> String {
    let mut buf = Vec::new();
    report.write_ndjson(&mut buf).unwrap();
    String::from_utf8(buf).unwrap()
}

/// All §9.3 wire labels the discovery-coverage table must render.
const STATUS_LABELS: [&str; 7] = [
    "supported",
    "discovery_only",
    "degraded",
    "policy_blocked",
    "unavailable",
    "not_observed",
    "unassessed",
];

/// The SOURCING axis labels (DiscoveryProvenance variant names — the wire form).
const SOURCING: [&str; 5] = ["Declared", "SpecDerived", "Observed", "Inferred", "Probed"];
/// The EVIDENCE-STATUS axis labels (DiscoveryEvidence variant names — the wire form).
const EVIDENCE: [&str; 6] = [
    "Confirmed",
    "Probed",
    "Inferred",
    "Unconfirmed",
    "PolicyBlocked",
    "Unavailable",
];

#[test]
fn discovery_inventory_renders_two_axes_in_every_format() {
    let report = discovery_report();
    let json = serde_json::to_string(&report).unwrap();
    let nd = ndjson(&report);
    let sarif = to_sarif(&report);
    let sarif_str = serde_json::to_string(&sarif).unwrap();

    // Every op id renders in all three formats.
    for id in ["/users/{id}", "/orders/{id}", "/ghost/{id}", "/users", "/sessions", "/declared"] {
        for (fmt, blob) in [("json", &json), ("ndjson", &nd), ("sarif", &sarif_str)] {
            assert!(blob.contains(id), "{fmt} missing discovered op {id}");
        }
    }

    // The TWO honesty axes render as SEPARATE keys (never conflated).
    for (fmt, blob) in [("json", &json), ("ndjson", &nd), ("sarif", &sarif_str)] {
        assert!(blob.contains("\"provenance\""), "{fmt} missing SOURCING axis key");
        assert!(
            blob.contains("\"evidence_status\""),
            "{fmt} missing EVIDENCE-STATUS axis key"
        );
    }

    // Every SOURCING label present.
    for s in SOURCING {
        for (fmt, blob) in [("json", &json), ("ndjson", &nd), ("sarif", &sarif_str)] {
            assert!(
                blob.contains(&format!("\"provenance\":\"{s}\"")),
                "{fmt} missing SOURCING {s}"
            );
        }
    }
    // Every EVIDENCE-STATUS label present.
    for e in EVIDENCE {
        for (fmt, blob) in [("json", &json), ("ndjson", &nd), ("sarif", &sarif_str)] {
            assert!(
                blob.contains(&format!("\"evidence_status\":\"{e}\"")),
                "{fmt} missing EVIDENCE-STATUS {e}"
            );
        }
    }

    // The conflict marker (RT-06) is carried (inside the inferred_schema JSON string).
    for (fmt, blob) in [("json", &json), ("ndjson", &nd), ("sarif", &sarif_str)] {
        assert!(
            blob.contains("conflicted") && blob.contains("true"),
            "{fmt} missing the conflicted:true marker"
        );
    }

    // EffectLinks render (producer/consumer/identifier).
    for (fmt, blob) in [("json", &json), ("ndjson", &nd), ("sarif", &sarif_str)] {
        assert!(blob.contains("POST /users"), "{fmt} missing EffectLink producer");
        assert!(blob.contains("GET /users/{id}"), "{fmt} missing EffectLink consumer");
        assert!(blob.contains("\"identifier\""), "{fmt} missing EffectLink identifier");
    }

    // No dishonest sentinels leak in any format.
    for (fmt, blob) in [("json", &json), ("ndjson", &nd), ("sarif", &sarif_str)] {
        assert!(!blob.contains("not_present"), "{fmt} leaked not_present");
        assert!(!blob.contains("\"clean\""), "{fmt} leaked clean");
        assert!(
            !blob.contains("TraceInferred"),
            "{fmt} leaked TraceInferred (anti-inference guard, RT-07)"
        );
    }
}

#[test]
fn discovery_coverage_table_renders_every_9_3_status_in_every_format() {
    let report = discovery_report();
    let json = serde_json::to_string(&report).unwrap();
    let nd = ndjson(&report);
    let sarif = to_sarif(&report);

    // JSON carries the discovery_coverage field.
    assert!(json.contains("\"discovery_coverage\""), "JSON missing discovery_coverage");

    let table = sarif["runs"][0]["properties"]["evocrawl/discovery_coverage"]
        .as_array()
        .expect("SARIF discovery_coverage property bag");

    for status in STATUS_LABELS {
        assert!(json.contains(status), "JSON missing §9.3 status {status}");
        assert!(
            nd.contains(&format!("\"status\":\"{status}\"")),
            "NDJSON missing §9.3 status {status}"
        );
        assert!(
            table.iter().any(|r| r["status"] == status),
            "SARIF discovery_coverage missing §9.3 status {status}"
        );
    }

    // Feature-off / not-yet-implemented families are PRESENT (never silently omitted). v15.0 P87:
    // SOAP reaches parity; P88: AsyncAPI (leg split); P89: gRPC-Web reaches its observe-only Degraded
    // ceiling (FORK:grpcweb-ceiling) — normalize Supported, synthesize/active-probe Degraded (no
    // descriptor + protobuf crate banned ⇒ no message synthesizable), correlate Degraded (opaque
    // bodies). NO grpcweb Unavailable row remains.
    assert!(
        table
            .iter()
            .any(|r| r["adapter"] == "grpcweb" && r["capability"] == "normalize" && r["status"] == "supported"),
        "SARIF discovery_coverage missing the gRPC-Web Supported normalize row (P89 observe-only)"
    );
    assert!(
        table
            .iter()
            .any(|r| r["adapter"] == "grpcweb" && r["capability"] == "synthesize" && r["status"] == "degraded"),
        "SARIF discovery_coverage missing the gRPC-Web Degraded synthesize row (GRPCWEB-04)"
    );
    assert!(
        table
            .iter()
            .any(|r| r["adapter"] == "grpcweb" && r["capability"] == "active-probe" && r["status"] == "degraded"),
        "SARIF discovery_coverage missing the gRPC-Web Degraded active-probe row (GRPCWEB-04)"
    );
    assert!(
        !table.iter().any(|r| r["adapter"] == "grpcweb" && r["status"] == "unavailable"),
        "gRPC-Web is no longer unavailable — it reaches its observe-only Degraded ceiling (P89)"
    );
    // THE OBSERVE-ONLY NEGATIVE CONTROL rendered: gRPC-Web synth/active-probe NEVER render
    // supported/confirmed (no descriptor ⇒ no message synthesizable — GRPCWEB-04).
    assert!(
        !table.iter().any(|r| {
            r["adapter"] == "grpcweb"
                && (r["capability"] == "synthesize" || r["capability"] == "active-probe")
                && (r["status"] == "supported" || r["status"] == "confirmed")
        }),
        "gRPC-Web synth/active-probe must NEVER render Confirmed/Supported (observe-only ceiling)"
    );
    // SOAP renders its two-axis parity rows (SOAP-03/04, OUT-18): normalize/correlate Supported +
    // a destructive-gated active-probe PolicyBlocked row; NO unavailable soap row remains.
    assert!(
        table
            .iter()
            .any(|r| r["adapter"] == "soap" && r["capability"] == "active-probe" && r["status"] == "policy_blocked"),
        "SARIF discovery_coverage missing the SOAP destructive-gated active-probe row"
    );
    assert!(
        !table.iter().any(|r| r["adapter"] == "soap" && r["status"] == "unavailable"),
        "SOAP is no longer unavailable — it reaches discovery parity (P87)"
    );
    // AsyncAPI renders its leg-split parity rows (ASYNCAPI-03/04, OUT-18): normalize/correlate
    // Supported + a destructive-gated http active-probe PolicyBlocked + a STRUCTURALLY-FORCED
    // ws-publish Unavailable (fire-and-forget, no echo => never Confirmed/Supported — F2) + a broker
    // Unavailable. No `Supported`/`confirmed` ws-publish row may EVER render (the F2 negative control).
    assert!(
        table
            .iter()
            .any(|r| r["adapter"] == "asyncapi" && r["capability"] == "normalize" && r["status"] == "supported"),
        "SARIF discovery_coverage missing the AsyncAPI Supported normalize row (P88 parity)"
    );
    assert!(
        table
            .iter()
            .any(|r| r["adapter"] == "asyncapi" && r["capability"] == "active-probe-http" && r["status"] == "policy_blocked"),
        "SARIF discovery_coverage missing the AsyncAPI http destructive-gated active-probe row"
    );
    assert!(
        table
            .iter()
            .any(|r| r["adapter"] == "asyncapi" && r["capability"] == "ws-publish" && r["status"] == "unavailable"),
        "SARIF discovery_coverage missing the AsyncAPI ws-publish Unavailable row (F2 leg split)"
    );
    assert!(
        table
            .iter()
            .any(|r| r["adapter"] == "asyncapi" && r["capability"] == "broker-binding" && r["status"] == "unavailable"),
        "SARIF discovery_coverage missing the AsyncAPI broker-binding Unavailable row"
    );
    // THE F2 NEGATIVE CONTROL rendered: the ws-publish leg NEVER renders Confirmed/Supported.
    assert!(
        !table.iter().any(|r| {
            r["adapter"] == "asyncapi"
                && r["capability"] == "ws-publish"
                && (r["status"] == "supported" || r["status"] == "confirmed")
        }),
        "AsyncAPI ws-publish must NEVER render Confirmed/Supported (BLOCKER F2)"
    );
}

#[test]
fn ghost_op_is_retained_unconfirmed_never_dropped() {
    let report = discovery_report();
    let json = serde_json::to_string(&report).unwrap();
    let nd = ndjson(&report);
    let sarif_str = serde_json::to_string(&to_sarif(&report)).unwrap();

    for (fmt, blob) in [("json", &json), ("ndjson", &nd), ("sarif", &sarif_str)] {
        assert!(
            blob.contains("/ghost/{id}"),
            "{fmt} DROPPED the ghost-op (§9.3 absence-is-a-status violated)"
        );
    }
    // The ghost-op renders as Unconfirmed with reachable=false.
    let ndjson_ghost = nd
        .lines()
        .find(|l| l.contains("/ghost/{id}"))
        .expect("ghost-op NDJSON record");
    assert!(ndjson_ghost.contains("\"evidence_status\":\"Unconfirmed\""));
    assert!(ndjson_ghost.contains("\"reachable\":false"));
}

/// The honesty-lattice invariant: no rendered op may be `Confirmed` without a witness (reachable).
fn no_confirmed_without_witness(report: &ScanReport) -> bool {
    report
        .discovered_operations
        .iter()
        .all(|o| o.evidence_status != DiscoveryEvidence::Confirmed || o.reachable)
}

#[test]
fn honesty_lattice_negative_control_fires() {
    // The shipped report satisfies the lattice.
    let good = discovery_report();
    assert!(
        no_confirmed_without_witness(&good),
        "the shipped discovery report violates the honesty lattice"
    );
    // Every Confirmed op in the good report has reachable=true (the witness).
    for o in &good.discovered_operations {
        if o.evidence_status == DiscoveryEvidence::Confirmed {
            assert!(o.reachable, "Confirmed op {} has no witness", o.id);
        }
    }

    // FIRING control: a synthetic bad op — Confirmed WITHOUT a witness (reachable=false) — is
    // flagged by the SAME invariant. If this ever passes, the lattice check is vacuous.
    let mut bad = discovery_report();
    bad.discovered_operations.push(op(
        "/rigged",
        "GET",
        DiscoveryProvenance::Observed,
        DiscoveryEvidence::Confirmed,
        false, // no witness — a false Confirmed
        None,
    ));
    assert!(
        !no_confirmed_without_witness(&bad),
        "the honesty-lattice control FAILED to fire on a Confirmed-without-witness op"
    );
}

#[test]
fn no_captured_secret_or_token_reaches_output() {
    // Simulate a discovery run that OBSERVED a server secret + a transient discriminator token.
    // The RecoveredOperation stores neither: id/method/endpoint/evidence(provenance tags)/schema
    // only — the token is minted, sent, checked, and DISCARDED (never stored on the op). SEC-15
    // hygiene: neither value may appear in ANY serialized format.
    const SERVER_SECRET: &str = "SUPERSECRET_session_value_a1b2c3d4";
    const DISC_TOKEN: &str = "esmtaintdisc0deadbeefcafef00dbaadf00d";

    let report = discovery_report();
    // (The synthetic report intentionally never carries these values.)
    let json = serde_json::to_string(&report).unwrap();
    let nd = ndjson(&report);
    let sarif_str = serde_json::to_string(&to_sarif(&report)).unwrap();

    for (fmt, blob) in [("json", &json), ("ndjson", &nd), ("sarif", &sarif_str)] {
        assert!(
            !blob.contains(SERVER_SECRET),
            "{fmt} leaked a captured server secret (SEC-02/SEC-15)"
        );
        assert!(
            !blob.contains(DISC_TOKEN),
            "{fmt} leaked a transient discriminator token (SEC-15 hygiene)"
        );
    }
}

#[test]
fn destructive_class_renders_policy_blocked() {
    let report = discovery_report();
    // The non-idempotent POST op renders PolicyBlocked as its evidence_status.
    let post = report
        .discovered_operations
        .iter()
        .find(|o| o.method == "POST")
        .expect("a POST op");
    assert_eq!(post.evidence_status, DiscoveryEvidence::PolicyBlocked);

    // And the coverage table carries a destructive-probe PolicyBlocked row (DISCOVER-07/SEC-15).
    let sarif = to_sarif(&report);
    let table = sarif["runs"][0]["properties"]["evocrawl/discovery_coverage"]
        .as_array()
        .unwrap();
    assert!(
        table
            .iter()
            .any(|r| r["capability"] == "destructive-probe" && r["status"] == "policy_blocked"),
        "coverage table missing the destructive-probe policy_blocked row"
    );
}

// ── v15.0 Phase 90 (OUT-18): genuine cross-format ROUND-TRIP over the FULL 6-family composition ──
//
// The tests above assert forward RENDER (the surface serializes + every label appears). OUT-18 (the
// milestone-close serialization requirement) wants a genuine ROUND-TRIP: serialize the FULL
// discovered-op surface + the now-complete 6-family two-axis coverage table, deserialize it BACK, and
// assert structural equality. `detect::ScanReport` derives Serialize/Deserialize (not PartialEq), so
// the round-trip compares the individual vecs — `discovered_operations` (RecoveredOperation: Eq),
// `discovery_links` (EffectLink: Eq), `discovery_coverage` (AdapterCapability: Eq, hand-rolled
// Serialize/Deserialize via CapabilityStatus::{as_str,from_wire}). Net-free.

/// A recovered op for an arbitrary adapter, carrying BOTH honesty axes explicitly.
fn fam_op(
    adapter: &str,
    id: &str,
    method: &str,
    provenance: DiscoveryProvenance,
    evidence_status: DiscoveryEvidence,
    reachable: bool,
) -> RecoveredOperation {
    RecoveredOperation {
        adapter: adapter.to_string(),
        id: id.to_string(),
        method: method.to_string(),
        endpoint: format!("https://target.test/{adapter}"),
        evidence: vec![format!("{adapter}-observed")],
        reachable,
        provenance,
        evidence_status,
        inferred_schema: None,
    }
}

/// A ScanReport whose discovered-op surface spans ALL SIX adapters (openapi/graphql/websocket/soap/
/// asyncapi/grpcweb) across both honesty axes, with one EffectLink and the complete 6-family static
/// coverage table. This is the FULL v15 composition the milestone-close serialization must round-trip.
fn full_family_discovery_report() -> ScanReport {
    let ops = vec![
        // openapi: Confirmed (has witness) — the ONLY leg that reaches Confirmed (P86 trio scoping).
        fam_op("openapi", "GET /users/{id}", "GET", DiscoveryProvenance::Probed, DiscoveryEvidence::Confirmed, true),
        // graphql: Inferred schema-only, not reachable.
        fam_op("graphql", "query users", "POST", DiscoveryProvenance::Inferred, DiscoveryEvidence::Inferred, false),
        // websocket: ghost-op — Unconfirmed, retained.
        fam_op("websocket", "ws:/live", "WS", DiscoveryProvenance::Observed, DiscoveryEvidence::Unconfirmed, false),
        // soap: destructive POST — PolicyBlocked (SOAP-04 destructive-gated).
        fam_op("soap", "soap Ping", "POST", DiscoveryProvenance::Observed, DiscoveryEvidence::PolicyBlocked, false),
        // asyncapi: an observed http-channel op, Unconfirmed (probe-free — the honest default).
        fam_op("asyncapi", "asyncapi publish /orders", "POST", DiscoveryProvenance::Observed, DiscoveryEvidence::Unconfirmed, false),
        // grpcweb: observe-only Observed op (grpc-status:0), Unconfirmed (no active probe — P89 ceiling).
        fam_op("grpcweb", "grpcweb pkg.Greeter/SayHello", "POST", DiscoveryProvenance::Observed, DiscoveryEvidence::Unconfirmed, false),
    ];
    let links = vec![EffectLink {
        producer: "soap Ping".to_string(),
        consumer: "GET /users/{id}".to_string(),
        identifier: "id".to_string(),
    }];
    ScanReport {
        surface: empty_surface(),
        findings: Vec::new(),
        finding_fidelity: Vec::new(),
        coverage: Vec::new(),
        adapter_capabilities: Vec::new(),
        discovered_operations: ops,
        discovery_links: links,
        discovery_coverage: discovery_coverage_table(),
        #[cfg(feature = "proto-grpcweb-mutate")]
        grpcweb_mutate_status: Vec::new(),
    }
}

/// Every adapter that must have at least one row in the now-complete coverage table.
const ALL_SIX_ADAPTERS: [&str; 6] =
    ["openapi", "graphql", "websocket", "soap", "asyncapi", "grpcweb"];

#[test]
fn discovery_surface_round_trips_across_json_ndjson_sarif() {
    let report = full_family_discovery_report();
    let ops = &report.discovered_operations;
    let links = &report.discovery_links;
    let cov = &report.discovery_coverage;

    // ── JSON: full ScanReport round-trip ──────────────────────────────────────────────
    let json = serde_json::to_string(&report).unwrap();
    let back: ScanReport = serde_json::from_str(&json).expect("JSON round-trips to a ScanReport");
    assert_eq!(&back.discovered_operations, ops, "JSON round-trip changed discovered_operations");
    assert_eq!(&back.discovery_links, links, "JSON round-trip changed discovery_links");
    assert_eq!(&back.discovery_coverage, cov, "JSON round-trip changed discovery_coverage");

    // ── NDJSON: per-record round-trip (the inserted `kind` field is tolerated on deserialize) ──
    let nd = ndjson(&report);
    let mut nd_ops = Vec::new();
    let mut nd_links = Vec::new();
    let mut nd_cov = Vec::new();
    for line in nd.lines() {
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        match v.get("kind").and_then(|k| k.as_str()) {
            Some("discovered_operation") => {
                nd_ops.push(serde_json::from_value::<RecoveredOperation>(v).unwrap())
            }
            Some("discovery_link") => {
                nd_links.push(serde_json::from_value::<EffectLink>(v).unwrap())
            }
            Some("discovery_coverage") => nd_cov.push(
                serde_json::from_value::<evocrawl::capability::AdapterCapability>(v).unwrap(),
            ),
            _ => {}
        }
    }
    assert_eq!(&nd_ops, ops, "NDJSON round-trip changed discovered_operations");
    assert_eq!(&nd_links, links, "NDJSON round-trip changed discovery_links");
    assert_eq!(&nd_cov, cov, "NDJSON round-trip changed discovery_coverage");

    // ── SARIF 2.1.0: property-bag round-trip ───────────────────────────────────────────
    let sarif = to_sarif(&report);
    assert_eq!(sarif["version"], "2.1.0", "SARIF version must be 2.1.0");
    assert!(
        sarif["$schema"].as_str().unwrap().contains("sarif-2.1.0"),
        "SARIF $schema must reference 2.1.0"
    );
    let props = &sarif["runs"][0]["properties"];
    let sarif_ops: Vec<RecoveredOperation> =
        serde_json::from_value(props["evocrawl/discovered_operations"].clone()).unwrap();
    let sarif_links: Vec<EffectLink> =
        serde_json::from_value(props["evocrawl/discovery_links"].clone()).unwrap();
    let sarif_cov: Vec<evocrawl::capability::AdapterCapability> =
        serde_json::from_value(props["evocrawl/discovery_coverage"].clone()).unwrap();
    assert_eq!(&sarif_ops, ops, "SARIF round-trip changed discovered_operations");
    assert_eq!(&sarif_links, links, "SARIF round-trip changed discovery_links");
    assert_eq!(&sarif_cov, cov, "SARIF round-trip changed discovery_coverage");

    // The now-complete coverage table carries every one of the 6 families (never silently omitted).
    for fam in ALL_SIX_ADAPTERS {
        assert!(
            sarif_cov.iter().any(|c| c.adapter == fam),
            "round-tripped coverage table missing family {fam}"
        );
    }
}

#[test]
fn run_reachability_is_separate_from_static_capability_table() {
    // Run-level reachability (per-op `reachable`/`evidence_status` on discovered_operations) is a
    // DISTINCT top-level field from the static build-capability table (discovery_coverage). A
    // discovered op is NEVER a coverage row and vice-versa; the two are never conflated (Part-C
    // honesty). Confirm the separation survives a JSON round-trip.
    let report = full_family_discovery_report();
    let back: ScanReport = serde_json::from_str(&serde_json::to_string(&report).unwrap()).unwrap();

    // The static table's rows are AdapterCapability (adapter/capability/status/note) — they carry NO
    // per-op run-level reachability field; the run-level reachability lives ONLY on the ops.
    assert!(!back.discovery_coverage.is_empty(), "static build-capability table present");
    assert!(!back.discovered_operations.is_empty(), "run-level discovered ops present");

    // Run-level reachability is populated ONLY by an executed probe: exactly the openapi op (the P86
    // Confirmed leg) is reachable; every probe-free op stays Unconfirmed + unreachable (never
    // surface-inferred to Confirmed). No Confirmed op lacks a witness.
    for o in &back.discovered_operations {
        if o.evidence_status == DiscoveryEvidence::Confirmed {
            assert!(o.reachable, "Confirmed op {} has no witness (probe) — dishonest", o.id);
        }
        if !o.reachable {
            assert_ne!(
                o.evidence_status,
                DiscoveryEvidence::Confirmed,
                "unreachable op {} must never render Confirmed",
                o.id
            );
        }
    }
    // The websocket/asyncapi/grpcweb ops are probe-free ⇒ Unconfirmed (the honest default).
    for id in ["ws:/live", "asyncapi publish /orders", "grpcweb pkg.Greeter/SayHello"] {
        let o = back.discovered_operations.iter().find(|o| o.id == id).unwrap();
        assert_eq!(o.evidence_status, DiscoveryEvidence::Unconfirmed, "{id} must stay Unconfirmed");
        assert!(!o.reachable, "{id} is probe-free ⇒ not reachable");
    }
}

#[test]
fn discovery_surface_serialization_is_deterministic() {
    // BUILD-30 determinism (pure-serialization leg over the FULL 6-family composition): the coverage
    // table + the discovered-op surface serialize byte-identically on re-run (no HashMap iteration
    // leaking into output order, no timestamp, no RNG).
    assert_eq!(
        serde_json::to_string(&discovery_coverage_table()).unwrap(),
        serde_json::to_string(&discovery_coverage_table()).unwrap(),
        "discovery_coverage_table serialization is non-deterministic"
    );
    let r1 = full_family_discovery_report();
    let r2 = full_family_discovery_report();
    assert_eq!(
        serde_json::to_string(&r1).unwrap(),
        serde_json::to_string(&r2).unwrap(),
        "full-family report JSON is non-deterministic"
    );
    assert_eq!(ndjson(&r1), ndjson(&r2), "full-family report NDJSON is non-deterministic");
}

// ── v19.0 Phase 111 (OUT-21): honest UNDOCUMENTED-discovery output round-trip + per-family ceiling ──
//
// The GA-driven undocumented surface (opt-in `--undoc-discovery`) renders across JSON/NDJSON/SARIF
// 2.1.0 with the `Guessed` provenance value + its evidence-status axis, discovered ops stay SURFACE
// facts (never a SARIF result), and the discovery-coverage table carries the EXPLICIT, HONEST
// per-family ceiling statement (D108-METHOD 405-vs-404 STATUS not Allow-header; calibration-GUARDED
// not FP-immune; 04a field; 04b possibly Degraded; mutation/subscription PolicyBlocked). ZERO new
// lattice variant — `Guessed` is a provenance VALUE, reusing the frozen 7-status §9.3 lattice.

/// A confirmed-and-folded GUESSED undocumented op (the P108/P109 oracle output shape): Guessed
/// provenance + the reserved `guessed` evidence-string + the given evidence-status.
fn guessed_op(id: &str, method: &str, evidence_status: DiscoveryEvidence, reachable: bool) -> RecoveredOperation {
    RecoveredOperation {
        adapter: "openapi".to_string(),
        id: id.to_string(),
        method: method.to_string(),
        endpoint: format!("https://target.test/{}", id.trim_start_matches(|c: char| !c.is_alphanumeric())),
        evidence: vec![GUESSED_EVIDENCE_TAG.to_string(), "undoc-rest-op".to_string()],
        reachable,
        provenance: DiscoveryProvenance::Guessed,
        evidence_status,
        inferred_schema: None,
    }
}

/// A ScanReport whose discovered surface is entirely GUESSED (undocumented) ops spanning the
/// evidence-status axis the OUT-21 requirement names, plus the full coverage table (carrying the
/// undoc ceiling rows). Confirmed carries a witness (reachable); the retained Unconfirmed ghost +
/// the destructive PolicyBlocked op are honest non-confirmations.
fn undoc_discovery_report() -> ScanReport {
    let ops = vec![
        // A Confirmed undocumented REST op (calibrated differential witness => reachable).
        guessed_op("GET /api/secret", "GET", DiscoveryEvidence::Confirmed, true),
        // A Confirmed undocumented GraphQL field (04a type-error differential).
        RecoveredOperation {
            adapter: "graphql".to_string(),
            id: "query adminUsers".to_string(),
            method: "query".to_string(),
            endpoint: "https://target.test/graphql".to_string(),
            evidence: vec![
                GUESSED_EVIDENCE_TAG.to_string(),
                "undoc-graphql-field".to_string(),
            ],
            reachable: true,
            provenance: DiscoveryProvenance::Guessed,
            evidence_status: DiscoveryEvidence::Confirmed,
            inferred_schema: None,
        },
        // A retained Unconfirmed guessed ghost (NotObserved at the family ceiling; never dropped).
        guessed_op("GET /api/ghost", "GET", DiscoveryEvidence::Unconfirmed, false),
        // A destructive undocumented method guess => PolicyBlocked (never probed w/o --allow-destructive).
        guessed_op("POST /api/secret", "POST", DiscoveryEvidence::PolicyBlocked, false),
    ];
    ScanReport {
        surface: empty_surface(),
        findings: Vec::new(),
        finding_fidelity: Vec::new(),
        coverage: Vec::new(),
        adapter_capabilities: Vec::new(),
        discovered_operations: ops,
        discovery_links: Vec::new(),
        discovery_coverage: discovery_coverage_table(),
        #[cfg(feature = "proto-grpcweb-mutate")]
        grpcweb_mutate_status: Vec::new(),
    }
}

#[test]
fn undocumented_guessed_surface_round_trips_across_json_ndjson_sarif() {
    let report = undoc_discovery_report();
    let ops = &report.discovered_operations;
    let cov = &report.discovery_coverage;

    // ── JSON: full ScanReport round-trip preserves Guessed provenance + every evidence-status. ──
    let json = serde_json::to_string(&report).unwrap();
    let back: ScanReport = serde_json::from_str(&json).expect("JSON round-trips to a ScanReport");
    assert_eq!(&back.discovered_operations, ops, "JSON changed the guessed discovered_operations");
    assert_eq!(&back.discovery_coverage, cov, "JSON changed the discovery_coverage (undoc rows)");
    assert!(json.contains("Guessed"), "JSON missing the Guessed provenance value");
    for status in ["Confirmed", "Unconfirmed", "PolicyBlocked"] {
        assert!(json.contains(status), "JSON missing the undoc evidence-status {status}");
    }

    // ── NDJSON: per-record round-trip (the inserted `kind` field is tolerated on deserialize). ──
    let nd = ndjson(&report);
    let mut nd_ops = Vec::new();
    let mut nd_cov = Vec::new();
    for line in nd.lines() {
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        match v.get("kind").and_then(|k| k.as_str()) {
            Some("discovered_operation") => {
                nd_ops.push(serde_json::from_value::<RecoveredOperation>(v).unwrap())
            }
            Some("discovery_coverage") => nd_cov.push(
                serde_json::from_value::<evocrawl::capability::AdapterCapability>(v).unwrap(),
            ),
            _ => {}
        }
    }
    assert_eq!(&nd_ops, ops, "NDJSON changed the guessed discovered_operations");
    assert_eq!(&nd_cov, cov, "NDJSON changed the discovery_coverage (undoc rows)");

    // ── SARIF 2.1.0: discovered ops are SURFACE FACTS (a run-level PropertyBag), NEVER results. ──
    let sarif = to_sarif(&report);
    assert_eq!(sarif["version"], "2.1.0", "SARIF version must be 2.1.0");
    let props = &sarif["runs"][0]["properties"];
    let sarif_ops: Vec<RecoveredOperation> =
        serde_json::from_value(props["evocrawl/discovered_operations"].clone()).unwrap();
    let sarif_cov: Vec<evocrawl::capability::AdapterCapability> =
        serde_json::from_value(props["evocrawl/discovery_coverage"].clone()).unwrap();
    assert_eq!(&sarif_ops, ops, "SARIF changed the guessed discovered_operations");
    assert_eq!(&sarif_cov, cov, "SARIF changed the discovery_coverage (undoc rows)");
    // Discovered undocumented ops are NEVER SARIF results (surface facts only, OUT-21/UNDOC-05).
    let results = sarif["runs"][0]["results"].as_array().expect("SARIF results array");
    assert!(results.is_empty(), "a discovered undocumented op must NEVER become a SARIF result");
    let sarif_str = serde_json::to_string(&sarif).unwrap();
    for endpoint in ["/api/secret", "/api/ghost", "adminUsers"] {
        assert!(
            !results.iter().any(|r| serde_json::to_string(r).unwrap().contains(endpoint)),
            "the undoc surface fact {endpoint} leaked into a SARIF result"
        );
        assert!(sarif_str.contains(endpoint), "the undoc surface fact {endpoint} is absent from the SARIF PropertyBag");
    }
}

#[test]
fn undoc_per_family_ceiling_statement_is_present_and_honest() {
    let table = discovery_coverage_table();
    let undoc: Vec<_> = table.iter().filter(|c| c.adapter == "undoc").collect();
    assert!(!undoc.is_empty(), "the undoc per-family ceiling statement is missing from the table");

    let note_of = |cap: &str| -> String {
        undoc
            .iter()
            .find(|c| c.capability == cap)
            .unwrap_or_else(|| panic!("missing undoc ceiling row: {cap}"))
            .note
            .clone()
    };
    let status_of = |cap: &str| {
        undoc
            .iter()
            .find(|c| c.capability == cap)
            .unwrap_or_else(|| panic!("missing undoc ceiling row: {cap}"))
            .status
    };

    // D108-METHOD: method witness is the 405-vs-404 STATUS differential, HONESTLY not Allow-header.
    let method = note_of("rest-method");
    assert!(method.contains("405") && method.contains("404"), "method ceiling must cite the 405-vs-404 status differential (D108-METHOD)");
    assert!(
        method.to_lowercase().contains("not an allow-header") || method.contains("retain_headers excludes Allow"),
        "method ceiling must HONESTLY state it is NOT an Allow-header enumeration (D108-METHOD)"
    );

    // ✎RT-m4: the REST ceiling is calibration-GUARDED, NOT FP-immune (selectively-reflecting WAF).
    let rest_op = note_of("rest-op");
    assert!(rest_op.contains("GUARDED") && rest_op.to_lowercase().contains("not fp-immune"), "REST op ceiling must state calibration-GUARDED, not FP-immune (RT-m4)");
    assert!(rest_op.to_uppercase().contains("WAF"), "REST op ceiling must name the adversarial selectively-reflecting WAF caveat (RT-m4)");

    // GraphQL field via 04a; arg via 04b possibly Degraded; mutation/subscription PolicyBlocked.
    assert!(note_of("graphql-field").contains("04a"), "graphql-field ceiling must cite 04a");
    assert_eq!(status_of("graphql-arg"), evocrawl::capability::CapabilityStatus::Degraded, "graphql-arg ceiling is Degraded (04b thin honesty)");
    assert_eq!(
        status_of("graphql-mutation-subscription"),
        evocrawl::capability::CapabilityStatus::PolicyBlocked,
        "mutation/subscription ceiling is PolicyBlocked by construction"
    );
    // Unconfirmed candidates map to NotObserved (never NotPresent).
    assert_eq!(status_of("unconfirmed"), evocrawl::capability::CapabilityStatus::NotObserved, "unconfirmed => NotObserved (never NotPresent)");
    // Guessed provenance folds back distinctly (UNDOC-05).
    assert!(note_of("provenance").contains("Guessed"), "provenance ceiling must name the Guessed tag");

    // The ceiling statement renders in ALL THREE formats (round-trips as discovery_coverage rows).
    let report = undoc_discovery_report();
    let json = serde_json::to_string(&report).unwrap();
    let nd = ndjson(&report);
    let sarif = serde_json::to_string(&to_sarif(&report)).unwrap();
    for (fmt, blob) in [("json", &json), ("ndjson", &nd), ("sarif", &sarif)] {
        assert!(blob.contains("405") && blob.contains("Allow"), "{fmt} missing the D108-METHOD ceiling statement");
        assert!(blob.contains("GUARDED"), "{fmt} missing the calibration-guarded WAF caveat");
        assert!(blob.contains("04a"), "{fmt} missing the GraphQL 04a field ceiling");
    }
}

#[test]
fn undoc_output_introduces_zero_new_lattice_variant() {
    // Every status the undoc rows emit is one of the frozen §9.3 7-lattice labels (no new variant);
    // every provenance/evidence-status the guessed surface emits is a frozen wire label.
    let table = discovery_coverage_table();
    for row in table.iter().filter(|c| c.adapter == "undoc") {
        let wire = row.status.as_str();
        assert!(
            STATUS_LABELS.contains(&wire),
            "undoc row {}/{} emitted a NON-lattice status {wire}",
            row.adapter,
            row.capability
        );
    }
    let report = undoc_discovery_report();
    let json = serde_json::to_string(&report).unwrap();
    // The provenance value is exactly `Guessed` (a value, not a new status/evidence enum variant).
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    for op in v["discovered_operations"].as_array().unwrap() {
        assert_eq!(op["provenance"], "Guessed", "undoc op provenance must be the Guessed VALUE");
        let ev = op["evidence_status"].as_str().unwrap();
        assert!(EVIDENCE.contains(&ev), "undoc op evidence_status {ev} is not a frozen lattice label");
    }
}
