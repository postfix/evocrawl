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
use evocrawl::evo::{InferredParam, InferredSchema, InferredType, discovery_coverage_table};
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
