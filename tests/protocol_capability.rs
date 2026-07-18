//! Phase 33 (ADAPTER-02, §9.3): the honest capability registry + `report_capability()`.
//!
//! Gated on the proto-* features (the `protocol` module only exists then); a default `cargo test`
//! sees zero tests here, so the default build is untouched. Run with:
//!   cargo test --features proto-graphql,proto-openapi,proto-ws --test protocol_capability
#![cfg(feature = "proto")]

use evocrawl::protocol::capability::{AdapterCapability, CapabilityStatus};
/// The full 7-status §9.3 lattice with its stable wire labels. Exhaustive: if a variant is added or
/// a label changes, this must be updated deliberately — the output contract is load-bearing (P38).
const LATTICE: &[(CapabilityStatus, &str)] = &[
    (CapabilityStatus::Supported, "supported"),
    (CapabilityStatus::DiscoveryOnly, "discovery_only"),
    (CapabilityStatus::Degraded, "degraded"),
    (CapabilityStatus::PolicyBlocked, "policy_blocked"),
    (CapabilityStatus::Unavailable, "unavailable"),
    (CapabilityStatus::NotObserved, "not_observed"),
    (CapabilityStatus::Unassessed, "unassessed"),
];

#[test]
fn all_seven_statuses_render_with_stable_labels_and_round_trip() {
    for (status, label) in LATTICE {
        assert_eq!(status.as_str(), *label, "wire label drift for {status:?}");
        assert_eq!(
            CapabilityStatus::from_wire(label),
            Some(*status),
            "round-trip failed for {label}"
        );
    }
    // Exactly seven statuses — no more, no fewer (the §9.3 vocabulary is closed).
    assert_eq!(LATTICE.len(), 7);
}

#[test]
fn not_observed_is_never_conflated_with_not_present() {
    // The honesty contract (§9.3): NOT_OBSERVED is a first-class status, NOT "not present". There is
    // deliberately no `NotPresent`/`not_present` wire label; a consumer that looks for one finds
    // nothing, and `not_observed` never renders as any "not present"/"clean" string.
    assert_eq!(CapabilityStatus::NotObserved.as_str(), "not_observed");
    assert!(CapabilityStatus::from_wire("not_present").is_none());
    assert!(CapabilityStatus::from_wire("clean").is_none());
    assert_ne!(CapabilityStatus::NotObserved.as_str(), "not_present");
    // And it is distinct from UNAVAILABLE (dependency/impl absent) — two different honest answers.
    assert_ne!(
        CapabilityStatus::NotObserved.as_str(),
        CapabilityStatus::Unavailable.as_str()
    );
}

#[test]
fn adapter_capability_serializes_with_stable_labels_and_round_trips() {
    // Reuses the v5 RelationCoverage manual-serde rendering plumbing (P38 renders across
    // JSON/NDJSON/SARIF the same way).
    let cap = AdapterCapability::new(
        "graphql",
        "introspection",
        CapabilityStatus::NotObserved,
        "no introspection endpoint observed",
    );
    let v = serde_json::to_value(&cap).expect("serialize");
    assert_eq!(v["adapter"], "graphql");
    assert_eq!(v["capability"], "introspection");
    assert_eq!(v["status"], "not_observed"); // stable snake_case wire label, not the Rust variant
    assert_eq!(v["note"], "no introspection endpoint observed");

    let back: AdapterCapability = serde_json::from_value(v).expect("deserialize");
    assert_eq!(back, cap);

    // An unknown status label is rejected (never silently coerced) — honesty at the wire boundary.
    let bad = serde_json::json!({
        "adapter": "graphql", "capability": "x", "status": "not_present", "note": ""
    });
    assert!(serde_json::from_value::<AdapterCapability>(bad).is_err());
}

/// [RT:M2] POST-RELOCATE GOLDEN: after moving `CapabilityStatus`/`AdapterCapability` from
/// `src/protocol/capability.rs` to `src/capability.rs` (INJ-03), the manual snake_case wire encoding
/// is BYTE-IDENTICAL to the pre-move module — the v6 SARIF/JSON capability table does not drift. This
/// test also proves the re-export is intact: it names the types via BOTH the historical
/// `protocol::capability::…` submodule path (imported at the top) and the new `crate::capability` path.
#[test]
fn adapter_capability_wire_encoding_is_byte_identical_post_move() {
    let cap = AdapterCapability::new(
        "openapi",
        "execute",
        CapabilityStatus::PolicyBlocked,
        "read-only default",
    );
    // Exact byte string — a golden. Field ORDER + snake_case labels are the load-bearing contract.
    let json = serde_json::to_string(&cap).expect("serialize");
    assert_eq!(
        json,
        r#"{"adapter":"openapi","capability":"execute","status":"policy_blocked","note":"read-only default"}"#
    );
    // The relocated types are reachable via the new canonical path too (re-export neutrality).
    let via_new = evocrawl::capability::AdapterCapability::new(
        "openapi",
        "execute",
        evocrawl::capability::CapabilityStatus::PolicyBlocked,
        "read-only default",
    );
    assert_eq!(serde_json::to_string(&via_new).unwrap(), json);
}

#[cfg(feature = "proto-graphql")]
#[test]
fn graphql_adapter_reports_real_capabilities() {
    // P36 made the GraphQL adapter real: discover/introspection/execute SUPPORTED + mutate
    // POLICY_BLOCKED — never UNAVAILABLE, never omitted.
    use evocrawl::protocol::ProtocolAdapter;
    use evocrawl::protocol::graphql::GraphQlAdapter;
    let a = GraphQlAdapter::new();
    assert_eq!(a.capability_id(), "graphql");
    let caps = a.report_capability();
    assert!(
        !caps.is_empty(),
        "an adapter MUST report capabilities, never an empty/omitted table"
    );
    assert!(caps.iter().all(|c| c.adapter == "graphql"));
    assert!(
        caps.iter()
            .any(|c| c.capability == "introspection" && c.status == CapabilityStatus::Supported)
    );
    assert!(
        caps.iter()
            .any(|c| c.capability == "mutate" && c.status == CapabilityStatus::PolicyBlocked)
    );
    assert!(
        caps.iter()
            .all(|c| c.status != CapabilityStatus::Unavailable)
    );
    assert!(caps.iter().all(|c| !c.note.is_empty()));
}

#[cfg(feature = "proto-openapi")]
#[test]
fn openapi_adapter_reports_real_capabilities() {
    // P35 made the OpenAPI adapter real: it reports SUPPORTED (import/discover/execute) + a
    // POLICY_BLOCKED mutate row — never UNAVAILABLE, never omitted.
    use evocrawl::protocol::ProtocolAdapter;
    use evocrawl::protocol::openapi::OpenApiAdapter;
    let a = OpenApiAdapter::new();
    assert_eq!(a.capability_id(), "openapi");
    let caps = a.report_capability();
    assert!(!caps.is_empty());
    assert!(
        caps.iter()
            .any(|c| c.capability == "import" && c.status == CapabilityStatus::Supported)
    );
    assert!(
        caps.iter()
            .any(|c| c.capability == "mutate" && c.status == CapabilityStatus::PolicyBlocked)
    );
    assert!(
        caps.iter()
            .all(|c| c.status != CapabilityStatus::Unavailable)
    );
}

#[cfg(feature = "proto-ws")]
#[test]
fn ws_adapter_reports_real_capabilities() {
    // P37 made the WS adapter real: discover/normalize/execute SUPPORTED + mutate POLICY_BLOCKED —
    // never UNAVAILABLE, never omitted.
    use evocrawl::protocol::ProtocolAdapter;
    use evocrawl::protocol::ws::WsAdapter;
    let a = WsAdapter::new();
    assert_eq!(a.capability_id(), "websocket");
    let caps = a.report_capability();
    assert!(
        !caps.is_empty(),
        "an adapter MUST report capabilities, never an empty/omitted table"
    );
    assert!(caps.iter().all(|c| c.adapter == "websocket"));
    assert!(
        caps.iter()
            .any(|c| c.capability == "discover" && c.status == CapabilityStatus::Supported)
    );
    assert!(
        caps.iter()
            .any(|c| c.capability == "normalize" && c.status == CapabilityStatus::Supported)
    );
    assert!(
        caps.iter()
            .any(|c| c.capability == "execute" && c.status == CapabilityStatus::Supported)
    );
    assert!(
        caps.iter()
            .any(|c| c.capability == "mutate" && c.status == CapabilityStatus::PolicyBlocked)
    );
    assert!(
        caps.iter()
            .all(|c| c.status != CapabilityStatus::Unavailable)
    );
    assert!(caps.iter().all(|c| !c.note.is_empty()));
}
