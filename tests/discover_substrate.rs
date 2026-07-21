//! v13.0 Phase 74 — Discovery substrate tests (DISCOVER-04/05/06 + BUILD-25).
//!
//! All tests are `#[cfg(feature = "discover")]`-gated: they compile ONLY under
//! `--features discover`. The default `cargo test` does NOT run them (byte-unchanged).
//!
//! Net-free: the realization fixture uses a stub `ProtocolAdapter` that records the
//! synthesized `ExecutableMessage` without issuing a real network request. No `reqwest`
//! token appears on a live line in the new tree (the `_discover_bypass_direct_send` control
//! is the ONLY `reqwest` reference, under `#[cfg(feature = "test-bypass")]`).

#![cfg(feature = "discover")]

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::AtomicUsize;
use std::sync::Arc;

use parking_lot::Mutex;

use evocrawl::detect::harness::{Harness, Identity, ScanConfig};
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::evo::gene::{Action, ElementRef, Gene};
use evocrawl::evo::gene::Sequence;
use evocrawl::evo::execute::{EchoExecutor, Executor, SequenceOutcome};
use evocrawl::evo::{
    dependency_ordered_op, NoOpRevealMap, OpRevealMap, parse_op_ref,
    producer_before_consumer_holds, realize_invoke, StaticOpRevealMap,
};
use evocrawl::protocol::{
    AdapterCapability, DiscoveryEvidence, DiscoveryProvenance, EffectLink, ExecutableMessage, ProtocolAdapter,
    ProtocolObservation, RecoveredOperation,
};
use evocrawl::scope::Scope;
use url::Url;

// ── helpers ────────────────────────────────────────────────────────────────────

/// Build an Invoke gene for `op:<adapter>:<op-id>` with optional JSON bindings.
fn invoke(adapter: &str, op_id: &str, bindings_json: Option<&str>) -> Gene {
    Gene::new(
        ElementRef::new(format!("op:{adapter}:{op_id}")),
        Action::Invoke,
        bindings_json.map(String::from),
    )
}

/// Build a minimal Harness for tests (no real network egress).
fn build_test_harness() -> Harness {
    let scope = Scope::new(
        &Url::parse("http://localhost:1/").unwrap(),
        &[],
        &[],
        &[],
    );
    let config = Arc::new(ScanConfig {
        scope,
        allow_destructive: false,
        destructive_blocklist: vec![],
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(1000)),
        budget_max: 1000,
    });
    let identity = Arc::new(Identity::anonymous().unwrap());
    Harness { config, identity }
}

// ── DISCOVER-04 (gene): Invoke is submit-class ─────────────────────────────────

#[test]
fn invoke_is_submit_class() {
    assert!(Action::Invoke.is_submit(), "Invoke must be submit-class");
    assert!(Action::Submit.is_submit(), "Submit stays submit-class");
    assert!(!Action::TypeText.is_submit());
    assert!(!Action::Click.is_submit());
    assert!(!Action::Select.is_submit());
    assert!(!Action::Upload.is_submit());
}

#[test]
fn invoke_gene_is_submit_via_gene() {
    let g = Gene::new(ElementRef::new("op:openapi:GET /users"), Action::Invoke, None);
    assert!(g.is_submit());
}

// ── DISCOVER-04: enforce_submit_last holds with Invoke present ─────────────────

#[test]
fn enforce_submit_last_with_invoke() {
    let seq = Sequence::new(vec![
        invoke("openapi", "GET /users", None),
        Gene::new(ElementRef::new("name"), Action::TypeText, Some("esm".into())),
        invoke("openapi", "POST /users", None),
    ]);
    assert!(seq.submit_last_holds(), "submit-genes-last holds with Invoke");
    // Both Invoke genes are at the tail.
    let tail = &seq.genes()[seq.genes().len() - 2..];
    assert!(tail.iter().all(|g| g.action == Action::Invoke));
}

#[test]
fn enforce_submit_last_invoke_and_submit_mixed() {
    let seq = Sequence::new(vec![
        Gene::new(ElementRef::new("a"), Action::TypeText, Some("x".into())),
        Gene::new(ElementRef::new("go"), Action::Submit, None),
        invoke("openapi", "GET /data", None),
    ]);
    assert!(seq.submit_last_holds());
    let last = seq.genes().last().unwrap();
    assert!(
        last.action == Action::Invoke || last.action == Action::Submit,
        "last gene is submit-class"
    );
}

// ── RT-08: producer-before-consumer sub-invariant ──────────────────────────────

#[test]
fn producer_before_consumer_holds_when_ordered() {
    let reveal = StaticOpRevealMap::new()
        .reveal("op:openapi:POST /users", "op:openapi:GET /users/{id}", "id", "$.id");
    // Producer BEFORE consumer: holds.
    let seq = Sequence::new(vec![
        invoke("openapi", "POST /users", None),
        invoke("openapi", "GET /users/{id}", None),
    ]);
    assert!(
        producer_before_consumer_holds(&seq, &reveal),
        "producer-before-consumer holds when producer precedes consumer"
    );
}

#[test]
fn producer_before_consumer_violated_when_reversed() {
    let reveal = StaticOpRevealMap::new()
        .reveal("op:openapi:POST /users", "op:openapi:GET /users/{id}", "id", "$.id");
    // Consumer BEFORE producer: violates.
    let seq = Sequence::new(vec![
        invoke("openapi", "GET /users/{id}", None),
        invoke("openapi", "POST /users", None),
    ]);
    assert!(
        !producer_before_consumer_holds(&seq, &reveal),
        "producer-before-consumer VIOLATED when consumer precedes producer"
    );
}

#[test]
fn producer_before_consumer_holds_with_no_reveal_map() {
    let seq = Sequence::new(vec![
        invoke("openapi", "GET /users/{id}", None),
        invoke("openapi", "POST /users", None),
    ]);
    assert!(
        producer_before_consumer_holds(&seq, &NoOpRevealMap),
        "holds trivially with NoOpRevealMap"
    );
}

// ── RT-01: identifier dimension preserved ──────────────────────────────────────

#[test]
fn identifier_dimension_distinct_edges() {
    let reveal = StaticOpRevealMap::new()
        .reveal("op:openapi:POST /session", "op:openapi:GET /users/{id}", "id", "$.user.id")
        .reveal("op:openapi:POST /session", "op:openapi:POST /session/refresh", "token", "$.token");
    let g = invoke("openapi", "POST /session", None);
    let edges = reveal.revealed_ops_by(&g);
    assert_eq!(edges.len(), 2, "two distinct identifier-scoped edges");
    let idents: Vec<&str> = edges.iter().map(|e| e.identifier.as_str()).collect();
    assert!(idents.contains(&"id"));
    assert!(idents.contains(&"token"));
}

// ── dependency_ordered_op emits Invoke genes ───────────────────────────────────

#[test]
fn dependency_ordered_op_inserts_consumer_after_producer() {
    let reveal = StaticOpRevealMap::new()
        .reveal("op:openapi:POST /users", "op:openapi:GET /users/{id}", "id", "$.id");
    let seq = Sequence::new(vec![invoke("openapi", "POST /users", None)]);
    let out = dependency_ordered_op(&seq, &reveal);
    assert_eq!(out.len(), 2, "consumer Invoke inserted after producer");
    assert_eq!(out.genes()[0].element_ref.as_str(), "op:openapi:POST /users");
    assert_eq!(out.genes()[1].element_ref.as_str(), "op:openapi:GET /users/{id}");
    assert_eq!(out.genes()[1].action, Action::Invoke);
    assert!(out.genes()[1].value.as_ref().unwrap().contains("id"));
}

#[test]
fn dependency_ordered_op_skips_already_present_consumer() {
    let reveal = StaticOpRevealMap::new()
        .reveal("op:openapi:POST /users", "op:openapi:GET /users/{id}", "id", "$.id");
    let seq = Sequence::new(vec![
        invoke("openapi", "POST /users", None),
        invoke("openapi", "GET /users/{id}", None),
    ]);
    let out = dependency_ordered_op(&seq, &reveal);
    assert_eq!(out.len(), 2, "already-present consumer NOT duplicated");
}

#[test]
fn dependency_ordered_op_ignores_non_invoke_genes() {
    let reveal = StaticOpRevealMap::new()
        .reveal("op:openapi:POST /users", "op:openapi:GET /users/{id}", "id", "$.id");
    let seq = Sequence::new(vec![
        Gene::new(ElementRef::new("name"), Action::TypeText, Some("esm".into())),
    ]);
    let out = dependency_ordered_op(&seq, &reveal);
    assert_eq!(out.len(), 1, "non-Invoke genes don't trigger op-reveal insertion");
}

// ── parse_op_ref ───────────────────────────────────────────────────────────────

#[test]
fn parse_op_ref_valid() {
    let e = ElementRef::new("op:openapi:GET /users/{id}");
    let (adapter, op) = parse_op_ref(&e).unwrap();
    assert_eq!(adapter, "openapi");
    assert_eq!(op, "GET /users/{id}");
}

#[test]
fn parse_op_ref_graphql() {
    let e = ElementRef::new("op:graphql:query users");
    let (adapter, op) = parse_op_ref(&e).unwrap();
    assert_eq!(adapter, "graphql");
    assert_eq!(op, "query users");
}

#[test]
fn parse_op_ref_not_an_op_ref() {
    let e = ElementRef::new("name");
    assert!(parse_op_ref(&e).is_none());
}

#[test]
fn parse_op_ref_empty_adapter() {
    let e = ElementRef::new("op::GET /users");
    assert!(parse_op_ref(&e).is_none(), "empty adapter id rejected");
}

#[test]
fn parse_op_ref_empty_op() {
    let e = ElementRef::new("op:openapi:");
    assert!(parse_op_ref(&e).is_none(), "empty op id rejected");
}

// ── DISCOVER-05: SequenceOutcome type-substrate ────────────────────────────────

#[test]
fn sequence_outcome_default_byte_identical_to_v12() {
    let outcome = SequenceOutcome::default();
    let json = serde_json::to_string(&outcome).unwrap();
    assert!(
        !json.contains("recovered_ops"),
        "default outcome must NOT serialize recovered_ops (skip_serializing_if)"
    );
    assert!(
        !json.contains("inferred_schemas"),
        "default outcome must NOT serialize inferred_schemas"
    );
    assert!(
        !json.contains("correlated_links"),
        "default outcome must NOT serialize correlated_links"
    );
}

#[test]
fn sequence_outcome_discover_fields_round_trip() {
    let outcome = SequenceOutcome {
        filled: 1,
        uploaded: 0,
        submitted: true,
        submit_signals: Default::default(),
        new_surface: 2,
        state_novel: true,
        invalid: 0,
        revealed: vec![],
        recovered_ops: 3,
        inferred_schemas: 2,
        correlated_links: vec![EffectLink {
            producer: "POST /users".into(),
            consumer: "GET /users/{id}".into(),
            identifier: "id".into(),
        }],
        ..Default::default()
    };
    let json = serde_json::to_string(&outcome).unwrap();
    assert!(json.contains("recovered_ops"));
    assert!(json.contains("inferred_schemas"));
    assert!(json.contains("correlated_links"));
    let de: SequenceOutcome = serde_json::from_str(&json).unwrap();
    assert_eq!(de.recovered_ops, 3);
    assert_eq!(de.inferred_schemas, 2);
    assert_eq!(de.correlated_links.len(), 1);
    assert_eq!(de.correlated_links[0].identifier, "id");
}

#[test]
fn sequence_outcome_zero_discover_fields_omitted() {
    let outcome = SequenceOutcome {
        recovered_ops: 0,
        inferred_schemas: 0,
        correlated_links: vec![],
        ..Default::default()
    };
    let json = serde_json::to_string(&outcome).unwrap();
    assert!(!json.contains("recovered_ops"));
    assert!(!json.contains("inferred_schemas"));
    assert!(!json.contains("correlated_links"));
}

// ── DISCOVER-06: DiscoveryProvenance type guard ────────────────────────────────

#[test]
fn discovery_provenance_has_no_trace_inferred() {
    let variants = [
        DiscoveryProvenance::Declared,
        DiscoveryProvenance::SpecDerived,
        DiscoveryProvenance::Observed,
        DiscoveryProvenance::Inferred,
        DiscoveryProvenance::Probed,
    ];
    for v in &variants {
        let json = serde_json::to_string(v).unwrap();
        assert!(
            !json.to_lowercase().contains("trace"),
            "provenance variant serializes without 'trace': {json}"
        );
    }
    // Deserialize "traceInferred" must fail (no such variant).
    let result = serde_json::from_str::<DiscoveryProvenance>("\"traceInferred\"");
    assert!(result.is_err(), "TraceInferred must NOT deserialize");
}

#[test]
fn discovery_provenance_default_is_observed() {
    assert_eq!(DiscoveryProvenance::default(), DiscoveryProvenance::Observed);
}

#[test]
fn recovered_operation_provenance_round_trip() {
    let op = RecoveredOperation {
        adapter: "openapi".into(),
        id: "GET /users/{id}".into(),
        method: "GET".into(),
        endpoint: "https://example.com/users/{id}".into(),
        evidence: vec!["observed".into()],
        reachable: false,
        provenance: DiscoveryProvenance::SpecDerived,
        evidence_status: DiscoveryEvidence::Unconfirmed,
        inferred_schema: None,
    };
    let json = serde_json::to_string(&op).unwrap();
    assert!(json.contains("provenance"));
    let de: RecoveredOperation = serde_json::from_str(&json).unwrap();
    assert_eq!(de.provenance, DiscoveryProvenance::SpecDerived);
}

// ── EchoExecutor handles Invoke genes (DISCOVER-04 substrate) ──────────────────

#[tokio::test]
async fn echo_executor_counts_invoke_as_submitted() {
    let seq = Sequence::new(vec![
        Gene::new(ElementRef::new("name"), Action::TypeText, Some("esm".into())),
        invoke("openapi", "POST /users", None),
    ]);
    let mut ex = EchoExecutor::new();
    let out = ex.evaluate(&seq).await;
    assert!(out.submitted, "Invoke gene counts as submitted in EchoExecutor");
    assert_eq!(out.filled, 1, "TypeText still fills");
}

// ── DISCOVER-04: schema-blind realization (net-free) ───────────────────────────

/// A stub adapter that records the synthesized message (proving the message path) without
/// issuing a real network request. Its `execute` returns an empty observation list.
struct StubAdapter {
    last_message: Mutex<Option<ExecutableMessage>>,
}

impl StubAdapter {
    fn new() -> Self {
        Self {
            last_message: Mutex::new(None),
        }
    }
}

impl ProtocolAdapter for StubAdapter {
    fn capability_id(&self) -> &str {
        "stub"
    }

    fn report_capability(&self) -> Vec<AdapterCapability> {
        Vec::new()
    }

    fn synthesize(
        &self,
        operation: &RecoveredOperation,
        bindings: &[(String, String)],
    ) -> Option<ExecutableMessage> {
        let body = serde_json::to_string(bindings).ok()?;
        let msg = ExecutableMessage {
            adapter: operation.adapter.clone(),
            endpoint: operation.endpoint.clone(),
            method: operation.method.clone(),
            body: Some(body),
        };
        *self.last_message.lock() = Some(msg.clone());
        Some(msg)
    }

    fn execute<'a>(
        &'a self,
        _message: &'a ExecutableMessage,
        _harness: &'a Harness,
    ) -> Pin<Box<dyn Future<Output = Vec<ProtocolObservation>> + Send + 'a>> {
        Box::pin(async { Vec::new() })
    }
}

#[tokio::test]
async fn realize_invoke_synthesize_then_execute() {
    let adapter = StubAdapter::new();
    let gene = invoke("stub", "GET /users/{id}", Some(r#"{"id":"42"}"#));
    let harness = build_test_harness();

    let observations = realize_invoke(&gene, &adapter, &harness).await;

    assert!(observations.is_some(), "realize_invoke returns Some for valid Invoke gene");
    assert_eq!(observations.unwrap().len(), 0, "stub execute returns no observations");

    let recorded = adapter.last_message.lock().clone();
    assert!(recorded.is_some(), "synthesize was called → message recorded");
    let msg = recorded.unwrap();
    assert_eq!(msg.adapter, "stub");
    assert!(msg.body.as_ref().unwrap().contains("id"));
    assert!(msg.body.as_ref().unwrap().contains("42"));
}

#[tokio::test]
async fn realize_invoke_rejects_non_invoke_gene() {
    let adapter = StubAdapter::new();
    let gene = Gene::new(ElementRef::new("name"), Action::TypeText, Some("esm".into()));
    let harness = build_test_harness();
    let result = realize_invoke(&gene, &adapter, &harness).await;
    assert!(result.is_none(), "non-Invoke gene rejected");
}

#[tokio::test]
async fn realize_invoke_rejects_unparseable_op_ref() {
    let adapter = StubAdapter::new();
    let gene = Gene::new(ElementRef::new("not-an-op-ref"), Action::Invoke, None);
    let harness = build_test_harness();
    let result = realize_invoke(&gene, &adapter, &harness).await;
    assert!(result.is_none(), "unparseable op-ref rejected");
}
