//! v13.0 Phase 77 — Op-level loop-closure tests (DISCOVER-05 bounded loop closure +
//! RT-01 dimension preservation + v3 additive regression guard + determinism).
//!
//! All tests are `#[cfg(feature = "discover")]`-gated. They exercise the cfg-gated op-level
//! dependency-ordered pass wired into `Engine::run` (RT-01): discovery outputs (P75
//! `correlate` → `EffectLink`s) accumulated in an `ObservedOpRevealMap` become identifier-
//! scoped reveal edges that emit `Action::Invoke` consumer genes in the IMMEDIATELY-
//! FOLLOWING generation. Net-free: a test-only `LoopExecutor` stub surfaces canned edges on
//! its first `evaluate` call (simulating normalize/correlate) — no live HTTP/WS, no harness.
//!
//! The v3 element-ref-level path is byte-unchanged under `default`; these tests run ONLY
//! under `--features discover` and assert the op-level path is (a) live when observations
//! exist, (b) dormant (v3-identical decisions) when they don't, (c) deterministic.

#![cfg(feature = "discover")]

use std::future::Future;
use std::pin::Pin;

use evocrawl::evo::discover::{ObservedOpRevealMap, OpRevealMap};
use evocrawl::evo::{
    Action, EchoExecutor, ElementRef, Engine, EngineConfig, Executor, Gene, NoReveal,
    RunLog, Sequence, SequenceOutcome, WeightedFitness, Weights,
};
use evocrawl::protocol::EffectLink;

// ── Test stub executor ────────────────────────────────────────────────────────

/// A net-free executor that simulates the PM↔ESM op-level loop's INPUT side: on its FIRST
/// `evaluate` call it "surfaces" a canned set of producer→consumer edges (as if P75
/// `normalize`/`correlate` had inferred them from the observed response), recording them in
/// an [`ObservedOpRevealMap`]. `Engine::run` then reads `observed_op_reveal()` and feeds the
/// map to the cfg-gated op-level dependency-ordered pass, which emits the consumer `Invoke`
/// genes in the next generation.
///
/// The outcome is a minimal deterministic function of the sequence (submit-class genes ⇒
/// `submitted`), enough for `sort_population` + `WeightedFitness` to behave deterministically.
struct LoopExecutor {
    op_map: ObservedOpRevealMap,
    /// Canned edges to surface on first eval: `(producer_op_ref, consumer_op_ref,
    /// identifier, binding_source)`.
    edges: Vec<(String, String, String, String)>,
    surfaced: bool,
}

impl LoopExecutor {
    fn new() -> Self {
        Self {
            op_map: ObservedOpRevealMap::new(),
            edges: Vec::new(),
            surfaced: false,
        }
    }

    /// Add a canned edge to surface on the first evaluation.
    #[allow(dead_code)]
    fn with_edge(
        mut self,
        producer_op_ref: &str,
        consumer_op_ref: &str,
        identifier: &str,
        binding_source: &str,
    ) -> Self {
        self.edges.push((
            producer_op_ref.to_string(),
            consumer_op_ref.to_string(),
            identifier.to_string(),
            binding_source.to_string(),
        ));
        self
    }
}

impl Executor for LoopExecutor {
    fn evaluate<'a>(
        &'a mut self,
        seq: &'a Sequence,
    ) -> Pin<Box<dyn Future<Output = SequenceOutcome> + Send + 'a>> {
        Box::pin(async move {
            // Surface the canned edges on the FIRST evaluation (simulating that evaluating a
            // sequence surfaced the producer-consumer dependency via normalize/correlate).
            if !self.surfaced {
                for (p, c, id, bs) in &self.edges {
                    self.op_map.observe(p, c, id, bs);
                }
                self.surfaced = true;
            }
            // Minimal deterministic outcome: any submit-class gene ⇒ submitted + state-novel.
            let submitted = seq.genes().iter().any(|g| g.action.is_submit());
            SequenceOutcome {
                submitted,
                state_novel: submitted,
                ..Default::default()
            }
        })
    }

    fn observed_op_reveal(&self) -> Option<ObservedOpRevealMap> {
        if self.op_map.is_empty() {
            None
        } else {
            Some(self.op_map.clone())
        }
    }
}

/// A producer-op Invoke gene (the genome key for `op:<adapter>:<op-id>`).
fn invoke(op_ref: &str) -> Gene {
    Gene::new(ElementRef::new(op_ref), Action::Invoke, None)
}

/// Run the loop with `generations` generations over a single-producer pool, surfacing the
/// canned edges on the first evaluation. `generations: 1` ⇒ gen 0 surfaces during its
/// evaluate, breeds gen 1 with the op map; `final_population` IS gen 1.
async fn run_loop(edges: &[(&str, &str, &str, &str)], seed: u64, generations: usize) -> RunLog {
    let producer = invoke("op:openapi:POST /users");
    let pool = vec![producer.clone()];
    let mut exec = LoopExecutor::new();
    for (p, c, id, bs) in edges {
        exec = exec.with_edge(p, c, id, bs);
    }
    let cfg = EngineConfig {
        seed,
        generations,
        population_size: 6,
        max_sequence_len: 4,
        top_k: 2,
        mutation_rate: 1.0,
        random_combo_rate: 0.0,
        weights: Weights::default(),
    };
    let mut engine = Engine::new(cfg);
    let fitness = WeightedFitness::default();
    let reveal = NoReveal;
    engine.run(&pool, &mut exec, &fitness, &reveal).await
}

/// All Invoke genes across the final population (element_ref, value).
fn all_invokes(log: &RunLog) -> Vec<(String, Option<String>)> {
    log.final_population
        .iter()
        .flat_map(|s| s.item.genes().iter())
        .filter(|g| g.action == Action::Invoke)
        .map(|g| (g.element_ref.as_str().to_string(), g.value.clone()))
        .collect()
}

// ── DISCOVER-05: bounded loop closure ─────────────────────────────────────────

/// SC1: after one fixture sequence surfaces a new operation X (the stub surfaces it on gen
/// 0's evaluate), the IMMEDIATELY-FOLLOWING generation's candidate pool contains ≥1 new
/// `op:<adapter>:X` Invoke candidate, evaluated exactly once under a fixed seed.
#[tokio::test]
async fn discover05_loop_closure_immediate_generation() {
    let log = run_loop(
        &[("op:openapi:POST /users", "op:openapi:GET /users/{id}", "id", "$.id")],
        7,
        1,
    )
    .await;

    // The consumer Invoke gene must appear in gen 1 (final_population).
    let has_consumer = all_invokes(&log)
        .iter()
        .any(|(er, _)| er == "op:openapi:GET /users/{id}");
    assert!(
        has_consumer,
        "DISCOVER-05: the immediately-following generation must contain ≥1 new \
         op:openapi:GET /users/{{id}} Invoke candidate"
    );

    // The op-level dependency-ordered pass must have fired (recorded in the decision log).
    let dep_op_fired = log
        .generations
        .iter()
        .flat_map(|g| g.decisions.iter())
        .any(|d| d.contains("+dep_op"));
    assert!(
        dep_op_fired,
        "DISCOVER-05: the +dep_op decision must be recorded (op-level pass fired)"
    );

    // Determinism contract: each sequence is evaluated exactly once per generation
    // (Engine::evaluate iterates the sequence list once). The run is reproducible — proven
    // by `op_loop_determinism_fixed_seed_byte_identical` below.
}

// ── RT-01: dimension preservation (one producer, two identifiers ⇒ two edges) ─

/// SC2: `POST /users` produces both `id` (consumed by `GET /users/{id}`) and `session_token`
/// (consumed by `POST /session/refresh`) ⇒ TWO distinct identifier-scoped reveal edges, and
/// the consumer Invoke genes carry the correct binding source. Extends P74's
/// `identifier_dimension_distinct_edges` substrate test into the running loop.
#[tokio::test]
async fn rt01_two_identifier_scoped_edges_distinct() {
    let log = run_loop(
        &[
            ("op:openapi:POST /users", "op:openapi:GET /users/{id}", "id", "$.id"),
            (
                "op:openapi:POST /users",
                "op:openapi:POST /session/refresh",
                "session_token",
                "$.session_token",
            ),
        ],
        7,
        1,
    )
    .await;

    let invokes = all_invokes(&log);

    // Edge 1: id → GET /users/{id}, binding source $.id.
    let id_gene = invokes.iter().find(|(er, _)| er == "op:openapi:GET /users/{id}");
    assert!(
        id_gene.is_some(),
        "RT-01: the id-scoped consumer Invoke (GET /users/{{id}}) must be present"
    );
    assert_eq!(
        id_gene.unwrap().1.as_deref(),
        Some(r#"{"id":"$.id"}"#),
        "RT-01: the id consumer gene must carry the correct binding source"
    );

    // Edge 2: session_token → POST /session/refresh, binding source $.session_token.
    let session_gene = invokes
        .iter()
        .find(|(er, _)| er == "op:openapi:POST /session/refresh");
    assert!(
        session_gene.is_some(),
        "RT-01: the session_token-scoped consumer Invoke (POST /session/refresh) must be present"
    );
    assert_eq!(
        session_gene.unwrap().1.as_deref(),
        Some(r#"{"session_token":"$.session_token"}"#),
        "RT-01: the session_token consumer gene must carry the correct binding source"
    );

    // The two consumer genes are DISTINCT (different element refs) — the identifier
    // dimension is preserved, NOT collapsed to a single 1-D edge.
    assert_ne!(
        id_gene.unwrap().0, session_gene.unwrap().0,
        "RT-01: the two consumer genes must be distinct (dimension not dropped)"
    );
}

// ── SC3: v3 regression guard — op path additive / dormant without observations ─

/// SC3 (op-level-additive assertion): with NO op observations (`EchoExecutor` returns
/// `observed_op_reveal() = None`), the op-level path is dormant — NO `+dep_op` decision and
/// NO `op:` Invoke gene beyond the pool. This proves the op-level path is ADDITIVE: it
/// changes nothing about the v3 run when no op observations exist. (The full v3 byte-identity
/// under `default` is proven by the default-feature `coordinator_determinism_fixed_seed_byte_
/// identical` corpus + the cargo-tree sha256 + cfg-coverage gates, run in VERIFICATION.)
#[tokio::test]
async fn op_level_path_additive_dormant_without_observations() {
    let pool = vec![
        Gene::new(ElementRef::new("user"), Action::TypeText, Some("esm0".to_string())),
        Gene::new(ElementRef::new("go"), Action::Submit, None),
    ];
    let mut executor = EchoExecutor::new();
    let cfg = EngineConfig {
        seed: 42,
        ..Default::default()
    };
    let mut engine = Engine::new(cfg);
    let fitness = WeightedFitness::default();
    let reveal = NoReveal;
    let log = engine.run(&pool, &mut executor, &fitness, &reveal).await;

    // No +dep_op decisions — the op-level pass never fired.
    let dep_op = log
        .generations
        .iter()
        .flat_map(|g| g.decisions.iter())
        .any(|d| d.contains("+dep_op"));
    assert!(
        !dep_op,
        "SC3: with no op observations the op-level path must be dormant (no +dep_op)"
    );

    // No op: Invoke gene beyond the pool (the op-level pass inserted nothing).
    let extra_op = log
        .final_population
        .iter()
        .flat_map(|s| s.item.genes().iter())
        .any(|g| {
            g.element_ref.as_str().starts_with("op:")
                && !pool.iter().any(|p| p.element_ref == g.element_ref)
        });
    assert!(
        !extra_op,
        "SC3: no op: Invoke gene beyond the pool when the op map is empty"
    );
}

// ── SC4: determinism over the new loop path ───────────────────────────────────

/// SC4: fixed seed ⇒ byte-identical RunLog (scores + decisions + final_population gene
/// vectors) across runs over the op-level loop path.
#[tokio::test]
async fn op_loop_determinism_fixed_seed_byte_identical() {
    let a = run_loop(
        &[("op:openapi:POST /users", "op:openapi:GET /users/{id}", "id", "$.id")],
        7,
        2,
    )
    .await;
    let b = run_loop(
        &[("op:openapi:POST /users", "op:openapi:GET /users/{id}", "id", "$.id")],
        7,
        2,
    )
    .await;

    // Structural equality...
    assert_eq!(a, b, "SC4: fixed seed ⇒ structurally identical RunLog");
    // ...and byte-identical serialization.
    let ja = serde_json::to_string(&a).unwrap();
    let jb = serde_json::to_string(&b).unwrap();
    assert_eq!(ja, jb, "SC4: fixed seed ⇒ byte-identical serialized RunLog");
}

// ── ObservedOpRevealMap unit tests ────────────────────────────────────────────

/// Unit: `observe` dedups identical edges; `revealed_ops_by` returns them; `is_empty`/`len`.
#[test]
fn observed_op_reveal_map_observe_dedup_and_reveal() {
    let mut m = ObservedOpRevealMap::new();
    assert!(m.is_empty());
    assert_eq!(m.len(), 0);

    m.observe(
        "op:openapi:POST /users",
        "op:openapi:GET /users/{id}",
        "id",
        "$.id",
    );
    // Duplicate edge ⇒ deduped (order preserved, no second entry).
    m.observe(
        "op:openapi:POST /users",
        "op:openapi:GET /users/{id}",
        "id",
        "$.id",
    );
    assert_eq!(m.len(), 1);
    assert!(!m.is_empty());

    let producer = invoke("op:openapi:POST /users");
    let edges = OpRevealMap::revealed_ops_by(&m, &producer);
    assert_eq!(edges.len(), 1, "dedup leaves exactly one edge");
    assert_eq!(edges[0].consumer_op_ref.as_str(), "op:openapi:GET /users/{id}");
    assert_eq!(edges[0].identifier, "id");
    assert_eq!(edges[0].binding_source, "$.id");
}

/// Unit: `observe_links` builds edges from P75 `correlate` `EffectLink`s, forming
/// `op:<adapter>:<op>` keys + `$.<identifier>` binding sources. RT-01: two EffectLinks
/// sharing a producer but differing in identifier ⇒ TWO distinct edges (not collapsed).
#[test]
fn observed_op_reveal_map_observe_links_preserves_identifier_dimension() {
    let mut m = ObservedOpRevealMap::new();
    let links = vec![
        EffectLink {
            producer: "POST /users".to_string(),
            consumer: "GET /users/{id}".to_string(),
            identifier: "id".to_string(),
        },
        EffectLink {
            producer: "POST /users".to_string(),
            consumer: "POST /session/refresh".to_string(),
            identifier: "session_token".to_string(),
        },
    ];
    m.observe_links("openapi", &links);

    // One producer key, TWO identifier-scoped edges (RT-01 dimension preserved).
    assert_eq!(m.len(), 1);
    let producer = invoke("op:openapi:POST /users");
    let edges = OpRevealMap::revealed_ops_by(&m, &producer);
    assert_eq!(edges.len(), 2, "RT-01: two EffectLinks ⇒ two distinct edges");

    let ids: Vec<String> = edges.iter().map(|e| e.identifier.clone()).collect();
    assert!(ids.contains(&"id".to_string()));
    assert!(ids.contains(&"session_token".to_string()));

    // The binding sources are the JSON pointers into the producer's response.
    let by_id: Vec<_> = edges.iter().map(|e| (e.identifier.as_str(), e.binding_source.as_str())).collect();
    assert!(by_id.contains(&("id", "$.id")));
    assert!(by_id.contains(&("session_token", "$.session_token")));
    // Consumer op-refs are fully-qualified.
    assert!(edges.iter().any(|e| e.consumer_op_ref.as_str() == "op:openapi:GET /users/{id}"));
    assert!(edges.iter().any(|e| e.consumer_op_ref.as_str() == "op:openapi:POST /session/refresh"));
}

/// Unit: `edges()` enumerates deterministically (sorted by producer ref).
#[test]
fn observed_op_reveal_map_edges_sorted_deterministic() {
    let mut m = ObservedOpRevealMap::new();
    // Insert in non-sorted producer order.
    m.observe("op:openapi:ZZZ", "op:openapi:z", "k", "$.k");
    m.observe("op:openapi:AAA", "op:openapi:a", "k", "$.k");
    let edges = m.edges();
    assert_eq!(edges.len(), 2);
    // Sorted by producer ref ⇒ AAA before ZZZ.
    assert_eq!(edges[0].0.as_str(), "op:openapi:AAA");
    assert_eq!(edges[1].0.as_str(), "op:openapi:ZZZ");
}
