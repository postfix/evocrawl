//! v13.0 Discovery substrate — the type-level foundation for operation-level discovery
//! (DISCOVER-04/05/06; `discover` feature only).
//!
//! This module is **substrate only** (P74): it declares the types + traits + pure functions
//! the later phases (P75 normalize/correlate, P76 active-probe, P77 loop closure) build on.
//! No real discovery logic ships here — the `OpRevealMap` is a trait + stubs, the
//! `realize_invoke` helper is schema-blind (explicit bindings; P75 makes it schema-aware),
//! and `dependency_ordered_op` is declared + unit-tested but NOT wired into `Engine::run`
//! (that's P77).
//!
//! ## [FORK:reveal-machinery] → option (a): parallel `OpRevealMap`
//!
//! The v3 `RevealMap` (`super::deps`) is 1-dimensional (trigger→revealed element-ref). The
//! v13 `EffectLink` is 3-dimensional (producer/consumer/identifier). Rather than generalize
//! the v3 trait (which would change its signature for every impl + the v3 `dependency_ordered`
//! caller — risking incidental codegen drift), v13 adds a PARALLEL op-level reveal map:
//! [`OpRevealMap`], keyed by `(producer_op_ref, identifier) → consumer_op_ref`. The v3 path
//! stays byte-identical; the op path is cleanly additive under `#[cfg(feature = "discover")]`.
//!
//! ## Send monopoly
//!
//! The realization path ([`realize_invoke`]) rides the v6 adapter→harness seam verbatim:
//! `ProtocolAdapter::synthesize` → `ProtocolAdapter::execute(msg, &Harness)`. No file under
//! this module reaches an HTTP/WS client directly; the `_discover_bypass_direct_send`
//! negative control (below) proves the recursive `src/evo/**` send-monopoly scan catches a
//! direct `reqwest` path here. See `tests/sec_regression.rs::evo_send_monopoly_*`.

use crate::detect::candidate::{Candidate, Locus};
use crate::detect::harness::Harness;
use crate::evo::gene::{Action, ElementRef, Gene, Sequence};
use crate::protocol::{
    EffectLink, ExecutableMessage, ProtocolAdapter, ProtocolObservation, RecoveredOperation,
};
use serde::{Deserialize, Serialize};

// ── Op-level reveal map ([FORK:reveal-machinery] option a) ─────────────────────

/// A 3-dimensional reveal edge at the operation level: a producer op, invoked with a
/// particular `identifier`, reveals a consumer op whose binding for that identifier flows
/// from the producer's observed response.
///
/// This is the op-level analog of the v3 element-ref-level `RevealMap::revealed_by` edge,
/// widened to carry the `identifier` dimension (RT-01 — the v3 1-D map drops it; `EffectLink`
/// is 3-D: producer/consumer/identifier). The `binding_source` records WHERE the binding
/// value comes from (the producer's response field path, e.g. `"$.id"`), so P77's loop
/// closure can extract the right value from the producer's observed response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpReveal {
    /// The consumer operation's `ElementRef` genome key (`"op:<adapter>:<op-id>"`).
    pub consumer_op_ref: ElementRef,
    /// The identifier name this edge carries (e.g. `"id"`, `"session_token"`).
    pub identifier: String,
    /// Where the binding value comes from in the producer's response (a JSON pointer / field
    /// path). P74 carries it as documentation; P77's loop closure extracts the value.
    pub binding_source: String,
}

/// Maps a producer-op Invoke gene to the consumer-op Invokes it reveals, scoped by identifier.
///
/// This is the op-level analog of [`super::deps::RevealMap`]. It is `Sync` so `&dyn
/// OpRevealMap` can be held across an await inside a `Send` task. Declared in P74 (trait +
/// stub impls); the real impl (built from observed `EffectLink`s) lands in P77.
///
/// **[FORK:reveal-machinery] resolution:** a parallel trait was chosen over generalizing
/// `RevealMap::revealed_by` so the v3 element-level path stays byte-identical under
/// `default`. See `.planning/phases/74/PLAN.md`.
pub trait OpRevealMap: Sync {
    /// Consumer-op reveals scoped by identifier, for a producer-op Invoke gene.
    /// Empty when the gene is not a producer-op Invoke or reveals nothing.
    fn revealed_ops_by(&self, producer: &Gene) -> Vec<OpReveal>;
}

/// An `OpRevealMap` that reveals nothing — the P74 default stub.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoOpRevealMap;

impl OpRevealMap for NoOpRevealMap {
    fn revealed_ops_by(&self, _producer: &Gene) -> Vec<OpReveal> {
        Vec::new()
    }
}

/// A canned op-reveal-map keyed by the **producer op's `ElementRef`** — for tests and,
/// later, a concrete P77 map populated from observed `EffectLink`s.
///
/// Accumulation is order-preserving + deduped, so a fixed seed + canned responses yields a
/// deterministic map (EVO-03 carries).
#[derive(Debug, Default, Clone)]
pub struct StaticOpRevealMap {
    table: std::collections::HashMap<ElementRef, Vec<OpReveal>>,
}

impl StaticOpRevealMap {
    /// Begin from an empty map.
    pub fn new() -> Self {
        Self::default()
    }

    /// Record that `producer_op_ref` reveals `consumer_op_ref` scoped by `identifier`, with
    /// the binding flowing from `binding_source`. Dedupes identical edges; preserves order.
    pub fn reveal(
        mut self,
        producer_op_ref: &str,
        consumer_op_ref: &str,
        identifier: &str,
        binding_source: &str,
    ) -> Self {
        let key = ElementRef::new(producer_op_ref);
        let edge = OpReveal {
            consumer_op_ref: ElementRef::new(consumer_op_ref),
            identifier: identifier.to_string(),
            binding_source: binding_source.to_string(),
        };
        let entry = self.table.entry(key).or_default();
        if !entry.iter().any(|e| {
            e.consumer_op_ref == edge.consumer_op_ref
                && e.identifier == edge.identifier
                && e.binding_source == edge.binding_source
        }) {
            entry.push(edge);
        }
        self
    }
}

impl OpRevealMap for StaticOpRevealMap {
    fn revealed_ops_by(&self, producer: &Gene) -> Vec<OpReveal> {
        self.table.get(&producer.element_ref).cloned().unwrap_or_default()
    }
}

/// An `OpRevealMap` **built up from observed `EffectLink`s** (P77, DISCOVER-05).
///
/// This is the op-level analog of [`super::deps::ObservedRevealMap`]: keyed by the
/// **producer-op `ElementRef`** → `Vec<OpReveal>`. When executing a sequence surfaces new
/// producer-consumer dependencies (P75 `correlate` → `EffectLink`s), the executor records
/// them here via [`observe`](Self::observe) / [`observe_links`](Self::observe_links).
/// Feeding the accumulated map into [`Engine::run`](super::Engine::run)'s cfg-gated
/// op-level dependency-ordered pass then drives op-level mutation from real observations —
/// closing the GA ↔ recovery loop at the OPERATION level (RT-01).
///
/// Accumulation is order-preserving + deduped (on `(consumer_op_ref, identifier,
/// binding_source)`), so a fixed seed + canned responses yields a deterministic map
/// (EVO-03). `Sync` (the trait requires it): `HashMap<ElementRef, Vec<OpReveal>>` is
/// `Send + Sync` (all-`String` payload).
#[derive(Debug, Default, Clone)]
pub struct ObservedOpRevealMap {
    table: std::collections::HashMap<ElementRef, Vec<OpReveal>>,
}

impl ObservedOpRevealMap {
    /// Begin from an empty map.
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether any op-level reveal edge has been recorded.
    pub fn is_empty(&self) -> bool {
        self.table.is_empty()
    }

    /// Number of producer ops with at least one recorded consumer edge (observability).
    pub fn len(&self) -> usize {
        self.table.len()
    }

    /// Record a single identifier-scoped reveal edge: `producer_op_ref` (an Invoke gene's
    /// full `"op:<adapter>:<op-id>"` ElementRef), invoked with `identifier`, reveals
    /// `consumer_op_ref`, with the binding value flowing from `binding_source` (a JSON
    /// pointer into the producer's response, e.g. `"$.id"`). Dedupes identical edges;
    /// preserves first-seen order (deterministic).
    pub fn observe(
        &mut self,
        producer_op_ref: &str,
        consumer_op_ref: &str,
        identifier: &str,
        binding_source: &str,
    ) {
        let key = ElementRef::new(producer_op_ref);
        let edge = OpReveal {
            consumer_op_ref: ElementRef::new(consumer_op_ref),
            identifier: identifier.to_string(),
            binding_source: binding_source.to_string(),
        };
        let entry = self.table.entry(key).or_default();
        if !entry.iter().any(|e| {
            e.consumer_op_ref == edge.consumer_op_ref
                && e.identifier == edge.identifier
                && e.binding_source == edge.binding_source
        }) {
            entry.push(edge);
        }
    }

    /// Record edges from a batch of P75 `correlate` `EffectLink`s. Each
    /// `EffectLink { producer, consumer, identifier }` becomes an edge keyed by the
    /// producer's full op-ref (`"op:<adapter_id>:<producer>"`), with the consumer's full
    /// op-ref (`"op:<adapter_id>:<consumer>"`) and `binding_source = "$.<identifier>"`
    /// (the identifier field in the producer's response). Dedup + order-preserving
    /// (delegates to [`observe`](Self::observe)). The RT-01 dimension is preserved: two
    /// `EffectLink`s sharing a producer but differing in `identifier` (or consumer) yield
    /// TWO distinct edges.
    pub fn observe_links(&mut self, adapter_id: &str, links: &[EffectLink]) {
        for link in links {
            let producer_op_ref = format!("op:{}:{}", adapter_id, link.producer);
            let consumer_op_ref = format!("op:{}:{}", adapter_id, link.consumer);
            let binding_source = format!("$.{}", link.identifier);
            self.observe(&producer_op_ref, &consumer_op_ref, &link.identifier, &binding_source);
        }
    }

    /// All edges (producer-op-ref → consumer edges), SORTED by producer ref so enumeration
    /// is deterministic (the table is a `HashMap`). Mirrors
    /// [`super::deps::ObservedRevealMap::edges`].
    pub fn edges(&self) -> Vec<(ElementRef, Vec<OpReveal>)> {
        let mut edges: Vec<(ElementRef, Vec<OpReveal>)> = self
            .table
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        edges.sort_by(|a, b| a.0.as_str().cmp(b.0.as_str()));
        edges
    }
}

impl OpRevealMap for ObservedOpRevealMap {
    fn revealed_ops_by(&self, producer: &Gene) -> Vec<OpReveal> {
        self.table
            .get(&producer.element_ref)
            .cloned()
            .unwrap_or_default()
    }
}

// ── Op-ref parsing ──────────────────────────────────────────────────────────────

/// The `ElementRef` prefix marking an Invoke gene's element as a discovered operation.
pub const OP_REF_PREFIX: &str = "op:";

/// Parse an Invoke gene's `ElementRef` (`"op:<adapter>:<op-id>"`) into `(adapter_id, op_id)`.
///
/// Returns `None` if the ref is not an op-ref (doesn't start with `op:`) or has no op-id
/// after the second colon. The `adapter_id` is the segment between the first and second
/// colons; the `op_id` is everything after the second colon (op-ids may contain colons,
/// slashes, spaces — e.g. `"op:openapi:GET /users/{id}"`).
pub fn parse_op_ref(element_ref: &ElementRef) -> Option<(&str, &str)> {
    let s = element_ref.as_str();
    let rest = s.strip_prefix(OP_REF_PREFIX)?;
    let colon = rest.find(':')?;
    let adapter_id = &rest[..colon];
    let op_id = &rest[colon + 1..];
    if adapter_id.is_empty() || op_id.is_empty() {
        return None;
    }
    Some((adapter_id, op_id))
}

/// Parse an Invoke gene's `value` (a JSON object string of bindings) into `Vec<(name, value)>`.
///
/// Returns an empty vec if `value` is `None` or not a JSON object. The pairs keep the order of the
/// text; a value that is no string is given as its JSON text. P74 is schema-blind: the caller
/// supplies explicit bindings; P75's `synthesize` draws bindings from the inferred schema.
pub fn parse_bindings(gene: &Gene) -> Vec<(String, String)> {
    let Some(raw) = &gene.value else {
        return Vec::new();
    };
    serde_json::from_str::<Bindings>(raw).map(|bindings| bindings.0).unwrap_or_default()
}

/// The pairs of a binding object, in the order of its text.
struct Bindings(Vec<(String, String)>);

impl<'de> serde::Deserialize<'de> for Bindings {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Pairs;
        impl<'de> serde::de::Visitor<'de> for Pairs {
            type Value = Bindings;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an object of bindings")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Bindings, A::Error> {
                let mut pairs = Vec::new();
                while let Some((key, value)) = map.next_entry::<String, serde_json::Value>()? {
                    let value = match value {
                        serde_json::Value::String(text) => text,
                        other => other.to_string(),
                    };
                    pairs.push((key, value));
                }
                Ok(Bindings(pairs))
            }
        }
        deserializer.deserialize_map(Pairs)
    }
}

// ── Op-level dependency-ordered insertion (RT-01) ──────────────────────────────

/// **Op-level dependency-ordered insertion** (RT-01, the op-level analog of
/// [`super::dependency_ordered`]): for each Invoke gene that is a producer op, insert a
/// consumer-op Invoke gene (carrying the identifier-scoped binding) immediately after it,
/// unless that consumer op already appears in the sequence.
///
/// Emits `Action::Invoke` genes (vs the v3 `dependency_ordered` which emits `TypeText`).
/// Submit-last is re-enforced by [`Sequence::new`]. The producer-before-consumer order is
/// the RT-08 sub-invariant: this function inserts consumers AFTER their producers by
/// construction.
///
/// Declared + unit-tested in P74; wired into `Engine::run` in P77. Pure + deterministic.
pub fn dependency_ordered_op(seq: &Sequence, reveal: &dyn OpRevealMap) -> Sequence {
    let mut out: Vec<Gene> = Vec::with_capacity(seq.len());
    for gene in seq.genes() {
        out.push(gene.clone());
        // Only producer-op Invoke genes reveal consumer ops.
        if gene.action != Action::Invoke {
            continue;
        }
        for edge in reveal.revealed_ops_by(gene) {
            let already_present = seq.genes().iter().any(|g| g.element_ref == edge.consumer_op_ref)
                || out.iter().any(|g| g.element_ref == edge.consumer_op_ref);
            if !already_present {
                // A consumer-op Invoke gene with identifier-scoped bindings. P74 is
                // schema-blind — the binding_source is carried as the gene's value (P77
                // extracts the real value from the producer's observed response).
                out.push(Gene::new(
                    edge.consumer_op_ref,
                    Action::Invoke,
                    Some(format!(
                        r#"{{"{}":"{}"}}"#,
                        edge.identifier, edge.binding_source
                    )),
                ));
            }
        }
    }
    Sequence::new(out)
}

// ── RT-08 producer-before-consumer sub-invariant ───────────────────────────────

/// **RT-08 sub-invariant check:** within the submit tier (all submit-class genes), no
/// consumer-op Invoke precedes its producer-op Invoke.
///
/// This is the reject-test companion to [`Sequence::enforce_submit_last`] (which only
/// stable-partitions by `is_submit`). It is NOT wired into `enforce_submit_last` — the
/// stable partition is the sole mechanism; this check is a verification that a sequence
/// satisfies the producer-before-consumer ordering given an [`OpRevealMap`].
///
/// Returns `true` if every consumer Invoke appears after its producer Invoke (or the
/// producer is absent — a dangling consumer is allowed; P77's loop closure guarantees the
/// producer precedes). Returns `false` if any consumer precedes its producer.
pub fn producer_before_consumer_holds(seq: &Sequence, reveal: &dyn OpRevealMap) -> bool {
    let genes = seq.genes();
    for (i, gene) in genes.iter().enumerate() {
        if gene.action != Action::Invoke {
            continue;
        }
        for edge in reveal.revealed_ops_by(gene) {
            // Find the consumer in the sequence.
            if let Some(consumer_pos) = genes.iter().position(|g| g.element_ref == edge.consumer_op_ref) {
                // The consumer must appear AFTER the producer (or AT the producer position
                // — a self-edge, which is trivially satisfied).
                if consumer_pos < i {
                    return false;
                }
            }
        }
    }
    true
}

// ── Schema-blind realization (DISCOVER-04; RT-04 layering) ─────────────────────

/// Realize an `Action::Invoke` gene via the v6 adapter→harness path (DISCOVER-04).
///
/// Schema-blind in P74 (the gene's `value` carries explicit bindings); P75's `normalize`
/// makes `synthesize` draw bindings from the inferred schema. The path is:
/// 1. Parse the gene's `element_ref` → `(adapter_id, op_id)`.
/// 2. Parse the gene's `value` → `Vec<(String, String)>` bindings.
/// 3. Build a `RecoveredOperation` stub for `op_id` (P75 uses the real recovered op).
/// 4. Call `adapter.synthesize(op, &bindings)` → `Option<ExecutableMessage>`.
/// 5. If `Some(msg)`, call `adapter.execute(&msg, harness)` → observations.
///
/// **No new send-class / no new Harness door** — rides the v6 adapter→harness path verbatim.
/// Returns `None` if the gene is not an Invoke, the op-ref is unparseable, or `synthesize`
/// returns `None` (adapter declined — e.g. schema mismatch in P75).
pub async fn realize_invoke(
    gene: &Gene,
    adapter: &dyn ProtocolAdapter,
    harness: &Harness,
) -> Option<Vec<crate::protocol::ProtocolObservation>> {
    if gene.action != Action::Invoke {
        return None;
    }
    let (_adapter_id, op_id) = parse_op_ref(&gene.element_ref)?;
    // v19.0 UNDOC-01: strip the reserved guessed-marker binding so it is NEVER sent (the marker is
    // a quarantine tag for the executor, not a probe value — ✎RT-B1). No-op for non-guessed genes.
    let bindings: Vec<(String, String)> = parse_bindings(gene)
        .into_iter()
        .filter(|(k, _)| {
            k != GUESSED_BINDING_KEY && k != GUESSED_METHOD_KEY && k != GUESSED_ENDPOINT_KEY
        })
        .collect();
    // P74 schema-blind stub operation: P75 replaces this with the real RecoveredOperation
    // recovered by `normalize`/`discover`. The stub carries the op_id + the adapter's
    // capability_id so `synthesize` can identify the operation.
    let op = RecoveredOperation {
        adapter: adapter.capability_id().to_string(),
        id: op_id.to_string(),
        method: String::new(),
        endpoint: String::new(),
        evidence: Vec::new(),
        reachable: false,
        #[cfg(feature = "discover")]
        provenance: crate::protocol::DiscoveryProvenance::Observed,
        #[cfg(feature = "discover")]
        evidence_status: crate::protocol::DiscoveryEvidence::Unconfirmed,
        #[cfg(feature = "discover")]
        inferred_schema: None,
    };
    let msg: ExecutableMessage = adapter.synthesize(&op, &bindings)?;
    let observations = adapter.execute(&msg, harness).await;
    Some(observations)
}

/// v15.0 DISCOVER-08 (BLOCKER B1 fix): the METERED runtime-realization sibling of
/// [`realize_invoke`]. IDENTICAL synthesize path, but the send routes through the adapter's
/// [`ProtocolAdapter::execute_for_discovery`] (⇒ the metered `Harness` doors
/// [`Harness::replay_as_metered`] / [`Harness::inject_json_read_metered`]), so gate 4 spends the
/// supplied RESERVED [`DiscoveryBudget`] partition, NEVER the shared detect budget (RT-13 /
/// locked-constraint #7). The runtime executor ([`crate::evo::DefaultExecutor`]) realizes
/// `Action::Invoke` genes through THIS fn; the shipped [`realize_invoke`] (unmetered `execute` ⇒
/// `replay_as` ⇒ shared detect budget) is retained ONLY as the pure P74 library helper (its unit
/// tests) with zero runtime callers. NO new send-class / NO new Harness door — mirrors
/// [`probe_with_token`]'s metered routing. Returns `None` if the gene is not an Invoke, the
/// op-ref is unparseable, or `synthesize` declines.
pub async fn realize_invoke_metered(
    gene: &Gene,
    adapter: &dyn ProtocolAdapter,
    harness: &Harness,
    budget: &DiscoveryBudget,
) -> Option<Vec<crate::protocol::ProtocolObservation>> {
    if gene.action != Action::Invoke {
        return None;
    }
    let (_adapter_id, op_id) = parse_op_ref(&gene.element_ref)?;
    // v19.0 UNDOC-01: strip the reserved guessed-marker binding so it is NEVER sent (✎RT-B1).
    let bindings: Vec<(String, String)> = parse_bindings(gene)
        .into_iter()
        .filter(|(k, _)| {
            k != GUESSED_BINDING_KEY && k != GUESSED_METHOD_KEY && k != GUESSED_ENDPOINT_KEY
        })
        .collect();
    // Schema-blind stub op (mirrors `realize_invoke`): the op_id + adapter identity are enough
    // for a TRAIT `synthesize`; P85 supplies the real recovered op.
    let op = RecoveredOperation {
        adapter: adapter.capability_id().to_string(),
        id: op_id.to_string(),
        method: String::new(),
        endpoint: String::new(),
        evidence: Vec::new(),
        reachable: false,
        #[cfg(feature = "discover")]
        provenance: crate::protocol::DiscoveryProvenance::Observed,
        #[cfg(feature = "discover")]
        evidence_status: crate::protocol::DiscoveryEvidence::Unconfirmed,
        #[cfg(feature = "discover")]
        inferred_schema: None,
    };
    let msg: ExecutableMessage = adapter.synthesize(&op, &bindings)?;
    let observations = adapter
        .execute_for_discovery(&msg, harness, budget.as_enum_budget())
        .await;
    Some(observations)
}

// ── Schema-inference engine (DISCOVER-01 normalize; pure) ──────────────────────
//
// The shared pure engine that turns observed JSON responses into inferred parameter schemas.
// Each adapter's `normalize` override (openapi/graphql/ws) delegates here + stamps the adapter
// identity. Pure (no I/O — the §9.2 contract); deterministic (BTreeMap-sorted field order ⇒
// byte-identical for canned input); order-preserving + deduped (EVO-03 carries).

/// The inference lattice (DISCOVER-01; RT-06). `String` is the catch-all / weakest.
///
/// Rank ordering (lower = stricter): Uuid(0) < Email(1) < Ipv4(2) < Int(3) < String(4).
/// On a per-field type conflict, the STRICTER type wins and the field is marked `conflicted`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum InferredType {
    Uuid,
    Email,
    Ipv4,
    Int,
    String,
}

impl InferredType {
    /// Lattice rank (lower = stricter). Drives the RT-06 conflict policy.
    pub fn rank(self) -> u8 {
        match self {
            InferredType::Uuid => 0,
            InferredType::Email => 1,
            InferredType::Ipv4 => 2,
            InferredType::Int => 3,
            InferredType::String => 4,
        }
    }
}

/// One inferred parameter (a field of the schema for one endpoint).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InferredParam {
    pub name: String,
    pub inferred_type: InferredType,
    /// Present in EVERY observation of this endpoint ⇒ required (DISCOVER-01 diff/merge).
    pub required: bool,
    /// A type conflict was resolved by the RT-06 policy across observations.
    pub conflicted: bool,
}

/// The inferred schema for one endpoint — the merge of N observations. Order-preserving
/// (fields in first-seen order; determinism: `serde_json::Map` defaults to `BTreeMap` so the
/// iteration order is sorted ⇒ byte-identical across runs for canned input).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InferredSchema {
    pub fields: Vec<InferredParam>,
}

impl InferredSchema {
    /// Serialize to a JSON string for the `RecoveredOperation.inferred_schema` carrier.
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| "{}".to_string())
    }
}

/// Per-endpoint accumulator for diff/merge across observations (held in the adapter under a
/// `Mutex`). `total` counts observations; each field's `present` counts how many observations
/// contained it (`required = present == total`).
#[derive(Debug, Clone, Default)]
pub struct SchemaAccumulator {
    pub total: usize,
    pub fields: Vec<FieldAcc>,
}

/// One field's accumulation state.
#[derive(Debug, Clone)]
pub struct FieldAcc {
    pub name: String,
    pub present: usize,
    pub inferred_type: InferredType,
    pub conflicted: bool,
}

/// Hand-rolled type detection (DISCOVER-01; NO grammar crate). A string is classified uuid /
/// email / ipv4 by shape; a JSON integer → Int; everything else (floats, bools, null, arrays,
/// objects, plain strings) → String (the catch-all). This is deliberately conservative — the
/// lattice has no float/bool type, so non-matching values fall to String.
pub fn detect_type(v: &serde_json::Value) -> InferredType {
    use serde_json::Value;
    match v {
        Value::String(s) => {
            if is_uuid_canonical(s) {
                InferredType::Uuid
            } else if is_email(s) {
                InferredType::Email
            } else if is_ipv4(s) {
                InferredType::Ipv4
            } else {
                InferredType::String
            }
        }
        Value::Number(n) if n.is_i64() || n.is_u64() => InferredType::Int,
        // Floats, bools, null, arrays, objects, numbers that don't fit an integer → String.
        _ => InferredType::String,
    }
}

/// Extract `(name, inferred_type)` pairs from the top-level object fields of a JSON body.
/// Non-object bodies yield nothing. Order is `serde_json::Map` iteration order (BTreeMap ⇒
/// sorted by key ⇒ deterministic).
pub fn extract_fields(body: &serde_json::Value) -> Vec<(String, InferredType)> {
    use serde_json::Value;
    let Value::Object(map) = body else {
        return Vec::new();
    };
    map.iter()
        .map(|(k, v)| (k.clone(), detect_type(v)))
        .collect()
}

/// Merge one observation's body into the accumulator (DISCOVER-01 diff/merge). Increments
/// `total`, marks each present field's `present` count, and applies the RT-06 conflict policy
/// on any type change. Fields absent from this observation keep their `present` count (they
/// become optional / ghost-params). New fields start at `present=1`. Order-preserving.
pub fn merge_observation(acc: &mut SchemaAccumulator, body: &serde_json::Value) {
    acc.total = acc.total.saturating_add(1);
    let observed = extract_fields(body);
    for (name, ty) in observed {
        if let Some(f) = acc.fields.iter_mut().find(|f| f.name == name) {
            f.present += 1;
            if f.inferred_type != ty {
                let (resolved, conflicted) = resolve_conflict(f.inferred_type, ty);
                f.inferred_type = resolved;
                f.conflicted = f.conflicted || conflicted;
            }
        } else {
            acc.fields.push(FieldAcc {
                name,
                present: 1,
                inferred_type: ty,
                conflicted: false,
            });
        }
    }
}

/// Freeze the accumulator into an `InferredSchema`: `required = (present == total)`. A field
/// seen in only some observations is `required=false` (a ghost-param, RETAINED not dropped).
pub fn freeze_schema(acc: &SchemaAccumulator) -> InferredSchema {
    let total = acc.total.max(1);
    InferredSchema {
        fields: acc
            .fields
            .iter()
            .map(|f| InferredParam {
                name: f.name.clone(),
                inferred_type: f.inferred_type,
                required: f.present == total,
                conflicted: f.conflicted,
            })
            .collect(),
    }
}

/// **RT-06 type-conflict policy.** On conflict (any type difference), prefer the STRICTER
/// type (lower rank) and mark `conflicted: true`. Identical types ⇒ no conflict.
pub fn resolve_conflict(a: InferredType, b: InferredType) -> (InferredType, bool) {
    if a == b {
        (a, false)
    } else if a.rank() <= b.rank() {
        (a, true)
    } else {
        (b, true)
    }
}

/// Parse an `InferredSchema` JSON string (the `RecoveredOperation.inferred_schema` carrier).
/// Returns `None` on any parse failure (the caller treats None as "no schema" — schema-blind).
pub fn parse_schema(s: &str) -> Option<InferredSchema> {
    serde_json::from_str(s).ok()
}

/// A type-appropriate placeholder value for synthesis (the schema-aware binding default).
/// These are inert canaries (the real binding flows from the producer's response in P77);
/// `string` uses the v3 `esm` canary convention.
pub fn placeholder_for(t: InferredType) -> &'static str {
    match t {
        InferredType::Uuid => "00000000-0000-4000-8000-000000000000",
        InferredType::Email => "esm@example.net",
        InferredType::Ipv4 => "127.0.0.1",
        InferredType::Int => "0",
        InferredType::String => "esm",
    }
}

/// Build the binding set for synthesis: explicit bindings first (caller-supplied), then
/// schema-derived placeholders for any REQUIRED field not already bound. Optional fields are
/// NOT auto-filled (ghost-params stay absent unless explicitly bound). Order-preserving +
/// deduped (a field explicitly bound is not re-added from the schema).
pub fn schema_derived_bindings(
    schema: &InferredSchema,
    explicit: &[(String, String)],
) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = explicit.to_vec();
    let bound: std::collections::HashSet<&str> =
        explicit.iter().map(|(k, _)| k.as_str()).collect();
    for f in &schema.fields {
        if f.required && !bound.contains(f.name.as_str()) {
            out.push((f.name.clone(), placeholder_for(f.inferred_type).to_string()));
        }
    }
    out
}

/// **DISCOVER-02 correlate** — RESTler-style black-box producer-consumer inference (pure).
///
/// For each observation whose body carries a scalar value V at top-level field F (the
/// producer), and each observation whose endpoint path contains V as a segment (the consumer),
/// emit `EffectLink { producer, consumer, identifier: F }`. The consumer's endpoint is
/// normalized: the matched V segment is replaced by `{F}` so the edge names the op-template
/// (e.g. `GET /users/{id}`), not the concrete run.
///
/// **Run-scoped sentinel discipline (FP mode #2):** the match is by exact value. The caller
/// ensures V is a run-scoped unguessable sentinel (minted via `TaintGen`); a stale/different-
/// seed sentinel cannot match ⇒ no false edge. The fixture exercises this directly.
pub fn correlate_observations(observations: &[ProtocolObservation]) -> Vec<EffectLink> {
    let mut links: Vec<EffectLink> = Vec::new();
    // Producer candidates: (op_id, field_name, scalar_value) extracted from each body.
    #[derive(Clone)]
    struct Prod {
        op: String,
        field: String,
        value: String,
    }
    let mut producers: Vec<Prod> = Vec::new();
    for obs in observations {
        let Ok(body) = serde_json::from_str::<serde_json::Value>(&obs.body) else {
            continue;
        };
        let serde_json::Value::Object(map) = body else {
            continue;
        };
        for (k, v) in map.iter() {
            if let Some(scalar) = scalar_string(v)
                && !scalar.is_empty()
            {
                producers.push(Prod {
                    op: obs.endpoint.clone(),
                    field: k.clone(),
                    value: scalar,
                });
            }
        }
    }
    // Consumer candidates: an endpoint whose path contains a producer value as a segment.
    for prod in &producers {
        for obs in observations {
            if obs.endpoint == prod.op {
                continue; // an observation is not its own consumer
            }
            if let Some(consumer_op) = endpoint_with_identifier(&obs.endpoint, &prod.value, &prod.field)
            {
                let edge = EffectLink {
                    producer: prod.op.clone(),
                    consumer: consumer_op,
                    identifier: prod.field.clone(),
                };
                // Dedupe (first-seen wins); order-preserving.
                if !links.iter().any(|l| {
                    l.producer == edge.producer && l.consumer == edge.consumer && l.identifier == edge.identifier
                }) {
                    links.push(edge);
                }
            }
        }
    }
    links
}

/// Render a scalar `Value` as a string (strings as-is; numbers via `to_string`). Non-scalars
/// (arrays/objects/bools/null) return `None` — they are not identifier candidates.
fn scalar_string(v: &serde_json::Value) -> Option<String> {
    use serde_json::Value;
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// If `endpoint` contains `value` as a path segment, return the endpoint with that segment
/// replaced by `{identifier}` (the op-template). Else `None`. Matches whole path segments only
/// (split on `/`), so a sentinel substring inside a longer segment does not false-match.
fn endpoint_with_identifier(endpoint: &str, value: &str, identifier: &str) -> Option<String> {
    // Split off any leading "METHOD " prefix (openapi convention) — keep it on the result.
    let (prefix, path) = match endpoint.find(' ') {
        Some(i) if endpoint[..i].chars().all(|c| c.is_ascii_uppercase()) => {
            (&endpoint[..i + 1], &endpoint[i + 1..])
        }
        _ => ("", endpoint),
    };
    let segs: Vec<&str> = path.split('/').collect();
    if segs.contains(&value) {
        let normalized: Vec<String> = segs
            .iter()
            .map(|s| if *s == value { format!("{{{identifier}}}") } else { s.to_string() })
            .collect();
        Some(format!("{prefix}{}", normalized.join("/")))
    } else {
        None
    }
}

/// Canonical 8-4-4-4-12 UUID shape (hex + dashes). Hand-rolled (NO regex needed).
fn is_uuid_canonical(s: &str) -> bool {
    let groups = [8usize, 4, 4, 4, 12];
    let parts: Vec<&str> = s.split('-').collect();
    if parts.len() != groups.len() {
        return false;
    }
    parts
        .iter()
        .zip(groups.iter())
        .all(|(p, &n)| p.len() == n && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// A minimal email shape: one `@`, a dot in the domain, no spaces. Conservative (the lattice
/// has no need for RFC-5322 fidelity; this separates emails from plain strings reliably).
fn is_email(s: &str) -> bool {
    let at = s.matches('@').count();
    if at != 1 {
        return false;
    }
    let Some(at_idx) = s.find('@') else {
        return false;
    };
    let (local, domain) = (&s[..at_idx], &s[at_idx + 1..]);
    !local.is_empty()
        && domain.contains('.')
        && !domain.contains(' ')
        && !local.contains(' ')
        && !s.starts_with('@')
        && !s.ends_with('@')
}

/// An IPv4 dotted-quad: four octets 0-255. Hand-rolled.
fn is_ipv4(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return false;
    }
    parts.iter().all(|p| {
        !p.is_empty()
            && p.len() <= 3
            && p.bytes().all(|b| b.is_ascii_digit())
            && p.parse::<u32>().map(|n| n <= 255).unwrap_or(false)
    })
}
// ── Active-probe reachability (DISCOVER-03/06/07, SEC-15; P76) ─────────────────
//
// The honesty spine for reachability. `discover_active` consumes a pure `adapter.discover`
// candidate list + issues K=3 controlled discriminator probes (riding `adapter.synthesize` →
// `adapter.execute` → `Harness` — the v6 sanctioned path, NO new send-class). `reachable=true`
// requires ≥2-of-3 identical non-empty echoes of a run-scoped unguessable token (ghost-op
// prevention, FP mode #1). Non-idempotent confirmation probes are `PolicyBlocked`
// (idempotency-FP prevention, FP mode #4). The `DiscoveryBudget` is a reserved partition
// (RT-13) that NEVER draws from the shared detect budget.

use crate::evo::default_executor::TaintGen;
use crate::protocol::{DiscoveryEvidence, DiscoveryPolicy, DiscoveryProvenance};

/// The number of discriminator trials per candidate op (DISCOVER-03; the pre-registered
/// statistical bar — fixed, not tunable, so the bar is falsifiable not vacuous).
pub const K_TRIALS: usize = 3;
/// The confirmation threshold: ≥ this many of `K_TRIALS` must echo the exact token
/// (DISCOVER-03). 2-of-3 kills transient noise + spoofing/coincidence (the token is a 32-hex
/// high-entropy `TaintGen` marker — a containment match cannot be a coincidence).
pub const CONFIRM_THRESHOLD: usize = 2;

/// A **reserved discovery-budget partition** (RT-13) — the run-time counterpart of
/// [`DiscoveryPolicy::enum_budget`]. Wraps a [`crate::detect::harness::EnumBudget`] (v13.0, P76
/// gap-closure Option B) so the SAME reserved partition is shared between the discovery-loop
/// overdraw check ([`Self::is_exhausted`]) and the metered send doors
/// ([`crate::detect::harness::Harness::replay_as_metered`] /
/// [`crate::detect::harness::Harness::inject_json_read_metered`]): gate 4 of the metered door
/// spends from THIS partition, so the actual per-probe decrement happens at the REAL send path,
/// not at the orchestration layer. This is the non-starving guarantee as a *mechanism* (RT-13 /
/// locked-constraint #7): discovery probing can NEVER deduct from the shared detect budget that
/// XSS / same-object IDOR detection consume. An exhausted partition yields
/// [`DiscoveryBudgetExhausted`] ⇒ the caller marks the op `PolicyBlocked` + stops probing
/// (neutral: no further send). `max == 0` ⇒ unlimited. Built fresh per `discover_active` call
/// (no cross-sequence carry — state-pollution isolation, SEC-15).
#[derive(Debug, Clone)]
pub struct DiscoveryBudget {
    inner: crate::detect::harness::EnumBudget,
    /// What the GraphQL probes of those who share this partition have found, so that one question is
    /// asked once.
    graphql: std::sync::Arc<GraphQlVerdicts>,
}

/// The addresses whose answers are kept, for a whole crawl. The site chooses its addresses: beyond
/// this number none is probed. With the 25 answers of an address this stays under 10 MB.
const MAX_GRAPHQL_ADDRESSES: usize = 1_000;

/// How often `query { __typename }` is sent to an address that does not give a decision.
#[cfg(feature = "discover")]
const MAX_NAME_CHECKS: usize = 3;

/// What the GraphQL probes have found, by address. An address is kept as a digest of 128 bits under
/// keys of this crawl, never as the text, which the site chooses (up to about 65,000 bytes).
#[derive(Debug, Default)]
struct GraphQlVerdicts {
    keys: std::collections::hash_map::RandomState,
    addresses: parking_lot::Mutex<std::collections::HashMap<u128, std::sync::Arc<AddressVerdicts>>>,
    full_logged: std::sync::atomic::AtomicBool,
}

/// The answers of one address. A cell is filled once, also when several pages ask at the same time.
#[derive(Debug, Default)]
struct AddressVerdicts {
    /// Whether the address speaks GraphQL, and how often it was asked.
    speaks: tokio::sync::OnceCell<bool>,
    asked: std::sync::atomic::AtomicUsize,
    /// By (field, argument); the argument is empty for the field itself.
    probes: parking_lot::Mutex<std::collections::HashMap<(String, String), Verdict>>,
}

/// One answer: empty until the first who asks has it. `None`: not confirmed; `Some(true)`: confirmed
/// and a query for it was executed.
type Verdict = std::sync::Arc<tokio::sync::OnceCell<Option<bool>>>;

#[cfg(feature = "discover")]
impl GraphQlVerdicts {
    /// The answers of `endpoint`, or `None` when no further address is taken.
    fn address(&self, endpoint: &str) -> Option<std::sync::Arc<AddressVerdicts>> {
        use std::hash::BuildHasher;
        let half = |part: u8| u128::from(self.keys.hash_one((part, endpoint)));
        let key = half(0) << 64 | half(1);
        let mut addresses = self.addresses.lock();
        if addresses.len() >= MAX_GRAPHQL_ADDRESSES && !addresses.contains_key(&key) {
            if !self.full_logged.swap(true, std::sync::atomic::Ordering::Relaxed) {
                tracing::warn!(
                    limit = MAX_GRAPHQL_ADDRESSES,
                    "GraphQL discovery took the most addresses it keeps; further ones are not probed"
                );
            }
            return None;
        }
        Some(addresses.entry(key).or_default().clone())
    }
}

#[cfg(feature = "discover")]
impl AddressVerdicts {
    fn probe(&self, field: &str, argument: &str) -> Verdict {
        self.probes.lock().entry((field.to_string(), argument.to_string())).or_default().clone()
    }
}

/// The overdraw signal from [`DiscoveryBudget::try_spend_one`] (a unit error — the caller
/// treats it as "budget exhausted, stop", never a fatal error).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiscoveryBudgetExhausted;

impl DiscoveryBudget {
    /// Build a reserved partition with ceiling `max` (`0` ⇒ unlimited, never decremented).
    pub fn new(max: usize) -> Self {
        Self {
            inner: crate::detect::harness::EnumBudget::new(max),
            graphql: Default::default(),
        }
    }

    /// Remaining reserved trials (observability; NOT the detect budget).
    pub fn remaining(&self) -> usize {
        self.inner.remaining()
    }

    /// Spend one unit of THIS reserved partition. `Err` ⇔ the partition is exhausted (overdraw
    /// ⇒ the caller marks the op `PolicyBlocked` + stops probing). Delegates to
    /// [`EnumBudget::try_spend_one`].
    pub fn try_spend_one(&self) -> Result<(), DiscoveryBudgetExhausted> {
        self.inner
            .try_spend_one()
            .map_err(|_| DiscoveryBudgetExhausted)
    }

    /// Whether the reserved partition is exhausted (`max > 0 && remaining == 0`). The
    /// discovery active-probe loop uses this non-consuming check to detect overdraw BEFORE
    /// issuing the next trial; the actual spend happens inside the metered send door (gate 4).
    pub fn is_exhausted(&self) -> bool {
        self.inner.is_exhausted()
    }

    /// Borrow the underlying [`EnumBudget`] partition — passed to
    /// [`ProtocolAdapter::execute_for_discovery`] so the adapter's metered send door spends
    /// from THIS reserved partition (not the shared detect budget). The SAME partition the
    /// overdraw check reads.
    pub fn as_enum_budget(&self) -> &crate::detect::harness::EnumBudget {
        &self.inner
    }
}

/// The idempotency class of a confirmation probe (DISCOVER-07, FP mode #4). Controls whether
/// the K=3 repeated-trial discriminator may safely fire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeClass {
    /// A read-only idempotent op safe to re-issue K=3 times (GET/HEAD/OPTIONS/TRACE; GraphQL
    /// `query`). The discriminator may fire.
    Idempotent,
    /// A mutating op (POST/PUT/PATCH/DELETE; GraphQL `mutation`/`subscription`; WS egress).
    /// Re-issuing K=3 times would mutate state 3× ⇒ a one-time-state endpoint would corrupt ⇒
    /// `PolicyBlocked`, never probed (DISCOVER-07).
    Mutating,
    /// The method could not be classified ⇒ conservative ⇒ treated as `Mutating` ⇒
    /// `PolicyBlocked` (never a false `Confirmed`).
    Unknown,
}

/// Classify a recovered op's confirmation-probe safety (DISCOVER-07; RFC 7231 §4.2.2).
///
/// The gate is **read-only safe method**, NOT "HTTP-idempotent": PUT/DELETE are HTTP-idempotent
/// but MUTATING (re-issuing changes state), so the discriminator must NOT fire against them.
/// Per RFC 7231 §4.2.2 the safe methods are GET/HEAD/OPTIONS/TRACE. GraphQL: `query` is a read
/// overloaded onto POST (safe); `mutation`/`subscription` mutate. A WS frame send is write-ish
/// egress (per the ws adapter capability report) ⇒ mutating. An unrecognized method ⇒
/// `Unknown` ⇒ conservative ⇒ `PolicyBlocked`. A spec-declared-idempotent marker in `evidence`
/// (`"idempotent"`) overrides mutating ⇒ `Idempotent` (the operator's declaration).
pub fn classify_probe(op: &RecoveredOperation) -> ProbeClass {
    // Operator spec-declared idempotent (an evidence tag) overrides the method classification —
    // the operator asserts re-issuing is safe (e.g. a DELETE that is in fact a soft-toggle).
    if op.evidence.iter().any(|t| t == "idempotent") {
        return ProbeClass::Idempotent;
    }
    match op.method.to_ascii_lowercase().as_str() {
        "get" | "head" | "options" | "trace" => ProbeClass::Idempotent,
        "post" | "put" | "patch" | "delete" => ProbeClass::Mutating,
        // GraphQL: `query` is a read; `mutation`/`subscription` mutate.
        "query" => ProbeClass::Idempotent,
        "mutation" | "subscription" => ProbeClass::Mutating,
        // WS egress (the ws adapter stamps method "WS") is write-ish ⇒ mutating. A ws-publish is
        // fire-and-forget with no same-socket echo ⇒ this Mutating class ALSO structurally forbids
        // an AsyncAPI ws-publish op from ever being probe-confirmed (BLOCKER F2, ASYNCAPI-04).
        "ws" => ProbeClass::Mutating,
        // v15.0 P88 (ASYNCAPI-04): an AsyncAPI `http`/`https` channel is an echo-observable
        // request/response ⇒ eligible for the K=3 discriminator (Idempotent). The destructive-METHOD
        // gate still applies AT THE DOOR (the publish is a POST) ⇒ the send is `PolicyBlocked` without
        // `crawl --evo-submit-forms`; with it, the leg reaches ≥2-of-3 (Probed/Confirmed).
        "http" | "https" => ProbeClass::Idempotent,
        _ => ProbeClass::Unknown,
    }
}

/// The ≥2-of-3 verdict from a run-scoped discriminator token + the per-trial response bodies
/// (DISCOVER-03). Pure — a function of `(token, echoes)`, so it is deterministic given canned
/// responses and unit-testable without I/O.
///
/// - `Confirmed`: ≥`CONFIRM_THRESHOLD` (2) of the echoes are `Some(non-empty)` AND contain the
///   exact `token` (a full high-entropy `TaintGen` marker containment — no coincidence match).
/// - `Probed`: ≥1 but `< CONFIRM_THRESHOLD` echoes hit (partial evidence; NOT a confirmation).
/// - `Unconfirmed`: 0 echoes hit (ghost-op / all probes failed).
///
/// A single observation NEVER confirms: 1-of-1 < 2 ⇒ `Probed`, never `Confirmed`.
pub fn reachability_verdict(token: &str, echoes: &[Option<String>]) -> ReachabilityVerdict {
    let hits = echoes
        .iter()
        .filter(|e| match e {
            Some(body) if !body.is_empty() => body.contains(token),
            _ => false,
        })
        .count();
    if hits >= CONFIRM_THRESHOLD {
        ReachabilityVerdict::Confirmed
    } else if hits >= 1 {
        ReachabilityVerdict::Probed
    } else {
        ReachabilityVerdict::Unconfirmed
    }
}

/// The reachability verdict returned by [`reachability_verdict`] / stamped by `discover_active`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReachabilityVerdict {
    /// ≥2-of-3 echoes ⇒ `reachable=true` + `DiscoveryEvidence::Confirmed`.
    Confirmed,
    /// ≥1 but <2 echoes ⇒ `reachable=false` + `DiscoveryEvidence::Probed` (partial).
    Probed,
    /// 0 echoes ⇒ `reachable=false` + `DiscoveryEvidence::Unconfirmed` (ghost-op, retained).
    Unconfirmed,
}

/// Mint a run-scoped unguessable discriminator token for op at `op_index` (DISCOVER-03). Pure
/// function of `(seed, op_index)` via the shipped [`TaintGen`] — byte-identical across runs at
/// a fixed seed. The token is a 32-hex-tail high-entropy marker (`esmtaintdisc{idx}{hex}`)
/// carried in a `_disc` binding on the synthesized probe; the response "echoes" it iff the
/// endpoint reflects the discriminator (a stale/different-seed token cannot match ⇒ kills
/// spoofing/coincidence + cross-sequence contamination, SEC-15).
pub fn mint_discriminator_token(seed: u64, op_index: usize) -> String {
    // Mix the op_index into the seed (the splitmix64 mixing constant from TaintGen) so each op
    // in a sequence gets a distinct token at the same run seed (deterministic + unique).
    let mixed = seed.wrapping_add(
        (op_index as u64)
            .wrapping_add(1)
            .wrapping_mul(0x9E37_79B9_7F4A_7C15),
    );
    let mut tg = TaintGen::new(mixed);
    tg.next_marker("disc")
}

/// Issue ONE discriminator probe for `op` carrying `token`, riding the sanctioned
/// synthesize → `execute_for_discovery` → metered-harness path (DISCOVER-04; NO new send-class —
/// the same sanctioned doors [`realize_invoke`] rides). The `budget` is the RESERVED
/// [`DiscoveryBudget`] partition; [`ProtocolAdapter::execute_for_discovery`] routes the send
/// through the metered door ([`Harness::replay_as_metered`] / [`Harness::inject_json_read_metered`])
/// so gate 4 spends from THIS partition, NEVER the shared detect budget (RT-13 / locked-constraint
/// #7). Returns the first observation (the discriminator response body) or `None` if `synthesize`
/// declined or the metered send returned nothing (a gate-denied / budget-exhausted / failed send
/// ⇒ honest `None` ⇒ the trial counts as a miss, never a false confirm).
pub async fn probe_with_token(
    op: &RecoveredOperation,
    token: &str,
    adapter: &dyn ProtocolAdapter,
    harness: &Harness,
    budget: &DiscoveryBudget,
) -> Option<ProtocolObservation> {
    let bindings = vec![("_disc".to_string(), token.to_string())];
    let msg: ExecutableMessage = adapter.synthesize(op, &bindings)?;
    let observations = adapter
        .execute_for_discovery(&msg, harness, budget.as_enum_budget())
        .await;
    observations.into_iter().next()
}

/// **DISCOVER-03 active-probe orchestration.** Consumes a pure `adapter.discover` candidate
/// list, then for each candidate:
/// 1. `policy.allow_active_probe == false` ⇒ leave `reachable=false`, `Unconfirmed` (passive-
///    only — DISCOVER-06 "Unavailable when no source" does not apply; the op WAS recovered,
///    just not probe-confirmed).
/// 2. [`classify_probe`] `!= Idempotent` ⇒ `PolicyBlocked`, `reachable=false` (DISCOVER-07 —
///    the destructive-gate for the repeated-trial discriminator; never probed, never a false
///    `Confirmed`).
/// 3. Idempotent + allow_active_probe ⇒ mint a run-scoped token; run K=3 trials via
///    [`probe_with_token`], which routes through the metered send door
///    ([`ProtocolAdapter::execute_for_discovery`]). Gate 4 of the metered door spends one
///    [`DiscoveryBudget`] unit per trial from the RESERVED partition (NEVER the shared detect
///    budget — RT-13 / locked-constraint #7). Overdraw (partition exhausted before K=3 complete)
///    ⇒ `PolicyBlocked` + stop. Apply [`reachability_verdict`]: `Confirmed` ⇒ `reachable=true` +
///    `Provenance::Probed`; `Probed`/`Unconfirmed` ⇒ `reachable=false`.
///
/// All ops are RETAINED (ghost-ops stay `Unconfirmed`, never dropped — §9.3 absence-is-a-
/// status). The discriminator token is TRANSIENT (minted, sent, checked, discarded — never
/// stored on the op, so no token leaks into findings; SEC-15 hygiene).
///
/// Does NOT touch `Engine::run` (the loop closure is P77). Independently verifiable.
pub async fn discover_active(
    adapter: &dyn ProtocolAdapter,
    surface: &crate::report::AttackSurface,
    policy: &DiscoveryPolicy,
    budget: &DiscoveryBudget,
    harness: &Harness,
    seed: u64,
) -> Vec<RecoveredOperation> {
    let candidates = adapter.discover(surface, policy);
    let mut out: Vec<RecoveredOperation> = Vec::with_capacity(candidates.len());
    for (i, mut op) in candidates.into_iter().enumerate() {
        // (P75 normalize already set evidence_status = Inferred for inferred-schema ops; the
        // active-probe path below overwrites it with the probe verdict. Non-normalized ops
        // carry their default/recovered status.)
        if !policy.allow_active_probe {
            // Passive-only: cannot confirm. Leave reachable=false; an inferred-schema op keeps
            // `Inferred`, a recovered-only op is `Unconfirmed`. Never PolicyBlocked (the
            // operator did not opt into active-probe — this is the read-only default).
            if op.evidence_status == DiscoveryEvidence::Inferred {
                // keep Inferred
            } else {
                op.evidence_status = DiscoveryEvidence::Unconfirmed;
            }
            out.push(op);
            continue;
        }
        match classify_probe(&op) {
            ProbeClass::Mutating | ProbeClass::Unknown => {
                op.reachable = false;
                op.evidence_status = DiscoveryEvidence::PolicyBlocked;
                out.push(op);
            }
            ProbeClass::Idempotent => {
                let token = mint_discriminator_token(seed, i);
                let mut echoes: Vec<Option<String>> = Vec::with_capacity(K_TRIALS);
                let mut budget_exhausted = false;
                for _ in 0..K_TRIALS {
                    // Overdraw pre-check (non-consuming): the actual spend happens inside the
                    // metered send door (gate 4 of replay_as_metered / inject_json_read_metered),
                    // NOT here — so the per-trial decrement is exactly 1, never double-charged.
                    if budget.is_exhausted() {
                        budget_exhausted = true;
                        break;
                    }
                    let obs = probe_with_token(&op, &token, adapter, harness, budget).await;
                    echoes.push(obs.map(|o| o.body));
                }
                if budget_exhausted {
                    op.reachable = false;
                    op.evidence_status = DiscoveryEvidence::PolicyBlocked;
                } else {
                    match reachability_verdict(&token, &echoes) {
                        ReachabilityVerdict::Confirmed => {
                            op.reachable = true;
                            op.evidence_status = DiscoveryEvidence::Confirmed;
                            op.provenance = DiscoveryProvenance::Probed;
                        }
                        ReachabilityVerdict::Probed => {
                            op.reachable = false;
                            op.evidence_status = DiscoveryEvidence::Probed;
                        }
                        ReachabilityVerdict::Unconfirmed => {
                            op.reachable = false;
                            op.evidence_status = DiscoveryEvidence::Unconfirmed;
                        }
                    }
                }
                out.push(op);
            }
        }
    }
    out
}

// ── Coordinator dispatch helpers (DISCOVER-10 dispatch half, P85) ──────────────
//
// Pure functions the crawl coordinator (`crawl.rs run_esm` / `apply_esm_batch`) calls to (b) seed
// producer Invoke genes from recovered ops and (d) fold discovered ops into the frontier + the v2
// detect-engine surface. NO I/O here (send-monopoly): the realization sends stay in the executor's
// metered path (`realize_invoke_metered`). Homed in `src/evo` so the recursive send-monopoly scan
// covers this dispatch logic path-aware.

/// Whether a method is a read-only safe HTTP method (RFC 7231 §4.2.2: GET/HEAD/OPTIONS/TRACE).
/// Mirrors the safe-method gate of [`classify_probe`]; the fold-back marks any other method
/// `mutating` (never auto-fired without `crawl --evo-submit-forms`).
fn is_read_method(method: &str) -> bool {
    matches!(
        method.to_ascii_uppercase().as_str(),
        "GET" | "HEAD" | "OPTIONS" | "TRACE"
    )
}

/// DISCOVER-10 (b): convert recovered ops into PRODUCER `Action::Invoke` genes for the gene pool.
///
/// Each op becomes a schema-blind `op:<adapter>:<op-id>` Invoke gene (empty `{}` bindings — the
/// executor's `realize_invoke_metered` synthesizes the read message; the calibration canary is the
/// executor's concern). This is the red-team M3 fix: `dependency_ordered_op` inserts a consumer
/// Invoke ONLY when a producer op gene is already present, so the coordinator MUST seed producers
/// for the op-pass to fire in a real scan. Deduped by `element_ref` (order-preserving).
pub fn seed_op_genes(ops: &[RecoveredOperation]) -> Vec<Gene> {
    let mut genes: Vec<Gene> = Vec::new();
    let mut seen: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for op in ops {
        if op.adapter.is_empty() || op.id.is_empty() {
            continue;
        }
        let element_ref = format!("op:{}:{}", op.adapter, op.id);
        if !seen.insert(element_ref.clone()) {
            continue;
        }
        genes.push(Gene::new(
            ElementRef::new(element_ref),
            Action::Invoke,
            Some("{}".to_string()),
        ));
    }
    genes
}

// ── v19.0 UNDOC-01: opt-in undocumented-op gene-source + quarantine spine (P107) ──────
//
// Guessed candidates MINT here but are behaviourally INERT: the executor's `realize_invokes`
// quarantine guard ([`gene_is_guessed`]) skips ALL tally-contribution for them, and their NON-canary
// bindings make `canary_echo` structurally unable to fire (✎RT-B1). ALL confirm-crediting is deferred
// to the P108/P109 calibrated oracles. Method-widening is NOT minted here (P108, ✎RT-m2).

/// ✎RT-M3 carrier: the reserved evidence-string marking a GA-minted (guessed) op on the free-form
/// [`crate::surface::RestOperation::provenance`] bag + the companion of
/// [`crate::protocol::DiscoveryProvenance::Guessed`]. Output + dedup key on THIS string (the
/// confirmed-and-folded fold-back lands in P110). Lowercase, matching the evidence-bag convention.
#[cfg(feature = "discover")]
pub const GUESSED_EVIDENCE_TAG: &str = "guessed";

/// The reserved `Action::Invoke`-gene binding KEY marking a P107 guessed (quarantined) candidate.
/// Detected by [`gene_is_guessed`]; STRIPPED before `synthesize` (never sent). Its VALUE is a
/// non-canary constant so a guessed probe cannot false-confirm via `canary_echo`.
#[cfg(feature = "discover")]
pub const GUESSED_BINDING_KEY: &str = "__esm_undoc_guessed";

/// Default undocumented-candidate cap `C` of one call (one page) (✎RT-m1). `--undoc-probe-budget` overrides.
/// Worst-case `C × ~8` metered sends/candidate (P108 oracle controls) must stay ≤ the reserved
/// [`DiscoveryBudget`] ceiling (= evo egress `max_requests`); in P107 each guessed candidate is ~1
/// metered send. NOT a per-root sub-reserve (✎I-M3): the reserve stays the single shared Arc.
#[cfg(feature = "discover")]
pub const DEFAULT_UNDOC_CANDIDATE_CAP: usize = 64;

/// The argument that a guessed GraphQL field is probed with (UNDOC-04b).
#[cfg(feature = "discover")]
pub const UNDOC_GRAPHQL_ARG: &str = "filter";

/// NAMED gated REST path-segment corpus (✎RT-M4 — a `fn` that emits an `nm` symbol the cfg-coverage
/// gate can check, NOT a bare `const &[&str]` which is inlined/unsymbolized ⇒ invisible ⇒ vacuous).
/// Fixed order ⇒ deterministic minting. A small seeded sample, never an exhaustive cartesian product.
#[cfg(feature = "discover")]
pub fn undoc_rest_wordlist() -> &'static [&'static str] {
    &[
        "admin", "debug", "internal", "config", "status", "health", "metrics", "backup",
        "private", "console", "actuator", "info", "trace", "env", "users", "accounts",
    ]
}

/// NAMED gated GraphQL field-name corpus (✎RT-M4 — see [`undoc_rest_wordlist`]). Fixed order ⇒
/// deterministic minting.
#[cfg(feature = "discover")]
pub fn undoc_graphql_wordlist() -> &'static [&'static str] {
    &[
        "users", "user", "admin", "adminUsers", "secrets", "secret",
        "internalConfig", "auditLog", "allUsers", "me", "viewer", "settings",
    ]
}

/// Whether an `Action::Invoke` gene is a P107 guessed (quarantined) candidate — detected by the
/// reserved [`GUESSED_BINDING_KEY`] among its bindings. The load-bearing quarantine key: the
/// executor ([`crate::evo::DefaultExecutor`]'s `realize_invokes`) skips ALL confirm/reward-path
/// tally-contribution for a guessed gene (no `calibrated_ops`, no `recovered_ops_detail`, no
/// op-reveal — ✎RT-B1). Pure.
#[cfg(feature = "discover")]
pub fn gene_is_guessed(gene: &Gene) -> bool {
    parse_bindings(gene)
        .iter()
        .any(|(k, _)| k == GUESSED_BINDING_KEY)
}

/// UNDOC-01: mint OPT-IN, QUARANTINED undocumented-op candidate genes (✎RT-B1). Produces REST
/// path-mutation / hidden-param + GraphQL query-field / guessed-argument candidates as
/// `Action::Invoke` genes. **Method-widening is NOT minted here** (P108, co-located with its 405/
/// `Allow` witness — ✎RT-m2). Each guessed candidate carries the [`GUESSED_BINDING_KEY`] marker +
/// NON-canary bindings (`"1"`/`"undoc"` carry no `esm<digit>` token) so the legacy `canary_echo`
/// single-shot path structurally cannot false-confirm it. Capped at `cap` candidates (probe-volume
/// bound, ✎RT-m1); `cap == 0` ⇒ [`DEFAULT_UNDOC_CANDIDATE_CAP`]. Deterministic: fixed-order corpus,
/// order-preserving dedup by `element_ref` (mirrors [`seed_op_genes`]). PURE (no I/O) — every send
/// happens later in the executor's metered path, where the quarantine guard fires.
#[cfg(feature = "discover")]
pub fn seed_undoc_op_genes(known_ops: &[RecoveredOperation], cap: usize) -> Vec<Gene> {
    let cap = if cap == 0 { DEFAULT_UNDOC_CANDIDATE_CAP } else { cap };
    let mut genes: Vec<Gene> = Vec::new();
    let mut seen: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    // Marker-only bindings (path / query-field candidates): "1" carries NO `esm<digit>` token ⇒
    // non-canary ⇒ `canary_echo` cannot fire (✎RT-B1). The GraphQL leg builds its own per-endpoint
    // marker below (it must carry the endpoint + a guessed argument binding — P109).
    let marker_only = format!("{{\"{GUESSED_BINDING_KEY}\":\"1\"}}");

    // ── REST legs (openapi): path-mutation + hidden-param off each observed openapi endpoint ──
    for op in known_ops {
        if op.adapter != "openapi" || op.endpoint.is_empty() {
            continue;
        }
        let base = op.endpoint.trim_end_matches('/');
        // path-mutation: an undocumented path SEGMENT appended to the observed base.
        for w in undoc_rest_wordlist() {
            if genes.len() >= cap {
                return genes;
            }
            let element_ref = format!("op:openapi:GET {base}/{w}");
            if seen.insert(element_ref.clone()) {
                genes.push(Gene::new(
                    ElementRef::new(element_ref),
                    Action::Invoke,
                    Some(marker_only.clone()),
                ));
            }
        }
        // hidden-param: an undocumented query PARAM on the observed endpoint.
        for w in undoc_rest_wordlist() {
            if genes.len() >= cap {
                return genes;
            }
            let element_ref = format!("op:openapi:GET {base}?{w}=undoc");
            if seen.insert(element_ref.clone()) {
                genes.push(Gene::new(
                    ElementRef::new(element_ref),
                    Action::Invoke,
                    Some(marker_only.clone()),
                ));
            }
        }
    }

    // ── Method-widening leg (✎RT-m2, P108): one GET probe per KNOWN openapi endpoint, tagged with
    // GUESSED_METHOD_KEY so the P108 oracle applies the 405-vs-404-miss differential (the path exists
    // but rejects GET ⇒ an undocumented non-GET method serves it). Read-safe (only GET leaves). ──
    let marker_method =
        format!("{{\"{GUESSED_BINDING_KEY}\":\"1\",\"{GUESSED_METHOD_KEY}\":\"1\"}}");
    for op in known_ops {
        if op.adapter != "openapi" || op.endpoint.is_empty() {
            continue;
        }
        if genes.len() >= cap {
            return genes;
        }
        let element_ref = format!("op:openapi:GET {}", op.endpoint.trim_end_matches('/'));
        if seen.insert(element_ref.clone()) {
            genes.push(Gene::new(
                ElementRef::new(element_ref),
                Action::Invoke,
                Some(marker_method.clone()),
            ));
        }
    }

    // ── GraphQL leg (P109): query-field candidates PER KNOWN graphql endpoint. The GraphQL op-id
    // (`query <field>`) has no URL, so the endpoint rides a reserved STRIPPED binding
    // (GUESSED_ENDPOINT_KEY) sourced from a known graphql op; a guessed `GRAPHQL_ARG_PREFIX`+`filter`
    // the UNDOC-04b argument dimension. No graphql surface ⇒ no graphql candidates (D109-ENDPOINT).
    // Values are non-canary ("1"/endpoint/"undoc" carry no `esm<digit>` token).
    for op in known_ops {
        if op.adapter != "graphql" || op.endpoint.is_empty() {
            continue;
        }
        let ep = serde_json::to_string(&op.endpoint).unwrap_or_else(|_| "\"\"".to_string());
        let marker_gql = format!(
            "{{\"{GUESSED_BINDING_KEY}\":\"1\",\"{GUESSED_ENDPOINT_KEY}\":{ep},\"{GRAPHQL_ARG_PREFIX}{UNDOC_GRAPHQL_ARG}\":\"undoc\"}}"
        );
        for w in undoc_graphql_wordlist() {
            if genes.len() >= cap {
                return genes;
            }
            let element_ref = format!("op:graphql:query {w}");
            if seen.insert(element_ref.clone()) {
                genes.push(Gene::new(
                    ElementRef::new(element_ref),
                    Action::Invoke,
                    Some(marker_gql.clone()),
                ));
            }
        }
    }
    genes
}

// ── v19.0 UNDOC-03: REST Confirmed-witness oracle (calibrated differential, P108) ──────
//
// The load-bearing anti-ghost-op discipline (✎I-M1: NEW runtime code, not the single-shot
// canary_echo, not confirm_reachable's status!=404). For a guessed openapi candidate the executor
// routes here; the oracle fingerprints K>=3 known-absent control paths FIRST, then probes the
// candidate K=3 times — all read-safe GETs on the RESERVED DiscoveryBudget via the SAME metered door
// execute_for_discovery rides (Harness::replay_as_metered) — and confirms ONLY on a false-positive-
// guarded differential. On Confirmed the P107 quarantine LIFTS (the executor credits calibrated_ops +
// folds a Guessed-tagged op). status!=404 alone / reflection alone NEVER confirms an OP.

/// The reserved `Action::Invoke`-gene binding KEY marking a P108 method-widening candidate (a GET
/// probe whose witness is the 405-vs-404-miss differential — the path exists but rejects GET ⇒ an
/// undocumented non-GET method). STRIPPED before any send; detected by [`undoc_oracle_confirm`].
pub const GUESSED_METHOD_KEY: &str = "__esm_undoc_method";

/// The number of known-absent control paths fingerprinted to build the benign miss-baseline before a
/// candidate can be Confirmed (>=3; the ffuf/feroxbuster auto-calibration bar — v19-oracle §4).
pub const UNDOC_CALIBRATION_K: usize = 3;

/// A cheap STRUCTURAL response fingerprint for the calibrated differential (owned `String` only — NO
/// `serde_json::Value` on the struct, RT:B1). Structural (status + word/line count + top-level
/// JSON-key set) — NOT raw byte length, which a dynamic soft-404 echoing the requested path varies
/// per-candidate (ffuf issue #387).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseFingerprint {
    pub status: u16,
    pub words: usize,
    pub lines: usize,
    pub json_keys: Vec<String>,
}

/// Build a [`ResponseFingerprint`] from an observed `(status, body)`. Pure + deterministic.
pub fn response_fingerprint(status: u16, body: &str) -> ResponseFingerprint {
    let json_keys = match serde_json::from_str::<serde_json::Value>(body) {
        Ok(serde_json::Value::Object(m)) => {
            let mut ks: Vec<String> = m.keys().cloned().collect();
            ks.sort();
            ks
        }
        _ => Vec::new(),
    };
    ResponseFingerprint {
        status,
        words: body.split_whitespace().count(),
        lines: body.lines().count(),
        json_keys,
    }
}

/// The benign miss-baseline learned from the K calibration controls: the status SET + the word/line
/// variance ENVELOPE + the distinct top-level JSON-key sets seen. A candidate must EXCEED this to be
/// Confirmed (v19-oracle §4 — calibrate variance, not a single sample).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MissProfile {
    pub statuses: Vec<u16>,
    pub min_words: usize,
    pub max_words: usize,
    pub min_lines: usize,
    pub max_lines: usize,
    pub key_sets: Vec<Vec<String>>,
}

/// Fold the K calibration control fingerprints into a [`MissProfile`]. Pure.
pub fn miss_profile(controls: &[ResponseFingerprint]) -> MissProfile {
    let mut p = MissProfile {
        min_words: usize::MAX,
        max_words: 0,
        min_lines: usize::MAX,
        max_lines: 0,
        ..Default::default()
    };
    for fp in controls {
        if !p.statuses.contains(&fp.status) {
            p.statuses.push(fp.status);
        }
        p.min_words = p.min_words.min(fp.words);
        p.max_words = p.max_words.max(fp.words);
        p.min_lines = p.min_lines.min(fp.lines);
        p.max_lines = p.max_lines.max(fp.lines);
        if !p.key_sets.contains(&fp.json_keys) {
            p.key_sets.push(fp.json_keys.clone());
        }
    }
    if controls.is_empty() {
        p.min_words = 0;
        p.min_lines = 0;
    }
    p
}

/// Whether a candidate fingerprint MATERIALLY differs from the calibrated miss-baseline: a status
/// outside the miss set, OR a word/line count outside the miss variance envelope, OR a distinct
/// top-level JSON-key set. Pure.
fn fp_differs(fp: &ResponseFingerprint, miss: &MissProfile) -> bool {
    !miss.statuses.contains(&fp.status)
        || fp.words < miss.min_words
        || fp.words > miss.max_words
        || fp.lines < miss.min_lines
        || fp.lines > miss.max_lines
        || !miss.key_sets.contains(&fp.json_keys)
}

/// OP calibrated-differential witness (R1/R2, v19-oracle §2): Confirmed iff >=`CONFIRM_THRESHOLD`(2)
/// of the candidate trials DIFFER from the miss-baseline AND those differing trials share the SAME
/// status (stable across K=3). A reflection / status!=404 alone NEVER confirms an OP. Pure.
pub fn op_differential_confirmed(trials: &[ResponseFingerprint], miss: &MissProfile) -> bool {
    let differing: Vec<u16> = trials
        .iter()
        .filter(|fp| fp_differs(fp, miss))
        .map(|fp| fp.status)
        .collect();
    differing
        .iter()
        .any(|s| differing.iter().filter(|x| *x == s).count() >= CONFIRM_THRESHOLD)
}

/// PARAM reflection witness (R3, v19-oracle §2): Confirmed iff the candidate key reflects the FULL
/// high-entropy token >=2-of-3 (`reachability_verdict`) AND the paired random-non-param-key control
/// does NOT (blanket-echo ⇒ both reflect ⇒ NOT a real param). Pure.
pub fn param_reflection_confirmed(
    token: &str,
    param_echoes: &[Option<String>],
    control_echoes: &[Option<String>],
) -> bool {
    reachability_verdict(token, param_echoes) == ReachabilityVerdict::Confirmed
        && reachability_verdict(token, control_echoes) != ReachabilityVerdict::Confirmed
}

/// METHOD-widening witness (✎RT-m2 / D108-METHOD): Confirmed iff >=`CONFIRM_THRESHOLD`(2) candidate
/// GET trials return 405 (method-not-allowed) AND 405 is NOT in the calibrated miss set — the path
/// exists but rejects GET ⇒ an undocumented non-GET method serves it. The Allow-header enumeration is
/// out-of-ceiling (the shipped observation surface carries no headers). Pure.
pub fn method_widening_confirmed(trials: &[ResponseFingerprint], miss: &MissProfile) -> bool {
    trials.iter().filter(|fp| fp.status == 405).count() >= CONFIRM_THRESHOLD
        && !miss.statuses.contains(&405)
}

/// Deterministic per-candidate seed (FNV-1a over the op-ref) so the calibration/reflection minters are
/// a pure function of the candidate — net-free reproducible.
fn undoc_seed(op_ref: &str) -> u64 {
    let mut acc: u64 = 0xcbf2_9ce4_8422_2325;
    for b in op_ref.bytes() {
        acc ^= b as u64;
        acc = acc.wrapping_mul(0x0000_0100_0000_01b3);
    }
    acc
}

/// Mint a high-entropy KNOWN-ABSENT calibration path segment for `op_ref`'s control `idx` (a
/// `TaintGen` marker ⇒ unguessable ⇒ a benign 404 miss on a real target). Deterministic + net-free.
pub fn undoc_control_segment(op_ref: &str, idx: usize) -> String {
    let mixed = undoc_seed(op_ref).wrapping_add(
        (idx as u64)
            .wrapping_add(1)
            .wrapping_mul(0x9E37_79B9_7F4A_7C15),
    );
    let mut tg = TaintGen::new(mixed);
    tg.next_marker("undoc")
}

/// Mint the FULL high-entropy reflection token for `op_ref`'s parameter witness (a `TaintGen` marker,
/// matched full-token by [`reachability_verdict`]). Deterministic + net-free.
pub fn undoc_reflection_token(op_ref: &str) -> String {
    let mut tg = TaintGen::new(undoc_seed(op_ref) ^ 0xD1B5_4A32_D192_ED03);
    tg.next_marker("undocref")
}

/// Split `"METHOD url"` into `(method, url)`; defaults to `("GET", whole)` when no method prefix
/// (mirrors `openapi::split_method_path` — the discovery op-id shape).
fn undoc_split_method_url(op_id: &str) -> (&str, &str) {
    match op_id.find(' ') {
        Some(i) if op_id[..i].chars().all(|c| c.is_ascii_uppercase()) && i <= 8 => {
            (&op_id[..i], &op_id[i + 1..])
        }
        _ => ("GET", op_id),
    }
}

/// Issue ONE read-safe GET probe through the SAME sanctioned metered door `execute_for_discovery`
/// rides ([`Harness::replay_as_metered`], gate 4 = the RESERVED [`DiscoveryBudget`] partition, NEVER
/// the shared detect budget). Returns `(status, body)` or `None` on any gate-denial / failed send (a
/// miss — never a fabricated observation). NO adapter, NO `_disc`, NO new door/send-class.
async fn undoc_probe(harness: &Harness, budget: &DiscoveryBudget, url: &str) -> Option<(u16, String)> {
    let candidate = Candidate {
        method: "GET".to_string(),
        url: url.to_string(),
        locus: Locus::PathSegment(0),
        endpoint_template: url.to_string(),
    };
    match harness
        .replay_as_metered(harness.owner(), &candidate, budget.as_enum_budget())
        .await
    {
        Ok(r) => Some((r.status, r.body)),
        Err(_) => None,
    }
}

/// Extract the first query key from a `url` containing `?k=v[&..]` (`None` if no query / empty key).
fn first_query_key(url: &str) -> Option<&str> {
    let q = url.split_once('?')?.1;
    let pair = q.split('&').next()?;
    let k = pair.split('=').next()?;
    if k.is_empty() { None } else { Some(k) }
}

/// UNDOC-03: the REST Confirmed-witness oracle. For a guessed OPENAPI candidate gene, run the
/// calibrated differential (op / param / method) over K read-safe GET probes on the reserved
/// `budget`. Returns `Some(RecoveredOperation)` (tagged [`DiscoveryProvenance::Guessed`] +
/// [`GUESSED_EVIDENCE_TAG`], `reachable=true`, `evidence_status=Confirmed`) iff the FP-guarded witness
/// fires — the executor then LIFTS the P107 quarantine (credit `calibrated_ops` + fold as surface).
/// Returns `None` (⇒ the P107 zero-credit path) otherwise, and for any non-openapi gene (GraphQL is
/// P109). `miss_cache` shares one calibration per base directory across candidates (budget economy).
pub async fn undoc_oracle_confirm(
    gene: &Gene,
    adapter_id: &str,
    harness: &Harness,
    budget: &DiscoveryBudget,
    miss_cache: &mut std::collections::HashMap<String, MissProfile>,
) -> Option<RecoveredOperation> {
    if adapter_id != "openapi" {
        return None; // GraphQL guessed genes stay quarantined — P109.
    }
    let (_adapter_id, op_id) = parse_op_ref(&gene.element_ref)?;
    let (method, url) = undoc_split_method_url(op_id);
    if !method.eq_ignore_ascii_case("GET") {
        return None; // read-safe: the oracle only ever probes GET.
    }
    let is_method = parse_bindings(gene)
        .iter()
        .any(|(k, _)| k == GUESSED_METHOD_KEY);
    let is_param = !is_method && url.contains('?');

    // ── PARAM witness: reflection + non-param control (no miss-baseline needed) ──
    if is_param {
        let path = url.split_once('?').map(|(p, _)| p).unwrap_or(url);
        let key = first_query_key(url)?;
        let token = undoc_reflection_token(op_id);
        let mut param_echoes: Vec<Option<String>> = Vec::new();
        let mut control_echoes: Vec<Option<String>> = Vec::new();
        for t in 0..K_TRIALS {
            let purl = format!("{path}?{key}={token}");
            param_echoes.push(undoc_probe(harness, budget, &purl).await.map(|(_, b)| b));
            let ck = undoc_control_segment(op_id, 100 + t);
            let curl = format!("{path}?{ck}={token}");
            control_echoes.push(undoc_probe(harness, budget, &curl).await.map(|(_, b)| b));
        }
        if param_reflection_confirmed(&token, &param_echoes, &control_echoes) {
            return Some(undoc_confirmed_op(op_id, "GET", path, "undoc-param"));
        }
        return None;
    }

    // ── OP / METHOD witness: calibrated differential vs K>=3 known-absent controls ──
    let dir = url.rsplit_once('/').map(|(d, _)| d).unwrap_or(url).to_string();
    let miss = if let Some(m) = miss_cache.get(&dir) {
        m.clone()
    } else {
        let mut controls: Vec<ResponseFingerprint> = Vec::new();
        for i in 0..UNDOC_CALIBRATION_K {
            let curl = format!("{dir}/{}", undoc_control_segment(&dir, i));
            match undoc_probe(harness, budget, &curl).await {
                Some((s, b)) => controls.push(response_fingerprint(s, &b)),
                None => controls.push(ResponseFingerprint {
                    status: 0,
                    words: 0,
                    lines: 0,
                    json_keys: Vec::new(),
                }),
            }
        }
        let m = miss_profile(&controls);
        miss_cache.insert(dir.clone(), m.clone());
        m
    };
    let mut trials: Vec<ResponseFingerprint> = Vec::new();
    for _ in 0..K_TRIALS {
        if let Some((s, b)) = undoc_probe(harness, budget, url).await {
            trials.push(response_fingerprint(s, &b));
        }
    }
    if is_method {
        if method_widening_confirmed(&trials, &miss) {
            return Some(undoc_confirmed_op(op_id, "GET", url, "undoc-method"));
        }
        return None;
    }
    if op_differential_confirmed(&trials, &miss) {
        return Some(undoc_confirmed_op(op_id, "GET", url, "undoc-op"));
    }
    None
}

/// Build the Confirmed `Guessed`-tagged [`RecoveredOperation`] the executor folds into
/// `recovered_ops_detail` on a lifted quarantine (UNDOC-05 carrier: the `GUESSED_EVIDENCE_TAG`
/// evidence-string + `DiscoveryProvenance::Guessed` companion — NOT a spec/observed op).
fn undoc_confirmed_op(op_id: &str, method: &str, endpoint: &str, kind_tag: &str) -> RecoveredOperation {
    RecoveredOperation {
        adapter: "openapi".to_string(),
        id: op_id.to_string(),
        method: method.to_string(),
        endpoint: endpoint.to_string(),
        evidence: vec![GUESSED_EVIDENCE_TAG.to_string(), kind_tag.to_string()],
        reachable: true,
        provenance: DiscoveryProvenance::Guessed,
        inferred_schema: None,
        evidence_status: DiscoveryEvidence::Confirmed,
    }
}

// ── v19.0 UNDOC-04a/04b: GraphQL field-existence oracle + argument binding (P109) ──────
//
// UNDOC-04a (the real ceiling lift): a guessed GraphQL query FIELD reaches Confirmed via a type-error
// DIFFERENTIAL — the guessed field yields NO field-not-found error (D107-U1 suggestion-INDEPENDENT set)
// WHILE a high-entropy bogus control field DOES. An engine masking BOTH suggestions AND the
// distinguishable error stays honestly Degraded (the differential collapses), NEVER a false Confirmed and
// NEVER absent. UNDOC-04b (contingent): the arg-rendering built into graphql_synthesize (✎I-B1) embeds a
// discriminator token as an argument VALUE; arg-reflection Confirms (adds an evidence tag) or lands
// Degraded when thin — a DISTINCT capability, never conflated with field-existence. Mutation/subscription
// discovery is PolicyBlocked BY CONSTRUCTION (only `query` genes are minted; the oracle returns None for
// any non-`query` op-id). All sends ride the GraphQL adapter's read-classified metered door on the
// reserved DiscoveryBudget.

/// The reserved `graphql_synthesize` binding-KEY prefix marking a UNDOC-04b field ARGUMENT (rendered as
/// `<name>: "<value>"`). A binding WITHOUT this prefix stays a selection-set subfield (v15 byte-identical).
/// The key is `<GRAPHQL_ARG_PREFIX><arg-name>` (e.g. `__esmarg__filter`) in the gene's JSON binding
/// object.
#[cfg(feature = "discover")]
pub const GRAPHQL_ARG_PREFIX: &str = "__esmarg__";

/// The reserved `Action::Invoke`-gene binding KEY carrying a guessed GraphQL candidate's ENDPOINT (the
/// GraphQL op-id `query <field>` has no URL, unlike the openapi op-id). STRIPPED before any synthesize /
/// send (D109-ENDPOINT); read by [`undoc_graphql_oracle_confirm`] to POST the oracle's queries.
#[cfg(feature = "discover")]
pub const GUESSED_ENDPOINT_KEY: &str = "__esm_undoc_endpoint";

/// The P107-locked D107-U1 GraphQL field-not-found matcher — suggestion-INDEPENDENT, source-verified
/// across graphql-js / Apollo / async-graphql / graphql-ruby. Matches the validation ERROR TEXT, NEVER a
/// `Did you mean` suggestion (which every engine can disable).
#[cfg(feature = "discover")]
static FIELD_NOT_FOUND_RE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
    regex::Regex::new(r"(?i)(cannot query field|unknown field|doesn'?t exist on type)").unwrap()
});

/// UNDOC-04a: whether `body` carries a `Cannot query field`-class GraphQL validation error (the
/// D107-U1 set). Applied to the raw response body (which contains `errors[].message` for a validation
/// failure). Pure. This is the FIELD-EXISTENCE oracle's differential predicate — NOT
/// `parse_field_suggestions` (a Firm candidate SOURCE, a Tentative witness only).
#[cfg(feature = "discover")]
pub fn field_not_found_error(body: &str) -> bool {
    FIELD_NOT_FOUND_RE.is_match(body)
}

/// The GraphQL field-existence verdict (UNDOC-04a) — a LOCAL verdict enum (like [`ReachabilityVerdict`]),
/// NOT a `CapabilityStatus`/`DiscoveryEvidence` lattice variant (zero new lattice variant).
#[cfg(feature = "discover")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GraphQlFieldVerdict {
    /// The guessed field yields NO field-not-found error WHILE the bogus control DOES ⇒ present.
    Confirmed,
    /// The guessed field yields a field-not-found error (absent), or no observation was made.
    Unconfirmed,
    /// The engine masks BOTH suggestions AND the distinguishable error (the bogus control ALSO yields no
    /// field-not-found error) ⇒ the present-vs-absent differential collapses ⇒ honest Degraded (NOT
    /// absent, NOT a false Confirmed — the D107-U1 honesty ceiling).
    Degraded,
}

/// UNDOC-04a pure verdict: the suggestion-INDEPENDENT type-error differential over the guessed field's
/// response `guessed` and the high-entropy bogus control field's response `control`. Pure + net-free
/// unit-testable (a function of the two bodies). See [`GraphQlFieldVerdict`].
#[cfg(feature = "discover")]
pub fn graphql_field_verdict(guessed: Option<&str>, control: Option<&str>) -> GraphQlFieldVerdict {
    let Some(gb) = guessed else {
        return GraphQlFieldVerdict::Unconfirmed; // no observation ⇒ no positive evidence
    };
    if field_not_found_error(gb) {
        return GraphQlFieldVerdict::Unconfirmed; // the guessed field is ABSENT
    }
    match control {
        Some(cb) if field_not_found_error(cb) => GraphQlFieldVerdict::Confirmed, // differential fires
        _ => GraphQlFieldVerdict::Degraded, // engine masks the distinguishable error ⇒ cannot tell
    }
}

/// Issue ONE read-classified GraphQL query POST through the adapter's sanctioned metered door
/// ([`ProtocolAdapter::execute_for_discovery`] ⇒ [`Harness::inject_json_read_metered`], gate 4 = the
/// RESERVED [`DiscoveryBudget`] partition, NEVER the shared detect budget). `None` on a gate-denied or
/// failed send. NO new door / send-class. `doc` is a full GraphQL query document.
#[cfg(feature = "discover")]
async fn undoc_graphql_send(
    adapter: &dyn ProtocolAdapter,
    harness: &Harness,
    budget: &DiscoveryBudget,
    endpoint: &str,
    doc: &str,
) -> Option<crate::protocol::ProtocolObservation> {
    let body = serde_json::to_string(&serde_json::json!({ "query": doc })).ok()?;
    let msg = ExecutableMessage {
        adapter: "graphql".to_string(),
        endpoint: endpoint.to_string(),
        method: "query".to_string(),
        body: Some(body),
    };
    adapter
        .execute_for_discovery(&msg, harness, budget.as_enum_budget())
        .await
        .into_iter()
        .next()
}

/// [`undoc_graphql_send`], with the response body only when it is a GraphQL answer (see
/// [`is_graphql_answer`]).
#[cfg(feature = "discover")]
async fn undoc_graphql_probe(
    adapter: &dyn ProtocolAdapter,
    harness: &Harness,
    budget: &DiscoveryBudget,
    endpoint: &str,
    doc: &str,
) -> Option<String> {
    undoc_graphql_send(adapter, harness, budget, endpoint, doc)
        .await
        .filter(|o| is_graphql_answer(o.status, &o.body))
        .map(|o| o.body)
}

/// Whether a response says something about the query: not a refusal to serve (401, 403, 408, 429,
/// 5xx), and a JSON object with `data` or a non-empty `errors` list. A body that was cut off is empty.
#[cfg(feature = "discover")]
fn is_graphql_answer(status: u16, body: &str) -> bool {
    if matches!(status, 401 | 403 | 408 | 429 | 500..=599) {
        return false;
    }
    let Ok(serde_json::Value::Object(answer)) = serde_json::from_str(body) else {
        return false;
    };
    answer.contains_key("data")
        || answer.get("errors").and_then(|e| e.as_array()).is_some_and(|e| !e.is_empty())
}

/// Whether `endpoint` answers `query { __typename }` as GraphQL does. A decision is kept for all who
/// share `budget`. No answer, an empty one, 408, 429 or 5xx decides nothing: the next who asks sends
/// again, [`MAX_NAME_CHECKS`] times in all. 401 and 403 decide that it does not.
#[cfg(feature = "discover")]
pub(crate) async fn graphql_answers(
    adapter: &dyn ProtocolAdapter,
    harness: &Harness,
    budget: &DiscoveryBudget,
    endpoint: &str,
) -> bool {
    use std::sync::atomic::Ordering;
    let Some(address) = budget.graphql.address(endpoint) else {
        return false;
    };
    let asked = &address.asked;
    address
        .speaks
        .get_or_try_init(|| async {
            if asked.fetch_add(1, Ordering::Relaxed) >= MAX_NAME_CHECKS {
                return Ok(false);
            }
            match undoc_graphql_send(adapter, harness, budget, endpoint, "query { __typename }").await {
                Some(o) if matches!(o.status, 401 | 403) => Ok(false),
                Some(o) if !o.body.is_empty() && !matches!(o.status, 408 | 429 | 500..=599) => {
                    Ok(is_graphql_answer(o.status, &o.body))
                }
                _ => Err(()),
            }
        })
        .await
        .is_ok_and(|speaks| *speaks)
}

/// Whether at least [`CONFIRM_THRESHOLD`] of [`K_TRIALS`] trials hold; stops when that is settled.
#[cfg(feature = "discover")]
async fn most_trials_hold<F: std::future::Future<Output = bool>>(mut trial: impl FnMut() -> F) -> bool {
    let (mut held, mut failed) = (0, 0);
    while held < CONFIRM_THRESHOLD && failed <= K_TRIALS - CONFIRM_THRESHOLD {
        if trial().await {
            held += 1;
        } else {
            failed += 1;
        }
    }
    held >= CONFIRM_THRESHOLD
}

/// Build the Confirmed `Guessed`-tagged GraphQL [`RecoveredOperation`] the executor folds on a lifted
/// quarantine. `arg_confirmed` adds the `undoc-graphql-arg` (UNDOC-04b) evidence tag ALONGSIDE the
/// `undoc-graphql-field` (UNDOC-04a) tag — the two capabilities carry DISTINCT evidence, never conflated.
#[cfg(feature = "discover")]
fn undoc_graphql_confirmed_op(field: &str, endpoint: &str, executed: bool, arg_confirmed: bool) -> RecoveredOperation {
    let mut evidence = vec![
        GUESSED_EVIDENCE_TAG.to_string(),
        "undoc-graphql-field".to_string(),
    ];
    if arg_confirmed {
        evidence.push(crate::surface::GRAPHQL_ARG_CONFIRMED.to_string());
    }
    RecoveredOperation {
        adapter: "graphql".to_string(),
        id: format!("query {field}"),
        method: "query".to_string(),
        endpoint: endpoint.to_string(),
        evidence,
        // a field that only an error text proves (a missing selection, no permission) has not run
        reachable: executed,
        provenance: DiscoveryProvenance::Guessed,
        inferred_schema: None,
        evidence_status: DiscoveryEvidence::Confirmed,
    }
}

/// UNDOC-04a/04b: the GraphQL Confirmed-witness oracle. For a guessed `op:graphql:query <field>` gene,
/// run the type-error DIFFERENTIAL (04a) over read-classified query POSTs on the reserved `budget`;
/// on `Confirmed`, run the arg-reflection witness (04b) as ENRICHMENT. Returns `Some(RecoveredOperation)`
/// (tagged [`DiscoveryProvenance::Guessed`] + [`GUESSED_EVIDENCE_TAG`], `evidence_status=Confirmed`) iff
/// the field-existence differential fires — the executor then LIFTS the P107 quarantine. Returns `None`
/// (⇒ the P107 zero-credit path) on Unconfirmed / Degraded / any non-`query` op-id (mutation/subscription
/// PolicyBlocked by construction). Mirrors [`undoc_oracle_confirm`]'s REST discipline.
#[cfg(feature = "discover")]
pub async fn undoc_graphql_oracle_confirm(
    gene: &Gene,
    adapter: &dyn ProtocolAdapter,
    harness: &Harness,
    budget: &DiscoveryBudget,
) -> Option<RecoveredOperation> {
    let (_adapter_id, op_id) = parse_op_ref(&gene.element_ref)?;
    // Only query-field discovery: mutation/subscription is PolicyBlocked BY CONSTRUCTION.
    let field = op_id.strip_prefix("query ")?;
    if field.is_empty() {
        return None;
    }
    let bindings = parse_bindings(gene);
    let endpoint = bindings
        .iter()
        .find(|(k, _)| k == GUESSED_ENDPOINT_KEY)
        .map(|(_, v)| v.clone())?;

    // ── UNDOC-04a: suggestion-INDEPENDENT type-error differential, guess against control ──
    let guessed_doc = format!("query {{ {field} }}");
    let bogus = undoc_control_segment(op_id, 0); // high-entropy ⇒ definitely-absent control field
    let control_doc = format!("query {{ {bogus} }}");
    let (guessed_doc, control_doc, address) = (guessed_doc.as_str(), control_doc.as_str(), endpoint.as_str());
    let verdicts = budget.graphql.address(address)?;
    let confirmed = *verdicts
        .probe(field, "")
        .get_or_init(|| async move {
            let executed = std::sync::atomic::AtomicBool::new(false);
            let executed_ref = &executed;
            let present = most_trials_hold(|| async move {
                let guessed = undoc_graphql_probe(adapter, harness, budget, address, guessed_doc).await;
                // a guess that cannot confirm needs no control
                if guessed.as_deref().is_none_or(field_not_found_error) {
                    return false;
                }
                let control = undoc_graphql_probe(adapter, harness, budget, address, control_doc).await;
                let holds = graphql_field_verdict(guessed.as_deref(), control.as_deref()) == GraphQlFieldVerdict::Confirmed;
                if holds && guessed.as_deref().is_some_and(|body| executed_without_error(body, field)) {
                    executed_ref.store(true, std::sync::atomic::Ordering::Relaxed);
                }
                holds
            })
            .await;
            present.then(|| executed.load(std::sync::atomic::Ordering::Relaxed))
        })
        .await;
    // Unconfirmed / Degraded ⇒ zero-credit (the P107 quarantine holds)
    let executed = confirmed?;

    // ── UNDOC-04b (contingent): arg-reflection ENRICHMENT via the new graphql_synthesize machinery ──
    let arg_confirmed = undoc_graphql_arg_reflects(gene, field, &endpoint, op_id, adapter, harness, budget)
        .await;
    Some(undoc_graphql_confirmed_op(field, &endpoint, executed, arg_confirmed))
}

/// Whether the answer shows that the query for `field` ran: `data` holds the field and there is no
/// error (a null or empty `errors` is none).
#[cfg(feature = "discover")]
fn executed_without_error(body: &str, field: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(body)
        .is_ok_and(|answer| {
            let no_error = answer.get("errors").is_none_or(|errors| errors.is_null() || errors.as_array().is_some_and(Vec::is_empty));
            no_error && answer.get("data").is_some_and(|data| data.get(field).is_some())
        })
}

/// Whether an error of the answer says that the argument `name` is not known.
#[cfg(feature = "discover")]
fn unknown_argument_error(body: &str, name: &str) -> bool {
    static UNKNOWN_ARGUMENT: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"(?i)(unknown (field )?argument|doesn'?t accept argument|unknownargument|argument\b[^.]{0,80}does not exist)")
            .unwrap()
    });
    let Ok(answer) = serde_json::from_str::<serde_json::Value>(body) else {
        return false;
    };
    answer.get("errors").and_then(|errors| errors.as_array()).is_some_and(|errors| {
        errors
            .iter()
            .filter_map(|error| error.get("message")?.as_str())
            .any(|message| message.contains(name) && UNKNOWN_ARGUMENT.is_match(message))
    })
}

/// UNDOC-04b argument witness (contingent). Reads the first guessed [`GRAPHQL_ARG_PREFIX`] arg
/// binding on `gene`; if present, embeds a run-scoped high-entropy token as its VALUE (rendered by
/// `graphql_synthesize` through [`ProtocolAdapter::synthesize`]) and asks in pairs, 2 of 3, as for a
/// field: the guess must be a GraphQL answer that returns the token inside `data` and does not call
/// the argument unknown; the control, the same value under a random argument name, must be answered
/// with an unknown-argument error for that name.
///
/// Not confirmed (honest: the argument is listed as not known) is therefore also a real argument
/// whose value `data` does not return: one that only an error text proves (a type error that quotes
/// the value), one of a field that needs a selection of subfields, one that filters without echoing,
/// and every argument of a server that does not name unknown arguments.
#[cfg(feature = "discover")]
async fn undoc_graphql_arg_reflects(
    gene: &Gene,
    field: &str,
    endpoint: &str,
    op_id: &str,
    adapter: &dyn ProtocolAdapter,
    harness: &Harness,
    budget: &DiscoveryBudget,
) -> bool {
    let Some((arg_key, _)) = parse_bindings(gene)
        .into_iter()
        .find(|(k, _)| k.starts_with(GRAPHQL_ARG_PREFIX))
    else {
        return false; // no argument discovered ⇒ 04b Degraded (thin)
    };
    let token = undoc_reflection_token(op_id);
    let op = RecoveredOperation {
        adapter: "graphql".to_string(),
        id: format!("query {field}"),
        method: "query".to_string(),
        endpoint: endpoint.to_string(),
        ..Default::default()
    };
    let document = |argument: &str| {
        let binding = (format!("{GRAPHQL_ARG_PREFIX}{argument}"), token.clone());
        let body = adapter.synthesize(&op, &[binding])?.body?;
        let body: serde_json::Value = serde_json::from_str(&body).ok()?;
        body.get("query")?.as_str().map(str::to_string)
    };
    let argument = arg_key.strip_prefix(GRAPHQL_ARG_PREFIX).unwrap_or_default();
    let unknown = undoc_control_segment(op_id, 1);
    let (Some(guess_doc), Some(control_doc)) = (document(argument), document(&unknown)) else {
        return false;
    };
    let (guess_doc, control_doc) = (guess_doc.as_str(), control_doc.as_str());
    let (token, unknown) = (token.as_str(), unknown.as_str());
    let Some(verdicts) = budget.graphql.address(endpoint) else {
        return false;
    };
    verdicts
        .probe(field, argument)
        .get_or_init(|| async move {
            most_trials_hold(|| async move {
                let guess = undoc_graphql_probe(adapter, harness, budget, endpoint, guess_doc).await;
                let returned = guess.is_some_and(|body| {
                    !unknown_argument_error(&body, argument)
                        && serde_json::from_str::<serde_json::Value>(&body)
                            .is_ok_and(|answer| answer.get("data").is_some_and(|data| data.to_string().contains(token)))
                });
                // a guess that cannot confirm needs no control
                if !returned {
                    return false;
                }
                undoc_graphql_probe(adapter, harness, budget, endpoint, control_doc)
                    .await
                    .is_some_and(|body| unknown_argument_error(&body, unknown))
            })
            .await
            .then_some(true)
        })
        .await
        .is_some()
}

/// DISCOVER-10 (d): fold discovered/reachable ops into the detect-engine surface + return the
/// concrete-GET frontier seed URLs.
///
/// Each recovered op is folded into `rest_ops` as a [`crate::surface::RestOperation`] (deduped by
/// method, server and path, as `recover_from_surface` does), with `reachable` carried from the op (only a
/// live-`normalize`d op is `reachable`) and `mutating` derived from the method. The returned URLs
/// are the reachable non-mutating GET endpoints with no unfilled `{template}` segment
/// ([`crate::protocol::openapi::OpenApiAdapter::concrete_get_endpoints`]) — the coordinator enqueues
/// them as scored frontier seeds. Pure (no I/O).
///
/// v19.0 UNDOC-05 (P110): a P108/P109 Confirmed guessed op is folded here too — its
/// `evidence` carries [`GUESSED_EVIDENCE_TAG`], so `provenance` on the folded `RestOperation`
/// marks it `Guessed` (distinguishable from spec surface in output). The first-wins dedup by method
/// and full address (server and path) is the non-collision guarantee: a guessed op at a spec op's
/// address is skipped ⇒ a guessed op NEVER overwrites, duplicates, or `Guessed`-pollutes
/// a spec op (spec surface is populated first during recovery). Unconfirmed candidates never reach
/// here (the oracle returns `None` ⇒ nothing is pushed to `recovered_ops_detail`).
pub fn fold_ops_into_surface(
    ops: &[RecoveredOperation],
    rest_ops: &mut Vec<crate::surface::RestOperation>,
) -> Vec<String> {
    let address = |server: &str, path: &str| format!("{}{path}", server.trim_end_matches('/'));
    let mut known: std::collections::HashSet<(String, String)> =
        rest_ops.iter().map(|e| (e.method.clone(), address(&e.server, &e.path))).collect();
    for op in ops {
        let (server, path) = match url::Url::parse(&op.endpoint) {
            Ok(u) => (
                format!(
                    "{}://{}",
                    u.scheme(),
                    u.host_str().map(|h| h.to_string()).unwrap_or_default()
                        + &u.port().map(|p| format!(":{p}")).unwrap_or_default()
                ),
                u.path().to_string(),
            ),
            Err(_) => (String::new(), op.endpoint.clone()),
        };
        let method = op.method.to_ascii_uppercase();
        if !known.insert((method.clone(), address(&server, &path))) {
            continue;
        }
        rest_ops.push(crate::surface::RestOperation {
            method: method.clone(),
            path,
            server,
            params: Vec::new(),
            has_request_body: false,
            request_body_media_types: Vec::new(),
            security: Vec::new(),
            provenance: op.evidence.clone(),
            reachable: op.reachable,
            mutating: !is_read_method(&method),
            request_body_schema: None,
            answer_fields: Default::default(),
        });
    }
    crate::protocol::openapi::OpenApiAdapter::concrete_get_endpoints(rest_ops)
        .into_iter()
        .map(|ep| ep.url)
        .collect()
}

// ── Discovery capability coverage table (OUT-16, §9.3) ─────────────────────────

/// The STATIC per-family §9.3 discovery-capability table (OUT-16) — the discovery-tree analog of
/// [`crate::protocol::adapter_capability_table`]. Reports what THIS build's `discover` feature can
/// do per adapter family + per discovery capability, honestly, with every §9.3
/// [`crate::capability::CapabilityStatus`] represented (never a false clean, never a silent
/// omission — §9.3 absence-is-a-status). Attached to the [`crate::detect::ScanReport`] after
/// `run_scan` (mirrors the `adapter_capabilities` attach) and rendered across JSON/NDJSON/SARIF.
///
/// Rows are honest facts about the build, not a specific run:
/// - openapi/graphql/websocket × {normalize, correlate} ⇒ `Supported` (pure inference implemented,
///   DISCOVER-01/02).
/// - openapi/graphql/websocket × discover ⇒ `DiscoveryOnly` (ops recovered; Firm reachability
///   needs a live ≥2-of-3 discriminator probe + `allow_active_probe`, DISCOVER-03).
/// - the passive default (no active probe) ⇒ `NotObserved` (ops retained `Unconfirmed`).
/// - non-idempotent confirmation probes ⇒ `PolicyBlocked` (DISCOVER-07 destructive-gate).
/// - a reachability assessment bounded by the reserved `enum_budget` ⇒ `Unassessed` (never draws
///   from the shared detect budget, RT-13).
/// - a resolved type-conflict ⇒ `Degraded` (stricter-confidence wins + `conflicted`, RT-06).
/// - soap (P87) reaches parity (normalize/correlate Supported, discover DiscoveryOnly, active-probe
///   PolicyBlocked); asyncapi (P88) reaches parity with a leg split (normalize/correlate Supported,
///   discover DiscoveryOnly, active-probe-http PolicyBlocked, ws-publish + broker-binding
///   `Unavailable` — the fire-and-forget ws leg is structurally unconfirmable, F2). grpcweb (P89)
///   reaches its HONEST ceiling: normalize `Supported` (observed frames), correlate/synthesize/
///   active-probe `Degraded` (no descriptor + protobuf crate banned ⇒ no message synthesizable),
///   discover `DiscoveryOnly` — FORK:grpcweb-ceiling.
#[allow(clippy::vec_init_then_push)]
pub fn discovery_coverage_table() -> Vec<crate::capability::AdapterCapability> {
    use crate::capability::AdapterCapability as Cap;
    use crate::capability::CapabilityStatus::*;
    let mut caps: Vec<Cap> = Vec::new();
    for fam in ["openapi", "graphql", "websocket"] {
        caps.push(Cap::new(
            fam,
            "normalize",
            Supported,
            "schema inference (diff/merge + type-conflict policy) implemented (DISCOVER-01)",
        ));
        caps.push(Cap::new(
            fam,
            "correlate",
            Supported,
            "producer-consumer EffectLink inference implemented (DISCOVER-02)",
        ));
        caps.push(Cap::new(
            fam,
            "discover",
            DiscoveryOnly,
            "operations recovered; Firm reachability needs a live >=2-of-3 discriminator probe + allow_active_probe (DISCOVER-03)",
        ));
    }
    caps.push(Cap::new(
        "discover",
        "active-probe",
        NotObserved,
        "no active probe issued under the default passive policy; recovered ops retained Unconfirmed (never a false clean)",
    ));
    caps.push(Cap::new(
        "discover",
        "destructive-probe",
        PolicyBlocked,
        "non-idempotent confirmation probes (POST/PUT/PATCH/DELETE, mutation, WS send) blocked without `crawl --evo-submit-forms` (DISCOVER-07/SEC-15)",
    ));
    caps.push(Cap::new(
        "discover",
        "reachability-budget",
        Unassessed,
        "reachability assessment is bounded by the reserved discovery enum_budget (never draws from the shared detect budget, RT-13)",
    ));
    caps.push(Cap::new(
        "discover",
        "schema-conflict",
        Degraded,
        "type conflict resolved by the stricter-confidence policy; the field is marked conflicted (DISCOVER-01/RT-06)",
    ));
    // v15.0 P87 (SOAP-03/04, OUT-18, red-team M4): SOAP reaches discovery parity on the real loop.
    // Two-axis honesty — the STATIC capability (normalize/correlate Supported; discover DiscoveryOnly)
    // AND the runtime-reachability gate (active-probe PolicyBlocked: a SOAP POST is Mutating ⇒
    // requires the destructive gate, DISCOVER-07). grpcweb/asyncapi remain Unavailable (their own phases).
    caps.push(Cap::new(
        "soap",
        "normalize",
        Supported,
        "SOAP 1.1/1.2 response folded into op facts (Observed on success, not on a fault); XXE-safe quick-xml (SOAP-03)",
    ));
    caps.push(Cap::new(
        "soap",
        "correlate",
        Supported,
        "producer-consumer EffectLink inference over observed SOAP responses (SOAP-03)",
    ));
    caps.push(Cap::new(
        "soap",
        "discover",
        DiscoveryOnly,
        "operations recovered; Firm reachability needs a live >=2-of-3 discriminator probe (SOAP-04)",
    ));
    caps.push(Cap::new(
        "soap",
        "active-probe",
        PolicyBlocked,
        "SOAP POST is destructive (classify_probe Mutating) => active reachability requires the destructive gate, `crawl --evo-submit-forms` for what `crawl` discovers; SOAP discovery is a library call and `crawl` does not run it. PolicyBlocked by default (SOAP-04/DISCOVER-07)",
    ));
    // v15.0 P88 (ASYNCAPI-03/04, OUT-18, red-team M4): AsyncAPI reaches HONEST discovery parity with
    // a STRUCTURALLY-FORCED leg split (BLOCKER F2). Static capability: normalize/correlate Supported,
    // discover DiscoveryOnly. Two active legs with DIFFERENT ceilings + a first-class broker row:
    caps.push(Cap::new(
        "asyncapi",
        "normalize",
        Supported,
        "observed ws/http channel message folded into op facts (Observed); broker channels yield no op (ASYNCAPI-03)",
    ));
    caps.push(Cap::new(
        "asyncapi",
        "correlate",
        Supported,
        "producer-consumer EffectLink inference over observed channel messages (ASYNCAPI-03)",
    ));
    caps.push(Cap::new(
        "asyncapi",
        "discover",
        DiscoveryOnly,
        "ws/http channels recovered; Firm reachability needs a live >=2-of-3 discriminator probe (ASYNCAPI-04)",
    ));
    caps.push(Cap::new(
        "asyncapi",
        "active-probe-http",
        PolicyBlocked,
        "the http/https channel leg is echo-observable => eligible for >=2-of-3, but the publish is a destructive POST => requires the destructive gate, `crawl --evo-submit-forms` for what `crawl` discovers; AsyncAPI discovery is a library call and `crawl` does not run it. PolicyBlocked by default (ASYNCAPI-04/DISCOVER-07)",
    ));
    caps.push(Cap::new(
        "asyncapi",
        "ws-publish",
        Unavailable,
        "the ws:// publish leg is fire-and-forget (no same-socket echo) => >=2-of-3 reachability is STRUCTURALLY unconfirmable => NEVER Confirmed/Supported, even with the destructive gate open (BLOCKER F2, ASYNCAPI-04)",
    ));
    caps.push(Cap::new(
        "asyncapi",
        "broker-binding",
        Unavailable,
        "kafka/mqtt/amqp/nats have no transport in a black-box HTTP/WS crawler => never probed (present, not omitted; ASYNCAPI-04)",
    ));
    // v15.0 P89 (GRPCWEB-03/04, OUT-18, red-team M4): gRPC-Web reaches its HONEST ceiling —
    // OBSERVE-ONLY Degraded (FORK:grpcweb-ceiling). normalize folds an observed grpc-web frame
    // (grpc-status:0) into an Observed op; correlate is honestly empty (opaque protobuf bodies);
    // discover recovers schema-free /pkg.Service/Method endpoints; synthesize/active-probe are
    // Degraded — no descriptor + protobuf crate banned ⇒ no valid message body synthesizable ⇒ NO
    // trait synthesize override ⇒ the op-loop gets None ⇒ nothing is built or sent. NOT PolicyBlocked
    // (SOAP/AsyncAPI-http CAN synthesize but are destructive-gated; gRPC-Web CANNOT synthesize).
    caps.push(Cap::new(
        "grpcweb",
        "normalize",
        Supported,
        "observed grpc-web-text frame (grpc-status:0) folded into op facts; opaque protobuf bodies never field-decoded (GRPCWEB-03)",
    ));
    caps.push(Cap::new(
        "grpcweb",
        "correlate",
        Degraded,
        "no id binding observable in an opaque protobuf body without a descriptor => no EffectLink (GRPCWEB-03)",
    ));
    caps.push(Cap::new(
        "grpcweb",
        "discover",
        DiscoveryOnly,
        "schema-free /pkg.Service/Method endpoints recovered; Firm reachability needs an active probe (GRPCWEB-03)",
    ));
    caps.push(Cap::new(
        "grpcweb",
        "synthesize",
        Degraded,
        "no protobuf descriptor + protobuf crate banned => no valid message body synthesizable; NO trait synthesize override => the op-loop gets None (GRPCWEB-04, FORK:grpcweb-ceiling)",
    ));
    caps.push(Cap::new(
        "grpcweb",
        "active-probe",
        Degraded,
        "synthesis Degraded => no message to send => reachability derives ONLY from incidentally observed frames, never an active probe (GRPCWEB-04)",
    ));
    // v19.0 P111 (OUT-21, ✎RT-m4 / D108-METHOD): the EXPLICIT per-family ceiling statement for
    // GA-driven UNDOCUMENTED-operation discovery (opt-in `--undoc-discovery`, OFF by default even
    // under a discover build). Every row is an HONEST fact about the shipped oracle ceiling — a
    // confirmed undocumented op/param/field folds back `Guessed`-tagged; an unconfirmed candidate is
    // quarantined (retained Unconfirmed => NotObserved, never NotPresent, never a false Confirmed).
    // ZERO new lattice variant: these rows reuse the §9.3 CapabilityStatus 7-lattice verbatim.
    caps.push(Cap::new(
        "undoc",
        "rest-op",
        DiscoveryOnly,
        "undocumented REST operation reaches Confirmed via a NEW runtime CALIBRATED status/body-shape differential (fingerprint K>=3 known-absent controls; candidate must exceed the miss-set variance, stable across K=3); status!=404 alone is NEVER a witness. Calibration-GUARDED, NOT FP-immune: an adversarial selectively-reflecting WAF can force a low-probability false Confirmed, inherent to any black-box oracle (UNDOC-03, RT-m4)",
    ));
    caps.push(Cap::new(
        "undoc",
        "rest-param",
        DiscoveryOnly,
        "undocumented REST parameter reaches Confirmed only on a >=2-of-3 full-token reflection witness PAIRED with a random-non-param-key control that must NOT reflect (a blanket-echo target => both reflect => NOT a param). Calibration-GUARDED, not FP-immune (UNDOC-03, RT-m4)",
    ));
    caps.push(Cap::new(
        "undoc",
        "rest-method",
        DiscoveryOnly,
        "undocumented HTTP method reaches Confirmed via a 405-vs-404 STATUS differential (the path exists but rejects GET => an undocumented non-GET method). This is the STATUS-differential ceiling, NOT an Allow-header enumeration: the shipped observation retains no headers (retain_headers excludes Allow), so the Allow-header alternative is out-of-ceiling and honestly deferred (D108-METHOD)",
    ));
    caps.push(Cap::new(
        "undoc",
        "graphql-field",
        DiscoveryOnly,
        "undocumented GraphQL query field reaches Confirmed via the 04a suggestion-INDEPENDENT type-error differential (guessed field yields NO Cannot-query-field-class error while a high-entropy bogus control field DOES); parse_field_suggestions is a candidate-SOURCE only, never the Confirmer. An engine masking BOTH suggestions AND the distinguishable error stays honestly Degraded, never a false Confirmed (UNDOC-04a)",
    ));
    caps.push(Cap::new(
        "undoc",
        "graphql-arg",
        Degraded,
        "undocumented GraphQL argument uses the 04b arg-reflection witness (a discriminator embedded as an argument VALUE via graphql_synthesize) — Confirmed on >=2-of-3 reflection, honestly Degraded when argument discovery is thin. A DISTINCT capability/witness from field-existence, NEVER conflated with 04a (UNDOC-04b)",
    ));
    caps.push(Cap::new(
        "undoc",
        "graphql-mutation-subscription",
        PolicyBlocked,
        "undocumented GraphQL mutation/subscription discovery is PolicyBlocked BY CONSTRUCTION (mutating; the oracle declines any non-query op-id) — never probed, also with `crawl --evo-submit-forms` (UNDOC-04/SEC-20)",
    ));
    caps.push(Cap::new(
        "undoc",
        "provenance",
        DiscoveryOnly,
        "a Confirmed undocumented op/param/field folds back tagged DiscoveryProvenance::Guessed + the reserved 'guessed' evidence-string, deduped so a guessed op never collides with a spec op under (method,path) first-wins dedup; the reveal count stays honestly distinct from the confirmed subset (UNDOC-05, RT-M3)",
    ));
    caps.push(Cap::new(
        "undoc",
        "unconfirmed",
        NotObserved,
        "an undocumented candidate that fails the calibrated / type-error witness is retained Unconfirmed => NotObserved (never NotPresent, never a false clean); it earns ZERO reward, never enters the frontier as confirmed surface, and never becomes a finding (RT-B1 quarantine, OUT-21)",
    ));
    caps
}

#[cfg(all(test, feature = "discover"))]
mod tests {
    use super::*;

    /// Some servers always write `errors`: a null or an empty list is no error.
    #[test]
    fn an_empty_error_list_is_no_error() {
        for errors in ["null", "[]"] {
            assert!(executed_without_error(&format!(r#"{{"data":{{"users":null}},"errors":{errors}}}"#), "users"), "{errors}");
        }
        assert!(executed_without_error(r#"{"data":{"users":[]}}"#, "users"));
        assert!(!executed_without_error(r#"{"data":{"users":null},"errors":[{"message":"no"}]}"#, "users"));
        assert!(!executed_without_error(r#"{"data":null,"errors":[]}"#, "users"));
    }
}

// ── Negative control (test-bypass feature only) ───────────────────────────────

/// NEGATIVE CONTROL — exists only to prove the send-monopoly spec/scan fires on a discover
/// bypass. Mirrors `detect::harness::_bypass_direct_send` and `evo::execute::_evo_bypass_direct_send`.
/// It is **never** compiled in production or regular test builds; only `--features test-bypass`
/// enables it, which should happen solely when verifying the `send-monopoly` SMTC spec /
/// `evo_send_monopoly` source scan can catch a direct `reqwest` path inside the discover
/// substrate. Every real discover request goes through `ProtocolAdapter::execute` → `Harness`.
#[cfg(feature = "test-bypass")]
pub async fn _discover_bypass_direct_send(url: &str) -> anyhow::Result<reqwest::Response> {
    let client = reqwest::Client::new();
    Ok(client.get(url).send().await?)
}

