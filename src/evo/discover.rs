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
/// Returns an empty vec if `value` is `None` or not a JSON object. P74 is schema-blind: the
/// caller supplies explicit bindings; P75's `synthesize` draws bindings from the inferred
/// schema. Hand-rolled (NO serde_json dependency on the gene — the value is already a string;
/// this parse is a convenience for the realization helper).
pub fn parse_bindings(gene: &Gene) -> Vec<(String, String)> {
    let Some(raw) = &gene.value else {
        return Vec::new();
    };
    // The value is a JSON object string, e.g. `{"id":"42","name":"esm"}`. Hand-roll the
    // parse: extract `"key":"value"` pairs. This is deliberately simple — the real schema
    // inference (P75 normalize) does the heavy lifting; here we just need the bindings the
    // caller serialized.
    parse_simple_json_object(raw)
}

/// Parse a flat JSON object of string→string pairs into a vec, preserving key order.
///
/// Tolerates whitespace. Non-string values (numbers, bools, null) are stringified. Nested
/// objects/arrays are NOT supported (P74 bindings are flat; P75 may extend). Returns empty
/// on any parse failure (the realization helper treats unparseable bindings as "no bindings"
/// — `synthesize` then gets an empty slice, which is the schema-blind default).
fn parse_simple_json_object(raw: &str) -> Vec<(String, String)> {
    let trimmed = raw.trim();
    if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
        return Vec::new();
    }
    let inner = &trimmed[1..trimmed.len() - 1];
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut current = String::new();
    for ch in inner.chars() {
        match ch {
            '{' | '[' => {
                depth += 1;
                current.push(ch);
            }
            '}' | ']' => {
                depth -= 1;
                current.push(ch);
            }
            ',' if depth == 0 => {
                if let Some(pair) = parse_key_value(&current) {
                    out.push(pair);
                }
                current.clear();
            }
            c => current.push(c),
        }
    }
    if !current.trim().is_empty() && let Some(pair) = parse_key_value(&current) {
        out.push(pair);
    }
    out
}

/// Parse one `"key":"value"` (or `"key":value`) entry.
fn parse_key_value(entry: &str) -> Option<(String, String)> {
    let entry = entry.trim();
    let colon = entry.find(':')?;
    let key_part = entry[..colon].trim();
    let val_part = entry[colon + 1..].trim();
    let key = unquote(key_part)?;
    // Value: if quoted, unquote; otherwise take as-is (number/bool/null stringified).
    let value = if val_part.starts_with('"') && val_part.ends_with('"') {
        unquote(val_part)?
    } else {
        val_part.to_string()
    };
    Some((key, value))
}

/// Strip surrounding double quotes + simple escape unescape (`\"` → `"`, `\\` → `\`).
fn unquote(s: &str) -> Option<String> {
    if s.len() < 2 || !s.starts_with('"') || !s.ends_with('"') {
        return None;
    }
    let inner = &s[1..s.len() - 1];
    let mut out = String::with_capacity(inner.len());
    let mut esc = false;
    for ch in inner.chars() {
        if esc {
            out.push(ch);
            esc = false;
        } else if ch == '\\' {
            esc = true;
        } else {
            out.push(ch);
        }
    }
    Some(out)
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
    let bindings = parse_bindings(gene);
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
    let bindings = parse_bindings(gene);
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
        // `--allow-destructive`; with it, the leg reaches ≥2-of-3 (Probed/Confirmed).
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
/// `mutating` (never auto-fired without `--allow-destructive`).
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

/// DISCOVER-10 (d): fold discovered/reachable ops into the detect-engine surface + return the
/// concrete-GET frontier seed URLs.
///
/// Each recovered op is folded into `rest_ops` as a [`crate::surface::RestOperation`] (deduped by
/// `(method, path)`, matching `recover_from_surface`), with `reachable` carried from the op (only a
/// live-`normalize`d op is `reachable`) and `mutating` derived from the method. The returned URLs
/// are the reachable non-mutating GET endpoints with no unfilled `{template}` segment
/// ([`crate::protocol::openapi::OpenApiAdapter::concrete_get_endpoints`]) — the coordinator enqueues
/// them as scored frontier seeds. Pure (no I/O).
pub fn fold_ops_into_surface(
    ops: &[RecoveredOperation],
    rest_ops: &mut Vec<crate::surface::RestOperation>,
) -> Vec<String> {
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
        if rest_ops
            .iter()
            .any(|e| e.method == method && e.path == path)
        {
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
        "non-idempotent confirmation probes (POST/PUT/PATCH/DELETE, mutation, WS send) blocked without --allow-destructive (DISCOVER-07/SEC-15)",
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
    // requires --allow-destructive, DISCOVER-07). grpcweb/asyncapi remain Unavailable (their own phases).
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
        "SOAP POST is destructive (classify_probe Mutating) => active reachability requires --allow-destructive; PolicyBlocked by default (SOAP-04/DISCOVER-07)",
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
        "the http/https channel leg is echo-observable => eligible for >=2-of-3, but the publish is a destructive POST => requires --allow-destructive; PolicyBlocked by default (ASYNCAPI-04/DISCOVER-07)",
    ));
    caps.push(Cap::new(
        "asyncapi",
        "ws-publish",
        Unavailable,
        "the ws:// publish leg is fire-and-forget (no same-socket echo) => >=2-of-3 reachability is STRUCTURALLY unconfirmable => NEVER Confirmed/Supported, even under --allow-destructive (BLOCKER F2, ASYNCAPI-04)",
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
    caps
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

