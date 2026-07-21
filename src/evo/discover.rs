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
use crate::protocol::{ExecutableMessage, ProtocolAdapter, RecoveredOperation};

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
    };
    let msg: ExecutableMessage = adapter.synthesize(&op, &bindings)?;
    let observations = adapter.execute(&msg, harness).await;
    Some(observations)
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
    reqwest::get(url).await
}

