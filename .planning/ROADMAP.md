# Roadmap: EvoCrawl (Rust) — v13.0 Evolutionary API/schema operation discovery

## Overview

Close the loop between the v3 evolutionary GA (interaction-sequence search) and the v6 protocol-
recovery adapters (OpenAPI/REST, GraphQL, WebSocket) so the crawler **discovers new operations and
their parameter schemas by evolving against the recovered protocol surface, and feeds those
discoveries back into the frontier** — a GA ↔ recovery loop. Reuses — unchanged — the v3 GA core
(`Gene`/`Sequence`/`Population`, the PM↔ESM reveal loop's *machinery shape* from P17), the v6
`ProtocolAdapter` contract (§9.2 `discover`/`normalize`/`correlate`/`synthesize`/`execute` +
`RecoveredOperation`/`EffectLink`/`DiscoveryPolicy`), the one gated `Harness`, the v3
`SequenceOutcome` + `Weights`, and the §9.3 honest capability lattice. ONE new off-by-default
feature — `discover`; **zero new crates in any graph**; single-static-musl default byte-unchanged;
honest §9.3 coverage + per-family firing negative control.

**Co-driver scope LOCK:** v13.0 ships **operation + parameter-schema + producer-consumer-
dependency discovery** only. Trace-inferred state machines as probe targets is explicitly OUT
(anti-inference hard rule carries). Race/TOCTOU stays OUT.

**Corrected loop thesis (red-team RT-01 fold — the draft's central claim was OVERSTATED).** The
PM↔ESM loop IS wired at P17 — but only at the **element-ref level**: `dependency_ordered`
(`src/evo/mod.rs:133-151`) inserts a hardcoded `Gene::new(revealed, Action::TypeText, Some("esm"))`
for each element a `RevealMap` names, where `RevealMap::revealed_by` returns `Vec<ElementRef>` (ONE
dimension: trigger→revealed). Closing the loop at the **operation level** is NOT a pure widening:
`EffectLink` is THREE-dimensional (producer/consumer/identifier) and the shipped pass emits
`TypeText`, never `Invoke`. v13 therefore lands substrate work in P74 (the reveal-machinery
extension + `Action::Invoke`) and the op-level loop closure in P77, with the schema-inference
engine (P75) and the active-probe discriminator (P76) as independently-verifiable prerequisites.
Splitting the old P76 (red-team RT-02) defends the critical path: P76 can ship DISCOVER-03/06/07
even if the P77 loop closure forces a redesign.

**Resolved design forks (recorded in REQUIREMENTS.md):**
- **[FORK:discovery-representation] → hybrid** (opaque `ElementRef` genome + schema-aware adapter
  `synthesize`/`mutate`); the GA core stays unchanged.
- **[FORK:reveal-machinery] → deferred to P74 discuss** (parallel `OpRevealMap` vs generalized
  `Reveal { element, action, binding_source }`); does not change DISCOVER-04/05's contract.

**Why this is tractable — every seam is shipped (or cleanly extendible).**

- **A GA that treats its genes opaquely.** `ElementRef(String)` (`src/evo/gene.rs:18`) is an opaque
  key the GA only orders/compares — a discovered operation becomes an `ElementRef` with zero
  GA-core change. `Action::Invoke` is an additive submit-class variant; the stable-partition
  submit-genes-last invariant holds (a producer-before-consumer sub-invariant is added — RT-08).
- **A feedback loop whose machinery shape is reusable.** `Executor::observed_reveal()` →
  `Engine::run` dependency-ordered mutation is the PM↔ESM loop. v13 extends what the reveal map
  CARRIES (op-level + identifier dimension) and what the dependency-ordered pass EMITS (`Invoke`
  genes) — the loop's structure is reused, its payload is widened (honestly, per RT-01).
- **A discovery contract that already exists.** `ProtocolAdapter` (`src/protocol/mod.rs:199`)
  already declares `discover`/`normalize`/`correlate`/`synthesize`/`mutate` + `RecoveredOperation`
  (with `evidence` + `reachable`), `EffectLink`, `DiscoveryPolicy`. The methods ship as default-
  empty stubs — v13 implements them.
- **A fitness table that already rewards novelty.** `Weights` (`src/evo/fitness.rs:24`) is config-
  carried; v13 adds a `w_discover` dimension (RT-14 — isolatable for the ablation).
- **An honesty contract to extend.** `RecoveredOperation.reachable` becomes statistical (ghost-op
  prevention); the §9.3 7-status lattice covers the new discovery capability with no new status.
- **A send-monopoly discipline that already covers adapters.** The v6 contract holds the adapter→
  harness path; `Action::Invoke` rides it verbatim — **no new send-class, no new Harness door.**

**The dependency-ordered build sequence fixes the risk gradient:**

| Phase | Risk | Lands |
|-------|------|-------|
| 74 — Discovery substrate | medium | `Action::Invoke` + `SequenceOutcome` extension + reveal-machinery fork + feature gate + anti-inference guard |
| 75 — Schema inference + correlate | medium | adapter `normalize` (with type-conflict policy) + `correlate` |
| 76 — Active-probe + ghost-op + idempotency-FP | medium | `discover` + ≥2-of-3 statistical reachability + DISCOVER-07 |
| 77 — Op-level loop closure | high | the RT-01 reveal-machinery resolution + PM↔ESM op-level wiring |
| 78 — Discovery fitness + calibration + ablation | medium | `w_discover` + calibration gate + pre-registered ablation |
| 79 — Honest output, safety, determinism & close | low | coverage/SARIF + state-pollution + byte-unchanged + security + audit |

---

## Phase 74 — Discovery substrate (Invoke gene + observation vector + reveal-machinery fork + feature gate)

**Goal:** Land the type-level foundation for operation-level discovery WITHOUT any real discovery
logic yet — the new `Action::Invoke` submit-class gene, the `SequenceOutcome` discovery-field
extension, the `discover` feature gate, the carried anti-inference type guard (closed
`DiscoveryProvenance` enum), AND the **reveal-machinery decision** (RT-01) that shapes the op-level
loop closure in P77. Everything compiles green under `default` (byte-unchanged) and under
`--features discover`.

**Requirements:** DISCOVER-04 (gene + schema-blind realization), DISCOVER-05 (type-substrate
ONLY — loop closure is P77, do NOT tick DISCOVER-05 here), DISCOVER-06 (type-level guard),
BUILD-25.

**Success criteria (observable):**
1. **DISCOVER-04 (gene):** `Action::Invoke` is a new submit-class variant (`is_submit()` returns
   true); its `ElementRef` names a discovered op (`"op:<adapter>:<op-id>"`), its `value` carries
   serialized bindings. The `Sequence::enforce_submit_last` stable-partition holds with `Invoke`
   present (invariant test). **Producer-before-consumer sub-invariant (RT-08):** within the submit
   tier, a producer-op Invoke precedes its consumer-op Invoke (second sort key / reject test).
2. **DISCOVER-04 (realization, schema-blind per RT-04):** the executor realizes `Invoke` by calling
   `ProtocolAdapter::synthesize(op, bindings)` → `execute(msg, &Harness)` (no new send-class; the
   v6 adapter→harness path reused) — P75 makes `synthesize` schema-aware. A net-free fixture
   asserts the synthesized `ExecutableMessage` reaches the harness door and no `reqwest` token
   appears on a live line in the new tree.
3. **DISCOVER-05 (type-substrate only):** `SequenceOutcome` gains `#[cfg(feature="discover")]`
   discovery fields (recovered-ops count, inferred-schema count, correlated-`EffectLink`s —
   `Vec<EffectLink>` is `PartialEq`+`Default`-derivable since `Vec<T>: Default` regardless of `T`;
   a `Default for EffectLink` is added for hygiene). New fields are gated with
   `#[serde(default, skip_serializing_if = "is_default")]` (RT-03 cross-feature compat). The
   default (no-feature) outcome is byte-identical to v12.
4. **DISCOVER-06 (type guard):** the closed `DiscoveryProvenance` enum (NO `TraceInferred`
   variant — RT-07) is the discovery tree's analog of v12's `FlowSource`; a firing test asserts a
   probe target whose provenance would be `TraceInferred` is rejected at the boundary.
5. **[FORK:reveal-machinery] resolved + recorded (RT-01):** the P74 discuss picks option (a)
   parallel `OpRevealMap` keyed by `(producer_op_ref, identifier) → consumer_op_ref` +
   `dependency_ordered_op` emitting `Invoke` genes with identifier-scoped bindings, OR option (b)
   generalized `RevealMap::revealed_by → Vec<Reveal { element, action, binding_source }>`.
   Recorded as a typed `decision`; the chosen option's trait is DECLARED in P74 (compiles, stub
   impls) and REALIZED in P77.
6. **BUILD-25 + send-monopoly (RT-10/RT-12):** `discover` feature declared (composition-only,
   zero new crate); `nm` cfg-coverage 2/2 (the cfg-gated `Invoke` match arm compiles to nothing
   under default — all `match` sites on `Action` audited: `is_submit`, the executors' `evaluate`,
   `canonical_key`'s `{:?}`); `cargo tree -e no-dev` default sha256 == v12 HEAD `a7753795…`; the
   `tests/sec_regression.rs` required-file set is extended to the new discovery tree **now**
   (PATH-AWARE), and the `_discover_bypass_direct_send` control fires under `test-bypass`; default
   `cargo test` count delta vs v12 (367) documented; `--features discover` compiles + tests green.

**Notes / risk:** medium (was low — elevated by RT-01/RT-03/RT-07/RT-08/RT-10/RT-12 folds) — the
reveal-machinery decision is the load-bearing substrate choice; the `Action` match-arm audit is
the mechanical risk. The producer-before-consumer sub-invariant is the new correctness check.

### Phase 75 — Schema inference (normalize) + producer-consumer correlate

**Goal:** Implement the two pure, synchronous discovery methods that turn observed traffic into
operation/schema/dependency facts — `ProtocolAdapter::normalize` (operation + parameter-schema
inference, with a defined type-conflict policy) and `ProtocolAdapter::correlate` (producer-
consumer `EffectLink` inference). Both pure (no I/O — the §9.2 contract); proven on net-free
canned-response fixtures. P75 ALSO makes `synthesize` schema-aware (draws bindings from the
inferred schema — RT-04 layering).

**Requirements:** DISCOVER-01, DISCOVER-02; completes DISCOVER-04's schema-aware realization.

**Success criteria (observable):**
1. **DISCOVER-01 (normalize):** infers `RecoveredOperation`s + parameter schemas from observed
   responses — diff/merge (common keys = required; rare = optional, retained), type detection
   (uuid/email/ipv4/int/string over `serde_json::Value`, hand-rolled), **type-conflict policy
   (RT-06): stricter-confidence-wins (uuid > email > ipv4 > int > string) + `conflicted: true`
   marker**, ghost-parameter handling. Net-free fixture: feed N canned responses, assert inferred
   op + schema; AND a conflict-pair fixture asserting the documented resolution. Provenance
   `Observed`/`Inferred`.
2. **DISCOVER-02 (correlate):** infers `EffectLink { producer, consumer, identifier }` from a
   batch — a create-then-consume pattern. Run-scoped unguessable sentinel (a stale marker cannot
   produce a false edge — kills order-dependency FP, mode #2). Net-free fixture: `POST /users` →
   `GET /users/{id}` pair ⇒ the `EffectLink`.
3. **DISCOVER-04 (schema-aware synthesize, RT-04):** `synthesize` now draws bindings from the
   inferred schema (P74's schema-blind realization becomes schema-aware) — fixture asserts an
   `Invoke` gene for a discovered op synthesizes a valid `ExecutableMessage` with schema-derived
   bindings.
4. Both methods ship for openapi/graphql/ws under `#[cfg(feature="discover")]`; soap/grpcweb/
   asyncapi keep default-empty stubs (not a v13 req).
5. Per-adapter firing negative controls (assert inferred schema/edge ABSENT under mismatched/empty
   fixture, AND the conflict policy applied correctly).

**Notes / risk:** medium — schema diff/merge edge cases (type conflicts now resolved; arrays-of-
objects); `EffectLink` inference's order-dependency FP mitigated by run-scoped sentinels + the P76
statistical discipline.

### Phase 76 — Active-probe discrimination + ghost-op prevention + idempotency-FP prevention

**Goal:** The honesty spine for reachability. (1) `discover(surface, policy)` confirms
reachability via K=3 bounded active discriminator probes with the ≥2-of-3 identical-echo decision
rule (ghost-op prevention). (2) Retention of unconfirmed ghost-ops as `Unconfirmed`. (3)
Idempotency-FP prevention (DISCOVER-07) — non-idempotent confirmation probes are `PolicyBlocked`.
This phase is PURELY the adapter `discover` method + budget machinery — it does NOT touch
`Engine::run` (the loop closure is P77), so it's independently verifiable.

**Requirements:** DISCOVER-03, DISCOVER-06 (full honesty matrix), DISCOVER-07; SEC-15
(destructive-gate for non-idempotent probes).

**Success criteria (observable):**
1. **DISCOVER-03 (statistical reachability):** `discover(surface, policy)` with
   `allow_active_probe` issues **K=3** discriminator probes; `reachable=true` requires **≥2-of-3
   identical non-empty echoes** of a run-scoped unguessable token. `enum_budget` decremented by a
   reserved budget type (RT-13) that **never draws from the shared detect budget** (overdraw ⇒
   `PolicyBlocked`; invariant test: detect-budget untouched). A ghost-op fixture (appears once,
   fails ≥2-of-3) retains `reachable=false` + `Unconfirmed`. Single-observation NEVER confirms.
2. **DISCOVER-07 (idempotency-FP):** confirmation probes against non-idempotent ops
   (POST/PUT/PATCH/DELETE per RFC 7231 §4.2.2, unless spec-declared idempotent) ⇒ `PolicyBlocked`
   unless `--allow-destructive`; only GET/HEAD/OPTIONS (or spec-declared idempotent) use K=3
   safely. Net-free fixture: repeated probes against a one-time-state endpoint do NOT produce a
   false `Confirmed`/`EffectLink` (stay `Unconfirmed`/`PolicyBlocked`).
3. **DISCOVER-06 (full):** `reachable=true` only post-threshold; inferred schema `Inferred`;
   ghost-ops retained `Unconfirmed`; anti-inference guard carries; `Unavailable` when no source.
4. **SEC-15 (state-pollution + hygiene):** each discovery sequence runs on a fresh run-scoped
   cookie jar (mirrors v9); no captured token/secret/PII in findings/logs; a firing test asserts
   no cross-sequence contamination.

**Notes / risk:** medium — the ≥2-of-3 threshold + the unguessable-token echo are the load-bearing
honesty decisions; the budget machinery is new (wraps `DiscoveryPolicy`). No `Engine::run` touch
⇒ independently verifiable, unblocks P77 even if the loop closure is redesigned.

### Phase 77 — Op-level loop closure (the RT-01 integration)

**Goal:** The load-bearing integration. Close the GA ↔ recovery feedback loop at the OPERATION
level by realizing the P74 reveal-machinery decision: the `EffectLink` (producer/consumer/
identifier) becomes an identifier-scoped reveal edge, and the dependency-ordered pass emits
`Invoke` consumer genes whose bindings flow from the producer's observed response. The loop
fires, observably (DISCOVER-05's immediately-following-generation acceptance).

**Requirements:** DISCOVER-05 (the loop — tick here).

**Success criteria (observable):**
1. **DISCOVER-05 (bounded loop closure):** the PM↔ESM loop fires at the op level — a test asserts
   that after one fixture sequence surfaces a new operation X, the **immediately-following
   generation's** candidate pool contains **≥1 new `op:<adapter>:X` Invoke candidate**, and that
   candidate is **evaluated exactly once under a fixed seed** (deterministic, observable). The
   `EffectLink` becomes an identifier-scoped reveal edge (per the P74 fork resolution); the scored
   frontier re-scores the enriched surface.
2. **RT-01 dimension preservation:** the bridge does NOT drop the identifier — a fixture where
   `POST /users` produces both `id` (consumed by `GET /users/{id}`) and `session_token` (consumed
   by `POST /session/refresh`) yields TWO distinct identifier-scoped reveal edges, and the
   consumer `Invoke` genes carry the correct binding source (test asserts both, not just one).
3. **v3 regression guard:** the v3 element-ref-level dependency-ordered mutation behavior is
   byte-unchanged under `default` (no `discover` feature) — a regression test over the v3
   determinism corpus. The op-level path is additive under `#[cfg(feature="discover")]`.
4. Determinism over the new loop path (fixed seed ⇒ byte-identical discovery state across runs).

**Notes / risk:** high — the integration touches `Engine::run`'s dependency-ordered mutation; the
RT-01 dimension-preservation is the load-bearing correctness check. The v3 regression guard is
non-negotiable. If the P74 fork resolution proves unworkable here, the milestone pauses for a
redesign (this is the one phase that can block).

### Phase 78 — Discovery-aware fitness + calibration + ablation

**Goal:** Make the GA *explore to discover*, not only to fuzz known surface. A NEW `w_discover`
fitness dimension (isolatable for the ablation — RT-14); the v3 calibration gate extends to
discovery signals; a pre-registered ablation proves the loop earns its keep.

**Requirements:** FIT-01.

**Success criteria (observable):**
1. **FIT-01 (fitness):** a NEW `Weights` dimension `w_discover` (NOT a tightening of
   `w_surface`/`w_state` — RT-14 isolatability) — config-carried, tunable, seeded-deterministic.
   The fitness demonstrably rewards a sequence that surfaces a new operation over one that only
   re-hits known surface.
2. **FIT-01 (calibration):** the v3 calibration gate (canary-echo primary + fallback-engaged)
   extends to the discovery signals — a discovery claim that cannot be calibrated ships `Degraded`.
3. **FIT-01 (pre-registered ablation, single-reading gate — RT-05):** on a deterministic fixture
   with **N=8** planted discoverable operations, the discovery-fitness GA discovers **≥4 more**
   than the blind-exploration control at a fixed seed. **Above ⇒ PASS; below ⇒ FAILS** with a
   typed `ablation-delta-insufficient` gap (triggers P77/P78 redesign; or a milestone-level
   decision to ship passive-only v13.1). The gate admits exactly one reading.
4. The v3 determinism invariant holds over the new fitness path (fixed seed ⇒ byte-identical).

**Notes / risk:** medium — the ablation is the proof; the pre-registered threshold makes the gate
falsifiable (not vacuous). A below-threshold delta is an honest failure, not a footnote.

### Phase 79 — Honest output, safety, determinism & close

**Goal:** The shipped close-phase shape (v11 P69 / v12 P73). Findings/coverage, safety gates,
determinism, docs, security review, milestone audit.

**Requirements:** OUT-16, SEC-15 (final), BUILD-26.

**Success criteria (observable):**
1. **OUT-16:** discovered operations + inferred schemas + `EffectLink`s render across
   JSON/NDJSON/SARIF with the TWO honesty axes rendered separately (SOURCING
   `Declared`/`SpecDerived`/`Observed` + EVIDENCE-STATUS `Confirmed`/`Probed`/`Inferred`/
   `Unconfirmed`/`PolicyBlocked`/`Unavailable`); ghost-ops retained `Unconfirmed`; conflict fields
   carry `conflicted: true`; per-family discovery-coverage table renders every §9.3 status.
2. **SEC-15 (final):** state-pollution isolation; run-scoped unguessable sentinels; no captured
   token/secret/PII; destructive classes (incl. DISCOVER-07 non-idempotent probes)
   `PolicyBlocked` unless `--allow-destructive`; the discovery tree's recursive send-monopoly scan
   + `_discover_bypass_direct_send` control fire under `test-bypass`.
3. **BUILD-26:** determinism — net-free fixtures; seeded `ChaCha` + `AtomicUsize`; schema
   diff/merge order-preserving + deduped; reserved `enum_budget` partitions; cross-feature serde
   compat (constraint 8); default `cargo test` count delta vs v12 (367) documented;
   `--features discover` full suite green; `cargo test --features discover,proto-openapi,
   proto-graphql,proto-ws` regression green.
4. BUILD-25 re-verified at close: nm cfg-coverage 2/2 + cargo-tree before==after + banned-dep
   matrix (incl. the `nom`/`pest`/`lalrpop` block) + clippy == HEAD baseline (zero new).
5. Docs (README + ARCHITECTURE) refreshed with the discovery loop + scope/consent/RoE (state-
   pollution, destructive-gate, ghost-op prevention, idempotency-FP); independent security review
   PASSED; MILESTONE-AUDIT = PASS (HIGH grounding, system re-read at HEAD).

**Notes / risk:** low — standard close shape; the security review (state-pollution + ghost-op
honesty + idempotency-FP + send-monopoly over the new tree) is the load-bearing gate.

## Traceability

| Requirement   | Phase | Summary |
|---------------|-------|---------|
| DISCOVER-04   | 74 (+75 schema-aware) | `Action::Invoke` submit-class gene (synthesize→execute→harness, no new door) |
| DISCOVER-05   | 74 (type-substrate ONLY) + 77 (loop) | `SequenceOutcome` fields (P74) + PM↔ESM op-level feedback (P77 — tick here) |
| DISCOVER-06   | 74 (type guard) + 76 (full matrix) | discovery honesty (reachable/threshold/retained/anti-inference) |
| DISCOVER-07   | 76 | idempotency-FP prevention (non-idempotent ⇒ PolicyBlocked) |
| BUILD-25      | 74 (+re-verify 79) | byte-unchanged default + `discover` feature composition-only |
| DISCOVER-01   | 75 | adapter `normalize` — schema inference + type-conflict policy |
| DISCOVER-02   | 75 | adapter `correlate` — producer-consumer `EffectLink` inference |
| DISCOVER-03   | 76 | `discover` active-probe + ≥2-of-3 statistical reachability (ghost-op prevention) |
| FIT-01        | 78 | `w_discover` fitness + calibration gate + pre-registered ablation |
| OUT-16        | 79 | honest output (two-axis provenance/status + ghost-op retention) |
| SEC-15        | 76 (destructive-gate) + 79 (final) | state-pollution isolation + hygiene + send-monopoly |
| BUILD-26      | 79 | determinism + cross-feature serde + byte-unchanged re-verify |

**Coverage: 12/12 requirements mapped. ✓** (DISCOVER-05 type-substrate in P74 / loop in P77;
DISCOVER-06 type-guard in P74 / full in P76; SEC-15 destructive-gate in P76 / final in P79 —
dual-phase rows split the tick per RT-11: tick only at the phase that delivers the FULL behavior.)

---
*Milestone v13.0 roadmap — DRAFTED 2026-07-20. FOLDED: `anvil-roadmap-red-team` (2 blockers + 4
majors, HIGH confidence, HEAD-verified — RT-01 loop thesis corrected, P76 split into P76+P77) +
`anvil-requirements-interrogator` (3 blockers + 2 majors). Both gates' findings incorporated.
Pending co-driver approval.*
