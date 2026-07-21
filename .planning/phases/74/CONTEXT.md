---
phase: 74
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: true
milestone: v13.0
author: Phase74Runner
responsible: engineer
requirements: [DISCOVER-04, DISCOVER-05, DISCOVER-06, BUILD-25]
parent_artifacts: [.planning/ROADMAP.md, .planning/REQUIREMENTS.md]
---

# Phase 74 — Context (Discuss)

## Goal

Land the **type-level discovery substrate** for v13.0 — the foundation that P75 (schema
inference), P76 (active-probe), and P77 (op-level loop closure) build on — with **NO real
discovery logic yet**. Four deliverables, all behind a new off-by-default `discover` feature:

1. `Action::Invoke` — a new submit-class gene variant (DISCOVER-04 gene).
2. `SequenceOutcome` discovery-field extension (DISCOVER-05 type-substrate ONLY; loop closure
   is P77 — do NOT tick DISCOVER-05's loop behavior here).
3. `DiscoveryProvenance` — a closed anti-inference type guard with NO `TraceInferred` variant
   (DISCOVER-06 type guard; the full honesty matrix is P76).
4. The `discover` feature gate + the reveal-machinery decision (BUILD-25 + RT-01).

Everything compiles green under `default` (byte-unchanged) and under `--features discover`.

## Substrate consumed (v1–v12, shipped)

- **`src/evo/gene.rs`** — `ElementRef(pub String)` (opaque key); `Action` enum
  (TypeText/Click/Select/Upload/Submit); `Gene { element_ref, action, value }`; `Sequence`
  with `enforce_submit_last` (stable partition by `is_submit`).
- **`src/evo/execute.rs`** — `SequenceOutcome` (7 v3 fields, derives
  Debug/Clone/Default/PartialEq/Serialize/Deserialize); `Executor` trait; `EchoExecutor` stub.
- **`src/evo/deps.rs`** — `RevealMap` trait (`revealed_by(&Gene) -> Vec<ElementRef>`,
  1-dimensional trigger→revealed); `NoReveal`, `StaticRevealMap`, `ObservedRevealMap`.
- **`src/evo/mod.rs`** — `dependency_ordered` (HARDCODES `Action::TypeText` for revealed
  elements — line 144); `mutate`; `Engine::run`; `canonical_key` (uses `{:?}` on Action).
- **`src/protocol/mod.rs`** (proto-gated) — `ProtocolAdapter` trait with default-empty stubs
  (`discover`/`import`/`normalize`/`synthesize`/`mutate`/`correlate` + `execute`→Harness);
  `RecoveredOperation { adapter, id, method, endpoint, evidence: Vec<String>, reachable }`;
  `ExecutableMessage`; `ProtocolObservation`; `EffectLink { producer, consumer, identifier }`;
  `DiscoveryPolicy`.
- **`src/detect/harness.rs`** — the ONE send chokepoint (scope→method→destructive→budget→rate).
  Adapters call it via `execute()`; no adapter reaches a client directly.
- **`src/surface.rs`** — `FlowSource { Declared, SpecDerived }` (v12's anti-inference guard;
  NO `TraceInferred` variant). `DiscoveryProvenance` is the discovery-tree analog.
- **`src/capability.rs`** — the 7-status honesty lattice (unchanged).
- **`Cargo.toml`** — the `[features]` table precedent: `multistep = ["bizlogic", "authvuln"]`
  composes over shipped features; zero new crate. `discover` follows the same pattern.

## Design fork resolved (RT-01)

### [FORK:reveal-machinery] → Option (a): parallel `OpRevealMap`

**Decision:** add a PARALLEL op-level reveal map keyed by
`(producer_op_ref, identifier) → consumer_op_ref`, with a new `dependency_ordered_op`
function that emits `Invoke` consumer genes. The existing element-level `RevealMap` +
`dependency_ordered` are left byte-unchanged.

```yaml
decision:
  id: FORK:reveal-machinery
  resolved_to: option_a_parallel_OpRevealMap
  evaluator: self  # Phase 74 discuss (in-band, implementation fork — not a contract fork)
  options:
    a: parallel_OpRevealMap_keyed_by_(producer_op_ref,identifier)->consumer_op_ref
       + dependency_ordered_op emitting Invoke genes with identifier-scoped bindings
    b: generalize_RevealMap::revealed_by_to_return_Vec<Reveal{element,action,binding_source}>
  chosen: a
  basis: |
    1. PRESERVES v3 byte-identical: no signature change to RevealMap::revealed_by ⇒
       the v3 dependency_ordered path + its existing tests stay byte-identical under default.
       Option (b) changes the trait's return type ⇒ every impl + every call site changes ⇒
       risk of incidental codegen drift even under cfg.
    2. MATCHES the 3-D shape: EffectLink is {producer, consumer, identifier} — a map keyed
       by (producer_op_ref, identifier) → consumer_op_ref is the natural 3-D edge. Option
       (b) would have to encode the identifier into binding_source, which is awkward and
       lossy (the identifier is a NAME, not a binding source).
    3. CLEANLY ADDITIVE: a new trait + a new function, both cfg-gated. The v3 path
       (dependency_ordered emitting TypeText) and the op path (dependency_ordered_op emitting
       Invoke) coexist; P77's Engine::run wiring chooses which to call.
    4. IDENTIFIER-PRESERVING by construction: the key carries the identifier, so the RT-01
       dimension-preservation test (P77) can assert two distinct identifier-scoped edges
       from one producer without any extra machinery.
  rejected:
    b: generalizing RevealMap changes the trait signature for every impl (NoReveal,
       StaticRevealMap, ObservedRevealMap) + the v3 dependency_ordered caller — higher risk
       of incidental codegen drift; the identifier dimension doesn't fit the Reveal struct
       cleanly.
```

The chosen trait is **DECLARED** in P74 (compiles, stub impls: `NoOpRevealMap` +
`StaticOpRevealMap`); **REALIZED** in P77 (Engine::run wiring). The `dependency_ordered_op`
function is declared + unit-tested in P74 (it's pure + deterministic).

## DISCOVER-04 — Invoke gene + schema-blind realization

### Gene shape

- `Action::Invoke` — `#[cfg(feature = "discover")]` variant; `is_submit()` returns true
  (submit-class: sorts last alongside `Action::Submit`).
- `ElementRef` for an Invoke gene: `"op:<adapter>:<op-id>"` (e.g. `"op:openapi:GET /users/{id}"`).
  The GA treats it as an opaque key (unchanged).
- `Gene::value` for an Invoke gene: serialized bindings (JSON object string, e.g.
  `{"id":"42"}`). Schema-blind in P74 (explicit bindings only); P75's `normalize` makes
  `synthesize` draw bindings from the inferred schema.

### Producer-before-consumer sub-invariant (RT-08)

Within the submit tier, a producer-op Invoke must precede its consumer-op Invoke. P74 ships
a **reject test** — `Sequence::submit_producer_before_consumer_holds(&OpRevealMap)` — that
checks no consumer Invoke precedes its producer Invoke. It is NOT wired into
`enforce_submit_last` (that's a stable-partition by is_submit only); the reject test is a
separate invariant check, unit-tested in P74. P77's loop closure must satisfy it.

### Realization (schema-blind, RT-04)

`realize_invoke(gene, adapter, harness)`:
1. Parse the gene's `element_ref` → `(adapter_id, op_id)`.
2. Build a `RecoveredOperation` stub for `op_id` (P75 uses the real recovered op).
3. Parse the gene's `value` (JSON bindings) → `Vec<(String, String)>`.
4. Call `adapter.synthesize(op, &bindings)` → `Option<ExecutableMessage>`.
5. If `Some(msg)`, call `adapter.execute(&msg, &harness)` → `Vec<ProtocolObservation>`.

**No new send-class / no new Harness door** — rides the v6 adapter→harness path verbatim. A
net-free fixture asserts the `ExecutableMessage` reaches the harness door (the adapter's
`execute` is called with the synthesized message); no `reqwest` token on a live line in the
new tree (the discover send-monopoly scan fires under `test-bypass`).

## DISCOVER-05 — type-substrate ONLY (loop closure is P77)

`SequenceOutcome` gains three `#[cfg(feature = "discover")]` fields:
- `recovered_ops: usize` — count of recovered operations this sequence surfaced.
- `inferred_schemas: usize` — count of inferred parameter schemas.
- `correlated_links: Vec<EffectLink>` — correlated producer-consumer edges.

Each carries `#[serde(default, skip_serializing_if = "is_default")]` (RT-03 cross-feature
compat: a default reader tolerates absent fields; a discover writer omits them when default
⇒ byte-identical to v12 when no discovery surfaced). `Default for EffectLink` added for
hygiene regardless. Default-build `SequenceOutcome` is byte-identical to v12 (the fields
don't exist under default). **DISCOVER-05's loop behavior is NOT ticked here** — P77 wires
the PM↔ESM op-level feedback.

## DISCOVER-06 — type guard (full matrix is P76)

`DiscoveryProvenance` — a closed enum (NO `TraceInferred` variant), the discovery-tree's
analog of v12's `FlowSource`:
- `Declared` — user-declared (future `--discover-spec`).
- `SpecDerived` — recovered from a machine-readable spec (OpenAPI/GraphQL introspection).
- `Observed` — inferred from observed traffic (DISCOVER-01 `normalize`).
- `Inferred` — inferred by correlation/heuristics (DISCOVER-02 `correlate`).
- `Probed` — confirmed by a controlled discriminator probe (DISCOVER-03 `discover`).

NO `TraceInferred` variant — the anti-inference hard rule: a black-box crawler cannot gather
normal-behavior traces, so a trace-inferred state machine can never become a probe target.
Carried as a typed field alongside `RecoveredOperation.evidence` (which stays a free-form
`Vec<String>`). Firing test: a probe target whose provenance would be `TraceInferred` is
rejected at the boundary (the type system forbids it — no such variant exists; the test
asserts the enum has exactly 5 variants and no `TraceInferred`).

## BUILD-25 + send-monopoly (RT-10/RT-12)

- **`discover` feature** declared in `Cargo.toml`: `discover = ["proto-openapi",
  "proto-graphql", "proto-ws"]` — composition-only over shipped features; **zero new crate**
  (oas3 + reqwest-websocket are already optional under their respective proto features;
  GraphQL needs no crate). Mirrors the `multistep = ["bizlogic", "authvuln"]` precedent.
- **`cargo tree -e no-dev` default sha256 == v12 HEAD `a7753795…`** — captured BEFORE changes
  (`a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34`), re-verified after.
- **Action match-arm audit (RT-10):** EVERY `match` on `Action` is audited; the `Invoke` arm
  is `#[cfg(feature = "discover")]`-gated consistently. Sites:
  - `Action::is_submit()` (gene.rs) — `matches!` extended under cfg.
  - `EchoExecutor::evaluate` (execute.rs) — match arm added under cfg.
  - `DefaultExecutor::evaluate` (default_executor.rs) — match arm added under cfg.
  - `action_wire` (sidecar_executor.rs) — match arm added under cfg (returns a sentinel;
    the sidecar never receives an Invoke gene — it's a DOM-irrelevant action).
  - `canonical_key` (mod.rs) — uses `{:?}` (Debug derive handles Invoke; no match arm needed).
- **`nm` cfg-coverage gate (2/2 form):** `tests/discover_cfg_coverage.rs` asserts the default
  rlib has NO `discover`-only symbols (e.g. `OpRevealMap`, `realize_invoke`,
  `dependency_ordered_op`, `DiscoveryProvenance`); the negative control builds
  `--features discover` and asserts they ARE present.
- **`tests/sec_regression.rs` required-file set extended (PATH-AWARE):** the evo scan's
  required-files list adds `discover.rs`; a per-module control assertion verifies
  `_discover_bypass_direct_send` exists in the scanned discover tree. The control FIRES
  under `--features test-bypass`.
- **Default `cargo test` count delta vs v12 (367)** documented; `--features discover`
  compiles + tests green.

## Non-goals

- Real discovery logic (normalize/correlate/discover active-probe) — P75/P76.
- Schema-aware synthesize (P75 makes P74's schema-blind realization schema-aware).
- Op-level loop closure in `Engine::run` (P77 — DISCOVER-05's loop behavior ticks there).
- `w_discover` fitness dimension (P78).
- Honest output rendering (P79).

## Net-free fixture

The realization fixture uses an in-process stub `ProtocolAdapter` (no network): its
`synthesize` returns an `ExecutableMessage` with the parsed bindings; its `execute` records
the message it received (proving the synthesized message reached the adapter→harness boundary)
without issuing a real request. The stub's `execute` calls the real `Harness` door
(`inject_json` / form-submit) against a loopback fixture server OR short-circuits with a
recorded observation — the test asserts the message PATH, not the network byte.
