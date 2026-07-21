---
phase: 75
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
milestone: v13.0
requirements: [DISCOVER-01, DISCOVER-02, DISCOVER-04-schema-aware]
parent_artifacts: [.planning/ROADMAP.md, .planning/REQUIREMENTS.md, .planning/phases/74/SUMMARY.md, .planning/phases/74/VERIFICATION.md]
author: engineer
responsible: engineer
---

# Phase 75 — Context (Discuss)

## Goal

Implement the **discovery engine** — the two pure, synchronous `ProtocolAdapter` methods that
turn observed traffic into operation/schema/dependency facts, and the schema-aware upgrade of
`synthesize`. P74 shipped the *substrate* (`Action::Invoke`, `SequenceOutcome` discovery
fields, `DiscoveryProvenance`, `OpRevealMap`, the `discover` feature); P75 ships the *logic*
that runs on it. Everything is `#[cfg(feature="discover")]`-gated; default stays
byte-unchanged.

Three deliverables:

1. **DISCOVER-01 (`normalize`)** — infer `RecoveredOperation`s + parameter schemas from
   observed responses: diff/merge across N observations of the same endpoint (common keys =
   required; rare = optional, **retained not dropped**), hand-rolled type detection
   (uuid/email/ipv4/int/string over `serde_json::Value` — NO grammar crate), the **RT-06
   type-conflict policy** (stricter-confidence-wins + `conflicted: true` marker), and ghost-
   parameter handling. Provenance `Observed`/`Inferred` on every emitted fact.
2. **DISCOVER-02 (`correlate`)** — infer `EffectLink { producer, consumer, identifier }` from a
   batch of observations via RESTler-style black-box producer-consumer matching, with run-
   scoped unguessable sentinel discipline (a stale marker cannot produce a false edge — kills
   order-dependency FP, mode #2).
3. **DISCOVER-04 schema-aware `synthesize` (RT-04 layering)** — P74's schema-blind `synthesize`
   becomes schema-aware: it draws bindings from the inferred schema. A fixture asserts an
   `Invoke` gene for a discovered op synthesizes a valid `ExecutableMessage` with schema-
   derived bindings.

## Contract (from ROADMAP — the acceptance bar)

The 5 observable success criteria (each independently checkable):

1. **DISCOVER-01 (normalize):** feed N canned responses ⇒ assert inferred op + schema
   (required vs optional + types); AND a conflict-pair fixture asserting the documented RT-06
   resolution. Provenance `Observed`/`Inferred`.
2. **DISCOVER-02 (correlate):** feed a canned `POST /users` → `GET /users/{id}` pair (the
   identifier is a run-scoped unguessable sentinel) ⇒ assert the `EffectLink`.
3. **DISCOVER-04 (schema-aware synthesize, RT-04):** an `Invoke` gene for a discovered op
   synthesizes a valid `ExecutableMessage` with schema-derived bindings.
4. openapi/graphql/ws implement normalize/correlate/schema-aware-synthesize under
   `#[cfg(feature="discover")]`; soap/grpcweb/asyncapi keep default-empty stubs (NOT a v13 req).
5. **Per-adapter firing negative controls:** inferred schema/edge ABSENT under a mismatched/
   empty fixture (not just present under the positive), AND the conflict policy applied
   correctly.

## Substrate consumed (shipped — P74 + v6)

- **`src/protocol/mod.rs`** (proto-gated) — `ProtocolAdapter` trait with default-empty stubs
  for `normalize`/`correlate`/`synthesize` (lines 215-256); `ProtocolObservation { endpoint,
  status, body }`; `RecoveredOperation { adapter, id, method, endpoint, evidence, reachable,
  #[cfg(discover)] provenance }`; `EffectLink { producer, consumer, identifier }`;
  `ExecutableMessage { adapter, endpoint, method, body }`; the closed `DiscoveryProvenance`
  enum (Declared/SpecDerived/Observed/Inferred/Probed — **NO TraceInferred**, RT-07).
- **`src/evo/discover.rs`** (discover-gated) — `realize_invoke` (schema-blind in P74; P75
  makes `synthesize` schema-aware so `realize_invoke` becomes schema-aware by delegation),
  `parse_op_ref`, `OpRevealMap` + `StaticOpRevealMap`.
- **`src/evo/default_executor.rs`** — `TaintGen { new(seed), next_marker(source),
  mint_markers(seed) }`: the shipped run-scoped unguessable-sentinel minter (pure function of
  `(seed, index)`, 32-hex high-entropy tail). REUSED for the correlate sentinel discipline.
- **`src/protocol/{openapi,graphql,ws}.rs`** (proto-gated) — the three adapters: `OpenApiAdapter`,
  `GraphQlAdapter`, `WsAdapter`, each `#[derive(Debug, Default)]` zero-state structs that
  override `capability_id`/`report_capability`/`discover`/`import` (+ ws has a separate
  `normalize(direction, frame) -> WsMessage` WS-01 frame classifier, distinct from the trait
  `normalize`). Their `normalize`/`correlate`/`synthesize` are currently the trait's default
  empty stubs — P75 overrides them under `#[cfg(feature="discover")]`.

## Locked constraints (carried — non-negotiable)

1. **Byte-unchanged default**: all new code behind the off-by-default `discover` feature;
   zero new crate; `cargo tree -e no-dev` default sha256 MUST stay
   `a7753795b130fcedf4d01ed4c55d0acccba70f739669c5faa04910406e0c6f34` (the P74 value).
2. **Send-monopoly ONE chokepoint**: `normalize`/`correlate`/`synthesize` are PURE (no I/O —
   the §9.2 contract); they NEVER call the harness or any client. Only `execute` does I/O
   (unchanged).
3. **Black-box/read-safe**: these methods are passive (no probes; P76 does active-probe).
4. **Discovery honesty (two axes)**: inferred schema → evidence-status `Inferred` + provenance
   `Observed`/`Inferred`, NEVER `Confirmed` without a witness (P76's job).
5. **Anti-inference type guard carries** (closed `DiscoveryProvenance` — no TraceInferred).
6. **State-pollution isolation**: run-scoped unguessable sentinels for diff/merge + correlate.
7. **Determinism**: schema diff/merge is order-preserving + deduped (fixed seed + canned
   responses ⇒ byte-identical schema state; EVO-03 carries).
8. **Cross-feature serde compat** (carries from P74).

## Resolved forks (none new in P75)

- `[FORK:discovery-representation]` → hybrid (opaque ElementRef genome + schema-aware adapter)
  — **P75 delivers the schema-aware adapter half**: `synthesize` uses the inferred schema.
- `[FORK:reveal-machinery]` → option (a) parallel `OpRevealMap` (P74). **Not touched in P75**
  (realized in P77).

## The type-conflict policy (RT-06) — a documented decision, NOT a fork

```yaml
decision:
  id: RT-06-type-conflict-policy
  resolved_to: stricter-confidence-wins-plus-conflicted-marker
  evaluator: self
  basis: |
    On a per-field type conflict across observations of the same endpoint, prefer the
    STRICTER inference confidence in the lattice uuid > email > ipv4 > int > string (string is
    the catch-all / weakest), AND set the field's `conflicted: true` marker so OUT-16 renders
    the field as type-inconsistent (the analyst sees the inference is not clean). A conflict
    is ANY type difference (even uuid-vs-string): the field's type is inconsistent across
    observations, and the stricter type is the higher-confidence guess. This is documented
    (REQUIREMENTS.md DISCOVER-01) not a fork (no contract alternative was on the table).
  lattice_rank: { uuid: 0, email: 1, ipv4: 2, int: 3, string: 4 }  # lower = stricter
```

## Net-free test discipline

All fixtures feed canned `ProtocolObservation`s (no live HTTP / WS). The correlate sentinel
discipline is exercised by `TaintGen`-minted run-scoped sentinels embedded in the canned
responses (a fresh seed ⇒ a fresh unguessable marker; a stale/different seed's marker cannot
match ⇒ no false edge — the negative control).

## Non-goals (explicitly OUT of P75)

- DISCOVER-03 (active-probe `discover` ≥2-of-3 reachability) — P76.
- DISCOVER-05 loop closure (PM↔ESM op-level feedback) — P77.
- DISCOVER-06 full honesty matrix (Confirmed needs a witness) — P76.
- DISCOVER-07 idempotency-FP — P76.
- soap/grpcweb/asyncapi normalize/correlate (NOT a v13 req — keep default-empty stubs).
- Wiring normalize/correlate into `Engine::run` — P77.
