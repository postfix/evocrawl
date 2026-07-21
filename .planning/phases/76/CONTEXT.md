---
phase: 76
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
milestone: v13.0
requirements: [DISCOVER-03, DISCOVER-06, DISCOVER-07, SEC-15-destructive-gate]
parent_artifacts: [.planning/ROADMAP.md, .planning/REQUIREMENTS.md, .planning/phases/74/SUMMARY.md, .planning/phases/75/SUMMARY.md, .planning/phases/75/VERIFICATION.md]
author: engineer
responsible: engineer
---

# Phase 76 — Context (Discuss)

## Goal

Ship the **honesty spine for reachability** — the active-probe discriminator that turns a
*recovered* operation into a *confirmed-reachable* one, with a pre-registered statistical bar
that prevents the two load-bearing false-positives (ghost-ops and idempotency-FP). P74 shipped
the substrate (`Action::Invoke`, `SequenceOutcome` fields, `DiscoveryProvenance`,
`OpRevealMap`); P75 shipped the pure engine (`normalize`/`correlate`/schema-aware
`synthesize`). **P76 ships the active-probe confirmation + the reserved `DiscoveryBudget` +
the idempotency classification + the full evidence-status honesty axis.** It is PURELY the
adapter `discover` surface + the budget machinery + a new async `discover_active` orchestration
in `src/evo/discover.rs` — it does NOT touch `Engine::run` (loop closure is P77), so it is
independently verifiable.

Four deliverables (each independently checkable, each mapped to a ROADMAP success criterion):

1. **DISCOVER-03 (statistical reachability)** — `discover_active(adapter, surface, policy,
   budget, harness, seed)` issues **K=3** controlled discriminator probes per candidate op
   (riding `adapter.synthesize` → `adapter.execute` → `Harness` — the v6 sanctioned path, NO
   new send-class). `reachable=true` requires **≥2-of-3 identical non-empty echoes** of a
   run-scoped unguessable token (minted via the shipped `TaintGen`). Single-observation NEVER
   confirms (ghost-op prevention, FP mode #1). `DiscoveryPolicy.enum_budget` is decremented by
   a reserved `DiscoveryBudget` type (RT-13) that NEVER draws from the shared detect budget
   (overdraw ⇒ `PolicyBlocked`; invariant: detect-budget untouched).
2. **DISCOVER-07 (idempotency-FP prevention, FP mode #4)** — confirmation probes against
   non-idempotent/mutating ops are classified by HTTP method (POST/PUT/PATCH/DELETE per RFC
   7231 §4.2.2; GraphQL `mutation`/`subscription`; WS egress) ⇒ `PolicyBlocked` (never probed,
   never a false `Confirmed`). Only read-only idempotent ops (GET/HEAD/OPTIONS; GraphQL
   `query`) use the K=3 active-probe safely.
3. **DISCOVER-06 (full honesty matrix)** — `reachable=true` only post-≥2-of-3 threshold;
   inferred schema evidence-status `Inferred`; ghost-ops retained `Unconfirmed` (never
   dropped); anti-inference `DiscoveryProvenance` guard carries (no `TraceInferred`); a new
   typed `DiscoveryEvidence` axis (Confirmed/Probed/Inferred/Unconfirmed/PolicyBlocked/
   Unavailable) carried as a cfg-gated field on `RecoveredOperation`, orthogonal to SOURCING.
4. **SEC-15 (destructive-gate + state-pollution isolation)** — non-idempotent confirmation
   probes are `PolicyBlocked` (the destructive-gate for the repeated-trial discriminator); the
   `DiscoveryBudget` is reserved (no detect-budget starvation); the discriminator token is
   run-scoped unguessable + transient (never leaks into findings); a firing test asserts no
   cross-sequence contamination (fresh `DiscoveryBudget` per call + fresh seed ⇒ fresh token ⇒
   a prior-sequence token cannot match).

## The seam tension (load-bearing design note — NOT a fork)

`ProtocolAdapter::discover(surface, policy)` is **synchronous + pure** by the §9.2 contract
(`src/protocol/mod.rs:18-24`: "the recovery/transform methods discover/import/normalize/
synthesize/mutate/correlate are synchronous and pure; only `execute` performs I/O"). Its
signature carries NO `Harness`. So the trait `discover` method itself CANNOT issue probes —
that would break the purity contract + require either an async trait method or a harness
threaded through the signature (both are contract changes P76 must NOT make).

**Resolution (no fork — follows the v6 `enrich_surface`/`confirm_reachable` precedent):**
- The trait `discover(surface, policy)` stays pure: it recovers candidate operations from the
  surface (the existing P35/P36/P37 behavior, `reachable=false`, evidence-status
  `Unconfirmed`). This is the §9.2 contract, unchanged.
- The active-probe confirmation is a NEW **async free function** `discover_active(...)` in
  `src/evo/discover.rs` (discover-gated), sibling to the shipped async `realize_invoke`. It
  CALLS `adapter.discover(surface, policy)` to get candidates, then issues K=3 probes per
  candidate via a `probe_with_token` helper that rides `adapter.synthesize` →
  `adapter.execute` → `Harness` (the sanctioned path — NO new send-class, NO new Harness door).
- This matches how the shipped `OpenApiAdapter::enrich_surface` (async, takes `&Harness` +
  `allow_active_probe`) wraps the pure `recover_from_surface` + calls `confirm_reachable`. P76
  generalizes that pattern across all three adapters behind one `discover_active` entry point.

The requirement text "`discover(surface, policy)` issues K=3 probes" is honored by the
`discover_active` orchestration that consumes `discover`'s output — the *discover path* issues
the probes; the trait *method* stays pure (the architectural truth). This is the same layering
P75 used (`normalize` pure trait method + the engine in `discover.rs`).

## Contract (from ROADMAP — the acceptance bar)

The 4 observable success criteria (each independently checkable):

1. **DISCOVER-03 (statistical reachability):** a fixture where K=3 probes all echo the minted
   token ⇒ `reachable=true` + `Confirmed`; a fixture where only 1-of-3 echoes ⇒
   `reachable=false` + `Probed` (partial); a ghost-op fixture (0 echoes) ⇒ `reachable=false` +
   `Unconfirmed`, **retained** (never dropped). A single probe that echoes once ⇒ NOT
   `Confirmed` (single-observation never confirms). `DiscoveryBudget` overdraw ⇒ `PolicyBlocked`
   + the detect budget is untouched (invariant test).
2. **DISCOVER-07 (idempotency-FP):** a POST/PUT/PATCH/DELETE candidate (and a GraphQL
   `mutation`, and a WS op) ⇒ `PolicyBlocked`, never probed, never a false `Confirmed`/`
   EffectLink`. A GET/HEAD/OPTIONS candidate (and a GraphQL `query`) ⇒ uses K=3 safely.
3. **DISCOVER-06 (full honesty matrix):** the typed `DiscoveryEvidence` axis renders every
   status; `Confirmed` needs the ≥2-of-3 witness; ghost-ops retained `Unconfirmed`; anti-
   inference guard carries (no `TraceInferred` provenance or evidence variant); `Unavailable`
   when no discovery source.
4. **SEC-15 (destructive-gate + isolation):** the destructive-gate fires for non-idempotent
   probes; the `DiscoveryBudget` is reserved (detect budget untouched — firing invariant test);
   the discriminator token is transient (no token string in returned ops — hygiene test); no
   cross-sequence contamination (fresh budget + fresh seed ⇒ fresh token).

## Substrate consumed (shipped — P74 + P75 + v6 + v8)

- **`src/protocol/mod.rs`** (proto-gated) — `ProtocolAdapter` trait (`discover`/`execute` +
  default-empty stubs); `DiscoveryPolicy { allow_active_probe, enum_budget }`;
  `RecoveredOperation { adapter, id, method, endpoint, evidence, reachable, #[cfg(discover)]
  provenance, #[cfg(discover)] inferred_schema }`; `ExecutableMessage { adapter, endpoint,
  method, body }`; `ProtocolObservation { endpoint, status, body }`; closed
  `DiscoveryProvenance` (Declared/SpecDerived/Observed/Inferred/Probed — NO TraceInferred).
- **`src/evo/discover.rs`** (discover-gated) — `realize_invoke(gene, adapter, harness)` (the
  async synthesize→execute→harness realization; P76's `probe_with_token` is its
  discriminator-probe sibling); `parse_op_ref`; `OpRevealMap`; the P75 schema engine
  (`InferredType`/`InferredSchema`/`correlate_observations`/`schema_derived_bindings`).
- **`src/evo/default_executor.rs`** — `TaintGen { new(seed), next_marker(source),
  mint_markers(seed) }`: the shipped run-scoped unguessable-sentinel minter (pure function of
  `(seed, index)`, 32-hex high-entropy tail). REUSED for the discriminator token (the same
  discipline P75's correlate sentinel + v8/v12 OAST markers use).
- **`src/detect/harness.rs`** — `EnumBudget { new(max), remaining(), try_spend_one() }` (the
  reserved-partition precedent P76's `DiscoveryBudget` mirrors); `Harness` doors
  `replay_as`/`inject_json_read`/`ws_send` (the sanctioned egress); `HarnessResult { status,
  body, ... }`; the destructive-method gate (`DESTRUCTIVE_METHODS = POST/PUT/PATCH/DELETE`).
- **`src/protocol/{openapi,graphql,ws}.rs`** (proto-gated) — the three adapters, each with a
  P75 `normalize`/`correlate`/`synthesize` override (cfg-gated). Their trait `execute` is
  currently the default-empty stub — P76 adds the real `execute` override (cfg-gated) so the
  discriminator probe actually reaches the harness.

## Locked constraints (carried — non-negotiable)

1. **Byte-unchanged default**: all new code behind the off-by-default `discover` feature;
   zero new crate; `cargo tree -e no-dev` default sha256 MUST stay
   `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34` (the P74/P75 value).
   Every edit to an always-compiled file (`RecoveredOperation`) is `#[cfg]`-gated; the new
   `DiscoveryEvidence` field is `#[serde(default)]` (RT-03 — a proto-only reader tolerates it).
2. **Send-monopoly ONE chokepoint extend-never-bypass**: the discriminator probe rides
   `adapter.synthesize` → `adapter.execute` → `Harness` (the v6 path, the same one
   `realize_invoke` rides). NO new send-class, NO new Harness door, NO `reqwest`/client/socket
   token in the new code. The `src/evo/**` + `src/protocol/**` recursive send-monopoly scan
   already covers `discover.rs` + the adapter files (PATH-AWARE since P74); the
   `_discover_bypass_direct_send` + per-adapter `_bypass_direct_send` controls fire under
   `--features test-bypass`.
3. **Black-box/read-safe; destructive opt-in** — the K=3 discriminator runs ONLY against
   idempotent read ops; non-idempotent probes are `PolicyBlocked` (DISCOVER-07's whole point).
4. **Statistical bar**: K=3, ≥2-of-3 identical non-empty echo of a run-scoped unguessable
   token. Single-observation NEVER confirms.
5. **Two honesty axes (SOURCING + EVIDENCE-STATUS)** — orthogonal; `Confirmed` needs the
   ≥2-of-3 witness (the new `DiscoveryEvidence::Confirmed`).
6. **State-pollution isolation** — fresh `DiscoveryBudget` per `discover_active` call + run-
   scoped unguessable discriminator token (fresh seed ⇒ fresh token ⇒ no cross-sequence match).
7. **Determinism** — seeded (the `seed` arg to `discover_active`); the K=3 trials are
   deterministic given canned responses (the verdict is a pure function of the echoes).
8. **Cross-feature serde compat** (carries) — the new `evidence_status` field is
   `#[serde(default)]`.

## Resolved forks (none new in P76)

- `[FORK:discovery-representation]` → hybrid (P74). Not touched.
- `[FORK:reveal-machinery]` → option (a) parallel `OpRevealMap` (P74). Realized in P77.
- The **seam tension** (sync/pure `discover` vs. the active-probe I/O) is NOT a fork — it is
  resolved by layering (pure trait method + async `discover_active` free fn), following the
  shipped `enrich_surface`/`confirm_reachable` precedent. Recorded here for traceability.

## Recorded decisions (documented, NOT forks)

```yaml
decision:
  id: P76-statistical-bar
  resolved_to: K-3-trials-ge2-of-3-identical-echo
  evaluator: self
  basis: |
    The pre-registered statistical bar (interrogator B2 / REQUIREMENTS constraint #4):
    discover_active issues exactly K=3 discriminator probes per candidate; reachable=true
    requires >=2 of those 3 to return a non-empty response body that contains the EXACT
    minted run-scoped token (containment of the full high-entropy TaintGen marker — a
    32-hex-tail token cannot be a coincidence match). 1 echo => Probed (partial); 0 =>
    Unconfirmed (ghost-op). A single trial that echoes is 1-of-1 < 2 => NOT Confirmed
    (single-observation never confirms). The threshold is fixed (not tunable) so the bar
    is falsifiable, not vacuous.
  consts: { K_TRIALS: 3, CONFIRM_THRESHOLD: 2 }

decision:
  id: P76-idempotency-classification
  resolved_to: RFC-7231-4.2.2-safe-methods-only
  evaluator: self
  basis: |
    DISCOVER-07: the K=3 repeated-trial discriminator is only safe for read-only IDEMPOTENT
    ops (re-issuing does not change state). Per RFC 7231 §4.2.2 the safe methods are
    GET/HEAD/OPTIONS (and TRACE, treated as read). POST/PUT/PATCH/DELETE are MUTATING
    (state-changing) — even though PUT/DELETE are HTTP-idempotent, re-issuing them K=3 times
    mutates state 3x (a one-time-state endpoint would corrupt). So the classification gate
    is "safe read method" (GET/HEAD/OPTIONS/TRACE), NOT "HTTP-idempotent". GraphQL: `query`
    => safe; `mutation`/`subscription` => mutating. WS: a WS frame send is write-ish egress
    (per the ws capability report) => mutating (PolicyBlocked). Unknown method =>
    conservative => mutating (PolicyBlocked). This tightens SEC-15's destructive-gate for
    the repeated-trial discriminator specifically.
  safe_methods: [GET, HEAD, OPTIONS, TRACE]

decision:
  id: P76-discovery-budget
  resolved_to: reserved-partition-mirroring-EnumBudget
  evaluator: self
  basis: |
    DiscoveryBudget wraps DiscoveryPolicy.enum_budget as a runtime Arc<AtomicUsize> reserved
    partition (mirrors src/detect/harness.rs::EnumBudget). try_spend_one() decrements it; an
    exhausted partition yields DiscoveryBudgetExhausted (the caller marks the op PolicyBlocked
    + stops probing). It is a SEPARATE counter from the shared detect budget + from EnumBudget
    — discovery probing can NEVER starve XSS/IDOR/BOLA detection (the non-starving guarantee
    is a mechanism, RT-13). max==0 => unlimited (never decremented). Built fresh per
    discover_active call (no cross-sequence carry).
```

## Net-free test discipline

All fixtures feed canned `ProtocolObservation`s via a **test-only stub adapter** (a
`ProtocolAdapter` impl whose `execute` returns canned echoes) — no live HTTP/WS. The pure
helpers (`reachability_verdict`, `classify_probe`, `mint_discriminator_token`,
`DiscoveryBudget`) are tested directly. The `discover_active` orchestration is tested end-to-
end via the stub adapter (K=3 probes issued, ≥2-of-3 ⇒ Confirmed, ghost-op ⇒ Unconfirmed
retained, non-idempotent ⇒ PolicyBlocked, budget overdraw ⇒ PolicyBlocked, no token leak).
Determinism: fixed seed + canned echoes ⇒ byte-identical verdicts across runs.

## Non-goals (explicitly OUT of P76)

- **DISCOVER-05 loop closure** (PM↔ESM op-level feedback) — P77. P76 does NOT touch
  `Engine::run`.
- **OUT-16** (rendering the two axes in JSON/NDJSON/SARIF + per-family coverage table) — P79.
  P76 adds the typed `DiscoveryEvidence` field; P79 renders it.
- **SEC-15 final** (the close-phase security review + the full state-pollution audit) — P79.
  P76 ships the destructive-gate + reserved-budget + run-scoped-token isolation mechanisms.
- soap/grpcweb/asyncapi `execute`/`discover` active-probe (NOT a v13 req — keep default-empty).
