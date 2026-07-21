# Requirements: EvoCrawl (Rust) — v13.0 Evolutionary API/schema operation discovery

Milestone type: **brownfield build** on the shipped v1.0–v12.0 foundation. Close the loop between
the v3 evolutionary GA (interaction-sequence search) and the v6 protocol-recovery adapters
(OpenAPI/REST, GraphQL, WebSocket) so the crawler **discovers new operations and their parameter
schemas by evolving against the recovered protocol surface, and feeds those discoveries back into
the frontier** — a GA ↔ recovery loop. Reuses — unchanged — the v3 GA core (`Gene`/`Sequence`/
`Population`, the PM↔ESM reveal loop's *machinery shape* from P17), the v6 `ProtocolAdapter`
contract (§9.2 `discover`/`import`/`normalize`/`synthesize`/`mutate`/`correlate` +
`RecoveredOperation`/`EffectLink`/`DiscoveryPolicy`), the one gated `Harness`, the v3
`SequenceOutcome` observation vector, the v3 `Weights` fitness table, and the §9.3 honest
capability lattice. ONE new off-by-default feature; **zero new crates in any graph**;
single-static-musl default byte-unchanged; honest §9.3 coverage + per-family firing negative
control.

**Corrected loop thesis (red-team fold, RT-01):** the PM↔ESM loop IS wired at P17 — but only at
the **element-ref level**: `dependency_ordered` (`src/evo/mod.rs:133`) inserts a hardcoded
`Action::TypeText` gene for each element a `RevealMap` (`src/evo/deps.rs`) names, where
`RevealMap::revealed_by` returns `Vec<ElementRef>` (ONE dimension: trigger→revealed). v13 does
NOT "only widen what it carries" — closing the loop at the **operation level** requires substrate
work: (a) a reveal dimension that carries the producer→consumer **identifier** (`EffectLink` is
3-dimensional: producer/consumer/identifier; the 1-D RevealMap drops it), and (b) an
`Invoke`-emitting dependency-ordered pass (the shipped one emits `TypeText`, never `Invoke`).
That substrate lands in P74 + P77 (see roadmap), not as a free reuse.

**Explicitly OUT of v13.0 (co-driver, LOCKED at kickoff):** trace-inferred state machines as
probe targets (anti-inference hard rule carries from v11/v12 — a black-box crawler cannot gather
normal-behavior traces; v13 learns *operations/schema/dependencies*, never a state machine it
then probes). Race/TOCTOU stays out (deferred cluster). Destructive Firm-witness persistence
readback stays out (v12.x item).

**Research grounding:** `.planning/research/v13/` (prior-art scan: RESTler ISSTA'19 grammar/
producer-consumer model; sequence-learning + schema-inference-from-traffic techniques; the four
FP modes — ghost-ops, order-dependency FP, state-pollution, idempotency-FP — with preventions;
the grammar-vs-sequence-vs-hybrid design fork). Source-cited; code-verified at HEAD against
`src/evo/**`, `src/protocol/**`, `src/detect/harness.rs`, `src/capability.rs`, `src/state.rs`.

## Resolved design forks (recorded — not deferred)

```yaml
# Resolved at milestone-intent (requirements-interrogator gate B1 / red-team RT-09)
decision:
  id: FORK:discovery-representation
  resolved_to: hybrid-opaque-genome-schema-aware-adapter
  evaluator: anvil-requirements-interrogator + anvil-roadmap-red-team
  basis: |
    A discovered operation enters the genome as ONE opaque ElementRef
    ("op:<adapter>:<op-id>") + an Action::Invoke whose value carries serialized bindings.
    The GA core (gene ordering/comparison/mutation) stays UNCHANGED — ElementRef is opaque
    (src/evo/gene.rs:18); schema-awareness lives entirely in the adapter realization
    (synthesize/mutate use the inferred schema as a mutation grammar). This preserves the
    anti-inference rule's spirit (the GA never interprets structure) while letting the adapter
    mutate intelligently. Confirmed sound: the Invoke gene shape is invariant across all three
    fork options (red-team RT-09) — only the executor's realization differs.
  rejected:
    - pure-opaque-no-schema: the adapter's shipped synthesize/mutate stubs would go unused;
      no schema-inference payoff (the milestone's point).
    - grammar-structured-restler-style: doesn't fit black-box-no-spec; banned grammar crates.

# Deferred to P74 discuss (red-team RT-01 — implementation, not contract)
gate_result:
  id: FORK:reveal-machinery
  status: deferred_to_P74_discuss
  evaluator: anvil-roadmap-red-team
  options:
    - parallel_OpRevealMap_keyed_by_(producer_op_ref,identifier)->consumer_op_ref
      + dependency_ordered_op emitting Invoke genes with identifier-scoped bindings
    - generalize_RevealMap::revealed_by_to_return_Vec<Reveal{_element,action,binding_source_}>
  note: either is viable; does NOT change DISCOVER-04/05's contract, only the implementation.
    Resolves at P74 discuss (both options named); recorded as a typed decision there.
```

## Locked constraints (verified EVERY phase)

1. **Single-static-musl default holds — byte-unchanged default binary.** All v13 code sits behind
   ONE NEW OFF-by-default cargo feature — **`discover`** (composition-only over already-shipped
   `proto-openapi`/`proto-graphql`/`proto-ws` + the evo graph; **zero new crate**). The whole new
   discovery surface (`Action::Invoke` arm, `SequenceOutcome` discovery fields, the reveal-
   machinery extension, adapter `normalize`/`correlate`/`discover` active-probe impls, the
   feedback wiring) is `#[cfg(feature="discover")]`-gated; nothing v13 adds compiles into
   `default = ["jstier2"]`. `cargo tree -e no-dev` default graph adds **no crate** and stays
   byte-unchanged (sha256 == v12 HEAD `a7753795…`); no C / OpenSSL / native-tls / `aws-lc*` /
   `*-sys` / grammar-codegen crate (`nom`/`pest`/`lalrpop`) in any graph. Every v13 edit to an
   always-compiled file (`Action` enum, `SequenceOutcome` struct, `Weights` table) is
   `#[cfg]`-gated; **match arms over `Action` are audited up front (P74) and the `Invoke` arm is
   cfg-gated consistently across every site** (one missed arm = compile error or a default-build
   bug — `is_submit()`, the executors' `evaluate`, `canonical_key`'s `{:?}` format, etc.). The
   derive attribute on `SequenceOutcome` is un-gated but generates feature-conditional impls
   (correct, but stated precisely). Local proof = `nm` cfg-coverage gate (default rlib has no
   `discover`-only symbols, 2/2 form: "no `discover`-only LOGIC; the cfg-gated `Invoke` match arm
   compiles to nothing under default") + unchanged-default behavior test + cargo-tree
   before==after.
2. **Send-monopoly: ONE gated chokepoint — extended, never bypassed.** Every byte that leaves the
   process funnels through the harness `scope → method → destructive → budget → rate` chain. The
   new discovery surface constructs **no** HTTP/WS client and introduces **no** new
   `reqwest`/`.send(`/`.execute(`/`.upgrade(`/`into_websocket` token on a live line. A discovered
   operation is executed by calling the adapter's `execute` which itself calls the sanctioned
   `Harness` doors (`inject_json` / WS send) — the v6 contract, unchanged. **No new send-class /
   no new Harness door**: discovery reuses the shipped adapter→harness path verbatim. The shipped
   recursive `tests/sec_regression.rs` source-scan covers the new module **as soon as the first
   `discover`-gated file lands** (required-file set extended in P74, PATH-AWARE — not deferred to
   close); the tree ships a `#[cfg(feature="test-bypass")] _discover_bypass_direct_send` firing
   negative control.
3. **Black-box only; read-safe by default; destructive is opt-in.** No target instrumentation.
   Schema/operation inference uses only externally observable signals (response bodies, statuses,
   headers). Mutating-op probes (a destructive `discover` active probe that creates/modifies a
   resource to confirm reachability; a mutating `mutate` variant; a confirmation probe against a
   non-idempotent op — see DISCOVER-07) are method-gated ⇒ `PolicyBlocked` without
   `--allow-destructive`, never a false clean. The v13 default ships passive + read-only-active-
   probe discoveries; Firm-reachability needs the destructive-gated discriminator or a passive
   confirmation signal.
4. **Discovery honesty — Confirmed needs a discriminator-probe + a statistical threshold.** A
   recovered operation's `reachable=true` requires a controlled discriminator probe
   (`DiscoveryPolicy.allow_active_probe`) confirmed by **K=3 repeated trials with a ≥2-of-3
   identical-non-empty-echo decision rule** (Bayesian-light; kills transient noise) where the echo
   must carry a **run-scoped unguessable token** (`TaintGen::mint_markers` + `PendingRegistry::take`
   discipline — kills spoofing/coincidence). A single observation NEVER confirms (ghost-op
   prevention, FP mode #1). The false-positive bound: the discriminator response must echo the
   exact minted token; anything weaker retains `reachable=false`. Inferred parameter schema is
   labelled by evidence-status (see constraint 5), NEVER `Confirmed` without a witness.
   Unconfirmed/ghost ops are **retained** in the inventory as `Unconfirmed`, never silently
   dropped (§9.3 absence-is-a-status).
5. **Two honesty axes — SOURCING vs EVIDENCE-STATUS (interrogator M4 / red-team RT-07 fold).**
   These are orthogonal; do NOT conflate:
   - **SOURCING** (WHERE a fact came from — unchanged): `Declared | SpecDerived | Observed`.
   - **EVIDENCE-STATUS** (HOW STRONG — new, for discovery): `Confirmed | Probed | Inferred |
     Unconfirmed`.
   - **Type-level anti-inference guard** (red-team RT-07): a closed `DiscoveryProvenance` enum
     with **NO `TraceInferred` variant** is the discovery tree's analog of v12's `FlowSource`
     (which has no `TraceInferred` variant — `src/surface.rs`). It is carried as a typed field
     alongside `RecoveredOperation.evidence` (which stays a free-form bag); a probe target whose
     provenance would be `TraceInferred` is rejected at the boundary (firing test in P74). The
     anti-inference hard rule scopes to **state machines only** — operation/schema/dependency
     inference is ALLOWED (it is the milestone's point); learning a state machine and probing it
     is NOT.
6. **State-pollution isolation (FP mode #3).** Discovery sequences run on isolated / run-scoped
   state (fresh cookie jar per sequence, mirrors v9 session-fixation isolation + v12 chain
   hygiene); no cross-sequence contamination. Sentinel/canary tokens for schema-inference
   diffing are run-scoped unguessable (reused verbatim from v8/v12) so a stale marker can't
   produce a false dependency. Money/resource-state-changing probe classes stay `PolicyBlocked`
   unless user-declared.
7. **Determinism.** Seeded `ChaCha` for randomized probe labels + `AtomicUsize` counters; net-free
   tests via in-process fixture server; schema diff/merge is order-preserving + deduped so a fixed
   seed + canned responses yields a byte-identical discovery state (EVO-03 carries); discovery
   budget partitions are reserved (`DiscoveryPolicy.enum_budget`) and never draw from the shared
   detect budget (the decrement-and-reserve machinery ships in P76 — a budget type that wraps the
   policy, enforces non-overdraw, partitions from detect budget; mirrors v5/v12 `EnumBudget`).
8. **Cross-feature serialization (red-team RT-03).** If `persist` + `discover` ever co-compile,
   a `discover`-RunLog is NOT deserializable by a default-feature reader (the new `SequenceOutcome`
   fields change the serialized shape). The new fields are gated with
   `#[serde(default, skip_serializing_if = "is_default")]` so a default reader tolerates them; a
   `Default for EffectLink` is added for hygiene regardless.

Every requirement is **testable** and behavior-centric.

REQ-ID format: `CATEGORY-NN`. **New** categories: DISCOVER, FIT. **Extended** from v1–v12: OUT,
SEC, BUILD (numbering continues from OUT-15 / SEC-14 / BUILD-24).

> **v1.0 (27) + v2.0 (23) + v3.0 (16) + v4.0 (22) + v5.0 (19) + v6.0 (20) + v7.0 (17) + v8.0 (16) +
> v9.0 (15) + v10.0 (13) + v11.0 (12) + v12.0 (12) reqs — all VALIDATED and SHIPPED.** See
> `.planning/MILESTONES.md` / `MILESTONE-AUDIT-v12.md`. Not re-listed here.

---

## Milestone v13.0 Requirements

### DISCOVER — evolutionary operation & schema discovery (7)

- [x] **DISCOVER-01**: The `ProtocolAdapter::normalize(observation)` method (§9.2; currently a
  default-empty stub) infers `RecoveredOperation`s + their parameter schemas from observed
  responses — diff/merge across multiple observations of the same endpoint (common keys =
  required; rare keys = optional, retained not dropped), type detection
  (uuid/email/ipv4/int/string over `serde_json::Value` — hand-rolled, NO grammar crate), and a
  defined **type-conflict policy** (red-team RT-06): on conflict, prefer the STRICTER inference
  confidence (uuid > email > ipv4 > int > string; string is the catch-all) and emit the field
  with evidence-status `Inferred` + a `conflicted: true` marker in OUT-16. Ghost-parameter
  handling: a field rarely seen is retained as optional, never dropped. Provenance `Observed`/
  `Inferred` on every emitted fact. Net-free fixture: feed N canned responses, assert the
  inferred operation + schema (required vs optional + types) AND a conflict-pair fixture
  asserting the documented resolution. (Replaces the stub for openapi/graphql/ws adapters under
  `#[cfg(feature="discover")]`.)
- [x] **DISCOVER-02**: The `ProtocolAdapter::correlate(observations)` method (§9.2; currently a
  default-empty stub) infers producer-consumer `EffectLink`s (producer-op → consumer-op + the
  correlated identifier name) from a batch of observations — black-box dependency inference
  (RESTler-style producer-consumer, NO spec required). Run-scoped unguessable sentinel discipline
  (a stale marker cannot produce a false edge — kills order-dependency FP, mode #2). Net-free
  fixture: feed a canned `POST /users` → `GET /users/{id}` pair, assert the
  `EffectLink { producer, consumer, identifier }`. (Replaces the stub.)
- [x] **DISCOVER-03**: The `ProtocolAdapter::discover(surface, policy)` active-probe path
  confirms a recovered operation's reachability with a **pre-registered statistical bar**
  (interrogator B2): with `DiscoveryPolicy.allow_active_probe`, issue **K=3** controlled
  discriminator probes; `reachable=true` requires **≥2-of-3 identical non-empty echoes** of a
  run-scoped unguessable token (decision rule documented; kills transient noise + spoofing).
  `DiscoveryPolicy.enum_budget` is decremented by a reserved budget type that **never draws from
  the shared detect budget** (overdraw ⇒ `PolicyBlocked`). A ghost-op fixture (an op that appears
  in one observation but fails the ≥2-of-3 threshold) retains `reachable=false` + is kept as
  `Unconfirmed`. Single-observation NEVER confirms.
- [x] **DISCOVER-04**: A new submit-class gene — `Action::Invoke` — represents the invocation of
  a discovered operation (hybrid representation, [FORK:discovery-representation] resolved): its
  `ElementRef` names the operation (`"op:<adapter>:<op-id>"`), its `value` carries the serialized
  bindings. The executor realizes `Invoke` by calling `ProtocolAdapter::synthesize(op, bindings)`
  then `execute(msg, harness)` through the sanctioned Harness doors (extend-never-bypass; **no
  new send-class, no new Harness door** — the v6 adapter→harness path reused verbatim).
  `Action::Invoke` sorts last (`is_submit()` returns true; submit-genes-last invariant preserved).
  **Layering (red-team RT-04):** P74 ships `synthesize` schema-blind (Invoke works with explicit
  bindings); P75's `normalize` makes `synthesize` schema-aware (draws bindings from inferred
  schema) — stated explicitly, not silently. The **producer-before-consumer sub-invariant**
  (red-team RT-08): within the submit tier, a producer-op Invoke must precede its consumer-op
  Invoke (a second sort key: dependency-depth, or reject sequences where a consumer precedes its
  producer) — a P74 invariant test, not just "submit-last holds."
- [x] **DISCOVER-05**: The GA ↔ recovery feedback loop closes at the operation level — with a
  **bounded, observable acceptance** (interrogator M5 / red-team RT-11): after one fixture
  sequence surfaces a new operation X, the **immediately-following generation's** candidate pool
  contains **≥1 new `op:<adapter>:X` Invoke candidate**, and that candidate is **evaluated exactly
  once under a fixed seed** (deterministic, observable — not "a later generation"). The discovery
  outputs extend `SequenceOutcome` (DISCOVER-05 type-substrate in P74) AND feed the op-level
  dependency-ordered mutation (an `EffectLink` becomes an identifier-scoped reveal edge —
  [FORK:reveal-machinery], resolved at P74) + the scored frontier. DISCOVER-05 is ticked ONLY at
  the loop-closure phase (P77), not at the P74 substrate.
- [x] **DISCOVER-06**: Discovery honesty holds end-to-end — `reachable=true` only after the
  DISCOVER-03 ≥2-of-3 threshold; inferred schema evidence-status `Inferred` (never `Confirmed`
  without a witness); unconfirmed ghost-ops retained `Unconfirmed` (never silently dropped); the
  closed `DiscoveryProvenance` anti-inference type-guard carries (no `TraceInferred` variant; a
  probe target whose provenance would be `TraceInferred` is rejected at the boundary — firing
  test); when no discovery source exists the capability reports `Unavailable`, never a false clean.
  Each ship fires a negative control asserting the honesty matrix.
- [x] **DISCOVER-07**: **Idempotency-FP prevention (FP mode #4, interrogator B3)** — confirmation
  probes (DISCOVER-03's K=3 trials) against **non-idempotent/mutating** operations are classified
  by HTTP method (POST/PUT/PATCH/DELETE = non-idempotent per RFC 7231 §4.2.2, unless spec-declared
  idempotent) ⇒ `PolicyBlocked` unless `--allow-destructive`; only read-only idempotent ops
  (GET/HEAD/OPTIONS, or spec-declared idempotent) use the K=3 active-probe confirmation safely.
  Net-free fixture: repeated probes against a one-time-state/mutating endpoint do NOT produce a
  false `Confirmed` or a false `EffectLink` (they stay `Unconfirmed`/`PolicyBlocked`). This
  tightens SEC-15's destructive-gate discipline specifically for the repeated-trial discriminator.

### FIT — discovery-aware evolutionary fitness (1)

- [x] **FIT-01**: The evolutionary fitness rewards sequences that elicit NEW operations/schema/
  dependencies via a **NEW `Weights` dimension `w_discover`** (red-team RT-14 — NOT a tightening
  of `w_surface`/`w_state`, so the ablation can ISOLATE discovery reward from url-novelty);
  config-carried, tunable, seeded-deterministic (EVO-03 carries). The v3 calibration gate
  (canary-echo primary + fallback-engaged) extends to the discovery signals: a discovery claim
  that cannot be calibrated ships `Degraded`. **Pre-registered ablation (interrogator M6 /
  red-team RT-05):** on a deterministic fixture with N=8 planted discoverable operations, the
  discovery-fitness GA discovers **≥4 more** than the blind-exploration control at a fixed seed
  (≥50% delta). **Above threshold ⇒ FIT-01 PASS; below ⇒ FIT-01 FAILS** with a typed
  `ablation-delta-insufficient` gap (triggers P77-loop/P78 redesign; or a milestone-level
  decision to ship passive-only v13.1 — NOT a per-phase "documented finding"). The gate admits
  exactly one reading.

### OUT — honest output (1)

- [x] **OUT-16**: Discovered operations + inferred parameter schemas + correlated `EffectLink`s
  render in the attack-surface inventory (JSON/NDJSON/SARIF) with the two honesty axes rendered
  separately: SOURCING (`Declared`/`SpecDerived`/`Observed`) + EVIDENCE-STATUS
  (`Confirmed`/`Probed`/`Inferred`/`Unconfirmed`/`PolicyBlocked`/`Unavailable`); ghost-ops
  retained as `Unconfirmed` (never silently omitted — §9.3 absence-is-a-status carries); conflict
  fields carry the `conflicted: true` marker (DISCOVER-01). A per-family discovery-coverage table
  renders across output formats; a firing negative control asserts the honesty lattice (no
  `Confirmed` without a witness, no ghost-op silently dropped, no `TraceInferred` provenance
  emitted).

### SEC — safety, hygiene, send-monopoly (1)

- [x] **SEC-15**: State-pollution isolation + credential hygiene + send-monopoly discipline —
  discovery sequences run on isolated/run-scoped state (fresh cookie jar per sequence; no
  cross-sequence contamination, FP mode #3); schema-diff sentinels use run-scoped unguessable
  tokens (`TaintGen::mint_markers` + `PendingRegistry::take`, reused verbatim — a stale marker
  cannot produce a false `EffectLink`); no captured token/secret/PII leaks into findings/logs
  (SEC-02 precedent, dedicated hygiene tests); destructive discovery probe classes (mutating
  active-probe, mutating `mutate`, **non-idempotent confirmation probes per DISCOVER-07**) stay
  `PolicyBlocked` unless `--allow-destructive` (blocked classes shown in coverage rows); the new
  discovery tree's recursive send-monopoly scan + the `_discover_bypass_direct_send` control fire
  under `test-bypass`.

### BUILD — byte-unchanged, determinism, deps (2)

- [x] **BUILD-25**: Single-static-musl default byte-unchanged — `discover` is composition-only +
  OFF the default graph (zero new crate; reuses `proto-*` + evo graph); `nm` cfg-coverage gate
  asserts the default rlib has no `discover`-only symbols (2/2 form, defined precisely per
  constraint 1 — the cfg-gated `Invoke` match arm compiles to nothing under default); `cargo tree
  -e no-dev` default graph adds no crate (before==after sha256, == v12 HEAD `a7753795…`);
  banned-dep-class invariant held (no `*-sys`/openssl/aws-lc; no `nom`/`pest`/`lalrpop`); clippy
  == HEAD baseline (zero new).
- [x] **BUILD-26**: Determinism — net-free tests via in-process fixture server; seeded `ChaCha` +
  `AtomicUsize` over every randomized probe/sentinel path; schema diff/merge order-preserving +
  deduped (fixed seed ⇒ byte-identical discovery state); discovery budget partitions reserved in
  `DiscoveryPolicy.enum_budget` (shared detect budget untouched); cross-feature serialization
  compat (constraint 8 — `#[serde(default, skip_serializing_if)]` on new fields); default
  `cargo test` count delta vs v12 (367) documented and green; `--features discover` full suite
  green; `cargo test --features discover,proto-openapi,proto-graphql,proto-ws` regression green.

---

_v13.0 requirement count: 12 (DISCOVER 7, FIT 1, OUT 1, SEC 1, BUILD 2)._

## Future Requirements (deferred)

- **Race / TOCTOU** (concurrent-request double-spend, coupon reuse) — the hardest oracle in the
  cluster; bounded-concurrency + statistical discipline. (Carries from v12.)
- **Trace-inferred state machines as user-reviewed suggestions** (learned, never auto-probed) —
  v14+. v13 learns operations/schema/deps only.
- **Destructive Firm-witness persistence readback** behind `--allow-destructive` + cleanup —
  promotes v12/v13 state-pollution probes to Firm-with-cleanup. (Carries from v12.)
- **Cross-host operation discovery** (multi-service producer→consumer) — v14+.
- **Spec-free grammar inference** (full RESTler-style grammar from traffic, not just per-op
  schema) — v14+; v13 ships per-operation schema + dependency edges.

## Out of Scope (explicit exclusions)

- **Trace-inferred state machines as probe targets** — explicit anti-feature for black-box
  (carries from v11/v12); v13 learns operations/schema/deps, never a probed state machine.
- **Race / TOCTOU** — co-driver scoped v13.0 to evolutionary operation/schema discovery only.
- **A new send-class / new Harness door** — discovery reuses the shipped v6 adapter→harness path
  verbatim; `Action::Invoke` is a gene, not a send-class.
- **A new protocol adapter** — v13 extends the shipped openapi/graphql/ws adapters' stubs; no new
  transport. (SOAP/gRPC-Web/AsyncAPI from v10 keep their default-empty stubs — not a v13 req.)
- **Grammar/codegen crates** (`nom`/`pest`/`lalrpop`) — banned (static-musl + byte-unchanged); v13
  uses hand-rolled diff/merge over `serde_json::Value`, matching the v6 adapter parsing precedent.
- **Mutating/destructive Firm by default** — behind `--allow-destructive` (v12.x item carries).

## Traceability

Filled by the roadmapper. Phase → REQ mapping lands in `.planning/ROADMAP.md`.

---
*Milestone v13.0 requirements — STARTED 2026-07-20 (evolutionary API/schema operation discovery).
FOLDED: `anvil-requirements-interrogator` (3 blockers + 2 majors) +
`anvil-roadmap-red-team` (2 blockers + 4 majors, HIGH confidence, HEAD-verified). Drafted with
both gates' findings incorporated; pending co-driver approval.*
