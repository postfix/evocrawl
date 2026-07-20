# Requirements: EvoCrawl (Rust) — v12.0 Multi-step business-logic (workflow bypass + source-to-sink)

Milestone type: **brownfield build** on the shipped v1.0–v11.0 foundation. Add the two remaining
state-aware business-logic families — **workflow bypass** (step skip/replay/reorder, step-state
confusion) and **source-to-sink chains** (stored input reaching non-XSS sinks on a later request)
— as black-box `Detector`s over the shipped HTTP + v6/v10/v11 surface, reusing the v2 detect
engine, the one gated `Harness`, the v5 relational identities + `ControlState`, the v2 stored-XSS
plant→observe discipline, and the v8 `MintedToken`/`PendingRegistry` correlation. Read-safe
approach resolved per family at phase-discuss (probe-only vs opt-in destructive tier, recorded in
CONTEXT). Off-by-default `multistep = ["bizlogic","authvuln"]` feature; **zero new crates in any
graph**; single-static-musl default byte-unchanged; honest §9.3 coverage + per-family firing
negative control.

**Explicitly OUT of v12.0 (co-driver, LOCKED at kickoff):** race / TOCTOU (concurrent-request
double-spend, coupon reuse). Only workflow bypass + source-to-sink ship this milestone.

**MITRE-verified CWE correction (research fold):** the kickoff's "CWE-840 is the one exception"
claim is corrected — MITRE CWE-840 is a CATEGORY with **PROHIBITED** mapping status. The precise
workflow-bypass CWEs are **CWE-841** (Improper Enforcement of Behavioral Workflow, mapping
ALLOWED) + **CWE-837** (Single Unique Action, for replay). v11's anti-CWE-840 stance is made
**precise**, not relaxed. Source-to-sink chains bind the sink's own CWE (89/78/918/79/601/639).

Grounded in `.planning/research/v12/` (SUMMARY + STACK + FEATURES + ARCHITECTURE + PITFALLS, all
source-cited, code-verified at HEAD).

## Locked constraints (verified EVERY phase)

1. **Single-static-musl default holds — byte-unchanged default binary.** All v12 code sits behind
   ONE NEW OFF-by-default cargo feature — **`multistep = ["bizlogic", "authvuln"]`** (composition
   only — no new crate; `bizlogic`/`authvuln` shipped, `dashmap`/`reqwest`/`reqwest_cookie_store`/
   `rand_chacha`/`serde` all default-graph). The whole new `src/detect/multistep/**` tree is
   `#[cfg(feature="multistep")]`-gated; nothing v12 adds compiles into `default = ["jstier2"]`.
   `cargo tree -e no-dev` default graph adds **no crate** and stays byte-unchanged; no C / OpenSSL
   / native-tls / `aws-lc*` / `*-sys` in any graph. Every v12 edit to an always-compiled file (a
   `Locus` arm, a `ControlState::workflow_phase` promotion, an `AttackSurface` additive field) is
   wholly `#[cfg]`-gated with zero un-gated lines. Local proof = `nm` cfg-coverage gate (default
   rlib has no `multistep`-only symbols) + unchanged-default behavior test + cargo-tree
   before==after.
2. **Send-monopoly: ONE gated chokepoint — extended, never bypassed.** Every byte that leaves the
   process funnels through the harness `scope → method → destructive → budget → rate` chain. The
   new `src/detect/multistep/**` tree constructs **no** HTTP/WS client and introduces **no** new
   `reqwest`/`.send(`/`.execute(`/`.upgrade(`/`into_websocket` token on a live line. The ONE new
   door — **`Harness::replay_flow`** (login-replay, destructive-gated, metered) — is a new
   send-class with its own gate classification routed through `inject_as`, **NOT** a widening of
   `inject_json_read` (which would re-open the v6 `[RT:door]` gate-bypass anti-pattern). The
   shipped recursive `tests/sec_regression.rs` source-scan covers the new module by construction
   (required-file set extended to `src/detect/multistep/**`, PATH-AWARE); the module ships a
   `#[cfg(feature="test-bypass")] _multistep_bypass_direct_send` firing negative control.
3. **Black-box only; read-safe by default; destructive is opt-in.** No target instrumentation.
   Probes use only externally observable signals. Mutating-op probes (login-replay, privileged
   step-confirm, chain plant at a mutating source) are method-gated ⇒ `PolicyBlocked` without
   `--allow-destructive`, never a false clean. The v12 default ships acceptance-only/Tentative
   findings; Firm findings need the destructive-gated effect/sink-execution witness.
4. **Sourcing honesty — Declared | SpecDerived ONLY (anti-inference hard rule, carries from v11).**
   Workflow flows + chain topologies come exclusively from user declarations (`--flows`) or
   spec-derived structure; trace-inferred state machines are an explicit anti-feature (a black-box
   crawler cannot gather normal-behavior traces). When neither source exists ⇒ family `Unavailable`.
5. **Effect-witness honesty — no Firm without an effect/sink-execution witness.** Strict superset
   of the v11 [FLAG:read-only-firm-bar] + the v9 mass-assignment contract. Workflow bypass:
   acceptance-only ⇒ Tentative, readback ⇒ Degraded, side-effect-confirmed ⇒ Firm (CWE-841
   emitted ONLY when the effect witness fires). Source-to-sink: reflection-only ⇒ Degraded; Firm
   needs a per-sink-class execution witness (cmdi arithmetic canary / SQLi error / SSRF HTTP
   callback — generalizes v8 `ConfidenceRule::ByProtocol`). Each family ships a firing negative
   control asserting probe counts + the acceptance matrix.
6. **Marker/state-pollution discipline.** Chain sentinels + workflow probe markers reuse
   `TaintGen::mint_markers` verbatim (full-marker match) + `PendingRegistry::take` (run-scoped
   unguessable token ⇒ kills stale-taint FP). One-baseline-account discipline; idempotent
   self-identifying probes; money-moving/workflow-state-changing probe classes stay `PolicyBlocked`
   unless user-declared (blocked classes shown in coverage rows). No captured token/secret/PII in
   findings/logs (SEC-02 precedent).
7. **Determinism.** Seeded `ChaCha` for randomized probe labels + `AtomicUsize` counters; net-free
   tests via in-process fixture server; per-family `EnumBudget` partitions in a SEPARATE
   `multistep::FamilyBudgets` struct (v7/v9/v11 budget lists byte-unchanged); witness readbacks
   rate-limited by a reserved `witness_budget` per family (the v11 [RT:observe-budget-free]
   option-2 discipline, no new Harness door for observe).

Every requirement is **testable** and behavior-centric.

REQ-ID format: `CATEGORY-NN`. **New** category: MULTISTEP. **Extended** from v1–v11: OUT, SEC,
BUILD (numbering continues from OUT-14 / SEC-13 / BUILD-22).

> **v1.0 (27) + v2.0 (23) + v3.0 (16) + v4.0 (22) + v5.0 (19) + v6.0 (20) + v7.0 (17) + v8.0 (16) +
> v9.0 (15) + v10.0 (13) + v11.0 (12) reqs — all VALIDATED and SHIPPED.** See
> `.planning/MILESTONES.md` / `MILESTONE-AUDIT-v11.md`. Not re-listed here.

---

## Milestone v12.0 Requirements

### MULTISTEP — workflow bypass + source-to-sink chains (8)

- [ ] **MULTISTEP-01**: User can declare multi-step workflow flows (ordered steps, auth
  transitions, privileged-action marker) via a `--flows <path>` JSON file on `Command::Scan`;
  invalid declarations are rejected with a clear error. Flows are Declared|SpecDerived only
  (anti-inference).
- [ ] **MULTISTEP-02**: A bounded login-replay door — `Harness::replay_flow` (destructive-gated,
  metered, bounded by the `ReloginGuard` AUTH-06 precedent) — replays a captured auth sequence to
  establish session state before a probe; it is a new orchestrator method routing two existing-door calls (GET-login-page then POST-creds) through `inject_as_gated` (gate order inherited verbatim) — NOT a new send-class, NOT a widening of `inject_json_read` (per [RT:replay-flow-door-shape]); auth-transition-only (per [RT:replay-flow-not-generalizable]).
- [ ] **MULTISTEP-03**: The workflow-bypass oracle detects a step-SKIP (a privileged step's
  `ControlState` reached WITHOUT the prerequisite step's `workflow_phase` in history) —
  effect-witnessed (the privileged action actually executed, confirmed by read-back); CWE-841;
  acceptance-only ships Tentative, Firm needs the effect witness.
- [ ] **MULTISTEP-04**: The workflow-bypass oracle detects step-REPLAY (re-submit a completed step;
  CWE-837 Single Unique Action) and step-REORDER (steps accepted out-of-declared-order), both
  effect-witnessed.
- [ ] **MULTISTEP-05**: The source-to-sink chain oracle plants a deterministic sentinel
  (`TaintGen::mint_markers` verbatim) at a source endpoint and correlates its surfacing at a
  privileged sink on a LATER request via a new `TaintChainRegistry` + `drain_and_correlate_chains`
  (sibling to `oast/`; reuses `MintedToken`/`PendingRegistry` discipline; run-scoped unguessable
  token kills stale-taint FP); reflection-only ships Degraded.
- [ ] **MULTISTEP-06**: The source-to-sink sink-class oracles fire for each sink type — SQLi
  (CWE-89, v7 error/boolean), cmdi (CWE-78, v7+v8 canary), SSRF (CWE-918, v8 OAST callback),
  open-redirect (CWE-601, v7 `retain_headers`), authz (CWE-639, v5+v2 IDOR) — each with a
  per-sink-class execution witness for Firm. (Stored-XSS/CWE-79 is OWNED by the v2 XSS detector —
  NOT a chain handler; `chain-xss` dropped per [RT:storedxss-double-report-real]; the chain
  registry's XSS-class correlation is an internal delegation to the v2 detector.)
- [ ] **MULTISTEP-07**: Effect-witness honesty holds end-to-end — no Firm workflow/chain finding
  without the effect/sink-execution witness (acceptance-only=Tentative/Degraded); CWE-841 emitted
  ONLY when the effect witness fired; each family ships a firing negative control asserting probe
  counts + the acceptance matrix.
- [ ] **MULTISTEP-08**: Sourcing honesty holds — only Declared|SpecDerived flows/topologies are
  probed; trace-inferred state machines never become probe targets (type-level guard with a firing
  test); when neither source exists the family reports `Unavailable`, never a false clean.

### OUT — honest output (1)

- [ ] **OUT-15**: The workflow-bypass finding kinds (`workflow-step-skip` CWE-841 /
  `workflow-step-replay` CWE-837 / `workflow-step-reorder` CWE-841) + the source-to-sink finding
  kinds (`chain-sqli` CWE-89 / `chain-cmdi` CWE-78 / `chain-ssrf` CWE-918 / `chain-redirect`
  CWE-601 / `chain-authz` CWE-639) + a per-family coverage table render across
  JSON/NDJSON/SARIF — **CWE-840 is NEVER emitted** (PROHIBITED category); acceptance-only findings
  ship Degraded/Tentative; the coverage table renders every §9.3 status including `PolicyBlocked`
  for the state-changing/blocked classes + `Unassessed` (never silently omitted).

### SEC — safety, hygiene, send-monopoly (1)

- [ ] **SEC-14**: State-pollution + credential hygiene + send-monopoly discipline — chain
  sentinels + workflow markers use deterministic self-identifying tokens (`TaintGen::mint_markers`
  + `PendingRegistry::take`, run-scoped unguessable); no captured token/secret/PII value leaks into
  findings/logs (SEC-02 precedent, dedicated hygiene tests); state-changing probe classes
  (login-replay, privileged step-confirm, mutating chain plant) stay `PolicyBlocked` unless
  user-declared (blocked classes shown in coverage rows); the `src/detect/multistep/**` recursive
  send-monopoly scan + the `_multistep_bypass_direct_send` grandchild control fire under
  `test-bypass`.

### BUILD — byte-unchanged, determinism, deps (2)

- [ ] **BUILD-23**: Single-static-musl default byte-unchanged — `multistep = ["bizlogic","authvuln"]`
  is composition-only + OFF the default graph (zero new crate); `nm` cfg-coverage gate asserts the
  default rlib has no `multistep`-only symbols (2/2 form); `cargo tree -e no-dev` default graph
  adds no crate (before==after sha256, == v11 HEAD `a7753795…`); banned-dep-class invariant held
  by the existing default-graph cargo-tree gate (no `*-sys`/openssl/aws-lc); clippy == HEAD
  baseline (zero new).
- [ ] **BUILD-24**: Determinism — net-free tests via in-process fixture server; seeded `ChaCha` +
  `AtomicUsize` over every randomized probe/marker path; per-family `EnumBudget` partitions in a
  separate `multistep::FamilyBudgets` struct (v7/v9/v11 budget lists byte-unchanged); witness
  readbacks rate-limited by a reserved `witness_budget` per family; default `cargo test` count
  delta vs v11 (363) documented and green; `--features multistep` full suite green;
  `cargo test --features multistep,bizlogic,authvuln` regression green.

---

_v12.0 requirement count: 12 (MULTISTEP 8, OUT 1, SEC 1, BUILD 2)._

## Future Requirements (deferred)

- **Race / TOCTOU** (concurrent-request double-spend, coupon reuse, balance TOCTOU) — the hardest
  oracle in the cluster; bounded-concurrency + statistical discipline (mirrors v8 time-based blind).
- **SpecDerived workflow sourcing** (recover flow structure from observed traffic) — v12.x.
- **Cleanup tier** behind `--allow-destructive` + rollback — promotes v12 state-pollution probes
  to Firm-with-cleanup (v12.x).
- **Cross-host chain topology** (declared multi-service source→sink) — v13+.
- **Inference-as-suggestions** (learned state machines, user-reviewed, never auto-probed) — v13+.

## Out of Scope (explicit exclusions)

- **Race / TOCTOU** — co-driver scoped v12.0 to workflow bypass + source-to-sink only.
- **Trace-inferred state machines as probe targets** — explicit anti-feature for black-box
  (carries from v11); may return as suggestions (v13+).
- **CWE-840** — MITRE PROHIBITED mapping; v12 binds CWE-841/837/89/78/918/79/601/639 only.
- **Static taint tracking** — black-box has no source; v12 uses dynamic plant→observe only.
- **A new collaborator/transport** — source-to-sink reuses the shipped v8 `Collaborator`/
  `MintedToken`/`PendingRegistry` unchanged; the later request is a synchronous `Harness::observe`.
- **Mutating/destructive Firm by default** — behind `--allow-destructive` (v12.x).

## Traceability

Filled by the roadmapper. Phase → REQ mapping lands in `.planning/ROADMAP.md`.

---
*Milestone v12.0 requirements — STARTED 2026-07-20 (workflow bypass + source-to-sink chains).*
