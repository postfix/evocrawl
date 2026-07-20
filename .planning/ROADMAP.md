# Roadmap: EvoCrawl (Rust) — v12.0 Multi-step business-logic (workflow bypass + source-to-sink)

## Overview

Add the two remaining state-aware business-logic families — **workflow bypass** (step skip/
replay/reorder, step-state confusion) and **source-to-sink chains** (stored input reaching
non-XSS sinks on a later request) — as black-box `Detector`s over the shipped HTTP + v6/v10/v11
surface, reusing the v2 detect engine, the one gated `Harness`, the v5 `ControlState`/
`ActorStateOverlay`, the v2 stored-XSS plant→observe discipline, and the v8 `MintedToken`/
`PendingRegistry` correlation. Read-safe approach resolved per family at phase-discuss. ONE new
off-by-default feature — `multistep = ["bizlogic","authvuln"]`; **zero new crates in any graph**;
single-static-musl default byte-unchanged; honest §9.3 coverage + per-family firing negative
control.

**Co-driver scope LOCK:** v12.0 ships **workflow bypass + source-to-sink only**. Race/TOCTOU is
explicitly OUT.

**MITRE-verified CWE correction (research fold):** CWE-840 is a CATEGORY with PROHIBITED mapping.
Workflow bypass binds **CWE-841** (Improper Enforcement of Behavioral Workflow, ALLOWED) +
**CWE-837** (Single Unique Action, for replay); source-to-sink binds the sink's CWE (89/78/918/
79/601/639). v11's anti-CWE-840 stance is made **precise**, not relaxed.

**Why this is tractable — every seam is shipped.**

- **A `Detector` registry** (`src/detect/mod.rs`) that v7/v9/v11 plug into — `multistep` is the
  next suite. The v11 `src/detect/bizlogic/` four-part shape is the precedent; `multistep/`
  mirrors it.
- **A login-replay precedent exists.** `src/login.rs::session_fixation_probe` (v9) replays a real
  GET-login-page → POST sequence on a fresh isolated cookie jar; `Harness::replay_as`/
  `replay_as_metered` is the verbatim-request replay template through the full gate chain. v12
  lands ONE new gated door — `Harness::replay_flow` (destructive-gated, metered) — as a NEW
  send-class routed through `inject_as`, NOT a widening of `inject_json_read` (pitfall #1: that
  re-opens the v6 `[RT:door]` gate-bypass anti-pattern).
- **A control-state model exists.** `ControlState::workflow_phase` (`state.rs:65`) has been a
  hard-`None` since v5 ("ships when transition-inference lands") — v12 earns it (declared-only,
  NOT inferred; the anti-inference hard rule carries from v11). The equality-collapse invariant
  is untouched (`workflow_phase` stays OUT of `state_id`).
- **A stored-taint discipline exists.** The v2 stored-XSS `stored_pass` plant→observe
  (`xss.rs:117-205`) + the v8 `MintedToken`/`PendingRegistry`/`drain_and_correlate` correlation
  generalize to a `TaintChainRegistry` + `drain_and_correlate_chains` (sibling to `oast/`; NO new
  collaborator — the later request is a synchronous `Harness::observe`).
- **An honesty contract to extend.** The v11 [FLAG:read-only-firm-bar] + the v9 mass-assignment
  acceptance→effect witness ladder generalize: workflow bypass needs a privileged-action effect
  witness (side-effect-confirmed ⇒ Firm); source-to-sink needs a per-sink-class execution witness
  (cmdi canary / SQLi error / SSRF callback — generalizes v8 `ConfidenceRule::ByProtocol`).
- **Honest coverage + SARIF for free.** `capability.rs`'s 7-status lattice + the ONE shared
  `honest_status` (v11 relocated); `ScanReport`'s capability field is `#[cfg]`-threaded; SARIF
  derives generically from `Finding.kind`+`Finding.cwe`.

**The dependency-ordered build sequence fixes the risk gradient:**
1. **Foundation** (P70) lands the shared substrate both families need: the `multistep` feature,
   `Harness::replay_flow` door, `TaintChainRegistry`, `ControlState::workflow_phase` promotion,
   reserved detectors, gates. Both families HARD-DEPEND on this.
2. **Workflow bypass** (P71) and **source-to-sink** (P72) touch **disjoint files** (workflow-bypass
   → `ControlState` history + replay_flow; source-to-sink → TaintChainRegistry + sink handlers) —
   parallelizable after P70. The roadmap sequences them 71→72 for narrative simplicity, but a
   phase-runner MAY interleave them.
3. **Close** (P73) carries output/safety/determinism + security review + audit (the shipped
   close shape).

> Grounded in `.planning/research/v12/SUMMARY.md` (+ STACK / FEATURES / ARCHITECTURE / PITFALLS,
> all source-cited; every integration seam verified at HEAD against `detect/mod.rs` / `bizlogic/` /
> `authvuln/` / `harness.rs` / `state.rs` / `oast/` / `xss.rs` / `login.rs` / `capability.rs` /
> `Cargo.toml`).
## Red-team fold — `.planning/ROADMAP-REDTEAM-v12.md` (independent pass, 2026-07-20)

> **Verdict: SHIP-WITH-CHANGES. Coverage PASS (12/12 mapped). 0 BLOCKER / 7 MAJOR / 5 MINOR — ALL
> folded here as AUTHORITATIVE amendments (they override any diverging inline wording below).** 16
> seam claims verified sound at HEAD (cited inline), incl. the MITRE CWE-840→841/837 correction
> (verified MITRE-accurate). No silent-false claim on the order of v11's observe-budget-free
> BLOCKER — the load-bearing `replay_flow` door shape was honestly flagged as `[FORK:replay-flow-
> door]`, not hidden; the folds below RESOLVE it.
>
> - **[RT:replay-flow-door-shape] (MAJOR · P70) — `replay_flow` is a NEW ORCHESTRATOR METHOD, NOT a
>   new send-class.** `inject_as` (`harness.rs:352-360`) takes ONE `Candidate` + ONE payload; a
>   login-replay is a GET→parse→POST *sequence*. **FOLD (chosen):** `Harness::replay_flow` is a NEW
>   orchestrator method that (1) GETs the login page via a read-locus candidate through
>   `inject_as_gated(.., enforce_method_gate=true, Some(&witness_budget))`, (2) parses the form
>   in-tree, (3) POSTs creds via a `FormField`/`JsonBody` candidate through `inject_as_gated(..,
>   enforce_method_gate=true, ..)` — gate chain inherited verbatim, **NO new `Locus`, NO widening
>   of `inject_json_read`**. Record the resolution as a typed `gate_result`. Reword every "NEW
>   send-class" wording (MULTISTEP-02, Standing Invariants, P70 SC3) → "new orchestrator method
>   routing two existing-door calls through `inject_as_gated`" — the extend-never-bypass invariant
>   holds; the structural-novelty claim was overclaimed.
> - **[RT:replay-flow-helper-visibility] (MAJOR · P70) — `login::parse_form`/`login_succeeded` are
>   PRIVATE.** (`login.rs:102`/`:207`, no `pub`; always-compiled module). **FOLD:** make both
>   `pub(crate)` (un-gated visibility edit; no default codegen change; nm cfg-coverage stays green).
>   Name as a P70 SC3 sub-task. (Alternative: re-implement inline — rejected, breaks reuse.)
> - **[RT:replay-flow-not-generalizable-to-privileged-steps] (MAJOR · P70↔P71) — `replay_flow` is
>   AUTH-TRANSITION-ONLY.** `parse_form`/`login_succeeded` are login-form-specific (password-field
>   location, login-redirect heuristic); they do NOT fit arbitrary privileged steps (checkout,
>   confirm). **FOLD:** `replay_flow` is auth-transition-only (establishes pre-probe session
>   state). The P71 privileged-step probes use the EXISTING `inject`/`inject_json`/`inject_proto`
>   doors with the baseline-authenticated identity — **NOT `replay_flow`**. Update MULTISTEP-03/04
>   + P71 SC2/SC3 wording: the privileged step is attempted via `inject_*`; `replay_flow` only
>   establishes the pre-probe session.
> - **[RT:taintchainregistry-mintedtoken-mismatch] (MAJOR · P70/P72) — do NOT reuse `MintedToken`
>   nor `drain_and_correlate`.** `MintedToken` (`oast/mod.rs:60-67`) carries a callback `host`
>   (OOB-shaped); source-to-sink is SYNCHRONOUS observe with no callback. `drain_and_correlate`
>   (`oast/drain.rs:48`) is async + polls a `Collaborator`. **FOLD:** `TaintChainRegistry` is a
>   sibling to `oast/pending.rs` reusing the `DashMap<String, PendingChain>` + `take`-on-correlate
>   discipline, but with a `ChainToken { marker: String }` (NOT `MintedToken` — no callback host).
>   `drain_and_correlate_chains` is a NEW synchronous function (observes via `Harness::observe`,
>   no async poll). Correct SUMMARY.md/ROADMAP.md/REQUIREMENTS.md wording: "reuses
>   `PendingRegistry` discipline; does NOT reuse `MintedToken`/`drain_and_correlate`". The v2
>   stored-XSS generalization is plant→observe PATTERN only (v2 uses neither registry).
> - **[RT:storedxss-double-report-real] (MAJOR · P72↔P73) — DROP `chain-xss` as a finding kind.**
>   The v2 stored-XSS detector (`xss.rs:117-215`) already emits `Finding { kind: "xss", cwe: 79,
>   confidence: Firm }` for plant→observe XSS. The `[FORK:storedxss-dedup]` resolution makes
>   `chain-xss` fire ONLY on cross-sink confirmation ⇒ effectively dead code (always
>   `NotObserved`/`Unavailable` in OUT-15). **FOLD (chosen):** DROP `chain-xss` as a finding kind
>   entirely — the v2 `xss` detector covers stored-XSS; the chain registry's XSS-class correlation
>   is an INTERNAL delegation, not a separate finding. OUT-15 simplifies to **3 workflow kinds +
>   5 chain kinds** (`chain-sqli`/`chain-cmdi`/`chain-ssrf`/`chain-redirect`/`chain-authz`).
>   MULTISTEP-06 drops the stored-XSS sink class from the chain handler list (v2 owns it); the
>   `chain-xss` reserved detector + FamilyBudgets partition drop too (6 chain detectors, not 7).
> - **[RT:sec-regression-tripwire-not-extended] (MAJOR · P70/P73) — extend the required-files list
>   AND the per-module control assertion to multistep.** `sec_regression.rs:298-307` required-files
>   list + `:319-333` per-module control assertion are HARDCODED to bizlogic. The token scan IS
>   recursive + path-aware (so multistep IS scanned), but silent deletion of
>   `_multistep_bypass_direct_send` or `multistep/mod.rs` would NOT fail the test. **FOLD:** at P70,
>   extend the required-files list (`:298-307`) to include `multistep/mod.rs`, `multistep/budget.rs`,
>   `multistep/coverage.rs`, `multistep/reserved.rs`. At P73 (SEC-14), extend the per-module control
>   assertion (`:319-333`) to ALSO check for `_multistep_bypass_direct_send` — mirrors the bizlogic
>   assertion verbatim. Name both as sub-tasks.
> - **[RT:banned-dep-gate-not-extended] (MAJOR · P73) — add a `--features multistep` banned-class
>   assertion.** `banned-dep-gate.sh` checks default + proto-* + v10 graphs but NOT `--features
>   multistep`. The invariant holds at HEAD (`cargo tree -e no-dev --features bizlogic,authvuln`
>   carries no banned crate; rustls uses `ring` not `aws-lc` in all graphs), but a future transitive
>   dep change would slip through. **FOLD:** at P73, add a `--features multistep` banned-class +
>   `serde_yaml`/`serde_yml`/`libxml` assertion to `banned-dep-gate.sh` mirroring the v10 block
>   (`:147-154`). Cheap; closes the future-drift gap.
> - **[RT:summary-zero-new-crates-overclaim] (MINOR · docs) — SUMMARY.md "zero new crates in ANY
>   graph" is false.** The multistep graph is +27 crate lines vs default (oas3/quick-xml/cookie/
>   sha2/ring edges via bizlogic→proto-openapi/proto-soap + authvuln). **FOLD:** correct
>   SUMMARY.md:12-13 to "zero new dep declarations (feature-composition only); the multistep graph
>   is the union of bizlogic + authvuln (already-shipped features); default graph unchanged".
>   REQUIREMENTS.md locked-constraint text is already correct (no change).
> - **[RT:workflow-phase-stale-v10-comment] (MINOR · P70) — `state.rs:63-64` doc says "until v10";
>   stale.** v10/v11 shipped without promoting `workflow_phase`. **FOLD:** when promoting it at P70,
>   update the doc to "ALWAYS `None` until v12 (RT:MINOR-2); v12 promotes it to a declared-only
>   advisory." Trivial; name in P70 SC4.
> - **[RT:relogin-guard-precedent-overload] (MINOR · P70) — `ReloginGuard` is a crawl-lifetime
>   coordinator, not a per-probe guard.** (`session.rs:73-84`, held as `Arc<ReloginGuard>` in the
>   crawl loop). **FOLD:** reword MULTISTEP-02 + ROADMAP "bounded by the `ReloginGuard` AUTH-06
>   precedent" → "bounded by the AUTH-06 `ReloginGuard` DISCIPLINE (bounded attempts + exponential
>   backoff, mirroring `session.rs:73-84`)" — the pattern, not the type. No code change.
> - **[RT:attacksurface-literal-construction-cost] (MINOR · P70) — additive `declared_flows` field
>   ≈40 literal-construction sites.** `AttackSurface` does not derive `Default`. **FOLD:** allocate
>   the literal-construction update as a named P70 sub-task (mirror v10/v11 discipline).
>   Serialized output is byte-stable (correct); source-compat is housekeeping.
> - **[RT:p71-p72-not-fully-disjoint] (MINOR · P70↔P71↔P72) — pre-register ALL reserved detectors
>   + partitions in P70.** P71+P72 both edit `multistep/mod.rs` (registration) +
>   `multistep::FamilyBudgets` (partitions) — NOT fully disjoint. **FOLD:** at P70, pre-register
>   ALL 6 chain detectors (`chain-sqli`/`cmdi`/`ssrf`/`redirect`/`authz` — `chain-xss` dropped per
>   M5) + `workflow-bypass` + ALL `FamilyBudgets` partitions (honest `Unavailable`). Then P71/P72
>   are genuinely disjoint (each replaces its reserved detector with a real oracle). P72 does NOT
>   need `replay_flow` (rides the baseline-authenticated `Harness::observe`, `harness.rs:1036` uses
>   `self.identity`). State both dependencies explicitly in traceability.

## Design forks & plan-time unknowns (resolve at the named phase plan)

- **[FORK:replay-flow-door] (P70) — RESOLVED by [RT:replay-flow-door-shape] toward an orchestrator method.** `Harness::replay_flow` is a NEW orchestrator method routing two existing-door calls (GET-login-page via a read-locus candidate, then POST-creds via `FormField`/`JsonBody`) through `inject_as_gated` (gate order inherited verbatim) — NO new `Locus`, NO widening of `inject_json_read` (pitfall #1: that re-opens the v6 `[RT:door]` gate-bypass anti-pattern). It is NOT a new send-class (the "NEW send-class" framing was overclaimed); it is NOT a `session_fixation_probe` extension (that runs outside send-monopoly with its own client + no gates). Auth-transition-only (per [RT:replay-flow-not-generalizable]); privileged-step probes use the EXISTING `inject_*` doors. `login::parse_form`/`login_succeeded` made `pub(crate)`. Record as a typed `gate_result` at the P70 plan.
- **[FORK:workflow-phase-collapse] (P70) — keep `workflow_phase` OUT of `state_id`.** The v5
  equality-collapse invariant (over-split impossible by construction) MUST hold. `workflow_phase`
  is a read-side advisory for step-order, NOT a collapse key. Confirm at the P70 plan.
- **[FORK:chain-plant-destructive] (P72) — chain plant at a mutating source.** Planting a sentinel
  at a mutating source endpoint (profile-update POST) is state-changing. Default `PolicyBlocked`
  without `--allow-destructive` (mass-assignment precedent); GET/read-only sources fire regardless.
  Resolve at the P72 plan.
- **[FORK:storedxss-dedup] (P72) — the chain-XSS handler vs the v2 XSS detector.** The v2 stored-XSS
  detector already does plant→observe for XSS. The v12 source-to-sink XSS handler MUST dedup or
  delegate (the same plant feeds both; emit ONE finding, not two). Resolve at the P72 plan —
  recommend the chain handler delegates XSS-class correlation to the v2 detector and emits a
  `chain-xss` finding ONLY when a non-XSS sink also fires (cross-sink confirmation).
- **[FLAG:effect-witness-workflow] (P71) — the privileged-action effect witness.** The Firm bar for
  workflow bypass = side-effect-confirmed (the privileged action actually executed, confirmed by
  read-back via `Harness::observe`); acceptance-only ⇒ Tentative; readback-without-effect ⇒
  Degraded. CWE-841 emitted ONLY when the effect witness fires. Decide the per-class effect
  signal at the P71 plan.
- **[FLAG:spec-derived-flows] (P71) — SpecDerived workflow sourcing.** Recovering flow structure
  from observed traffic is inference-adjacent; the anti-inference hard rule says Declared|
  SpecDerived only. Default: Declared-only in v12 (SpecDerived flows deferred to v12.x). Confirm
  at the P71 plan.

## Standing invariants (verified EVERY phase)

- **Single static binary, banned dependency CLASSES, byte-unchanged default — with a LOCAL gate.**
  `multistep` is OFF by default and **adds no crate** (`bizlogic`/`authvuln` shipped,
  `dashmap`/`reqwest`/`reqwest_cookie_store`/`rand_chacha`/`serde` all default-graph). The whole
  new `src/detect/multistep/**` tree is `#[cfg(feature="multistep")]`-gated; nothing v12 adds
  compiles into `default = ["jstier2"]`. Every v12 edit to an always-compiled file is wholly
  `#[cfg]`-gated with zero un-gated lines. Local proof = `nm` cfg-coverage gate + unchanged-default
  behavior test + cargo-tree before==after; binary-hash / `ldd` / reproducible legs CI-only.
- **Send-monopoly holds — ONE probe chokepoint + ONE new orchestrator door (extend-never-bypass).** `Harness::replay_flow` is a new orchestrator method routing two existing-door calls through `inject_as_gated` (gate order inherited); it is NOT a new send-class, NOT a widening of `inject_json_read` (per [RT:replay-flow-door-shape]). `src/detect/multistep/**`
  introduces zero new `reqwest`/`.send(`/`.execute(`/`.upgrade(`/`into_websocket` tokens on a live
  line; probes are value substitutions through the EXISTING `inject`/`inject_json`/`inject_proto`/
  `ws_send` doors; witness readbacks via `Harness::observe` rate-limited by a reserved
  `witness_budget`. The shipped recursive `src/detect/**` source-scan covers the new module by
  construction (PATH-AWARE tripwire); the module ships a `_multistep_bypass_direct_send` firing
  negative control.
- **Black-box only; read-safe by default; destructive is opt-in.** Login-replay, privileged-step-
  confirm, and mutating chain-plant are method-gated ⇒ `PolicyBlocked` without `--allow-destructive`.
  The v12 default ships acceptance-only/Tentative findings; Firm needs the destructive-gated
  effect/sink-execution witness.
- **Sourcing honesty — Declared | SpecDerived ONLY (anti-inference hard rule).** Trace-inferred
  state machines never become probe targets (type-level guard with a firing test).
- **Effect-witness honesty — no Firm without an effect/sink-execution witness.** Workflow:
  acceptance⇒Tentative, readback⇒Degraded, side-effect-confirmed⇒Firm (CWE-841 ONLY when effect
  fires). Source-to-sink: reflection-only⇒Degraded, per-sink execution witness⇒Firm. Each family
  ships a firing negative control.
- **Marker/state-pollution discipline.** `TaintGen::mint_markers` verbatim + `PendingRegistry::take`
  (run-scoped unguessable); one-baseline-account; idempotent self-identifying probes; no captured
  token/secret/PII in findings/logs.
- **Determinism.** Seeded `ChaCha` + `AtomicUsize`; net-free tests; per-family `EnumBudget`
  partitions in a SEPARATE `multistep::FamilyBudgets` struct (v7/v9/v11 lists byte-unchanged);
  witness readbacks rate-limited by a reserved `witness_budget`.

## Phases

| #  | Phase                                                      | Requirements                                              | Success criteria |
|----|------------------------------------------------------------|-----------------------------------------------------------|------------------|
| 70 | Foundation, honesty spine, replay-flow door + registry    | BUILD-23, MULTISTEP-02, MULTISTEP-08                      | 5                |
| 71 | Workflow-bypass oracles (step skip/replay/reorder)        | MULTISTEP-01, MULTISTEP-03, MULTISTEP-04, MULTISTEP-07    | 5                |
| 72 | Source-to-sink chain oracles (registry + sink classes)    | MULTISTEP-05, MULTISTEP-06                                | 5                |
| 73 | Honest output, safety, determinism & close                | OUT-15, SEC-14, BUILD-24                                  | 5                |

### Phase 70 — Foundation, honesty spine, replay-flow door + registry

**Goal:** Land all shared v12 substrate so families 71–72 are additive oracle impls and the
default binary is provably (locally) byte-unchanged. No oracle logic yet (honest stub detectors +
the door + the registry carry the phase). Mirrors v11 P65 / v10 P60.

**Requirements:** BUILD-23, MULTISTEP-02, MULTISTEP-08.

**Success criteria (observable):**
1. ONE OFF-by-default feature exists — `multistep = ["bizlogic", "authvuln"]` (composition only,
   no new crate); default `cargo build` compiles/links none of the v12 code; `cargo build
   --features multistep` compiles AND enables both families' substrate; the default `cargo tree
   -e no-dev` graph is identical to v11 HEAD (adds **no crate**). (BUILD-23)
2. A `src/detect/multistep/` module exists (mirroring `bizlogic/`'s four-part shape), each file
   `#[cfg(feature="multistep")]`-gated; reserved detectors (`workflow-bypass`, `chain-sqli`,
   `chain-cmdi`, `chain-ssrf`, `chain-redirect`, `chain-authz` — 6 detectors, `chain-xss` DROPPED per [RT:storedxss-double-report-real]) registered in the
   `DetectorRegistry` with honest all-`Unavailable` coverage; a SEPARATE
   `multistep::FamilyBudgets` struct (v7/v9/v11 budget lists byte-unchanged) with per-family
   64-probe + reserved `witness_budget` partitions. (BUILD-23)
3. **MULTISTEP-02:** `Harness::replay_flow` exists — a new orchestrator method (destructive-gated,
   metered, bounded by the AUTH-06 `ReloginGuard` DISCIPLINE) routing two existing-door calls through `inject_as_gated` (gate order inherited verbatim),
   NOT a new send-class, NOT a widening of `inject_json_read` ([FORK:replay-flow-door] resolved by [RT:replay-flow-door-shape] + recorded as a typed
   `gate_result`); `login::parse_form`/`login_succeeded` made `pub(crate)`. Auth-transition-only. Net-free fixture: replay_flow
   establishes session state through the gate chain (fires under `test-bypass`).
4. **MULTISTEP-08 (substrate):** the `ControlState::workflow_phase` promotion (`state.rs:65`,
   hard-`None` since v5) lands as a declared-only advisory (`[FORK:workflow-phase-collapse]`:
   kept OUT of `state_id`; equality-collapse invariant untouched); a `TaintChainRegistry` +
   `drain_and_correlate_chains` sibling to `oast/` lands (reuses `MintedToken`/`PendingRegistry`);
   the anti-inference type-level guard (Declared|SpecDerived flows only) lands with a firing test.
5. BUILD-23 local gates: **`nm` cfg-coverage gate** 2/2 (default rlib has no `multistep`-only
   symbols) + unchanged-default behavior test; banned-dep-class invariant held by the existing
   default-graph cargo-tree sha256 gate (no new crate); the PATH-AWARE `sec_regression.rs`
   tripwire extended to `src/detect/multistep/**` + the `_multistep_bypass_direct_send` per-module
   negative control.

**Notes / risk:** high — the milestone's risk peak (the new send-class door + the workflow_phase
promotion + the registry + the byte-unchanged proof). Resolve [FORK:replay-flow-door] +
[FORK:workflow-phase-collapse] at the P70 plan.

### Phase 71 — Workflow-bypass oracles (step skip / replay / reorder)

**Goal:** The first family — effect-witnessed step-order violation via the P70 replay_flow door +
the promoted `workflow_phase`. Lands after the door is proven.

**Requirements:** MULTISTEP-01, MULTISTEP-03, MULTISTEP-04, MULTISTEP-07.

**Success criteria (observable):**
1. **MULTISTEP-01:** A `--flows <path>` flag on `Command::Scan` parses a JSON file into a typed
   `WorkflowFlow`/`Step`/`FlowVariant` model (ordered steps, auth transitions, privileged-action
   marker), Declared|SpecDerived only (anti-inference); invalid declarations rejected with a clear
   error. Net-free parse tests.
2. **MULTISTEP-03:** The step-SKIP oracle detects a privileged step's `ControlState` reached
   WITHOUT the prerequisite step's `workflow_phase` in history — through the P70 `replay_flow`
   door (skip the prerequisite, attempt the privileged step); effect-witnessed (the privileged
   action actually executed, confirmed by read-back via `Harness::observe` rate-limited by
   `witness_budget`); CWE-841; acceptance-only ⇒ Tentative, Firm needs the effect witness.
3. **MULTISTEP-04:** The step-REPLAY oracle (re-submit a completed step; CWE-837 Single Unique
   Action) + the step-REORDER oracle (steps accepted out-of-declared-order; CWE-841), both
   effect-witnessed.
4. **MULTISTEP-07:** Effect-witness honesty holds — no Firm without the privileged-action effect
   witness; CWE-841 emitted ONLY when the effect witness fired; per-family firing negative
   controls assert probe counts + the acceptance matrix.
5. [FLAG:effect-witness-workflow] + [FLAG:spec-derived-flows] resolved at the P71 plan (Declared-
   only default for SpecDerived; recorded as typed `gate_result`s); [FORK:chain-plant-destructive]
   N/A here (workflow probes use the destructive-gated replay_flow door).

**Notes / risk:** high — the effect-witness ladder for workflow bypass is the load-bearing
honesty check; the read-safe posture (probe-only vs destructive-tier) is the per-family
phase-discuss decision recorded in CONTEXT.

### Phase 72 — Source-to-sink chain oracles (registry + sink classes)

**Goal:** The second family — deterministic-sentinel plant→observe→correlate over the P70
`TaintChainRegistry`, generalized to non-XSS sinks. Touches disjoint files from P71
(parallelizable after P70).

**Requirements:** MULTISTEP-05, MULTISTEP-06.

**Success criteria (observable):**
1. **MULTISTEP-05:** The chain oracle plants a deterministic sentinel (`TaintGen::mint_markers`
   verbatim) at a source endpoint via the EXISTING `inject`/`inject_json` doors and correlates its
   surfacing at a privileged sink on a LATER request via the P70 `TaintChainRegistry` +
   `drain_and_correlate_chains` (run-scoped unguessable token kills stale-taint FP); reflection-
   only ⇒ Degraded. Net-free in-process fixture (plant at A, observe at B).
2. **MULTISTEP-06:** The sink-class oracles fire for each sink type — SQLi (CWE-89, v7 error/
   boolean), cmdi (CWE-78, v7+v8 canary), SSRF (CWE-918, v8 OAST callback), open-redirect
   (CWE-601, v7 `retain_headers`), authz (CWE-639, v5+v2 IDOR) — each with a per-sink-class
   execution witness for Firm. (Stored-XSS/CWE-79 OWNED by the v2 XSS detector — NOT a chain
   handler; `chain-xss` dropped per [RT:storedxss-double-report-real].)
3. [FORK:chain-plant-destructive] resolved at the P72 plan: planting at a mutating source is
   `PolicyBlocked` without `--allow-destructive` (mass-assignment precedent); GET/read-only
   sources fire regardless. Recorded as a typed `gate_result`.
4. Per-sink firing negative controls (assert probe counts + the plant→observe→correlate matrix,
   not just silence); honest coverage rows for `Degraded`/`Unavailable`/`PolicyBlocked`.
5. The chain oracles exercise the full `multistep::FamilyBudgets` partition (no starvation of the
   shipped XSS/IDOR/injection/authvuln/bizlogic oracles).

**Notes / risk:** high for the per-sink execution witness (each sink class needs its own Firm
signal — the v8 `ConfidenceRule::ByProtocol` generalization); medium for the registry itself
(proven v8 `PendingRegistry` machinery).

### Phase 73 — Honest output, safety, determinism & close

**Goal:** The shipped close-phase shape (v11 P69 / v10 P64). Findings, coverage, safety gates,
determinism, docs, security review, milestone audit.

**Requirements:** OUT-15, SEC-14, BUILD-24.

**Success criteria (observable):**
1. **OUT-15:** The workflow-bypass finding kinds (`workflow-step-skip` CWE-841 /
   `workflow-step-replay` CWE-837 / `workflow-step-reorder` CWE-841) + the source-to-sink finding
   kinds (`chain-sqli` CWE-89 / `chain-cmdi` CWE-78 / `chain-ssrf` CWE-918 / `chain-redirect`
   CWE-601 / `chain-authz` CWE-639) + per-family coverage table render across
   JSON/NDJSON/SARIF — **CWE-840 NEVER emitted** (test-enforced PROHIBITED category); acceptance-
   only ⇒ Degraded/Tentative; every §9.3 status incl. `PolicyBlocked` + `Unassessed` renders.
2. **SEC-14:** State-pollution + credential hygiene — sentinels/markers use `TaintGen::mint_markers`
   + `PendingRegistry::take` (run-scoped unguessable); no captured token/secret/PII in findings/logs
   (dedicated hygiene tests); state-changing probe classes `PolicyBlocked` unless user-declared;
   the `src/detect/multistep/**` recursive send-monopoly + `_multistep_bypass_direct_send`
   grandchild control fire under `test-bypass`.
3. **BUILD-24:** Determinism — net-free fixture; seeded `ChaCha` + `AtomicUsize`; per-family
   partitions in the separate `multistep::FamilyBudgets` (v7/v9/v11 lists byte-unchanged);
   `witness_budget` rate-limits observe; default `cargo test` count delta vs v11 (363) documented;
   `--features multistep` full suite green; `cargo test --features multistep,bizlogic,authvuln`
   regression green.
4. BUILD-23 re-verified at close: nm cfg-coverage 2/2 + cargo-tree before==after + banned-dep
   matrix + clippy == HEAD baseline (zero new).
5. Docs (README + ARCHITECTURE) refreshed with the two families + scope/consent/RoE (state-
   pollution, destructive-gate, declaration-as-consent); independent security review PASSED;
   MILESTONE-AUDIT = PASS (HIGH grounding, system re-read at HEAD).

**Notes / risk:** low — standard close shape; the security review (state-pollution + send-monopoly
+ the new door) is the load-bearing gate.

## Traceability

| Requirement   | Phase | Summary |
|---------------|-------|---------|
| BUILD-23      | 70 (+re-verify 73) | byte-unchanged default + multistep feature composition-only |
| MULTISTEP-02  | 70 | `Harness::replay_flow` new gated send-class (destructive-gated, metered) |
| MULTISTEP-08  | 70 | sourcing honesty substrate (workflow_phase promotion + anti-inference guard + TaintChainRegistry) |
| MULTISTEP-01  | 71 | user `--flows` declarations |
| MULTISTEP-03  | 71 | workflow step-SKIP oracle (CWE-841, effect-witnessed) |
| MULTISTEP-04  | 71 | workflow step-REPLAY (CWE-837) + REORDER (CWE-841) oracles |
| MULTISTEP-07  | 71 | effect-witness honesty (no Firm without effect; CWE-841 only on effect) |
| MULTISTEP-05  | 72 | chain plant→observe→correlate (TaintChainRegistry + MintedToken) |
| MULTISTEP-06  | 72 | per-sink-class oracles (CWE-89/78/918/601/639/79) + execution witness |
| OUT-15        | 73 | honest output (finding kinds + CWE-841/837/sink-CWEs, never 840) |
| SEC-14        | 73 | state-pollution + hygiene + send-monopoly grandchild control |
| BUILD-24      | 73 | determinism + byte-unchanged re-verify |

**Coverage: 12/12 requirements mapped to exactly one phase. ✓**

---
*Milestone v12.0 roadmap — DRAFTED 2026-07-20. Red-team gate pending (`anvil-roadmap-red-team`); folds land as AUTHORITATIVE amendments above.*
