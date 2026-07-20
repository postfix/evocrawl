# Phase 70 — VERIFICATION (goal-backward)

**Method:** start from each acceptance criterion, check code REALITY (not the summary), run the
specific proof. Every claim below is grounded in a command output observed this session.

## BUILD-23 — feature + module + byte-unchanged default

### SC-1: `multistep = ["bizlogic","authvuln"]` exists, OFF by default, zero new dep
- **Cargo.toml:222**: `multistep = ["bizlogic", "authvuln"]` — composition-only, no `dep:` edge.
- **Proof**: `cargo tree -e no-dev` default sha256 == `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34`
  (byte-identical to v11 HEAD `a7753795…`). The default graph adds NO crate.

### SC-2: `src/detect/multistep/` module exists, four-part shape, 6 reserved detectors
- **Files**: `src/detect/multistep/{mod,budget,coverage,reserved}.rs` all exist, all
  `#[cfg(feature="multistep")]`-gated via `detect/mod.rs:94`.
- **6 detectors**: `RESERVED_FAMILY_CWES` at `reserved.rs:82-88` lists exactly 6:
  workflow-bypass(841) + chain-sqli(89) + chain-cmdi(78) + chain-ssrf(918) + chain-redirect(601) +
  chain-authz(639). `chain-xss` ABSENT (dropped per [RT:storedxss-double-report-real]).
- **CWE-840 never**: `never_cwe_840` test asserts no entry is 840. ✅
- **All Unavailable**: `reserved_detectors_all_unavailable` test asserts every family_coverage()
  row is `Unavailable`. ✅
- **FamilyBudgets**: 6 partitions (`MULTISTEP_FAMILIES` at `budget.rs:23-30`), each with probe +
  witness. `family_budgets_six_partitions_with_witness` test. ✅

### SC-5: nm cfg-coverage gate 2/2 + sec_regression extension
- **`tests/multistep_cfg_coverage.rs`**: `default_rlib_has_no_multistep_only_symbols` ✅ +
  `negative_control_multistep_rlib_contains_multistep_symbols` ✅ (2/2, default `cargo test`).
- **sec_regression required-files**: `tests/sec_regression.rs:298-313` now includes
  `multistep/{mod,budget,coverage,reserved}.rs`. `review03_send_monopoly_no_direct_reqwest_in_detect`
  passes on default (8/8) and covers the multistep tree (verified:
  `_multistep_bypass_direct_send` found at `multistep/mod.rs:49` under test-bypass). ✅

## MULTISTEP-02 — `Harness::replay_flow` orchestrator

### replay_flow routes TWO existing-door calls through inject_as_gated
- **Code**: `src/detect/harness.rs:1097-1174` — `replay_flow` calls `self.inject_as_gated(..)` for
  BOTH the GET step (:1119) and the POST step (:1166). Zero new `reqwest`/`.send(` tokens; both
  reuse the EXISTING private gate-chain impl.
- **NOT a widening of inject_json_read**: `inject_json_read` (:505) is untouched; `replay_flow`
  constructs `Candidate`s with `Locus::QueryParam` + `Locus::FormField` (both shipped loci).
- **Proof**: `replay_flow_routes_through_gate_chain` test — fixture login page + POST handler;
  GET returns the form HTML, POST lands at 200 on /dashboard, `authenticated=true`. ✅
- **POST denied without --allow-destructive**: `replay_flow_post_denied_without_allow_destructive`
  — gate 2 fires `MethodDenied` on the POST step; GET still passes. ✅
- **Witness budget isolation**: `replay_flow_spends_witness_budget_not_shared` — shared budget
  untouched; witness partition decremented by 2 (GET + POST). ✅

### login helpers pub(crate)
- `src/login.rs:103`: `pub(crate) fn parse_form(..)`. ✅
- `src/login.rs:215`: `pub(crate) fn login_succeeded(..)`. ✅
- `src/login.rs:50`: `pub(crate) struct ParsedForm` with `pub(crate)` fields. ✅

## MULTISTEP-08 (substrate) — honesty spine

### ControlState::workflow_phase promotion
- **Doc**: `src/state.rs:63-68` — updated from "until v10" to "until v12"; declared-only advisory;
  "Kept OUT of `state_id`".
- **state_id invariant**: `workflow_phase_not_in_state_id` test — two ControlStates identical
  except `workflow_phase` (None vs Some("payment")) have the SAME `state_id`. ✅

### TaintChainRegistry + drain_and_correlate_chains
- **Code**: `src/detect/multistep/reserved.rs:166-266`.
- **NOT MintedToken**: `ChainToken { marker: String }` — no callback `host` field (per
  [RT:taintchainregistry-mintedtoken-mismatch]). ✅
- **Synchronous**: `drain_and_correlate_chains` is `pub fn` (NOT `async`); takes a synchronous
  `FnMut` closure, no `Collaborator`, no async poll. ✅
- **DashMap + take**: `TaintChainRegistry::take` removes on correlate (dedup, mirroring
  `PendingRegistry::take`). `registry_record_take_dedup` + `drain_and_correlate_chains_synchronous`
  + `drain_and_correlate_chains_consumes_only_correlated` tests. ✅

### Anti-inference type-level guard
- **Code**: `src/surface.rs:399-429` — `FlowSource { Declared, SpecDerived }` (NO TraceInferred).
- **Firing test**: `anti_inference_flowsource_has_no_trace_inferred` — exhaustive match; adding a
  third variant would fail to compile. ✅

### Additive declared_flows field
- **Struct**: `src/report.rs:332-339` — `#[cfg(feature="multistep")] #[serde(default,
  skip_serializing_if="Vec::is_empty")] pub declared_flows: Vec<crate::surface::DeclaredFlow>`.
- **40 sites**: every `declared_invariants:` construction site now has a matching
  `#[cfg(feature="multistep")] declared_flows: Vec::new(),`. ✅
- **Byte-stable output**: `skip_serializing_if="Vec::is_empty"` + `#[serde(default)]` ⇒ omitted
  when empty (byte-identical to pre-v12 output under default build where the field doesn't exist).

## Send-monopoly proof

- `replay_flow` introduces ZERO new `reqwest`/`.send(`/`.execute()` tokens. Both steps call
  `self.inject_as_gated(..)` — the EXISTING private gate-chain impl. ✅
- `_multistep_bypass_direct_send` negative control in `multistep/mod.rs:49` fires under
  `--features multistep,test-bypass` (verified: `src/detect/multistep/mod.rs:49` found by
  `review03` scan). ✅
- The shipped recursive `sec_regression.rs` scan covers `src/detect/multistep/**` by construction
  (required-files list extended). ✅

## Default byte-unchanged proof

- **nm cfg-coverage**: default rlib contains NONE of `[ReservedMultistepDetector,
  MultistepFamilyPartition, TaintChainRegistry, PendingChain, replay_flow]`. ✅
- **cargo-tree**: default sha256 == `a7753795…` (v11 HEAD). ✅
- **Always-compiled file edits**: `login.rs` (visibility-only: `fn`→`pub(crate) fn`, `struct`→
  `pub(crate) struct` — no new codegen); `state.rs` (doc comment + `#[cfg(test)]` test only);
  `report.rs`/`surface.rs`/`harness.rs`/`detect/mod.rs`/`main.rs` (all edits `#[cfg(feature=
  "multistep")]`-gated). ✅

## Clippy == HEAD

- 3 pre-existing warnings only: `inject/budget.rs:56` (unused_mut), `sarif.rs:171` (contains),
  `authvuln/csrf.rs:106` (too many args). Zero new from v12 code. ✅
