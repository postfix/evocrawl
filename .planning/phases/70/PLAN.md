# Phase 70 — PLAN

**Goal:** Land all shared v12 substrate (feature, module, door, registry, gates, field) so P71/P72
are disjoint additive oracle impls and the default binary is provably byte-unchanged.

**Grounded in:** ROADMAP.md P70 entry + Red-team fold (AUTHORITATIVE), REQUIREMENTS.md
(BUILD-23/MULTISTEP-02/MULTISTEP-08), bizlogic/ four-part precedent, harness.rs inject_as_gated,
state.rs compute_state_id, login.rs parse_form/login_succeeded, oast/pending.rs DashMap+take.

## Sub-plans (dependency-ordered; a–c parallelizable after scaffold)

### (a) `multistep` feature + module skeleton + reserved detectors + budgets

1. **Cargo.toml** — add `multistep = ["bizlogic", "authvuln"]` under `[features]` (composition-only:
   both already shipped; zero new dep declaration). Document as OFF-by-default, byte-unchanged
   default (nm cfg-coverage + cargo-tree gates).
2. **src/detect/mod.rs** — add `#[cfg(feature = "multistep")] pub mod multistep;` with doc comment
   mirroring the bizlogic block (lines 77-85).
3. **src/detect/multistep/mod.rs** — module root: `pub mod budget; pub mod coverage; pub mod reserved;`
   re-exports. Negative control `_multistep_bypass_direct_send` under `#[cfg(feature = "test-bypass")]`
   mirroring `bizlogic/mod.rs:50-55`.
4. **src/detect/multistep/budget.rs** — `FamilyBudgets` mirroring `bizlogic/budget.rs`:
   - `MULTISTEP_FAMILIES: &[&str]` = `["workflow-bypass", "chain-sqli", "chain-cmdi", "chain-ssrf",
     "chain-redirect", "chain-authz"]` (6 families; chain-xss DROPPED per [RT:storedxss-double-report-real]).
   - `FamilyPartition { probes, witnesses }` (distinctive name for nm gate).
   - `FamilyBudgets::new(per_family_probes, per_family_witnesses)` + `with_defaults()` + `for_family()`
     + `probe_budget()` + `witness_budget()`. Defaults 64/64 per family.
5. **src/detect/multistep/coverage.rs** — re-export `FamilyCoverage` from `inject::coverage` +
   `honest_status` from `capability.rs` (identical to `bizlogic/coverage.rs`).
6. **src/detect/multistep/reserved.rs** — 6 reserved detectors + TaintChainRegistry:
   - Family-name constants (`FAMILY_WORKFLOW_BYPASS`, `FAMILY_CHAIN_*`).
   - `RESERVED_FAMILY_CWES: &[(&str, u32)]` — ALL 6 (workflow-bypass→841, chain-sqli→89,
     chain-cmdi→78, chain-ssrf→918, chain-redirect→601, chain-authz→639). NEVER CWE-840.
   - `ReservedMultistepDetector { name, cwe }` impl `Detector` (honest `Unavailable` via
     `honest_status(true,false,false,false)`; extracts no candidates).
   - `reserved_detectors() -> Vec<Box<dyn Detector>>` — builds all 6 from `RESERVED_FAMILY_CWES`.
   - **TaintChainRegistry** — `DashMap<String, PendingChain>` keyed by marker; `ChainToken { marker:
     String }` (NOT MintedToken — no callback host per [RT:taintchainregistry-mintedtoken-mismatch]);
     `record()` + `take()` (take-on-correlate dedup) + `pending_len()` + `pending_markers()`.
   - **drain_and_correlate_chains** — synchronous function: takes `&TaintChainRegistry` + a
     closure mapping `marker → Option<ChainCorrelation>` (P72 supplies the `Harness::observe`-based
     sink observer); returns `Vec<ChainCorrelation>`. No async, no Collaborator.

### (b) Harness::replay_flow orchestrator + login helpers

1. **src/login.rs** — change `fn parse_form` → `pub(crate) fn parse_form` and `fn login_succeeded`
   → `pub(crate) fn login_succeeded` (visibility-only; no default codegen change; per
   [RT:replay-flow-helper-visibility]).
2. **src/detect/harness.rs** — add under `#[cfg(feature = "multistep")]`:
   - `ReplayFlowResult { get_login_page: Result<HarnessResult, HarnessError>, post_credentials:
     Option<Result<HarnessResult, HarnessError>>, authenticated: bool }` — typed gate_result
     recording both steps' outcomes.
   - `Harness::replay_flow(&self, identity: &Identity, login: &FormLogin, witness_budget:
     &EnumBudget) -> Result<ReplayFlowResult, HarnessError>`:
       - **Step 1 (GET-login-page):** build a `Candidate { method:"GET", url:login.login_url,
         locus: Locus::QueryParam("_evo_replay"), .. }`, call `self.inject_as_gated(identity,
         &get_candidate, "", true, Some(witness_budget))` (gate chain: scope→method→destructive→
         budget(from witness_budget)→rate→send). Record in `ReplayFlowResult.get_login_page`.
       - **Step 2 (parse):** `crate::login::parse_form(&body, &base_url, login)` (pub(crate)).
       - **Step 3 (POST-creds):** split parsed fields into `(password_field, other_fields, password)`,
         build `Candidate { method:parsed.method, url:parsed.action, locus: Locus::FormField{..} }`,
         call `self.inject_as_gated(identity, &post_candidate, &password, true, Some(witness_budget))`.
         Record in `ReplayFlowResult.post_credentials`.
       - **authenticated:** inline `login_succeeded` adaptation on HarnessResult fields
         (`final_url` not a login page + status 2xx) — NO new login.rs function (avoids default
         codegen change).
   - Auth-transition-only doc; bounded by AUTH-06 ReloginGuard DISCIPLINE (bounded attempts +
     backoff, mirroring `session.rs:73-84` pattern — NOT the type).

### (c) ControlState::workflow_phase promotion + anti-inference guard

1. **src/state.rs:63-65** — update the stale doc comment: "ALWAYS `None` until v12 (RT:MINOR-2); v12
   promotes it to a declared-only advisory kept OUT of `state_id` (equality-collapse invariant
   preserved)." ([RT:workflow-phase-stale-v10-comment]). No type change (already `Option<String>`).
2. **src/state.rs tests** — add `workflow_phase_not_in_state_id`: two `ControlState`s identical
   except `workflow_phase` (one `None`, one `Some("checkout")`) MUST have the SAME `state_id`.
3. **src/surface.rs** — add under `#[cfg(feature = "multistep")]`:
   - `enum FlowSource { Declared, SpecDerived }` — NO `TraceInferred` variant (anti-inference
     type-level guard; MULTISTEP-08).
   - `struct DeclaredFlow { id: String, source: FlowSource }` — P70 carrier (P71 fills the full
     `WorkflowFlow`/`Step`/`FlowVariant` model; the carrier is the AttackSurface field type).
   - Firing test (multistep-gated): `FlowSource` has exactly 2 variants; no `TraceInferred`.

### (d) Additive declared_flows AttackSurface field (~40 sites)

1. **src/report.rs:331** — add after `declared_invariants`:
   `#[cfg(feature = "multistep")] #[serde(default, skip_serializing_if = "Vec::is_empty")]
   pub declared_flows: Vec<crate::surface::DeclaredFlow>`.
2. **src/report.rs:392 (from_report)** + **src/report.rs:611 (sample)** — add
   `#[cfg(feature = "multistep")] declared_flows: Vec::new(),`.
3. **~38 test files + src/detect/bizlogic/reserved.rs** — add
   `#[cfg(feature = "multistep")] declared_flows: Vec::new(),` after each `declared_invariants:`
   line (mirrors v11 declared_invariants discipline exactly; multistep ⊃ proto so every proto site
   needs it). Mechanical sweep.

### (e) Gates

1. **tests/sec_regression.rs:298-307** — extend the required-files list to include
   `"multistep/mod.rs"`, `"multistep/budget.rs"`, `"multistep/coverage.rs"`,
   `"multistep/reserved.rs"`. (Per [RT:sec-regression-tripwire-not-extended]; the per-module
   `_multistep_bypass_direct_send` control assertion extension is P73/SEC-14.)
2. **tests/multistep_cfg_coverage.rs** — mirror `bizlogic_cfg_coverage.rs`:
   - `MULTISTEP_MARKERS: &[&str]` = `["ReservedMultistepDetector", "MultistepFamilyPartition",
     "TaintChainRegistry", "ChainToken", "drain_and_correlate_chains"]` (distinctive multistep-only
     symbols; the `FamilyPartition` name is unique to multistep via the `MultistepFamilyPartition`
     alias — see budget.rs).
   - `default_rlib_has_no_multistep_only_symbols` (2/2 form) + negative control
     `negative_control_multistep_rlib_contains_multistep_symbols`.
   - NOT feature-gated (runs on default `cargo test`); each build uses own target-dir.
3. **src/main.rs** — under `#[cfg(feature = "multistep")]`, register
   `for d in crate::detect::multistep::reserved::reserved_detectors() { registry.register(d); }`
   (mirrors the bizlogic reserved loop at main.rs:933-935).

### (f) Functional tests (multistep-gated)

**tests/multistep_foundation.rs** (gated `#[cfg(feature="multistep")]`, uses in-process fixture):
- `replay_flow_routes_through_gate_chain`: fixture login page + POST handler; call `replay_flow`;
  assert `get_login_page` is Ok + `post_credentials` is Some(Ok) + `authenticated` matches.
- `replay_flow_fires_under_test_bypass`: the module's `_multistep_bypass_direct_send` exists.
- `reserved_detectors_all_unavailable`: 6 detectors, each `family_coverage()` is `Unavailable`.
- `family_budgets_six_partitions`: all 6 families present, each with probe+witness partitions.
- `taint_chain_registry_record_take`: record a `PendingChain`, `take` removes it (dedup).
- `drain_and_correlate_chains_synchronous`: synchronous drain returns correlations.
- `anti_inference_no_trace_inferred`: `FlowSource` variants are `Declared`+`SpecDerived` only.

## Verification plan (goal-backward)

1. `cargo build` (default) — compiles, no multistep code linked.
2. `cargo build --features multistep` — compiles, both families' substrate active.
3. `cargo test` (default) — green; documented delta vs v11 363 (+cfg-coverage 2 + state invariant
   1 = +3 expected → 366).
4. `cargo test --features multistep` — green (suite + multistep_foundation).
5. nm cfg-coverage 2/2 (via the default-run test).
6. `cargo tree -e no-dev` sha256 == `a7753795…` (unchanged).
7. clippy == HEAD (zero new).
8. sec_regression required-files extension + `_multistep_bypass_direct_send` fires under test-bypass.

## Risk

High — the milestone's risk peak (new orchestrator door + workflow_phase promotion + registry +
byte-unchanged proof). Forks resolved in CONTEXT; the extend-never-bypass invariant is load-bearing.
