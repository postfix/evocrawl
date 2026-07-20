# Phase 70 — SUMMARY

**Phase:** Foundation, honesty spine, replay-flow door + registry
**Requirements:** BUILD-23, MULTISTEP-02, MULTISTEP-08
**Verdict:** ✅ PASSED — all gates green, real code, no stubs.

## What landed

### BUILD-23 — `multistep` feature + module + gates
- **Cargo.toml**: `multistep = ["bizlogic", "authvuln"]` — composition-only (zero new dep
  declarations; both already shipped; multistep graph = union of bizlogic + authvuln).
- **`src/detect/multistep/`** four-part module mirroring `bizlogic/`:
  - `mod.rs` — module root + `_multistep_bypass_direct_send` negative control.
  - `budget.rs` — `FamilyBudgets` with ALL 6 partitions (probes + witness per family).
  - `coverage.rs` — `FamilyCoverage` re-export + `honest_status` delegation.
  - `reserved.rs` — 6 reserved detectors + `TaintChainRegistry` + `ChainToken` +
    `drain_and_correlate_chains`.
- **6 reserved detectors** (`workflow-bypass` CWE-841 + `chain-sqli` 89 / `chain-cmdi` 78 /
  `chain-ssrf` 918 / `chain-redirect` 601 / `chain-authz` 639 — chain-xss DROPPED per
  [RT:storedxss-double-report-real]); all report honest `Unavailable`.
- **nm cfg-coverage gate** 2/2 (`tests/multistep_cfg_coverage.rs`): default rlib has no
  multistep-only symbols; `--features multistep` rlib has them.
- **cargo-tree default** sha256 == `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34`
  (byte-identical to v11 HEAD).
- **sec_regression** required-files extended to `multistep/{mod,budget,coverage,reserved}.rs`.

### MULTISTEP-02 — `Harness::replay_flow` orchestrator
- New orchestrator method routing TWO existing-door calls (GET-login-page via `QueryParam`
  read-locus candidate, then POST-creds via `FormField` candidate) through `inject_as_gated`
  (gate order scope→method→destructive→budget→rate inherited verbatim). NOT a new send-class,
  NOT a widening of `inject_json_read`.
- `ReplayFlowResult` records both steps' gate outcomes + `authenticated` heuristic.
- `login::parse_form`/`login_succeeded`/`ParsedForm` made `pub(crate)` (visibility-only edit).
- Auth-transition-only; bounded by AUTH-06 ReloginGuard DISCIPLINE.
- 3 functional tests: gate-chain routing, POST-denied-without-allow-destructive,
  witness-budget-not-shared.

### MULTISTEP-08 (substrate) — honesty spine
- **`ControlState::workflow_phase`** promotion: doc updated (stale "until v10" → "until v12");
  declared-only advisory, kept OUT of `state_id` (firing test: two states identical except
  workflow_phase collapse to SAME state_id).
- **`TaintChainRegistry`** + `ChainToken { marker }` + `drain_and_correlate_chains` (synchronous,
  DashMap + take-on-correlate, sibling to `oast/pending.rs`; NOT `MintedToken`, NOT
  `drain_and_correlate` per [RT:taintchainregistry-mintedtoken-mismatch]).
- **Anti-inference type-level guard**: `FlowSource { Declared, SpecDerived }` — NO
  `TraceInferred` variant (firing test: exhaustive match).
- **`DeclaredFlow`** carrier type + additive `declared_flows` `AttackSurface` field (40 literal-
  construction sites updated with `#[cfg(feature="multistep")]`).

## Gate results

| Gate | Result |
|---|---|
| default `cargo build` | ✅ clean (0 warnings) |
| `cargo build --features multistep` | ✅ clean (1 pre-existing warning) |
| default `cargo test` | ✅ 366 green (v11=363, delta +3: +2 cfg-coverage +1 workflow_phase invariant) |
| `cargo test --features multistep` | ✅ 656 green |
| nm cfg-coverage | ✅ 2/2 (default has no multistep-only symbols; multistep has them) |
| cargo-tree default sha256 | ✅ `a7753795…` (byte-identical to v11 HEAD) |
| clippy | ✅ 3 pre-existing warnings (inject/budget, sarif, authvuln/csrf), 0 new from v12 code |
| sec_regression required-files | ✅ extended to multistep/{mod,budget,coverage,reserved}.rs |
| `_multistep_bypass_direct_send` fires | ✅ under `--features multistep,test-bypass` |
| multistep graph banned-dep | ✅ no new banned crate (openssl-probe pre-existing in default) |

## Design forks resolved

All 9 forks pre-resolved by the red-team fold (AUTHORITATIVE) and recorded in CONTEXT.md:
[FORK:replay-flow-door] → orchestrator method; [FORK:workflow-phase-collapse] → OUT of state_id;
[RT:replay-flow-helper-visibility] → pub(crate); [RT:replay-flow-not-generalizable] → auth-only;
[RT:taintchainregistry-mintedtoken-mismatch] → NOT MintedToken; [RT:storedxss-double-report-real] →
chain-xss dropped; [RT:p71-p72-not-fully-disjoint] → all pre-registered; [RT:workflow-phase-stale-
v10-comment] → v12; [RT:relogin-guard-precedent-overload] → DISCIPLINE not type.
