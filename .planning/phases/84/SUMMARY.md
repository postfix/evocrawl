---
phase: 84
title: "Runtime realization foundation (executor + engine) — DISCOVER-08 + DISCOVER-09 + SEC-17 (realization-path) + BUILD-29 (byte-unchanged leg)"
author: engineer
responsible: engineer
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
verdict: passed
---

# Phase 84 — SUMMARY

**Phase:** Make v13's DORMANT active-discovery loop REAL at the executor/engine level —
coordinator-independent, fully unit/engine-testable, no concurrency.
**Requirements:** DISCOVER-08 (+ BLOCKER B1 fix), DISCOVER-09, SEC-17 (realization-path leg),
BUILD-29 (byte-unchanged leg).
**Verdict:** ✅ PASSED — all 3 success criteria green. Default byte-unchanged (cargo-tree sha
`a7753795…`, Cargo.lock diff vs HEAD empty, nm cfg-coverage 2/2 — all P84 src edits are
`#[cfg(feature="discover")]`-gated); default `cargo test` **375/0** (unchanged); `--features
discover` **541/0** (+6 = `discover_runtime`); send-monopoly green (`discover`) / FIRES
(`discover,test-bypass`); clippy **0 new** (1 pre-existing: `src/detect/sarif.rs:171`, a file P84
does not touch). Commit `870e1c7`.

## What landed

### 1. DISCOVER-08 — metered runtime realization + real counting (BLOCKER B1 fix)

**`src/evo/discover.rs` — `realize_invoke_metered` (NEW).** The METERED runtime-realization
sibling of the shipped `realize_invoke`: identical `parse_op_ref` → schema-blind stub
`RecoveredOperation` → adapter TRAIT `synthesize(&op, &bindings)` path, but the send routes through
`adapter.execute_for_discovery(&msg, harness, budget.as_enum_budget())` — the METERED door
(`replay_as_metered`/`inject_json_read_metered`) that spends the RESERVED `DiscoveryBudget`
partition at gate 4, NEVER the shared detect budget. This is the B1 fix: the shipped
`realize_invoke` (unmetered `execute` ⇒ `replay_as` ⇒ shared detect budget) is RETAINED unchanged
as the pure P74 library helper (its 3 unit tests stay green) with **zero runtime callers**; the
runtime executor realizes through `realize_invoke_metered`. NO new send-class, NO new Harness door
— mirrors `probe_with_token`'s metered routing. Re-exported from `src/evo/mod.rs`.

**`src/evo/default_executor.rs` — adapter registry + counting.** `DefaultExecutor` gains three
`#[cfg(feature="discover")]` fields: `adapters: HashMap<String, Arc<dyn ProtocolAdapter>>` (the
adapter registry, keyed by `capability_id`), `discovery_budget: DiscoveryBudget` (the reserved
partition, `new(0)`=unlimited by default), `op_reveal_map: ObservedOpRevealMap`. Builders:
`register_adapter`, `set_discovery_budget`, `op_reveal_map()`. `evaluate` now collects
`Action::Invoke` genes (the `Action::Invoke => {}` no-op at the old `:594` now pushes) and, via the
new private async `realize_invokes`, realizes each through `realize_invoke_metered`, then folds a
`DiscoveryTally` into the returned `SequenceOutcome` at **every** exit (no-submit, no-target,
submit-Ok — replacing the hardcoded `recovered_ops:0`/`inferred_schemas:0`/`correlated_links:[]`/
`calibrated_ops:0` at the old `:699-705` — and submit-Err neutral):
- `recovered_ops` / `inferred_schemas` ← `adapter.normalize(&obs)`;
- `correlated_links` ← `adapter.correlate(&obs)` (also fed to `op_reveal_map` for DISCOVER-09);
- `calibrated_ops` ← +1 per realized op whose sent binding canary echoed full-token in a response
  (reusing the shipped `canary_echo`/`is_canary_marker` oracle — FIT-01 calibration primary; the
  Firm subset). A recovered-but-unwitnessed op is `recovered_ops` but NOT `calibrated_ops` (no
  false Firm). A gate-denied realization yields no observations ⇒ a NEUTRAL (zero) contribution.

`sidecar_executor` is N/A (a browser IPC client with no Harness/adapter registry — it performs no
adapter realization; its discovery counts stay `0`, honestly).

### 2. DISCOVER-09 — feed the op-level loop at the engine level

**`src/evo/default_executor.rs` — `observed_op_reveal()` override** on `impl Executor for
DefaultExecutor` (mirrors `observed_reveal`): returns `Some(op_reveal_map.clone())` when non-empty,
else `None`. `Engine::run`'s cfg-gated op-level dependency-ordered pass (`src/evo/mod.rs:380-432`,
wired in P77) reads it and emits consumer `Action::Invoke` genes in the next generation. Empty ⇒
`None` ⇒ op-pass dormant ⇒ byte-identical to the no-op-reveal run.

### 3. SEC-17 (realization-path leg) + BUILD-29 (byte-unchanged leg)

The recursive `evo_send_monopoly_no_direct_reqwest_in_evo` scan already covers ALL of `src/evo/**`
(incl. `default_executor.rs`'s realization path + `discover.rs`) path-aware; P84's realization code
adds NO `reqwest`/send-class token, so it passes and FIRES under `discover,test-bypass` (the
`_discover_bypass_direct_send` / `_evo_bypass_direct_send` controls trip). The `discover_cfg_coverage`
nm gate gains a `realize_invoke_metered` marker (proving the new metered symbol is absent from the
default rlib / present under discover) and stays 2/2. `cargo tree -e no-dev` default sha unchanged.

## Key decisions (all derivable — NO co-driver fork)

- **Metered realization = NEW `realize_invoke_metered` (FORK 3 / B1).** Retain the shipped
  `realize_invoke` as the test-only library helper; the executor's runtime realization uses the
  metered sibling. Rejected mutating `realize_invoke`'s signature (breaks 3 shipped unit tests +
  the nm marker) for no gain.
- **Calibration = canary-echo witness** (matches execute.rs's `calibrated_ops` field doc verbatim).
- **Executor-owned per-instance `DiscoveryBudget`** (default unlimited); the SCAN-SCOPED shared
  reserved budget is DISCOVER-10 (P85).

## Deviations / notes

- **`observed_op_reveal` engine-level proof reuses the P77 pattern.** The engine-level op-pass
  firing was already proven in P77 (`discover_loop.rs`) with a test executor; P84's NEW capability
  is the REAL executor (`DefaultExecutor`) overriding `observed_op_reveal` (proven by
  `real_executor_overrides_observed_op_reveal`) plus the byte-identical-determinism leg
  (`engine_run_absent_edge_byte_identical_to_no_reveal`). `engine_run_producer_yields_consumer_invoke_next_gen`
  re-proves the op-pass contract with a P84-scoped `RevealingExecutor`.
- Nothing from P85+ was touched: no coordinator dispatch / `crawl.rs` / op-seeding /
  scan-scoped shared budget / trio witness / `w_discover` ablation / SOAP-gRPCWeb-AsyncAPI adapters
  / `classify_probe` "http" arm / `discovery_coverage_table` rows.

## Files

### New
- `tests/discover_runtime.rs` — 6 tests (`#![cfg(feature="discover")]`, net-free): 3 real-path
  DISCOVER-08 (calibrated_ops>0; reserved-only spend; gate-denial neutral) + 3 engine-level
  DISCOVER-09 (real-executor override; producer→consumer next-gen; absent-edge byte-identical).
- `.planning/phases/84/{CONTEXT,PLAN,SUMMARY,VERIFICATION}.md`.

### Modified (always-compiled files — all edits `#[cfg(feature="discover")]`-gated)
- `src/evo/discover.rs` — `realize_invoke_metered`.
- `src/evo/default_executor.rs` — adapter-registry/budget/op-map fields + builders +
  `realize_invokes` + `DiscoveryTally` + Invoke realization folding + `observed_op_reveal` override.
- `src/evo/mod.rs` — re-export `realize_invoke_metered`.
- `tests/discover_cfg_coverage.rs` — `realize_invoke_metered` nm marker.

## gate_result

```yaml
gate_result:
  phase: 84
  verdict: passed
  criteria:
    SC1_DISCOVER08_metered_realization_and_counting_real_path_nonstarvation: pass
    SC2_DISCOVER09_observed_op_reveal_feeds_engine_op_pass_determinism: pass
    SC3_SEC17_realization_path_scan_BUILD29_byte_unchanged: pass
  requirements_status:
    DISCOVER-08: pass   # metered realize_invoke_metered + real recovered/inferred/correlated/calibrated counting; B1 fixed
    DISCOVER-09: pass   # DefaultExecutor overrides observed_op_reveal; Engine::run op-pass fed; byte-identical absent an edge
    SEC-17: pass        # realization-path leg — evo send-monopoly scan covers default_executor.rs + discover.rs, FIRES under test-bypass
    BUILD-29: pass      # byte-unchanged leg — cargo-tree sha a7753795…, Cargo.lock empty, nm cfg-coverage 2/2
  locked_constraints:
    byte_unchanged_default: pass
    send_monopoly_one_metered_chokepoint: pass
    non_starvation_real_executor_path: pass
    black_box_net_free: pass
    determinism_rng_free_op_insertion: pass
    honest_calibration_no_false_firm: pass
  evidence:
    default_tests: "375/0"
    discover_tests: "541/0"       # +6 discover_runtime
    discover_runtime_tests: "6/6"
    discover_cfg_coverage: "2/2 (+ realize_invoke_metered marker)"
    cargo_tree_sha256: a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34
    cargo_lock_diff_vs_head: empty
    sec_regression_green: "9/9 (--features discover)"
    sec_regression_fires: "4 FAILED under discover,test-bypass (evo_send_monopoly + review03 + protocol + race_burst_body)"
    clippy_new: 0                 # 1 pre-existing (src/detect/sarif.rs:171 — not a P84 file)
    new_tests:
      - "executor_realizes_invoke_sets_calibrated_ops: pass"
      - "executor_realization_spends_only_reserved_partition: pass"
      - "executor_realization_gate_denial_is_neutral: pass"
      - "real_executor_overrides_observed_op_reveal: pass"
      - "engine_run_producer_yields_consumer_invoke_next_gen: pass"
      - "engine_run_absent_edge_byte_identical_to_no_reveal: pass"
  block_triggered: false
  commit: 870e1c7
  notes: >
    P84 wires v13's dormant active-discovery loop into a real runtime at the executor/engine level,
    coordinator-independent. DefaultExecutor gains an adapter registry + reserved DiscoveryBudget +
    ObservedOpRevealMap; it realizes Action::Invoke through the NEW realize_invoke_metered (adapter
    TRAIT synthesize → execute_for_discovery → the metered Harness door, spending ONLY the reserved
    partition — B1 fix) and folds real recovered_ops/inferred_schemas/correlated_links/calibrated_ops
    into the outcome (no longer hardcoded 0). It overrides observed_op_reveal so Engine::run's op-pass
    is fed. The real-path non-starvation invariant is asserted against the ACTUAL executor path
    (executor_realization_spends_only_reserved_partition): the reserved partition decrements by 1, the
    shared detect budget is untouched. Net-free (loopback echo fixture). Default byte-unchanged (sha
    a7753795…, Cargo.lock empty, nm 2/2, all edits discover-gated). sidecar_executor N/A (no Harness).
    P85+ (coordinator dispatch, op-seeding, scan-scoped budget, trio witness, families) untouched.
```
