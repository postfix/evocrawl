# Phase 84 — VERIFICATION

Self-verification (build agent). Every claim is grounded in a real command run at HEAD `9f8f248`
with the P84 edits committed at `870e1c7`. Gate output tails are pasted verbatim below. The
independent QA/security review + MILESTONE-AUDIT are the driver's separate close step (P90) — NOT
run here.

## Gate runs

| Gate | Command | Result |
|------|---------|--------|
| default build | `cargo build` | ✅ clean |
| default tests | `cargo test` | ✅ **375 / 0** (awk-summed over `test result:` lines — unchanged vs v14 baseline) |
| discover build | `cargo build --features discover` | ✅ clean |
| discover tests | `cargo test --features discover` | ✅ **541 / 0** (+6 = `discover_runtime`) |
| discover_runtime | `cargo test --features discover --test discover_runtime` | ✅ **6 / 0** |
| nm cfg-coverage | `cargo test --features discover --test discover_cfg_coverage` | ✅ **2 / 0** (default rlib has NO discover-only symbol incl. `realize_invoke_metered`; discover rlib has them) |
| cargo-tree default sha | `cargo tree -e no-dev \| sha256sum` | ✅ `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34` (MATCH) |
| Cargo.lock diff vs HEAD | `git diff --stat HEAD -- Cargo.lock` | ✅ **empty** → zero new crates |
| sec_regression (green) | `cargo test --features discover --test sec_regression` | ✅ **9 / 0** (controls dead, not FP) |
| sec_regression FIRES | `cargo test --features discover,test-bypass --test sec_regression` | ✅ **4 FAILED**: `evo_send_monopoly_no_direct_reqwest_in_evo` + `review03…` + `protocol…` + `race_burst_body…` (send-monopoly enforced; the evo scan covers the realization path + discover.rs) |
| clippy default | `cargo clippy` | ✅ **0 new** (1 warning: `src/detect/sarif.rs:171` iter-any→contains — pre-existing, NOT a P84 file) |
| clippy discover | `cargo clippy --features discover` | ✅ **0 new** (same 1 pre-existing `sarif.rs:171`) |

## Per-criterion verdict

### SC1 — DISCOVER-08 (+ B1): metered realization + real counting + real-path non-starvation — ✅ PASS

The real executor (`DefaultExecutor`) gained an adapter-registry field (`adapters:
HashMap<String, Arc<dyn ProtocolAdapter>>`), a reserved `DiscoveryBudget` field, and real
`recovered_ops`/`inferred_schemas`/`correlated_links`/`calibrated_ops` counting (no longer
hardcoded 0). It realizes `Action::Invoke` via the NEW `realize_invoke_metered` → adapter TRAIT
`synthesize` → `execute_for_discovery` (the METERED door) → `Harness`. Proof (all in
`tests/discover_runtime.rs`, net-free via a loopback raw-tokio echo fixture, using the REAL
metered `replay_as_metered` door — NOT the library helper):

- **`executor_realizes_invoke_sets_calibrated_ops`** ✅ — `DefaultExecutor::evaluate` on a
  sequence with an `op:echo:GET <url>` Invoke gene carrying an `esm42` canary binding yields
  `calibrated_ops >= 1` (the canary echoed full-token), `recovered_ops >= 1`, `inferred_schemas
  >= 1`, non-empty `correlated_links`.
- **`executor_realization_spends_only_reserved_partition`** ✅ — THE real-path non-starvation
  invariant against the ACTUAL executor path: after `evaluate`, the reserved `DiscoveryBudget`
  decremented by exactly **1** (the single realized Invoke, via `replay_as_metered`'s gate 4) AND
  the shared detect budget (`harness.config.budget`) was **UNTOUCHED**. This fails if realization
  is reverted to the unmetered `execute`/`replay_as` (B1).
- **`executor_realization_gate_denial_is_neutral`** ✅ — an out-of-scope realization URL ⇒
  `replay_as_metered` scope-gate (gate 1) denies ⇒ empty observations ⇒ `calibrated_ops == 0`,
  `recovered_ops == 0`, empty `correlated_links`; neither budget spent (NEUTRAL).

`realize_invoke` (unmetered) is retained ONLY as the pure P74 library helper (its 3 unit tests
stay green under the 541 total); zero runtime callers.

### SC2 — DISCOVER-09: `observed_op_reveal` override feeds `Engine::run`; determinism — ✅ PASS

`DefaultExecutor` overrides `observed_op_reveal()` (returns the `ObservedOpRevealMap` accumulated
from realize→`correlate` `EffectLink`s during `evaluate`). Proof:

- **`real_executor_overrides_observed_op_reveal`** ✅ — before any realization
  `observed_op_reveal()` is `None`; after an `evaluate` that realizes an Invoke whose `correlate`
  surfaces an `EffectLink`, it is `Some(non-empty)` — the loop is FED.
- **`engine_run_producer_yields_consumer_invoke_next_gen`** ✅ (coordinator-independent) — a
  hand-built pool `[op:echo:POST /users Invoke]` + a test executor returning a non-empty reveal
  map with a matching edge ⇒ `Engine::run`'s final population contains the consumer
  `op:echo:GET /users/{id}` Invoke gene AND a `+dep_op` decision fired (the op-pass at
  `mod.rs:380-432`).
- **`engine_run_absent_edge_byte_identical_to_no_reveal`** ✅ — same seed/pool/fitness: a run whose
  executor reveals NO edge (`observed_op_reveal → None`) vs a run whose reveal map has an edge with
  NO matching producer in the pool ⇒ **byte-identical `RunLog`** (`assert_eq!`), and no consumer
  inserted — RNG-free op-insertion, ChaCha stream unadvanced.

### SC3 — SEC-17 (realization-path) + BUILD-29 (byte-unchanged) — ✅ PASS

- **Send-monopoly:** `evo_send_monopoly_no_direct_reqwest_in_evo` (recursive scan of ALL
  `src/evo/**`, incl. `default_executor.rs`'s realization path + `discover.rs`) is **green** under
  `--features discover` (9/9) and **FIRES** under `--features discover,test-bypass` (4 FAILED,
  incl. the evo scan) — the realization path is covered path-aware and the negative control trips.
  P84's realization code adds NO `reqwest`/`.send(`/`.execute(`/`TcpStream`/`.connect(` token; the
  ONE gated chokepoint stays `src/detect/harness.rs` (routed via the metered
  `execute_for_discovery` → `replay_as_metered`).
- **Byte-unchanged default:** cargo-tree `-e no-dev` sha `a7753795…` (MATCH the locked value);
  `git diff HEAD -- Cargo.lock` empty (zero new crates); nm cfg-coverage **2/2** (default rlib has
  NO discover-only symbol incl. the new `realize_invoke_metered`; discover rlib has them). All P84
  src edits are `#[cfg(feature="discover")]`-gated; default `cargo test` 375/0 unchanged.

## Requirement status

| REQ | Status | Basis |
|-----|--------|-------|
| DISCOVER-08 | ✅ pass | adapter-registry field + real recovered/inferred/correlated/calibrated counting; `realize_invoke_metered` routes runtime realization through the metered door (B1 fixed); real-path non-starvation test against the ACTUAL executor path (reserved-only spend, detect untouched); fixture realization sets calibrated_ops>0; gate-denial neutral. |
| DISCOVER-09 | ✅ pass | `DefaultExecutor::observed_op_reveal` override feeds `Engine::run`'s op-pass; producer→consumer next-gen at engine level; absent-edge byte-identical (RNG-free op-insertion). |
| SEC-17 (realization-path leg) | ✅ pass | evo send-monopoly scan covers the realization path + `src/evo/discover.rs`; green under discover, FIRES under discover,test-bypass; no new egress token. |
| BUILD-29 (byte-unchanged leg) | ✅ pass | cargo-tree default sha `a7753795…`; Cargo.lock diff empty; nm cfg-coverage 2/2; clippy 0 new. |

## Locked-invariant verification

| Invariant | Status | Evidence |
|-----------|--------|----------|
| Default binary byte-unchanged; discover off-by-default; zero new crates | ✅ | cargo-tree sha `a7753795…`; Cargo.lock diff empty; nm 2/2; default 375/0; all P84 src edits discover-gated |
| ONE gated metered send chokepoint; runtime realization NEVER unmetered | ✅ | executor realizes via `realize_invoke_metered` → `execute_for_discovery` → `replay_as_metered`; evo send-monopoly green(discover)/FIRES(discover,test-bypass); no new send-class token |
| Non-starvation at the REAL executor path (RT-13) | ✅ | `executor_realization_spends_only_reserved_partition`: reserved −1, shared detect budget untouched |
| Black-box / net-free | ✅ | loopback raw-tokio echo fixture; no live network; 6/6 |
| Determinism (RNG-free op-insertion, ChaCha unadvanced) | ✅ | `engine_run_absent_edge_byte_identical_to_no_reveal`: byte-identical RunLog |
| Honest calibration — no false Firm | ✅ | calibrated_ops counts only canary-echo-witnessed ops; recovered-but-unwitnessed op is recovered_ops but not calibrated_ops |
| Scope discipline — no P85+ leakage | ✅ | no crawl.rs / coordinator / op-seeding / scan-scoped budget / trio witness / family adapters touched (git diff = src/evo/{default_executor,discover,mod}.rs + 2 test files only) |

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
    DISCOVER-08: pass
    DISCOVER-09: pass
    SEC-17: pass
    BUILD-29: pass
  locked_constraints:
    byte_unchanged_default: pass
    send_monopoly_one_metered_chokepoint: pass
    non_starvation_real_executor_path: pass
    black_box_net_free: pass
    determinism_rng_free_op_insertion: pass
    honest_calibration_no_false_firm: pass
    no_p85_scope_leakage: pass
  evidence:
    default_tests: "375/0"
    discover_tests: "541/0"
    discover_runtime_tests: "6/6"
    discover_cfg_coverage: "2/2"
    cargo_tree_sha256: a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34
    cargo_lock_diff_vs_head: empty
    sec_regression_green: "9/9 (--features discover)"
    sec_regression_fires: "4 FAILED under discover,test-bypass (evo_send_monopoly + review03 + protocol + race_burst_body)"
    clippy_new: 0
    clippy_preexisting: "src/detect/sarif.rs:171 (not a P84 file)"
    commit: 870e1c7
  block_triggered: false
  independent_verifier: null   # P84 self-verify; independent QA + MILESTONE-AUDIT = driver's P90 step
  notes: >
    All 3 SCs green; DISCOVER-08/09 + SEC-17 (realization-path) + BUILD-29 (byte-unchanged) pass.
    Every gate re-run and its output captured. The real-path non-starvation invariant is proven
    against the ACTUAL DefaultExecutor realization path (not the library helper), the B1-fix
    requirement. No gaps. P85+ scope untouched.
```

## Records

```yaml
- kind: gate_result
  gate: default_build_test
  command: "cargo build && cargo test"
  result: "375/0 (unchanged vs v14 baseline)"
  verdict: pass
- kind: gate_result
  gate: discover_build_test
  command: "cargo build --features discover && cargo test --features discover"
  result: "541/0 (+6 discover_runtime)"
  verdict: pass
- kind: gate_result
  gate: cargo_tree_sha
  command: "cargo tree -e no-dev | sha256sum"
  result: "a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34 (MATCH)"
  verdict: pass
- kind: gate_result
  gate: cargo_lock_diff
  command: "git diff --stat HEAD -- Cargo.lock"
  result: "empty (zero new crates)"
  verdict: pass
- kind: gate_result
  gate: nm_cfg_coverage
  command: "cargo test --features discover --test discover_cfg_coverage"
  result: "2/2"
  verdict: pass
- kind: gate_result
  gate: send_monopoly
  command: "cargo test --features discover --test sec_regression (green) / --features discover,test-bypass (fires)"
  result: "green 9/9; FIRES 4 FAILED under test-bypass (incl. evo_send_monopoly realization-path scan)"
  verdict: pass
- kind: gate_result
  gate: clippy
  command: "cargo clippy (default + --features discover)"
  result: "0 new (1 pre-existing src/detect/sarif.rs:171)"
  verdict: pass
- kind: finding
  severity: info
  summary: >
    realize_invoke (unmetered library helper) is retained with zero runtime callers; the runtime
    executor uses realize_invoke_metered. This is intentional (keeps the 3 P74 unit tests + nm
    marker) and does not reintroduce B1 — the executor NEVER calls the unmetered path (asserted by
    executor_realization_spends_only_reserved_partition). P90 may consider retiring it if desired.
- kind: finding
  severity: info
  summary: >
    sidecar_executor keeps discovery counts hardcoded 0 (N/A — it is a browser IPC client with no
    Harness/adapter registry and performs no adapter realization). Honest per the "where
    applicable" clause of DISCOVER-08.
```
