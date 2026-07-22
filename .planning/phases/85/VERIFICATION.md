# Phase 85 — VERIFICATION

Self-verification (build agent). Every claim is grounded in a real command run at HEAD `61ca4a9`
(P84 close) with the P85 edits committed at `6e9045a` → `e1317e5` → `4d48072`. Gate output tails are
pasted verbatim below. The independent QA/security review + MILESTONE-AUDIT are the driver's separate
close step — NOT run here.

## Gate runs

| Gate | Command | Result |
|------|---------|--------|
| default build | `cargo build` | ✅ clean |
| default tests | `cargo test` | ✅ **375 / 0** (awk-summed over `test result:` lines — unchanged vs P84 baseline) |
| discover build | `cargo build --features discover` | ✅ clean |
| discover tests | `cargo test --features discover` | ✅ **544 / 0** (+3 = the P85 dispatch tests) |
| discover_runtime | `cargo test --features discover --test discover_runtime` | ✅ **9 / 0** (6 P84 + 3 P85) |
| nm cfg-coverage | `cargo test --features discover --test discover_cfg_coverage` | ✅ **2 / 0** (default rlib has NO discover-only symbol incl. `seed_op_genes` / `fold_ops_into_surface`; discover rlib has them) |
| cargo-tree default sha | `cargo tree -e no-dev \| sha256sum` | ✅ `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34` (MATCH) |
| Cargo.lock diff vs HEAD | `git diff --stat HEAD -- Cargo.lock` | ✅ **empty** → zero new crates, no `Cargo.toml [dependencies]` line added |
| sec_regression (green) | `cargo test --features discover --test sec_regression` | ✅ **9 / 0** (controls dead, not FP) |
| sec_regression FIRES | `cargo test --features discover,test-bypass --test sec_regression` | ✅ **4 FAILED**: `evo_send_monopoly_no_direct_reqwest_in_evo` + `review03…` + `protocol…` + `race_burst_body…` (send-monopoly enforced; the evo scan covers the realization path) |
| clippy default | `cargo clippy` | ✅ **0 new** (1 warning: `src/detect/sarif.rs:171` iter-any→contains — pre-existing, NOT a P85 file) |
| clippy discover | `cargo clippy --features discover` | ✅ **0 new** (same 1 pre-existing `sarif.rs:171`) |
| crawl.rs dispatch send-free | `git diff HEAD~2 -- src/crawl.rs \| grep '^+' \| grep -E 'reqwest\|\.send(\|\.execute(\|replay_as\|TcpStream\|Client::'` | ✅ **no matches** — the P85 dispatch adds ZERO send-class token |

### discover_runtime tail (9/9)

```
running 9 tests
test seed_op_genes_builds_producer_invoke_genes ... ok
test engine_run_producer_yields_consumer_invoke_next_gen ... ok
test engine_run_absent_edge_byte_identical_to_no_reveal ... ok
test executor_realization_gate_denial_is_neutral ... ok
test executor_realization_spends_only_reserved_partition ... ok
test executor_realizes_invoke_sets_calibrated_ops ... ok
test real_executor_overrides_observed_op_reveal ... ok
test coordinator_folds_discovered_op_into_detect_surface ... ok
test scan_scoped_budget_bounds_probes_across_concurrent_pages ... ok
test result: ok. 9 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
```

## Per-criterion verdict

### SC1 — coordinator builds + owns the adapter registry; recovered ops seed producer Invoke genes — ✅ PASS

`EvoCtx` (crawl.rs) gained `adapters: Arc<Vec<Arc<dyn ProtocolAdapter>>>` + `discovery_policy` +
`discovery_budget` (`#[cfg(feature="discover")]`); the registry (an `OpenApiAdapter`) is built ONCE
at the coordinator and handed to every per-page `DefaultExecutor` via `register_adapter`. `run_esm`
builds a minimal per-page surface (page URL + ladder endpoints), runs each adapter's pure `discover`,
and `pool.extend(seed_op_genes(&candidates))`. Proof:

- **`seed_op_genes_builds_producer_invoke_genes`** ✅ — one recovered op → one `Action::Invoke` gene
  with `element_ref == "op:echo:GET /users"`; dedup by `element_ref` holds; empty → empty. This is
  the pool entry the op-pass depends on (red-team M3: `dependency_ordered_op` inserts a consumer
  Invoke ONLY when a producer op gene is present).
- The registry ownership + hand-off compiles + runs in the real coordinator path (crawl.rs `run_esm`
  register loop + `evaluate` realizing the seeded producer, exercised end-to-end in the SC3 test's
  executor drive).

### SC2 — scan-scoped shared reserved DiscoveryBudget; scan-scale non-starvation — ✅ PASS

ONE `DiscoveryBudget::new(scan_max)` is built at the coordinator and cloned into every per-page
executor (`set_discovery_budget`). It wraps `EnumBudget = Arc<AtomicUsize>` spent via a lock-free
`fetch_update` CAS at the metered door's gate 4, so all clones decrement the SAME counter. Proof:

- **`scan_scoped_budget_bounds_probes_across_concurrent_pages`** ✅ — ONE `DiscoveryBudget::new(4)`
  cloned into **N=8** concurrent `JoinSet` tasks (per-page executors), each realizing **3** producer
  Invoke genes against a loopback echo fixture (24 realization attempts). After join:
  `shared.remaining() == 0` — TOTAL probe spend is bounded by M=4, NOT N×M=32 (the red-team M5
  per-page-fresh-partition bug); AND the shared detect budget (`harness.config.budget`) is UNTOUCHED
  (discovery never deducts from it, RT-13). Data-race-free (the atomic CAS) + deterministic (asserts
  the TOTAL bound, not a per-task split).

### SC3 — discovered/reachable ops fold into frontier + v2 detect-engine surface — ✅ PASS

The executor retains live-`normalize`d op records (`recovered_ops_detail` + `recovered_operations()`
accessor); `fold_ops_into_surface` folds them into `rest_operations` + returns concrete-GET frontier
URLs; the coordinator (`apply_esm_batch`) writes them to `CrawlReport.rest_operations` (carried into
the detect surface by `AttackSurface::from_report`) + enqueues the GET URLs as scored seeds. Proof:

- **`coordinator_folds_discovered_op_into_detect_surface`** ✅ — drives the REAL executor path
  (seed a producer Invoke via `seed_op_genes`, `evaluate` realizes it through the metered door
  against the echo fixture), collects `exec.recovered_operations()`, then `fold_ops_into_surface`:
  `rest_operations` contains a `RestOperation { method:"GET", path:"/users", reachable:true,
  mutating:false }` (the discovered op appears in the detect-engine surface) AND the returned frontier
  seeds contain the concrete `/users` GET URL (the frontier fold). Byte-unchanged default held
  (cargo-tree sha + nm 2/2).

## Requirement status

| REQ | Status | Basis |
|-----|--------|-------|
| DISCOVER-10 (dispatch half) | ✅ pass | (a) `EvoCtx` owns the adapter registry, handed to per-page executors; (b) `seed_op_genes` from per-page `adapter.discover` seeds producer Invoke genes (M3); (c) ONE scan-scoped shared reserved `DiscoveryBudget` (Arc<AtomicUsize>) bounds probe volume across the concurrent JoinSet + never deducts from detect (M5 / RT-13); (d) `fold_ops_into_surface` folds live-recovered ops into `rest_operations`/`concrete_get_endpoints` + the frontier. The end-to-end trio WITNESS is P86 (not claimed here). |

## Locked-invariant verification

| Invariant | Status | Evidence |
|-----------|--------|----------|
| Default binary byte-unchanged; discover off-by-default; zero new crate declarations | ✅ | cargo-tree sha `a7753795…`; Cargo.lock diff empty; nm 2/2; default 375/0; all P85 src edits discover-gated |
| ONE gated metered send chokepoint; runtime realization NEVER unmetered | ✅ | all realization rides P84's `realize_invoke_metered` → `execute_for_discovery` → the metered door; crawl.rs dispatch is send-free (grep of the diff — no send token); evo send-monopoly green(discover)/FIRES(discover,test-bypass) |
| Non-starvation at SCAN scope (RT-13 / locked-constraint #7) | ✅ | `scan_scoped_budget_bounds_probes_across_concurrent_pages`: shared reserved partition exhausted at M across N pages; shared detect budget untouched |
| Concurrency data-race-free + deterministic tests | ✅ | shared budget = lock-free `Arc<AtomicUsize>` CAS; registry `Arc`-shared read-only; each executor owns its own accumulators; the non-starvation test asserts the TOTAL bound, not a per-task interleave |
| Black-box / net-free | ✅ | loopback raw-tokio echo fixture; hand-built pools; no live network |
| Honest — no fabricated reachability | ✅ | only live-`normalize`d ops fold as `reachable`; seed candidates are NOT folded |
| Scope discipline — no P86 leakage | ✅ | no trio witness / FixtureServer-with-production-OpenApiAdapter / w_discover ablation / DISCOVER-11 / SOAP-gRPCWeb-AsyncAPI TRAIT surfaces touched (diff = src/evo/{discover,default_executor,mod}.rs + src/crawl.rs + src/report.rs + 2 test files) |

## Records

```yaml
- kind: gate_result
  gate: default_build_test
  command: "cargo build && cargo test"
  result: "375/0 (unchanged vs P84 baseline)"
  verdict: pass
- kind: gate_result
  gate: discover_build_test
  command: "cargo build --features discover && cargo test --features discover"
  result: "544/0 (+3 P85 dispatch tests)"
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
  result: "2/2 (+ seed_op_genes, fold_ops_into_surface markers)"
  verdict: pass
- kind: gate_result
  gate: send_monopoly
  command: "cargo test --features discover --test sec_regression (green) / --features discover,test-bypass (fires)"
  result: "green 9/9; FIRES 4 FAILED under test-bypass (evo_send_monopoly covers the realization path); crawl.rs dispatch send-free (grep of diff, no send token)"
  verdict: pass
- kind: gate_result
  gate: clippy
  command: "cargo clippy (default + --features discover)"
  result: "0 new (1 pre-existing src/detect/sarif.rs:171)"
  verdict: pass
- kind: gate_result
  gate: new_tests
  command: "cargo test --features discover --test discover_runtime"
  result: "9/9 — seed_op_genes_builds_producer_invoke_genes, scan_scoped_budget_bounds_probes_across_concurrent_pages, coordinator_folds_discovered_op_into_detect_surface all pass"
  verdict: pass
- kind: finding
  severity: info
  summary: >
    Send-monopoly "crawl path covered": the crawl.rs discovery dispatch is send-free orchestration
    (register_adapter / set_discovery_budget / adapter.discover / seed_op_genes / engine.run /
    fold_ops_into_surface). ALL realization sends live in src/evo (realize_invoke_metered →
    execute_for_discovery → the metered Harness door), which evo_send_monopoly covers path-aware and
    fires under discover,test-bypass. A blanket reqwest-ban scan on crawl.rs is infeasible (it OWNS
    the crawl client); coverage of the realization path is where the sends actually are. Verified by
    grep that the P85 crawl.rs additions add zero send-class token. P90 may consider a crawl.rs-scoped
    region scan if desired, but no bypass is introduced.
- kind: finding
  severity: info
  summary: >
    Discovery dispatch rides the existing ESM spawn guard (!forms.is_empty()) — discovery runs on the
    form pages where evo already runs. run_esm's pool-empty early-return was loosened to run a
    seed-only pool, but ESM only spawns on form pages today, so a form-free page with discoverable ops
    is not yet probed. Conservative (no new per-page egress path). Widening the spawn guard to all
    fetched pages is a follow-up if the witness (P86) needs form-free discovery.
```
