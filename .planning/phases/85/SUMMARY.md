---
phase: 85
title: "Coordinator discovery dispatch + scan-scoped budget — DISCOVER-10 (dispatch half)"
author: engineer
responsible: engineer
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
verdict: passed
---

# Phase 85 — SUMMARY

**Phase:** wire the P84-realized active-discovery loop into an actual concurrent multi-page scan at
the crawl COORDINATOR level — the iceberg the red-team flagged (M3 op-seeding, M5 scan-scoped budget
partitioning, adapter-registry lifecycle, detect-surface fold-back).
**Requirements:** DISCOVER-10 (dispatch half — parts a/b/c/d; the end-to-end trio WITNESS is P86).
**Verdict:** ✅ PASSED — all 3 success criteria green. Default byte-unchanged (cargo-tree sha
`a7753795…`, Cargo.lock diff vs HEAD empty, nm cfg-coverage 2/2 — all P85 src edits are
`#[cfg(feature="discover")]`-gated); default `cargo test` **375/0** (unchanged); `--features
discover` **544/0** (+3 = the P85 dispatch tests); send-monopoly green (`discover`) / FIRES
(`discover,test-bypass`); clippy **0 new** (1 pre-existing: `src/detect/sarif.rs:171`, a file P85
does not touch). Commits `6e9045a` → `e1317e5` → `4d48072`.

## What landed

### 1. DISCOVER-10 (a) — coordinator builds + OWNS the adapter registry

**`src/crawl.rs` — `EvoCtx` gains three `#[cfg(feature="discover")]` fields:** `adapters:
Arc<Vec<Arc<dyn ProtocolAdapter>>>` (the coordinator-owned registry — one
`OpenApiAdapter::new()` today, the only production adapter with a full discover→normalize→
synthesize→metered-execute surface under the `discover` graph), `discovery_policy: DiscoveryPolicy`,
`discovery_budget: DiscoveryBudget`. The registry + policy + shared budget are built ONCE where
`EvoCtx` is constructed (`crawl.rs` ~:1077) and cloned (cheap `Arc`) into each per-page task.
`run_esm` hands the registry to each per-page `DefaultExecutor` via the P84 `register_adapter`
builder.

### 2. DISCOVER-10 (b) — seed producer Invoke genes (red-team M3)

**`src/evo/discover.rs` — `seed_op_genes(&[RecoveredOperation]) -> Vec<Gene>` (NEW, pub, gated).**
Converts each recovered op into a schema-blind `op:<adapter>:<op-id>` PRODUCER `Action::Invoke` gene
(empty `{}` bindings — the executor's `realize_invoke_metered` synthesizes the read message).
Deduped by `element_ref`. **`src/crawl.rs run_esm`** builds a minimal per-page `AttackSurface` (this
page's URL + its ladder-discovered `endpoints`, via `CrawlReport::new` + `AttackSurface::from_report`
— reusing the real recovery path), runs each registered adapter's pure `discover(&surface, &policy)`
to get producer-op candidates, and `pool.extend(seed_op_genes(&candidates))` AFTER `gene_pool(&[])`.
This is the M3 fix: `dependency_ordered_op` inserts a consumer Invoke ONLY when a producer op gene is
already in the pool, so the coordinator MUST seed producers for the op-pass to fire in a real scan.

### 3. DISCOVER-10 (c) — scan-scoped shared reserved budget (red-team M5)

**`src/crawl.rs` — ONE `DiscoveryBudget::new(scan_max)`** (ceiling = the evo egress sub-ceiling
`max_requests`) built at the coordinator and CLONED into every per-page executor via
`set_discovery_budget`. Because `DiscoveryBudget` wraps `EnumBudget = Arc<AtomicUsize>` (spent via a
lock-free `fetch_update` CAS at the metered door's gate 4), all clones decrement the SAME counter —
so realized-Invoke probe volume is bounded ACROSS the concurrent `JoinSet`, NOT per-page (M5: the
per-`discover_active`-call fresh partition, `discover.rs:~902`, does NOT bound across pages). The
partition NEVER draws from the shared detect budget (RT-13). Data-race-free: the atomic is the
mechanism; the registry is `Arc`-shared read-only; each executor owns its own op-reveal /
recovered-ops accumulator.

### 4. DISCOVER-10 (d) — fold discovered/reachable ops into frontier + detect surface

**`src/evo/default_executor.rs` — `recovered_ops_detail: Vec<RecoveredOperation>` field +
`recovered_operations()` accessor (NEW, gated).** P84 counted `recovered_ops`; P85 retains the op
RECORDS (deduped by `(adapter, id)`) from live `normalize` observations so the coordinator can fold
them. **`src/evo/discover.rs` — `fold_ops_into_surface(&[RecoveredOperation], &mut
Vec<RestOperation>) -> Vec<String>` (NEW, pub, gated).** Folds each op into `rest_operations` as a
`RestOperation` (deduped by `(method, path)`; `reachable` carried from the op — only a
live-`normalize`d op is reachable; `mutating` from the method), and returns the reachable
non-mutating no-`{template}` concrete-GET URLs via `OpenApiAdapter::concrete_get_endpoints`. **`run_esm`**
collects `exec.recovered_operations()` into `EsmOutput.discovered_ops`; **`apply_esm_batch`** (the
determinism barrier) folds them into `CrawlReport.rest_operations` (new `discover`-gated field) and
enqueues the concrete-GET URLs as scored frontier seeds (through the SAME content-dedup + scope/depth
gates the evo reveal seeds use). **`src/report.rs` — `AttackSurface::from_report`** copies
`report.rest_operations` into the surface (a `discover`-gated branch inside the existing
`#[cfg(proto)] rest_operations` slot ⇒ proto-only output byte-identical).

## Key decisions (all derivable — NO co-driver fork)

- **Scan-scoped budget = clone ONE `DiscoveryBudget` (shared `Arc<AtomicUsize>`).** The
  requirements-consistent realization of FORK:metered-discovery-door + RT-13 (EnumBudget is already
  Arc-atomic). Rejected: per-page fresh partitions (M5 bug — N×M); a coordinator `Mutex<usize>`
  (redundant — the atomic IS the mechanism, and the spend must happen at the send door).
- **Seeding source = per-page `adapter.discover(&per_page_surface, &policy)`.** Deterministic per
  page (no cross-page mutable recovered-ops store ⇒ no scheduling nondeterminism in the seed set).
  Rejected: a cross-page shared feedback store (adds nondeterminism for zero requirement gain — the
  scan-scoped SHARED state that IS required is the budget).
- **Fold-back folds only live-`normalize`d ops** (an actual 200 ⇒ genuinely reachable), NOT the seed
  candidates (would fabricate reachability).
- **Discovery rides existing ESM spawn** (`!forms.is_empty()` guard unchanged): discovery runs on
  the form pages where evo already runs. The `run_esm` early-return was loosened to run a seed-only
  pool, but ESM only spawns on form pages today (conservative — no new per-page egress path).

## Deviations / notes

- **Send-monopoly "crawl path covered":** the crawl.rs dispatch is SEND-FREE orchestration — it
  calls `register_adapter` / `set_discovery_budget` / `adapter.discover` (pure) / `seed_op_genes`
  (pure) / `engine.run` / `fold_ops_into_surface` (pure). ALL realization sends live in `src/evo`
  (`realize_invoke_metered` → `execute_for_discovery` → the metered `Harness` door), which
  `evo_send_monopoly_no_direct_reqwest_in_evo` covers path-aware AND fires under
  `discover,test-bypass`. Verified: the P85 crawl.rs additions add ZERO
  `reqwest`/`.send(`/`.execute(`/`replay_as`/`TcpStream`/`Client::` token (grep of the diff). A
  blanket reqwest-ban on `crawl.rs` is infeasible (it OWNS the crawl client) — the realization path
  is covered where the sends actually are (src/evo). No new egress/send-class token anywhere.
- **`EchoOpAdapter.normalize` now marks the op `reachable: true`** (honest — it is a live 200-echo
  observation) so the SC3 test exercises BOTH the surface fold AND the concrete-GET frontier fold.
  P84 tests do not assert on `reachable`; all 6 stay green.
- **Nothing from P86+ touched:** no end-to-end trio witness / net-free loopback FixtureServer with
  the production OpenApiAdapter reaching `Confirmed` via a real ≥2-of-3 probe / paired non-reflecting
  fixture; no `w_discover` ablation (FIT-02); no DISCOVER-11 two-axis runtime honesty; no
  SOAP/gRPC-Web/AsyncAPI TRAIT surfaces.

## Files

### Modified (always-compiled files — all edits `#[cfg(feature="discover")]`-gated)
- `src/evo/discover.rs` — `seed_op_genes`, `fold_ops_into_surface`, `is_read_method` (dispatch
  helpers, pub).
- `src/evo/default_executor.rs` — `recovered_ops_detail` field + `recovered_operations()` accessor +
  accumulation in `realize_invokes`.
- `src/evo/mod.rs` — re-export `seed_op_genes` + `fold_ops_into_surface`.
- `src/crawl.rs` — `EvoCtx` discovery fields + registry/policy/budget build; `run_esm` register +
  set-budget + per-page seed + collect; `EsmOutput.discovered_ops`; `CrawlReport.rest_operations`;
  `apply_esm_batch` fold; `run_esm` `endpoints` param + spawn-site plumbing.
- `src/report.rs` — `AttackSurface::from_report` copies `rest_operations` under `discover`.
- `tests/discover_runtime.rs` — 3 new tests (+ `EchoOpAdapter.normalize` reachable flip).
- `tests/discover_cfg_coverage.rs` — nm markers `seed_op_genes` + `fold_ops_into_surface`.

### New
- `.planning/phases/85/{CONTEXT,PLAN,SUMMARY,VERIFICATION}.md`.

## gate_result

```yaml
gate_result:
  phase: 85
  verdict: passed
  criteria:
    SC1_registry_owned_and_producer_invoke_seeding: pass
    SC2_scan_scoped_shared_budget_nonstarvation_across_pages: pass
    SC3_discovered_ops_fold_into_frontier_and_detect_surface: pass
  requirements_status:
    DISCOVER-10-dispatch: pass   # a) registry owned+handed; b) producer Invoke seeding; c) scan-scoped shared reserved budget + non-starvation; d) fold-back to frontier + rest_operations/concrete_get_endpoints
  locked_constraints:
    byte_unchanged_default: pass          # cargo-tree sha a7753795…, Cargo.lock empty, nm 2/2, default 375/0
    send_monopoly_one_metered_chokepoint: pass  # realization sends all in src/evo (covered+fires); crawl.rs dispatch send-free
    non_starvation_scan_scoped: pass      # shared Arc<AtomicUsize> bounds probe volume across the concurrent JoinSet; detect budget untouched
    black_box_net_free: pass              # loopback raw-tokio echo fixture / hand-built pools
    concurrency_data_race_free_deterministic: pass  # lock-free atomic CAS; Arc-shared read-only registry; tests assert TOTAL bound
    honest_no_fabricated_reachability: pass  # only live-normalized ops fold as reachable
    no_p86_scope_leakage: pass
  evidence:
    default_tests: "375/0"
    discover_tests: "544/0"       # +3 P85 dispatch tests
    discover_runtime_tests: "9/9" # 6 P84 + 3 P85
    discover_cfg_coverage: "2/2 (+ seed_op_genes, fold_ops_into_surface markers)"
    cargo_tree_sha256: a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34
    cargo_lock_diff_vs_head: empty
    sec_regression_green: "9/9 (--features discover)"
    sec_regression_fires: "4 FAILED under discover,test-bypass (evo_send_monopoly + review03 + protocol + race_burst_body)"
    clippy_new: 0                 # 1 pre-existing (src/detect/sarif.rs:171 — not a P85 file)
    new_tests:
      - "seed_op_genes_builds_producer_invoke_genes: pass"
      - "scan_scoped_budget_bounds_probes_across_concurrent_pages: pass"
      - "coordinator_folds_discovered_op_into_detect_surface: pass"
  block_triggered: false
  commits: [6e9045a, e1317e5, 4d48072]
  notes: >
    P85 wires the P84-realized discovery loop into a concurrent multi-page scan at the crawl
    coordinator. EvoCtx owns the adapter registry + a DiscoveryPolicy + a SCAN-SCOPED shared reserved
    DiscoveryBudget (one Arc<AtomicUsize>, cloned into every per-page executor ⇒ probe volume bounded
    ACROSS the JoinSet — red-team M5). run_esm registers the adapters, seeds producer Invoke genes
    from per-page adapter.discover (red-team M3), realizes them through P84's metered door (spending
    ONLY the reserved partition — detect budget untouched), and collects the live-recovered ops.
    apply_esm_batch folds them into CrawlReport.rest_operations (carried into the detect surface by
    from_report) + concrete-GET frontier seeds. Byte-unchanged default (sha a7753795…, nm 2/2, all
    edits discover-gated). Send-monopoly: crawl.rs dispatch is send-free; the realization sends are
    in src/evo (evo_send_monopoly covers + fires under test-bypass). P86 (trio witness, w_discover
    ablation, two-axis runtime honesty) untouched.
```
