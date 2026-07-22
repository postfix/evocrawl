---
phase: 85
title: "Coordinator discovery dispatch + scan-scoped budget — DISCOVER-10 (dispatch half)"
author: engineer
responsible: engineer
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
parent_artifacts:
  - .planning/ROADMAP.md            # Phase 85 entry (goal + 3 success criteria — the authoritative contract, lines 101-117)
  - .planning/REQUIREMENTS.md       # DISCOVER-10 (dispatch half, lines 220-236); Locked constraints (134-177); FORK:metered-discovery-door
  - .planning/phases/84/SUMMARY.md  # P84 executor foundation (adapter registry field, reserved DiscoveryBudget, realize_invoke_metered, observed_op_reveal, counting)
  - .planning/phases/84/VERIFICATION.md # P84 gate evidence + the real-path non-starvation invariant this phase lifts to scan scope
scope_boundary: |
  P85 wires v13's now-REALIZED (P84) active-discovery loop into an actual concurrent scan at the
  crawl COORDINATOR level. I ship exactly the DISCOVER-10 dispatch half (parts a-d) and nothing
  that belongs to P86:

  (a) `crawl.rs` builds + OWNS the adapter registry (a coordinator-owned `Vec<Arc<dyn
  ProtocolAdapter>>` carried in `EvoCtx`, `discover`-gated) and hands it to every per-page
  discovery executor via the P84 `DefaultExecutor::register_adapter` builder.

  (b) recovered ops SEED producer `Invoke` genes into the per-page `gene_pool`: the coordinator
  runs each registered adapter's `discover(&per_page_surface, &policy)` over a minimal surface
  built from the page URL + its forms + its ladder-discovered endpoints, converts each recovered
  op to an `op:<adapter>:<op-id>` producer Invoke gene (new `seed_op_genes`), and appends them to
  the pool AFTER `gene_pool(&[])`. This is why `Engine::run`'s op-pass can now fire in a real scan
  (red-team M3: `dependency_ordered_op` inserts a consumer Invoke ONLY when a producer op gene is
  already present).

  (c) a `DiscoveryPolicy` + a SCAN-SCOPED shared reserved `DiscoveryBudget` are plumbed through the
  concurrent per-page executors. The budget is ONE `DiscoveryBudget::new(scan_max)` built at the
  coordinator and CLONED into every per-page executor via `set_discovery_budget`; because
  `DiscoveryBudget` wraps `EnumBudget = Arc<AtomicUsize>` (clone shares the atomic, spent via a
  lock-free `fetch_update` CAS), all clones decrement the SAME counter — so probe volume is bounded
  ACROSS the whole `JoinSet` (red-team M5: the per-`discover_active`-call fresh partition,
  discover.rs:~902-903, does NOT bound across pages). A scan-scale non-starvation test proves the
  bound holds across N concurrent pages AND that discovery never deducts from the shared detect
  budget.

  (d) discovered/reachable ops fold into the frontier AND the v2 detect-engine surface. The
  per-page executor's newly recovered ops (from `normalize` of live realization observations) are
  collected via a new `DefaultExecutor::recovered_operations()` accessor into `EsmOutput`; at the
  coordinator's determinism barrier (`apply_esm_batch`) they fold into `CrawlReport.rest_operations`
  (new `discover`-gated field, copied by `AttackSurface::from_report`) as `RestOperation`s, and
  their `concrete_get_endpoints` (reachable non-mutating GET, no `{template}`) enqueue as scored
  frontier seeds. A coordinator-level test shows a discovered op appears in the detect surface.

  I do NOT build: the P86 end-to-end trio witness (net-free loopback FixtureServer + production
  OpenApiAdapter reaching `Confirmed` via a real ≥2-of-3 probe + paired non-reflecting fixture);
  the `w_discover` ablation (FIT-02); DISCOVER-11 two-axis runtime honesty; the SOAP/gRPC-Web/
  AsyncAPI TRAIT normalize/correlate/synthesize (SOAP-03/04 etc). The SC3 coordinator test MAY use
  a minimal net-free echo fixture + a test adapter, but nothing of the full witness scope.

  Every new discovery symbol is `#[cfg(feature = "discover")]`-gated; the default single-static-
  musl binary stays byte-unchanged (nm cfg-coverage 2/2, cargo-tree sha a7753795…, Cargo.lock diff
  empty). No new egress/send-class token; the ONE gated chokepoint stays `src/detect/harness.rs`
  (all realization rides P84's `realize_invoke_metered` → `execute_for_discovery` → the metered
  door). No line added to `Cargo.toml [dependencies]`.
---

# Phase 85 — CONTEXT

## Goal (verifiable contract — ROADMAP Phase 85, the 3 success criteria)

Wire the P84-realized discovery loop into an actual concurrent multi-page scan: the crawl
coordinator owns the adapter registry, seeds producer Invoke genes, plumbs a scan-scoped reserved
budget, and folds discovered ops back into the crawl frontier + detect surface — byte-unchanged
default held.

1. **SC1 (DISCOVER-10 a+b):** `crawl.rs run_esm` (today `DefaultExecutor::new(harness, forms)` +
   `gene_pool(&[])` per page in a concurrent `JoinSet` — `crawl.rs:564,1003`) builds + owns the
   adapter registry and hands it to the per-page discovery executors; recovered ops **seed producer
   `Invoke` genes** into `gene_pool` (so the op-pass can fire — red-team M3).
2. **SC2 (DISCOVER-10 c):** a `DiscoveryPolicy` + a **SCAN-SCOPED shared reserved `DiscoveryBudget`**
   are plumbed through the concurrent per-page executors; a **scan-scale non-starvation test**
   proves probe volume is bounded ACROSS concurrent pages (the per-call partition, discover.rs:~902,
   does NOT), and discovery never deducts from the shared detect budget.
3. **SC3 (DISCOVER-10 d):** discovered/reachable ops fold into the frontier AND the v2 detect-engine
   surface (`rest_operations` / `concrete_get_endpoints`); a coordinator-level test shows a
   discovered op appears in the detect surface. Byte-unchanged default held.

## What already exists (P84 shipped the executor machinery; the gap is the coordinator wiring)

- **`DefaultExecutor` already carries the discovery machinery (P84).** `adapters: HashMap<String,
  Arc<dyn ProtocolAdapter>>` + `register_adapter`; `discovery_budget: DiscoveryBudget` (default
  `new(0)` = unlimited) + `set_discovery_budget`; `op_reveal_map` + `observed_op_reveal()` override;
  `realize_invokes` realizes each `Action::Invoke` through `realize_invoke_metered` → the metered
  door, spending the reserved partition, and tallies `recovered_ops`/`inferred_schemas`/
  `correlated_links`/`calibrated_ops` (default_executor.rs:398-448, 602-648). P85 ADDS: a
  `recovered_ops_detail: Vec<RecoveredOperation>` accumulator + `recovered_operations()` accessor
  (P84 counted them; the fold-back needs the actual op records).
- **`DiscoveryBudget` is already scan-shareable.** It wraps `EnumBudget { budget: Arc<AtomicUsize>,
  budget_max }` (harness.rs:304-341); `try_spend_one` → `try_spend` uses a lock-free `fetch_update`
  CAS (harness.rs:349). A clone shares the same `Arc<AtomicUsize>` ⇒ cloning ONE
  `DiscoveryBudget::new(scan_max)` into every per-page executor gives the scan-scoped shared bound.
  No new type; no `Mutex` needed for the budget.
- **The op-pass fires when a producer op gene is present (P77/P84).** `Engine::run`'s cfg-gated
  op-level `dependency_ordered_op` (`evo/mod.rs:380-432`) reads `observed_op_reveal()` and inserts a
  consumer Invoke ONLY if a producer op gene exists in the pool. Seeding (part b) supplies exactly
  that producer gene.
- **The detect-engine surface + concrete-GET fold-back mechanism exist.** `RestOperation`
  (surface.rs:117) is the surface record; `OpenApiAdapter::concrete_get_endpoints(&[RestOperation])`
  (openapi.rs:319) yields reachable non-mutating GETs with no `{template}`; the scan command's
  `enrich_surface` already folds ops into `surface.rest_operations`. P85 reuses these on the CRAWL
  path (which produces the surface via `AttackSurface::from_report`).
- **The frontier fold-back mechanism exists.** `apply_esm_batch` (crawl.rs:615+) already sorts the
  ESM batch by the stable `page_url` key and enqueues evo-discovered seed URLs (content-deduped via
  `idor::normalize`). P85 adds discovered-op concrete-GET URLs to that same seed path + the ops to
  the report.
- **The send-monopoly scan already covers `src/evo/**` + the realization path (P84).**
  `evo_send_monopoly_no_direct_reqwest_in_evo` (sec_regression.rs) scans `src/evo/**` path-aware and
  fires under `test-bypass`. P85's coordinator dispatch adds NO send token in `src/evo/**`; the
  dispatch lives in `crawl.rs` and routes ALL sends through the P84 metered door. See "open item"
  below re: crawl.rs coverage.

## Key decisions (all derivable from REQUIREMENTS/ROADMAP — NO co-driver fork)

- **Scan-scoped budget = clone ONE `DiscoveryBudget` into every executor (shared `Arc<AtomicUsize>`).**
  The requirements-consistent realization of FORK:metered-discovery-door + RT-13: the reserved
  partition is spent at the metered door's gate 4 via a lock-free CAS on the shared atomic, so N
  concurrent pages draw from ONE counter. Rejected: per-page fresh partitions (the red-team M5 bug —
  N×M total); a coordinator-side `Mutex<usize>` (redundant — the atomic IS the mechanism, and the
  spend must happen at the send door, not the orchestration layer). NOT a design fork.
- **Seeding source = per-page `adapter.discover(&per_page_surface, &policy)`.** The coordinator
  builds a minimal `AttackSurface` from the page URL + its forms + its ladder-discovered endpoints
  and runs each registered adapter's `discover` to get producer-op candidates, then converts them to
  `op:<adapter>:<op-id>` Invoke genes. Deterministic per page (no cross-page mutable recovered-ops
  store ⇒ no scheduling nondeterminism leaks into seeding). A page with nothing to discover leaves
  the loop honestly dormant. Rejected: a cross-page shared `Mutex<Vec<RecoveredOperation>>` feedback
  store (adds scheduling-order nondeterminism into the seed set for zero requirement gain — the
  scan-scoped SHARED state that IS required is the budget, not the seed corpus).
- **Fold-back = executor `recovered_operations()` → `EsmOutput` → `apply_esm_batch` →
  `CrawlReport.rest_operations` (new `discover`-gated field) + concrete-GET frontier seeds.** The
  recovered ops folded are the ones `normalize`d from LIVE realization observations (an actual 200
  response ⇒ genuinely reachable), converted to `RestOperation`. `AttackSurface::from_report` copies
  the field (a `discover`-gated branch inside the existing `#[cfg(proto)] rest_operations` slot ⇒
  proto-only output byte-identical). Rejected: folding the seed candidates (not yet reached ⇒ would
  fabricate reachability).
- **Registry contents = the openapi adapter (the only production adapter with a full discover→
  normalize→synthesize→metered-execute surface under the `discover` graph).** `discover =
  [proto-openapi, proto-graphql, proto-ws]`; graphql/ws are recovery-only here. SOAP/gRPC-Web/
  AsyncAPI TRAIT surfaces are later phases (SOAP-03/04 etc) and are NOT registered in P85.

## Non-negotiable invariants (verified this phase)

- Default single-static-musl binary byte-unchanged (all P85 src edits `#[cfg(feature="discover")]`-
  gated; cargo-tree default sha `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34`;
  Cargo.lock diff vs HEAD empty; nm cfg-coverage 2/2; default `cargo test` stays 375/0). NO line
  added to `Cargo.toml [dependencies]`.
- ONE gated send chokepoint = `src/detect/harness.rs`; ALL coordinator-dispatched realization routes
  through P84's `realize_invoke_metered` → `execute_for_discovery` → the metered door
  (`replay_as_metered`/`inject_json_read_metered`), spending the reserved partition. NO new egress/
  send-class token in `crawl.rs` or anywhere. Send-monopoly scan green (`discover`) / FIRES
  (`discover,test-bypass`); the crawl.rs realization/dispatch path is covered by the monopoly scan.
- Non-starvation lifted from the executor (P84) to SCAN scope (RT-13 / locked-constraint #7):
  discovery probe volume is bounded ACROSS concurrent pages by the shared reserved partition; the
  shared detect budget is never deducted by discovery.
- Concurrency data-race-free: the shared budget is a lock-free atomic (Arc + `fetch_update` CAS);
  the adapter registry is `Arc`-shared read-only; each executor owns its own `op_reveal_map` /
  recovered-ops accumulator (no cross-task aliasing). All concurrency tests are deterministic
  (assert an UPPER BOUND on total spend, not an exact per-task split — the atomic CAS interleaving
  is nondeterministic but the total is bounded).
- Black-box / read-safe only; net-free tests (loopback raw-tokio echo fixtures / hand-built pools).
- Honest: a page with nothing to discover is dormant (not faked); only live-`normalize`d ops fold
  into the surface as reachable. No P86 witness / ablation / two-axis-honesty claimed.
- Do NOT sweep the untracked `.smtc/memories/architect-milestone-state.md`; do NOT edit
  ROADMAP/STATE/REQUIREMENTS.
