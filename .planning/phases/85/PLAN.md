---
phase: 85
title: "Coordinator discovery dispatch + scan-scoped budget — implementation plan (DISCOVER-10 dispatch half: registry ownership, op-seeding, scan-scoped shared budget, surface/frontier fold-back)"
author: engineer
responsible: engineer
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
requirement_id: DISCOVER-10
---

# Phase 85 — PLAN

Grounded at HEAD `61ca4a9` (P84 close). ALL src edits are `#[cfg(feature="discover")]`-gated
additions to always-compiled files (`crawl.rs`, `default_executor.rs`) — the default binary is
byte-identical (cargo-tree sha `a7753795…`, Cargo.lock diff empty, nm cfg-coverage 2/2). Every
centerpiece symbol below was re-grounded against the code on disk (line numbers verified).

## §A — executor: expose the recovered ops the fold-back needs (`src/evo/default_executor.rs`)

P84 counts `recovered_ops` but discards the op records. The fold-back (SC3) needs the actual
`RecoveredOperation`s.

**§A1 — `recovered_ops_detail: Vec<RecoveredOperation>` field** (`#[cfg(feature="discover")]`,
alongside `op_reveal_map` ~:410). Init `Vec::new()` in `new()`.

**§A2 — accumulate in `realize_invokes` (~:627).** In the `normalize` loop, after `tally.
recovered_ops += 1`, `self.recovered_ops_detail.push(op)` (the op is already owned from
`adapter.normalize(obs)` — restructure the loop to move `op` in). `realize_invokes` is already
`&mut self` and runs each `evaluate`; the accumulator persists across sequences/generations like
`op_reveal_map`.

**§A3 — accessor `pub fn recovered_operations(&self) -> &[RecoveredOperation]`**
(`#[cfg(feature="discover")]`, near `op_reveal_map()` accessor). Read-only borrow for the
coordinator to fold at the barrier.

## §B — discovery dispatch helpers (`src/evo/discover.rs`, pub + `#[cfg(feature="discover")]`)

**§B1 — `pub fn seed_op_genes(ops: &[RecoveredOperation]) -> Vec<Gene>`.** Convert each recovered
op to a PRODUCER `Invoke` gene: `Gene::new(ElementRef::new(format!("op:{}:{}", op.adapter,
op.id)), Action::Invoke, Some(bindings_json))`. Bindings JSON carries a run-scoped `_disc` canary
per op is NOT minted here (that is the probe path); the seed gene carries an empty/`{}` binding —
`realize_invoke_metered` synthesizes the read GET, and the calibration canary is the executor's
concern. (Keep it schema-blind like `realize_invoke`: `Some("{}".to_string())`.) Dedupe by
`element_ref`. This is the red-team M3 fix: the pool now contains a producer op gene so
`Engine::run`'s `dependency_ordered_op` op-pass can insert a consumer Invoke.

**§B2 — `pub fn fold_ops_into_surface(ops: &[RecoveredOperation], rest_ops: &mut
Vec<crate::surface::RestOperation>) -> Vec<String>`.** For each recovered op: build a
`RestOperation { method, path, server, params:[], has_request_body:false,
request_body_media_types:[], security:[], provenance: op.evidence.clone(), reachable: op.reachable,
mutating: !is_read_method(&op.method), request_body_schema: None }` where `path`/`server` are
parsed from `op.endpoint` (`server = origin`, `path = url.path()`; on parse failure `server=""`,
`path=op.endpoint`). Push to `rest_ops` deduped by `(method, path)` (matching
`recover_from_surface`'s dedup). Then return the concrete-GET frontier seed URLs via
`crate::protocol::openapi::OpenApiAdapter::concrete_get_endpoints(rest_ops)` mapped to `ep.url`
(reachable non-mutating GET, no `{template}`). `is_read_method` = GET/HEAD/OPTIONS/TRACE (mirrors
`classify_probe`'s safe-method gate). NO I/O — pure.

## §C — coordinator: `EvoCtx` discovery fields + build/own the registry (`src/crawl.rs`)

**§C1 — `EvoCtx` new `#[cfg(feature="discover")]` fields** (~:422): `adapters: Arc<Vec<Arc<dyn
crate::protocol::ProtocolAdapter>>>` (coordinator-owned registry, cheap Arc clone per page),
`discovery_policy: crate::protocol::DiscoveryPolicy`, `discovery_budget:
crate::evo::DiscoveryBudget` (the SCAN-SCOPED shared partition — clone shares the atomic).

**§C2 — build the registry + shared budget once (`crawl.rs:994`, where `EvoCtx` is constructed).**
`#[cfg(feature="discover")]` block: `adapters = Arc::new(vec![Arc::new(crate::protocol::openapi::
OpenApiAdapter::new()) as Arc<dyn ProtocolAdapter>])`; `discovery_policy = DiscoveryPolicy {
allow_active_probe: evo_cfg.egress.submit_forms, enum_budget: <scan_max>, .. }` (allow_active_probe
follows the destructive/egress gate; passive-only otherwise); `discovery_budget =
DiscoveryBudget::new(<scan_max>)` where `<scan_max>` = `evo_cfg.egress.max_requests` (the evo egress
sub-ceiling — the reserved discovery partition is bounded by the same evo budget, never the detect
budget). ONE budget built here, cloned into `EvoCtx` (and thus into every per-page executor). NOT
`discover`-gated field-init requires the fields to be gated too — the whole block is gated.

## §D — coordinator: per-page dispatch in `run_esm` (`src/crawl.rs:564`)

**§D1 — thread the page's discovered endpoints into `run_esm`.** `run_esm` currently takes
`(evo, forms, page_url, depth)`. Add `endpoints: Vec<DiscoveredEndpoint>` (peeled off
`WorkerOutput::Fetched.endpoints` at the spawn site ~:1183, cloned like `forms`). Used to build the
per-page discover surface (§D3). Under NOT-discover the param is still passed (cheap) — or gate the
extra arg; simplest: always pass, `#[cfg_attr(not(feature="discover"), allow(unused))]`.

**§D2 — register the registry + shared budget + policy into the executor** (after
`DefaultExecutor::new(evo.harness, forms)` ~:564), `#[cfg(feature="discover")]`:
`for a in evo.adapters.iter() { exec.register_adapter(a.clone()); }`;
`exec.set_discovery_budget(evo.discovery_budget.clone());` (clone shares the atomic ⇒ scan-scoped).

**§D3 — seed producer Invoke genes into the pool** (`#[cfg(feature="discover")]`, after
`let pool = exec.gene_pool(&[])` ~:565, BEFORE the `pool.is_empty()` early-return — a page with
no forms but discoverable ops should still run): build a minimal `AttackSurface` for this page via
`CrawlReport::new(&page_url)` + push one `FetchedPage { url: page_url, status: 200, depth,
discovered: 0, auth_state: "".into() }` + `report.discovered_endpoints = endpoints`, then
`AttackSurface::from_report(&mini)`; run each `adapter.discover(&surface, &evo.discovery_policy)` →
recovered producer-op candidates; `pool.extend(seed_op_genes(&candidates))` (§B1). Adjust the
`pool.is_empty()` guard so a pool that is non-empty ONLY due to seeds still runs.

**§D4 — collect + fold discovered ops into `EsmOutput`** (after `engine.run` ~:574,
`#[cfg(feature="discover")]`): `let discovered_ops = exec.recovered_operations().to_vec();` →
`out.discovered_ops = discovered_ops;` (new `EsmOutput` field §E1). No fold here — the fold happens
at the deterministic barrier (§F) so scheduling order cannot leak into surface/frontier order.

## §E — `EsmOutput` + `CrawlReport` carriers (`src/crawl.rs`)

**§E1 — `EsmOutput.discovered_ops: Vec<RecoveredOperation>`** (`#[cfg(feature="discover")]`, ~:455).
Populated in §D4; consumed in §F.

**§E2 — `CrawlReport.rest_operations: Vec<RestOperation>`** (`#[cfg(feature="discover")]`, next to
`ws_endpoints:302`). Init `Vec::new()` in `CrawlReport::new()`. This is the detect-engine surface
carrier on the crawl path.

**§E3 — `AttackSurface::from_report` copies it (`src/report.rs:407`).** In the existing
`#[cfg(feature="proto")] rest_operations:` slot, replace `Vec::new()` with an inner cfg:
`{ #[cfg(feature="discover")] { report.rest_operations.clone() } #[cfg(not(feature="discover"))]
{ Vec::new() } }`. Proto-only output byte-identical (still empty); discover fold-through lit.

## §F — barrier fold-back (`src/crawl.rs` `apply_esm_batch` ~:615+)

**§F1** — `#[cfg(feature="discover")]`: after the existing seed-URL enqueue, for the SORTED batch
call `let seeds = fold_ops_into_surface(&o.discovered_ops, &mut report.rest_operations)` (§B2) per
output `o`; enqueue each returned concrete-GET URL through the SAME scored-seed path the evo URLs
use (content-deduped via `idor::normalize`, scored `EVO_SEED_SCORE`, depth `o.depth+1`). Ops fold
into `report.rest_operations` deduped. Deterministic: the batch is already sorted by `page_url`.

## §G — tests (`tests/discover_runtime.rs` extend — the P84 fixtures are reused)

The P84 file already has `spawn_echo_server`, `harness_for`, `EchoOpAdapter`, `invoke_gene`. Extend
it (same `#![cfg(feature="discover")]`).

**§G1 — SC2 scan-scale non-starvation: `scan_scoped_budget_bounds_probes_across_concurrent_pages`.**
Build ONE `DiscoveryBudget::new(M)` (e.g. M=4). Spawn N=8 concurrent tokio tasks (a `JoinSet`),
each = a `DefaultExecutor` with `EchoOpAdapter` registered + a CLONE of the shared budget
(`set_discovery_budget(shared.clone())`) + a shared detect-budget `Harness` (large detect budget,
observed). Each task `evaluate`s a sequence carrying several `op:echo:GET <url>` producer Invoke
genes (each realization spends one reserved unit at the metered door). After `join`: assert
`shared.remaining() == 0` (bounded — NOT N×(per-page)), i.e. TOTAL reserved spend across all pages
`== M` (the shared atomic bound held ACROSS pages); assert the shared DETECT budget
(`harness.config.budget`) is UNTOUCHED (== its initial value). CONTRAST comment: a per-page fresh
`DiscoveryBudget::new(M)` would allow up to N×M (the red-team M5 bug). Deterministic: asserts the
TOTAL bound (`== M` spent, detect untouched), never a per-task split.

**§G2 — SC3 fold-back: `coordinator_folds_discovered_op_into_detect_surface`.** Net-free: spawn the
echo fixture; build a `DefaultExecutor` with a test adapter whose `normalize` returns a GET op with
`reachable=true`, `endpoint = http://127.0.0.1:<port>/users` (a live-observed op) — reuse
`EchoOpAdapter` but with `reachable:true` in its `normalize` (adjust the P84 adapter's normalize to
`reachable:true` — it is a live 200 observation, genuinely reachable; verify P84 tests that assert
on it still pass, or add a second `ReachableEchoAdapter`). Seed a producer Invoke via `seed_op_genes`
(or `invoke_gene`), `evaluate` it, `let ops = exec.recovered_operations()`. Then `let mut rest =
Vec::new(); let seeds = fold_ops_into_surface(ops, &mut rest);` assert `rest` contains a
`RestOperation` with the discovered path (`/users`) and `reachable==true`, AND `seeds` contains the
concrete GET URL (the frontier fold). This is the coordinator-level proof a discovered op appears in
the detect surface + frontier.

**§G3 — SC1 seeding: `seed_op_genes_builds_producer_invoke_genes`.** Unit: `seed_op_genes(&[op])`
yields one `Action::Invoke` gene with `element_ref == "op:<adapter>:<op-id>"`; dedupe holds; empty
input → empty. (Proves the mechanism the op-pass depends on.)

## §H — gates (§I lists commands; all re-run + captured in VERIFICATION.md)

- Default `cargo build` + `cargo test` → 375/0 unchanged (all edits discover-gated).
- `cargo build --features discover` + `cargo test --features discover` → green, ≥ 541 + new tests.
- `cargo tree -e no-dev | sha256sum` → `a7753795…` (MATCH); `git diff --stat HEAD -- Cargo.lock` empty.
- `discover_cfg_coverage` nm gate 2/2 — add a new marker (`seed_op_genes` or `fold_ops_into_surface`
  — an impl-bearing pub fn emits an nm symbol) to `DISCOVER_MARKERS` proving the new coordinator
  dispatch symbols are absent from the default rlib / present under discover.
- `sec_regression`: green under `--features discover`; FIRES under `--features discover,test-bypass`.
  NB (open item): the send-monopoly scan covers `src/evo/**` + `src/detect/**` + `src/protocol/**`.
  The P85 dispatch lives in `crawl.rs` and constructs NO client / adds NO send token (all realization
  rides P84's metered door in `src/evo`). VERIFY the monopoly scan's required-files set covers
  `crawl.rs`'s realization/dispatch path; if `crawl.rs` is not in the scanned set, EXTEND the scan's
  path list to include it (path-aware coverage, mirroring the evo/discover.rs precedent) so the
  crawl realization/dispatch path is covered + fires. Do NOT add a new send-class token.
- `cargo clippy` default + `--features discover` → 0 new (only pre-existing `src/detect/sarif.rs:171`).

## §I — commit sequence (`anvil-cc commit`, each logical unit)

1. §A + §B (executor accessor + dispatch helpers in `src/evo`).
2. §C + §D + §E + §F (coordinator wiring in `crawl.rs` + `report.rs`).
3. §G tests + §H nm marker (+ monopoly-scan path extension if needed).
4. Artifacts (CONTEXT/PLAN/SUMMARY/VERIFICATION).

The independent QA/security review + MILESTONE-AUDIT are the driver's separate close step — NOT run
here (self-verify only).
