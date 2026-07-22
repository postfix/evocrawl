---
phase: 84
title: "Runtime realization foundation (executor + engine) — implementation plan (DISCOVER-08 metered realization + counting, DISCOVER-09 observed_op_reveal override, SEC-17/BUILD-29 gates)"
author: engineer
responsible: engineer
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
---

# Phase 84 — PLAN

Grounded at HEAD `9f8f248` (v14.0 close). All src edits are `#[cfg(feature="discover")]`-gated
additions to always-compiled files (`default_executor.rs`, `discover.rs`, `mod.rs`) — the default
binary is byte-identical (cargo-tree sha `a7753795…`, Cargo.lock diff empty, nm cfg-coverage 2/2).
Every centerpiece symbol below was re-grounded against the code on disk (line numbers verified).

## §A — DISCOVER-08: metered runtime realization + counting (`src/evo/discover.rs`, `default_executor.rs`)

**§A1 — `realize_invoke_metered` (NEW, `discover.rs`, after `realize_invoke:471`).** The metered
sibling of `realize_invoke` (BLOCKER B1 fix): parse op-ref + bindings → schema-blind stub
`RecoveredOperation` → adapter TRAIT `synthesize(&op, &bindings)` → `adapter.
execute_for_discovery(&msg, harness, budget.as_enum_budget())` (the METERED door — spends the
reserved `DiscoveryBudget` partition at gate 4, NEVER the shared detect budget). Returns
`Option<Vec<ProtocolObservation>>`. Mirrors `probe_with_token:1015`'s metered routing verbatim —
NO new send-class, NO new Harness door. Re-exported from `mod.rs` (§C). `realize_invoke` is
retained unchanged (pure library helper; its 3 P74 unit tests stay green; zero runtime callers).

**§A2 — `DefaultExecutor` adapter-registry + budget + op-map fields (`default_executor.rs:374-398`).**
Add three `#[cfg(feature="discover")]` fields: `adapters:
HashMap<String, Arc<dyn crate::protocol::ProtocolAdapter>>`, `discovery_budget:
super::discover::DiscoveryBudget`, `op_reveal_map: super::discover::ObservedOpRevealMap`. Init in
`new()` (adapters empty, `DiscoveryBudget::new(0)` unlimited, `ObservedOpRevealMap::new()`).
Builders: `register_adapter(Arc<dyn ProtocolAdapter>)` (key = `capability_id`),
`set_discovery_budget(DiscoveryBudget)`, `op_reveal_map(&self) -> &ObservedOpRevealMap`.

**§A3 — realize `Action::Invoke` + counting (`default_executor.rs` `evaluate`).** In the sync gene
loop, collect Invoke genes (`invoke_genes: Vec<Gene>`; the `Action::Invoke => {}` no-op arm at
:594 now pushes). After the loop, `let disc = self.realize_invokes(&invoke_genes).await;`. New
private async method `realize_invokes(&mut self, &[Gene]) -> DiscoveryTally`: for each Invoke gene,
look up the adapter (by op-ref adapter segment), `realize_invoke_metered` → observations;
`adapter.normalize` → `recovered_ops` (+ `inferred_schemas` where `inferred_schema.is_some()`);
`adapter.correlate` → `EffectLink`s folded into `correlated_links` AND
`self.op_reveal_map.observe_links(adapter_id, &links)` (feeds DISCOVER-09); calibration:
`calibrated_ops += 1` iff a sent binding canary echoes full-token in a response
(`canary_echo(&sent, &obs.body)`). `DiscoveryTally { recovered_ops, inferred_schemas,
correlated_links, calibrated_ops }` folded into the `SequenceOutcome` at ALL return sites
(no-submit early return, no-target neutral, submit Ok — replacing the hardcoded `0`s at :699-705,
submit Err neutral). A gate-denied realization ⇒ empty observations ⇒ zero contribution ⇒ NEUTRAL.

## §B — DISCOVER-09: feed the op-level loop (`default_executor.rs` `impl Executor`)

**§B1 — `observed_op_reveal()` override** (after `observed_reveal:717`, `#[cfg(feature=
"discover")]`): `if self.op_reveal_map.is_empty() { None } else { Some(self.op_reveal_map.clone()) }`
— mirrors `observed_reveal`. `Engine::run` (`mod.rs:386-432`, wired P77) reads it and runs the
RNG-free op-pass. Byte-identical when empty (`None` ⇒ op-pass dormant).

## §C — mod.rs re-export + nm marker

**§C1** `mod.rs:58` discover re-export: add `realize_invoke_metered`.
**§C2** `tests/discover_cfg_coverage.rs` `DISCOVER_MARKERS`: add `"realize_invoke_metered"` (proves
the new metered symbol is ABSENT from the default rlib / PRESENT under discover — nm gate stays
2/2). The executor's gated fields reference `DiscoveryBudget`/`ObservedOpRevealMap` (already
markers) ⇒ any un-gated leak from `default_executor.rs` also fires the gate.

## §D — tests: `tests/discover_runtime.rs` (NEW, `#![cfg(feature = "discover")]`, net-free)

Fixtures: a loopback raw-tokio echo server (mirrors `sec_regression.rs::spawn_server`) that
reflects the request target in the body; an `EchoOpAdapter` (test `ProtocolAdapter`) whose
`synthesize` parses the op-id (`"GET <url>"`) + threads the `_disc` binding into the URL query,
`execute_for_discovery` routes through `harness.replay_as_metered` (the REAL metered door),
`normalize` folds a non-empty body into one op, `correlate` emits one `EffectLink`; a
`RevealingExecutor` (mirrors P77 `LoopExecutor`: canned edges → `observed_op_reveal`).

**DISCOVER-08 (real-path):**
- `executor_realizes_invoke_sets_calibrated_ops` — DefaultExecutor + registered EchoOpAdapter +
  echo fixture; `evaluate` an Invoke gene w/ canary binding ⇒ `outcome.calibrated_ops == 1`,
  `recovered_ops >= 1`, `correlated_links` non-empty.
- `executor_realization_spends_only_reserved_partition` — THE real-path non-starvation invariant:
  bounded `DiscoveryBudget`; after `evaluate`, reserved partition decremented by exactly the
  realization send count AND the shared detect budget (`harness.config.budget`) UNTOUCHED (fails if
  realization is reverted to unmetered `execute`/`replay_as`).
- `executor_realization_gate_denial_is_neutral` — an out-of-scope realization URL ⇒
  `replay_as_metered` scope-denied ⇒ empty observations ⇒ `calibrated_ops == 0` / `recovered_ops
  == 0`; reserved + detect budgets untouched (neutral).

**DISCOVER-09 (engine-level):**
- `real_executor_overrides_observed_op_reveal` — after an `evaluate` that correlates an edge,
  `DefaultExecutor::observed_op_reveal()` is `Some(non-empty)` (the real executor now feeds the
  op-pass).
- `engine_run_producer_yields_consumer_invoke_next_gen` — hand-built pool `[producer Invoke]` +
  `RevealingExecutor` with a matching edge ⇒ `Engine::run` final population contains the consumer
  Invoke gene + a `+dep_op` decision fired.
- `engine_run_absent_edge_byte_identical_to_no_reveal` — same seed/pool/fitness: a run whose
  executor reveals NO edge (`observed_op_reveal → None`) vs a run whose reveal map has an edge with
  NO matching producer in the pool ⇒ byte-identical `RunLog` (`PartialEq`); RNG-free op-insertion,
  ChaCha unadvanced.

## §E — verification (cargo authoritative, TMPDIR on disk)

`cargo build` (default) green; `cargo test` default **>= 375 / 0** (unchanged — new tests are
discover-gated); `cargo build --features discover` + `cargo test --features discover` green
(count / 0, +6 discover_runtime); `cargo tree -e no-dev | sha256sum` == `a7753795…`;
`cargo clippy` (default + `--features discover`) 0 new vs HEAD; `discover_cfg_coverage` 2/2;
`sec_regression` green under `--features discover`, FIRES under `--features discover,test-bypass`;
Cargo.lock diff vs HEAD empty.

## §F — out of scope (later phases — do NOT touch)

Coordinator dispatch / `crawl.rs` / op-seeding into `gene_pool` / scan-scoped shared budget
(DISCOVER-10, P85); end-to-end trio witness + `w_discover` ablation (DISCOVER-10/FIT-02, P86);
SOAP/gRPC-Web/AsyncAPI adapters + `classify_probe` `"http"` arm + `discovery_coverage_table` rows
(P87–89); `sidecar_executor` realization (N/A — no Harness/adapter registry). The independent
security review + MILESTONE-AUDIT are the driver's separate close step (P90).
