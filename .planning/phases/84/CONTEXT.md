---
phase: 84
title: "Runtime realization foundation (executor + engine) — DISCOVER-08 + DISCOVER-09 + SEC-17 (realization-path) + BUILD-29 (byte-unchanged leg)"
author: engineer
responsible: engineer
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
parent_artifacts:
  - .planning/ROADMAP.md            # Phase 84 entry (goal + 3 success criteria — the authoritative contract)
  - .planning/REQUIREMENTS.md       # DISCOVER-08, DISCOVER-09, SEC-17, BUILD-29, the 7 locked constraints, FORK 0/3
  - .planning/STATE.md              # "Subsystem extension points (what v15 touches)" file:line map
  - .planning/phases/76/SUMMARY.md  # P76 SC4: metered door (execute_for_discovery → replay_as_metered) + reserved DiscoveryBudget + real-path invariant
  - .planning/phases/77/SUMMARY.md  # P77 op-level loop closure (ObservedOpRevealMap + Engine::run op-pass at mod.rs:380-432)
scope_boundary: |
  P84 makes v13's DORMANT active-discovery loop REAL at the executor/engine level ONLY —
  coordinator-independent, fully unit/engine-testable, no concurrency. I ship exactly three
  things and nothing that belongs to P85+:

  (1) DISCOVER-08 (+ BLOCKER B1 fix): `DefaultExecutor` gains an adapter-registry field
  (`HashMap<capability_id, Arc<dyn ProtocolAdapter>>`) + a reserved `DiscoveryBudget` field +
  an `ObservedOpRevealMap` field; it REALIZES an `Action::Invoke` gene through the METERED door
  (`realize_invoke_metered` → adapter TRAIT `synthesize` → `execute_for_discovery` →
  `Harness`, spending the reserved partition) and FOLDS real `recovered_ops` / `inferred_schemas`
  / `correlated_links` / `calibrated_ops` counts into the `SequenceOutcome` (no longer hardcoded
  0). The shipped `realize_invoke` (`discover.rs:441`, UNMETERED `execute`) is RETAINED only as
  the pure P74 library helper (its unit tests) with zero runtime callers; the executor's runtime
  realization uses the NEW `realize_invoke_metered`.

  (2) DISCOVER-09: `DefaultExecutor` overrides `observed_op_reveal()` to return the
  `ObservedOpRevealMap` accumulated from `correlate` → `EffectLink`s during `evaluate`, so
  `Engine::run`'s cfg-gated op-level dependency-ordered pass (`mod.rs:380-432`, already wired
  in P77) is FED at runtime.

  (3) SEC-17 (realization-path leg) + BUILD-29 (byte-unchanged leg): the recursive
  `evo_send_monopoly` scan already covers `src/evo/**` (incl. `default_executor.rs` realization
  path + `discover.rs`) path-aware and FIRES under `test-bypass`; the `discover_cfg_coverage` nm
  gate stays 2/2 (new symbol `realize_invoke_metered` added as a marker); `cargo tree -e no-dev`
  default sha stays `a7753795…`.

  I do NOT touch: the crawl coordinator / `crawl.rs` (DISCOVER-10, P85); op-seeding into
  `gene_pool` (P85); a SCAN-SCOPED shared budget (P85 — P84's budget is executor-owned,
  per-instance); the end-to-end trio witness / `w_discover` ablation (DISCOVER-10/FIT-02, P86);
  the SOAP/gRPC-Web/AsyncAPI adapters (P87–89); `classify_probe` `"http"` arm (P88);
  `discovery_coverage_table` rows (per-family phases). `sidecar_executor` is N/A (it is a browser
  IPC client with no Harness/adapter registry — it performs no adapter realization; its
  discovery counts stay `0`, documented honestly).

  Every new discovery symbol is `#[cfg(feature = "discover")]`-gated; the default single-static-
  musl binary is byte-unchanged (nm cfg-coverage 2/2, cargo-tree sha, Cargo.lock diff empty). No
  new egress/send-class token; the ONE gated chokepoint stays `src/detect/harness.rs`.
---

# Phase 84 — CONTEXT

## Goal (verifiable contract — ROADMAP Phase 84, the 3 success criteria)

Wire v13's dormant active-discovery loop into a real runtime at the executor/engine level,
coordinator-independent, with byte-unchanged-default and metered non-starvation proven from the
first file.

1. **DISCOVER-08 (+ B1):** the real executor gains an adapter-registry field + real
   `recovered_ops`/`inferred_schemas`/`correlated_links`/`calibrated_ops` counting (no longer
   hardcoded 0), and realizes an `Action::Invoke`: `realize_invoke_metered` → adapter TRAIT
   `synthesize` → the METERED door (`execute_for_discovery`, reserved `DiscoveryBudget`) →
   `Harness`. Real-path non-starvation invariant test against the ACTUAL executor path: realized
   discovery spends ONLY the reserved partition; a gate denial yields a NEUTRAL outcome; a fixture
   Invoke realization sets `calibrated_ops > 0`. Net-free.
2. **DISCOVER-09:** the real executor overrides `observed_op_reveal()` to return the
   `ObservedOpRevealMap` accumulated from `correlate` → `EffectLink`s during `evaluate`, so
   `Engine::run`'s op-pass (`mod.rs:380-432`) is FED. Proven at `Engine::run` level: a hand-built
   pool with a PRODUCER Invoke gene + a test executor returning a non-empty reveal map yields a
   consumer Invoke next generation; absent a matching edge, the population is byte-identical to the
   no-op-reveal run (determinism; RNG-free op-insertion).
3. **SEC-17 (realization-path) + BUILD-29 (byte-unchanged):** `discover_cfg_coverage` nm gate 2/2
   + `cargo tree -e no-dev` default sha unchanged; the recursive send-monopoly scan covers the
   realization path + `src/evo/discover.rs` and FIRES under `test-bypass`.

## What already exists (the machinery is shipped; the gap is the wiring)

- **The metered door + reserved budget are shipped (P76 SC4).** `ProtocolAdapter::
  execute_for_discovery` (mod.rs:359, trait-default delegates to unmetered `execute`; OVERRIDDEN by
  openapi:761 / graphql:654 → `replay_as_metered`/`inject_json_read_metered`), `DiscoveryBudget`
  (wraps `EnumBudget` = `Arc<AtomicUsize>`, clone-shares the atomic), `probe_with_token:1015`
  (already routes through the metered door). P84 adds a runtime-realization sibling
  `realize_invoke_metered` (mirrors `probe_with_token`'s metered routing, not `realize_invoke`'s
  unmetered `execute`).
- **The op-pass already exists and is correct-if-fed (P77).** `Engine::run` (`mod.rs:386-432`)
  reads `observed_op_reveal()` and runs the RNG-free op-level `dependency_ordered_op` insertion —
  it always reads `None` today because no `src` executor overrides `observed_op_reveal`. P84's
  override on `DefaultExecutor` lights it up.
- **`ObservedOpRevealMap::observe_links(adapter_id, &[EffectLink])`** (discover.rs:202) already
  folds `correlate` output into op-level reveal edges. P84 calls it from the executor's realize
  path.
- **The recursive send-monopoly scan already covers the realization path.**
  `evo_send_monopoly_no_direct_reqwest_in_evo` (sec_regression.rs) scans ALL of `src/evo/**`
  (incl. `default_executor.rs` + `discover.rs`) and FIRES under `--features discover,test-bypass`
  via `_discover_bypass_direct_send` / `_evo_bypass_direct_send`. P84's realization code adds NO
  `reqwest`/send-class token, so it passes; the coverage + firing are inherited.

## Key decisions (all derivable from REQUIREMENTS/ROADMAP — NO co-driver fork)

- **Metered runtime realization = NEW `realize_invoke_metered` (FORK 3 / B1 fix).** The shipped
  `realize_invoke` (unmetered `execute` ⇒ `replay_as` ⇒ shared detect budget) is retained as the
  pure library helper (its P74 unit tests stay green) with zero runtime callers; the executor's
  runtime realization uses `realize_invoke_metered` (routes through `execute_for_discovery` ⇒ the
  metered door ⇒ reserved partition). Rejected: mutating `realize_invoke`'s signature (breaks 3
  shipped unit tests + the nm marker) for no gain.
- **Calibration = canary-echo witness (FIT-01 primary).** A realized op is CALIBRATED
  (`calibrated_ops += 1`) iff a sent binding canary echoes full-token in a response body (reusing
  the shipped `canary_echo`/`is_canary_marker` oracle). A recovered-but-unwitnessed op is counted
  in `recovered_ops` (retained, honest) but NOT `calibrated_ops` (no false Firm; zero `w_discover`
  reward). This matches execute.rs's field doc verbatim.
- **Adapter registry = `HashMap<capability_id, Arc<dyn ProtocolAdapter>>`** on the executor,
  keyed by the `op:<adapter>:<op-id>` gene ref's `adapter` segment. P84 exposes
  `register_adapter` + `set_discovery_budget` builders so the executor/engine path is
  independently testable; P85 wires the coordinator to build + own the registry.
- **Executor-owned per-instance `DiscoveryBudget` (default unlimited, `new(0)`).** P84 is
  coordinator-independent; the SCAN-SCOPED shared reserved budget is DISCOVER-10 (P85). The
  non-starvation test installs a bounded partition via `set_discovery_budget`.
- **`sidecar_executor` = N/A.** It is a browser IPC client (`tokio::process`) with no
  `Harness`/adapter registry; it performs no adapter realization. Its discovery counts stay `0`
  (documented honestly), and the "where applicable" clause of DISCOVER-08 excludes it.

## Non-negotiable invariants (verified this phase)

- Default single-static-musl binary byte-unchanged (all P84 src edits `#[cfg(feature="discover")]`-
  gated; cargo-tree default sha `a7753795…`; Cargo.lock diff vs HEAD empty; nm cfg-coverage 2/2).
- ONE gated send chokepoint = `src/detect/harness.rs`; runtime realization routes through the
  METERED door (`execute_for_discovery` → `replay_as_metered`/`inject_json_read_metered`), NEVER
  the unmetered `execute`/`replay_as` (B1). NO new egress/send-class token; send-monopoly scan
  green (`discover`) / FIRES (`discover,test-bypass`).
- Non-starvation preserved AT THE REAL EXECUTOR PATH (RT-13 / locked-constraint #7): realized
  discovery spends ONLY the reserved `DiscoveryBudget` partition; the shared detect budget is
  untouched.
- Black-box / read-safe only; net-free tests (loopback raw-tokio fixtures). Determinism:
  op-insertion is RNG-free (ChaCha stream unadvanced); absent a matching reveal edge the
  population is byte-identical to the no-op-reveal run.
- Honest capability statuses — a recovered-but-unwitnessed op is `recovered_ops` but not
  `calibrated_ops` (no false Firm). No coordinator dispatch, no op-seeding (P85), no trio witness
  (P86) claimed here.
- Do NOT sweep the untracked `.smtc/memories/architect-milestone-state.md`; do NOT edit
  ROADMAP/STATE/REQUIREMENTS.
