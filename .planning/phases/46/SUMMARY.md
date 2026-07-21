---
author: architect
responsible: architect
phase: 46
milestone: v8.0
status: complete
parent_artifacts:
  - .planning/phases/46/CONTEXT.md
  - .planning/phases/46/PLAN.md
---

# Phase 46 — SUMMARY (OAST foundation & deferred-confirmation spine)

## What shipped

All shared OAST substrate; families 47–51 are now pure additive `Detector` impls. No family oracle
logic, no crypto (the `MockCollaborator` double carries every test).

**New feature graph (`Cargo.toml`):** `oast = ["inject"]` (dep-free umbrella), `oast-interactsh =
["oast"]`, `oast-listener = ["oast"]` (crypto/listener dep edges deferred to P48). `default =
["jstier2"]` untouched.

**New module `src/oast/` (`#[cfg(feature="oast")]`, `lib.rs:58-67`):**
- `mod.rs` — object-safe `Collaborator` trait (`domain`/`mint` sync-deterministic-net-free/`register`/
  `poll`/`deregister`/`status`) + shared types (`MintedToken`, `Interaction`, `InteractionProtocol`)
  + the `#[cfg(feature="test-bypass")] _oast_bypass_direct_send` carve-out negative control.
- `pending.rs` — `PendingRegistry` (`DashMap<token,PendingProbe>` + register-always family set),
  `PendingProbe` (carries everything to build a `Finding`), `ConfidenceRule{Fixed,ByProtocol}`
  ([RT:m3] confidence at correlation time).
- `drain.rs` — `drain_and_correlate(&mut report, &registry, Option<&dyn Collaborator>, &PollConfig)`:
  bounded poll → exact-key correlate → generic `Finding` build → reconcile OOB family coverage under
  the one canonical mapping ([RT:M5]). Fully generic (no family-specific code). `PollConfig{rounds,
  interval}` ([RT:m4]).
- `clock.rs` — injectable `Clock` seam: `SystemClock` (real) + `MockClock` (scripted, no real sleep),
  P47-ready.
- `mock.rs` — `MockCollaborator` (seeded-ChaCha run-scoped mint, scripted inbox, `unavailable()`).

**Extended (all wholly `#[cfg]`-gated):**
- `src/detect/inject/budget.rs` — `#[cfg(oast)] OAST_FAMILIES` (7 v8 names); `FamilyBudgets::new`
  extends partitions with them ONLY under `oast` ([RT:M2]); `inject`-only partition list byte-unchanged.
- `src/main.rs` — `#[cfg(oast)]` constructs `Arc<PendingRegistry>` + `oast_collaborator: None`
  (client lands P48) near registry build; calls `drain_and_correlate` AFTER `run_scan` (P38
  post-scan-attach site). **`run_scan` is untouched (byte-identical).**
- `src/cli.rs` — `#[cfg(oast)] --oast-poll-rounds` (3) + `--oast-poll-interval-ms` (2000). No no-op
  flags (`--oast-server` deferred to P48 with the client that consumes it).

**Gates (new + extended):**
- `tests/oast_cfg_coverage.rs` — nm symbol diff (default rlib has no oast-only symbols) + non-vacuous
  negative control.
- `tests/oast_send_monopoly.rs` — `src/oast/` carve-out scan (no HTTP-client token outside the
  sanctioned `interactsh.rs`) + fireable negative control (`test-bypass`).
- `tests/banned_dep_gate.rs` — `build15_*` extends the class detector to the `oast`/`oast-interactsh`/
  `oast-listener` graphs (clean + no new crate).
- `tests/oast_scaffold.rs` — net-free lifecycle keystone: a `MockOobDetector` fixture drives
  register-always → plant → drain → reconcile through `run_scan`+drain; all three coverage legs +
  stale/dedup + budget no-starvation.

## Deviations from plan

- None material. `OAST_MARKERS` in the cfg-coverage gate dropped `MintedToken` (a data-only type with
  no monomorphized symbols in the rlib — the negative control correctly caught it not being a real
  symbol); kept `PendingProbe`/`MockClock`/`PendingRegistry`/`MockCollaborator`/`drain_and_correlate`
  which are all present. This is the gate working, not a scope change.

## Follow-ups seeded for later phases

- P47: compose `MockClock` + `FamilyBudgets` `sqli-blind-time`/`cmdi-blind-time` partitions into the
  time-based oracles.
- P48: `oast-interactsh` crypto dep edges + `src/oast/interactsh.rs` (the sanctioned client the
  carve-out gate already guards) + `--oast-server`/`--oast-token` flags + `oast-listener`.
- P49–51: OOB family `Detector`s clone `oast_pending` + register their family + plant probes.

## Records

```yaml
handoff:
  record_author: engineer
  accountable_owner: engineer
  id: p46-to-qa
  from: architect
  to: qa
  artifact: .planning/phases/46/SUMMARY.md
  intent: "P46 OAST foundation complete. Verify: default suite unchanged (351, was 346 +5 gates); oast suite green (445); run_scan byte-identical (untouched); src/oast/ carve-out gate fires under test-bypass; cfg-coverage + banned-dep matrix green."
  status: completed
```
