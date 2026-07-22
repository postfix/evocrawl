---
phase: 82
title: "Duplicate-resource oracle (CWE-362) — implementation plan (RACE-04: uniqueness-violation Firm oracle + Declared-only balance-TOCTOU leg)"
author: engineer
responsible: engineer
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
---

# Phase 82 — PLAN

Grounded at HEAD `c1e2d75` (P81 committed). Every edit to an ALWAYS-COMPILED file (`src/main.rs`)
is `#[cfg(feature="race")]`-gated so the default binary is byte-identical (nm cfg-coverage + source
guard + cargo-tree sha `a7753795…`). No new crates (`race = ["inject"]`); Cargo.lock unchanged.

## §A — pure verdict (determinism spine, `src/detect/race/contract.rs`, race-gated)

**§A1** — `round_has_duplicate(ids: &[String]) -> bool`: a round collides iff two accepted creates
returned the same id (HashSet insert). **§A2** — `duplicate_verdict(baseline_ids, burst_rounds,
min_rounds) -> RaceVerdict` (mirrors `RaceContract::verdict`): baseline must be collision-free (else
NotObserved — inherently non-unique, not a race); Firm iff collisions recur in ≥ `min_rounds` (≥2
floor); Tentative iff exactly one; else NotObserved. `#[cfg(test)]` unit tests incl. byte-identical.

## §B — the detector (`src/detect/race/duplicate_resource.rs`, race-gated, new file)

`RaceDuplicateResourceDetector` (nm marker) implementing `Detector`, mirroring `limit_overrun.rs`:
- Fields: `identities`, `knobs: RaceKnobs`, `budgets: RaceBudgets`, `seen: Mutex<HashSet<String>>`,
  `balance_decls: Mutex<Vec<BalanceDecl>>` (plain always-compiled type), `obs: Mutex<Obs>`.
- `name()` = `"race-duplicate-resource"`; CWE 362 (NEVER 840).
- `candidates(&surface)`: one candidate per non-excluded state-changing single-endpoint action from
  `surface.forms`, `is_race_candidate`-filtered + templated-URL/dedup guarded, `Locus::FormField`
  create token. **PLUS** a `#[cfg(feature="proto")]` block reading `surface.declared_invariants`:
  each `InvariantSource::Declared` numeric-bounds record with a `max` becomes a `BalanceDecl {method,
  path, allowed = start/delta}` (reuses the `--invariants` carrier; SpecDerived/inferred NEVER a
  balance source).
- `run(candidate, harness)`: dedup → observable-proxy Degraded → destructive gate (PolicyBlocked
  without `--allow-destructive`) → reserved-budget warm → spaced baseline (collect unique ids) → N
  burst rounds (collect per-round ids AND accepted count). Then TWO legs:
  1. **Uniqueness (Firm-capable)**: `duplicate_verdict` → Firm/Tentative ⇒ `race-duplicate-resource`
     finding (CWE-362), redacted evidence citing the duplicate-id violation.
  2. **Declared balance (Tentative)**: `matching_balance(candidate)` returns the declared ceiling
     ONLY if a `BalanceDecl` matches (empty ⇒ None ⇒ NO emission, anti-inference). If any burst round
     accepted > allowed ⇒ a **Tentative** `race-duplicate-resource` finding (CWE-362) citing the
     declared over-draw.
- `family_coverage()`: honest §9.3 row (Unavailable / PolicyBlocked / Degraded / Supported /
  NotObserved / Unassessed), mirroring limit_overrun.

## §C — wiring + reserved retirement

**§C1** — `src/detect/race/mod.rs` (race-gated): `pub mod duplicate_resource;` + re-export
`RaceDuplicateResourceDetector`; re-export `duplicate_verdict`. **§C2** — `src/detect/race/reserved.rs`:
`RESERVED_RACE_FAMILIES = &[]` (both families now real); update docs + test
(`reserved_detectors_is_empty_after_both_oracles_landed`). `RaceDetector` primitive retained (future
reserved families + nm marker). **§C3** — `src/main.rs` (race-gated hunk): register
`RaceDuplicateResourceDetector::new(race_knobs, race_identities)` alongside the limit-overrun oracle
(clone identities); `reserved_detectors()` now yields empty.

## §D — tests

**§D1** — `tests/race_duplicate_resource.rs` (`#![cfg(feature="race")]`): a deterministic two-phase
rendezvous CREATE fixture (`spawn_create(unique)`), net-free (logical arrive/check counts, no
wall-clock). Race-level tests (run under `--features race`): `firm_on_duplicate_ids_rendezvous`
(Firm, cwe 362, Supported); `unique_per_request_does_not_fire` (negative control ⇒ NotObserved);
`destructive_blocked_without_allow_destructive` (PolicyBlocked); `over_draw_without_declared_invariant_emits_no_balance_finding`
(race-level anti-inference: over-draw alone never emits a balance finding). Balance tests
(`#[cfg(feature="proto")]`, run under `race,proto`): `balance_toctou_tentative_with_declared_invariant`
(Declared numeric-bounds max=1 ⇒ Tentative balance finding, no Firm); `balance_leg_not_emitted_without_declared_invariant`
(EMPTY carrier ⇒ NO emission — the strong anti-inference guard).
**§D2** — `tests/race_cfg_coverage.rs`: add `RaceDuplicateResourceDetector` to `RACE_MARKERS`.
**§D3** — `tests/sec_regression.rs`: add `race/duplicate_resource.rs` to the review03 path-aware
required-files tripwire.

## §E — verification (cargo authoritative, TMPDIR on disk)

`cargo build` (default) ok; `cargo test` default 375/0 (unchanged); `cargo test --features race`
green (517/0); `cargo test --features race,proto --test race_duplicate_resource` 6/6 (balance leg);
`cargo test --test race_cfg_coverage` 4/4; `cargo test --features race --test sec_regression` green,
`--features race,test-bypass` FIRES; `cargo clippy --features race` 0 new (2 pre-existing); Cargo.lock
diff vs HEAD empty.
