---
phase: 82
title: "Duplicate-resource oracle (CWE-362) — race-duplicate-resource firing detector + Declared-only balance-TOCTOU leg (RACE-04)"
author: engineer
responsible: engineer
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
parent_artifacts:
  - .planning/ROADMAP.md            # Phase 82 entry (goal + 2 success criteria — the authoritative contract)
  - .planning/REQUIREMENTS.md       # RACE-04, the 7 locked constraints, 3 resolved forks
  - .planning/phases/81/SUMMARY.md  # the model detector (limit_overrun) + substrate this phase builds on
  - .planning/phases/81/PLAN.md     # byte-unchanged discipline + typed-record conventions
scope_boundary: |
  P82 lands the SECOND firing race family + the Declared-only balance leg. I ship: (1) the
  `race-duplicate-resource` detector (RACE-04, CWE-362) — probes every non-excluded state-changing
  single-endpoint create action, runs a baseline + burst over N rounds through the P80
  Harness::race_burst, collects the returned resource ids, and emits Firm on a reproducible
  UNIQUENESS VIOLATION (duplicate ids); it REPLACES the P80 reserved race-duplicate-resource detector
  (after which NO race family remains reserved — RESERVED_RACE_FAMILIES is empty). (2) The
  Declared-only balance-TOCTOU leg (Tentative): reuses the v11 `--invariants` carrier
  (surface.declared_invariants) — with a Declared numeric-bounds balance ceiling on the endpoint, a
  concurrent over-draw emits a Tentative signal; WITHOUT a Declared source the leg is never emitted
  (anti-inference, test-enforced). I do NOT ship OUT-17 serialization / §9.3 coverage-row round-trip
  (P83), banned-dep-gate.sh / release / musl reproducible-hash / docs (P83), or the independent
  security review + MILESTONE-AUDIT (driver, post-83). Every always-compiled edit is
  #[cfg(feature="race")]-gated so the default binary is byte-unchanged (nm cfg-coverage +
  no-always-compiled-source-diff guard + cargo-tree sha a7753795… unchanged).
---

# Phase 82 — CONTEXT

## Goal (verifiable contract — ROADMAP Phase 82, the 2 success criteria)

Land the duplicate-resource uniqueness-violation family (Firm) plus a Declared-only balance-TOCTOU
leg (never inferred), on top of the P80/P81 substrate (race_burst + RaceContract + RaceBudgets +
RaceKnobs + redact + the reserved RaceDetector), keeping the default binary byte-unchanged.

1. **`race-duplicate-resource` emits Firm on duplicate resource IDs from a "create-unique" rendezvous
   fixture; a unique-per-request fixture does NOT fire.** The detector mirrors the P81 limit-overrun
   structure (warm → spaced baseline → N burst rounds → pure verdict), but the signal is a UNIQUENESS
   VIOLATION: it collects the resource id each accepted create returns and fires Firm when a
   concurrent burst produces DUPLICATE ids reproducibly (≥2-of-N rounds). The pure
   `duplicate_verdict` (sibling of `RaceContract::verdict`, in `contract.rs`) is the determinism spine.
   Replaces the reserved race-duplicate-resource detector ⇒ `RESERVED_RACE_FAMILIES` becomes `&[]`.

2. **The balance-TOCTOU leg emits ONLY when the user supplies expected balance semantics via
   `--invariants` (Tentative); without a Declared source it is not emitted (anti-inference guard
   test).** The leg reuses the v11 `--invariants` carrier verbatim — the `race-duplicate-resource`
   detector reads `surface.declared_invariants`, and only a `InvariantSource::Declared` numeric-bounds
   record on the candidate endpoint supplies the balance ceiling (`max` = start value, `multipleOf` =
   per-op delta, default 1 ⇒ allowed = start/delta). A concurrent over-draw past that declared ceiling
   emits a **Tentative** finding (never Firm — the ceiling is declared, not black-box observed).
   `balance_decls` empty (no Declared source) ⇒ NO emission (the anti-inference guard).

## Feature-gating reality (recorded — a forced consequence, NOT a design fork)

The locked fork `race = ["inject"]` does NOT pull `proto`, and the `--invariants` carrier
(`AttackSurface::declared_invariants` + `DeclaredInvariant`/`InvariantKind`/`InvariantSource`) is
`#[cfg(feature="proto")]`-gated; the `--invariants` CLI flag + `parse_declarations` live under
`bizlogic` (⊇ proto). Therefore the balance-leg CODE that reads the carrier is
`#[cfg(all(feature="race", feature="proto"))]`, matching the documented `race` / `race,proto`
compositions (ROADMAP/BUILD-27 name exactly these two). Under `race` alone the leg is dormant (the
carrier does not exist), so the anti-inference guarantee holds trivially; the FULL balance behavior
(Tentative-on-Declared + the strong empty-carrier anti-inference guard) is exercised under
`race,proto`. This is the same class of forced implementation decision as P81's `Locus::FormField`
note — it does not re-litigate any locked fork.

## Non-negotiable invariants (verified every phase)

- Default single-static-musl binary byte-unchanged (all new code `#[cfg(feature="race")]`; zero new
  crates; Cargo.lock diff vs HEAD empty; cargo-tree default sha `a7753795…`).
- ONE gated egress via `race_burst`; NO new reqwest::Client/TcpStream in detect code.
- Black-box/read-safe: no burst without `--allow-destructive` (PolicyBlocked).
- Honest lattice; Degraded on OBSERVABLE proxies only.
- Anti-inference: the balance leg emits ONLY behind a Declared source (test-enforced).
- Every family: real oracle + FIRING negative control (unique-per-request fixture must NOT fire).
- Determinism: logical count, no wall-clock; the pure verdict is byte-identical.
