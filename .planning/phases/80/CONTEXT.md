---
phase: 80
title: "Race substrate & honesty spine — rendezvous concurrency spike + Harness::race_burst (RACE-01) + pure RaceContract::verdict/RaceVerdict (RACE-02) + candidate-exclusion FP spine (RACE-05) + SEC-16 spine + BUILD-27 nm/source byte-proof"
author: engineer
responsible: engineer
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
parent_artifacts:
  - .planning/ROADMAP.md            # Phase 80 entry (goal + 4 success criteria)
  - .planning/REQUIREMENTS.md       # RACE-01/02/05, SEC-16, BUILD-27, the 7 locked constraints, 3 resolved forks
  - .planning/research/v14/SUBSTRATE.md   # seam map (harness chokepoint, EnumBudget, family layout, nm markers)
  - .planning/research/v14/ROADMAP-REDTEAM.md  # BL-1/BL-2 rendezvous, MA-1..5, MI-1..6
  - .planning/phases/79/SUMMARY.md  # byte-unchanged discipline + typed-record conventions (v13 close)
scope_boundary: |
  P80 is the RACE SUBSTRATE + honesty spine. I ship: (1) the net-free rendezvous concurrency spike
  proving race_burst genuinely overlaps; (2) Harness::race_burst (K concurrent sends via
  futures::future::join_all through the EXISTING inject_as_gated, reserved-budget-metered,
  round-robin identity distribution); (3) the pure RaceContract::verdict → RaceVerdict; (4) the
  RACE-05 candidate-exclusion FP spine; (5) the feature gate race = ["inject"]; (6) the two
  byte-proofs (nm cfg-coverage + no-always-compiled-source-diff guard) + cargo-tree invariant; (7)
  the SEC-16 spine — path-aware send-monopoly over src/detect/race/** + the NEW race_burst-body-
  scoped assertion + the _race_bypass_direct_send firing control. I do NOT ship the firing oracles
  (RACE-03 limit-overrun P81, RACE-04 duplicate-resource P82), the destructive-safety knobs
  (--race-* / RACE-06, P81), the redaction firing test (P81), OUT-17 serialization (P83), or the
  banned-dep-gate.sh extension / release verification (P83). RaceDetector lands here as a RESERVED
  detector (honest Unavailable) — the exact P70→P71 multistep progression — so the family names are
  --scan-selectable and the nm marker exists; P81 replaces it with the real limit-overrun oracle.
---

# Phase 80 — CONTEXT

## Goal (verifiable contract)

Stand up the `race` feature and its substrate so every load-bearing risk is proven from the first
file: a net-free burst that is genuinely concurrent, K gated sends without a second egress door,
budget non-starvation under concurrency, a deterministic pure verdict, an FP-defeating candidate
spine, and a byte-unchanged default binary.

1. **Concurrency spike (RACE-01 SC1, red-team BL-1/BL-2).** A NET-FREE rendezvous fixture — a
   K-party logical barrier (a `watch`-channel release flag + `AtomicUsize` arrival counter, NEVER
   `Instant`) that releases the parked requests ONLY when ≥2 are simultaneously in the critical
   window. A truly-concurrent `race_burst` (join_all) reaches the rendezvous → releases → all K
   return 200 deterministically. A **serialized** burst (await each send before the next) leaves
   the barrier with only 1 arrival ⇒ it never releases ⇒ the send never returns ⇒ a generous
   `tokio::time::timeout` elapses = FAIL (the deadlock IS the concurrency proof). Determinism is in
   the release CONDITION (a logical arrival count), not in any wall-clock assertion.

2. **`Harness::race_burst` (RACE-01 SC2, MI-2/MI-4/MA-3).** `#[cfg(feature="race")]`, in
   `harness.rs`. Issues K concurrent sends by driving K borrows of `&self` through
   `futures::future::join_all`, each routing through the EXISTING private `inject_as_gated` 7-gate
   chain — NO new egress door, NO new send-class. K sends are distributed round-robin over a
   supplied `&[Arc<Identity>]` (FORK 2 Option A: ≥2 identities ⇒ distinct `auth_ctx`/cookie jars;
   1 identity ⇒ shared-identity burst). A destructive POST under `allow_destructive` (MI-2). Both
   the burst AND the connection-warming reads meter a RESERVED `EnumBudget` (the `RaceBudget`
   partition, `src/detect/race/budget.rs`) — NEVER the shared detect budget (non-starvation, MI-4).
   Returns per-response `RaceResponse{ started: Instant, identity_label, result }` (Instant =
   runtime evidence only, NEVER asserted — MI-3).

3. **Pure `RaceContract::verdict` → `RaceVerdict` (RACE-02, MI-5).** `src/detect/race/contract.rs`,
   mirroring `src/oast/timing.rs::verdict` shape + its synthetic-vector test style. A NEW distinct
   enum `RaceVerdict { Firm, Tentative, NotObserved }` (NOT `Confidence`). Deterministic over
   recorded `&[Outcome]` baseline + `&[&[Outcome]]` burst rounds: an over-limit round is
   `accepted_count ≥ baseline_limit + margin`; Firm iff it recurs in ≥`min_rounds` (≥2-of-N),
   Tentative on exactly one anomalous round, else NotObserved. This is what BUILD-28's byte-identical
   proof attaches to.

4. **Candidate-exclusion FP spine (RACE-05).** `src/detect/race/candidate.rs`: a pure
   `is_race_candidate(&EndpointTraits)` dropping read-only/idempotent (GET/HEAD/OPTIONS),
   append-only, and keyed-on-distinct-record endpoints (no state to race ⇒ not a candidate). An
   idempotent GET yields no candidate; a plain state-changing POST does.

5. **Byte-unchanged + send-monopoly (SEC-16 spine, BUILD-27 nm+source).**
   - `tests/race_cfg_coverage.rs`: the `nm` 2/2 gate (default rlib carries NONE of the race markers
     `race_burst`/`RaceDetector`/`RaceContract`/`RaceFamilyPartition`/`RaceBudgets`; the
     `--features race` rlib carries ALL of them) + the cargo-tree before==after invariant
     (sha256 == `a7753795…`) + the **no-always-compiled-source-diff guard** (after stripping every
     `#[cfg(feature="race")]` region from each always-compiled file, no race marker survives AND the
     stripped text equals `git show HEAD:<file>`).
   - `tests/sec_regression.rs` extended: path-aware required-files + per-module control over
     `src/detect/race/**` (`_race_bypass_direct_send` fires under `test-bypass`) AND the NEW
     `race_burst`-body-scoped assertion (the recursive scan exempts `harness.rs`, MA-1) — no
     `reqwest::Client`/`TcpStream`/`.connect(`/`.send(`/`.execute(` inside the `race_burst` body
     beyond delegating to `inject_as_gated`; fireable via an in-body `#[cfg(feature="test-bypass")]`
     control.

## Grounding (code-verified at HEAD `d42f197`)

- **The chokepoint takes concurrency for free.** `Harness{Arc<ScanConfig>,Arc<Identity>}` is
  implicitly `Send+Sync`; `inject_as_gated(&self, identity, candidate, payload, enforce_method_gate,
  metered: Option<&EnumBudget>)` (`harness.rs:402`) takes `&self` and already supports a reserved
  `EnumBudget` at gate-4 (`harness.rs:439-442`). Budget is `Arc<AtomicUsize>` with `fetch_update`
  AcqRel (`harness.rs:336`, race-safe). `futures = "0.3"` is a DIRECT+DEFAULT dep (`Cargo.toml:35`).
- **Precedent for multi-gated orchestration from a reserved budget:** `Harness::replay_flow`
  (`harness.rs:1112`, `#[cfg(multistep)]`) builds Candidates in-memory and calls `inject_as_gated`
  through the identical chain, metered by a reserved `EnumBudget` — race_burst is its concurrent
  sibling (join_all instead of sequential).
- **Pure statistical verdict precedent:** `src/oast/timing.rs::verdict` (`:114`) + its synthetic
  unit tests (`:154-241`). RaceContract mirrors this exactly (distinct RaceVerdict enum).
- **Family layout to mirror:** `src/detect/multistep/{mod,budget,coverage,reserved}.rs` — reserved
  detector reporting honest `Unavailable` via `capability::honest_status(true,…)`
  (`multistep/reserved.rs:56-110`); per-family reserved `EnumBudget` partitions
  (`multistep/budget.rs:54-123`); `_multistep_bypass_direct_send` grandchild control
  (`multistep/mod.rs:57`).
- **nm cfg-coverage + send-monopoly precedent:** `tests/multistep_cfg_coverage.rs` (build default
  rlib, assert no multistep markers; negative-control `--features multistep` asserts they appear);
  `tests/sec_regression.rs::review03_send_monopoly_no_direct_reqwest_in_detect` (`:271`, path-aware
  recursive scan over `src/detect/**` that EXEMPTS `harness.rs` `:252`) + `scan_detect_file`
  (`:214`) which recognises the `#[cfg(feature = "test-bypass")]` control shape.
- **Capability lattice:** `src/capability.rs::CapabilityStatus` (7 statuses, `:28`) +
  `honest_status` (`:169`); gated `any(feature="proto",feature="inject")` so `race=["inject"]`
  compiles it. `FamilyCoverage` is `crate::detect::inject::coverage::FamilyCoverage`.

## Success criteria (observable, from ROADMAP)

- **SC1 (RACE-01 concurrency spike):** `cargo test --features race` — the concurrent burst releases
  + passes; the serialized burst deadlocks + hits the generous-timeout FAIL. Logical release
  condition, no wall-clock assertion.
- **SC2 (RACE-01 race_burst):** K concurrent sends through `inject_as_gated`; ≥2 identities ⇒
  round-robin distinct-identity distribution (labels prove distinct auth contexts); a destructive
  POST under `allow_destructive`; a real-harness test proves burst AND warming deduct only the
  reserved `RaceBudget`, never `config.budget` (net-free: dead-port sends deny at gate-7 but the
  gate-4 deduction already happened).
- **SC3 (RACE-02 + RACE-05):** pure `RaceContract::verdict` deterministic over synthetic vectors
  (Firm ≥2-of-N over-limit, Tentative single, NotObserved none) + candidate exclusion (idempotent
  GET ⇒ no candidate).
- **SC4 (BUILD-27 nm+source + SEC-16 spine):** `tests/race_cfg_coverage.rs` nm 2/2 + cargo-tree
  sha256 == `a7753795…` + no-always-compiled-source-diff guard; `tests/sec_regression.rs` covers
  `src/detect/race/**` path-aware + the race_burst-body-scoped assertion; both fire under
  `--features race,test-bypass`. Default `cargo build`/`cargo test` byte-unchanged + green.

## Non-goals (explicit — later phases)

- RACE-03 limit-overrun firing oracle + RACE-06 destructive knobs (`--race-k/-rounds/-margin`) +
  redaction firing test (P81). RACE-04 duplicate-resource + Declared balance (P82). OUT-17
  serialization + §9.3 race coverage row + `banned-dep-gate.sh` extension + release/musl
  reproducible-hash + docs (P83). Independent security review + MILESTONE-AUDIT (driver, post-83).
- No change to always-compiled default codegen (nm 2/2 + source guard + cargo-tree sha prove it).
