---
phase: 81
title: "Limit-overrun / TOCTOU oracle (CWE-367) — race-limit-overrun firing detector (RACE-03) + destructive-safety contract & --race-* knobs (RACE-06) + redaction firing test (SEC-16 leg)"
author: engineer
responsible: engineer
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
parent_artifacts:
  - .planning/ROADMAP.md            # Phase 81 entry (goal + 3 success criteria — the authoritative contract)
  - .planning/REQUIREMENTS.md       # RACE-03, RACE-06, SEC-16 (redaction leg), the 7 locked constraints, 3 resolved forks
  - .planning/research/v14/SUBSTRATE.md        # seam map (harness chokepoint, EnumBudget, family layout)
  - .planning/research/v14/ROADMAP-REDTEAM.md  # MI-1 (rate-limiter no-stall), MA-5 (early redaction)
  - .planning/phases/80/SUMMARY.md  # the substrate this phase builds on (race_burst / RaceContract / RaceBudgets / reserved RaceDetector)
  - .planning/phases/80/PLAN.md     # byte-unchanged discipline + typed-record conventions
scope_boundary: |
  P81 lands the FIRST FIRING race oracle. I ship: (1) the `race-limit-overrun` detector (RACE-03,
  CWE-367) — probes every non-excluded state-changing single-endpoint action, runs a baseline +
  burst over N rounds through the P80 Harness::race_burst, feeds the pure RaceContract::verdict, and
  emits Firm on a reproducible over-limit; it REPLACES the P80 reserved race-limit-overrun detector
  (race-duplicate-resource stays reserved until P82). (2) The destructive-safety contract + operator
  knobs (RACE-06): no burst without --allow-destructive (PolicyBlocked); --race-k (cap 30),
  --race-rounds (floor 2), --race-margin; connection-warming precedes the burst; a non-trivial
  --rate-limit drives Degraded + MI-1 no-stall; single-identity ⇒ shared-identity Degraded note.
  (3) The redaction FIRING test (SEC-16 / red-team MA-5): a planted secret/cookie/PII in a fixture
  response is REDACTED in the emitted before/after diff. I do NOT ship RACE-04 duplicate-resource
  (P82), OUT-17 serialization / §9.3 coverage row (P83), banned-dep-gate.sh / release / docs (P83),
  or the independent security review + MILESTONE-AUDIT (driver, post-83). Every always-compiled edit
  is #[cfg(feature="race")]-gated so the default binary is byte-unchanged (nm cfg-coverage +
  no-always-compiled-source-diff guard + cargo-tree sha unchanged).
---

# Phase 81 — CONTEXT

## Goal (verifiable contract — ROADMAP Phase 81, the 3 success criteria)

Land the reliable single-endpoint firing family with the destructive-safety contract, operator
knobs, and the early PII-redaction guard, on top of the P80 substrate (race_burst + RaceContract +
RaceBudgets + reserved RaceDetector), keeping the default binary byte-unchanged.

1. **`race-limit-overrun` firing detector (RACE-03, CWE-367).** Probes every non-excluded
   state-changing single-endpoint action (candidate selection = probe-all-mutations, filtered by the
   P80 RACE-05 `is_race_candidate` exclusion). Runs a spaced baseline + a burst over N rounds and
   emits **Firm** on a reproducible `accepted_count > limit` on a **rendezvous redeem-once** fixture.
   A **locked-endpoint** fixture (FIRING NEGATIVE CONTROL) does NOT fire; the **spaced-out control
   reproduces the baseline** (both asserted on the SAME fixture). Replaces the P80 reserved
   `race-limit-overrun` RaceDetector::Unavailable with this real oracle; `race-duplicate-resource`
   stays reserved (P70→P71 progression).

2. **Destructive-safety contract + operator knobs (RACE-06).** NO burst without
   `--allow-destructive` (coverage `PolicyBlocked`, never a false clean — gate 2 MethodDenied);
   `--race-k` capped at 30, `--race-rounds 1` clamped to floor 2, `--race-margin` respected (feeds
   RaceContract.margin). A non-trivial `--rate-limit` drives coverage `Degraded` AND a test confirms
   K burst sends do not stall the outer scan loop (MI-1 — gate-5 rate limiter shared, only gate-4
   budget partitioned; burst concurrency lives inside the detector's run). Connection-warming
   precedes the burst; a single-identity run reports the shared-identity `Degraded` note.

3. **Redaction FIRING test (SEC-16 leg, red-team MA-5).** A fixture response carrying a planted
   secret/cookie/PII is **redacted** in the emitted before/after diff evidence (landed here with the
   first oracle that emits a diff, not deferred to P83).

## Grounding (code-verified at HEAD `70c4f8f`, P80 committed)

- **Harness::race_burst** (`src/detect/harness.rs:1227`, `#[cfg(feature="race")]`): `race_burst(&self,
  identities: &[Arc<Identity>], candidate, payload, k, warm, race_budget: &EnumBudget) ->
  Vec<RaceResponse>`. K concurrent sends via `futures::future::join_all` through the private
  `inject_as_gated` 7-gate chain; round-robin identities (empty ⇒ self.identity); warm GET reads +
  burst both meter the reserved `race_budget`. Gate 2 denies destructive POST without
  `--allow-destructive` ⇒ every RaceResponse is `Err(MethodDenied)`.
- **Pure verdict** (`src/detect/race/contract.rs`): `RaceContract{margin,min_rounds}.verdict(baseline:
  &[Outcome], burst_rounds: &[&[Outcome]]) -> RaceVerdict{Firm|Tentative|NotObserved}`. Over-limit
  round = `accepted_count ≥ limit + margin`; Firm iff over-runs ≥ min_rounds (floor 2); Tentative on
  one; else NotObserved. `accepted_count(round)` helper + `Outcome::new(accepted: bool)`.
- **Reserved budget** (`src/detect/race/budget.rs`): `RaceBudgets::with_defaults()` →
  `burst_budget("race-limit-overrun") -> Option<&EnumBudget>` (256/family). Isolated atomics.
- **Candidate spine** (`src/detect/race/candidate.rs`): `is_race_candidate(&EndpointTraits)` drops
  safe/append-only/distinct-record; `EndpointTraits::state_changing(method)`.
- **Coverage** (`src/detect/race/coverage.rs`): `honest_status(precondition_absent, destructive_off,
  observational, fired_hit)`; `race_burst_degraded(identity_count, k, rate_limited)` (observable
  proxies only, MA-2). `FamilyCoverage::new(name, status, note)`.
- **Reserved detector** (`src/detect/race/reserved.rs`): `RaceDetector` (honest Unavailable),
  `reserved_detectors()`, `RACE_FAMILY_CWES = [("race-limit-overrun",367),("race-duplicate-resource",362)]`.
- **Detector trait** (`src/detect/mod.rs:118`): `name`, `candidates(&surface)`, `run(&self,candidate,
  &harness) -> findings`, `family_coverage()`. Interior mutability via `parking_lot::Mutex` (see
  `multistep/workflow.rs`, `authvuln/mass_assignment.rs`). `run_scan` (`:390`) outer loop is
  sequential over detectors×candidates; the burst concurrency is INSIDE the detector's run.
- **Rate limiter** (`src/ratelimit.rs`): `HostRateLimiter::enabled()` = the observable proxy for
  "rate limited". Scan's ScanConfig currently sets `HostRateLimiter::new(0)` (main.rs:366).
- **Finding + redaction** (`src/detect/findings.rs`): `Finding{kind,severity,confidence,cwe,endpoint,
  param,payload,evidence,request}`; `ReproducibleRequest` redacts HEADERS only. There is NO response-
  BODY redactor — P81 adds `race::redact::redact_evidence` for the before/after diff (SEC-16 leg).
- **CLI** (`src/cli.rs`): `Command::Scan{..}` clap derive; feature-gated fields precedent
  (`#[cfg(feature="oast")] oast_poll_rounds`, main.rs destructures them gated). `--race-*` knobs land
  race-gated here + destructured race-gated in main.rs.
- **Byte-proofs**: `tests/race_cfg_coverage.rs` (RACE_MARKERS nm gate + no-always-compiled-source-diff
  guard over ALWAYS_COMPILED_EDITED + cargo-tree sha `a7753795…`); `tests/sec_regression.rs`
  review03 required-files list + race_burst body-scan. Both extended this phase for the new race
  symbol/files/CLI.

## Determinism (constraint 6 — no wall-clock, logical rendezvous)

The net-free redeem-once fixture is concurrency-STRUCTURE sensitive via a **two-phase logical
rendezvous** keyed on a benign cohort-width query param the burst carries (`_evo_rv`; real servers
ignore it): a request (1) arrives, parks until `w` peers have arrived, (2) CHECKs the redeemed count,
parks until all `w` have checked, then (3) USEs. In the vulnerable fixture the USE is a non-atomic
check-then-use so all `w` (having read redeemed<limit before any wrote) accept ⇒ over-limit; the
LOCKED control does an atomic CAS ⇒ exactly 1 accepts. The spaced baseline issues width-1 sends
(cohort of 1 releases immediately) ⇒ exactly 1 redeemed. Release conditions are LOGICAL arrival/check
counts (AtomicUsize + watch), never wall-clock. The pure verdict is byte-identical over the recorded
Outcome vectors (BUILD-28 spine, already proven in P80).

## Non-goals (explicit — later phases)

- RACE-04 duplicate-resource oracle + Declared balance-TOCTOU (P82) — `race-duplicate-resource` stays
  a reserved honest-Unavailable detector.
- OUT-17 finding-class serialization (JSON/NDJSON/SARIF) + the §9.3 race coverage row round-trip
  (P83).
- `scripts/banned-dep-gate.sh` extension + `--release --target musl` reproducible-hash + README /
  ARCHITECTURE docs (P83).
- Independent security review + MILESTONE-AUDIT (driver, post-83).
- No change to always-compiled default codegen (nm cfg-coverage + source guard + cargo-tree sha).
