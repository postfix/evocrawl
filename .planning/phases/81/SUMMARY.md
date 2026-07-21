---
phase: 81
title: "Limit-overrun / TOCTOU oracle (CWE-367) — RACE-03 firing detector + RACE-06 destructive-safety knobs + SEC-16 redaction firing test"
author: engineer
responsible: engineer
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
verdict: passed
---

# Phase 81 — SUMMARY

**Phase:** Limit-overrun / TOCTOU oracle (CWE-367) — the FIRST firing race family.
**Requirements:** RACE-03, RACE-06, SEC-16 (redaction leg).
**Verdict:** ✅ PASSED — all 3 success criteria green. Default byte-unchanged (cargo-tree sha256
`a7753795…`, nm cfg-coverage 2/2 incl. the new `RaceLimitOverrunDetector` marker, no-always-compiled-
source-diff guard over `mod.rs`/`harness.rs`/`main.rs`/`cli.rs`); default `cargo test` **375** (v13
370 + P80 5, unchanged — NO race logic in default); `--features race` **502** (0 fail, +23 vs P80's
479 = race_limit_overrun 9 integration + 14 new race lib unit tests); `--features race,test-bypass`
FIRES (`race_burst_body` + `review03` + evo/protocol controls); clippy `--features race` **0 new** (2
pre-existing: `inject/budget.rs:56`, `sarif.rs:171`).

**Scope note:** this is the limit-overrun firing family + safety knobs + the early redaction guard
only. RACE-04 duplicate-resource + Declared balance (P82), OUT-17 serialization + §9.3 coverage-row
round-trip (P83), `banned-dep-gate.sh` + release/musl reproducible-hash + docs (P83), and the
independent security review + MILESTONE-AUDIT (driver, post-83) are NOT done here.
`race-duplicate-resource` stays a RESERVED honest-`Unavailable` detector until P82 (the P70→P71
multistep progression).

## What landed (every always-compiled edit `#[cfg(feature="race")]`-gated → default byte-identical)

### 1. RACE-03 — the `race-limit-overrun` firing detector (`src/detect/race/limit_overrun.rs`)

- `RaceLimitOverrunDetector` implements `Detector` (`name()` = `"race-limit-overrun"`, CWE-367).
  `candidates()` extracts one candidate per non-excluded state-changing single-endpoint action from
  `surface.forms` (POST/PUT/PATCH/DELETE), filtered through the P80 RACE-05 `is_race_candidate`
  exclusion spine (templated/unresolvable actions skipped, deduped). A state-changing redeem is a
  real POST: the coupon rides a **`Locus::FormField`** body (a genuine POST on the wire) — NOT a
  query param, which `build_request` downgrades to a GET.
- `run()` orchestrates the RACE-02 wiring through the P80 `Harness::race_burst`: (1) connection
  **warming** (`warm=2` GET reads, metered on the reserved budget, PRECEDING the burst); (2) a
  **spaced baseline** — `k` sequential width-1 sends establishing the legitimate `limit`; (3) N
  **burst rounds** of `k` CONCURRENT sends over a fresh coupon each. The pure
  `RaceContract{margin, min_rounds: 2}.verdict` decides Firm (over-run recurs ≥2 rounds) / Tentative
  (one round) / NotObserved. Firm ⇒ `Finding{High, Firm, cwe:Some(367)}`; Tentative ⇒ `Medium`;
  NotObserved ⇒ no finding. `_evo_rv=<width>` is a benign rendezvous-cohort hint (real servers ignore
  it; the net-free fixture uses it for deterministic overlap — the verdict depends ONLY on accepted
  counts).
- `family_coverage()` renders the honest §9.3 row: Unavailable (no candidate) / PolicyBlocked
  (destructive-gated) / Degraded (observable proxies) / Supported (fired) / NotObserved.
- **Firing tests** (`tests/race_limit_overrun.rs`, net-free): a **deterministic two-phase-rendezvous
  redeem-once fixture** (logical arrive/check counts via `AtomicUsize` + `watch`, no wall-clock).
  `firm_on_reproducible_over_limit_rendezvous` (Firm, cwe 367, Supported); `locked_endpoint_does_not_fire`
  (atomic-CAS control ⇒ NO finding, NotObserved); `spaced_control_reproduces_baseline_on_same_fixture`
  (width-1 spaced ⇒ exactly the limit 1; width-K burst ⇒ over-run — SAME fixture instance).
- Replaces the P80 reserved `race-limit-overrun` RaceDetector (`reserved.rs`: `RESERVED_RACE_FAMILIES
  = ["race-duplicate-resource"]`; `reserved_detectors()` now yields only the still-reserved family).

### 2. RACE-06 — destructive-safety contract + operator knobs (`knobs.rs` + `cli.rs` + `main.rs`)

- `RaceKnobs::clamped(k, rounds, margin)`: `k` hard-capped at 30, `rounds` floored at 2, `margin`
  floored at 1 (defaults 8/3/1; warm fixed 2). `--race-k` / `--race-rounds` / `--race-margin` CLI
  flags added race-gated to `Command::Scan`; destructured race-gated in `main.rs` and fed to the
  detector.
- `destructive_post_blocked_without_allow_destructive`: no `--allow-destructive` ⇒ NO burst, coverage
  `PolicyBlocked` (gate 2, never a false clean). `knob_clamps`: `clamped(99,1,0)` ⇒ `k=30, rounds=2,
  margin=1`. `rate_limit_degraded_and_no_stall` (MI-1): a non-trivial `HostRateLimiter` ⇒ coverage
  `Degraded` AND the run completes under a generous timeout with the SHARED detect budget UNTOUCHED
  (only the reserved race budget metered). `connection_warming_precedes_burst`: ≥2 warm GETs arrive
  BEFORE the first redeem POST (snapshot at first-post). `single_identity_reports_degraded`: empty
  identity slice ⇒ `Degraded` note citing the shared-identity proxy.
- Identities: `main.rs` collects owner + IDOR second + userC into `race_identities` (FORK 2 Option A)
  cloned before consumption; `< K` ⇒ observable-proxy Degraded via `race_burst_degraded`.

### 3. SEC-16 (redaction leg, red-team MA-5) — `src/detect/race/redact.rs`

- `redact_evidence(body)` scrubs a response-body snippet for the before/after diff: `Set-Cookie`
  values, sensitive `key=value`/`"key":"value"` assignments (session/token/csrf/auth/password/secret/
  api-key/cookie families), `Bearer <tok>`, and email-shaped PII → `REDACTED`; bounded ≤200 chars.
  Applied to EVERY body snippet entering `Finding.evidence`.
- `redaction_firing_test`: a fixture accept-body carrying `Set-Cookie: session=<SECRET>` + an email;
  the emitted Firm finding's `evidence` does NOT contain the raw secret or the email and DOES contain
  `REDACTED`.

## Gate results (every claim a real cargo run at HEAD `70c4f8f` after the P81 edits; TMPDIR on disk)

| Gate | Command | Result |
|------|---------|--------|
| default build | `cargo build` | ✅ clean |
| race build | `cargo build --features race` | ✅ clean (1 pre-existing warn) |
| default `cargo test` | `cargo test` | ✅ **375** / 0 fail (unchanged vs P80 — no race logic) |
| race `cargo test` | `cargo test --features race` | ✅ **502** / 0 fail (+23 vs P80 479) |
| race lib unit tests | `cargo test --lib --features race race::` | ✅ **35/35** (P80 21 + knobs 4 + redact 6 + limit_overrun 4) |
| limit-overrun oracle | `cargo test --features race --test race_limit_overrun` | ✅ **9/9** (Firm / locked-no-fire / spaced==baseline / PolicyBlocked / clamps / rate-limit Degraded+no-stall / warming / single-id Degraded / redaction) |
| nm cfg-coverage + byte-proofs | `cargo test --test race_cfg_coverage` | ✅ **4/4** (nm 2/2 incl. RaceLimitOverrunDetector, cargo-tree sha, source-diff guard over mod/harness/main/cli) |
| cargo-tree sha | `cargo tree -e no-dev \| sha256sum` | ✅ `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34` |
| sec_regression (green) | `cargo test --features race --test sec_regression` | ✅ pass (review03 covers race/{knobs,redact,limit_overrun}.rs) |
| sec_regression FIRES | `cargo test --features race,test-bypass --test sec_regression` | ✅ FAILED — race_burst_body + review03 + evo/protocol controls |
| clippy race | `cargo clippy --features race` | ✅ **0 new** (2 pre-existing: inject/budget.rs:56, sarif.rs:171) |

## Locked-constraint verification

| # | Constraint | Status | Evidence |
|---|-----------|--------|----------|
| 1 | Byte-unchanged default; race composition-only; zero new crate | ✅ | cargo-tree sha `a7753795…`; nm 2/2; source-diff guard (mod/harness/main/cli); default 375 unchanged |
| 2 | Send-monopoly (one chokepoint; guarded inside harness.rs) | ✅ | detector rides `race_burst`→`inject_as_gated` only; body-scan + race/** scan (incl. new files) fire under test-bypass |
| 3 | Black-box; destructive opt-in | ✅ | POST redeem burst `PolicyBlocked` without `--allow-destructive`, no request leaves |
| 4 | Race honesty (Firm needs reproducible ≥2-of-N + discriminating control) | ✅ | RaceContract min_rounds floor 2; locked-endpoint no-fire; spaced control reproduces baseline on the same fixture |
| 5 | FP spine (predict collisions; distinct token; warming; observable Degraded) | ✅ | is_race_candidate exclusion; round-robin identities; warming precedes burst; race_burst_degraded observable-only |
| 6 | Determinism (verdict + concurrency-proof pure/logical) | ✅ | two-phase logical rendezvous (arrive/check counts, no wall-clock); pure verdict byte-identical |
| 7 | Coverage lattice reuse (no new status) | ✅ | honest_status → Supported/PolicyBlocked/Degraded/NotObserved/Unavailable; reserved family → Unavailable |

## No new design forks

RACE-03/06 + SEC-16 realized as designed against the three resolved forks (naive-burst through the
existing chokepoint; reuse-supplied-identities-else-Degraded; `race = ["inject"]`). One implementation
decision worth recording (NOT a fork): the state-changing redeem uses `Locus::FormField` (a genuine
POST body) rather than `Locus::QueryParam` — the harness `build_request` downgrades query-param loci
to GET, which would not exercise the destructive/state-changing path.

## Files

### New (source — all `race`-gated)
- `src/detect/race/knobs.rs` — `RaceKnobs` + `clamped` (k cap 30 / rounds floor 2 / margin ≥1).
- `src/detect/race/redact.rs` — `redact_evidence` before/after-diff scrubber (SEC-16 / MA-5).
- `src/detect/race/limit_overrun.rs` — `RaceLimitOverrunDetector` (RACE-03 / CWE-367 firing oracle).

### Modified (source — all v14 hunks `#[cfg(feature="race")]`-gated)
- `src/detect/race/mod.rs` — new `pub mod {knobs,limit_overrun,redact}` + re-exports.
- `src/detect/race/reserved.rs` — `RESERVED_RACE_FAMILIES` (drops the now-real limit-overrun).
- `src/cli.rs` — race-gated `--race-k` / `--race-rounds` / `--race-margin` args.
- `src/main.rs` — race-gated knob destructuring + `race_identities` collection + real detector registration.

### New (tests)
- `tests/race_limit_overrun.rs` — the 9-test firing oracle suite + the two-phase rendezvous fixture.

### Modified (tests)
- `tests/race_cfg_coverage.rs` — `RaceLimitOverrunDetector` marker + `src/cli.rs` in ALWAYS_COMPILED_EDITED + `strip_race_cfg` extended (paren-balanced `,`/`;` single-item delimiter for race-gated fields/patterns).
- `tests/sec_regression.rs` — race/{knobs,redact,limit_overrun}.rs added to the review03 required-files tripwire.

### Planning
- `.planning/phases/81/{CONTEXT,PLAN,SUMMARY}.md`.

## gate_result

```yaml
gate_result:
  phase: 81
  verdict: passed
  criteria:
    SC1_RACE03_limit_overrun_firm_and_discriminating_control: pass
    SC2_RACE06_destructive_gate_knobs_rate_limit_warming: pass
    SC3_SEC16_redaction_firing_test: pass
  requirements_status:
    RACE-03: pass
    RACE-06: pass
    SEC-16: pass    # redaction leg (P81); body-scan + path-scan (P80); final at P83
  locked_constraints:
    byte_unchanged_default: pass
    send_monopoly: pass
    black_box_destructive_optin: pass
    race_honesty_firm_reproducible: pass
    fp_mode_spine: pass
    determinism_pure_logical: pass
    coverage_lattice_no_new_status: pass
  evidence:
    default_tests: 375           # unchanged vs P80 (no race logic in default)
    race_tests: 502              # P80 479 + 9 race_limit_overrun + 14 new race lib unit tests
    race_lib_unit_tests: 35      # P80 21 + knobs 4 + redact 6 + limit_overrun 4
    race_limit_overrun_tests: "9/9"
    race_cfg_coverage: "4/4 (nm 2/2 incl RaceLimitOverrunDetector + cargo-tree sha + source-diff guard mod/harness/main/cli)"
    sec_regression_green: pass
    sec_regression_fires: "race_burst_body + review03(race/**) + evo/protocol controls under race,test-bypass"
    cargo_tree_sha256: a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34
    clippy_new: 0                # 2 pre-existing (inject/budget.rs:56, sarif.rs:171)
    determinism: two-phase-logical-rendezvous  # no wall-clock; pure verdict byte-identical
  block_triggered: false
  notes: >
    P81 lands the first firing race family: race-limit-overrun (CWE-367). The detector rides the P80
    Harness::race_burst (K concurrent sends through the single inject_as_gated chokepoint, reserved-
    budget-metered) — warm → spaced baseline → N burst rounds → the pure RaceContract::verdict.
    Firm on a reproducible accepted_count > limit against a deterministic two-phase-rendezvous
    redeem-once fixture; a locked (atomic-CAS) endpoint does NOT fire; the spaced-out width-1 control
    reproduces the baseline on the SAME fixture. The redeem uses a FormField (real POST body), not a
    query param (which build_request downgrades to GET). RACE-06: --race-k (cap 30) / --race-rounds
    (floor 2) / --race-margin knobs; no burst without --allow-destructive (PolicyBlocked); a
    non-trivial --rate-limit ⇒ Degraded + the burst does not stall the outer scan loop (MI-1) with the
    shared detect budget untouched (MI-4); warming precedes the burst; single identity ⇒ Degraded.
    SEC-16 redaction: redact_evidence scrubs Set-Cookie/token/PII from the before/after diff (firing
    test asserts a planted secret is REDACTED). Default binary byte-unchanged (nm 2/2 + source guard
    over mod/harness/main/cli + cargo-tree sha). race-duplicate-resource stays reserved (honest
    Unavailable) until P82.
```
