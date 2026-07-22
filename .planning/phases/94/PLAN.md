---
phase: 94
title: Rapid-reset resilience (Degraded) + malformed suite Unavailable — PLAN
requirements: [H2DESYNC-03, H2DESYNC-04, OUT-19, SEC-18, BUILD-32]
---

# Phase 94 — PLAN

All new code is `#[cfg(feature="h2probe")]`-gated (the `h2desync` parent-mod + the harness burst twin).
Anchors verified against HEAD f5255a9.

## New files (inside the fully-gated `src/detect/h2desync/` module)
1. `knobs.rs` — `RapidResetKnobs { k, warm }` with `RAPID_RESET_K_CAP = 10` (hard cap, ~5-10
   concurrent, constraint 3), `DEFAULT_RAPID_RESET_K = 8`, fixed `warm`. `clamped()` clamps `k` to
   1..=10. Mirrors `race/knobs.rs::RaceKnobs`.
2. `budget.rs` — `RapidResetBudget { burst: EnumBudget }` (reserved partition, `RAPID_RESET_BURST_CAP
   = 256`), `burst_budget() -> &EnumBudget`. Mirrors `race/budget.rs`. Unit test: spending the reserved
   partition leaves a sibling `EnumBudget` untouched (disjoint-atomics non-starvation mechanism).
3. `contract.rs` — the PURE verdict spine (net-free, deterministic; mirrors `race/contract.rs`):
   - `ProbeOutcome { errored: bool, latency_ms: u64 }` — one measured burst response reduced to the
     oracle signal (recorded AFTER the round-trip; wall-clock never fed to the verdict as timing, only
     as a magnitude — MI-3).
   - `RapidResetVerdict { Degraded, NotObserved }` (distinct enum; NEVER `Confidence`).
   - `RapidResetContract { error_rate_margin, latency_ratio, max_control_error_rate }` +
     `verdict(follow_up, control)`: elevated iff (follow-up error-rate exceeds control by
     `error_rate_margin`) OR (follow-up median latency ≥ control median × `latency_ratio`); a noisy
     control (> `max_control_error_rate`) ⇒ inconclusive `NotObserved` (never a false positive);
     empty slice ⇒ `NotObserved`. GOAWAY is never keyed on (MINOR-2).
   - `rapid_reset_verdict(follow_up, control)` free fn (default contract) — the nm marker + the pure
     firing-control entry point. Module tests flip `Degraded`↔`NotObserved` on synthetic vectors.
4. `rapid_reset.rs` — `RapidResetResilienceDetector` (`FAMILY_RAPID_RESET = "rapid-reset"`, CWE-400):
   - `candidates`: one benign GET per distinct origin (mirror `hidden::origin_candidates`).
   - `run`: dedup → set `probed`; **destructive gate** `if !harness.config.allow_destructive
     { policy_blocked = true; return [] }` (a reset storm is destructive-gated regardless of HTTP
     method — the SC1 `PolicyBlocked`); take the reserved `budget`; warm; **control** completed burst →
     **reset storm** (cancel) → **follow-up** completed burst, all via `Harness::rapid_reset_burst`;
     `rapid_reset_verdict` over the reduced outcomes. `Degraded` ⇒ one Tentative/Low CWE-400 finding
     framed "observational — NOT a vuln confirmation (see rapid-reset-vuln-confirm, Unavailable)" +
     `obs.degraded`; `NotObserved` ⇒ no finding.
   - `family_coverage`: `honest_status(precondition_absent, policy_blocked, degraded, false)` — Degraded
     is the CEILING (`fired_hit` always false; Supported never reachable). Budget-exhaust ⇒ `Unassessed`.

## Edited files
5. `src/detect/h2desync/mod.rs` (gated module) — declare `budget`/`contract`/`knobs`/`rapid_reset`;
   re-export `RapidResetResilienceDetector`, `RapidResetKnobs`, `rapid_reset_verdict`,
   `RapidResetVerdict`, `ProbeOutcome`, `FAMILY_RAPID_RESET`.
6. `src/detect/h2desync/reserved.rs` — remove `rapid-reset` from `RESERVED_H2DESYNC_FAMILIES` (now a
   real oracle); keep it in `H2DESYNC_FAMILY_CWES` (CWE-400 authoritative). Add
   `passive_dos_fingerprint_ceiling() -> CapabilityStatus::NotObserved` (H2DESYNC-04 behavior: the DoS
   families top out at a passive fingerprint, never an active flood). Update tests: 8→7 reserved,
   `reserved_detectors().len() == 7`; `rapid-reset` NOT reserved; new ceiling + malformed-note tests.
7. `src/detect/harness.rs` (always-compiled; `#[cfg(feature="h2probe")]` hunks only) —
   `RapidResetSample { errored, latency_ms }` + `pub async fn rapid_reset_burst(&self, candidate, k,
   cancel, budget)`: the `race_burst` twin. `cancel=true` ⇒ k concurrent sends each polled once via
   `futures::future::select(send, ready())` then dropped (future-drop ⇒ RST_STREAM), returns `[]`;
   `cancel=false` ⇒ k concurrent completed sends → `Vec<RapidResetSample>`. Single connection
   (`self.identity` only). Both meter the reserved `budget` at gate 4. Carries the
   `#[cfg(feature="test-bypass")]` `reqwest::Client::new()` control so the body-scan fires.
8. `src/main.rs` (always-compiled; inside the existing `#[cfg(feature="h2probe")]` block) — register
   `RapidResetResilienceDetector::new(RapidResetKnobs::default())` beside hidden/downgrade (before the
   `reserved_detectors()` loop, which no longer yields rapid-reset).

## Tests
9. `tests/h2probe_cfg_coverage.rs` — add nm markers `rapid_reset_burst`, `rapid_reset_verdict` to
   `H2PROBE_MARKERS` (default rlib absent / h2probe rlib present). harness.rs + main.rs already in
   `ALWAYS_COMPILED_EDITED`.
10. `tests/sec_regression.rs` — `rapid_reset_burst_body_no_direct_egress` (mirror
    `race_burst_body_no_direct_egress`): extract the `rapid_reset_burst` body, assert no direct HTTP
    client token; the in-body `#[cfg(feature="test-bypass")]` control makes it fire under `test-bypass`.
11. `tests/h2desync_rapid_reset.rs` (NEW, net-free, `#![cfg(feature="h2probe")]`) — real-path loopback
    firing controls: (a) `PolicyBlocked` without `--allow-destructive` (run detector, assert coverage);
    (b) real-path non-starvation (run detector with a small shared detect budget; assert
    `config.budget` remaining UNCHANGED after the burst — the reserved partition absorbed every unit);
    (c) a Degraded firing control on a fixture that errors the follow-up burst (positive) + a healthy
    fixture ⇒ `NotObserved` (the discriminating negative control).
12. `tests/h2desync_malformed.rs` (NEW, net-free, `#![cfg(feature="h2probe")]`) — H2DESYNC-04:
    (a) each malformed family (`h2.CL`/`h2.TE`/`h2-header-injection`/`h2-pseudo-injection`/
    `continuation-flood`/`rapid-reset-vuln-confirm`) renders `Unavailable` with a source-cited note;
    (b) the wall proof (net-free h2c fixture) — a contradictory CL + transfer-encoding never crosses
    the wire (fires as the negative control; reuses P91's mechanism); (c) passive-fingerprint ceiling
    behavior assertion (`passive_dos_fingerprint_ceiling() == NotObserved`; the DoS reserved detectors
    emit NO finding — no active flood).

## Gate/verification sequence
- `cargo build` (default) green; `cargo build --features h2probe` green.
- `cargo tree -e no-dev | sha256sum` == `a7753795…` (HARD); `cargo tree --features h2probe -e no-dev |
  grep -E 'aws-lc|-sys'` empty; h2probe delta over default still EXACTLY `{fnv, h2, tokio-util}`.
- `cargo test --features h2probe` targeted: `--lib h2desync`, `h2desync_rapid_reset`,
  `h2desync_malformed`, `h2probe_cfg_coverage`, `sec_regression`, `banned_dep_gate` — all X/0.
- Fireability: `--features h2probe,test-bypass --test sec_regression` FAILS (rapid_reset_burst control
  fires). Clippy `--features h2probe` == inject baseline (0 new). Do NOT run the full non-h2 suite.
- Commit `git add -A` EXCEPT `.smtc/memories/*`.
