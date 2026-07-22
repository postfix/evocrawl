---
phase: 94
title: Rapid-reset resilience (Degraded) + malformed suite Unavailable + wall proof — summary
requirements: [H2DESYNC-03, H2DESYNC-04, OUT-19, SEC-18, BUILD-32]
status: complete
---

# Phase 94 — SUMMARY

## What shipped (all `#[cfg(feature="h2probe")]`-gated)

### SC1 — H2DESYNC-03 rapid-reset resilience (`Degraded`, destructive-gated)
- **`src/detect/harness.rs`** — `RapidResetSample { errored, latency_ms }` + `pub async fn
  rapid_reset_burst(&self, candidate, k, cancel, budget)`: the `race_burst` TWIN. `cancel=true` drives
  `k` concurrent sends each polled once via `futures::future::select(send, ready())` then DROPPED
  (future-drop ⇒ `RST_STREAM`, NO raw codec), returns `[]`; `cancel=false` runs `k` concurrent
  completed sends → `Vec<RapidResetSample>`. Single connection (`self.identity` only). Both meter the
  RESERVED `budget` at gate 4 (never `config.budget`). Carries the `#[cfg(feature="test-bypass")]`
  `reqwest::Client::new()` control so the body-scan fires.
- **`src/detect/h2desync/knobs.rs`** — `RapidResetKnobs { k, warm }`, `RAPID_RESET_K_CAP = 10` (HARD
  cap, ~5-10 concurrent, single connection — constraint 3), `DEFAULT_RAPID_RESET_K = 8`; `clamped()`
  clamps `k` to 1..=10.
- **`src/detect/h2desync/budget.rs`** — `RapidResetBudget` (reserved `EnumBudget` partition,
  `RAPID_RESET_BURST_CAP = 256`). Non-starvation is a MECHANISM: the burst is handed `&EnumBudget`,
  never `config.budget`.
- **`src/detect/h2desync/contract.rs`** — the PURE verdict spine: `ProbeOutcome { errored, latency_ms }`,
  `RapidResetVerdict { Degraded, NotObserved }` (distinct enum), `RapidResetContract` +
  `rapid_reset_verdict(follow_up, control)`. Fires `Degraded` iff the follow-up burst's connection
  error-rate exceeds the control by `error_rate_margin` (0.34) OR its median latency ≥ control ×
  `latency_ratio` (2.0); a noisy control (> `max_control_error_rate`) ⇒ inconclusive `NotObserved`
  (never a FP); empty ⇒ `NotObserved`. GOAWAY is NEVER keyed on (red-team MINOR-2).
- **`src/detect/h2desync/rapid_reset.rs`** — `RapidResetResilienceDetector` (`FAMILY_RAPID_RESET`,
  CWE-400). One benign GET per origin; run: `probed` → **destructive gate** (`!allow_destructive` ⇒
  `policy_blocked`, no burst leaves) → reserved budget → warm → control burst → reset storm (cancel)
  → follow-up burst → `rapid_reset_verdict`. `Degraded` ⇒ ONE Tentative/Low CWE-400 finding framed
  "OBSERVATIONAL — NOT a vuln confirmation (see rapid-reset-vuln-confirm=Unavailable)"; `NotObserved` ⇒
  no finding. `family_coverage`: `Degraded` is the CEILING (`fired_hit` ALWAYS false — Supported never
  reachable); budget-exhaust ⇒ `Unassessed`.
- **`src/main.rs`** — registers `RapidResetResilienceDetector` in the gated h2desync block.

### SC2 — H2DESYNC-04 honest `Unavailable` + wall proof + passive fingerprint
- **`src/detect/h2desync/reserved.rs`** — `rapid-reset` REMOVED from `RESERVED_H2DESYNC_FAMILIES`
  (now the real Degraded oracle) ⇒ **7** reserved malformed/DoS families remain (`tunnelling`, `h2.CL`,
  `h2.TE`, `h2-header-injection`, `h2-pseudo-injection`, `continuation-flood`,
  `rapid-reset-vuln-confirm`), each `Unavailable` with a precise source-cited note (raw h2 frame
  control required; a raw codec = a banned second egress). New `passive_dos_fingerprint_ceiling() ⇒
  CapabilityStatus::NotObserved` (the DoS families' passive ceiling — NEVER an active flood).
- **`tests/h2desync_malformed.rs`** (NEW, net-free) — each malformed family renders `Unavailable`
  with a CWE-cited note (never CWE-840); the **wall proof** (h2c fixture: a contradictory
  `content-length` + `transfer-encoding: chunked` never crosses the wire, reusing P91's mechanism) +
  a CRLF-in-header-value wall; the passive-fingerprint ceiling behaviour assertion (NotObserved; the
  DoS reserved detectors render Unavailable — no active flood). CWE-444 / CWE-400 / CWE-113.

### SC3 — rendering + per-family controls + byte-unchanged
- rapid-reset row renders `Degraded` (observational) / `PolicyBlocked` / `NotObserved` / `Unassessed`;
  the malformed suite renders `Unavailable`.
- Per-family FIRING negative controls: pure `contract.rs` verdict fns flip `Degraded`↔`NotObserved`
  on synthetic vectors (incl. the discriminating identical-healthy-burst control + the noisy-baseline
  inconclusive control); real-path `PolicyBlocked`-without-flag; real-path non-starvation; the wall
  proof; the passive ceiling.
- **`tests/h2probe_cfg_coverage.rs`** — nm markers `rapid_reset_burst` + `rapid_reset_verdict` added.
- **`tests/sec_regression.rs`** — `rapid_reset_burst_body_no_direct_egress` (mirrors
  `race_burst_body_no_direct_egress`); FIRES under `test-bypass`.
- **`tests/h2desync_rapid_reset.rs`** (NEW, net-free) — real-path PolicyBlocked / non-starvation /
  healthy-NotObserved controls.

## Gate evidence
- **Default dep sha**: `cargo tree -e no-dev | sha256sum` ==
  `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34` — UNCHANGED (HARD gate).
- **h2probe graph**: `cargo tree --features h2probe -e no-dev | grep -E 'aws-lc|-sys'` == EMPTY;
  `h2 v0.4.15` present; no new crate in either graph (`banned_dep_gate` 11/0 — the P91 h2probe
  membership + inverse control still hold).
- **nm cfg-coverage 2/2** (`h2probe_cfg_coverage` 4/0): default rlib has NONE of the h2probe markers
  (incl. the new `rapid_reset_burst`/`rapid_reset_verdict`); the `--features h2probe` rlib has ALL;
  no-always-compiled-source-diff over fetch/harness/idor/detect-mod/main green.
- **SEC-18 no-new-egress**: `sec_regression` 10/0 — `review03` covers `h2desync/**` path-aware; the new
  `rapid_reset_burst_body_no_direct_egress` scan passes and FIRES under `--features h2probe,test-bypass`
  (the in-body control is flagged: `let _rapid_reset_bypass = reqwest::Client::new();`).
- **Builds**: `cargo build` (default) green; `cargo build --features h2probe` green.
- **Tests** (`--features h2probe`): `--lib h2desync` 36/0 (incl. 5 contract verdict-flip tests +
  4 rapid_reset coverage tests + updated reserved 7-family + passive-ceiling + malformed-note tests);
  `h2desync_rapid_reset` 3/0; `h2desync_malformed` 4/0; `h2probe_cfg_coverage` 4/0; `sec_regression`
  10/0; `banned_dep_gate` 11/0. No regressions: `h2probe_transport` 3/0, `h2probe_feasibility` 3/0,
  `h2desync_no_smuggle` 1/0, `h2desync_detect` 3/0.
- **Clippy** (`--features h2probe --lib`): 2 warnings (inject/budget.rs `unused_mut`, sarif.rs
  `contains`) == the inject baseline, **0 new** from P94 files.

## Status rendering (honest §9.3)
- `rapid-reset` ⇒ `degraded` (follow-up burst degrades vs control) / `policy_blocked` (no
  `--allow-destructive`) / `not_observed` (healthy) / `unassessed` (budget); NEVER `supported`.
- malformed suite (`h2.CL`/`h2.TE`/`h2-header-injection`/`h2-pseudo-injection`/`continuation-flood`/
  `rapid-reset-vuln-confirm`) ⇒ `unavailable`, source-cited raw-frame-control notes; passive DoS
  ceiling `not_observed`. CWE-444 / CWE-400 / CWE-113, NEVER CWE-840.

## Deferred (P95)
- Cross-format JSON/NDJSON/SARIF round-trip of the now-complete §9.3 table (OUT-19 serialization).
- Release verification (musl static-PIE), docs refresh, independent security review + MILESTONE-AUDIT.
