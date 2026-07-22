---
phase: 94
title: Rapid-reset resilience probe (Degraded) + malformed-suite honest Unavailable
phase_type: implementation
requirements: [H2DESYNC-03, H2DESYNC-04, OUT-19, SEC-18, BUILD-32]
hard_bar: true
security_relevant: true
design_fork: false
depends_on: [91, 92, 93]
---

# Phase 94 — CONTEXT

## Goal
Ship the bounded rapid-reset **resilience observation** (destructive-gated `Degraded`) and lock the
honest `Unavailable` statuses (+ empirical wall proof + passive fingerprint) for the malformed
smuggling families, completing the `h2desync` family's §9.3 rows (only `hidden-h2`/`downgrade` real
so far; `tunnelling` closed Unavailable in P93).

## Substrate already in place (committed f5255a9)
- `src/detect/h2desync/**` (entirely `#[cfg(feature="h2probe")]`-gated): `mod.rs` spine +
  `_h2desync_bypass_direct_send` + `_h2desync_smuggle_prefix_control`, `reserved.rs`
  (`H2desyncReservedDetector` honest-`Unavailable` for **8** families incl. `rapid-reset`,
  `H2DESYNC_FAMILY_CWES`), `coverage.rs` (`honest_status`/`FamilyCoverage`), `hidden.rs`, `downgrade.rs`.
- The `race` family is the exact precedent for a bounded-burst destructive-gated observational family:
  `src/detect/harness.rs::race_burst` (1383-1445, `#[cfg(feature="race")]`) drives K borrows of `&self`
  through the private `inject_as_gated` chain via `futures::future::join_all` (no new egress); the
  reserved `EnumBudget` partition (`race::budget`) meters it (non-starvation); `race/contract.rs` is the
  pure verdict-fn precedent; `RaceKnobs` (`race/knobs.rs`) hard-caps the burst; the `race_burst`-body
  no-new-egress assertion lives in `tests/sec_regression.rs::race_burst_body_no_direct_egress`.
- P91 wall proof `tests/h2probe_feasibility.rs::contradictory_cl_te_is_walled_on_h2` — the permanent
  H2DESYNC-04 negative control (a CL+TE contradiction never crosses the wire through the gated client).
- Byte-unchanged local proofs: `tests/h2probe_cfg_coverage.rs` (nm cfg-coverage 2/2 + dep-sha pin
  `a7753795…` + no-always-compiled-source-diff over fetch.rs/harness.rs/idor.rs/detect/mod.rs/main.rs).

## Success criteria
- **SC1 (H2DESYNC-03 rapid-reset resilience, `Degraded`):** `h2desync/rapid_reset.rs` + `knobs.rs`.
  A bounded open+immediate-cancel burst (future-drop ⇒ `RST_STREAM`, NO raw codec) via an in-harness
  burst primitive (the `race_burst` twin `Harness::rapid_reset_burst`), metered against a RESERVED
  `EnumBudget` partition (real-path non-starvation test proves it does not starve the shared detect
  budget), hard-capped (`RapidResetKnobs`, ~5–10 concurrent, single connection). Keys ONLY on
  observable proxies reqwest surfaces — connection **error-rate / latency-climb on a follow-up burst**
  vs an identical burst of *completed* requests (the discriminating negative control; GOAWAY is NOT
  readable through reqwest — red-team MINOR-2). Renders `Degraded` (observational); `PolicyBlocked`
  without `--allow-destructive`. Vuln confirmation is NOT attempted (`Unavailable`, H2DESYNC-04).
  Tests: pure `contract.rs` verdict fn flips `Degraded`↔`NotObserved` on synthetic outcome vectors;
  `PolicyBlocked` without the flag; burst-body no-new-egress assertion; real-path non-starvation.
- **SC2 (H2DESYNC-04 honest `Unavailable` + wall proof + passive fingerprint):** h2.CL, h2.TE,
  header-name/value CRLF injection, pseudo-header/request-line injection, CONTINUATION-flood,
  rapid-reset *vuln-confirm* render `Unavailable` with a precise source-cited one-line note (raw h2
  frame control required; the one gated well-behaved client cannot emit it; a raw codec = a banned 2nd
  egress). The empirical **wall proof** ships as a permanent net-free test (contradictory CL +
  transfer-encoding rejected/overridden through the gated client). Passive version-fingerprint
  `NotObserved` is the ceiling for CONTINUATION-flood/rapid-reset — never an active flood (a behavior
  assertion, not a network test). CWE-444 (smuggling) / CWE-400 (DoS), NEVER CWE-840.
- **SC3 (rendering + controls + byte-unchanged):** the `h2desync` rows for rapid-reset (`Degraded`) +
  the malformed suite (`Unavailable`) render; per-family firing negative controls (pure `contract.rs`
  verdict fns flip on synthetic vectors); byte-unchanged default held (dep sha + nm 2/2, no new crates).

## Constraints (inviolable)
1. Default `cargo tree -e no-dev` sha == `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34`.
   Feature-gate everything behind `h2probe`. nm cfg-coverage 2/2. No new crates (either graph).
2. ONE gated send chokepoint (`harness.rs`); no new UNGATED egress. The rapid-reset burst is an
   IN-HARNESS primitive (the `race_burst` twin), NOT a raw codec. Black-box/read-safe. Honest 7-status.
3. Destructive-gated: rapid-reset is hard `--allow-destructive` ⇒ `PolicyBlocked` otherwise. NEVER emit
   a flood; the burst is bounded/hard-capped (single connection, ~5-10 concurrent).
4. Banned deps unchanged. Cargo authoritative (SMTC LSP may be cold). Do NOT sweep untracked
   `.smtc/memories/*`. Every family ships a firing NEGATIVE control.

## Non-goals
- Any rapid-reset VULN confirmation (Unavailable — a bounded probe cannot distinguish vulnerable from
  healthy-under-pushed). Any active CONTINUATION/rapid-reset flood. Any raw h2 frame codec.
- Cross-format JSON/NDJSON/SARIF round-trip of the completed §9.3 table → P95 (OUT-19). Release/docs → P95.
