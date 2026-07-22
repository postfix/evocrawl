---
phase: 94
title: Verification — rapid-reset resilience (Degraded) + malformed suite Unavailable
verdict: passed
---

# Phase 94 — VERIFICATION

Goal-backward check against the ROADMAP Phase 94 success criteria + acceptance. Every claim below is
backed by an executed command (cargo authoritative; SMTC LSP not relied on).

## SC1 — H2DESYNC-03 rapid-reset resilience (`Degraded`, destructive-gated) — PASS
| Criterion | Evidence |
|---|---|
| Bounded open+immediate-cancel burst (future-drop ⇒ RST_STREAM, NO raw codec) via an in-harness `race_burst` twin | `Harness::rapid_reset_burst` (`src/detect/harness.rs`, `#[cfg(feature="h2probe")]`): `cancel=true` polls each send once via `futures::future::select(send, ready())` then drops it — no `h2::client`/`SendStream` token (proven by `h2desync_no_smuggle` 1/0 + `rapid_reset_burst_body_no_direct_egress`) |
| Metered against a RESERVED `EnumBudget` partition; real-path non-starvation | `RapidResetBudget` (budget.rs); `rapid_reset_burst` passes `Some(budget)` at gate 4 → reserved partition, never `config.budget`. `h2desync_rapid_reset::real_path_burst_does_not_starve_the_shared_detect_budget` asserts `config.budget` byte-untouched after a real burst (detect_budget=4 preserved) |
| Hard-capped ~5-10 concurrent, single connection | `RAPID_RESET_K_CAP = 10` + `knobs::k_is_hard_capped_at_ten`; burst reuses `self.identity` only (single connection) |
| Keys ONLY on error-rate / latency-climb on a follow-up burst vs a completed-burst control; GOAWAY NOT keyed | `contract.rs::RapidResetContract::verdict` uses error_rate + median latency only; `elevated_follow_up_error_rate_fires_degraded`, `latency_climb_fires_degraded`, `identical_healthy_bursts_do_not_fire`, `noisy_control_is_inconclusive_never_a_false_positive`, `empty_burst_is_not_observed` (all in `--lib h2desync` 36/0) |
| Renders `Degraded` (observational); `PolicyBlocked` without `--allow-destructive` | `rapid_reset::family_coverage_degraded_is_the_ceiling_never_supported`, `family_coverage_policy_blocked_after_destructive_gate`; real-path `h2desync_rapid_reset::policy_blocked_without_allow_destructive` |
| Vuln confirmation NOT attempted | `family_coverage` sets `fired_hit=false` always (Supported unreachable); finding text names `rapid-reset-vuln-confirm=Unavailable` |
| Tests: contract flip / PolicyBlocked / burst no-new-egress / real-path non-starvation | all present + green (see rows above; `rapid_reset_burst_body_no_direct_egress` fires under `test-bypass`) |

## SC2 — H2DESYNC-04 honest `Unavailable` + wall proof + passive fingerprint — PASS
| Criterion | Evidence |
|---|---|
| h2.CL/h2.TE/header-value CRLF/pseudo/CONTINUATION-flood/rapid-reset-vuln-confirm render `Unavailable` with precise source-cited notes | `reserved.rs` 7 reserved families; `h2desync_malformed::each_malformed_family_renders_unavailable_with_a_sourced_note` 4/0; `reserved::malformed_family_notes_cite_the_raw_frame_wall` |
| Empirical WALL PROOF ships as a permanent net-free test (CL + transfer-encoding rejected/overridden through the gated client) | `h2desync_malformed::contradictory_cl_te_is_walled_through_the_gated_client` + `crlf_header_value_injection_is_walled` (net-free h2c fixture) — reuses P91 `h2probe_feasibility::contradictory_cl_te_is_walled_on_h2` (still 3/0) |
| Passive version-fingerprint `NotObserved` ceiling — never an active flood (behaviour, not network) | `passive_dos_fingerprint_ceiling() == NotObserved` + `reserved::passive_dos_fingerprint_ceiling_is_not_observed`; `h2desync_malformed::passive_dos_fingerprint_ceiling_is_not_observed_never_active` (DoS families Unavailable, no probe) |
| CWE-444 / CWE-400, never CWE-840 | `H2DESYNC_FAMILY_CWES` (444/400/113); `reserved::cwe_never_840`; malformed test asserts no `CWE-840` |

## SC3 — rendering + per-family controls + byte-unchanged — PASS
| Criterion | Evidence |
|---|---|
| rapid-reset (`Degraded`) + malformed suite (`Unavailable`) rows render | family_coverage tests above; `every_reserved_family_renders_unavailable_never_not_present` |
| Per-family firing negative controls (pure verdict fns flip on synthetic vectors) | `contract.rs` 5 verdict-flip tests (positive fires Degraded, discriminating healthy control does not) |
| Byte-unchanged default held | default dep sha `a7753795…` UNCHANGED; nm 2/2 (`h2probe_cfg_coverage` 4/0); no new crates (`banned_dep_gate` 11/0); aws-lc/-sys empty in h2probe graph |

## Acceptance checklist
- [x] 4 planning artifacts on disk under `.planning/phases/94/` (CONTEXT/PLAN/SUMMARY/VERIFICATION).
- [x] `cargo build` default green; `cargo build --features h2probe` green.
- [x] `cargo test --features h2probe` targeted suites X/0: `--lib h2desync` 36/0, `h2desync_rapid_reset`
      3/0, `h2desync_malformed` 4/0, `h2probe_cfg_coverage` 4/0, `sec_regression` 10/0, `banned_dep_gate`
      11/0; no P91-93 regressions.
- [x] Default dep sha UNCHANGED (`a7753795…`); nm cfg-coverage 2/2; no new crates.
- [x] Firing controls: contract flips; PolicyBlocked-without-flag; non-starvation; burst no-new-egress
      (fires under `test-bypass`); wall proof; passive ceiling.
- [x] Clippy `--features h2probe` == inject baseline (0 new).
- [x] Full non-h2 suite NOT run (per acceptance).

**Verdict: passed.**

## Records

```yaml
gate_result:
  record_author: architect
  accountable_owner: architect
  id: G94-VERIFY
  kind: phase_verification
  gates_subject: phase-94-rapid-reset-resilience-malformed-unavailable
  evaluator: Phase94Runner
  verdict: pass
  status: accepted
  method:
    - "default cargo build green; default dep sha a7753795… UNCHANGED"
    - "cargo test --features h2probe: --lib h2desync 36/0; h2desync_rapid_reset 3/0; h2desync_malformed 4/0"
    - "nm cfg-coverage: h2probe_cfg_coverage 4/0 (2/2)"
    - "rapid-reset: Degraded (never Supported); PolicyBlocked without --allow-destructive; reserved-EnumBudget non-starvation; keys on error-rate/latency not GOAWAY"
    - "malformed suite: 7 reserved families Unavailable with source-cited notes; CL+TE wall proof fires; passive DoS fingerprint NotObserved (no active flood); CWE-444/400 never 840"
    - "banned_dep_gate 11/0 (aws-lc/-sys empty in h2probe graph); clippy 0 new (inject baseline)"
    - "SEC-18: sec_regression 10/0 green; burst-body + monopoly controls FIRE under h2probe,test-bypass"
    - "driver independent re-verification: dep sha + full h2probe suite re-run green at close"
```
