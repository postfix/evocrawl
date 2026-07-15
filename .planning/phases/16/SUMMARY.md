---
author: Phase16Runner
responsible: architect
phase: 16
phase_type: implementation
status: complete
hard_bar: true
security_relevant: false
design_fork: false
---

# Phase 16 Summary — Black-box fitness, R_submit calibration gate & dependency tracking

## Verdict: PASSED

All 8 plan steps landed; all 5 ROADMAP Phase-16 criteria met; every standing invariant holds.
`cargo` is authoritative (SMTC LSP down this session). Full suite **189 passed / 0 failed**
(176 baseline + 13 new). The R_submit calibration gate ran with a **measured precision of 0.750**
against a bar of **0.80**, so the **fallback branch fired** (fallback engaged = true) — an honest,
measured PASS of the gate. All submission evidence is labelled *inferred* (black-box only).

## Per-criterion status (ROADMAP Phase-16 success criteria)

| # | Criterion | Status | Evidence |
|---|-----------|--------|----------|
| 1 | Five black-box proxies over the executor outcome (R_submit canary-primary; R_fill; R_surface; R_state via `idor::normalize`; P_invalid) | PASS | `SequenceOutcome{filled, submitted, submit_signals{canary_echo,redirect_3xx,success_2xx,created_surface}, new_surface, state_novel, invalid, revealed}` (execute.rs); oracle populates all in `default_executor::evaluate`; R_state dedupes via reused `crate::detect::idor::normalize` |
| 2 | Default weights DOWN-WEIGHT R_submit vs R_surface AND R_state | PASS | `Weights::default` = `w_submit 10 < w_surface 20` **and** `< w_state 15`; unit test `default_weights_downweight_submission_vs_surface_and_state` |
| 3 | R_submit calibration is a GATE (≥2 fixture apps, quantitative bar + fallback, FP/FN documented, inferred) | PASS | `tests/evo_calibration.rs`: 2 in-process apps, 6 forms, manual ground truth; precision 0.750 < bar 0.80 → fallback branch; canary-primary precision 1.000 |
| 4 | Dependency tracking (reveal-map → dependency-ordered mutation) + gene elimination, unit-verified | PASS | `ObservedRevealMap` (deps.rs) accumulates trigger→revealed; populated in `evaluate`; `eliminate_navigating_genes` + `EliminationResult`/`NavObservation` (mod.rs); 5 unit tests |
| 5 | Standing invariants (send-monopoly spec + seeded determinism) hold | PASS | source-scan control passes normally & FIRES under `--features test-bypass`; `fixed_seed_yields_byte_identical_run_log` passes; musl ldd-clean; zero new deps |

## What shipped, by file

- **`src/detect/idor.rs`** — `normalize` made `pub(crate)` (doc-commented reuse) for R_state dedup. No second normalizer. `similarity` left private (evo did not need it).
- **`src/evo/execute.rs`** — `SequenceOutcome` enriched to the five-proxy vector (`filled`, `submitted`, `submit_signals`, `new_surface`, `state_novel`, `invalid`, populated `revealed`); new `SubmitSignals{canary_echo,redirect_3xx,success_2xx,created_surface}` + `SubmitSignals::any()` (R_submit inferred). `EchoExecutor` re-mapped to the new fields (stub proxies: revealed→new_surface, submit→success_2xx+state_novel); its test migrated (`echo_counts_filled_...`).
- **`src/evo/fitness.rs`** — `Weights.w_state` added; `WeightedFitness::score` re-mapped to `f = w_submit·[R_submit?1] + w_fill·filled + w_surface·new_surface + w_state·[state_novel?1] + p_invalid·invalid`, R_submit = `submit_signals.any()`. Defaults down-weight w_submit below surface AND state (documented). Tests: linear sum, dual down-weighting, canary-only-fires + zero-signal.
- **`src/evo/default_executor.rs`** — `RetainedResponse.body` added; executor gains run-scoped `seen_surface`/`seen_bodies` sets + `reveal_map`. `evaluate` populates the oracle: canary-echo (full-token match of minted `esm{n}` markers, never substring), redirect_3xx (status ∈ 3xx or `location` header), success_2xx (2xx ∧ no validation-error marker), R_surface (novel forms/links via reused `extract_forms`/`extract_links`), R_state (`idor::normalize` novelty), created_surface. Gate-`Err` still returns `SequenceOutcome::default()` (NEUTRAL preserved). Helpers `canary_tokens`/`is_canary_marker`/`canary_echo`/`has_validation_error` + `VALIDATION_ERROR_MARKERS`. `reveal_map()` accessor. Unit tests for canary full-token vs substring & validation markers.
- **`src/evo/deps.rs`** — concrete `ObservedRevealMap` (accumulate/dedup, order-preserving) impl `RevealMap`. 2 unit tests (accumulation+dedup; drives `dependency_ordered`).
- **`src/evo/mod.rs`** — exports `SubmitSignals`, `ObservedRevealMap`; gene-elimination operator `eliminate_navigating_genes(pool, sequences, observations) -> EliminationResult{pruned_pool, pruned_sequences, discovered_urls}` + `NavObservation`. Deterministic (order-preserving, dedup URLs). 3 unit tests.
- **`tests/evo_egress.rs`** — Test 1 migrated to new fields; +4 oracle integration tests (canary reflect, 302 PRG, nonce-only-body non-novelty, new-form surface+reveal).
- **`tests/evo_calibration.rs`** (new) — the calibration GATE.

## Calibration result (the highest-risk deliverable)

Command: `cargo test --test evo_calibration -- --nocapture`
Real output line:
```
CALIBRATION: TP=3 FP=1 TN=2 FN=0 | precision=0.750 recall=1.000 canary_precision=1.000 | bar=0.8 branch=fallback fallback_engaged=true
```

- **Corpus:** 2 in-process fixture apps, 6 forms with manually-asserted ground truth (3 take, 3 don't).
- **Chosen bar:** **0.80** (documented: a defensible "mostly-right" bar for an *inferred*, noisiest proxy).
- **Measured combined-R_submit precision:** **0.750** (3 TP / 4 inferred-positives).
- **Branch fired:** **FALLBACK** (0.750 < 0.80). Fallback engaged = true → default weights down-weight
  R_submit below R_surface AND R_state, so surface+state carry the search. This is a PASS of the gate
  (its job is to force an honest measured decision, not to guarantee a number).
- **Supporting evidence — canary-PRIMARY-only precision = 1.000** (both canary hits are true positives),
  which is precisely why canary-echo is the primary signal and the combined proxy is down-weighted.
- **FP mode:** `/api/ok` — a bare 2xx with no reflection and no new surface trips the noisy
  `success_2xx` signal (the documented cost of that signal).
- **FN mode:** none in this corpus (recall = 1.000).
- Deterministic: all responses canned.

## Verification commands + REAL results

| Check | Command | Result |
|-------|---------|--------|
| Build (default) | `cargo build` | clean |
| Build (jstier4) | `cargo build --features jstier4_qjs` | clean |
| Clippy | `cargo clippy --lib --tests` | zero NEW warnings in touched code (pre-existing only — see below) |
| Full tests | `cargo test` | **189 passed; 0 failed** (176 baseline + 13 new) |
| Calibration | `cargo test --test evo_calibration -- --nocapture` | precision=0.750, bar=0.80, branch=fallback |
| Send-monopoly (normal) | `cargo test --test sec_regression evo_send_monopoly` | ok (1 passed) |
| Send-monopoly (bypass) | `cargo test --features test-bypass --test sec_regression evo_send_monopoly` | FAILED (fires — control caught the bypass) |
| Determinism | lib test `fixed_seed_yields_byte_identical_run_log` | ok (byte-identical RunLog serialization) |
| Static musl | `cargo zigbuild --release --target x86_64-unknown-linux-musl` | Finished; `ldd target/x86_64-unknown-linux-musl/release/evocrawl` → **not a dynamic executable** |
| Dep delta | `cargo tree -e no-dev \| grep -iE 'openssl\|native-tls\|-sys\|fantoccini\|chromium'` | only pre-existing pure-Rust `openssl-probe v0.2.1` |
| Manifest | `git status --short Cargo.toml Cargo.lock` | unchanged (empty) |

New tests (13): fitness `canary_echo_alone_fires_r_submit`; deps `observed_map_accumulates_and_dedupes_edges`, `observed_map_drives_dependency_ordered_mutation`; mod `eliminate_prunes_navigating_gene_records_url_and_drops_sequences`, `eliminate_is_noop_without_navigation`, `eliminate_dedupes_discovered_urls_deterministically`; default_executor `canary_echo_matches_full_token_not_substring`, `validation_error_markers_suppress_success`; evo_egress `reflected_canary_infers_submission`, `redirect_after_post_infers_submission`, `nonce_only_body_is_not_novel_after_first`, `new_form_in_response_is_new_surface_and_reveals`; evo_calibration `r_submit_calibration_gate`. (Plus in-place migrations of `echo_counts_filled_...`, `linear_sum_matches_weights`, `default_weights_downweight_submission_vs_surface_and_state`, evo_egress Test 1.)

## Standing-invariants table

| Invariant | Status | Note |
|-----------|--------|------|
| Single static musl, ldd-clean | HOLDS | `not a dynamic executable` |
| rustls-only; zero new default C/OpenSSL/native-tls/`*-sys`/browser deps | HOLDS | only pre-existing pure-Rust `openssl-probe` |
| Cargo.toml / Cargo.lock unchanged | HOLDS | git status empty for both |
| evo send-monopoly control (source scan) | HOLDS | passes normally; FIRES under `--features test-bypass` |
| Seeded determinism (byte-identical decision log) | HOLDS | `fixed_seed_yields_byte_identical_run_log` passes |
| Two-pass seam (evo emits nothing into detect) | HOLDS | evo only *consumes* `detect::idor::normalize` + `crate::extract`; no evo→detect emission added (that is P17) |
| Gate-denied = NEUTRAL (RT:BLOCKER-3) | HOLDS | `evaluate` returns `SequenceOutcome::default()` on any gate `Err`; egress negative-control tests green |
| Black-box only (no DB/binlog/coverage) | HOLDS | oracle reads only status/headers/final_url/body; all labels *inferred* |

### Clippy pre-existing warnings (untouched files, NOT introduced this phase)
`src/cli.rs:28` (large enum variant), `src/config.rs:457` (field_reassign_with_default),
`src/detect/sarif.rs:108` (manual contains), `tests/smoke.rs:52`, `tests/sec_regression.rs:128`,
`tests/idor_integration.rs:122/278/310`, `tests/detect_integration.rs:319/348/387`. The one new
warning that appeared in touched code (`tests/evo_calibration.rs:19`, doc-list indentation) was fixed.

## Notes / SMTC caveat
The SMTC send-monopoly **YAML spec** could not be re-run this session (SMTC LSP down, per the phase
constraint). Its cargo-based equivalent — the `evo_send_monopoly_no_direct_reqwest_in_evo` source
scan — is the authoritative gate here and both passes and fires correctly.

## Follow-ups for P17
- Wire the executor's `ObservedRevealMap` into the live generation loop (PM↔ESM) so observed reveals
  drive mutation across generations (currently accumulated + unit-verified, not looped).
- Feed `EliminationResult::discovered_urls` into the real crawl frontier (the `Vec` sink is the P17 seam).
- Emit the enriched `AttackSurface`/reveal signals into `detect` (two-pass seam opens in P17).
- Consider a mini nodt ablation as P17's value gate (per roadmap).
