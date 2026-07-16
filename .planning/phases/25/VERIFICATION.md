---
author: Phase25Gates
phase: 25
phase_type: implementation
security_relevant: true
---

# Phase 25 — VERIFICATION (criterion → proving test/evidence)

Legend: **[NEW]** = artifact added this phase · **[EXISTING]** = pre-existing coverage, cited not
duplicated. `cargo build/test/clippy` is the authoritative bar (SMTC LSP is COLD).

## ROADMAP Phase 25 success criteria

| # | Criterion | Proof | Status |
|---|-----------|-------|--------|
| 1 | Module-scoped send-monopoly re-run vs FINAL code covers new v4 egress (`submit_form_multipart` inside `harness.rs` auto-covered; BOLA reuses `replay_as_metered`/`inject_as`); text-scan passes on real code; negative control FIRES; `smtc spec run` reported honestly; guards hold under HIGH-THROUGHPUT multipart + BOLA (SEC-05, RT:MINOR-2) | **[EXISTING]** `review03_send_monopoly_no_direct_reqwest_in_detect` + `evo_send_monopoly_no_direct_reqwest_in_evo` pass on real code. **Negative control:** `--features test-bypass` ⇒ `evo_send_monopoly_*` FAILS naming `execute.rs:235 _evo_bypass_direct_send`. **SMTC:** `send-monopoly.yaml` → 0 findings but `find_sinks matched:0` (cold LSP → vacuous). **[NEW]** `tests/safety_throughput.rs` 4 tests: budget gate race-free at 200-way concurrency (exactly `budget_max` reach the wire), neutral denials (0 hits, budget intact), BOLA reserved-partition non-starvation under load, GET-only | **PASS** |
| 2 | Deterministic network-free suite covers ALL new stochastic paths — BOLA order, `UploadGen` + semantic repr (byte-identical, no boundary), taint mint + `absorb`, resumed-RNG — each asserting byte/decision-log identity across two runs at a fixed seed (BUILD-08) | BOLA order: **[NEW]** `bola_enumeration_order_is_byte_identical_across_two_runs` (+ **[EXISTING]** `enum_window_is_pure_sorted_and_bounded`). `UploadGen`+repr: **[EXISTING]** `upload_gen_is_deterministic_monotonic_and_benign` + `multipart_semantic_repr_is_byte_identical_and_boundary_free`. Taint: **[EXISTING]** `taint_markers_are_seed_deterministic_distinct_and_high_entropy` (mint two-run identity) + **[NEW]** `absorb_taint_decision_stream_is_byte_identical_across_two_runs`. Resumed-RNG: **[EXISTING]** `evo_resume_byte_identical_decision_log` | **PASS** |
| 3 | Fixture-state reset for the new write egress — upload/mutation tests reset per run or drive off canned responses (multipart determinism via `UploadGen`+repr, not a live stateful POST); redb tests scope db per run (BUILD-08, RT:MAJOR-6) | Upload: **[EXISTING]** `tests/upload_egress.rs` fixtures are stateless/canned (echo body + hit counter, no cross-request mutation); determinism exercised via `UploadGen`+semantic repr (`multipart_semantic_repr_is_byte_identical_and_boundary_free`), never a live stateful POST. redb: **[EXISTING]** `tests/persist.rs::tmp_path(tag)` mints a unique `(pid,monotonic-counter)` db path and removes any prior file — per-run scoped. **[NEW]** the high-throughput budget test also asserts the write-egress wire count is exactly bounded (no state accretion across the batch) | **PASS** |
| 4 | Standing invariants hold | See table below | **PASS** |

## REQUIREMENTS → proving test

| REQ | Proof |
|-----|-------|
| SEC-05 | `review03_send_monopoly_no_direct_reqwest_in_detect`, `evo_send_monopoly_no_direct_reqwest_in_evo` (real code) + `--features test-bypass` negative control FIRES + **[NEW]** `tests/safety_throughput.rs` (high-throughput multipart + BOLA guard); SMTC spec reported honestly (cold-LSP vacuous 0-findings) |
| BUILD-08 | **[NEW]** `bola_enumeration_order_is_byte_identical_across_two_runs`, `absorb_taint_decision_stream_is_byte_identical_across_two_runs`; **[EXISTING]** `upload_gen_is_deterministic_monotonic_and_benign`, `multipart_semantic_repr_is_byte_identical_and_boundary_free`, `taint_markers_are_seed_deterministic_distinct_and_high_entropy`, `evo_resume_byte_identical_decision_log`; fixture-reset discipline (stateless upload fixtures + `tmp_path` per-run redb) |

## Per-stochastic-path determinism map (BUILD-08)

| Stochastic path | Two-run identity test | New? |
|---|---|---|
| BOLA enumeration order | `bola_enumeration_order_is_byte_identical_across_two_runs` | **NEW** |
| `UploadGen` payloads | `upload_gen_is_deterministic_monotonic_and_benign` | existing |
| Semantic multipart repr (no boundary) | `multipart_semantic_repr_is_byte_identical_and_boundary_free` | existing |
| Taint marker minting | `taint_markers_are_seed_deterministic_distinct_and_high_entropy` | existing |
| Taint `absorb` decision stream | `absorb_taint_decision_stream_is_byte_identical_across_two_runs` | **NEW** |
| Resumed-RNG decision stream (`persist`) | `evo_resume_byte_identical_decision_log` | existing |

## Standing invariants

| Invariant | Check | Status |
|-----------|-------|--------|
| Single-static-musl default, banned-dep-CLASS | `cargo tree -p evocrawl -e no-dev` grep → NONE (clean); multipart crates `mime`/`mime_guess`/`base64` allowlisted. `isolation-gate.sh` dep-graph leg PASS. **ldd leg NOT counted** — stale pre-integration binary, `x86_64-linux-musl-gcc` missing | PASS (ldd honestly deferred) |
| Send-monopoly | text-scan tests pass on real code; negative control (`--features test-bypass`) FIRES; every send funnels through the gate chain even at 200-way concurrency (`safety_throughput.rs`) | PASS |
| Black-box only | upload counts a client-side action; BOLA reads only (GET-only asserted under load); no target instrumentation | PASS |
| Deterministic + network-free | all new tests use in-process `FixtureServer`/canned responses + fixed seeds; concurrency asserts scheduling-independent COUNTS | PASS |
| Two-pass seam preserved | no detect/evo behavior changed (tests-only + a unit test); default suite unchanged behavior, 269 green | PASS |
| Baseline not reduced | 263→269 default, 269→275 persist; no `#[ignore]` added | PASS |
| clippy bar | `cargo clippy --all-targets` (+`--features persist`) = 18 warnings == baseline; ZERO new findings | PASS |

## Totals
- `cargo test`: **269 passed / 0 failed** (263 baseline + 6 new).
- `cargo test --features persist`: **275 passed / 0 failed** (269 baseline + 6 new).

## Overall: PASS — all 4 SC + SEC-05/BUILD-08 proven; standing invariants hold (ldd leg honestly deferred to CI where `x86_64-linux-musl-gcc` is present).
