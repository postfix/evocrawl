---
author: Phase25Gates
phase: 25
phase_type: implementation
---

# Phase 25 — PLAN

## Approach
Audit-first. Enumerate every determinism/safety obligation from ROADMAP Phase 25 + SEC-05/BUILD-08,
map each to a PRE-EXISTING test where coverage already exists (cite it), and add a test ONLY where a
genuine gap remains. Do not weaken any gate to make a test pass; prove each gate fireable.

## Audit result (coverage of the 4 stochastic paths + send-monopoly)
| Obligation | Pre-existing coverage | Gap → new artifact |
|---|---|---|
| Send-monopoly scan on final code | `review03_send_monopoly_no_direct_reqwest_in_detect`, `evo_send_monopoly_no_direct_reqwest_in_evo` (`tests/sec_regression.rs`) | — (re-run only) |
| Send-monopoly negative control | `--features test-bypass` fires `evo_send_monopoly_*` | — (re-run only) |
| High-throughput multipart + BOLA guard | none | **NEW** `tests/safety_throughput.rs` (4 tests) |
| BOLA enumeration order | `enum_window_is_pure_sorted_and_bounded` (unit, pure fn — `src/detect/idor.rs`) | **NEW** integration two-run order identity |
| `UploadGen` payloads + semantic repr | `upload_gen_is_deterministic_monotonic_and_benign` (`src/evo/default_executor.rs`), `multipart_semantic_repr_is_byte_identical_and_boundary_free` (`tests/upload_egress.rs`) | — (fully covered) |
| Taint marker minting | `taint_markers_are_seed_deterministic_distinct_and_high_entropy`, `request_carries_seed_derived_taint_markers` | — (two-run mint identity covered) |
| Taint `absorb` decision stream | `absorb_maps_taint_flows_to_tiered_xss_taint_findings` (behavior only) | **NEW** two-run absorb decision-stream identity |
| Resumed-RNG decision stream | `evo_resume_byte_identical_decision_log` (`tests/persist.rs`) | — (gold-standard) |
| Fixture reset — upload write egress | stateless/canned fixtures, `UploadGen`+repr (`tests/upload_egress.rs` header) | — (document) |
| Fixture reset — redb per-run db | `tmp_path(tag)` unique `(pid,counter)` + remove (`tests/persist.rs`) | — (document) |

## Files & symbols
- **NEW** `tests/safety_throughput.rs` — signature high-throughput SEC-05 guard:
  - `high_throughput_multipart_upload_budget_gate_is_race_free` — `CONCURRENCY=200` uploads through
    `Harness::submit_form_multipart`, `budget_max=50`; assert exactly 50 Ok / 150 `BudgetExhausted` /
    server hits == 50 (atomic budget gate, no over-send race), budget drained to 0.
  - `high_throughput_multipart_denials_are_neutral_and_budget_untouched` — method / scope /
    destructive-URL denials under load; each leaves budget intact + 0 wire hits.
  - `high_throughput_bola_enumeration_reserved_budget_holds_and_is_get_only` — 200 concurrent
    `replay_as_metered` on an `EnumBudget=20` partition; exactly 20 GETs reach the wire, shared detect
    budget UNTOUCHED (RT:MAJOR-1 non-starvation under load).
  - `high_throughput_bola_out_of_scope_reads_are_neutral` — scope-denied enum reads leave the reserved
    partition intact + 0 wire hits.
- `tests/bola_integration.rs` — add `bola_enumeration_order_is_byte_identical_across_two_runs`: record
  the ordered enumerated `req.path` sequence for a full pass, run twice, assert byte-identical.
- `src/evo/sidecar_executor.rs` (tests mod) — add
  `absorb_taint_decision_stream_is_byte_identical_across_two_runs`: two same-seed executors fold the
  same canned `SidecarResponse` sequence; assert the rendered tiered `TaintFinding` log is identical.

## Verification steps
1. `cargo test` (expect 269) + `cargo test --features persist` (expect 275).
2. `cargo test --features test-bypass --test sec_regression` → `evo_send_monopoly_*` FAILS (control).
3. `smtc spec run --spec-file <abs>/.smtc/analyzers/send-monopoly.yaml` — report honestly (cold LSP).
4. `cargo clippy --all-targets` (+ `--features persist`) — stash-compare warning count == baseline.
5. `cargo tree -p evocrawl -e no-dev` banned-class grep → clean; `scripts/isolation-gate.sh`.

## Non-goals
No product changes; no gate weakening; no `#[ignore]`; no formatter/unrelated cleanup; no commit.
