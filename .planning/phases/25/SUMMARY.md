---
author: Phase25Gates
phase: 25
phase_type: implementation
security_relevant: true
---

# Phase 25 — SUMMARY (Safety spec & determinism suite)

Consolidation + hardening of the P21–P24 v4 egress/stochastic paths. No product code changed; six
tests added (one signature file + two gap-fillers). All gates proven fireable; none weakened.

## Files changed
- **NEW `tests/safety_throughput.rs`** — the phase's signature SEC-05 artifact: the send-monopoly gate
  chain under HIGH THROUGHPUT (4 tests, `CONCURRENCY=200`):
  - `high_throughput_multipart_upload_budget_gate_is_race_free` — 200 concurrent
    `Harness::submit_form_multipart` at `budget_max=50` ⇒ exactly 50 Ok, 150 `BudgetExhausted`, and
    the fixture records EXACTLY 50 hits (never 51) — the atomic budget gate (`try_spend`/`fetch_update`)
    is race-free and every send is funnelled through it.
  - `high_throughput_multipart_denials_are_neutral_and_budget_untouched` — method/scope/destructive-URL
    denials under load stay neutral: 0 wire hits, budget fully intact.
  - `high_throughput_bola_enumeration_reserved_budget_holds_and_is_get_only` — 200 concurrent
    `replay_as_metered` on `EnumBudget=20` ⇒ exactly 20 GETs reach the wire, shared detect budget
    UNTOUCHED (RT:MAJOR-1 non-starvation holds under concurrency).
  - `high_throughput_bola_out_of_scope_reads_are_neutral` — scope-denied enum reads: 0 hits, reserved
    partition intact.
- **`tests/bola_integration.rs`** — added `bola_enumeration_order_is_byte_identical_across_two_runs`
  (BUILD-08 BOLA enumeration order): records the ordered enumerated `req.path` sequence for a full
  cross-object pass, runs twice, asserts byte-identity (`req.path` strips host/port, so the ephemeral
  fixture port cannot perturb it). Enumeration is a pure sorted RNG-free window issued sequentially.
- **`src/evo/sidecar_executor.rs`** (tests mod) — added
  `absorb_taint_decision_stream_is_byte_identical_across_two_runs` (BUILD-08 taint `absorb`): two
  same-seed executors fold an identical canned `SidecarResponse` sequence (Tentative flow-alone + Firm
  flow+execution + an unminted-source drop + a duplicate collapse); the rendered tiered `TaintFinding`
  decision log is byte-identical across both runs. Network-free (canned responses, no browser).

## Decisions
- **No new SMTC spec source** (SEC-05 / RT:MINOR-2 as designed): `submit_form_multipart` is inside
  `harness.rs` (module-scoped spec auto-covers it) and BOLA reuses the already-covered
  `replay_as_metered`/`inject_as`. `.smtc/analyzers/send-monopoly.yaml` left unchanged — the audit
  found no scope gap.
- **Concurrency asserts COUNTS, not order** (exactly-N Ok / exactly-N wire hits) — scheduling-independent,
  so the high-throughput tests are deterministic and non-flaky while still stressing the one raceable
  gate (the atomic budget decrement).
- **No gate weakened.** Every denial path is proven to leave 0 wire hits and the relevant budget intact.

## Verification evidence
- `cargo test` → **269 passed; 0 failed** (263 baseline + 6 new).
- `cargo test --features persist` → **275 passed; 0 failed** (269 persist baseline + 6 new).
- Send-monopoly text-scan on real code: `review03_send_monopoly_no_direct_reqwest_in_detect ... ok`,
  `evo_send_monopoly_no_direct_reqwest_in_evo ... ok`.
- Negative control (`cargo test --features test-bypass --test sec_regression`):
  `evo_send_monopoly_no_direct_reqwest_in_evo ... FAILED` — panic names
  `src/evo/execute.rs:235: _evo_bypass_direct_send ... reqwest::Client::new() ... .send().await` →
  the monopoly check FIRES on a deliberate bypass. (`test result: FAILED. 6 passed; 1 failed`.)
- SMTC: `smtc spec run --spec-file <abs>/.smtc/analyzers/send-monopoly.yaml` → `spec send-monopoly: 0
  finding(s)` BUT `find_sinks matched: 0` — with the LSP semantic layer COLD this is **vacuous, not a
  positive proof**; the text-scan tests + fireable negative control are the authoritative gate.
- `cargo clippy --all-targets` and `--features persist`: **18 warnings == 18 baseline** (git
  stash-compare, incl. untracked) → **ZERO new findings**; the one lint my draft introduced
  (`bola_integration.rs` let-binding return) was fixed.
- `cargo tree -p evocrawl -e no-dev` banned-class grep (openssl-sys/native-tls/hyper-tls/aws-lc-sys/
  chromiumoxide/thirtyfour/fantoccini/headless_chrome/redb/`*-sys`) → **NONE (clean)**; allowlisted
  multipart crates present (`mime v0.3.17`, `mime_guess v2.0.5`, `base64 v0.22.1`).
- `scripts/isolation-gate.sh`: dep-graph leg (musl target, no-dev) → **PASS** (no browser/OpenSSL/
  native-tls/`*-sys`; allowed `openssl-probe`). The ldd leg reported "not a dynamic executable" but ran
  against the **STALE pre-integration binary** (mtime 01:41 < P21-24 commits 17:36); `x86_64-linux-musl-gcc`
  is MISSING so the current code cannot be rebuilt to musl here — **the ldd pass is NOT counted**.

## Records
```yaml
gate_result:
  record_author: engineer
  accountable_owner: engineer
  id: G25-verify
  kind: phase_verification
  gates_subject: phase-25
  evaluator: engineer
  verdict: pass
  status: accepted
  method:
    - "tests_default: 269 passed / 0 failed"
    - "tests_persist: 275 passed / 0 failed"
    - "new_tests: 6"
    - "send_monopoly: text-scan PASS on real code; negative control (--features test-bypass) FIRES"
    - "smtc_spec: 0 findings but find_sinks matched:0 (cold LSP → vacuous, not authoritative)"
    - "clippy: 18==18 both feature sets — zero new findings"
    - "banned_dep_class: cargo tree default graph clean; multipart crates allowlisted"
    - "isolation_gate: dep-graph leg PASS; ldd leg on stale binary NOT counted (musl-gcc missing)"
```
