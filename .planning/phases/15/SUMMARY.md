---
author: Phase15Runner
responsible: architect
phase: 15
phase_type: implementation
status: complete
hard_bar: true
security_relevant: true
design_fork: false
parent_artifacts: .planning/phases/15/PLAN.md, .planning/phases/15/CONTEXT.md
---

# Phase 15 Summary — Default executor, guarded multi-field egress & harness extensions

## Verdict
**PASSED.** All 7 ordered plan steps implemented; all 7 ROADMAP success criteria met; the phase
gate holds (clean builds default + `jstier4_qjs`, zero new clippy warnings in touched code, full
suite green at **176 passed / 0 failed** vs the 160 baseline = **+16 new tests, zero regressions**,
static musl `ldd`-clean with zero new deps, seeded determinism byte-identical, send-monopoly
negative control proven fireable).

One honesty note, fully within CONTEXT's stated degradation: the SMTC LSP semantic layer is down
AND this smtc build's `taint_query` schema caps `sources`/`sinks` at 2 endpoints (an untagged
`TaintEndpoints` enum — 3+ entries fail to parse). The spec is therefore extended to evo via the
two **module-scope** sources `["detect","evo"]` (the `Detector`/`Executor` trait names are subsumed
by their module paths), keeping it parsing + passing. The **load-bearing, fireable** proof of the
evo send-monopoly is the source-scan regression test, which genuinely PASSES on a normal build and
FAILS under `--features test-bypass` (evidence below) — exactly the fallback CONTEXT designates.

## Per-criterion status (ROADMAP Phase-15 success criteria)
1. **DefaultExecutor genes from Form/Input + Tier-4 captures + value heuristics w/ unique per-input
   tags (EVO-04)** — PASS. `src/evo/default_executor.rs`: `DefaultExecutor::gene_pool` builds a
   `TypeText`/`Select` gene per named input + a trailing `Submit` gene per form, plus a `Submit`
   gene per `CapturedEndpoint`. `ValueGen` assigns unique monotonically-tagged values by precedence
   (existing `value` → placeholder/name/kind class → generic), classes email/url/number/generic.
   The qjs path is feature-gated at the boundary (`CapturedEndpoint::from_captured`); the core takes
   a feature-agnostic slice. Tests: `value_gen_classes_and_unique_tags`,
   `value_gen_existing_value_wins_and_does_not_consume_tag`, `value_gen_placeholder_hint_classifies`,
   `gene_pool_builds_field_and_submit_genes`, `qjs_captures_add_submit_genes_via_boundary` (feature).
2. **Harness extensions (multi-field submit + retained headers/final_url), unit-tested (RT:BLOCKER-1/2)**
   — PASS. `HarnessResult` gained additive `headers: Vec<(String,String)>` (retained subset
   location/set-cookie/content-type/content-length, lowercased) + `final_url: String`, captured at
   all 3 sites via the new `retain_headers` helper before body-read. New `Harness::submit_form_multi`
   fills all fields at once. Tests: `harness_retains_headers_and_final_url_on_redirect` (302 +
   Set-Cookie + Location), `submit_form_multi_allowed_fills_every_field`.
3. **Every evo request through the shared gate chain; POST default-deny; destructive always on
   (EVO-09)** — PASS. `submit_form_multi` uses the IDENTICAL gate order scope→method→destructive→
   budget→rate as `inject_as`; budget decrement stays at gate 4. Tests:
   `submit_form_multi_scope_refusal_budget_untouched`,
   `submit_form_multi_default_post_denied_budget_untouched`, and the executor-level
   `destructive_url_submit_sends_no_request_and_is_neutral`.
4. **Gate-denied submission = NEUTRAL, no request sent (EVO-09, RT:BLOCKER-3)** — PASS. On ANY `Err`
   from the gate chain `DefaultExecutor::evaluate` returns `SequenceOutcome::default()`. Method/scope/
   destructive denials occur before the budget decrement, so no request is sent AND budget is
   untouched. Tests: `default_deny_post_sends_no_request_and_is_neutral` and
   `destructive_url_submit_sends_no_request_and_is_neutral` (both assert server hit-count==0 AND
   outcome == default), plus the budget-untouched harness tests.
5. **Distinct `--evo-max-requests` sub-ceiling; both ceilings logged in run header (RT:MAJOR-12)** —
   PASS. `--evo-submit-forms` (default false) + `--evo-max-requests <N>` (default 0=unlimited) added
   to the `scan` command; `EvoEgressConfig::to_scan_config` maps submit_forms→allow_destructive and
   max_requests→budget_max (distinct from detect's `--injection-budget`). `evo::log_run_ceilings`
   emits BOTH; `main.rs` logs it in the scan run header. Tests: `ceilings_header_contains_both`,
   `egress_config_maps_to_scan_config`.
6. **Send-monopoly SMTC spec extended to evo:: THIS phase + passes + fails on a bypass
   (RT:BLOCKER-2/MAJOR-2)** — PASS (with the schema caveat above). `send-monopoly.yaml` sources now
   `["detect","evo"]` (module scopes); spec parses + reports 0 findings. Negative control
   `evo::execute::_evo_bypass_direct_send` (`#[cfg(feature="test-bypass")]`) mirrors detect's
   `_bypass_direct_send`. The fireable proof is `evo_send_monopoly_no_direct_reqwest_in_evo`: PASS
   normally, FAIL under `--features test-bypass` (output below).
7. **Standing invariants incl. seeded determinism** — PASS. Static musl `ldd`-clean; rustls-only;
   zero new deps; two-pass seam preserved (evo emits nothing into detect); determinism byte-identical
   (`fixed_seed_yields_byte_identical_run_log`, `different_seeds_diverge`).

## What shipped (by file)
- `src/evo/execute.rs` — `Executor` trait → async boxed-future (mirrors `detect::Detector`, no
  `async-trait`); `EchoExecutor::evaluate` wrapped in `Box::pin(async move …)`; 2 tests →
  `#[tokio::test]`; added `#[cfg(feature="test-bypass")] _evo_bypass_direct_send` negative control.
- `src/evo/mod.rs` — `Engine::evaluate`/`Engine::run` → `async`, awaiting each evaluate sequentially
  (determinism preserved); `run_once` + 3 determinism/shape tests → `#[tokio::test]`; registered
  `default_executor` module + re-exports.
- `src/evo/default_executor.rs` (NEW) — `EvoEgressConfig` (+`to_scan_config`), `CapturedEndpoint`
  (+feature-gated `from_captured`), `ValueGen` (EVO-04 heuristics), `DefaultExecutor`
  (`new`/`gene_pool`/`evaluate`/`last_response`), `RetainedResponse` stash, `log_run_ceilings`.
- `src/detect/harness.rs` — `HarnessResult` +`headers`/`final_url`; `retain_headers` helper; capture
  at inject_as/replay_as/observe; NEW `submit_form_multi` (shared gate chain, GET=query/POST=form).
- `src/surface.rs` — `Input` +`#[serde(default)] value/placeholder: Option<String>`; back-compat test.
- `src/extract.rs` — populate value/placeholder from scraped attrs; fixed test literal + new test.
- `src/report.rs` — updated 2 test `Input` literals.
- `src/cli.rs` — `--evo-submit-forms` + `--evo-max-requests` on the `scan` command.
- `src/main.rs` — build `EvoEgressConfig` + log both ceilings in the scan run header.
- `.smtc/analyzers/send-monopoly.yaml` — sources extended to `["detect","evo"]` (schema-capped),
  description updated.
- `tests/evo_egress.rs` (NEW) — 3 integration tests (allowed multi-field submit + 2 neutral
  negative controls) using the in-process fixture.
- `tests/detect_integration.rs` — 4 new harness tests (redirect header retention + 3 submit_form_multi).
- `tests/sec_regression.rs` — `evo_send_monopoly_no_direct_reqwest_in_evo` feature-aware source scan.
- `tests/common/mod.rs` — `FixtureRequest` +`body` (parsed from raw) for POST-body assertions;
  `#[allow(dead_code)]` on the optional `port()` helper.

## Key decisions
- **Async executor via boxed future, not `async-trait`** — verbatim `detect::Detector` convention
  (settled contract). Sequential awaits keep the sorted-generation barrier + determinism.
- **`submit_form_multi` is a NEW shared method, not the single-locus Candidate API** (settled
  share-vs-dup gate). All sends still originate in `harness.rs` → send-monopoly intact.
- **GET query built via `query_pairs_mut`** (not `RequestBuilder::query`, which is absent under this
  reqwest feature set) — mirrors `build_request`'s existing query handling. No new deps.
- **CLI flags are direct `scan` args (not figment)** — faithfully mirrors the detect budget
  (`--injection-budget`), which is also a direct flag, per "no second convention beside an existing
  one." (Plan mentioned figment; the existing detect-budget convention is direct flags.)
- **SMTC spec sources = `["detect","evo"]`** — forced by this smtc build's 2-endpoint `taint_query`
  schema cap; module scopes subsume the trait names. Fireable proof is the source-scan test.
- **`RetainedResponse` stash on the executor** — retains headers/final_url for the P16 oracle
  without computing fitness now (exercised by the integration test).

## Verification commands + REAL results
- `cargo build` → clean (`Finished dev`).
- `cargo build --features jstier4_qjs` → clean (`Finished dev` in 4.78s).
- `cargo clippy --lib --tests` → zero warnings in `src/evo/`, `src/detect/harness.rs`,
  `src/surface.rs`, `src/extract.rs`, `src/main.rs`, `tests/evo_egress.rs`, and the new
  `tests/detect_integration.rs` code (>line 603). Remaining warnings are pre-existing and in
  untouched code/lines: `src/cli.rs:28` (Command enum size lint, predates the 2-field addition),
  `src/config.rs:456-457`, `src/detect/sarif.rs:108`, `tests/smoke.rs:52`,
  `tests/idor_integration.rs:{122,278,310}`, `tests/detect_integration.rs:{319,348,387}`,
  `tests/sec_regression.rs:128` (all pre-P15).
- `cargo test` (default) → **176 passed; 0 failed** (baseline 160 → +16 new; zero regressions).
- `cargo test --features jstier4_qjs --lib qjs_captures_add_submit_genes` → 1 passed.
- Negative control: `cargo build --features test-bypass` → compiles clean; then
  `cargo test --features test-bypass --test sec_regression evo_send_monopoly` → **FAILED** with:
  `send-monopoly violated — evo:: code reaches reqwest directly:`
  `src/evo/execute.rs:165..167` (`_evo_bypass_direct_send` reqwest/`.send()` lines) — the check fires.
  On a normal build the same test passes (control is dead code, excluded).
- `smtc spec run --root . --spec-file .smtc/analyzers/send-monopoly.yaml` →
  `"ok": true`, `spec \`send-monopoly\`: 0 finding(s)`.
- Static musl: `cargo zigbuild --release --target x86_64-unknown-linux-musl` → `Finished release`.
  - `file target/x86_64-unknown-linux-musl/release/evocrawl` → `ELF 64-bit … statically linked, stripped`.
  - `ldd …/evocrawl` → **`not a dynamic executable`**.
  - `cargo tree -e no-dev | grep -iE 'openssl|native-tls|-sys|fantoccini|chromium'` → only
    `openssl-probe v0.2.1` (pure-Rust cert-path prober, links no OpenSSL — confirmed by the
    ldd-clean static binary; present at HEAD, NOT added this phase). `Cargo.toml`/`Cargo.lock`
    unchanged this phase → **zero new deps**.
- Determinism: `fixed_seed_yields_byte_identical_run_log` + `different_seeds_diverge` → both pass.

## New tests (16)
- lib `evo::default_executor`: `value_gen_classes_and_unique_tags`,
  `value_gen_existing_value_wins_and_does_not_consume_tag`, `value_gen_placeholder_hint_classifies`,
  `ceilings_header_contains_both`, `egress_config_maps_to_scan_config`,
  `gene_pool_builds_field_and_submit_genes`, (+feature) `qjs_captures_add_submit_genes_via_boundary`.
- lib `surface`: `input_deserializes_legacy_json_without_value_placeholder`.
- lib `extract`: `extracts_input_value_and_placeholder_attrs`.
- `tests/detect_integration.rs`: `harness_retains_headers_and_final_url_on_redirect`,
  `submit_form_multi_scope_refusal_budget_untouched`,
  `submit_form_multi_default_post_denied_budget_untouched`,
  `submit_form_multi_allowed_fills_every_field`.
- `tests/evo_egress.rs`: `allowed_multi_field_submit_sends_all_fields`,
  `default_deny_post_sends_no_request_and_is_neutral`,
  `destructive_url_submit_sends_no_request_and_is_neutral`.
- `tests/sec_regression.rs`: `evo_send_monopoly_no_direct_reqwest_in_evo`.
(The 6 P14 execute/mod tests were migrated to `#[tokio::test]`, not added.)

## Standing invariants
| Invariant | Status | Evidence |
|---|---|---|
| Single static musl (`ldd` clean) | HOLD | `not a dynamic executable`, statically linked/stripped |
| rustls-only; zero new C/OpenSSL/native-tls/`*-sys`/browser deps | HOLD | Cargo.toml/lock unchanged; only pre-existing pure-Rust `openssl-probe` |
| Seeded determinism (byte-identical RunLog) | HOLD | determinism regression green |
| Send-monopoly (all sends in harness.rs) | HOLD | evo egress routes only through `submit_form_multi`; source-scan + spec pass; bypass proven fireable |
| Two-pass seam (evo emits nothing into detect) | HOLD | evo not wired to a live command; flags only populate `EvoEgressConfig` |

## Follow-ups for P16
- Consume `DefaultExecutor::last_response()` (headers/final_url) to build real fitness proxies +
  the reveal-map / gene-elimination (explicitly deferred here).
- The `revealed` signal is currently `[]` for the default executor pending the P16 reveal oracle.
- SMTC caveat: if a future smtc build lifts the 2-endpoint `taint_query` cap, restore
  `["detect","Detector","evo","Executor"]` sources for defense-in-depth (the source-scan test
  remains the fireable enforcement regardless).
