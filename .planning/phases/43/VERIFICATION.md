---
author: Phase43Runner
responsible: Phase43Runner
phase: 43
milestone: v7.0
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
verdict: passed
parent_artifacts:
  - .planning/phases/43/CONTEXT.md
  - .planning/phases/43/PLAN.md
---

# Phase 43 — VERIFICATION (Differential oracles: SQLi + NoSQLi)

Verdict: **passed**. All 6 success criteria met with evidence below (`cargo` authoritative).

## SC1 — SQLi error-fingerprint + boolean differential (PASS)
- **Error arm:** `sqli_error_fingerprint_fires_on_mysql` (green) — a `'` payload elicits a MySQL error;
  fires Firm `kind:"sqli"` / CWE-89, evidence `error:mysql … differential, not a substring of the
  payload`. Corpus is a per-engine `LazyLock<Vec<(engine,Regex)>>` (MySQL/Postgres/MSSQL/Oracle/SQLite,
  `src/detect/sqli.rs`). Precision unit-tested (`error_corpus_is_precise`): a genuine MySQL/Oracle error
  matches; a generic `500`+`NullReferenceException` does NOT ([RT:M3]/H2).
- **Not-substring-of-payload guard:** the error arm fires only when `re.find(trial)` matches, the regex
  is ABSENT from the benign baseline (differential), AND `!payload.contains(matched)`.
- **Boolean arm:** `sqli_boolean_differential_fires` (green) — composes
  `differential::three_way_differential` (stability baseline + `sim(TRUE,FALSE)<θ ∧
  sim(TRUE,baseline)≥θ`), seeded operands `AND r=r` / `AND r=r+1`, numeric + quoted contexts; evidence
  `boolean differential`. **Time-based excluded** — no `SLEEP`/timing payloads in `SYNTAX_BREAKERS` or
  the boolean variants.

## SC2 — NoSQLi operator-injection differential (PASS)
- **JSON body (proto):** `nosqli_json_body_operator_fires` (green under `inject,proto`) — via
  `Harness::inject_json`, an operator object `{filter:{q:{"$eq":…}}}` is built by a ≥2-key path;
  `$eq` preserve/break three-way differential fires Firm `kind:"nosqli"` / CWE-943, evidence names the
  JSON-body plane.
- **Query-string bracket key:** `nosqli_query_string_bracket_key_fires` (green) — a synthesized
  `QueryParam("q[$eq]")` candidate (original scalar stripped) whose percent-encode round-trip
  (`q[$eq]`→`q%5B%24eq%5D`) is validated by the `bracket_key_percent_encode_round_trips` fixture
  `qs`-parser unit test. Fires Firm.
- **Honest cap ([RT:M4]):** `family_coverage()` reports `Supported` (fired), `NotObserved` (probed w/
  `proto`), or `Degraded` (probed w/o `proto`: query-string covered, JSON plane `Unavailable`) — never a
  silent query-string coverage claim.

## SC3 — Firing negative controls (PASS)
- **C2 non-deterministic baseline:** `sqli_nondeterministic_baseline_does_not_fire` +
  `nosqli_nondeterministic_baseline_does_not_fire` (green) — an endpoint emitting 40 fresh
  non-normalizable tokens/response fails `is_stable` → NO finding for either family.
- **H2 baseline-already-has-error:** `sqli_error_baseline_already_has_error_does_not_fire` (green) — a
  static page always printing `You have an error in your SQL syntax` → the fingerprint is present in the
  benign baseline → error arm's differential suppresses it; no finding.
- **M5 operator-ignored:** `nosqli_non_parsing_server_does_not_fire` (green) — a server that reads only
  the scalar `q` (ignores the bracket key) → `sim(TRUE,baseline)` fails → no finding.

## SC4 — Existing loci/doors, send-monopoly (PASS)
- Both reuse `Harness::inject` (SQLi + NoSQLi query-string) and `Harness::inject_json` (NoSQLi JSON,
  proto). Zero new send methods.
- `review03_send_monopoly_no_direct_reqwest_in_detect` PASSES under `--features inject`; grep of
  `sqli.rs`/`nosqli.rs` shows `reqwest`/`.send(`/`.execute(` only in doc-comment prose (skipped by the
  scan). Fireable: the scan FAILS under `--features inject,test-bypass` (negative control fires).

## SC5 — Default binary byte-unchanged (INVARIANT, PASS)
- In-env `cargo tree -e no-dev` md5 `b10746852d4a4d78f6d0b3c129c0757c` / 692 lines — **identical
  before and after** this phase (captured pre-implementation). (Absolute hash is toolchain/env-dependent
  — P40/41 env=`473da4e3…`/694; the load-bearing invariant is in-env before==after.)
- `--features inject` adds **0 crates** (602 == 602 unique).
- **cfg-coverage gate** (`tests/inject_cfg_coverage.rs`, default): 2/2 PASS — default rlib has no
  inject-only symbols; negative control fires.
- `git diff --stat src/detect/candidate.rs` empty — `CandidateExtractor::{extract,is_id_like}`
  byte-frozen ([RT:B2]). NoSQLi bracket candidates are derived in `run()`, not by widening the extractor.

## SC6 — Net-free + deterministic tests (PASS)
- `tests/inject_differential.rs` (`#![cfg(feature="inject")]`): 7 tests (inject) / 8 (inject,proto), all
  net-free over the in-process `FixtureServer`. Seeded operands (`with_seed` determinism unit-tested).
  The `qs`-parser bracket-key round-trip fixture is unit-tested.

## Build / test / lint matrix
| Config | Result |
|--------|--------|
| `cargo build` (default) | OK |
| `cargo build --features inject` | OK |
| `cargo build --features inject,proto` | OK |
| `cargo test` (default) | **346 passed / 0 failed** (unchanged from HEAD `2d8a881`) |
| `cargo test --features inject` | **409 passed / 0 failed** (+13: 8 integration−1 proto-only + 6 unit; net +13 over P42's 396) |
| `cargo test --features inject,proto` | 347 passed / **1 failed = pre-existing** `honesty_string_discipline_across_all_formats` (fails identically under bare `--features proto` WITHOUT `inject` — the P40-documented bare-umbrella no-adapter case; NOT a v7 regression) |
| `cargo test --features inject,proto-graphql,proto-openapi,proto-ws` (realistic dual-feature) | **456 passed / 0 failed** — the JSON arm test green here |
| `cargo clippy --features inject,proto` | clean on P43 code (2 pre-existing warnings: `sarif.rs:171`, `protocol/mod.rs:52` — neither in `sqli.rs`/`nosqli.rs`) |

## Residual notes
- The `inject,proto` bare-umbrella failure is carried from P40 (no adapter compiled → all-`Unavailable`
  table). The realistic adapter build is green. No action for P43.
- Blind/time-based SQLi & cmdi remain deferred to v8 (OAST); NoSQLi JSON plane requires `proto` — both
  reported honestly, never fabricated.
