---
author: Phase43Runner
responsible: Phase43Runner
phase: 43
milestone: v7.0
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
parent_artifacts:
  - .planning/phases/43/CONTEXT.md
---

# Phase 43 — PLAN (Differential oracles: SQLi + NoSQLi)

## Grounded centerpiece symbols (read at HEAD `2d8a881`)

- `src/detect/inject/differential.rs`: `pub fn three_way_differential(a,b,true_resp,false_resp,θ)->bool`
  = `is_stable(a,b,θ) ∧ sim(true,false)<θ ∧ sim(true,a)≥θ`; `pub const DEFAULT_THRESHOLD=0.9`;
  `pub fn is_stable`; wraps `idor::{normalize,similarity}`.
- `src/detect/idor.rs`: `pub(crate) fn normalize(&str)->String`, `pub(crate) fn similarity(&str,&str)->f64`
  (strips UUID/epoch/csrf; Jaccard). (Used only via the differential helper.)
- `src/detect/harness.rs`: `Harness{config,identity}` (pub fields); `inject(&self,cand,payload)`;
  `#[cfg(proto)] inject_json(&self,identity,url,method,base,path,payload)` (string leaf; path≥2 keys
  creates intermediate object → operator object). `build_request` QueryParam arm percent-encodes keys.
- `src/detect/inject/{budget::FamilyBudgets, coverage::FamilyCoverage, synth::synthesize_protocol_candidates, param_name}`.
- `src/capability.rs`: `CapabilityStatus::{Supported,Degraded,Unavailable,NotObserved,Unassessed,...}`.
- Mirror structure: `src/detect/{cmdi,path_traversal}.rs` (PROBE_COUNTER, seeded rng, `spend()`, `emit()`,
  `Obs`, `family_coverage()`, tests). `src/main.rs:683-705` registration block. `tests/common/mod.rs`.

## Work items

### 1. `src/detect/sqli.rs` — `SqliDetector` (SQLI-01, CWE-89, `kind:"sqli"`, High)
- Fields: `seen: Mutex<HashSet>`, `rng: Mutex<ChaCha8Rng>` (seeded operands), `budgets: FamilyBudgets`,
  `obs: Mutex<Obs>`. `new()` / `with_seed()` / `Default`. `spend()` on the `"sqli"` partition.
- Error corpus: `static SQL_ERRORS: LazyLock<Vec<(&str, Regex)>>` — 5 engines, anchored/structured
  (MySQL `You have an error in your SQL syntax`/`check the manual that corresponds to your MySQL`/
  `com\.mysql\.jdbc`/`MySqlException`; Postgres `PSQLException`/`ERROR:\s+syntax error at or near`/
  `unterminated quoted string`; MSSQL `Unclosed quotation mark after the character string`/
  `Incorrect syntax near`/`System\.Data\.SqlClient\.SqlException`/`Microsoft OLE DB Provider for SQL`;
  Oracle `ORA-\d{5}`/`quoted string not properly terminated`; SQLite `SQLITE_ERROR`/`unrecognized token`/
  `sqlite3\.OperationalError`/`SQLite3::`).
- `candidates()` = `CandidateExtractor::extract` (+ `#[cfg(proto)]` synth) — mirror ssti.
- `run()`:
  1. dedup on `endpoint|param`; mark probed.
  2. **Error arm:** fetch benign baseline (inject the original locus value, or `"1"`); for each syntax
     breaker in `["'", "\"", ")", "`", "\\"]`: inject, and for each engine regex — fire Firm iff
     `re.is_match(trial) && !re.is_match(baseline) && !payload.contains(matched_substr)`; evidence
     `error:<engine>`. First match wins (early return).
  3. **Boolean arm:** get original value; baseline_a/baseline_b = inject original twice (stability). For
     numeric context `{v} AND {r}={r}` / `{v} AND {r}={r+1}` and quoted `{v}' AND '{r}'='{r}` /
     `{v}' AND '{r}'='{s}` (seeded `r`, `s=r+1`): fire Firm iff `three_way_differential(a,b,TRUE,FALSE,
     DEFAULT_THRESHOLD)`; evidence `boolean`. NO time-based payloads.
  4. bounded by `spend()`; neutral harness-error handling like path_traversal.
- `family_coverage()`: fired→`Supported`; probed→`NotObserved` (note: error+boolean probed, no SQL error
  / stable boolean differential); never→`NotObserved` (note: no loci).

### 2. `src/detect/nosqli.rs` — `NosqliDetector` (NOSQLI-01, CWE-943, `kind:"nosqli"`, High)
- Fields mirror sqli (seeded rng for the random-nonexistent token). `spend()` on `"nosqli"`.
- `candidates()` = `CandidateExtractor::extract` (+ `#[cfg(proto)]` synth). Query-string bracket
  candidates DERIVED in `run()`.
- `run()` dispatch on `candidate.locus`:
  - **QueryParam(name):** derive `op_url` = candidate url with `name` stripped. baseline_a/b = inject
    benign value into `QueryParam(name)` on original url (twice). TRUE = inject the same benign value
    into `QueryParam("{name}[$eq]")` on `op_url`. FALSE = inject a random-nonexistent value into the same
    bracket key. Fire Firm iff `three_way_differential(a,b,TRUE,FALSE,θ)`; evidence
    `operator:$eq (query-string bracket key; $ne/$gt exploitable)`.
  - **`#[cfg(proto)]` JsonBody{base,path}:** baseline_a/b = `inject_json(identity,url,POST,base,path,
    benign)` twice. TRUE = `inject_json(...,path=[..path,"$eq"],benign)`. FALSE = `inject_json(...,path=
    [..path,"$eq"],rand)`. Fire Firm iff three-way; evidence `operator:$eq (JSON body)`.
  - other loci: no-op.
- `family_coverage()`: fired→`Supported`; probed w/ proto→`NotObserved`; probed w/o proto (JSON plane
  Unavailable, only query-string arm ran)→`Degraded` (note: query-string bracket-key covered; JSON-body
  operator plane requires `proto`); never→`NotObserved`. [RT:M4] honest cap.

### 3. Wiring (inject-gated, zero un-gated lines)
- `src/detect/mod.rs`: `#[cfg(feature="inject")] pub mod {nosqli,sqli};` (+ doc line).
- `src/main.rs`: register `SqliDetector::new()` + `NosqliDetector::new()`; widen the reserved-exclusion
  `matches!` to add `"sqli" | "nosqli"`. Order stays `budget::INJECT_FAMILIES`. `reserved.rs` untouched.

### 4. Tests
- Unit tests in each module (mirror ssti/cmdi): seeded determinism, error-regex precision (a generic 500
  does NOT match; a real MySQL error does), fresh-detector `NotObserved`, the `qs`-parser round-trip
  (`q[$eq]` → `q%5B%24eq%5D` → decode → `{q:{$eq:val}}`).
- `tests/inject_differential.rs` (`#![cfg(feature="inject")]`, net-free over `FixtureServer`): SQLi error
  fire (MySQL) + boolean fire; SQLi H2 (baseline already has error string) no-fire; C2 non-deterministic
  endpoint no-fire (both families); NoSQLi bracket-key query-string fire + non-parsing server no-fire;
  and a `#[cfg(feature="proto")]` NoSQLi JSON-arm fire test.

### 5. Verify → build/test/clippy/scan matrix, then VERIFICATION.md, then commit
- `cargo build` (default) / `--features inject` / `--features inject,proto`.
- `cargo test` (default) / `--features inject` / `--features inject,proto`.
- `cargo clippy` on changed code.
- send-monopoly source-scan (`review03` equivalent grep over `src/detect/**` for new send tokens).
- byte-unchanged: in-env `cargo tree -e no-dev` before==after; `--features inject` crate count unchanged;
  cfg-coverage gate; `git diff --stat src/detect/candidate.rs` empty.

## Risk / sequencing
- Single runner, sequential: sqli → nosqli → wiring → tests → verify. No parallel slices needed (two
  small additive modules sharing the P40 helper).
- Watch: `inject_json` string-leaf semantics (operator via path≥2); the `$eq` preserve/break contract
  fitting P40; the bracket-key double-param conflict (strip original). All resolved in CONTEXT decisions.
