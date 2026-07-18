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
  - .planning/ROADMAP.md
  - .planning/REQUIREMENTS.md
  - .planning/research/v7/ORACLES.md
  - .planning/research/v7/PITFALLS.md
  - .planning/phases/40/SUMMARY.md
  - .planning/phases/41/SUMMARY.md
  - .planning/phases/42/SUMMARY.md
---

# Phase 43 — CONTEXT (Differential oracles: SQLi + NoSQLi)

## {P}{Q} contract

**{P} (preconditions, verified on disk at HEAD `2d8a881`):**
- P40 shipped the shared substrate: `differential::{is_stable, three_way_differential, DEFAULT_THRESHOLD}`
  (wraps `idor::{normalize, similarity}` verbatim; θ=0.9), `FamilyBudgets` (reserved per-family
  `EnumBudget`, `DEFAULT_PER_FAMILY_PROBES=64`), `synth::synthesize_protocol_candidates`
  (`all(inject,proto)`), `coverage::FamilyCoverage` + the `Detector::family_coverage()` hook,
  `CapabilityStatus` (7-status lattice, relocated to `crate::capability`), `inject::param_name`.
- P41/P42 proved the additive-`Detector` pattern (ssti/cmdi/open_redirect/path_traversal): a real
  `inject`-gated `Detector` with real `candidates()` (reuse `CandidateExtractor::extract` + proto
  synth), a materialization/differential `run()`, and a fired-or-honest `family_coverage()`; register
  by REPLACING the reserved slot in `main.rs`. `tests/common::{register, register_raw}` fixture server.
- Reserved `sqli`/`nosqli` `ReservedInjectDetector` slots exist (order = `budget::INJECT_FAMILIES`).
- Send doors: `Harness::inject(candidate,payload)` (any locus), `Harness::inject_json(identity,url,
  method,base,path,payload)` (`proto`, method-gated, injects payload as a JSON **string** leaf at
  `path`; a path ≥2 keys long CREATES the intermediate object — so `path=[field,"$eq"]` yields
  `{field:{$eq:payload}}`, a genuine operator object). Harness `QueryParam` build percent-encodes the
  key: `q[$ne]` → `q%5B%24ne%5D` (verified).

**{Q} (postconditions this phase must establish):**
- `SqliDetector` (`kind:"sqli"`, CWE-89, Severity::High) fires on a differential DBMS error-fingerprint
  OR a P40 boolean differential; time-based excluded. Registered in `main.rs`.
- `NosqliDetector` (`kind:"nosqli"`, CWE-943, Severity::High) fires on an operator-injection
  differential (JSON door under `proto`; query-string bracket-key otherwise), honest cap where a plane
  is unreachable. Registered in `main.rs`.
- Default single-static-musl binary byte-unchanged (invariant: in-env `cargo tree` before==after + 0
  new crates + cfg-coverage gate green). Zero new crates, zero new send tokens outside `harness.rs`,
  `CandidateExtractor::{extract,is_id_like}` byte-frozen.
- Four artifacts on disk; phase committed. Shipped detectors unchanged.

## Constraints (locked)

- **Zero new crates.** Reuse `regex` / `serde_json` / `url`. Error corpora are inline `const`/`LazyLock`.
- **All new code `#[cfg(feature="inject")]`-gated.** NoSQLi JSON arm additionally `cfg(feature="proto")`.
  No un-gated line in an always-compiled file.
- **Send monopoly.** Every probe rides `inject` / `inject_json`; zero new `reqwest`/`.send(`/`.execute(`
  tokens outside `harness.rs`. `review03` source-scan MUST stay green.
- **No shared-extractor edits [RT:B2].** `candidates()` = `CandidateExtractor::extract` (+ proto synth),
  like ssti/cmdi. NoSQLi query-string bracket candidates are DERIVED inside `run()`, not by widening the
  extractor.
- **FP discipline (C2/H2, the whole point).** Boolean/operator arms compose the P40 stability-baselined
  three-way test (`is_stable` first, then `sim(TRUE,FALSE)<θ ∧ sim(TRUE,baseline)≥θ`); the error arm is
  differential (absent from same-locus benign baseline) AND not-a-substring-of-payload.
- **Black-box, read-safe.** No time-based/blind (→v8). No stacked/mutating payloads (method/destructive
  gates enforce). Boolean/operator probes are read-shaped.
- `cargo build`/`test`/`clippy` authoritative.

## The 6 success criteria as verifiable checks

| SC | Verifiable check |
|----|------------------|
| **SC1** | `SqliDetector` fires Firm (`kind:"sqli"`, CWE-89) on (a) a per-engine DBMS error regex (MySQL/Postgres/MSSQL/Oracle/SQLite) present in the trial, ABSENT from the same-locus benign baseline, and NOT a substring of the injected payload; OR (b) a boolean differential via `three_way_differential`. Time-based excluded (no SLEEP payloads). Fixture tests: error fire (per engine), boolean fire. |
| **SC2** | `NosqliDetector` fires Firm (`kind:"nosqli"`, CWE-943) on an operator-injection three-way differential: JSON body via `inject_json` (`{field:{$eq:…}}` preserve/break) under `proto`; query strings via a synthesized bracketed-key candidate (`QueryParam("param[$eq]")`) whose percent-encode round-trip is validated by a fixture `qs`-parser. Where JSON door (no `proto`) or bracket round-trip can't be established → honest cap `Unavailable`/`Degraded`, never a silent query-string coverage claim. Fixture tests: JSON arm fire (proto), bracket-key arm fire, honest-cap coverage. |
| **SC3** | Firing negative controls: (a) a non-deterministic endpoint (CSRF/nonce/timestamp noise) yields NO finding for either family (C2 — `is_stable` false); (b) an endpoint whose benign baseline ALREADY contains a DBMS-error-shaped string does NOT fire the SQLi error oracle (H2 — differential). Fixture tests for both. |
| **SC4** | Both reuse existing loci/doors (`inject`/`inject_json`); `review03` send-monopoly source-scan green (default + inject + inject,proto), zero new send tokens outside `harness.rs`. |
| **SC5** | Default binary byte-unchanged: in-env `cargo tree -e no-dev` before==after, `--features inject` adds 0 crates, cfg-coverage gate green (default rlib has no inject-only symbols). `candidate.rs` `git diff --stat` empty. |
| **SC6** | Family tests net-free (in-process `FixtureServer`) + deterministic (fixed fixtures + seeded operands + a `qs`-parser fixture for the bracket-key round-trip). `cargo test` default + `--features inject` + `--features inject,proto` all green. |

## Design decisions grounded here (no genuine fork)

- **NoSQLi confirmation operator = `$eq` preserve/break** (not `$ne` broaden). Reason: the P40
  `three_way_differential` contract requires `sim(TRUE,baseline)≥θ` (TRUE looks like the honest page).
  `$ne`/`$gt` BROADEN the result set → TRUE ≠ baseline, breaking the helper's contract. `$eq` with the
  original value REPRODUCES equality → TRUE≈baseline; `$eq` with a random-nonexistent value → FALSE
  diverges. Firing iff the operator is interpreted (server parses+applies the injected operator) — that
  IS operator injection (CWE-943). `$ne`/`$gt` remain the EXPLOITATION operators, named in evidence.
- **NoSQLi JSON arm uses the method-gated `inject_json`** (as REQUIREMENTS names it). A JSON-body POST is
  destructive-gated; the arm is exercised only when the method is policy-allowed (`allow_destructive`),
  else honestly capped — read-safety preserved by the shipped gate.
- **NoSQLi bracket-key candidates strip the original scalar param** from the operator-candidate URL so
  there is exactly one query representation (`param[$eq]=…`, no conflicting `param=…`); the scalar
  baseline uses the original `QueryParam("param")`. Derived in `run()`, extractor untouched.
- **SQLi error corpus** is a per-engine `LazyLock<Vec<(engine,Regex)>>` inline const table (sqlmap
  `errors.xml` / HackTricks canonical strings), anchored/structured to avoid generic-500 FP (H2).
