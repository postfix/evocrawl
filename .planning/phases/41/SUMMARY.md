---
author: Phase41Runner
responsible: Phase41Runner
phase: 41
milestone: v7.0
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
status: complete
verdict: passed
parent_artifacts:
  - .planning/phases/41/CONTEXT.md
  - .planning/phases/41/PLAN.md
---

# Phase 41 — SUMMARY (Reflection oracles: SSTI + reflected cmdi)

## What shipped

The FIRST two v7.0 family oracles — both reflection/materialization detectors — proving the
additive-`Detector` + canary pattern on the strongest reflection families. Both are wholly
`#[cfg(feature="inject")]`-gated; default single-static-musl binary provably (locally) byte-unchanged.

### New inject-gated modules
- `src/detect/ssti.rs` — `SstiDetector` (SSTI-01, CWE-1336, `kind:"ssti"`). Per probe: seeded
  `rand_chacha` operands `a,b`, an engine-arithmetic polyglot from a 5-entry const table
  (`{{a*b}}`/`${a*b}`/`<%= a*b %>`/`{a*b}`/`#set`), wrapped in unique per-probe markers
  `prefix{expr}suffix`. Confirms **Firm** only on `prefix{product}suffix` (evaluation), never the
  echoed literal; echoed literal → no finding; markers-adjacent-no-product → **logicless** engine →
  `family_coverage()` `Unavailable`. `{{}}`-family hits are fingerprinted via `{{7*'7'}}`
  (`7777777`=jinja2/nunjucks, `49`=twig). `family_coverage()`: `Supported` (fired) / `Unavailable`
  (logicless) / `NotObserved`.
- `src/detect/cmdi.rs` — `CmdiDetector` (CMDI-01, CWE-78, `kind:"cmdi"`). Per separator (`;`/`|`/`&&`/
  `||`/`\n`): arithmetic canary `echo m{r1}$((a*b))m{r2}` (seeded operands) confirmed **Firm** only on
  `m{r1}{product}m{r2}` (execution); plus a structured `id` shape (`uid=\d+\([^)]*\) gid=\d+\(`) with a
  `!payload.contains("uid=")` execution guard. Echoed payload → no finding. `family_coverage()` `[RT:m1]`:
  top-line **`Degraded`** whenever probed (reflected covered; blind `Unassessed`→v8), NEVER bare
  `Supported`; `NotObserved` only when no candidate probed. `Severity::Critical`.

### Edits to existing files (all inject-gated, zero un-gated lines)
- `src/detect/mod.rs` — `#[cfg(feature="inject")] pub mod {cmdi,ssti};`.
- `src/detect/inject/mod.rs` — shared `pub(crate) fn param_name(&Candidate)->String` (mirrors the
  private `XssDetector::param_name`) so both families label findings identically; DRY.
- `src/main.rs` — inside the existing `#[cfg(feature="inject")]` block, REPLACED the reserved
  `ssti`/`cmdi` slots: register `SstiDetector::new()` + `CmdiDetector::new()`, then
  `reserved_detectors()` filtered to exclude `ssti`/`cmdi`. Order stays `budget::INJECT_FAMILIES`.
  `reserved.rs` untouched (its order test still passes).

### Tests
- `tests/inject_reflection.rs` (inject, net-free) — 7 integration tests over the in-process
  `common::FixtureServer`: SSTI fire / jinja fingerprint / echo negative control / logicless→Unavailable;
  cmdi fire (arithmetic) / structured-id fire / echo negative control + Degraded status. Fixtures
  URL-decode via `url::form_urlencoded::parse` (harness `append_pair` percent-encodes).
- 6 unit tests (3 per detector): seeded-operand determinism, distinct-seed divergence, uid-regex
  precision, fresh-detector `NotObserved`.

## Decisions locked (typed records)

```yaml
decision:
  record_author: engineer
  accountable_owner: engineer
  id: D41-1
  subject_ref: src/detect/ssti.rs
  statement: SSTI/cmdi confirm via unique per-probe WRAPPER markers around the evaluated expression
  author: engineer
  chosen: prefix{expr}suffix markers — product-between-markers = evaluation; literal-between-markers = echo; adjacent-markers = logicless engine
  why: makes materialization unambiguous, gives logicless-engine detection for free, and is net-free testable
  status: locked
  dependency_scope: local_only
  rejected_alternatives:
    - alternative: bare body.contains(product)
      reason: a page literally containing the product number would false-fire; violates [RT:C1]
```

```yaml
decision:
  record_author: engineer
  accountable_owner: engineer
  id: D41-2
  subject_ref: src/detect/cmdi.rs
  statement: reflected-cmdi ships top-line CapabilityStatus::Degraded, never Supported
  author: engineer
  chosen: Degraded whenever probed (note carries "reflected covered; blind Unassessed → v8")
  why: reflected output is a narrow slice; the common blind case needs OOB/time-based (v8) — honest ceiling per [RT:m1]/CMDI-01
  status: locked
  dependency_scope: local_only
  rejected_alternatives:
    - alternative: Supported on a reflected fire
      reason: would over-claim coverage of the whole cmdi family (blind uncovered) — a clean-lie
```

```yaml
decision:
  record_author: engineer
  accountable_owner: engineer
  id: D41-3
  subject_ref: src/detect/ssti.rs
  statement: engine fingerprint uses the {{7*'7'}} string-repeat ladder only after an arithmetic hit
  author: engineer
  chosen: label from the polyglot family; refine {{}}-family via 7777777(jinja)/49(twig)
  why: fingerprint is disambiguation for a CONFIRMED finding, never a detection signal — keeps the oracle sound
  status: locked
  dependency_scope: local_only
```

## Test results
- default: **346 passed / 0 failed** (unchanged from HEAD `549ff02`).
- `--features inject`: **375 passed / 0 failed** (+13 new: 7 integration + 6 unit).
- send-monopoly `review03` green (default + inject); cfg-coverage gate green; clippy clean (only the
  pre-existing `sarif.rs:171` warning remains).

## Byte-unchanged-default proof (local)
- default `cargo tree -e no-dev` md5 `473da4e3eacea911ae8d970986a31743` (694 lines) — identical to HEAD.
  (The assignment's stated `b10746852…`/692 is a stale figure; the real committed baseline is `473da4e3…`.)
- `--features inject` adds ZERO crates (601 == 601 unique).
- cfg-coverage gate green: default rlib has no inject-only symbols; negative control fires.
- CI-only (carried caveat): musl binary-hash / `ldd` / reproducible-release.

## Handoff to 42–45
- Pattern proven: a family oracle = a real `inject`-gated `Detector` (real `candidates()` reusing
  `CandidateExtractor::extract` + proto synth; `run()` with a materialization/differential oracle;
  a fired-or-honest `family_coverage()`), registered by REPLACING its reserved slot in `main.rs`
  (filter `reserved_detectors()` by the names you replace). `reserved.rs` stays untouched.
- Shared `crate::detect::inject::param_name` is available for 42–44's finding output.
- P42 (open-redirect + path-traversal): traversal needs detector-local `candidates()` path-segment
  widening — `CandidateExtractor::{extract,is_id_like}` MUST stay byte-frozen (`[RT:B2]`).
- P45 (OUT-10): the `FamilyCoverage` rows (`ssti` Supported/Unavailable/NotObserved; `cmdi` Degraded)
  already flow through `run_scan`→`family_coverage`; P45 renders them across JSON/NDJSON/SARIF.
- Risk note: the cmdi structured-`id` shape is net-testable via an `id`-emulating fixture; against real
  targets it depends on the app surfacing command stdout — the arithmetic canary is the primary,
  most-portable confirmation. Blind cmdi remains `Unassessed`→v8 by design.
