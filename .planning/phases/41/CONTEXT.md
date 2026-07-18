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
---

# Phase 41 — CONTEXT (Reflection oracles: SSTI + reflected cmdi)

## Frame

Phase 40 shipped the whole injection substrate (the `inject` feature, `Locus::Header`, the relocated
`CapabilityStatus`, `FamilyBudgets`, the `FamilyCoverage` row + `Detector::family_coverage()` hook,
`synth::synthesize_protocol_candidates`, and the 7 `ReservedInjectDetector` slots registered in
`main.rs`). Families 41–44 are now **pure additive `Detector` impls**: implement a real
`candidates()`/`run()`/`family_coverage()` and REPLACE that family's reserved slot in `main.rs`.

Phase 41 adds the FIRST two family oracles — both **reflection/materialization** detectors — proving
the additive-`Detector` + canary pattern on the strongest reflection families (SSTI, reflected cmdi).

## The {P}{Q} contract

**{P} (preconditions, all true at HEAD `549ff02`):** the P40 foundation is on disk and green; default
tree md5 `473da4e3eacea911ae8d970986a31743` (694 lines) — note: the assignment's stated
`b10746852d4a4d78f6d0b3c129c0757c`/692 is STALE vs the actual committed baseline; the true byte-unchanged
invariant is "identical to HEAD `473da4e3…`". `rand`/`rand_chacha` 0.9 are direct in-tree deps; `regex`,
`serde_json`, `url`, `scraper` in-tree. `xss.rs` `PROBE_COUNTER` + materialization discipline is the
pattern to mirror. `Harness::inject` is the sole gated send door for QueryParam/FormField loci.

**{Q} (postconditions):** two new `#[cfg(feature="inject")]`-gated `Detector` impls
(`src/detect/ssti.rs`, `src/detect/cmdi.rs`) that confirm ONLY by materialization (evaluated product /
command output between unique wrapper markers, never a bare reflection), each with a firing negative
control; both registered by replacing their reserved `main.rs` slots (inject-gated); default binary
byte-unchanged (tree md5 + cfg-coverage gate); `--features inject` builds/tests green; send-monopoly
source-scan green (zero new send tokens outside `harness.rs`); no edit to
`CandidateExtractor::{extract,is_id_like}`; zero new crates.

## Constraints (verify EVERY one)

- **C1 byte-unchanged default:** default `cargo tree -e no-dev` md5 stays `473da4e3eacea911ae8d970986a31743`;
  ZERO new crates; local cfg-coverage gate (`tests/inject_cfg_coverage.rs`) stays green. All new oracle
  code lives in `#[cfg(feature="inject")]`-gated modules; register by REPLACING reserved slots in
  `main.rs` under the existing `#[cfg(feature="inject")]` block — zero un-gated lines.
- **C2 in-tree crates only:** reuse `regex`/`serde_json`/`url`/`scraper`/`rand_chacha`; corpora as inline
  `const` tables. Reuse `FamilyBudgets` per-family partitions (bounded, non-starving; no unbounded probing).
- **C3 no shared-extractor edit:** do NOT touch `CandidateExtractor::{extract,is_id_like}` (byte-frozen,
  shared by XSS/IDOR). Detectors reuse `CandidateExtractor::extract` verbatim (+ proto synth under `proto`).
- **C4 FP discipline `[RT:C1]`:** materialization not reflection — the canary must be an EVALUATED
  product / command OUTPUT, confirmed BETWEEN unique per-probe wrapper markers; paired with the firing
  negative control (an app echoing the unrendered payload MUST NOT fire).
- **C5 send monopoly:** every probe funnels through `Harness::inject`; ZERO new `reqwest`/`.send(`/
  `.execute(` tokens outside `harness.rs`; `review03_send_monopoly` recursive scan stays green.
- **C6 authoritative tooling:** `cargo build`/`test`/`clippy` are authoritative (SMTC LSP may be cold).

## Success criteria as verifiable checks (5)

- **SC1 (SSTI):** `SstiDetector` injects an engine-polyglot arithmetic canary with seeded operands
  (`rand_chacha`), fires **only** when the response contains the computed product AND NOT the literal
  `{{a*b}}`; fingerprints the engine where possible; reports `Unavailable` for a logicless engine.
  `kind:"ssti"`, CWE-1336. *Check:* a fixture rendering `{{a*b}}`→product fires Firm; a fixture echoing
  the literal does NOT fire; a logicless fixture (strips the tag) → `Unavailable` coverage row.
- **SC2 (cmdi):** `CmdiDetector` fires **only** on injected command **output** shape (structured seeded
  canary, product between markers / `uid=…`), never the echoed payload; top-line
  `CapabilityStatus::Degraded` (reflected covered; blind `Unassessed`→v8), NOT bare `Supported`.
  `kind:"cmdi"`, CWE-78. *Check:* a shell-emulating fixture fires Firm; the coverage row is `Degraded`.
- **SC3 (negative controls):** each family ships a firing negative control — an app echoing the
  unrendered payload MUST NOT fire. *Check:* both echo-only fixtures yield zero findings.
- **SC4 (loci + monopoly):** both run over HTTP query/form loci and (via the P40 `all(inject,proto)`
  synth helper) the protocol surface when `proto` is on; every probe goes through the harness.
  *Check:* `candidates()` = `CandidateExtractor::extract` (+ proto synth); send-monopoly scan green; zero
  new send tokens.
- **SC5 (build/byte/determinism):** default binary byte-unchanged (tree md5 + cfg-coverage gate green);
  `--features inject` builds; family tests net-free + deterministic (seeded canaries). *Check:* md5
  matches HEAD; `cargo test`/`--features inject` green; tests use in-process `FixtureServer`, no network.

## Records

```yaml
obligation:
  record_author: architect
  accountable_owner: architect
  id: O41-1
  subject_ref: phase-41-reflection-oracles
  statement: ship SSTI + reflected-cmdi materialization oracles, byte-neutral to default, each with a firing negative control
  owner: engineer
  created_by: architect
  kind: implementation
  severity: high
  authority_basis: ROADMAP phase-41 success criteria SSTI-01, CMDI-01
  status: open
```
