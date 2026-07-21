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
  - .planning/phases/41/SUMMARY.md
---

# Phase 41 — VERIFICATION (all 5 success criteria)

Rust authoritative via `cargo build`/`test`/`clippy` (SMTC LSP not required here). Baseline HEAD
`549ff02`: default tree md5 `473da4e3eacea911ae8d970986a31743` (694 lines), 346 default tests.
(NB: the assignment's stated baseline `b10746852…`/692 lines is STALE vs the actual committed HEAD;
the true byte-unchanged target is `473da4e3…`, verified below.)

## SC1 — SSTI arithmetic-materialization oracle, engine fingerprint, logicless→Unavailable — PASS

- `src/detect/ssti.rs::SstiDetector`: per probe draws seeded operands from `rand_chacha::ChaCha8Rng`
  (`operands()`), wraps the engine arithmetic in unique per-probe markers `EVOSSTIp{id}z{expr}EVOSSTIq{id}z`,
  and confirms **only** on `prefix{product}suffix` present (evaluated) — never the literal `{{a*b}}`.
  `kind:"ssti"`, `cwe:1336`, `Severity::High`, `Confidence::Firm`.
- `tests/inject_reflection.rs::ssti_fires_on_evaluated_product` — a Jinja2-like fixture rendering
  `{{a*b}}`→product fires exactly 1 finding; `kind=="ssti"`, `cwe==1336`; coverage `Supported`. PASS.
- `ssti_fingerprints_jinja_string_repeat` — the `{{7*'7'}}` string-repeat probe (`7777777`) →
  evidence identifies `jinja2/nunjucks`. PASS.
- `ssti_logicless_engine_reports_unavailable` — a Handlebars-like fixture that strips `{{...}}` tags
  (markers adjacent, no product) → zero findings AND coverage `CapabilityStatus::Unavailable` (never
  "clean"). PASS.
- Unit: `seeded_operands_are_deterministic`, `distinct_seeds_diverge`,
  `fresh_detector_reports_not_observed`. PASS.

## SC2 — reflected-cmdi output-shape oracle; top-line Degraded, not Supported — PASS

- `src/detect/cmdi.rs::CmdiDetector`: per separator injects `echo m{r1}$((a*b))m{r2}` (seeded
  operands); confirms **only** on `m{r1}{product}m{r2}` (arithmetic expansion executed) — never the
  echoed literal. Secondary structured `id` shape via `UID_RE = uid=\d+\([^)]*\) gid=\d+\(` with a
  `!payload.contains("uid=")` execution guard. `kind:"cmdi"`, `cwe:78`, `Severity::Critical`, Firm.
- `family_coverage()` `[RT:m1]`: returns `CapabilityStatus::Degraded` whenever probed (note: "reflected
  command output covered … blind command injection Unassessed → v8"), NEVER bare `Supported`.
- `tests/inject_reflection.rs::cmdi_fires_on_command_output` — a shell-emulating fixture computing
  `$((a*b))` fires 1 finding; `kind=="cmdi"`, `cwe==78`; coverage `Degraded` AND `!= Supported`. PASS.
- `cmdi_fires_on_structured_id_output` — an `id`-emulating fixture → Firm, evidence cites `uid=`. PASS.
- Unit: `seeded_operands_are_deterministic`, `uid_regex_matches_only_structured_id_output`,
  `fresh_detector_reports_not_observed`. PASS.

## SC3 — each family ships a firing negative control (echo → no finding) — PASS

- `ssti_echo_negative_control_does_not_fire` — a fixture echoing the raw unrendered payload verbatim →
  zero findings; coverage stays `NotObserved` (reflection is not a lie of "clean"). PASS.
- `cmdi_echo_negative_control_does_not_fire` — a fixture echoing the raw payload (no shell) → zero
  findings; coverage `Degraded` (reflected-only ceiling, honest). PASS.
- The wrapper-marker discipline makes the distinction structural: echo yields `prefix{expr}suffix`
  (literal path → no finding) vs evaluation `prefix{product}suffix`. This is exactly the
  substring-is-never-a-finding contract from `xss.rs`.

## SC4 — HTTP query/form loci + proto plane; harness-only, no new send tokens — PASS

- Both `candidates()` reuse `CandidateExtractor::extract` verbatim (QueryParam/PathSegment/FormField)
  and, under `#[cfg(feature="proto")]`, append `synth::synthesize_protocol_candidates` (JSON-body
  loci). `CandidateExtractor::{extract,is_id_like}` UNTOUCHED (`[RT:B2]`).
- Every probe rides `Harness::inject` only. `grep -E '\.send\(|\.execute\(|reqwest' src/detect/ssti.rs
  src/detect/cmdi.rs` → **0** matches.
- `sec_regression::review03_send_monopoly_no_direct_reqwest_in_detect` → PASS under default AND
  `--features inject` (recursive over `src/detect/**`; the new modules add no send token).

## SC5 — default binary byte-unchanged; --features inject builds; net-free deterministic tests — PASS

- `cargo tree -p evocrawl --target x86_64-unknown-linux-musl -e no-dev | md5sum` →
  `473da4e3eacea911ae8d970986a31743`, 694 lines — **identical to HEAD** (all oracle code is
  `#[cfg(feature="inject")]`-gated; `main.rs` registration is inside the existing inject block).
- inject vs default unique-crate sets: **601 == 601** → `inject` adds NO crate (zero new crates).
- cfg-coverage gate (`tests/inject_cfg_coverage.rs`): `default_rlib_has_no_inject_only_symbols` PASS +
  `negative_control_inject_rlib_contains_inject_symbols` PASS → the new detectors do not leak inject
  symbols into the default rlib.
- `cargo build` (default) exit 0; `cargo build --features inject` exit 0.
- `cargo test` (default) **346 passed / 0 failed** (unchanged from HEAD); `cargo test --features
  inject` **375 passed / 0 failed** (+13: 7 integration + 6 unit).
- `cargo clippy --features inject --lib` — my code clean; the sole remaining warning
  (`sarif.rs:171` manual_contains) is pre-existing (Phase 40 carried it), not v7-41 code.
- Determinism: all family tests use the in-process `common::FixtureServer` (net-free) and seeded
  `ChaCha8Rng` operands.

## Records

```yaml
gate_result:
  record_author: qa
  accountable_owner: qa
  id: G41-1
  kind: phase_verification
  gates_subject: phase-41-reflection-oracles
  evaluator: qa
  verdict: pass
  status: accepted
  method:
    - "all 5 SC pass; default byte-unchanged (tree md5 473da4e3…, 601==601 crates, cfg-gate green); default 346 / inject 375 tests green; send-monopoly + clippy clean"
```

```yaml
evidence:
  record_author: qa
  evidence_producer: cargo test
  commissioned_by: qa
  accountable_owner: qa
  id: E41-1
  subject_ref: G41-1
  kind: test
  issuance:
    kind: substrate_issued
  warrant:
    kind: test_pass
    scope:
      - tests/inject_reflection.rs
      - src/detect/ssti.rs
      - src/detect/cmdi.rs
      - tests/inject_cfg_coverage.rs
    rationale: 7 net-free reflection integration tests + 6 unit tests + cfg-coverage + send-monopoly gates all green; default tree md5 identical to HEAD
  freshness:
    status: fresh
    checked_against: HEAD
  supports:
    - G41-1
```
