---
author: Phase45Runner
responsible: Phase45Runner
phase: 45
milestone: v7.0
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
parent_artifacts:
  - .planning/ROADMAP.md
  - .planning/REQUIREMENTS.md
  - .planning/phases/40/SUMMARY.md
  - .planning/phases/44/SUMMARY.md
---

# Phase 45 — CONTEXT (Honest output, determinism & close — BUILD deliverables)

## {P}{Q} contract

**{P} (precondition, on disk at HEAD `0a1963b`).** Phases 40–44 DONE + committed. All seven v7
injection families ship real oracles (`ssti`/`cmdi`/`open-redirect`/`path-traversal`/`sqli`/`nosqli`/
`host-injection`). `FamilyCoverage` rows already flow `run_scan → family_coverage`; NDJSON emits
`kind:"family_coverage"`; JSON via serde-flatten; `sarif::rule_for` auto-derives a rule from
`kind`+`cwe`. `synth::protocol_plane_coverage()` exists but is **wired nowhere**. `to_sarif` renders
`coverage` + (proto) `adapter_capabilities` but **NOT** `family_coverage`. Banned-dep matrix already
asserts both `--features inject` and `--features inject,proto` (P40 build13 tests). Send-monopoly
`review03` (recursive over `src/detect/**`, fireable under `test-bypass`) covers all 7 oracles.
cfg-coverage gate green. A pre-existing bare-`--features proto` (no adapter) failure in
`honesty_string_discipline_across_all_formats` (all-`Unavailable` table → no `"supported"` row) —
a v6 artifact, fails identically without any v7 code.

**{Q} (postcondition, this runner delivers — SC1–6 + the bare-proto honesty resolution).** The v7
per-family coverage table renders honestly across JSON / NDJSON / SARIF (incl. the no-`proto`
`Unavailable` planes and both host/header rules); guardrails proven at the locally-provable bar
(byte-unchanged default, banned-dep matrix, net-free determinism, send-monopoly firing control);
docs refreshed; the bare-proto honesty test resolved; default / `inject` / `inject,proto` / `proto`
all green; phase committed. **Out of scope for this runner:** the independent security review and the
MILESTONE-AUDIT (SC7) — the driver/architect handles the close.

## Locked constraints (this phase)

- **Byte-unchanged default (INVARIANT, [RT:B1][RT:M7]).** Verify in-env `cargo tree -e no-dev`
  before==after + 0 new crates + cfg-coverage gate green + unchanged-default behavior — NOT a fixed
  absolute hash (env-dependent). Any output-rendering edit to an always-compiled file (`report.rs`,
  `sarif.rs`, `detect/mod.rs`) that adds v7 rows MUST be `#[cfg(feature="inject")]`-gated (or
  default-neutral / skip-if-empty). ZERO new crates.
- Do NOT edit `CandidateExtractor::{extract,is_id_like}` [RT:B2]. `cargo build`/`test`/`clippy`
  authoritative. No project-wide formatters.

## SC1–6 as verifiable checks

1. **SC1 / OUT-10** — the per-family `FamilyCoverage` table renders in JSON, NDJSON, AND SARIF; each
   family emits `kind`+severity+CWE (rule auto-derived); a never-fired-but-applicable family present
   as `not_observed`; `NotObserved`/`Unavailable` rows never omitted (string discipline). BOTH
   host-injection/644 and header-injection/113 rules render. *Gap:* SARIF does not render
   `family_coverage` → add an `inject`-gated `evocrawl/family_coverage` property bag.
2. **SC2 / [RT:M5]** — no-`proto` build renders the JSON-body/REST/GraphQL/WS planes as `Unavailable`,
   never `NotObserved`, never omitted. *Gap:* `protocol_plane_coverage()` unwired → append it to
   `report.family_coverage` in `run_scan` (inject-gated).
3. **SC3 / SEC-08** — oracle egress read-safe + origin-scoped + send-monopoly-gated; a firing
   negative control fires on a direct-send/destructive oracle probe. *Status:* satisfied by the
   existing `review03_send_monopoly` (fires under `--features inject,test-bypass`); verify.
4. **SC4 / [RT:B1]** — local byte-unchanged proof: in-env `cargo tree` before==after + 0 crates +
   cfg-coverage gate + unchanged-default behavior (346/0). Binary-hash/`ldd`/reproducible = CI-only.
5. **SC5 / BUILD-14** — banned-dep matrix asserts `*-sys`/`native-tls`/`aws-lc-sys` absent in BOTH
   `--features inject` and `--features inject,proto`; net-free deterministic suite (seeded canaries,
   in-process fixtures, per-family firing negative control) green. *Status:* matrix + suites exist
   (P40–44); verify + add the OUT-10 format test.
6. **SC6 / [RT:m4]** — docs refreshed: the `inject` feature flag, the 7 `--scan` family names, the
   new finding kinds/CWEs (README.md + docs/ARCHITECTURE.md + docs/BUILD.md).

## Bare-proto honesty-test resolution plan

**Decision: fix (small + default-neutral).** The failing assertion `json.contains("supported")`
over-asserts — it holds only when a SPECIFIC adapter (`proto-openapi`/`-graphql`/`-ws`) is compiled,
not for the bare `proto` umbrella (which compiles no adapter → an all-`Unavailable` table that is
STILL honest). The §9.3 discipline being tested is "honest snake_case labels present, forbidden
labels (`not_present`/`clean`) absent". Broaden the assertion to "some honest `CapabilityStatus`
wire label renders" (any of the 7 lattice labels). Default-neutral (the test is `proto`-gated,
never touches the default build); makes default / `inject` / `inject,proto` / bare `proto` all green.
Preferred over documenting-as-known-artifact because the fix is a 1-assertion change that keeps the
test's real intent.
