---
author: Phase45Runner
responsible: Phase45Runner
phase: 45
milestone: v7.0
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
status: complete
verdict: passed
parent_artifacts:
  - .planning/phases/45/CONTEXT.md
  - .planning/phases/45/PLAN.md
  - .planning/phases/45/VERIFICATION.md
---

# Phase 45 — SUMMARY (Honest output, determinism & close — BUILD deliverables)

## What shipped

The v7.0 honest-output + determinism close (BUILD deliverables SC1–6 + the pre-existing bare-proto
honesty-test resolution). Made the seven injection families' per-family coverage render honestly
across all three formats, wired the protocol-plane honesty, proved the guardrails at the
locally-provable bar, refreshed docs, and left default byte-unchanged. **Not done here** (driver's
close): the independent security review + MILESTONE-AUDIT (SC7).

### Code (all `#[cfg(feature="inject")]`-gated / default-neutral; zero new crates)
- `src/detect/sarif.rs` — `to_sarif` now renders the per-family coverage table as an `inject`-gated,
  skip-if-empty `runs[0].properties["evocrawl/family_coverage"]` (mirrors the `adapter_capabilities`
  bag). The SARIF gap for OUT-10. Default/non-inject SARIF byte-identical.
- `src/detect/mod.rs` — `run_scan` extends `family_coverage` with
  `synth::protocol_plane_coverage()` (inject-gated), so every inject scan renders the four protocol
  injection planes — `Unavailable` without `proto`, NotObserved/PolicyBlocked with it. The SC2 wiring.
- `tests/protocol_output.rs` — resolved the pre-existing bare-`--features proto`
  `honesty_string_discipline_across_all_formats` failure (D45-1): the over-strict
  `json.contains("supported")` → "any of the 7 §9.3 `CapabilityStatus` wire labels renders"
  (forbidden-label `not_present`/`clean` checks kept).

### Tests
- `tests/inject_output.rs` (NEW, `#![cfg(feature="inject")]`, net-free) — the OUT-10 rendering proof:
  (1) the 7-family coverage table renders in JSON/NDJSON/SARIF with a never-fired `not_observed` row
  present and no `not_present`/`clean` leak; (2) `sarif::rule_for` auto-derives a rule per v7 kind incl.
  BOTH host-injection/CWE-644 and header-injection/CWE-113; (3) `run_scan` threads the protocol planes
  end-to-end, `Unavailable` without `proto`, rendered in every format.

### Docs (SC6)
- `README.md` — features bullet + new `## Injection oracles (v7, inject)` section (7 `--scan` names +
  finding kinds + CWEs + honest-coverage discipline) + `inject` in the feature-flags block/note.
- `docs/BUILD.md` — `inject` feature-matrix row + `## v7 surface (injection oracle suite)` section
  (build/test commands, kind/CWE table, determinism, local byte-unchanged proof).
- `docs/ARCHITECTURE.md` — `## v7.0 — Injection oracle suite` section + `inject` feature-flags row.

## Decisions locked (typed records)

```yaml
decision:
  record_author: engineer
  accountable_owner: architect
  id: D45-1
  subject_ref: tests/protocol_output.rs::honesty_string_discipline_across_all_formats
  statement: resolve the pre-existing bare-`--features proto` honesty test by fixing the over-strict assertion
  author: engineer
  chosen: replace `json.contains("supported")` with "any of the 7 §9.3 CapabilityStatus wire labels renders"; keep the not_present/clean forbidden-label checks
  why: the bare `proto` umbrella compiles no adapter, so its all-`Unavailable` capability table is honest but has no `supported` row; the discipline under test is "honest labels present, forbidden labels absent" — asserting a SPECIFIC label over-constrains. Fix is small + default-neutral (test is proto-gated) and makes default/inject/inject,proto/proto all green
  status: locked
  dependency_scope: local_only
  rejected_alternatives:
    - alternative: document as a known pre-existing bare-umbrella artifact, leave failing
      reason: P45 is the output-honesty phase; a 1-assertion fix preserving intent beats a carried red test
    - alternative: gate the `supported` assertion behind any(proto-openapi,proto-graphql,proto-ws)
      reason: narrower + less honest than asserting the general "honest label renders" property
```

```yaml
decision:
  record_author: engineer
  accountable_owner: architect
  id: D45-2
  subject_ref: src/detect/mod.rs::run_scan
  statement: the protocol injection planes are appended to family_coverage in run_scan (inject-gated), not in main.rs
  author: engineer
  chosen: run_scan extends family_coverage with synth::protocol_plane_coverage() so binary AND tests render the planes consistently
  why: protocol_plane_coverage() is a pure arg-free fn; threading it in run_scan makes the no-proto Unavailable planes directly testable end-to-end. Skip-if-empty + inject-gating keeps default output byte-identical
  status: locked
  dependency_scope: local_only
```

```yaml
gate_result:
  record_author: engineer
  accountable_owner: qa
  id: G45-byte-unchanged
  gate: default-binary-byte-unchanged (INVARIANT)
  result: pass
  evidence: in-env `cargo tree -e no-dev -p evocrawl` md5 b10746852d4a4d78f6d0b3c129c0757c / 692 lines identical before==after; --features inject adds 0 crates; cfg-coverage gate 2/2; default cargo test 346/0 (unchanged from HEAD 0a1963b)
```

```yaml
gate_result:
  record_author: engineer
  accountable_owner: security-engineer
  id: G45-send-monopoly
  gate: SEC-08 send-monopoly firing negative control (src/detect/**)
  result: pass
  evidence: review03_send_monopoly_no_direct_reqwest_in_detect PASS under --features inject; FIRES (FAILS) under --features inject,test-bypass; the 7 oracles add zero new reqwest/.send( tokens
```

## Test results
- default: **346 passed / 0 failed** (unchanged from HEAD `0a1963b`).
- `--features inject`: **422 passed / 0 failed** (+3 `inject_output`).
- `--features inject,proto` (bare umbrella): **437 passed / 0 failed** (bare-proto honesty test resolved).
- `--features proto` (bare): **359 passed / 0 failed**.
- realistic `--features inject,proto-graphql,proto-openapi,proto-ws`: **469 passed / 0 failed**.
- banned-dep matrix (`build13_inject` + `build13_inject_proto`): green (both graphs, no banned class).
- SEC-08 control: FIRES under `--features inject,test-bypass`; cfg-coverage gate 2/2; docs_guard 2/2.
- clippy `--features inject` (lib): clean on v7 code (only pre-existing `sarif.rs:171` warning).

## Handoff to the milestone close (driver: SC7)
- All SC1–6 met; four artifacts on disk; default byte-unchanged (invariant); phase committed.
- **Security review (security-engineer):** egress model unchanged (one gated chokepoint, no new send
  tokens, read-safe, no blind/OOB); the output edits are pure serialization. SEC-08 evidence = the
  firing `review03` control under `test-bypass`.
- **MILESTONE-AUDIT (architect):** seven honest in-band oracles ship; byte-unchanged default proven
  locally; no destructive payloads; no blind/OOB (→ v8). Records D45-1/D45-2/G45-* locked.
- **Caveat:** the planning `./anvil` sidecar is absent in this repo (the `anvil` on PATH is
  Foundry/Ethereum), so `ledger validate` was not runnable; records were authored to the RECORDS.md
  schema — run validate at close if the sidecar is provisioned. Binary-hash/`ldd`/reproducible-release
  remain CI-only (carried v4/v6 caveat).
