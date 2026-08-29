---
author: architect
responsible: engineer
phase: 118
status: complete
verdict: passed
phase_type: milestone_close
hard_bar: true
security_relevant: true
requirements: [OUT-22, SEC-21, BUILD-37, BUILD-38]
parent_artifacts:
  - .planning/phases/118/CONTEXT.md
  - .planning/phases/118/PLAN.md
---

# Phase 118 — Summary (Honest two-axis output + safety + determinism + musl release — CLOSE)

**The v20 milestone RENDERS honestly and RE-ASSERTS clean.** The two-axis §9.3 DOM-XSS output (per-family
CAPABILITY status × per-observation FIDELITY) now renders across JSON / NDJSON / SARIF 2.1.0, consuming the
P113 capability channel; the DOM rows are feature-gated skip-if-empty carriers so **DEFAULT output is
byte-identical** (a documented §9.3 divergence, recorded in-code). Every locked invariant re-asserted green +
musl static-PIE release ldd-clean (default + dom-xss + sidecar-feature) + docs refreshed.

**DEFAULT sha `a7753795…` unchanged; `Cargo.lock` default diff empty; ZERO new dependency (Cargo.toml diff =
only the pre-existing P112 `dom-xss` feature); default `cargo test` 411→414 (+3 additive net-free), 0 failed;
dom-xss 419→424 (+5); clippy 0 new (pre-existing `sarif.rs:171` only).**

## What was built (criterion → edit)

- **SC1 — Two-axis §9.3 coverage (OUT-22):**
  - NEW `report::DomCapabilityRow{family,status,reason}` (`src/report.rs:86`) — status is the black-box wire
    `String` (**no `NotPresent` enum variant by design**), `KIND = "dom: capability"`, with a prominent
    **in-code §9.3 divergence comment** (skip-if-empty carrier present only under a sidecar run vs. the
    always-present `inject` detect-family roster — ✎RT-m3 recorded IN CODE).
  - `EvoProvenance.dom_capabilities: Vec<DomCapabilityRow>` (`src/report.rs:152`, serde-default/skip-empty);
    `is_empty()` conjunct extended (`:164`).
  - Render: JSON (serde flatten under `evo`), NDJSON (`src/report.rs:565`, tagged `dom: capability`), SARIF
    (`src/detect/sarif.rs:255`, run-level `evocrawl/dom_capabilities` PropertyBag — `#[cfg(any(dom-xss,
    sidecar))]`-gated so the default single-static-musl SARIF is byte-identical; the `no_always_compiled_source_diff`
    guard strips this cfg — see SC3).
  - `src/crawl.rs` maps `exec.capabilities()` → rows 1:1 on the `--sidecar` path (`:606`), `EsmOutput` field
    (`:495`/init `:527`), merged deduped into the report (`:820`); import (`:35`).
  - The CAPABILITY axis renders ALONGSIDE the already-shipped FIDELITY axis (`xss: taint` Firm/Tentative) —
    `xss: taint` stays DISTINCT from `structural`/`execution`; `NotObserved ≠ NotPresent`.
- **SC2 — Egress + safety (SEC-21):** NEW `sec21_consolidated_url_allowed_denial_suite`
  (`sidecar/src/main.rs:1266`) — the authoritative close re-assertion of ALL 4 denial vectors + the gate ORDER
  (`file:`→scope→destructive-URL→method): file:-scheme, pushState off-scope, web-component (off-scope GET +
  in-scope POST), clobbered-form POST — all denied w/o `--allow-destructive`; scope dominates even WITH
  `--allow-destructive`. Re-asserts (does not replace) the per-phase witnesses.
- **SC3 — Dep-graph (BUILD-37):** no new dep; the SARIF addition (the only edit to a source-diff-guarded
  always-compiled file, `src/detect/sarif.rs`, in v18's `ALWAYS_COMPILED_EDITED`) is `#[cfg(any(dom-xss,
  sidecar))]`-gated and the guard's strip list extended (`tests/v18_cfg_coverage.rs:226` — the ONLY guard
  listing sarif.rs) so the default binary stays byte-identical. nm cfg-coverage (`DOM_XSS_MARKERS`) unchanged
  green.
- **SC4 — Determinism + release (BUILD-38):** NEW comprehensive net-free E2E witness
  `tests/dom_xss_two_axis_output.rs` (two-axis render across JSON/NDJSON/SARIF + byte-identity control +
  honesty + marker/anchor hygiene; `#[cfg(any(dom-xss,sidecar))]` because the SARIF property compiles only
  under those features — net-free, no Chrome) + the CORE-half `net_free_core_half_absorbs_both_axes_and_maps_honestly`
  (`src/evo/sidecar_executor.rs:1202`, real `absorb` over proto responses → capabilities()/taint_findings() →
  the crawl-contract map). musl static-PIE release ldd-clean. clippy 0 new.
- **SC5 — Docs:** README (`### Deep DOM-XSS (v20)` section + `dom-xss`/`sidecar` feature-flag lines),
  `docs/ARCHITECTURE.md` (v20 deep-DOM-XSS bullet), `.planning/codebase/MAP.md` (v20.0 addendum) — honest
  statuses, dom-xss/sidecar gating, fidelity vocab; no overclaim.

## Files touched

| File | Change |
|---|---|
| `src/report.rs` | NEW `DomCapabilityRow{family,status,reason}` (+§9.3 divergence comment, `KIND="dom: capability"`); `EvoProvenance.dom_capabilities` (serde-default/skip-empty) + `is_empty()` conjunct; NDJSON render loop; 2 DEFAULT unit tests (render-honesty + empty-carrier byte-identity); one full-literal test updated. |
| `src/detect/sarif.rs` | `#[cfg(any(dom-xss,sidecar))]` run-level `evocrawl/dom_capabilities` PropertyBag (skip-if-empty). |
| `src/crawl.rs` | `DomCapabilityRow` import; `EsmOutput.dom_capabilities` field + init; map `exec.capabilities()` → rows on the sidecar path; merge into `report.evo.dom_capabilities`. |
| `src/evo/sidecar_executor.rs` | NEW `net_free_core_half_absorbs_both_axes_and_maps_honestly` (core-half net-free E2E). |
| `sidecar/src/main.rs` | NEW `sec21_consolidated_url_allowed_denial_suite`. |
| `tests/dom_xss_two_axis_output.rs` | NEW comprehensive net-free two-axis E2E witness (JSON/NDJSON/SARIF). |
| `tests/v18_cfg_coverage.rs` | strip `#[cfg(any(dom-xss,sidecar))]` in the byte-unchanged-default source-diff guard (default-inert region). |
| `tests/evo_value_gate.rs` | full-literal `EvoProvenance` gains `dom_capabilities: Vec::new()`. |
| `README.md`, `docs/ARCHITECTURE.md`, `.planning/codebase/MAP.md` | v20 deep-DOM-XSS capability refresh. |

## Honest statuses / decisions

- **DEC-118-1 (renderer shape):** `DomCapabilityRow` is a lightweight report type with a `String` status
  (NOT the `inject`-gated `CapabilityStatus`/`FamilyCoverage`, which are uncompiled under `dom-xss` — reusing
  them would drag `inject`/`proto` into the dom-xss graph, a dep-graph breach). No `NotPresent` variant by
  construction; a test asserts the serialized status never reads `not_present`.
- **DEC-118-2 (guard-driven gating):** the report/crawl carriers stay non-cfg skip-if-empty (the requirement's
  stated mechanism; those files are unguarded and default-empty ⇒ byte-identical). The SARIF property is the
  ONE addition to a source-diff-guarded file (`sarif.rs`), so it is `#[cfg(any(dom-xss,sidecar))]`-gated and
  the v18 guard's strip list extended — the default binary is byte-identical (structurally, not just empty).
- **Fidelity ceiling (carried, honest):** per-observation fidelity renders as the `Confidence` tier
  (Firm/Tentative); the P117 `partial`/`sanitizer_bypassed` refinements affect the tier, not a new output
  field. `xss: taint` distinct; the DOM capability axis is honest coverage (reason-carrying `NotObserved`).
- Working tree left as-is (prior-session dirty state; whole v20 code is uncommitted vs HEAD — the source-diff
  guard's documented mode); no commit/stash/revert performed.
