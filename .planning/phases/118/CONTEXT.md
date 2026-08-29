---
author: architect
responsible: architect
phase: 118
status: complete
phase_type: milestone_close
hard_bar: true
security_relevant: true
design_fork: false
parent_artifacts:
  - .planning/ROADMAP.md
  - .planning/REQUIREMENTS.md
  - .planning/phases/112/SUMMARY.md
  - .planning/phases/113/SUMMARY.md
  - .planning/phases/114/SUMMARY.md
  - .planning/phases/115/SUMMARY.md
  - .planning/phases/116/SUMMARY.md
  - .planning/phases/117/SUMMARY.md
---

# Phase 118 — Context (Honest two-axis output + safety + determinism + musl release — CLOSE)

This is the milestone **CLOSE**: it RENDERS what v20 built and RE-ASSERTS every invariant. It adds
NO new detection capability — output is read-only over the already-shipped signals.

## P (precondition — the ground truth on disk, verified against source this session)

- **Capability channel (P113, the producer OUT-22 renders):** `proto::WireCapability{family,status,reason}`
  (`proto/src/lib.rs:270`); `SidecarResponse.capabilities: Vec<WireCapability>` (`:350`, serde-default +
  skip-if-empty). Core `SidecarExecutor` accumulates deduped in `absorb` (`sidecar_executor.rs:152` field)
  and exposes **`pub fn capabilities(&self) -> &[proto::WireCapability]`** (`:269`). Status is a **String**
  from the wire (`"NotObserved"`/`"Degraded"`/…), NOT an enum — so there is no `NotPresent` variant BY
  CONSTRUCTION.
- **Fidelity axis (already rendered):** `report::TaintFlowRecord{url,source,sink,confidence}` (`report.rs:66`,
  `KIND="xss: taint"`), on `EvoProvenance.taint_flows` (`:108`, serde-default/skip-empty). Renders in JSON
  (serde), NDJSON (`report.rs:515`, tagged `xss: taint`), SARIF (`sarif.rs:182`, the `xss: taint` rule/result).
  `Confidence` = `Firm` (flow+execution) / `Tentative` (flow-alone) — the per-observation fidelity.
- **The §9.3 detect-family convention (the DIVERGENCE anchor):** the `inject`-gated `ScanReport.family_coverage:
  Vec<FamilyCoverage>` (`detect/mod.rs:258`) lists **every applicable family ALWAYS** (never-fired → an honest
  `NotObserved` row, never omitted). Its `CapabilityStatus` 7-status lattice (`src/capability.rs`, gated
  `any(proto,inject)`, **no `NotPresent` variant**) is NOT compiled under `dom-xss` (which pulls neither
  `inject` nor `proto`) — so the DOM capability axis CANNOT reuse it without changing the feature graph.
- **Egress gate (SEC-21, `sidecar/src/main.rs:815` `url_allowed`):** order **`file:`-deny (819) → scope (823)
  → destructive-URL blocklist (839) → destructive-method default-deny (847)**. The 4 denial vectors already
  have per-phase unit tests: `file_scheme_is_always_denied` (`:1134`), `pushstate_route_triggered_offscope_fetch_is_denied`
  (P113, `:1176`), `web_component_internal_request_is_scope_and_method_gated` (P113, `:1192`),
  `clobbered_form_autosubmit_post_is_denied_without_allow_destructive` (P115, `:1235`).
- **Send-monopoly:** `tests/sec_regression.rs::review03_send_monopoly_no_direct_reqwest_in_detect` +
  the per-module grandchild scans; fires under `--features test-bypass` via harness.rs `_bypass_direct_send`.
  Core half `src/evo/**` (incl. `sidecar_executor.rs`) is stdio-IPC only, issues no HTTP.
- **Gates:** `tests/dom_xss_cfg_coverage.rs` (`DOM_XSS_MARKERS=["firm_flow_count","gadget_firm_count",
  "DOM_XSS_TAINT_SOURCES"]`); `tests/banned_dep_gate.rs`; `scripts/banned-dep-gate.sh` + `scripts/isolation-gate.sh`.
- **Baseline (RE-CONFIRMED this session):** `cargo tree -e no-dev | sha256sum` ==
  `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34`; default `cargo test` = **411/0**;
  `x86_64-unknown-linux-musl` target INSTALLED.

## Q (postcondition — the phase contract, Hoare-style)

- **Q1 (OUT-22, two-axis §9.3):** the DOM capability axis (`capabilities()` rows, family × honest status +
  reason) renders alongside the fidelity axis (taint_flows Firm/Tentative) across JSON / NDJSON / SARIF 2.1.0.
  Carriers are skip-if-empty so DEFAULT (net-free / sidecar-off) output is **byte-identical**. The divergence
  from the always-present detect-family convention (DOM rows appear only when the sidecar observed them, never
  as an always-present NotObserved roster) is recorded with an **IN-CODE comment in the coverage/output module**.
  `xss: taint` stays distinct from `xss: structural`/`xss: execution`; `NotObserved ≠ NotPresent` (no enum
  variant; a test asserts the serialized status never reads `not_present`).
- **Q2 (SEC-21):** a CONSOLIDATED `url_allowed` denial suite re-asserts all 4 vectors + the gate ORDER;
  mutating/destructive stays `PolicyBlocked` w/o `--allow-destructive`; core half no HTTP; send-monopoly fires
  under `test-bypass`; marker/anchor hygiene proven; per-sequence context isolation proven.
- **Q3 (BUILD-37):** DEFAULT sha == `a7753795…`; `Cargo.lock` default diff EMPTY; nm cfg-coverage over ALL
  dom-xss symbols green; banned-dep-class + `.rodata`-guard hold; ZERO new default-graph crate; no new dep in
  Cargo.toml/proto/sidecar manifests.
- **Q4 (BUILD-38):** deterministic net-free DEFAULT suite; every real-Chrome test `#[cfg(sidecar)]`+`#[ignore]`;
  a comprehensive net-free E2E witness (pure-Rust halves end-to-end); musl static-PIE release
  (default + dom-xss + sidecar) ldd-clean; clippy 0 new.
- **Q5 (docs):** README + docs/ARCHITECTURE.md + .planning/codebase/MAP.md refreshed for v20 deep-DOM-XSS,
  honest statuses, dom-xss/sidecar gating, fidelity vocab.

## Refinement check (does the design satisfy Q while preserving every invariant?)

- **Two-axis renderer — precedent-matched, feature-graph-neutral (DECISION DEC-118-1).** The DOM capability
  axis lands as a NEW lightweight report type `report::DomCapabilityRow{family,status,reason}` (status = the
  wire `String`), carried on `EvoProvenance.dom_capabilities` with `#[serde(default, skip_serializing_if="Vec::is_empty")]`
  — the EXACT precedent of the sibling `taint_flows`/`execution_xss` carriers (the requirement's own parenthetical
  names "skip-if-empty carriers" as the mechanism). NOT the `inject`-gated `CapabilityStatus`/`FamilyCoverage`
  (uncompiled under `dom-xss`; reusing it would drag `inject`/`proto` into the dom-xss graph → dep-graph change,
  a hard invariant breach). `crawl.rs` maps `exec.capabilities()` → rows 1:1 (like the taint_flows map),
  populated ONLY on the runtime `--sidecar` path, so a net-free default run leaves it empty ⇒ omitted ⇒
  byte-identical. The §9.3 DIVERGENCE (skip-if-empty vs. the always-present detect-family roster) is documented
  with an in-code comment on the type. This is the minimal, honest, invariant-safe shape.
- **Honesty (NotObserved≠NotPresent).** A String-status channel has no `NotPresent` variant by construction;
  the sidecar producer already emits `NotObserved`/`Degraded`. A DEFAULT test asserts the serialized DOM
  capability status never reads `not_present` and that `xss: taint` never collapses into `structural`/`execution`.
- **Consolidated denial suite.** The 4 per-phase denial tests are the per-phase witnesses; P118 ADDS ONE
  authoritative `sec21_consolidated_url_allowed_denial_suite` re-asserting all 4 vectors + the gate order in a
  single close-battery test — it re-asserts, it does not delete the per-phase proofs.
- **Net-free E2E witness.** An in-crate test drives proto `SidecarResponse` → real `SidecarExecutor::absorb`
  (core half) → `capabilities()`/`taint_findings()` → the same 1:1 map crawl.rs uses → JSON/NDJSON/SARIF,
  asserting the two-axis output + honesty + no marker/anchor leakage. Pure-Rust halves end-to-end, net-free,
  deterministic — never touches a browser. The `#[ignore]` real-Chrome E2Es (P113-117) remain the wet witness.
- **BUILD-37/38 unchanged.** No new named dom-xss symbol is strictly required by the renderer (the map closures
  + the skip-if-empty carrier compile into the always-present output layer, exactly like taint_flows, so no
  dom-xss-only symbol leaks into default); DOM_XSS_MARKERS stays green. Default output byte-identity holds
  because the carrier is empty on the net-free path. No dep touched.

## Gate results (recorded in VERIFICATION.md — the authoritative close battery)

Every clause of Q1-Q5 is captured VERBATIM in `.planning/phases/118/VERIFICATION.md`. No genuine design fork
arose (the renderer shape is a precedent-match, not a fork): `design_fork: false`.
