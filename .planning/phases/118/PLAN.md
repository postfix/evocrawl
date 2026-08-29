---
author: architect
responsible: engineer
phase: 118
status: complete
phase_type: milestone_close
hard_bar: true
security_relevant: true
requirements: [OUT-22, SEC-21, BUILD-37, BUILD-38]
parent_artifacts:
  - .planning/phases/118/CONTEXT.md
---

# Phase 118 — Plan (Honest two-axis output + safety + determinism + musl release — CLOSE)

Read-only RENDER + full-battery RE-ASSERT. No new detection capability; DEFAULT output byte-identical.

## Criterion 1 — Two-axis §9.3 coverage (OUT-22)

- **E1.1 `src/report.rs`:** NEW `pub struct DomCapabilityRow { family: String, status: String, reason: String }`
  (`Debug,Clone,PartialEq,Eq,Serialize,Deserialize`), with a `KIND = "dom: capability"` const + a prominent
  **IN-CODE §9.3 divergence comment** (skip-if-empty carrier, present only when the sidecar observed a row —
  the documented divergence from the always-present `inject` detect-family roster; status is a black-box
  wire String, `NotObserved ≠ NotPresent`, no enum variant).
- **E1.2 `src/report.rs`:** add `#[serde(default, skip_serializing_if="Vec::is_empty")] pub dom_capabilities:
  Vec<DomCapabilityRow>` to `EvoProvenance` (`:92`); extend `EvoProvenance::is_empty()` (`:114`) to AND it.
- **E1.3 `src/report.rs` (NDJSON, `:515` region):** after the taint_flows loop, emit one record per
  `self.evo.dom_capabilities` tagged `kind = DomCapabilityRow::KIND`. Empty ⇒ zero lines ⇒ byte-identical.
- **E1.4 `src/detect/sarif.rs` (`:182` region):** after the taint rule/results, if
  `report.surface.evo.dom_capabilities` non-empty, add an `evocrawl/dom_capabilities` run-property (mirrors
  the `inject` `evocrawl/family_coverage` property at `:244`). Empty ⇒ absent ⇒ byte-identical SARIF.
- **E1.5 `src/crawl.rs`:** add `dom_capabilities: Vec<DomCapabilityRow>` to `EsmOutput` (`:475` struct + `:516`
  init); in the sidecar branch (after the taint_flows map `:591`) map `exec.capabilities()` 1:1 →
  `DomCapabilityRow`; at the report merge (near `:815`) merge `esm.dom_capabilities` into
  `report.evo.dom_capabilities` deduped first-seen (mirror the taint_flows merge).
- **E1.6 tests (`src/report.rs` #[cfg(test)]):** a DEFAULT unit test — a non-empty `dom_capabilities` renders in
  JSON + NDJSON (`kind:"dom: capability"`), an EMPTY one is omitted (byte-identity), and the serialized status
  never reads `not_present` (honesty).

## Criterion 2 — Egress + safety (SEC-21)

- **E2.1 `sidecar/src/main.rs` (`mod tests`):** NEW `sec21_consolidated_url_allowed_denial_suite` — the
  authoritative close re-assertion: all 4 denial vectors (file:-scheme, pushState off-scope, web-component
  off-scope + in-scope destructive POST, clobbered-form POST) DENIED w/o `--allow-destructive`; the gate ORDER
  (`file:`→scope→destructive-URL→method) exercised; an in-scope GET allowed; with `--allow-destructive` the
  in-scope POST permitted (the gate is the sole authority). Re-asserts, does not replace the per-phase tests.
- **E2.2** (re-assert only, no edit): send-monopoly fires under `test-bypass`; marker/anchor hygiene
  (`anchor_never_serializes_marker_bytes` + the marker battery); per-sequence isolation (P113 E2E) — captured
  in VERIFICATION.

## Criterion 3 — Dep-graph (BUILD-37) — re-assert only

- DEFAULT `cargo tree -e no-dev | sha256sum` == `a7753795…`; `git diff Cargo.lock` empty; nm cfg-coverage
  green (DOM_XSS_MARKERS); banned-dep + isolation gates green; `git diff Cargo.toml proto/Cargo.toml
  sidecar/Cargo.toml` shows NO new dependency. The renderer adds ZERO dep and (like taint_flows) no new
  dom-xss-only symbol → default rlib symbol set unchanged.

## Criterion 4 — Determinism + release (BUILD-38)

- **E4.1 net-free E2E witness (`src/evo/sidecar_executor.rs` `mod tests`):** NEW
  `net_free_e2e_two_axis_output_witness` — absorb proto `SidecarResponse`s carrying capabilities (shadow-dom
  NotObserved, settle Degraded, trusted-types NotObserved) + taint flows (Firm exec, Tentative flow-alone, a
  gadget-chain flow) → map to `EvoProvenance`/`CrawlReport` (the crawl.rs contract) → render JSON + NDJSON +
  SARIF → assert BOTH axes present, `xss: taint` distinct, no `not_present`, no marker/anchor bytes in output.
- **E4.2** (re-assert only): `cargo test --features dom-xss,sidecar -- --list` shows every real-Chrome test
  `#[ignore]`; **musl static-PIE release** `cargo build --release --target x86_64-unknown-linux-musl` for
  (default) + (`--features dom-xss`) + (`-p evocrawl-sidecar --features sidecar`); `ldd` + `file` each →
  static / static-PIE ("statically linked"). clippy default + `--features dom-xss` = 0 new.

## Criterion 5 — Docs refresh

- **E5.1 README.md:** extend the Tier-5 / `xss: taint` sections for v20 — w_dom fitness (dom-xss), SPA/shadow
  reach, gadget families (Trusted-Types / DOM-clobbering / prototype-pollution, per-candidate Firm), higher-
  fidelity taint (partial→Tentative, sanitizer-bypass, non-leaking anchor), the two-axis §9.3 capability output;
  honest statuses + dom-xss/sidecar gating. No overclaim.
- **E5.2 docs/ARCHITECTURE.md:** extend the DOM-taint-sidecar bullet + the invariants section for the v20 depth
  axes, the capability channel + two-axis §9.3 render, per-candidate gadget Firm (✎RT-B1), the anchor hygiene.
- **E5.3 .planning/codebase/MAP.md:** a v20.0 addendum — the dom-xss/sidecar carriers, WireCapability channel,
  gadget/pp wire types, `DomCapabilityRow` render, the cfg-coverage markers, baseline counts.

## Verification (VERIFICATION.md — capture VERBATIM)

BUILD-37 (sha/lock/nm/banned/rodata/manifests) · DEFAULT byte-identity (411 + additive delta, a representative
JSON/NDJSON/SARIF with NO DOM rows) · dom-xss build+test + two-axis samples under dom-xss/sidecar · SEC-21
consolidated suite + send-monopoly-fires + anchor hygiene · BUILD-38 net-free E2E + all-realchrome-#[ignore] +
musl ldd-clean (default/dom-xss/sidecar) + clippy 0 new. Verdict passed|gaps_found|human_needed.
