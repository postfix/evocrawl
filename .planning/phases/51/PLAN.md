---
author: architect
responsible: architect
phase: 51
milestone: v8.0
status: complete
parent_artifacts:
  - .planning/phases/51/CONTEXT.md
---

# Phase 51 — PLAN (OOB XXE + RFI)

## Steps
1. **`Locus::XmlBody{base}`** (`#[cfg(oast)]`) in `candidate.rs` + `key()` arm (`x:xml`); XmlBody arms
   added to every always-compiled `match &candidate.locus` site (`xss.rs`, `test_detector.rs`,
   `idor.rs::{param_name,locus_value,rebuild_sibling_url}`, `inject/mod.rs`) and the
   `tests/detect_integration.rs` helper — all `#[cfg(oast)]`-gated so default codegen is unchanged.
2. **`build_request` XmlBody arm** (`harness.rs`): POST, `content-type: application/xml`, body = the
   injected XML payload; through the EXISTING `send()` door — no new send method/token.
3. **`OobDetector.candidate_source`** field + `candidates()` delegation; `new()` takes it; existing
   ctors pass `standard_candidates`; add `xxe()` (XmlBody candidates, `xxe_primitives`) + `rfi()`
   (`standard_candidates`, `rfi_primitives`, `is_rfi_param`). Helpers `xml_body_candidates`,
   `xxe_primitives`, `rfi_primitives`, `is_rfi_param`.
4. **Register** `OobDetector::{xxe,rfi}` in `main.rs`'s `#[cfg(oast)]` family block (alongside ssrf).
5. **`tests/xxe_rfi.rs`** (net-free, `#![cfg(oast)]`): xxe fires (XmlBody→Mock HTTP hit→Firm xxe-oob,
   Supported); rfi fires (include param→Firm rfi CWE-98, Supported); xxe no-interaction⇒NotObserved;
   no-collaborator⇒Unavailable; rfi ignores non-include param; **method-gate control** — XXE without
   `allow_destructive` plants nothing + never Supported.
6. **Verify**: default build + `cargo test` (352/0 unchanged); `--features oast` (473/0); combos;
   cfg-coverage + send-monopoly gates (incl. firing negative control); clippy `--features oast --lib`.

## Acceptance (observable)
- Default suite byte-neutral (352/0); oast suite green with the new families firing + negative controls
  not firing; XXE method-gated without `allow_destructive`; all cfg-coverage + send-monopoly gates green
  and the carve-out control fires under `test-bypass`.
