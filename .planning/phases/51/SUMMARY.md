---
author: architect
responsible: architect
phase: 51
milestone: v8.0
status: complete
parent_artifacts:
  - .planning/phases/51/CONTEXT.md
  - .planning/phases/51/PLAN.md
---

# Phase 51 — SUMMARY (OOB XXE + RFI)

## What shipped
- **`OobDetector::xxe()`** (`kind:"xxe-oob"`, CWE-611, High): read-safe external/parameter-entity XML
  payload planted as a raw `Locus::XmlBody` POST, correlated in the drain. Confidence at correlation
  (`ByProtocol`: HTTP⇒Firm, DNS-only⇒Tentative). File-exfil / error-based / in-band XXE NOT in the
  corpus.
- **`OobDetector::rfi()`** (`kind:"rfi"`, CWE-98, High): minted remote-include URL injected into
  include-/template-prone params (`is_rfi_param` substring filter), correlated in the drain — distinct
  from v7 LFI (TRAV, in-band). Webshell/RCE NOT in the corpus.
- **`OobDetector.candidate_source`** field: a pure additive widening so XXE synthesizes XML-body
  candidates (`xml_body_candidates`: one POST candidate per page url + form action) while the URL/param
  families keep `standard_candidates`. `candidates()` now delegates to `self.candidate_source`.
- **`Locus::XmlBody{base}`** (`#[cfg(oast)]`) + its `build_request` POST-XML arm live INSIDE
  `harness.rs`; every always-compiled `match &candidate.locus` site got a `#[cfg(oast)]` XmlBody arm
  (`xss`, `test_detector`, `idor`×3, `inject/mod`, `tests/detect_integration`) — default codegen
  unchanged (cfg-coverage green).
- `main.rs` registers both families under `oast`; `tests/xxe_rfi.rs` (6 net-free tests) covers both
  positives, XXE negative controls (no-interaction / no-collaborator), RFI param scoping, and the
  method-gate safety control.

## Locked design decision (see CONTEXT `decision: v8-xxe-method-gate`)
XXE is a POST (XML body) → method-gated. Per ratified v8 research (`PITFALLS.md` HIGH, `FAMILIES.md`
§6, `ARCHITECTURE.md`) **no read-classified bypass** was added: XXE fires only under
`--allow-destructive`; without it every send is denied neutrally, nothing is planted, and the family
never reports `Supported`/clean. The one gated chokepoint was extended (a `Locus::XmlBody` arm inside
`harness.rs`), never bypassed. RFI (GET params) fires by default.

## Verification (local)
- Default: **352 / 0** (byte-neutral; `oast_cfg_coverage` 2/2, `inject_cfg_coverage` 2/2).
- `--features oast`: **473 / 0** (P50 467 + 6 new `xxe_rfi`).
- `--features oast-interactsh,oast-listener`: **481 / 0**; `--features inject` (v7 regression): 430/0.
- Send-monopoly: `oast_send_monopoly` 2/2, `sec_regression` 8/8; carve-out negative control **fires**
  (FAIL) under `--features oast,test-bypass`.
- Clippy `--features oast --lib`: only the pre-existing v7 `sarif.rs:171 manual_contains` (out of
  scope) — P51 code is clippy-clean.

## Deviations from PLAN
- The uncommitted WIP inherited from the pre-pause session did not compile: `Locus::XmlBody` lacked
  arms at 6 `match` sites (`idor`×3, `xss`, `test_detector`, `tests/detect_integration`) and the two
  families were not registered in `main.rs`. Both completed here; no design change.

## Records
```yaml
handoff:
  record_author: engineer
  accountable_owner: engineer
  id: p51-to-qa
  from: architect
  to: qa
  artifact: .planning/phases/51/SUMMARY.md
  intent: "P51 OOB XXE + RFI complete. XXE (xxe-oob/611) via read-safe Locus::XmlBody POST, method-gated behind allow_destructive (no read-classified bypass, per locked research); RFI (rfi/98) via include-param GET, fires by default. Both correlate ByProtocol. Default 352/0; oast 473/0; combo 481/0; gates green; carve-out control fires."
  status: completed
```
