---
author: architect
responsible: architect
phase: 50
milestone: v8.0
status: complete
parent_artifacts:
  - .planning/phases/50/CONTEXT.md
  - .planning/phases/50/PLAN.md
---

# Phase 50 — SUMMARY (SSRF)

## What shipped
- `OobDetector::ssrf()` (`kind:"ssrf"`, CWE-918, High) over the P49 spine: injects a minted
  collaborator URL (`http(s)://<host>/`, `//<host>/`, bare `<host>`) into forgery-prone params
  (`is_ssrf_param` substring match), plants through the harness, correlates in the drain.
- Confidence set AT CORRELATION time via `ConfidenceRule::ByProtocol` (P46) — **HTTP ⇒ Firm,
  DNS-only ⇒ Tentative**, never upgraded; the `PendingProbe` carries no hardcoded confidence.
- Out-of-scope vectors (cloud-metadata / gopher / DNS-rebinding) are NOT in the corpus; the scanner
  never resolves the callback host (only the collaborator observes it).
- `main.rs` registers it under `oast`; `tests/ssrf.rs` covers Firm/Tentative + param filter + negative
  control.

## Deviations
- None. SSRF is a thin, additive `OobDetector::ssrf()` over the P49 spine + the P46 ByProtocol mechanism.

## Records
```yaml
handoff:
  record_author: engineer
  accountable_owner: engineer
  id: p50-to-qa
  from: architect
  to: qa
  artifact: .planning/phases/50/SUMMARY.md
  intent: "P50 SSRF complete. HTTP=Firm / DNS-only=Tentative at correlation; forgery-prone param filter; negative control NotObserved. Default 352/0; oast 467/0."
  status: completed
```
