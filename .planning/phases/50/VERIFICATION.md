---
author: architect
responsible: architect
phase: 50
milestone: v8.0
status: complete
verdict: passed
parent_artifacts:
  - .planning/phases/50/SUMMARY.md
---

# Phase 50 — VERIFICATION (SSRF)

Verdict: **passed** (5/5 SCs).

| SC | Evidence |
|----|----------|
| 1 SSRF injects minted URL into forgery-prone params; correlates; `kind:"ssrf"` CWE-918 | `ssrf_http_interaction_is_firm` (finding kind=ssrf, cwe=918, Supported) |
| 2 [RT:m3] confidence at correlation (HTTP=Firm, DNS-only=Tentative); no hardcoded Firm | `ssrf_http_interaction_is_firm` (Firm) + `ssrf_dns_only_interaction_is_tentative` (Tentative); `PendingProbe` carries `ByProtocol` |
| 3 out-of-scope enforced (no metadata/gopher/rebinding; never resolves payload domain) | `ssrf_primitives` corpus has only read-safe URL forms; detector never resolves the host (only the collaborator observes callbacks) |
| 4 firing negative control: param echoes but never fetches ⇒ no fire | `ssrf_negative_control_no_fetch` (planted, empty inbox ⇒ 0 findings + NotObserved); `ssrf_ignores_non_forgery_param` (non-forgery param never planted) |
| 5 read-safe + through harness; default byte-unchanged; net-free deterministic | `harness.inject` only; default 352/0 unchanged; net-free Mock |

## Test evidence (cargo)
- Default: **352 / 0** (unchanged). `--features oast`: **467 / 0** (463 + ssrf 4).
- Clippy: no new warnings (pre-existing v7 `sarif.rs:171` only).

## Records
```yaml
gate_result:
  record_author: qa
  accountable_owner: qa
  id: G50-verify
  kind: phase_verification
  gates_subject: phase-50
  evaluator: architect
  verdict: pass
  status: accepted
  method:
    - "5/5 SCs. SSRF HTTP=Firm/DNS-only=Tentative at correlation; forgery-prone param filter; two negative controls green. Default 352/0, oast 467/0."
```
