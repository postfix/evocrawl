---
author: architect
responsible: architect
phase: 50
milestone: v8.0
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
parent_artifacts:
  - .planning/ROADMAP.md
  - .planning/REQUIREMENTS.md
  - .planning/phases/49/SUMMARY.md
---

# Phase 50 — CONTEXT (SSRF)

## Phase contract
The canonical collaborator-callback SSRF family, additive over the P49 `OobDetector` spine: an
`OobDetector::ssrf()` (`kind:"ssrf"`, CWE-918) that injects a minted collaborator URL into
forgery-prone parameters and correlates the interaction. Confidence set AT CORRELATION time
(`[RT:m3]`): HTTP ⇒ `Firm`, DNS-only ⇒ `Tentative` — already carried by `ConfidenceRule::ByProtocol`
(P46) + the drain's `resolve`.

## Locked constraints / SCs (ROADMAP)
1. SSRF `Detector` injects a minted collaborator URL into forgery-prone params (url/dest/callback/
   webhook/image/render inputs) across shipped + v6 protocol loci; correlates. `kind:"ssrf"`, CWE-918.
2. `[RT:m3]` confidence at CORRELATION time in the drain (HTTP=Firm, DNS-only=Tentative); the
   `PendingProbe` carries `ByProtocol`, no hardcoded Firm.
3. Out-of-scope enforced: cloud-metadata (169.254.169.254) / gopher / DNS-rebinding NOT attempted; the
   scanner never follows a server redirect into an internal range, never resolves the payload domain.
4. Firing negative control: a param that echoes the URL but never fetches MUST NOT fire.
5. Read-safe + through the harness; default byte-unchanged; net-free deterministic (Mock + fixture).

## Design (derived)
`OobDetector::ssrf(pending, collaborator)` = `new("ssrf", 918, Severity::High,
ConfidenceRule::ByProtocol{http:Firm, dns:Tentative}, note, ssrf_primitives(), Some(is_ssrf_param),
…)`. `ssrf_primitives` = `http://<host>/`, `https://<host>/`, `//<host>/`, `<host>` (read-safe URL
forms). `is_ssrf_param` = case-insensitive substring match on forgery-prone param names. Out-of-scope
vectors simply NOT in the corpus (metadata/gopher/rebinding). The scanner never resolves the callback
host — only the collaborator observes it.

## Grounded seams
- `src/detect/blind_oob.rs` `OobDetector::new` + `param_filter` (P49 spine); `ConfidenceRule::ByProtocol`
  + drain `resolve` (P46).
- `src/main.rs` oast family registration; `tests/blind_oob.rs`/`oast_scaffold.rs` (Mock lifecycle pattern).

## Records
```yaml
gate_result:
  record_author: architect
  accountable_owner: architect
  id: G50-context
  kind: design_gate
  gates_subject: phase-50
  evaluator: architect
  verdict: pass
  status: accepted
  method:
    - "CONTEXT locked; no fork; SSRF is a thin OobDetector::ssrf() over the P49 spine + the P46 ByProtocol confidence-at-correlation mechanism; out-of-scope vectors omitted from the corpus."
```
