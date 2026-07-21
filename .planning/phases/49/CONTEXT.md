---
author: architect
responsible: architect
phase: 49
milestone: v8.0
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
parent_artifacts:
  - .planning/ROADMAP.md
  - .planning/REQUIREMENTS.md
  - .planning/phases/46/SUMMARY.md
  - .planning/phases/48/SUMMARY.md
---

# Phase 49 — CONTEXT (OOB blind SQLi + cmdi)

## Phase contract
The first collaborator-correlated OOB families, additive over the P48 clients + P46 drain: a generic
`OobDetector` (`src/detect/blind_oob.rs`, oast-gated) carrying `sqli-blind-oob` (CWE-89) + `cmdi-blind-oob`
(CWE-78). Each `run()` mints a token, embeds the callback host in a **read-safe** per-engine payload,
plants it THROUGH the harness, records a `PendingProbe`, returns `Ok(vec![])`; the drain correlates.

## Locked constraints
1. Read-safe primitives ONLY (SQLI-03/CMDI-03): destructive variants (`INTO OUTFILE`, `COPY PROGRAM`,
   `xp_cmdshell`, data-exfil substitution) NOT in the corpus (deferred behind `allow_destructive`).
2. Every probe through `harness.inject` (send-monopoly green, zero new token); reserved budget.
3. Register-always; no collaborator ⇒ `Unavailable`; planted-no-hit ⇒ `NotObserved`; hit ⇒
   `Finding`+`Supported` (confidence `Fixed(Firm)` — a correlated OOB callback is strong). The scanner
   never resolves the payload domain itself (only the collaborator observes callbacks).
4. Engines without a read-safe OOB primitive ⇒ `Unavailable` (honest).
5. Default byte-unchanged; net-free deterministic (MockCollaborator scripted inbox for positive+negative).

## Success criteria (ROADMAP)
1. OOB SQLi `Detector` (read-safe per-DBMS OOB primitive + token, plant→record→drain-correlate;
   destructive deferred); `kind:"sqli-blind-oob"` CWE-89.
2. OOB cmdi `Detector` (read-safe `nslookup`/`curl` callback via `$()`/backtick/`;`); `kind:"cmdi-blind-oob"` CWE-78.
3. Firing negative controls: no interaction ⇒ no finding + honest `NotObserved`; Mock drives positive+negative.
4. Read-safe + through harness; reserved budget; scanner never resolves the payload domain.
5. Default byte-unchanged (cfg-coverage green); family tests net-free + deterministic (Mock).

## Grounded seams
- `src/oast/pending.rs` PendingRegistry/PendingProbe/ConfidenceRule; `src/oast/mod.rs` Collaborator/MintedToken.
- `src/detect/blind_time.rs` (generic-detector template); `src/detect/cmdi.rs` (family template).
- `tests/oast_scaffold.rs` MockOobDetector pattern (the exact shape this productionizes).
- `src/main.rs` oast detector-registration block + `oast_pending`/`oast_collaborator` (P46/P48).

## Records
```yaml
gate_result:
  record_author: architect
  accountable_owner: architect
  id: G49-context
  kind: design_gate
  gates_subject: phase-49
  evaluator: architect
  verdict: pass
  status: accepted
  method:
    - "CONTEXT locked; no fork; generic OobDetector productionizes the P46 MockOobDetector pattern; read-safe corpus only, destructive deferred."
```
