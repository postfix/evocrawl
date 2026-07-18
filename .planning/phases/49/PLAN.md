---
author: architect
responsible: architect
phase: 49
milestone: v8.0
status: complete
parent_artifacts:
  - .planning/phases/49/CONTEXT.md
---

# Phase 49 — PLAN (OOB blind SQLi + cmdi)

- `src/detect/blind_oob.rs` (oast-gated): generic `OobDetector { name, cwe, severity, confidence,
  note, primitives: Vec<fn(&str)->String>, param_filter, pending: Arc<PendingRegistry>, collaborator:
  Option<Arc<dyn Collaborator>>, budgets, seen, obs }` + `sqli_oob()`/`cmdi_oob()` + shared `new()`
  (also the P50/P51 spine). `run()`: param-filter → dedup → no-collaborator-noop → per-primitive
  mint+plant-through-harness+record `PendingProbe` → `Ok(vec![])`. `family_coverage` provisional
  (drain reconciles). Read-safe corpus (Oracle UTL_INADDR/UTL_HTTP, MSSQL xp_dirtree UNC, MySQL
  LOAD_FILE UNC; cmdi nslookup/curl); destructive omitted.
- `detect/mod.rs` module decl; `main.rs` registers `sqli_oob`/`cmdi_oob` under `oast` with
  `oast_pending.clone()` + `oast_collaborator.clone()`.
- `tests/blind_oob.rs` (net-free Mock): fires (sqli+cmdi), NotObserved (empty inbox), Unavailable
  (no collaborator). `blind_oob` unit test: read-safe corpus. `OobDetector` added to cfg-coverage markers.

## Verification
Lifecycle 3 legs (Mock); read-safe corpus unit; cfg-coverage; default byte-unchanged; send-monopoly
(harness.inject only); oast suite green.
