---
author: architect
responsible: architect
phase: 49
milestone: v8.0
status: complete
parent_artifacts:
  - .planning/phases/49/CONTEXT.md
  - .planning/phases/49/PLAN.md
---

# Phase 49 — SUMMARY (OOB blind SQLi + cmdi)

## What shipped
- `src/detect/blind_oob.rs` (oast-gated) — the generic collaborator-correlated `OobDetector`
  productionizing the P46 `MockOobDetector` pattern: `sqli_oob()` (`sqli-blind-oob`, CWE-89, High) +
  `cmdi_oob()` (`cmdi-blind-oob`, CWE-78, Critical). `run()` mints a token, embeds the callback host
  in a read-safe payload, plants THROUGH `harness.inject`, records a `PendingProbe`, returns
  `Ok(vec![])`; `drain_and_correlate` (P46) confirms out of band (`Fixed(Firm)` confidence). No
  collaborator ⇒ nothing planted ⇒ `Unavailable`. The shared `new()` + `param_filter` seam is the
  P50 SSRF / P51 XXE+RFI spine.
- Read-safe corpus: Oracle `UTL_INADDR`/`UTL_HTTP`, MSSQL `xp_dirtree` UNC, MySQL `LOAD_FILE` UNC;
  cmdi `nslookup`/`curl` via `;`/`$()`/backtick/`|`. Destructive (`INTO OUTFILE`/`COPY PROGRAM`/
  `xp_cmdshell`) omitted (deferred behind `allow_destructive`) — enforced by a unit test.
- `main.rs` registers both under `oast` with `oast_pending`+`oast_collaborator` clones;
  `tests/blind_oob.rs` net-free lifecycle; `OobDetector` added to cfg-coverage markers.

## Deviations
- None. Read-safe OOB SQLi is DBMS-specific and narrow; engines without a read-safe OOB primitive are
  honestly `Unavailable` via the drain (no hit) — consistent with SQLI-03.

## Records
```yaml
handoff:
  record_author: engineer
  accountable_owner: engineer
  id: p49-to-qa
  from: architect
  to: qa
  artifact: .planning/phases/49/SUMMARY.md
  intent: "P49 OOB blind SQLi+cmdi complete. Generic OobDetector plant->correlate; read-safe corpus (unit-enforced); Mock lifecycle 3 legs green. Default 352/0; oast 463/0."
  status: completed
```
