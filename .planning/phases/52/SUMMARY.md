---
author: architect
responsible: architect
phase: 52
milestone: v8.0
status: complete
parent_artifacts:
  - .planning/phases/52/CONTEXT.md
  - .planning/phases/52/PLAN.md
---

# Phase 52 — SUMMARY (Honest output, safety, determinism & close)

## What shipped
- **OUT-11 (verified + refined).** The 7 v8 finding kinds auto-serialize across JSON/NDJSON/SARIF via
  the generic `sarif::rule_for` (CWE/severity from the finding's own fields — zero per-kind code); the
  per-family `CapabilityStatus` table renders in every format (`inject_output` mechanism test). The
  canonical `[RT:M5]` drain mapping was made honest for the method-gated case: a policy-disabled probe
  now reports `PolicyBlocked` (was a misleading `NotObserved` "no injectable loci").
  - Code: `PendingRegistry` gains a `policy_blocked` map + `mark_policy_blocked`; `OobDetector::run`
    marks it on a `MethodDenied`/`DestructiveUrl` gate denial; `drain::reconciled_status` gains the
    priority `hit ⇒ Supported > planted ⇒ NotObserved > policy-blocked ⇒ PolicyBlocked > else
    NotObserved`, with 2 new unit tests + a strengthened `xxe_method_gated_without_allow_destructive`.
- **SEC-09 (re-asserted).** Probe send-monopoly (`sec_regression` 8/8) + the dedicated `src/oast/`
  carve-out (`oast_send_monopoly` 2/2) both FIRE under `--features oast,test-bypass`. Origin-lock
  (redirects off, client confined to `interactsh.rs`) + capture-only listener confirmed by code re-read.
- **BUILD-16 (verified).** Banned-dep-class matrix clean across `oast`/`oast-interactsh`/`oast-listener`
  (7/7 each); `Cargo.lock` unchanged + `oast_cfg_coverage` 2/2 (default byte-unchanged); net-free
  determinism suite green.
- **Docs.** README (new OAST section: family/kind/CWE table, `--oast-server`/`--oast-token`/
  `--oast-listen`/`--oast-poll-*` flags, XXE method-gate note, honest coverage, scope/consent/RoE) +
  docs/ARCHITECTURE.md (v8 subsystem section + feature-table rows).
- **Close.** Independent-pass security review PASSED (no High/Critical/Medium; 1 close-finding fixed,
  1 Info carried); MILESTONE-AUDIT = PASS (system re-read at HEAD).

## Verification (local, HEAD e1fe160 + close commits)
- default **352/0** (byte-unchanged); `--features oast` **475/0**; `oast-interactsh,oast-listener`
  **483/0**; `--features inject` (v7 regression) **430/0**.
- Gates: `oast_cfg_coverage` 2/2, `inject_cfg_coverage` 2/2, `oast_send_monopoly` 2/2, `sec_regression`
  8/8, `banned_dep_gate` 7/7 (×3 feature sets); send-monopoly + carve-out controls FIRE under
  `test-bypass`. Clippy: only pre-existing v7 `sarif.rs:171` (out of scope).

## Deviations from PLAN
- One code change beyond pure verification: the `PolicyBlocked` honesty refinement (step 2), surfaced
  by the close audit of the method-gated XXE path — an in-scope OUT-11/`[RT:M5]` correctness fix.

## Records
```yaml
handoff:
  record_author: engineer
  accountable_owner: engineer
  id: p52-close
  from: architect
  to: co-driver
  artifact: .planning/MILESTONE-AUDIT.md
  intent: "v8.0 CLOSED. 16/16 reqs; 7 blind/OOB families over an opt-in collaborator; default byte-unchanged; one gated chokepoint + one fireable carve-out; read-safe; honest coverage (PolicyBlocked for method-gated XXE). Security review PASSED (no High/Critical/Medium); MILESTONE-AUDIT PASS. default 352/0, oast 475/0, combo 483/0."
  status: completed
```
