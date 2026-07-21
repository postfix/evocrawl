---
author: architect
responsible: architect
phase: 59
milestone: v9.0
phase_type: milestone_close
hard_bar: true
security_relevant: true
design_fork: false
parent_artifacts:
  - .planning/ROADMAP.md
  - .planning/phases/58/SUMMARY.md
---

# Phase 59 — CONTEXT (Honest output, safety, determinism & close)

## Phase contract
Render honest per-family coverage across all formats, prove the guardrails at the locally-provable bar,
run the net-free determinism suite + refresh scope/consent/RoE docs, and close v9.0 (security review +
MILESTONE-AUDIT). (OUT-12, SEC-10, BUILD-18)

## Locked SCs (ROADMAP P59)
1. OUT-12: v9 findings + per-family `CapabilityStatus` table serialize across JSON/NDJSON/SARIF 2.1.0 via
   the shipped `rule_for` auto-derivation (8 kinds/CWEs); Unavailable/Degraded/PolicyBlocked/NotObserved
   never silently omitted; no secret material (SEC-02).
2. SEC-10: the `detect`/`evo` send-monopoly source-scan covers `authvuln/**` by construction + a firing
   negative control (grandchild) + a destructive-oracle-probe control; a credential-hygiene test asserts
   no token/cookie/secret reaches any finding/log.
3. BUILD-17 re-verified: default musl binary byte-unchanged (nm cfg-coverage + `cargo tree -e no-dev`
   unchanged); banned-dep matrix over the `authvuln` graph PASSes; the ring fork keeps the default graph
   untouched.
4. BUILD-18: a deterministic, net-free suite covers every oracle path with a firing negative control per
   family; the `authvuln` set builds+tests green; docs (README + ARCHITECTURE) refreshed (six families,
   `--scan` names, kinds/CWEs, honest-coverage, scope/consent/RoE); reproducible release (CI).
5. Independent security review + MILESTONE-AUDIT both PASS; MILESTONES.md updated; docs refreshed.

## Design (mostly verification + docs + close)
The output/coverage mechanisms are SHIPPED (v7/v8): `sarif::rule_for` auto-derives per-kind rules
generically; `run_scan` threads `family_coverage` under `#[cfg(inject)]` (authvuln⇒inject); the SARIF
`evocrawl/family_coverage` property renders it. So OUT-12 rides the identical path — the P59 work is a
test proving it end-to-end for the 8 v9 kinds + a consolidated SEC-10 credential-hygiene test running the
real detectors and asserting the secrets are absent from all three output formats. BUILD-17/BUILD-18 are
re-runs of the already-green gates. Docs + close are new authored artifacts.

## Records
```yaml
gate_result:
  record_author: architect
  accountable_owner: architect
  id: G59-context
  kind: design_gate
  gates_subject: phase-59
  evaluator: architect
  verdict: pass
  status: accepted
  method:
    - "CONTEXT locked. OUT-12 rides the shipped rule_for + FamilyCoverage path (test proves 8 v9 kinds + coverage in JSON/NDJSON/SARIF). SEC-10 = grandchild send-monopoly control (P53) + credential-hygiene tests (real detectors, distinctive secrets absent from all formats) + destructive-gate control (P58). BUILD-17/18 re-verify green gates. Docs refreshed (README + ARCHITECTURE). Close = security review + MILESTONE-AUDIT."
```
