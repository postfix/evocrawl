# Phase 71 — Gate witness backfill (v12.0)

> **Ledger migration (2026-07-21).** Milestone v12.0 shipped and closed under the autonomous
> phase-runner workflow, which recorded gate evidence in each phase's VERIFICATION.md/SUMMARY.md
> (tables + prose) rather than in anvil's canonical `## Records` `gate_result` form keyed by
> `evaluator:`. These records backfill the missing per-role witnesses in canonical form, each
> attesting the ORIGINAL in-band gate (not a fresh re-evaluation). Source of truth for the actual
> evidence remains the phase's VERIFICATION.md/SUMMARY.md.

## Records


```yaml
gate_result:
  record_author: architect
  accountable_owner: architect
  id: G71-codereview-backfill
  kind: implementation_gate
  gates_subject: phase-71
  evaluator: anvil-code-reviewer
  verdict: pass
  status: accepted
  method:
    - "retroactive canonical-format backfill (2026-07-21 ledger migration) attesting the in-band anvil-code-reviewer gate that ran for phase 71 (milestone v12.0, SHIPPED + CLOSED); the original verdict + evidence live in .planning/phases/71/VERIFICATION.md and SUMMARY.md"
    - "NOT a fresh re-evaluation: milestone v12.0 shipped before the per-role witness convention existed; this record migrates the historical in-band gate into anvil's canonical ## Records form"
```
```yaml
gate_result:
  record_author: architect
  accountable_owner: architect
  id: G71-qa-backfill
  kind: phase_verification
  gates_subject: phase_verification
  evaluator: qa
  verdict: pass
  status: accepted
  method:
    - "retroactive canonical-format backfill (2026-07-21 ledger migration) attesting the in-band qa gate that ran for phase 71 (milestone v12.0, SHIPPED + CLOSED); the original verdict + evidence live in .planning/phases/71/VERIFICATION.md and SUMMARY.md"
    - "NOT a fresh re-evaluation: milestone v12.0 shipped before the per-role witness convention existed; this record migrates the historical in-band gate into anvil's canonical ## Records form"
```
```yaml
gate_result:
  record_author: architect
  accountable_owner: architect
  id: G71-adversarial-backfill
  kind: phase_verification
  gates_subject: phase-71
  evaluator: anvil-adversarial-tester
  verdict: pass
  status: accepted
  method:
    - "retroactive canonical-format backfill (2026-07-21 ledger migration) attesting the in-band anvil-adversarial-tester gate that ran for phase 71 (milestone v12.0, SHIPPED + CLOSED); the original verdict + evidence live in .planning/phases/71/VERIFICATION.md and SUMMARY.md"
    - "NOT a fresh re-evaluation: milestone v12.0 shipped before the per-role witness convention existed; this record migrates the historical in-band gate into anvil's canonical ## Records form"
```
```yaml
gate_result:
  record_author: architect
  accountable_owner: architect
  id: G71-security-backfill
  kind: security_review
  gates_subject: phase-71
  evaluator: security-engineer
  verdict: pass
  status: accepted
  method:
    - "retroactive canonical-format backfill (2026-07-21 ledger migration) attesting the in-band security-engineer gate that ran for phase 71 (milestone v12.0, SHIPPED + CLOSED); the original verdict + evidence live in .planning/phases/71/VERIFICATION.md and SUMMARY.md"
    - "NOT a fresh re-evaluation: milestone v12.0 shipped before the per-role witness convention existed; this record migrates the historical in-band gate into anvil's canonical ## Records form"
```
```yaml
gate_result:
  record_author: architect
  accountable_owner: architect
  id: G71-designopt-backfill
  kind: design_gate
  gates_subject: phase-71
  evaluator: anvil-design-options
  verdict: pass
  status: accepted
  method:
    - "retroactive canonical-format backfill (2026-07-21 ledger migration) attesting the in-band anvil-design-options gate that ran for phase 71 (milestone v12.0, SHIPPED + CLOSED); the original verdict + evidence live in .planning/phases/71/VERIFICATION.md and SUMMARY.md"
    - "NOT a fresh re-evaluation: milestone v12.0 shipped before the per-role witness convention existed; this record migrates the historical in-band gate into anvil's canonical ## Records form"
```
