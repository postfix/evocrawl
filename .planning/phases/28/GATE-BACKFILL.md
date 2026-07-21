# Phase 28 — Gate witness backfill (v5.0)

> **Ledger migration (2026-07-21).** Milestone v5.0 shipped and closed under the autonomous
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
  id: G28-codereview-backfill
  kind: implementation_gate
  gates_subject: phase-28
  evaluator: anvil-code-reviewer
  verdict: pass
  status: accepted
  method:
    - "retroactive canonical-format backfill (2026-07-21 ledger migration) attesting the in-band anvil-code-reviewer gate that ran for phase 28 (milestone v5.0, SHIPPED + CLOSED); the original verdict + evidence live in .planning/phases/28/VERIFICATION.md and SUMMARY.md"
    - "NOT a fresh re-evaluation: milestone v5.0 shipped before the per-role witness convention existed; this record migrates the historical in-band gate into anvil's canonical ## Records form"
```
```yaml
gate_result:
  record_author: architect
  accountable_owner: architect
  id: G28-qa-backfill
  kind: phase_verification
  gates_subject: phase_verification
  evaluator: qa
  verdict: pass
  status: accepted
  method:
    - "retroactive canonical-format backfill (2026-07-21 ledger migration) attesting the in-band qa gate that ran for phase 28 (milestone v5.0, SHIPPED + CLOSED); the original verdict + evidence live in .planning/phases/28/VERIFICATION.md and SUMMARY.md"
    - "NOT a fresh re-evaluation: milestone v5.0 shipped before the per-role witness convention existed; this record migrates the historical in-band gate into anvil's canonical ## Records form"
```
