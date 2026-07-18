---
author: architect
responsible: architect
phase: 58
milestone: v9.0
status: complete
parent_artifacts:
  - .planning/phases/58/CONTEXT.md
---

# Phase 58 — PLAN (Mass-assignment)

## Steps
1. `src/detect/authvuln/mass_assignment.rs` (`MassAssignmentDetector`): candidates from mutating JSON
   `rest_operations` (concrete paths) × PROTECTED_FIELDS → `Locus::JsonBody{base:"{}", path:[field]}`;
   run = method-gated `harness.inject` write with a unique canary (MethodDenied ⇒ PolicyBlocked) →
   readback (`observe` same URL for PUT/PATCH, Location for POST) → persisted ⇒ Firm/High, reflected-only
   ⇒ Degraded, ignored ⇒ no fire; honest coverage.
2. Wire mod.rs; empty the reserved list (all six families implemented; keep the pattern) + update reserved
   tests; register MassAssignmentDetector in main.rs.
3. `tests/authvuln_massassign.rs` net-free STATEFUL fixtures: persisted⇒Firm, reflection-only⇒Degraded,
   ignoring-endpoint⇒no fire, gate-off⇒PolicyBlocked, no-surface⇒Unavailable.
4. Gates: default 357/0 byte-unchanged; authvuln suite green; send-monopoly green + fires; nm
   cfg-coverage; banned-dep.

## Acceptance (observable)
- mass-assignment real detector `--scan mass-assignment`-selectable; persisted extra field Firm/High/915;
  reflection-only Degraded (FP-killer); ignoring-endpoint negative control no-fire; write method-gated
  (PolicyBlocked without --allow-destructive); Unavailable without a JSON surface; net-free; default
  byte-unchanged; all gates green; reserved list now empty (all families implemented).
