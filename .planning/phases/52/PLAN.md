---
author: architect
responsible: architect
phase: 52
milestone: v8.0
status: complete
parent_artifacts:
  - .planning/phases/52/CONTEXT.md
---

# Phase 52 — PLAN (Honest output, safety, determinism & close)

## Steps
1. OUT-11: confirm `sarif::rule_for` auto-derives the 7 v8 kinds' rules+CWE generically; confirm the
   per-family coverage table renders in JSON/NDJSON/SARIF (`inject_output` mechanism test); make the
   canonical `[RT:M5]` mapping honest for the method-gated XXE case (add `PolicyBlocked`).
2. Code: `PendingRegistry` gains a policy-blocked signal; `OobDetector::run` marks it on a
   method/destructive gate denial; `drain::reconciled_status` reports `PolicyBlocked` (priority
   hit>planted>policy-blocked>no-loci) with unit tests + a strengthened XXE method-gate test.
3. SEC-09: re-run the probe send-monopoly (`sec_regression`) + `src/oast/` carve-out
   (`oast_send_monopoly`), both under `test-bypass` to prove they FIRE; confirm origin-lock (redirects
   off, confined to `interactsh.rs`) + capture-only listener by code re-read.
4. BUILD-16: banned-dep matrix across oast/oast-interactsh/oast-listener; confirm `Cargo.lock`
   unchanged + cfg-coverage green (byte-unchanged default); net-free determinism suite green.
5. Docs: README + docs/ARCHITECTURE.md — OAST families/kinds/CWEs, collaborator CLI flags, feature
   flags, scope/consent/RoE note.
6. Close: security review (no High/Critical) + MILESTONE-AUDIT (system re-read) + STATE/MILESTONES.

## Acceptance (observable)
- v8 kinds serialize with correct CWE in all three formats; canonical mapping test-enforced incl.
  PolicyBlocked; all send-monopoly + carve-out + banned-dep + cfg-coverage gates green (controls fire);
  default byte-unchanged; docs refreshed; security review + MILESTONE-AUDIT = PASS.
