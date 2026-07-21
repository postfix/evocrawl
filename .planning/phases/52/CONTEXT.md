---
author: architect
responsible: architect
phase: 52
milestone: v8.0
phase_type: milestone_close
hard_bar: true
security_relevant: true
design_fork: false
parent_artifacts:
  - .planning/ROADMAP.md
  - .planning/REQUIREMENTS.md
  - .planning/phases/51/SUMMARY.md
---

# Phase 52 — CONTEXT (Honest output, safety, determinism & close)

## Phase contract
Render the honest per-family coverage across all output formats, prove the guardrails at the
locally-provable bar, run the determinism suite + refresh scope/consent/RoE docs, and close v8.0 with a
security review + MILESTONE-AUDIT.

## Locked constraints / SCs (ROADMAP)
1. OUT-11: v8 findings + per-family coverage serialize across JSON/NDJSON/SARIF; each family emits
   kind+severity+CWE (auto-derived SARIF rule); the `CapabilityStatus` table renders in every format
   under the ONE canonical `[RT:M5]` mapping (no-collaborator/feature-absent/unsupported ⇒ Unavailable;
   fired-no-hit ⇒ NotObserved; PolicyBlocked only for a policy-disabled probe) — test-enforced.
2. SEC-09: oracle egress read-safe + origin-scoped; collaborator origin-locked; listener capture-only;
   the dedicated `src/oast/` carve-out gate re-asserted fireable AND the probe send-monopoly green; a
   firing negative control on a destructive/direct-send oracle probe AND on a rogue `src/oast/` client.
3. Local byte-unchanged: default `cargo tree` graph unchanged + no new crate + cfg-coverage green.
   CI-only: binary-hash / ldd / reproducible-release.
4. BUILD-16: banned-dep matrix (class absent) across oast/oast-interactsh/oast-listener; net-free
   determinism suite green; all three feature sets build+test green; reproducible release (CI).
5. Docs refreshed: OAST features + `--oast-server`/token config + new `--scan` family names + new
   finding kinds/CWEs + explicit scope/consent/RoE note.
6. Independent security review PASSES (no High/Critical) + MILESTONE-AUDIT (system re-read) = PASS.

## Design (derived)
Mostly verification + docs + close. The output/coverage mechanisms shipped in v7/P46: `sarif::rule_for`
auto-derives per-kind rules generically; the drain's canonical `[RT:M5]` mapping owns family coverage.
The one CODE refinement this phase surfaces: method-gated XXE (POST without allow_destructive) must
report the honest `PolicyBlocked`, not a misleading `NotObserved` "no injectable loci" — a policy-
disabled probe per `[RT:M5]` (shipped WS-oracle precedent).

## Records
```yaml
gate_result:
  record_author: architect
  accountable_owner: architect
  id: G52-context
  kind: design_gate
  gates_subject: phase-52
  evaluator: architect
  verdict: pass
  status: accepted
  method:
    - "CONTEXT locked. Close phase: verify OUT-11 (generic serialization + canonical mapping), SEC-09 (carve-out + send-monopoly fire), BUILD-16 (banned-dep matrix + determinism), refresh docs, security review + MILESTONE-AUDIT. One code refinement: method-gated XXE ⇒ honest PolicyBlocked."
```
