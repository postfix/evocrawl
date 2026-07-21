---
author: architect
responsible: architect
phase: 58
milestone: v9.0
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
parent_artifacts:
  - .planning/ROADMAP.md
  - .planning/phases/57/SUMMARY.md
---

# Phase 58 — CONTEXT (Mass-assignment)

## Phase contract
The effect-witnessed, destructive-gated differentiator — extra protected-field injection confirmed
*effective* via a readback. Replace the `mass-assignment` reserved detector (the last family).
(MASSASGN-01, CWE-915)

## Locked SCs (ROADMAP P58)
1. Inject an extra protected field (role/isAdmin/price/owner-id) into a JSON body via `inject_json` /
   `Locus::JsonBody` (method-gated; NOT `inject_json_read*`, [RT:locus]) and confirm it is **effective**
   via a readback/privilege-effect witness (change observable ⇒ Firm; userC-triad honesty — no High
   without an enforcement witness). `kind:"mass-assignment"`, CWE-915.
2. Reflection-only (echoed but no privilege effect) ⇒ Degraded (kills the classic FP); write-bearing
   confirm stays behind the method+destructive gate.
3. Firing negative control (an endpoint that ignores unknown fields MUST NOT fire); honest coverage
   (Unavailable when no JSON-body surface / no relational identities). Net-free fixture.
4. [RT:plan] ground the v5 relation.rs differential + userC-triad witness reuse.

## Design (derived from HEAD)
- **Candidate source:** `surface.rest_operations` (proto) that are mutating + have a JSON request body;
  concrete paths only (skip unfilled `{…}` templates). One `Locus::JsonBody{base:"{}", path:[field]}`
  candidate per (op × protected field).
- **The write** rides `harness.inject` (JsonBody → the method-gated `inject_json` path, [RT:locus]) with
  a UNIQUE canary value. Intrinsically destructive ⇒ **method-gated**: without `--allow-destructive` the
  probe is denied ⇒ `PolicyBlocked` (honest, never a false clean).
- **The effect witness** (the FP-killer): after an accepted write, read the resource back
  (`harness.observe` — GET the same URL for PUT/PATCH, or the `Location` for POST). Canary **persisted**
  in the readback ⇒ **Firm/High** (effective — a real enforcement witness, [RT:sev]). Canary only echoed
  in the write response but NOT persisted ⇒ **Degraded** (reflection-only). Field dropped ⇒ no fire.
- **Honesty:** the v5 userC-triad multi-identity privilege-effect witness is the STRONGER form; P58 ships
  the persistence-readback witness (an attacker-set protected field that STICKS is the vuln); the
  multi-identity strengthening is available/deferred. Unique canary = the random-label FP guard.

## Records
```yaml
gate_result:
  record_author: architect
  accountable_owner: architect
  id: G58-context
  kind: design_gate
  gates_subject: phase-58
  evaluator: architect
  verdict: pass
  status: accepted
  method:
    - "CONTEXT locked. Extra-field injection via method-gated harness.inject (JsonBody, [RT:locus]); effect witnessed by a readback (observe) — persistence ⇒ Firm/High, reflection-only ⇒ Degraded (FP-killer), method-gated-off ⇒ PolicyBlocked. Candidate source = mutating JSON rest_operations (concrete paths). Unique-canary FP guard; ignoring-endpoint negative control. Persistence-readback is the enforcement witness ([RT:sev]); userC-triad multi-identity is the stronger deferred form. No design fork."
```
