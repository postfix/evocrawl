---
phase: 71
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: true
milestone: v12.0
requirements: [MULTISTEP-01, MULTISTEP-03, MULTISTEP-04, MULTISTEP-07]
---

# Phase 71 — Context (Discuss)

## Goal

The first real oracle family: **workflow-bypass** (step skip / replay / reorder).
Replaces the P70 reserved `workflow-bypass` detector with a REAL effect-witnessed
oracle over the promoted `ControlState::workflow_phase` + the P70 `Harness::replay_flow`
session-establishment door + the existing `inject_*` probe doors.

## Substrate consumed (P70, shipped d118be0)

- `src/detect/multistep/{mod,budget,coverage,reserved}.rs` — 6 reserved detectors,
  `FamilyBudgets` (all 6 partitions + `witness_budget`), `TaintChainRegistry`.
- `Harness::replay_flow` (MULTISTEP-02) — auth-transition-only orchestrator routing
  two existing-door calls through `inject_as_gated`.
- `ControlState::workflow_phase` — declared-only advisory, OUT of `state_id`.
- `FlowSource { Declared, SpecDerived }` + `DeclaredFlow { id, source }` carrier on
  `AttackSurface.declared_flows` (empty in P70).
- `Harness::observe` (rate-limited via reserved `witness_budget`).
- The mass_assignment effect-witness ladder precedent (inject canary → readback →
  persistence ⇒ Firm).

## Design forks resolved

### [FLAG:effect-witness-workflow] — RESOLVED

**The privileged-action effect signal**: after attempting a privileged step (skip/
replay/reorder), the oracle reads back a **state-bearing endpoint** (the step's
declared `witness.readback_url`) and checks whether the **unique probe marker**
surfaced there. The marker is the injected payload value — a deterministic counter-
based sentinel (`evoWF{counter}`). If the marker appears in the readback body, the
privileged action's side-effect is confirmed (Firm). This generalizes the
mass_assignment inject-canary-then-readback ladder verbatim.

Effect-witness ladder (MULTISTEP-07):
- **Step rejected** (non-2xx, e.g. 403 enforcing prerequisite) → **no finding**
  (correct enforcement — the negative control).
- **Step accepted** (2xx) + **no witness configured** → **Tentative**, `cwe: None`
  (acceptance-only; CWE-841 NOT emitted — effect not confirmed).
- **Step accepted** + **witness readback attempted, marker NOT found** → **Tentative**,
  `cwe: None` (readback-without-effect ⇒ Degraded; CWE-841 NOT emitted).
- **Step accepted** + **witness readback, marker FOUND** → **Firm**, `cwe: Some(841)`
  for skip/reorder; `cwe: Some(837)` for replay (CWE-841 emitted ONLY when the effect
  witness fires — the strict reading of MULTISTEP-07).

Recorded as `gate_result`: `effect_witness_workflow_resolved`.

### [FLAG:spec-derived-flows] — RESOLVED

**Declared-only default**: `FlowSource::Declared` is the only variant populated in
v12.0. `SpecDerived` exists on the enum (type-level anti-inference guard carries
from P70) but is NOT populated (deferred to v12.x per REQUIREMENTS.md "Future
Requirements"). The `--flows` JSON parser stamps `source: Declared` regardless of
any user-supplied `source` field (the JSON IS the provenance — BIZLOGIC-08 precedent).

Recorded as `gate_result`: `spec_derived_flows_declared_only`.

## Probe mechanics (MULTISTEP-03 / MULTISTEP-04)

Per [RT:replay-flow-not-generalizable-to-privileged-steps]:
- **replay_flow** is auth-transition-only (establishes pre-probe session state).
- **Privileged-step probes** use the EXISTING `Harness::inject` / `inject_as` /
  `inject_json` doors with the **baseline-authenticated identity** — NOT replay_flow.

The oracle builds a `Candidate` from each declared step (method + url + injectable
field locus) and probes through `harness.inject()`. The harness's `self.identity`
IS the baseline identity. The oracle does NOT call replay_flow itself (session
state is assumed established by the operator's auth config or the baseline identity).

- **SKIP** (MULTISTEP-03, CWE-841): for a privileged step with prerequisites, attempt
  the step directly WITHOUT completing any prerequisite. If accepted (2xx) →
  step-skip. Effect-witnessed for Firm.
- **REPLAY** (MULTISTEP-04, CWE-837): complete the step once (first submission
  accepted), then re-submit. If the second submission is ALSO accepted → replay
  (Single Unique Action violation). Effect-witnessed: readback shows the second
  marker (step executed twice).
- **REORDER** (MULTISTEP-04, CWE-841): attempt a step BEFORE its prerequisite. If
  accepted → reorder. Effect-witnessed for Firm.

## Budget discipline

- Each probe attempt spends one unit from the `workflow-bypass` PROBE partition
  (`FamilyBudgets::probe_budget("workflow-bypass")`).
- Each witness readback spends one unit from the `workflow-bypass` WITNESS partition
  (`FamilyBudgets::witness_budget("workflow-bypass")`) BEFORE calling
  `Harness::observe` (no new Harness door — [RT:observe-budget-free] option 2).
- Exhausted probe partition ⇒ remaining candidates Unassessed.
- Exhausted witness partition ⇒ skip readback, ship Tentative (honest).

## Send-monopoly discipline

- ZERO new `reqwest` / `.send(` / `.execute(` tokens in the multistep tree.
- Probes via `harness.inject()` (FormField / JsonBody locus through inject_as_gated).
- Witness readbacks via `harness.observe()`.
- The `sec_regression.rs` required-files list extends to `multistep/flows.rs` +
  `multistep/workflow.rs`.
- The `_multistep_bypass_direct_send` negative control carries from P70.

## Byte-unchanged proof

- ALL new code is `#[cfg(feature = "multistep")]`-gated (files under
  `src/detect/multistep/**` are inherently gated by the parent module).
- Edits to always-compiled files (cli.rs `--flows` flag, main.rs threading,
  surface.rs `DeclaredFlow` extension) are wholly `#[cfg(feature = "multistep")]`-gated.
- `RESERVED_FAMILY_CWES` drops `workflow-bypass` (→ 5 reserved chain-* entries) —
  `reserved_detectors()` returns 5; the real `WorkflowBypassDetector` registers
  separately. `MULTISTEP_FAMILIES` budget list stays 6 (all families need budget).
- `nm` cfg-coverage gate: `WorkflowBypassDetector` + `parse_flows` are new multistep-
  only symbols (absent in default rlib).

## Net-free fixture

An in-process multi-step flow fixture (login → cart → checkout → confirm):
- **VULNERABLE mode**: POST /checkout without cart → 200 + marker recorded in
  /orders; POST /confirm without checkout → 200; POST /checkout twice → both 200.
- **SECURE mode** (negative control): POST /checkout without cart → 403; no marker.

The fixture uses a shared `Arc<Mutex<Vec<String>>>` orders list; GET /orders returns
the markers. The oracle's effect witness reads /orders and checks for the probe
marker.

## Non-goals

- Source-to-sink chains (P72).
- SpecDerived flow population (v12.x).
- Race/TOCTOU (explicitly OUT of v12.0).
- Destructive-tier Firm-with-cleanup (v12.x).
