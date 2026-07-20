# Phase 71 — Plan (Workflow-bypass oracles: step skip/replay/reorder)

**Goal:** Replace the P70 reserved `workflow-bypass` detector with a REAL effect-witnessed oracle
delivering MULTISTEP-01/03/04/07.

## Requirements → tasks

| Req | Task |
|-----|------|
| MULTISTEP-01 | `--flows <path>` JSON flag + `parse_flows()` parser → `DeclaredFlow`/`Step`/`FlowVariant`/`WitnessSpec` model. Declared-only; invalid-rejected. |
| MULTISTEP-03 | `WorkflowBypassDetector` SKIP probe: attempt privileged step without prerequisite via `Harness::inject`; effect-witnessed via `Harness::observe`; CWE-841. |
| MULTISTEP-04 | REPLAY probe (CWE-837) + REORDER probe (CWE-841), both effect-witnessed. |
| MULTISTEP-07 | Effect-witness honesty ladder: rejected⇒no-finding; accepted+no-witness⇒Tentative(cwe:None); readback-without-effect⇒Tentative(cwe:None); effect-confirmed⇒Firm(cwe:Some). Firing negative controls. |

## Files

### New
- `src/detect/multistep/flows.rs` — `parse_flows()` parser (18 unit tests).
- `src/detect/multistep/workflow.rs` — `WorkflowBypassDetector` oracle.
- `tests/multistep_workflow.rs` — 9 net-free integration tests.

### Modified (all `#[cfg(feature="multistep")]`-gated)
- `src/surface.rs` — extend `DeclaredFlow` with `steps`/`variants`; add `Step`/`WitnessSpec`/`FlowVariant`.
- `src/detect/multistep/mod.rs` — add `pub mod flows/workflow`; re-export `parse_flows`/`WorkflowBypassDetector`.
- `src/detect/multistep/reserved.rs` — drop `workflow-bypass` from `RESERVED_FAMILY_CWES` (→5 chain-*).
- `src/cli.rs` — add `--flows <path>` flag.
- `src/main.rs` — thread `--flows` parse into `declared_flows`; register `WorkflowBypassDetector`.
- `tests/sec_regression.rs` — add `multistep/flows.rs` + `multistep/workflow.rs` to required-files.
- `tests/multistep_cfg_coverage.rs` — add `WorkflowBypassDetector` + `parse_flows` to nm markers.
- `tests/multistep_foundation.rs` — update 6→5 reserved detector assertions.

## Probe mechanics

1. `candidates()` stores flows + seed; emits one candidate per (flow × privileged step × probe-kind).
2. `run()` decodes the candidate, looks up the Step (witness config), spends one probe unit.
3. **SKIP**: `harness.inject(step, marker)` → if accepted, `harness.observe(witness_url)` → marker found?
4. **REPLAY**: inject twice (marker1, marker2) → if both accepted, observe → marker2 found?
5. **REORDER**: inject before prerequisite → if accepted, observe → marker found?
6. Effect-witness ladder (shared `emit_finding`): Firm(CWE) only on marker-in-readback.

## Budget discipline
- Probe: `FamilyBudgets::probe_budget("workflow-bypass")` — 1 per candidate.
- Witness: `FamilyBudgets::witness_budget("workflow-bypass")` — 1 before each `observe`.
- Exhausted probe ⇒ Unassessed; exhausted witness ⇒ Tentative (honest).

## Send-monopoly
- Probes: `Harness::inject` (FormField/JsonBody locus → inject_as_gated).
- Witness: `Harness::observe` (GET readback).
- ZERO new `reqwest`/`.send` tokens. Existing sec_regression covers new files.

## Gate results (at close)
- `gate_result: effect_witness_workflow_resolved` — readback marker surfacing confirms side-effect.
- `gate_result: spec_derived_flows_declared_only` — Declared only in v12; SpecDerived deferred.
