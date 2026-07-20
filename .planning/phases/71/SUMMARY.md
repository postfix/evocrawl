# Phase 71 — SUMMARY

**Phase:** Workflow-bypass oracles (step skip / replay / reorder)
**Requirements:** MULTISTEP-01, MULTISTEP-03, MULTISTEP-04, MULTISTEP-07
**Verdict:** ✅ PASSED — all gates green, real oracle code, no stubs.

## What landed

### MULTISTEP-01 — `--flows <path>` JSON declaration parsing
- **`src/surface.rs`**: extended `DeclaredFlow` carrier with `steps: Vec<Step>` + `variants:
  Vec<FlowVariant>`; added `Step` (id/order/method/url/field/body/privileged/prerequisites/
  auth_transition/witness), `WitnessSpec` (readback_url), `FlowVariant` (id/steps). All
  `#[cfg(feature="multistep")]`-gated; owned `String` only (RT:B1, `AttackSurface` keeps `Eq`).
- **`src/detect/multistep/flows.rs`** (new): `parse_flows(json) -> Result<Vec<DeclaredFlow>,
  ParseError>` — pure parse, NO I/O. Stamps `source: Declared` regardless of user input
  (provenance honesty — the JSON IS the declaration). 18 unit tests covering all valid shapes +
  12 rejection paths (missing fields, duplicate ids, non-existent prerequisites, privileged-without-
  prerequisites, malformed JSON, etc.). Deterministic output (sorted by flow id; steps by order).
- **`src/cli.rs`**: `--flows <path>` flag on `Command::Scan` (multistep-gated).
- **`src/main.rs`**: threads `--flows` parse into `surface.declared_flows` with clear error on
  invalid declarations (fail-fast, never silent drop). Mirrors the `--invariants` precedent.

### MULTISTEP-03 — step-SKIP oracle (CWE-841)
- **`src/detect/multistep/workflow.rs`** (new): `WorkflowBypassDetector` — replaces the P70 reserved
  `workflow-bypass` detector with a REAL oracle.
- **SKIP probe**: for a privileged step with prerequisites, attempts the step directly WITHOUT
  completing any prerequisite via `Harness::inject` (the EXISTING door — NOT `replay_flow`, per
  [RT:replay-flow-not-generalizable]). If accepted (2xx) → step-skip signal. Effect-witnessed:
  reads back the declared `witness.readback_url` via `Harness::observe` (rate-limited by
  `witness_budget`); if the probe marker surfaces → Firm (CWE-841 emitted). If accepted but marker
  absent → Tentative (cwe: None — Degraded). If rejected → no finding (negative control).

### MULTISTEP-04 — step-REPLAY (CWE-837) + step-REORDER (CWE-841)
- **REPLAY probe**: completes the step once (first marker), then re-submits (second marker). If
  BOTH accepted → Single Unique Action violation (CWE-837). Effect-witnessed: readback shows the
  second marker → Firm.
- **REORDER probe**: attempts a step before its prerequisite. If accepted → out-of-order violation
  (CWE-841). Effect-witnessed for Firm.

### MULTISTEP-07 — effect-witness honesty
- **The ladder** (shared `emit_finding` + `tentative_finding` helpers):
  - Step rejected (non-2xx) → **no finding** (correct enforcement — the negative control).
  - Step accepted + no witness configured → **Tentative**, `cwe: None`.
  - Step accepted + witness readback attempted, marker NOT found → **Tentative**, `cwe: None`
    (Degraded — CWE-841 NOT emitted).
  - Step accepted + witness readback, marker FOUND → **Firm**, `cwe: Some(841/837)` (CWE-841
    emitted ONLY when the effect witness fires).
- **Firing negative controls** (9 net-free integration tests in `tests/multistep_workflow.rs`):
  - VULNERABLE fixture: SKIP/REPLAY/REORDER fire Firm with CWE.
  - SECURE fixture (negative control): all probes rejected (403/409) → no findings.
  - Accepts-but-no-effect fixture: Tentative, cwe: None.
  - Acceptance matrix: Firm⇒has-CWE; Tentative⇒no-CWE.
  - No-flows⇒Unavailable; PolicyBlocked without `--allow-destructive`.

## Gate results

| Gate | Result |
|---|---|
| default `cargo build` | ✅ clean (0 warnings) |
| `cargo build --features multistep` | ✅ clean (1 pre-existing warning) |
| default `cargo test` | ✅ 366 green (== P70 baseline) |
| `cargo test --features multistep` | ✅ 683 green (656 + 27 delta) |
| nm cfg-coverage | ✅ 2/2 (default has no multistep-only symbols incl. `WorkflowBypassDetector`/`parse_flows`; multistep has them) |
| cargo-tree default sha256 | ✅ `a7753795…` (byte-identical to v11/v12 HEAD) |
| clippy `--features multistep` | ✅ 3 pre-existing warnings (inject/budget, sarif, csrf), 0 new from P71 code |
| sec_regression required-files | ✅ extended to `multistep/flows.rs` + `multistep/workflow.rs` |
| sec_regression fires | ✅ under `--features multistep,test-bypass` (genuinely fireable) |
| `_multistep_bypass_direct_send` fires | ✅ (carries from P70) |

## Design forks resolved

- **[FLAG:effect-witness-workflow]** → readback marker surfacing confirms side-effect (Firm);
  acceptance-only = Tentative (cwe: None); CWE-841 ONLY on Firm. `gate_result:
  effect_witness_workflow_resolved`.
- **[FLAG:spec-derived-flows]** → Declared-only default (SpecDerived deferred to v12.x).
  `gate_result: spec_derived_flows_declared_only`.

## Probe mechanics (send-monopoly)

- **Privileged-step probes**: `Harness::inject` (FormField/JsonBody locus → `inject_as_gated`,
  the EXISTING door) with the baseline-authenticated identity — NOT `replay_flow`
  (auth-transition-only per [RT:replay-flow-not-generalizable]).
- **Witness readbacks**: `Harness::observe` (GET readback), rate-limited by `witness_budget`
  (spent at the call site before observe — no new Harness door).
- **Budget**: one probe unit per candidate (`probe_budget`); one witness unit per readback
  (`witness_budget`). Both from the reserved `workflow-bypass` FamilyBudgets partition.
- **ZERO new `reqwest`/`.send`/`.execute` tokens** in the multistep tree.
