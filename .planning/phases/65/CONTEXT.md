---
author: architect
responsible: architect
phase: 65
milestone: v11.0
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: true
parent_artifacts:
  - .planning/ROADMAP.md
  - .planning/REQUIREMENTS.md
  - .planning/ROADMAP-REDTEAM-v11.md
  - .planning/research/ARCHITECTURE.md
  - .planning/phases/64/SUMMARY.md
---

# Phase 65 — CONTEXT (Foundation, honesty spine & module scaffold)

## Phase contract (Hoare triple)

**Establishes** — all shared v11 substrate so phases 66–68 are additive oracle impls and the
default binary is provably (locally) byte-unchanged. Concretely:

1. ONE off-by-default dep-free feature `bizlogic = ["inject","proto","proto-openapi","proto-soap"]`
   (feature-COMPOSITION only, **zero new crates** — oas3/quick-xml already optional under
   proto-openapi/proto-soap; per [RT:bizlogic-proto-soap-dep]). Default `cargo build` compiles/links
   none of the v11 code; `--features bizlogic` compiles it AND enables the BIZLOGIC-02/03 sourcing
   paths (proto-openapi/proto-soap pulled by the umbrella).
2. `src/detect/bizlogic/` four-part module (`budget.rs`/`coverage.rs`/`reserved.rs`/`mod.rs`) mirroring
   `src/detect/authvuln/`; four reserved detectors (`numeric-bounds`/`non-negative`/`enum-role`/
   `cross-field`) registered in `DetectorRegistry` with honest all-`Unavailable` coverage.
3. A SEPARATE `bizlogic::FamilyBudgets` struct: four 64-probe `EnumBudget` partitions (v7/v9 budget
   lists byte-unchanged) + a reserved `witness_budget` per family (per [RT:observe-budget-free]
   option 2). Resolves [FORK:honest-status-shared] by ADDING `honest_status` to `capability.rs` +
   delegating `authvuln::coverage::honest_status` to it (ONE impl; golden-output test asserts
   authvuln rows byte-identical; bizlogic must NOT pull authvuln).
4. PATH-AWARE sec_regression tripwire (per [RT:send-monopoly-coverage-tripwire]) + per-module
   `_bizlogic_bypass_direct_send` negative control.
5. The additive `declared_invariants` `AttackSurface` field (per [FORK:surface-carrier]) + the ~33
   test-file literal-construction update (per [RT:attacksurface-literal-construction]).

**Assumes from v10** — the shipped seams (all verified at HEAD): the `Detector` trait +
`DetectorRegistry` (`src/detect/mod.rs:89-173`); the `authvuln/` four-part precedent
(`budget.rs`/`coverage.rs`/`reserved.rs`/`mod.rs`); `EnumBudget` (`src/detect/harness.rs`); the 7-status
`CapabilityStatus` lattice (`src/capability.rs`, module-gated `#[cfg(any(feature="proto",feature="inject"))]`
at `lib.rs:55-56` ⇒ the DEFAULT build does NOT compile it); `FamilyCoverage` (`inject::coverage`); the
recursive `collect_rs_files` send-monopoly scan (`tests/sec_regression.rs`); the cfg-coverage gate
precedent (`tests/authvuln_cfg_coverage.rs`); the additive-field precedent (`AttackSurface` proto fields
at `report.rs:297-323`); `Cargo.toml` feature defs.

**Invariant (postcondition)** — default `cargo test` green at the v10 baseline (360) + documented delta;
`cargo test --features bizlogic` green; nm cfg-coverage 2/2 (default rlib has no bizlogic-only symbol);
`cargo tree -e no-dev` default graph byte-unchanged (sha256 before==after); clippy == HEAD baseline
(zero new); sec_regression path-aware tripwire fires under `--features test-bypass`; honest_status
golden-output byte-identical for authvuln.

## Design forks — RESOLVED (recorded as typed gate_results)

### [FORK:surface-carrier] — RESOLVED: additive `declared_invariants` field (proto-gated)
**Decision:** carry sourced invariants on an additive `#[cfg(feature="proto")] declared_invariants:
Vec<DeclaredInvariant>` `AttackSurface` field, NOT a side table. Rationale: (a) the spec-derived
sourcing paths (BIZLOGIC-02/03, P66) populate it from `OpenApiAdapter::import_spec` / `SoapAdapter::
import_wsdl` (proto-openapi/proto-soap-gated), so the carrier type must be proto-visible; (b) byte-stable
for SERIALIZED output via `#[serde(default, skip_serializing_if="Vec::is_empty")]` (mirrors
`rest_operations`/`soap_operations` at `report.rs:297-315`); (c) keeps `RestOperation`/`SoapOperation`
golden outputs byte-stable. `DeclaredInvariant` + `InvariantSource` (provenance) live in `src/surface.rs`
(proto-gated, Eq-only fields so `AttackSurface: Eq` holds). The carrier is the **honesty spine**:
`InvariantSource { Declared, SpecDerived }` has NO trace-inferred variant — the type system forbids
inferred invariants from entering the carrier (BIZLOGIC-08's firing guard lands P66 atop this).
**gate_result: surface-carrier=additive-proto-field, chosen.**

### [FORK:honest-status-shared] — RESOLVED: ADD + DELEGATE to capability.rs (NOT a relocate)
**Decision:** ADD `pub fn honest_status(precondition_absent, destructive_gated_off, observational,
fired_hit) -> CapabilityStatus` to `src/capability.rs` (the module is already gated
`#[cfg(any(feature="proto",feature="inject"))]` at `lib.rs:55-56`, so no NEW cfg is needed on the fn —
it compiles exactly when `CapabilityStatus` does). Refactor `authvuln::coverage::honest_status` to a
thin delegate (`crate::capability::honest_status`) so all existing call sites resolve unchanged (ONE
impl). bizlogic uses `crate::capability::honest_status` directly ⇒ bizlogic does NOT pull `authvuln`.
The authvuln cfg-coverage marker `honest_status` (tests/authvuln_cfg_coverage.rs:25) stays valid:
DEFAULT build ⇒ capability.rs not compiled ⇒ marker absent; `--features authvuln` ⇒ inject pulled ⇒
capability.rs compiled ⇒ marker present (negative-control leg still finds it). A golden-output test
asserts authvuln coverage rows are byte-identical before/after the delegate.
**gate_result: honest-status=add-and-delegate-to-capability-rs, chosen.**

### [RT:observe-budget-free] — RESOLVED: option 2 (reserved witness_budget, NO new door)
**Decision:** `Harness::observe` is NOT budget-free (`harness.rs:1028` draws from the shared detect
budget). Per the fold's preferred option, `bizlogic::FamilyBudgets` carries a SECOND reserved
`witness_budget: EnumBudget` per family (call-site rate-limiting: a bizlogic detector spends its
`witness_budget` BEFORE calling the existing `Harness::observe`). **NO new Harness door** — the "no new
Harness door" invariant is preserved; send-monopoly holds unchanged. Each family therefore has TWO
partitions: a 64-probe `probes` partition + a reserved `witnesses` partition. Exhausting `witnesses` ⇒
the family caps its readbacks at honest `Unassessed` (P67 fixture lands the many-candidates exhaustion
test; P65 ships the partition + accessors only). Option 1 (a new `observe_metered` door) was rejected:
it would add a new live Harness door, contradicting the standing invariant.
**gate_result: observe-budget=option2-reserved-witness-budget-no-new-door, chosen.**

## Invariants carried (verified at phase close)
- Single-static-musl default byte-unchanged (nm cfg-coverage 2/2 + cargo-tree before==after + zero
  un-gated lines in always-compiled files).
- Send-monopoly: ONE gated chokepoint; bizlogic introduces zero new reqwest/.send(/.execute(/.upgrade(/
  into_websocket on a live line; PATH-AWARE tripwire + per-module firing control.
- Black-box; read-safe; honest capability statuses; honest stubs + firing negative control.
- bizlogic must NOT pull authvuln (shared honest_status lives in capability.rs, compiled under
  inject/proto which bizlogic already pulls).
