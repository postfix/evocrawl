---
phase: 79
title: "Honest output (OUT-16) + safety/hygiene final (SEC-15) + determinism & byte-unchanged re-verify (BUILD-26) + feature docs"
author: engineer
responsible: engineer
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
parent_artifacts:
  - .planning/ROADMAP.md            # Phase 79 entry (goal + 5 success criteria)
  - .planning/REQUIREMENTS.md       # OUT-16, SEC-15, BUILD-26, the 8 locked constraints
  - .planning/phases/74/SUMMARY.md  # Action::Invoke substrate + feature gate + cfg-coverage
  - .planning/phases/75/SUMMARY.md  # normalize/correlate + conflicted marker + schema carrier
  - .planning/phases/76/SUMMARY.md  # discover_active (K=3, ≥2-of-3), DiscoveryEvidence, DISCOVER-07
  - .planning/phases/77/SUMMARY.md  # op-level loop closure (ObservedOpRevealMap)
  - .planning/phases/78/SUMMARY.md  # w_discover fitness + calibration + ablation delta=6
scope_boundary: |
  P79 is the BUILD-side close. I ship OUT-16 (honest output), SEC-15 (final safety/hygiene),
  BUILD-26 (determinism + cross-feature serde), the BUILD-25 re-verify battery, and the
  README+ARCHITECTURE feature docs. I do NOT do the independent security review, the
  MILESTONE-AUDIT, or the milestone rotation (PROJECT/STATE/MILESTONES) — those are
  driver-orchestrated milestone-close steps that run AFTER this phase.
---

# Phase 79 — CONTEXT

## Goal (verifiable contract)

Make the v13 discovery output **honest**, re-verify every safety/determinism/byte-unchanged gate,
and document the feature. Concretely:

1. **OUT-16 — honest output.** Discovered operations (`RecoveredOperation`), inferred parameter
   schemas (`InferredSchema` JSON carrier), and correlated `EffectLink`s render in the
   attack-surface inventory across **JSON / NDJSON / SARIF** with the TWO honesty axes rendered
   **separately**:
   - **SOURCING** (`DiscoveryProvenance`): `Declared | SpecDerived | Observed | Inferred | Probed`.
   - **EVIDENCE-STATUS** (`DiscoveryEvidence`): `Confirmed | Probed | Inferred | Unconfirmed |
     PolicyBlocked | Unavailable`.
   Ghost-ops are **retained** as `Unconfirmed` (never silently omitted — §9.3 absence-is-a-status).
   Conflict fields carry `conflicted: true` (from P75's RT-06 type-conflict policy). A **per-family
   discovery-coverage table** renders every §9.3 status across all three formats. A **firing
   negative control** asserts the honesty lattice: no `Confirmed` without a witness (reachable),
   no ghost-op dropped, no `TraceInferred` provenance string ever emitted.

2. **SEC-15 (final).** Re-confirm: state-pollution isolation (fresh cookie jar per sequence —
   P76's); run-scoped unguessable sentinels; no captured token/secret/PII in findings/logs
   (dedicated hygiene test — the discriminator token is TRANSIENT, never stored on the op);
   destructive discovery classes (non-idempotent confirmation probes, DISCOVER-07)
   `PolicyBlocked` unless `--allow-destructive` (blocked classes shown in coverage rows); the
   discovery tree's recursive send-monopoly scan + `_discover_bypass_direct_send` control fire
   under `test-bypass`.

3. **BUILD-26 (determinism + cross-feature serde).** Net-free fixtures; seeded ChaCha +
   AtomicUsize; schema diff/merge order-preserving + deduped; reserved `enum_budget` partitions;
   cross-feature serde compat (persist × discover); default `cargo test` count delta vs v12 (367)
   documented; `--features discover` full suite green; `cargo test --features
   discover,proto-openapi,proto-graphql,proto-ws` regression green.

4. **BUILD-25 re-verify at close.** nm cfg-coverage 2/2 + cargo-tree before==after
   (sha256 == `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34`) + banned-dep
   matrix (incl. the `nom`/`pest`/`lalrpop` block) + clippy == HEAD baseline (zero new).

5. **Docs.** README + docs/ARCHITECTURE refreshed with the discovery loop + scope/consent/RoE
   (state-pollution, destructive-gate, ghost-op prevention, idempotency-FP).

## Grounding (code-verified at HEAD `96accb1`)

- **Two-axis types already exist** (`src/protocol/mod.rs`): `RecoveredOperation` carries a
  cfg-gated `provenance: DiscoveryProvenance` (SOURCING) AND a cfg-gated
  `evidence_status: DiscoveryEvidence` (EVIDENCE-STATUS), both `#[serde(default)]`, both closed
  enums with NO `TraceInferred` variant (anti-inference, RT-07). Both derive `Serialize` ⇒ render
  as separate JSON fields under their PascalCase variant names (== the required labels). The
  `inferred_schema: Option<String>` carrier holds the `InferredSchema` JSON; `EffectLink` derives
  `Serialize + Default`.
- **The `conflicted` marker** lives on `InferredParam.conflicted` (`src/evo/discover.rs`), set by
  the RT-06 `resolve_conflict` policy and carried inside the `inferred_schema` JSON string.
- **The output layer** (`src/report.rs` `AttackSurface` / `src/detect/mod.rs` `ScanReport` +
  `write_ndjson` / `src/detect/sarif.rs` `to_sarif`) renders findings + surface + the
  `adapter_capabilities` (`proto`) and `family_coverage` (`inject`) tables as run-level SARIF
  property bags + NDJSON `kind`-tagged records. The v13 discovery carriers mirror this precedent
  EXACTLY.
- **`CapabilityStatus`** (`src/capability.rs`) is the §9.3 7-status lattice with stable snake_case
  wire labels; `AdapterCapability` is the row type the coverage tables reuse.
- **Low-blast home:** the discovery carriers land on `ScanReport` (not `AttackSurface`), so only
  the `ScanReport` literals compiled under `discover` (src/detect/mod.rs run_scan +
  tests/protocol_output.rs + tests/sarif_export.rs) need the cfg-gated init — the ~45
  `AttackSurface` literal sites stay untouched. `discover = ["proto-openapi","proto-graphql",
  "proto-ws"]` ⇒ enables `proto`, so proto-gated test files compile under `--features discover`.

## Success criteria (observable, from ROADMAP — build-side)

- **SC1 (OUT-16):** discovered ops + schemas + `EffectLink`s render across JSON/NDJSON/SARIF with
  the two axes separate; ghost-ops retained `Unconfirmed`; `conflicted: true` present;
  per-family discovery-coverage table renders every §9.3 status; firing negative control passes.
- **SC2 (SEC-15 final):** state-pollution isolation + run-scoped sentinels + no PII/secret/token
  leak (hygiene test) + destructive classes `PolicyBlocked` (shown in coverage rows) + the
  discovery send-monopoly scan and `_discover_bypass_direct_send` fire under `test-bypass`.
- **SC3 (BUILD-26):** determinism + cross-feature serde (persist × discover) + default count
  delta vs v12 (367) documented + `--features discover` suite green + the 4-proto regression
  green.
- **SC4 (BUILD-25 re-verify):** nm cfg-coverage 2/2 + cargo-tree sha256 == `a7753795…` +
  banned-dep matrix (nom/pest/lalrpop block) + clippy zero-new.
- **SC5 (docs):** README + ARCHITECTURE carry the discovery loop + scope/consent/RoE.

## Non-goals (explicit)

- Independent security review (driver step, AFTER this phase).
- MILESTONE-AUDIT (driver step).
- PROJECT/STATE/MILESTONES rotation (driver step).
- Any change to always-compiled default output (must stay byte-identical; sha256 unchanged).
