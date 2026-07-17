# Phase 30 — SUMMARY (Widened relational-authz matrix)

**Status:** Complete · **Verdict:** PASS · **Requirements:** AUTHZ-01, AUTHZ-02, AUTHZ-03, AUTHZ-04,
AUTHZ-05 (all MET) · **SC:** 1–5 (all MET)

## What shipped

The milestone DIFFERENTIATOR + DOMINANT-FP phase: v4's owner/peer/anonymous BOLA differential widened
to three §13.3 relation rows — **cross-tenant isolation** (SHIP), **read-only lower-privilege BFLA**
(SHIP), **lifecycle/revoked** (operator-gated, default *not assessed*) — under a **generalized honesty
contract**, reusing the v4 differential machinery VERBATIM. Every new finding is EARNED; no new send
path, no new crate, determinism preserved.

- **Trial identities + builder** (`src/detect/idor.rs`): `RelationTrial { trial, control }` +
  `RelationTrials { cross_tenant, lower_role, revoked }` (all `None` ⇒ byte-identical v4). New builder
  `IdorDetector::with_relations(RelationTrials)` — `with_cross_object` (the v4 peer/userC path) is
  untouched. Trial set capped at ONE representative + ONE control per class (AUTHZ-05).
- **Relation classifiers** (`classify_relations` in `cross_object_pass`, AFTER the peer loop): reuse
  the SAME owner+anon window `reads` (owner reads = `f_owner` positive-control fingerprints), the SAME
  `reader_absent`/`looks_absent`/`all_mutually_similar`/`is_enforcement_signal`/`similarity`/τ guards,
  the SAME reserved `EnumBudget`. Each trial/control window is enumerated ONCE (`enum_window_for`) and
  classified against ALL relations in a FIXED order (cross-tenant → BFLA → lifecycle).
  - `classify_cross_tenant` (AUTHZ-01): ctrlB2 tenant-noise subtraction (globally-shared ⇒ suppress);
    `SECURITY_BOUNDARY_VIOLATION_VALIDATED` only on the full RT:MAJOR-2 conjunction (control set +
    enforcement witness + ≥2 tenant namespaces via `TENANT_RE`/`tenant_namespaces` + trialB-sees/
    ctrlB2-doesn't); ctrlB2 absent ⇒ capped Medium/Tentative (RT:MAJOR-3); else
    `SUSPICIOUS_ACCESS_DIFFERENTIAL`. CWE-639.
  - `classify_bfla` (AUTHZ-02): role-restriction witness = a SEPARATE bool fired ONLY by trialLow's OWN
    in-window enforcement denials (RT:MAJOR-1) — no witness ⇒ suppress (open-by-design); ctrlLow2
    confirms role-general; emits `SUSPICIOUS_ACCESS_DIFFERENTIAL` (CWE-285); High only with control +
    witness. Never admin-always/same-role-denied.
  - `classify_lifecycle` (AUTHZ-03): off by default; requires a revoked identity + revocation-took-
    effect control (revoked denied on a known-protected endpoint where anon is also denied), else
    INCONCLUSIVE; stale access ⇒ `SUSPICIOUS_ACCESS_DIFFERENTIAL` CWE-613.
- **Coverage data model** (`src/detect/relation.rs`): `CoverageStatus` + `RelationCoverage`;
  `IdorDetector::coverage_status()` returns the complete §13.3 8-row set in fixed order with honest
  labels (Owner/Peer/Anon=assessed; CrossTenant/LowerRole=assessed | control-absent | capability-
  unavailable; Revoked=not-assessed | assessed; Privileged+Delegated=v5-not-assessed) — RT:BLOCKER-2.
- **Finding classes** through the existing pipeline: `Finding.kind` =
  `"security_boundary_violation_validated"` | `"suspicious_access_differential"`; the relation axis,
  CWE, tenant-namespace count, witness state, and coverage note ride in `evidence`. No `Finding` field
  added (14 existing literals intact); findings appear in default JSON via `Finding: Serialize`.
- **CLI + wiring** (`src/cli.rs` / `src/main.rs`): `--idor-trialb-*`, `--idor-ctrlb2-*`,
  `--idor-triallow-*`, `--idor-ctrllow2-*` (each with role/tenant/lifecycle relation attrs) +
  `--revoked-*` (lifecycle forced Revoked), all mirroring `--idor-userc-*` and reusing
  `build_scan_identity`/`build_relation_attrs`. Reserved partition defaults to 2× `budget_max` when
  relations configured (~70 GETs/candidate, RT:MAJOR-4); byte-identical v4 otherwise. Coverage
  warnings when a trial lacks its control.

## Files touched
- `src/detect/relation.rs` — `CoverageStatus` + `RelationCoverage` data model.
- `src/detect/idor.rs` — `RelationTrial`/`RelationTrials`; `relations` field + `with_relations` +
  `coverage_status`; `classify_relations`/`enum_window_for`/`owner_fingerprints`/`classify_cross_tenant`
  /`classify_bfla`/`classify_lifecycle`; `TENANT_RE`/`tenant_namespaces`; `run()` guard proceeds with
  relations; 2 in-module unit tests.
- `src/cli.rs` — 42 new `Command::Scan` flags; scoped `#[allow(clippy::large_enum_variant)]`.
- `src/main.rs` — destructure + build 5 relation identities + `RelationTrials` + `.with_relations`;
  recalibrated reserved budget; coverage warnings.
- `tests/authz_matrix.rs` — **new** (default): the 12 FP-defeating integration fixtures.
- `.planning/phases/30/{CONTEXT,PLAN,SUMMARY,VERIFICATION}.md`.

## Invariants
- **No new crate** — `cargo tree -p evocrawl -e no-dev` byte-identical vs HEAD (default + persist);
  banned-dep-gate PASS (musl/ldd leg CI-only, NOT run).
- **Send-monopoly** — every new read via `Harness::replay_as_metered`; no new send path; no gate-chain
  / EnumBudget mechanism change; source-scan tests green (all new reads in idor.rs). SMTC spec = known
  Rust-sink=0 limitation (P31 re-runs).
- **No fabricated policy** — absent a satisfied §13.7(3) boundary the verdict is
  `SUSPICIOUS_ACCESS_DIFFERENTIAL`; `SECURITY_BOUNDARY_VIOLATION_VALIDATED` gated on the full
  RT:MAJOR-2 conjunction.
- **Honesty (ctrlB2 / witness / noise-control)** — High/Firm requires matched control + witness;
  globally-shared suppressed; capped + coverage note otherwise.
- **Budget** — single EnumBudget partition (2× default); partition not starved; shared detect pool
  never decremented by an enumeration read.
- **Determinism** — fixed relation order, sorted window, no HashMap-iteration order in finding order.
- **All 8 §13.3 rows present** — `coverage_status()` (RT:BLOCKER-2).

## Tests
- `cargo test` (default): **329 passed, 0 failed** (HEAD 315; +14).
- `cargo test --features persist`: **340 passed, 0 failed** (HEAD 326; +14).
- clippy: **zero new findings** vs the 17-warning HEAD baseline (default + persist).

## Honest caveats
- The 8-row coverage set is the DATA model + `coverage_status()` computation + tests; it is NOT yet
  serialized into `ScanReport` (full multi-format coverage-table rendering = P31/OUT-08). The finding
  CLASSES already appear in default JSON.
- `TENANT_RE` ≥2-namespace detection is a conservative black-box heuristic (never a false VALIDATED).
- `#[allow(clippy::large_enum_variant)]` added on `Command` — the CLI-flag expansion tripped this
  parse-time-only ergonomics lint; it is not a guard/witness/soundness lint. Baseline restored to 17.
- Reserved-budget default = 2× `budget_max` when relations are configured; the budget-accounting test
  drives the non-starvation + detect-pool-untouched invariants directly.

## Records

```yaml
decision:
  record_author: engineer
  accountable_owner: engineer
  id: decision/phase-30-widened-authz-matrix
  subject_ref: .planning/phases/30/SUMMARY.md
  statement: "Ship the widened relational-authz matrix (cross-tenant, read-only BFLA, operator-gated lifecycle) as relation classifiers inside cross_object_pass reusing the v4 differential machinery verbatim, under a generalized honesty contract."
  author: engineer
  status: locked
  dependency_scope: local_only
  chosen: "A with_relations(RelationTrials{cross_tenant,lower_role,revoked}) builder (with_cross_object untouched); classify_relations runs INSIDE cross_object_pass after the peer loop, reusing the owner+anon window reads/guards/witness and the single reserved EnumBudget; each trial/control window enumerated once and classified against all relations in a fixed order (cross-tenant->BFLA->lifecycle); cross-tenant SECURITY_BOUNDARY_VIOLATION_VALIDATED only on the full RT:MAJOR-2 conjunction (ctrlB2 subtraction + enforcement witness + >=2 tenant namespaces via TENANT_RE), else SUSPICIOUS_ACCESS_DIFFERENTIAL, ctrlB2-absent caps Medium/Tentative; BFLA role-restriction witness scoped ONLY to trialLow's own denials; lifecycle off by default, gated on revoked cred + revocation-took-effect control; finding classes ride Finding.kind (default JSON); the 8-row coverage set is IdorDetector::coverage_status() (P31 renders it); reserved partition defaults to 2x budget_max when relations configured."
  why: "Reusing the shipped guards/witness/noise-subtraction verbatim (no reinvention) keeps the DOMINANT-FP posture sound; the single chokepoint (replay_as_metered) + single EnumBudget partition preserves the send-monopoly and non-starving invariants with no new crate/send path; fixed relation+window order keeps findings deterministic; carrying the class in Finding.kind avoids touching the 14 Finding literals and the default serde graph, while coverage_status() is the data source P31's OUT-08 renders."
  rejected_alternatives:
    - alternative: "Extend with_cross_object's user_c into a per-relation control map"
      reason: "Would entangle the v4 peer/userC path with the widened matrix and risk perturbing byte-identical v4 behavior; a separate with_relations builder keeps v4 untouched."
    - alternative: "Add a coverage field to Finding and serialize the 8-row table now"
      reason: "Full multi-format coverage-table rendering is P31 (OUT-08); adding a Finding field breaks 14 literals and grows the default serde graph for output-only data before P31 needs it."
    - alternative: "Fabricate POLICY_VIOLATION for role/lifecycle differentials"
      reason: "Forbidden by §13.3/§13.7 — absent an operator policy or satisfied generic boundary the sound verdict is SUSPICIOUS_ACCESS_DIFFERENTIAL."
    - alternative: "Assume admin-always / same-role-denied for BFLA"
      reason: "Both are unsound (F5): admin-always fabricates a policy and masks cross-tenant admin leaks; same-role-denied is the phpBB dominant FP. The role-restriction witness (trialLow's own denial) is the sound signal."
```
