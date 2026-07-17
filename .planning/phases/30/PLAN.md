# Phase 30 — PLAN (Widened relational-authz matrix)

**Requirements:** AUTHZ-01..05 · **SC:** 1–5 (ROADMAP P30). Reuse-first; no new crate; send-monopoly
holds; determinism; no fabricated policy.

## Build sequence

### Step 1 — Coverage data model (`src/detect/relation.rs`)
- Add `CoverageStatus` enum: `Assessed`, `AssessedControlAbsent`, `CapabilityUnavailable`,
  `NotAssessed`, `NotAssessedV5` (`Debug, Clone, Copy, PartialEq, Eq`; NO serde — P31 renders).
- Add `RelationCoverage { class: RelationClass, status: CoverageStatus, note: String }`
  (`Debug, Clone, PartialEq, Eq`).
- Unit tests: label semantics (in-module).

### Step 2 — Relation trials + builder (`src/detect/idor.rs`)
- `RelationTrial { trial: Arc<Identity>, control: Option<Arc<Identity>> }`.
- `RelationTrials { cross_tenant: Option<RelationTrial>, lower_role: Option<RelationTrial>,
  revoked: Option<Arc<Identity>> }` (`Default`).
- `IdorDetector`: add field `relations: RelationTrials`; init in `new`; builder
  `with_relations(mut self, relations: RelationTrials) -> Self`.
- `pub fn coverage_status(&self) -> Vec<RelationCoverage>` — the fixed §13.3 8-row set in order
  Owner, PeerSameTenant, Anonymous, CrossTenant, LowerRole, Revoked, Privileged, Delegated, with
  labels derived from which slots are filled (RT:BLOCKER-2).

### Step 3 — Relation classifiers in `cross_object_pass` (`src/detect/idor.rs`)
- After the `for other in &self.others` peer loop (which the generic-template guard already protects),
  call `self.classify_relations(candidate, harness, &reads, &reader_absent, enforcement_witness,
  findings).await?`.
- `classify_relations`:
  - Helper `enum_identity_window(harness, id, reads, candidate) -> Vec<Option<HarnessResult>>`
    (enumerate ONCE per identity, reusing `sr.url` + `enum_replay`).
  - **cross-tenant** (if `relations.cross_tenant`): enumerate trialB (+ctrlB2) windows; per sibling
    reuse `reads[i].reader` = f_owner (positive control, require present distinct non-absent 2xx),
    `reads[i].anon` = public guard; leak = sim(f_owner, trialB[i]) ≥ τ; ctrlB2 subtraction
    (sim(f_owner, ctrlB2[i]) < τ or ctrlB2 denied) — ctrlB2 sees it ⇒ globally-shared ⇒ suppress
    sibling; enforcement witness across the window; ≥2 tenant namespaces via `TENANT_RE`. Emit per
    RT:MAJOR-2/3 (validated vs suspicious vs capped). CWE 639.
  - **BFLA** (if `relations.lower_role`): enumerate trialLow (+ctrlLow2) windows; access = trialLow[i]
    2xx, !403, !absent, !template, sim(f_owner, trialLow[i]) ≥ τ; **role_witness** = ANY
    `is_enforcement_signal` on trialLow's OWN window reads (RT:MAJOR-1); ctrlLow2 role-general =
    sim(f_owner, ctrlLow2[i]) ≥ τ. No witness ⇒ suppress. Emit `suspicious_access_differential`
    (High iff ctrlLow2 role-general AND role_witness). CWE 285.
  - **lifecycle** (if `relations.revoked`): enumerate revoked window; took_effect = ∃ sibling where
    anon denied AND revoked denied; stale_access = ∃ sibling where f_owner present distinct 2xx AND
    sim(f_owner, revoked[i]) ≥ τ AND !public/!absent. No revoked ⇒ (handled by coverage, no pass).
    took_effect false ⇒ INCONCLUSIVE (no finding). Both ⇒ `suspicious_access_differential` CWE 613.
  - Dedup via the shared `seen` set with an axis-namespaced key `endpoint|owner|trial|axis`.
- Add `static TENANT_RE` (`(?i)"?tenant"?\s*[:=]\s*"?([a-z0-9_-]+)`) + `fn tenant_namespaces(bodies)`.

### Step 4 — CLI flags (`src/cli.rs`) + wiring (`src/main.rs`)
- Add to `Command::Scan`, mirroring `--idor-userc-*`:
  - `--idor-trialb-*` (auth-bearer/basic/api-key/cookies/cookies-json/headers-file + role/tenant/lifecycle)
  - `--idor-ctrlb2-*` (same set)
  - `--idor-triallow-*` (same set)
  - `--idor-ctrllow2-*` (same set)
  - `--revoked-*` (auth-bearer/basic/api-key/cookies/cookies-json/headers-file); lifecycle forced Revoked.
- `main.rs` Scan arm: build each identity via `build_scan_identity` (reuse), assemble `RelationTrials`,
  and `.with_relations(...)` on the detector. Reserved partition = `budget_max*2` when any relation
  trial is configured (RT:MAJOR-4), else `budget_max` (byte-identical v4). Warn when a trial lacks its
  control (capped-confidence coverage).

### Step 5 — Tests
- **`tests/authz_matrix.rs`** (new, default): the FP-defeating fixtures —
  - cross-tenant leak (positive) → `security_boundary_violation_validated` High/Firm;
  - cross-tenant globally-shared (ctrlB2 also sees) → suppressed (no High/Firm);
  - cross-tenant ctrlB2-absent → capped Medium/Tentative, coverage note;
  - BFLA witness scoping: owner+anon 403 + trialLow 2xx everywhere ⇒ NO finding; trialLow own denial
    ⇒ `suspicious_access_differential`;
  - lifecycle: no revoked ⇒ coverage not-assessed (no finding); revoked+took-effect+stale ⇒ finding;
    revoked no-took-effect ⇒ INCONCLUSIVE (no finding);
  - honesty contract: leak / suppress / missing-control-cap + all 8 §13.3 rows present in
    `coverage_status()`;
  - budget accounting: 10-candidate fixture, partition not exhausted before all classified + shared
    detect pool never decremented;
  - determinism: identical fixtures ⇒ identical findings + ordering.
- **In-module unit tests** (`idor.rs`): `coverage_status` 8-row set + labels; `tenant_namespaces`.
- **`relation.rs`**: coverage label unit tests.

## Acceptance (paste real output → VERIFICATION.md)
- `cargo build -p evocrawl` clean; `cargo test` ≥315+new GREEN; `cargo test --features persist`
  ≥326+new GREEN (real `test result:` lines).
- `cargo tree -p evocrawl -e no-dev` NO new crate (default + persist); `banned-dep-gate.sh` PASS.
- Send-monopoly source-scan GREEN (all new reads via `replay_as_metered`; live in idor.rs, covered).
- clippy ZERO new vs the 17-warning HEAD baseline.
- Commit feat(30)/test(30)/docs(30) via `anvil-cc commit`.

## Invariants to re-check before yield
no-new-crate · send-monopoly-all-reads-via-replay_as_metered · no-fabricated-policy ·
ctrlB2/witness/noise-control honesty · budget-partition-not-starved + detect-pool-untouched ·
determinism · all-8-rows-present.
