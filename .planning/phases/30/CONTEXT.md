# Phase 30 — CONTEXT (Widened relational-authz matrix)

**Requirements:** AUTHZ-01, AUTHZ-02, AUTHZ-03, AUTHZ-04, AUTHZ-05 · **Depends on:** P27
(RelationAttrs/RelationClass), P29 (overlays share `state_id`) · **DOMINANT-FP phase** (paper §V-C).

## Goal (goal-backward)

Widen v4's owner/peer/anonymous BOLA differential to three new §13.3 relation rows — **cross-tenant
isolation** (SHIP), **read-only lower-privilege BFLA** (SHIP), **lifecycle/revoked** (operator-gated,
default *not assessed*) — under a **generalized honesty contract**, reusing the v4 differential
machinery VERBATIM. Every new finding is EARNED: no High/Firm without its matched noise/isolation
control confirmed AND its enforcement/took-effect witness fired; a globally-shared / per-tenant-identical
resource never produces High/Firm; absent an operator policy the verdict is
`SUSPICIOUS_ACCESS_DIFFERENTIAL`, never a fabricated `POLICY_VIOLATION`.

## What already ships (reuse verbatim — do NOT reinvent)

- `cross_object_pass` (`src/detect/idor.rs:315`): the `reader_absent` sentinel, per-id anonymous
  public guard, `looks_absent` soft-404 guard, `all_mutually_similar` generic-template guard, the
  userC triad noise-subtraction + honesty gate (`idor.rs:462-473`), `is_enforcement_signal`,
  `similarity`/`normalize`, τ=`SIMILARITY_THRESHOLD`=0.85 / `FIRM_THRESHOLD`=0.98.
- `Harness::replay_as_metered` + the reserved `EnumBudget` partition (`harness.rs:647`) — the single
  gated chokepoint (scope→method→destructive→budget→rate). No new send path.
- P27 `RelationAttrs { role, tenant, lifecycle }` + `RelationClass` (`src/detect/relation.rs`);
  `RelationClass::derive` precedence `Revoked > CrossTenant > LowerRole > PeerSameTenant`.
- `build_scan_identity` + `build_relation_attrs` + the `--idor-userc-*` CLI pattern (main.rs / cli.rs).
- `FixtureServer` (`tests/common/mod.rs`) + the `bola_integration.rs` fixture helpers
  (`authed`/`anon`/`private_body`/`personalized_body`/`bearer_of`) — deterministic, net-free.

## Design decisions (locked by the contract)

1. **Builder = `with_relations(RelationTrials)`** (new), NOT an extension of `with_cross_object`.
   `with_cross_object` (the v4 peer/userC path) stays byte-identical; `RelationTrials { cross_tenant,
   lower_role, revoked }` each hold one representative trial + one matched control (AUTHZ-05 cap: one
   representative + one control per class, no tenant×role cartesian). When `with_relations` is not
   called the detector is byte-identical v4.

2. **Classifiers run INSIDE `cross_object_pass`, AFTER the peer loop, reusing the owner+anon window
   `reads`** — the owner's window reads ARE the positive-control fingerprints (`f_owner`), the anon
   window reads ARE the per-id public guard, and the generic-template/soft-404 guards already fired
   before the classifiers. Each trial/control window is enumerated **ONCE** per identity and
   classified against **ALL** relations (AUTHZ-05: no per-relation re-enumeration). Fixed order:
   **cross-tenant → BFLA → lifecycle** (no HashMap-iteration order leaks into finding order).

3. **Relation framing** (research §Per-relation oracle logic): the harness `owner` is the
   **positive-control legitimate owner** (tenant A / high-context) whose objects we fingerprint; the
   **trial** identities are the attackers probing whether they can read the owner's objects. (This is
   the research §1/§2 framing; the v4 peer loop's owner-is-reader framing is left untouched.)

4. **Cross-tenant (AUTHZ-01):** leak = trialB reads owner's object (sim≥τ) while ctrlB2 does NOT
   (globally-shared ⇒ ctrlB2 also sees it ⇒ **suppress that sibling**, the §V-C FP tenant-scaled) +
   public/soft-404/generic-template guards + enforcement witness. `SECURITY_BOUNDARY_VIOLATION_VALIDATED`
   (§13.7(3)) ONLY on the full RT:MAJOR-2 conjunction: (i) full control set (ctrlB2 subtraction
   confirmed + enforcement witness) + (ii) ≥2 distinct tenant namespaces observed in-window
   (`TENANT_RE` over observed bodies) + (iii) trialB-sees / ctrlB2-doesn't. Else
   `SUSPICIOUS_ACCESS_DIFFERENTIAL`. ctrlB2 absent ⇒ cap Medium/Tentative, coverage "tenant
   noise-control absent" (RT:MAJOR-3: no High/Firm without ctrlB2).

5. **Read-only BFLA (AUTHZ-02):** access = trialLow reads owner's high-priv object (sim≥τ, 2xx, not
   403/absent/template). **Role-restriction witness = a SEPARATE bool fired ONLY by
   `is_enforcement_signal` on `trialLow`'s OWN window reads** (RT:MAJOR-1) — owner/anon denials NEVER
   satisfy it. ctrlLow2 role-noise control confirms **role-general** access (a second low-priv user
   also reads it). No witness ⇒ suppress (open-by-design). Emits `SUSPICIOUS_ACCESS_DIFFERENTIAL`
   (no generic boundary for role); High only when ctrlLow2 confirmed role-general AND witness fired.
   Never admin-always / same-role-denied.

6. **Lifecycle (AUTHZ-03):** off by default. No revoked credential ⇒ coverage "requires revoked-actor
   credential / not assessed", NO finding, NEVER "clean". With a revoked identity: **took-effect
   control** = the revoked session is denied on a known-protected endpoint (a sibling where anon is
   also denied) — proves revocation works. Then **stale access** = revoked still reads owner's private
   object (sim≥τ) elsewhere ⇒ finding (CWE-613). took-effect false ⇒ `INCONCLUSIVE`, NO finding.

7. **Generalized honesty contract (AUTHZ-04):** each relation declares its required control set; the
   uniform capping rule (High + Firm-by-score iff matched control confirmed AND witness fired; else
   Medium/Tentative + coverage) is applied per relation. The **complete §13.3 8-row coverage set** is
   a data model (`RelationCoverage` in `relation.rs`) computed by `IdorDetector::coverage_status()`:
   Owner/Peer/Anon=assessed; CrossTenant/LowerRole=assessed | control-absent | capability-unavailable;
   Revoked=not-assessed | assessed; Privileged+Delegated=v5-not-assessed. RT:BLOCKER-2: omitting any
   row is a bug.

8. **Finding classes through the existing pipeline:** `Finding.kind` carries the class token
   (`"security_boundary_violation_validated"` | `"suspicious_access_differential"`); the relation axis
   (cross-tenant / BFLA / lifecycle), CWE (639 / 285 / 613), and coverage note live in `evidence`.
   No new `Finding` field (14 existing literals stay intact); the findings appear in default JSON via
   the existing `Finding: Serialize`.

9. **Budget (AUTHZ-05):** all relation reads draw from the SINGLE `EnumBudget` partition via
   `replay_as_metered`; the shared detect pool is never decremented. Default reserved partition = 2×
   `budget_max` when relation trials are configured (~70 GETs/candidate, ≈2× v4, RT:MAJOR-4); else
   byte-identical v4 (`budget_max`).

## Scope boundary with Phase 31 (do NOT overreach)

BUILD here: the finding CLASSES through the Finding pipeline (appear in default JSON) + the 8-row
coverage DATA model + `coverage_status()` computation + classification + honesty-capping + the
FP-defeating tests. DEFER to P31 (OUT-08/SEC-06/BUILD-10): full multi-format coverage-table RENDERING
(JSON/NDJSON/SARIF) + the SMTC send-monopoly spec RE-RUN + the determinism suite. The coverage data
model is a detector method (the source P31 renders), not yet serialized into `ScanReport` — the
gated-serde default-graph rule stays clean.

## Honest caveats (documented up front)

- The coverage data model is exposed as `coverage_status()` (a Vec P31 will render), not wired into
  `ScanReport` serialization yet — that is P31's OUT-08 rendering, and wiring it now would grow the
  default serde graph for output-only types before P31 needs it. The DATA + computation + the 8-row
  test exist here.
- `TENANT_RE` (≥2 tenant-namespace detection) is a black-box heuristic over observed bodies
  (`"tenant":"X"` / `tenant=X`); it is deliberately conservative — a target that does not surface a
  tenant marker caps cross-tenant at `SUSPICIOUS_ACCESS_DIFFERENTIAL` (the §13.7(3) generic-boundary
  gate is not met), never a false `VALIDATED`.
- Mutating BFLA, delegated/shared, dedicated-admin, and the resource-factory (POST) are OUT OF SCOPE
  v5 (blocked by the send-monopoly method gate; operator-approved destructive mode only).
