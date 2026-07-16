# Roadmap: EvoCrawl (Rust) — v5.0 State-aware model

## Overview

Introduce the **one new semantic primitive** on the shipped v1–v4 product — actor-independent
**control-state** separated from per-actor **actor-overlay** (§3.2/§6.3) — plus **target-revision
pinning** (§6.1), and **widen the relational-authz matrix** (§13.3: cross-tenant / role / lifecycle) on
v4's BOLA engine. First increment of the post-v4 DAST-platform trajectory, under the three locked
constraints (single-static-musl default, one gated send chokepoint, black-box fitness) and the 8
adoption guardrails.

**Why this is low-risk to build.** Every piece reuses shipped v4 code with **no new crate**: the
control-state signature reuses `idor::normalize`/`similarity` + the evo `extract_forms`/`extract_links`
harvester + `ladder::Signals`; the widened matrix reuses `Harness::replay_as_metered`, the `EnumBudget`
partition, the public/soft-404/generic-template guards, the `enforcement_witness`, and the userC
noise-subtraction honesty contract **verbatim**; the drift seam reuses `persist.rs`'s fail-open resume
guard. The single-static-musl default is untouched.

**Dependency-forced, risk-first ordering.** PRINCIPAL (identity attributes) and REVISION (`revision_id`,
which `ControlState.state_id` is keyed on) are low-risk foundations that MUST precede STATE by data
dependency. Phase 29 then lands the **one new primitive** and proves its highest-risk rule early — the
control-state **split rule**, which is *catastrophic to the v4 BOLA differential if wrong* (owner and
peer MUST share one control state). Phase 30 is the **differentiator + dominant FP risk** — the widened
authz matrix, whose cross-tenant/role false-positive mode is the EvoCrawl paper's own dominant failure
(§V-C). Phase 31 hardens (send-monopoly spec re-run + determinism suite + honest coverage output); Phase
32 verifies the reproducible release, refreshes docs, and closes the milestone (security review + audit).

> Grounded in `.planning/research/v5/SUMMARY.md` (+ STATE-MODEL / AUTHZ-ORACLES, source-cited +
> confidence-graded) and the north-star spec
> `docs/ideal_modern_dast_architecture_unified_evolutionary_v3.md` (§3.2, §6.1–6.3, §13.3–13.7, §22).
>
> **Red-team folds:** the independent pre-mortem (`.planning/ROADMAP-REDTEAM-v5.md`, verdict
> **REVISE-AND-RESUBMIT** — 2 blockers / 5 majors / 6 minors) is folded in full — see the `[RT:…]` tags
> in `REQUIREMENTS.md` and the phase success criteria below. Key folds: schema_fingerprint scoped to the
> seed page (BLOCKER-1); all 8 §13.3 rows in output incl. Privileged/Delegated = v5-not-assessed
> (BLOCKER-2); BFLA role-restriction witness scoped to `trialLow` (MAJOR-1); concrete §13.7(3) upgrade
> gate (MAJOR-2); ctrlB2-absent cap (MAJOR-3); quantified budget floor ~70 GETs/candidate (MAJOR-4);
> equality (not τ-fuzzy) control-state collapse (MAJOR-5).

## Standing invariants (verified EVERY phase)

- **Single static binary, banned dependency CLASSES, NO new crate:** the default-feature
  `x86_64-unknown-linux-musl` build stays fully static (`ldd` → "not a dynamic executable") and gains
  **no new dependency at all** in v5 — the state model + widened matrix are pure-Rust code on existing
  crates (`serde`/`std`/the shipped detect+evo machinery). `cargo tree` + the runnable banned-dep-class
  gate + firing negative control stay green; redb stays the off-by-default `persist` feature; the
  sidecar stays a separate crate.
- **Send-monopoly holds — ONE chokepoint:** every new relation read funnels through
  `Harness::replay_as_metered` and the shared `scope → method → destructive → budget → rate` gate chain.
  No new send path; no change to the gate chain or `EnumBudget`. The module-scoped SMTC send-monopoly
  spec auto-covers the widened matrix; a gate-denied read is neutral.
- **Black-box only:** no target instrumentation. State, revision, and relation signals are observed
  externally; operator-supplied tenant/role/revoked credentials + `--deployment-id` are configuration,
  not instrumentation.
- **Honesty contract (hard):** no `High/Firm` relation finding without its matched control + enforcement
  witness; every applicable relation carries a per-relation §22 coverage status in output (a
  non-exercised relation is reported, never silently omitted); no fabricated `POLICY_VIOLATION` —
  `[RT:MINOR-3]` the correct no-operator-policy differential verdict IS `SUSPICIOUS_ACCESS_DIFFERENTIAL`
  (a legitimate finding class, not something forbidden); only a satisfied §13.7(3) generic boundary or a
  declared operator policy may produce `SECURITY_BOUNDARY_VIOLATION_VALIDATED` / `POLICY_VIOLATION_VALIDATED`.
- **One primitive at a time:** the over-engineering cluster (belief-state IR, dependency hypergraph,
  resource lineage, Pareto/QD archive, `SessionGeneration` struct) stays DEFERRED with explicit earning
  triggers (`STATE-MODEL.md §7`).

## Phases

| # | Phase | Goal | Requirements | Success criteria |
|---|---|---|---|---|
| 27 | Principal & relation model | Give identities data-only relation attributes + an explicit relation class | PRINCIPAL-01, PRINCIPAL-02 | 3 |
| 28 | Target-revision pinning & drift | Pin execution/model to a black-box `TargetRevision`; drift never silently reuses a plan | REVISION-01..04 | 4 |
| 29 | Control-state vs actor-overlay | The one new primitive: actor-independent control-state + per-actor overlay, split rule proven | STATE-01..04 | 4 |
| 30 | Widened relational-authz matrix | Cross-tenant + read-only BFLA (ship) + lifecycle (operator-gated), generalized honesty contract | AUTHZ-01..05 | 5 |
| 31 | Honest output, safety spec & determinism | Coverage labels in all formats; send-monopoly spec re-run covers the matrix; deterministic net-free suite | OUT-08, SEC-06, BUILD-10 | 4 |
| 32 | Reproducible release, docs & close | No-new-dep static release verified; docs refreshed; security review + milestone audit | BUILD-09 | 3 |

### Phase 27 — Principal & relation model

**Goal:** Extend the harness `Identity` with data-only relation attributes and derive an explicit
`RelationClass` per identity — the substrate the widened matrix and the actor-overlay both key on —
**without changing any send behavior**.

**Requirements:** PRINCIPAL-01, PRINCIPAL-02.

**Success criteria (observable):**
1. An identity can be declared with `role` / `tenant` / `lifecycle` attributes via CLI/config, and its
   `RelationClass` (owner / peer / cross-tenant / lower-role / anonymous / revoked …) is derived from them.
2. An identity with **no** relation attributes behaves byte-identically to v4 (same requests, same gates,
   same findings) — proven by an unchanged-v4-behavior test.
3. `RelationClass` covers the §13.3 rows verbatim and is attached to the existing owner/others/userC/anon
   identities the `IdorDetector` already holds.

**Notes / risk:** low risk — data-only additions to `Identity` + CLI wiring; **no** change to
`replay_as_metered`, the gate chain, `OriginScopedJar`, or `EnumBudget`. Foundation that unblocks 29+30.

### Phase 28 — Target-revision pinning & drift

**Goal:** Compute a black-box `TargetRevision` at seed and pin execution + model to it; a fingerprint
change on resume takes the existing fail-open path — never a silent mis-resume (§6.1).

**Requirements:** REVISION-01, REVISION-02, REVISION-03, REVISION-04.

**Success criteria (observable):**
1. A `crawl` run computes a stable `revision_id` from content-hashed asset paths + **seed-page-only**
   endpoint-template hash `[RT:BLOCKER-1]` (the seed response's own forms/links, NOT the post-crawl
   `SurfaceInventory` — so `revision_id` exists during the crawl and is independent of crawl coverage) +
   seed build/version headers; `--deployment-id`/`EVOCRAWL_DEPLOYMENT_ID`, when supplied, is authoritative.
   Same seed page structure ⇒ same `schema_fingerprint` regardless of subsequent crawl depth.
2. The `TargetRevision` is stamped on the `AttackSurface`/`CrawlReport`; a seed-only header widening
   (`Server`/`X-Powered-By`/`X-*-Version`) leaves the per-request hot path unchanged.
3. A `--resume` against a **drifted** target (changed `revision_id`) invalidates the persisted
   frontier/dedup/evo checkpoint and re-investigates from the seed with a warning — verified by a
   drift-injected resume integration test — never a silent reuse.
4. Re-running the same target with the same `--deployment-id` yields the same `revision_id` (deterministic).

**Notes / risk:** medium-low — reuses the shipped `persist::config_hash` fail-open seam; the correctness
risk is the drift-invalidation path (verified by the injected-drift test). `revision_id` is required by
Phase 29's `state_id`, so this precedes STATE by data dependency. Continuous mid-run re-fingerprinting is
DEFERRED.

### Phase 29 — Control-state vs actor-overlay (the one new primitive)

**Goal:** Model actor-independent `ControlState` distinct from per-actor `ActorStateOverlay`, with the
demonstrated split/collapse rule — the north-star's one new primitive — **preserving the v4 BOLA
differential invariant**.

**Requirements:** STATE-01, STATE-02, STATE-03, STATE-04.

**Success criteria (observable):**
1. `ControlState { state_id, target_revision, route_class, structure_signature, client_class, … }` is
   assigned from shipped signals (route templating via `surface::canonical` / `candidate::template_for_url`
   + normalized links/forms + `ladder::Signals`), keyed under the Phase-28 `revision_id`.
2. **Collapse/split rule proven by test:** collapse is by `structure_signature` **equality** `[RT:MAJOR-5]`
   (equal normalized signature ⇒ equal `state_id`; `idor::normalize` strips cosmetic value variation; τ is
   for content similarity, not structure collapse — no fuzzy clustering). same-URL/different-content
   collapses; different-actor-view collapses; a demonstrated fixed-actor structural transition splits.
   Over-splitting on actor-visible difference is impossible by construction (it updates an overlay field,
   never `state_id`).
3. `ActorStateOverlay` layers per-actor `visible_actions`/`visible_fields` over a **shared** `state_id`;
   a test asserts owner + peer overlays share one `state_id` (the BOLA differential invariant).
4. The evo/crawl `ControlState` index is deterministic (identical seed + observations ⇒ identical state
   assignment) and round-trips through the `persist` checkpoint (with a `SCHEMA_VERSION` bump); the
   default binary graph gains no serde-edge growth beyond the `persist` feature.

**Notes / risk:** **highest design risk in the milestone** — the split rule is catastrophic to BOLA if
wrong. Proven early via the STATE-02/STATE-03 invariant tests. Couples to the `persist` schema
(`SCHEMA_VERSION` auto-bump, as v4 MAJOR-5). Depends on Phase 27 (overlay relation/role/tenant fields)
+ Phase 28 (`revision_id`).

### Phase 30 — Widened relational-authz matrix

**Goal:** Widen v4's BOLA matrix over the shared control-states/overlays to cross-tenant isolation +
read-only lower-privilege BFLA (SHIP) and an operator-gated lifecycle/revoked oracle (default "not
assessed"), all under the generalized honesty contract — reusing the v4 differential machinery.

**Requirements:** AUTHZ-01, AUTHZ-02, AUTHZ-03, AUTHZ-04, AUTHZ-05.

**Success criteria (observable):**
1. **Cross-tenant** oracle: a tenant-B actor reading tenant-A's object is a leak ONLY when the tenant-B/C
   noise control does NOT see it (globally-shared/per-tenant-identical content suppressed) + guards +
   enforcement witness. `SECURITY_BOUNDARY_VIOLATION_VALIDATED` (§13.7(3)) requires ALL of `[RT:MAJOR-2]`:
   full control set satisfied + ≥2 distinct tenant-namespaced resources observed in-window + trialB-sees /
   ctrlB2-doesn't — else `SUSPICIOUS_ACCESS_DIFFERENTIAL`. **`[RT:MAJOR-3]`** with `ctrlB2` absent,
   cross-tenant caps at Medium/Tentative (coverage "tenant noise-control absent") — no High/Firm without it;
   a globally-shared-resource fixture yields no High/Firm.
2. **Read-only BFLA** oracle: a lower-priv access is a finding ONLY with a role-restriction witness fired
   by **`trialLow`'s own** in-window denials `[RT:MAJOR-1]` (an anonymous/owner 403 never satisfies it);
   never assumes admin-always/same-role-denied; emits `SUSPICIOUS_ACCESS_DIFFERENTIAL` absent an operator
   policy. Fixture: owner+anon 403 on a sibling while trialLow gets 2xx everywhere ⇒ NO BFLA finding.
3. **Lifecycle** oracle runs only with an operator revoked credential + a revocation-took-effect control;
   absent the credential it reports *"requires revoked-actor credential / not assessed"*, never "clean".
4. **Honesty contract** enforced across all relations: no `High/Firm` without matched control + witness;
   every finding and non-finding carries its per-relation coverage status — verified by tests exercising
   leak / suppress / missing-control-cap paths.
5. **Budget respected:** all relation reads draw from the single `EnumBudget`; the sibling window is
   enumerated once/identity and classified against all relations; trial-actor set capped per class. The
   default `reserved_budget` supports ~70 gated GETs/candidate `[RT:MAJOR-4]` (7 identities × window 10,
   ≈1.5–2× v4); the accounting test verifies BOTH the partition is not exhausted before all candidates are
   classified AND the shared detect pool is never decremented.

**Notes / risk:** **dominant FP risk** (paper §V-C). Reuses `replay_as_metered`/`normalize`/`similarity`/
guards/userC contract verbatim. Depends on Phase 27 (relation tags) + Phase 29 (overlays share
`state_id`). SEC-06's send-monopoly/isolation coverage runs from here.

### Phase 31 — Honest output, safety spec & determinism

**Goal:** Surface the v5 findings + per-relation coverage honestly across all formats, prove the
send-monopoly + isolation invariants cover the widened matrix, and extend the deterministic network-free
test suite over every new stochastic/ordered path.

**Requirements:** OUT-08, SEC-06, BUILD-10.

**Success criteria (observable):**
1. v5 findings + new classes + per-relation coverage status appear honestly in JSON / NDJSON / SARIF
   2.1.0; the coverage table carries **exactly the 8 §13.3 rows** `[RT:BLOCKER-2]` (Privileged + Delegated
   = v5-not-assessed); a non-exercised applicable relation is reported, never silently omitted.
2. The module-scoped send-monopoly SMTC spec/source-scan covers the widened matrix (all reads via
   `replay_as_metered`) with a firing negative control; new tenant/role/revoked identities are
   origin-scoped (no cross-origin credential leak) — verified by isolation tests.
3. The determinism suite covers control-state assignment order, revision fingerprinting +
   drift-invalidation, and each relation oracle's leak/suppress/witness/honesty-cap decision (canned
   responses, fixture reset per run; persisted-state tests scope their db per run).
4. Full default + `persist` test suites green.

**Notes / risk:** low — mechanical hardening + output; the SMTC send-monopoly spec is the same
module-scoped one v4 uses (Rust-sink detection still yields 0 in `smtc` — the cargo source-scan test
remains the load-bearing gate, carried from v4).

### Phase 32 — Reproducible release, docs & milestone close

**Goal:** Verify the no-new-dep static release, refresh docs, and close the milestone (security review +
milestone audit).

**Requirements:** BUILD-09.

**Success criteria (observable):**
1. Default musl static binary is `ldd`-clean with **no new dependency** (`cargo tree` + banned-dep-class
   gate + firing negative control green); `persist` + `evocrawl-sidecar` artifacts build; release
   reproducible.
2. `docs/` refreshed to reflect the state-aware model + widened matrix (archaeologist); `MILESTONES.md`
   updated.
3. Independent security review PASSED (no High/Critical) and MILESTONE-AUDIT = PASS (built system re-read
   against the milestone intent, not the SUMMARYs).

**Notes / risk:** low — BUILD-09's banned-dep-class gate is a standing invariant checked every phase;
this phase is its formal verification + the close.

## Traceability

| REQ-ID | Phase |
|---|---|
| PRINCIPAL-01, PRINCIPAL-02 | 27 |
| REVISION-01, REVISION-02, REVISION-03, REVISION-04 | 28 |
| STATE-01, STATE-02, STATE-03, STATE-04 | 29 |
| AUTHZ-01, AUTHZ-02, AUTHZ-03, AUTHZ-04, AUTHZ-05 | 30 |
| OUT-08, SEC-06, BUILD-10 | 31 |
| BUILD-09 | 32 |

_All 19 v5.0 requirements mapped (PRINCIPAL 2, REVISION 4, STATE 4, AUTHZ 5, OUT 1, SEC 1, BUILD 2).
Coverage: 100%._

## Post-v4 trajectory toward the DAST platform (north-star)

Honestly-scoped, non-committal sketch of how the shipped product grows into
`docs/ideal_modern_dast_architecture_unified_evolutionary_v3.md`, governed by the eight adoption
guardrails (see `docs/ideal_modern_dast_architecture_REVIEW.md`). Each milestone is **one grounded
increment**; scope/phases are set at that milestone's kickoff (not pre-committed here). Ordering is
capability-dependency, not a promise of dates.

| Milestone | Theme | Adds (north-star capability) | Grounded on | Stays opt-in |
|---|---|---|---|---|
| **v4.0** (SHIPPED) | Durability & deep detection | Cross-object BOLA (§13 first family), multipart/w3, redb frontier, DOM taint | v1–v3 | browser, redb |
| **v5.0** (in flight) | State-aware model | The **one new primitive**: control-state vs actor-overlay separation (§3.2/§6.3) + target-revision pinning (§6.1); relational-authz matrix widened (§13.3: cross-tenant, roles, lifecycle) | v4 authz + surface | — |
| **v6.0** | Protocol reconstruction | GraphQL + OpenAPI import & recovery (§9), WebSocket adapter; typed dependency edges grown from the shipped edge-list (`evo/deps.rs`) toward §6.8 **only as findings demand** | v3 evo + v5 model | GraphQL/WS adapters (feature-gated for musl) |
| **v7.0** | Injection oracle suite | Per-class black-box oracles, each shipped only when real: reflected/stored/DOM XSS (have), SQLi/NoSQLi/cmd/SSTI (differential + error + boolean oracles), path traversal/LFI, open redirect, header/host injection | v2 detect engine | destructive families |
| **v8.0** | Out-of-band + opt-in collaborator | An **OAST collaborator as an opt-in out-of-process capability** (like the Tier-5 sidecar) unlocking SSRF, blind SQLi/cmd, OOB XXE, RFI — reported "requires OAST / not assessed" when absent | v7 oracles | OAST (always opt-in) |
| **v9.0** | Auth & session depth | JWT (alg/none) + OAuth-flow abuse, session fixation, CSRF (sound oracle: drop anti-CSRF token + confirm), CORS, mass-assignment write-oracle, secret-in-JS + info-disclosure | v1 auth + v5 actors | — |
| **v10.0** | Business logic & workflow | Typed invariants + stateful scenarios (§14, incrementally — not the full IR engine up front), workflow/state-machine bypass, source-to-sink chains (§16); races/smuggling remain explicit opt-in | v5 model + v6 protocol | dangerous families |

**Cross-cutting, every milestone (the guardrails, restated as gates):**
- Single-static-musl **default** binary held (`ldd`-clean, no C/OpenSSL/`*-sys`/browser); browser, OAST,
  redb, and any `*-sys` protocol adapter are **opt-in / separate artifact**, never in the default graph.
- **One** gated send chokepoint — every new executor/OAST/adapter extends the harness gate chain + the
  SMTC send-monopoly spec; no parallel unpoliced send plane.
- **No vuln family ships without a real black-box oracle** + a normative per-family capability
  declaration + an honest vuln-class → coverage-status entry (§22). "Not assessed" is never "clean".
- The unified semantic model grows **one primitive at a time, each justified by a finding it unlocks**
  — never the 21-crate / big-bang rewrite. The over-engineering cluster (invariant IR engine, dependency
  hypergraph, belief states, resource lineage, Pareto/QD archive) stays **deferred** until earned.
- Product-conformance gates (semantic, per-milestone) are kept **separate** from the research-scale
  benchmark (§25), which is optional/paper-track, not a product gate.

**Explicitly NOT adopted from the doc as-written:** browser/OAST/persistence as *required* (§26
"inseparable" + line 2376); the "covers all DAST vulns" claim as a headline (earned per-class instead);
the §25.10 "MVP" (it is a post-MVP target set); the 21-crate refactor; the research-scale benchmark as
a product gate. See the review's eight guardrails for the full rationale.

## Records

```yaml
decision:
  record_author: architect
  accountable_owner: architect
  id: decision/v5-state-aware-model
  subject_ref: .planning/ROADMAP.md
  statement: "v5.0 scope + dependency-forced, risk-first phase ordering."
  author: architect
  status: proposed
  dependency_scope: local_only
  chosen: "Ship the north-star's one new primitive (control-state vs actor-overlay, §3.2/§6.3) + target-revision pinning (§6.1) + a widened relational-authz matrix (§13.3), all reusing v4 machinery verbatim with NO new crate. Order forced by data dependency (PRINCIPAL + REVISION before STATE; STATE before AUTHZ) and risk-first within that (prove the BOLA-fatal control-state split rule in P29, then the dominant-FP authz matrix in P30). SHIP cross-tenant + read-only BFLA; operator-gate lifecycle to default 'not assessed'; DEFER mutating BFLA, delegated/admin, and the over-engineering cluster with explicit earning triggers."
  why: "The overlay sharing one state_id is what makes the widened authz differential sound (§3.2), so the primitive must land before/with the matrix; reusing the v4 differential + userC contract keeps FP risk bounded and adds no new crate (single-static-musl held); one-primitive-at-a-time honours guardrail 4. Independent pre-mortem folded (REVISE-AND-RESUBMIT: 2 blockers / 5 majors / 6 minors, all folded)."
  rejected_alternatives:
    - alternative: "Ship the authz matrix on relation tags alone (skip the control-state primitive)"
      reason: "The overlay sharing one state_id is what makes the widened differential sound (§3.2); and the charter's headline IS the one new primitive"
    - alternative: "Full server-side revocation forcing for lifecycle"
      reason: "Not reliably black-box; operator-gated default 'not assessed' is the honest line"
    - alternative: "Continuous mid-run re-fingerprinting"
      reason: "Deferred — §6.1 is satisfied by pin-at-seed + compare-on-resume; earns its place when a long crawl must survive a mid-run redeploy"
```
