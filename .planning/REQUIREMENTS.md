# Requirements: EvoCrawl (Rust) — v5.0 State-aware model

Milestone type: **brownfield build** on the shipped v1.0 + v2.0 + v3.0 + v4.0 foundation. Introduce the
**one new semantic primitive** — actor-independent **control-state** separated from per-actor
**actor-overlay** — plus **target-revision pinning**, and **widen the relational-authz matrix**
(cross-tenant / role / lifecycle) on v4's BOLA engine. First increment of the post-v4 DAST-platform
trajectory, governed by the **8 adoption guardrails** (`docs/ideal_modern_dast_architecture_REVIEW.md`).

Grounded in `.planning/research/v5/` (SUMMARY + STATE-MODEL + AUTHZ-ORACLES, all source-cited +
confidence-graded) and the north-star spec `docs/ideal_modern_dast_architecture_unified_evolutionary_v3.md`
(§3.2, §6.1–6.3, §13.3–13.7, §22).

## Locked constraints (verified EVERY phase)

1. **Single-static-musl default holds — banned dependency CLASSES, no new crate.** The default
   `x86_64-unknown-linux-musl` binary stays one static binary (`ldd` = "not a dynamic executable") with
   no C / OpenSSL / native-tls / `*-sys` / browser dependency. v5 adds **no new crate** — the state model
   and widened matrix reuse existing crates (`serde`, `std`, the shipped detect/evo machinery). `cargo tree`
   + the runnable banned-dep-class gate + firing negative control stay green.
2. **Send-monopoly: ONE gated chokepoint.** Every new read funnels through the shared
   `scope → method → destructive → budget → rate` gate chain via `Harness::replay_as_metered`. No new
   send path; no change to the gate chain or `EnumBudget`. A gate-denied read is neutral.
3. **Black-box only.** No target instrumentation. All state, revision, and relation signals are observed
   externally. Operator-supplied inputs (tenant/role/revoked credentials, `--deployment-id`) are
   configuration, not target instrumentation.
4. **One primitive at a time.** v5 ships control-state/actor-overlay + revision pinning + the widened
   matrix, and DEFERS the over-engineering cluster (belief-state IR, dependency hypergraph, resource
   lineage, Pareto/QD archive, `SessionGeneration` struct) until a finding earns it (per guardrail 4).

Every requirement is **testable** and behavior-centric.

REQ-ID format: `CATEGORY-NN`. **New** categories: PRINCIPAL, STATE, REVISION, AUTHZ. **Extended** from
v1–v4: OUT, SEC, BUILD (numbering continues).

> **v1.0 (27) + v2.0 (23) + v3.0 (16) + v4.0 (22) reqs — all VALIDATED and SHIPPED.** See
> `.planning/MILESTONES.md` / `MILESTONE-AUDIT.md`. Not re-listed here.

## v5.0 Requirements

### PRINCIPAL — Principal & relation model

- [ ] **PRINCIPAL-01**: The harness `Identity` carries data-only `RelationAttrs { role, tenant, lifecycle }`
  (all optional), declarable per identity via CLI/config. Attaching attributes changes **no** send
  behavior — `replay_as_metered`, the gate chain, `OriginScopedJar`, and `EnumBudget` are byte-identical;
  an identity with no attributes behaves exactly as v4. **`[RT:MINOR-4]`** An identity *with* `role`/`tenant`/
  `lifecycle` set makes the SAME requests through the SAME gate chain as the equivalent attribute-free
  identity — attributes influence only post-response relation classification, never the send/method/scope/
  budget/rate gates; verified by comparing request logs for identical-credential identities with vs without
  `RelationAttrs`.
- [ ] **PRINCIPAL-02**: A `RelationClass` enum encodes the §13.3 matrix rows
  (`Owner, PeerSameTenant, CrossTenant, LowerRole, Anonymous, Privileged, Delegated, Revoked`) and is
  derived for each configured identity (owner / others / userC / anonymous + the new tenant/role
  identities) from its `RelationAttrs`, so a trial's relation is explicit, not implicit in a label.

### REVISION — Target-revision pinning & drift

- [ ] **REVISION-01**: At seed fetch, `crawl` computes a `TargetRevision`
  `{ revision_id, asset_fingerprints, schema_fingerprint, build_headers, deployment_id, first_seen,
  last_confirmed }` from black-box signals it already observes: content-hashed static-asset paths
  (primary); `schema_fingerprint` = **the endpoint templates extracted from the seed URL's response alone**
  (forms + links visible on the seed page before any crawl edges are followed) — NOT the accumulated
  post-crawl `SurfaceInventory` `[RT:BLOCKER-1]` (so `revision_id` exists during the crawl to stamp each
  `ControlState`, and is independent of crawl coverage); and seed build/version headers. `revision_id` is a
  stable digest over these; `--deployment-id` (CLI/env), when supplied, is authoritative and dominates the
  digest.
- [ ] **REVISION-02**: The `TargetRevision` is pinned onto the `AttackSurface`/`CrawlReport` and every
  `ControlState` carries its `target_revision`; control-states NEVER span revisions. Requires a
  seed-only response-header widening (`Server`/`X-Powered-By`/`X-*-Version`) that does **not** alter the
  per-request hot path.
- [ ] **REVISION-03**: On `--resume`, the persisted plan is **never silently reused across a fingerprint
  change** (§6.1). `revision_id` is folded into the resume-validation key (alongside `persist::config_hash`);
  a drifted target takes the existing **fail-open** path — invalidate the persisted frontier/dedup/evo
  checkpoint, re-investigate from the seed, warn — never a silent mis-resume. Verified by a
  drift-injected resume → fresh-crawl-with-warning integration test. (Continuous mid-run re-fingerprinting
  is explicitly DEFERRED.) **`[RT:MINOR-5]` Known limitation:** a redeploy that changes no black-box
  observable signal (same asset paths, same seed-page template set, same build headers) AND supplies no
  `--deployment-id` is NOT detected as drift — the scanner correctly continues the existing plan (correct
  under the black-box constraint); operators needing cross-deploy revision tracking MUST supply a fresh
  `--deployment-id` per deploy.
- [ ] **REVISION-04**: `--deployment-id <ID>` (and `EVOCRAWL_DEPLOYMENT_ID` env) is accepted and, when
  present, makes `revision_id` authoritative/deterministic regardless of the auto signals.

### STATE — Control-state vs actor-overlay (the one new primitive)

- [ ] **STATE-01**: The scanner models an **actor-independent `ControlState`**
  `{ state_id, target_revision, route_class, structure_signature, client_class, workflow_phase, confidence }`.
  `state_id = hash(target_revision, route_class, structure_signature, client_class)`; `route_class` reuses
  the shipped route templating (`surface::canonical` / `candidate::template_for_url`), `structure_signature`
  = the sorted-deduped set of normalized interaction keys (links+forms, content-stripped, via the shipped
  extractors + `idor::normalize`), `client_class` = the shipped `ladder::Signals` bitset. **`[RT:MINOR-1]`
  Canonical `structure_signature` encoding (fixed for cross-run determinism):** each key = the normalized
  link-href/form-action template + sorted form input names, joined `action|name1,name2`; keys sorted
  lexicographically, joined with `\n`; an empty interaction set encodes as `""`; a golden-value fixture
  pins page → signature → `state_id`. **`[RT:MINOR-2]`** `workflow_phase` is **always `None` in v5** (no
  transition-inference mechanism ships until v10); tests assert `workflow_phase == None` for every v5
  `ControlState`.
- [ ] **STATE-02**: Control-state collapse/split obeys the demonstrated rule. **`[RT:MAJOR-5]` Collapse is
  by `structure_signature` EQUALITY** (two observations collapse iff their normalized `structure_signature`
  strings are equal ⇒ equal `state_id`; `idor::normalize` strips cosmetic value variation before hashing);
  τ (`idor::SIMILARITY_THRESHOLD = 0.85`) governs **content** similarity in the BOLA differential, NOT
  structure-signature collapse — the `HashMap<state_id, …>` index provides equality collapse only, no fuzzy
  clustering. Content AND actor-visible differences are ignored for collapse. A **SPLIT** occurs **only**
  when a fixed-actor replay demonstrates the same action yields a divergent `structure_signature`. Verified
  by tests: same-URL/different-content collapses; different-actor-view collapses; a demonstrated fixed-actor
  structural transition splits.
- [ ] **STATE-03**: Per-actor observation differences are recorded as an **`ActorStateOverlay`**
  `{ state_id, principal, relation, role, tenant, visible_actions, visible_fields, observation_evidence }`
  layered over a SHARED `state_id` — it **NEVER** triggers a control-state split. This preserves the v4
  BOLA differential invariant (owner and peer occupy one control state; the only free variable is the
  actor). Verified by a test asserting owner + peer overlays share one `state_id`.
- [ ] **STATE-04**: The evo/crawl pipeline maintains a **deterministic** `ControlState` index — the evo
  executor's R_state novelty set is promoted from `HashSet<normalized_body>` to
  `HashMap<state_id, ControlState>`, assigned at the existing `crawl::apply_esm_batch` determinism barrier
  through the `persist` checkpoint (with a `SCHEMA_VERSION` bump); the default binary graph gains no
  serde-edge growth beyond the `persist` feature. **`[RT:MINOR-6]`** serde derives on `ControlState`/
  `ActorStateOverlay`/`TargetRevision` use **`#[cfg_attr(feature = "persist", derive(Serialize,
  Deserialize))]`** (the v4 RT:MAJOR-4 / `QueueItemWire` pattern) so the default build links no serde impls
  for them. Verified by a determinism test (identical seed + observations ⇒ identical state assignment).

### AUTHZ — Widened relational-authz matrix

- [ ] **AUTHZ-01**: A **cross-tenant isolation** oracle extends the v4 differential: `owner` (tenant A,
  positive control + fingerprint) vs a same-role tenant-B `trialB`, with a same-role tenant-B/C `ctrlB2`
  as the **tenant-noise control** (userC generalized to the tenant axis). A leak requires `trialB` to read
  A's object (`similarity ≥ τ`) while `ctrlB2` does **not** (globally-shared/per-tenant-identical content
  is suppressed), plus the public/soft-404/generic-template guards and an enforcement witness.
  **`[RT:MAJOR-2]`** A finding reaches `SECURITY_BOUNDARY_VIOLATION_VALIDATED` (§13.7(3)) **only when ALL
  of:** (i) the full control set is satisfied (ctrlB2 tenant-noise subtraction confirmed + enforcement
  witness fired); (ii) ≥2 distinct tenant-namespaced resources are observed in-window (distinct `tenant=`
  claim / subdomain / object-id namespace) evidencing the app models tenant isolation; (iii) `trialB` sees
  A's private object while `ctrlB2` does not — else `SUSPICIOUS_ACCESS_DIFFERENTIAL`. **`[RT:MAJOR-3]`**
  When `ctrlB2` is not configured, cross-tenant findings are **capped at Medium/Tentative** with coverage
  label *"tenant noise-control absent — personalization not excluded"*; **no High/Firm cross-tenant finding
  is emitted without ctrlB2**.
- [ ] **AUTHZ-02**: A **read-only lower-privilege BFLA** oracle (GET / GET-functions only) extends the
  differential: a lower-privilege `trialLow` vs a high-context positive control, with a second low-priv
  `ctrlLow2` role-noise control and a **mandatory role-restriction witness**. **`[RT:MAJOR-1]` The
  role-restriction witness is a SEPARATE boolean fired ONLY by enforcement signals (401/403/deny-kw) on
  `trialLow`'s own sibling reads** — enforcement signals from the owner's or anonymous's reads do NOT
  satisfy it (an anonymous 403 must never promote a `trialLow` 2xx to High/Firm). It proves the target
  access is inconsistent enforcement, not an open-by-design endpoint. Emits `SUSPICIOUS_ACCESS_DIFFERENTIAL`
  absent an operator role policy; **never assumes** admin-always or same-role-denied.
- [ ] **AUTHZ-03**: A **lifecycle/revoked** oracle is implemented but **defaults to "not assessed"**: it
  runs only with an operator-supplied revoked credential (`--revoked-*` identity), and a finding requires
  a **revocation-took-effect control** (the revoked session must be denied on a known-protected endpoint)
  — else the trial is `INCONCLUSIVE`. When no revoked credential is supplied, the relation reports
  *"requires revoked-actor credential / not assessed"*, **never** "clean". Mutating BFLA, delegated/shared,
  and dedicated-admin trials are explicitly out of scope for v5.
- [ ] **AUTHZ-04**: The **generalized honesty contract** governs every relation trial: each declares a
  required control set; `High/Firm` confidence requires the matched noise/isolation control confirmed AND
  the enforcement/took-effect witness fired — otherwise capped at `Medium/Tentative` with an attached
  per-relation **§22 coverage status**. **`[RT:BLOCKER-2]` The complete §13.3 row set (all 8) appears in
  every v5 target report** with default coverage labels: Owner / PeerSameTenant / Anonymous = *assessed*
  (v4); CrossTenant = *assessed* or *capability-unavailable* (no tenant-B principal); LowerRole = *assessed*
  or *capability-unavailable* (no low-priv principal); Revoked = *not-assessed* (default) or *assessed*
  (operator credential); **Privileged** and **Delegated** = *v5-not-assessed (no oracle in v5)*. Omitting
  any of the 8 rows is a bug. No fabricated policy: absent an operator policy and a generic boundary, the
  verdict is `SUSPICIOUS_ACCESS_DIFFERENTIAL`.
- [ ] **AUTHZ-05**: The widened matrix respects the reserved budget: all relation reads draw from the
  **single** `EnumBudget` partition (never the shared detect pool), the sibling window is enumerated
  **once per identity and classified against all relations** (no per-relation re-enumeration), and the
  trial-actor set is capped at one representative + one control per relation class (no tenant×role
  cartesian explosion). **`[RT:MAJOR-4]` The default `reserved_budget` is calibrated for worst-case ~70
  gated GETs/candidate** (7 identities — owner/anon/userC + trialB/ctrlB2 + trialLow/ctrlLow2 — × window 10;
  ≈1.5–2× the v4 default, a concrete floor). The budget-accounting test verifies BOTH: (a) with all v5
  identities on a 10-candidate fixture the `EnumBudget` partition is **not exhausted before all candidates
  are classified** (no silent false-negative from early exhaustion); (b) the shared detect budget is never
  decremented by an enumeration read.

### OUT — Honest v5 output (extends v1–v4 OUT)

- [ ] **OUT-08**: v5 findings serialize honestly across JSON / NDJSON / SARIF 2.1.0: the new finding
  classes (`SUSPICIOUS_ACCESS_DIFFERENTIAL`, cross-tenant `SECURITY_BOUNDARY_VIOLATION_VALIDATED`) and the
  per-relation **coverage status** (assessed / tested-inconclusive / capability-unavailable / not-assessed /
  v5-not-assessed) appear in output. **`[RT:BLOCKER-2]`** The coverage table contains **exactly the 8 §13.3
  rows** (Privileged + Delegated carry *v5-not-assessed*); a relation is never silently omitted.

### SEC — Send-monopoly & isolation hold for the widened matrix (extends v1–v4 SEC)

- [ ] **SEC-06**: The send-monopoly + identity-isolation invariants cover the widened matrix and new
  identities: all relation reads go through `Harness::replay_as_metered` (module-scoped send-monopoly spec
  auto-covers them, with a firing negative control); every new tenant/role/revoked `Identity` is
  origin-scoped (`OriginScopedJar`) with credentials gated on `AuthScope` — a tenant-B identity cannot
  leak tenant-A cookies/headers cross-origin. Verified by source-scan + isolation tests.

### BUILD — Packaging & determinism (extends v1–v4 BUILD)

- [ ] **BUILD-09**: The default musl static binary is unchanged by v5 — **no new dependency** (the state
  model + widened matrix add only pure-Rust/`serde`/`std` code on existing crates). `ldd` = static;
  `cargo tree` + the banned-dep-class gate + firing negative control stay green; the `persist`-feature and
  `evocrawl-sidecar` artifacts still build; the release is reproducible.
- [ ] **BUILD-10**: A deterministic, network-free test-suite extension covers every new stochastic/ordered
  path: control-state assignment order, revision fingerprinting + drift-triggered invalidation, and each
  relation oracle's leak/suppress/witness/honesty-cap decision (against canned/recorded responses, fixture
  state reset per run). Persisted `ControlState`/`TargetRevision` tests reset/scope their db per run.

## Out of Scope (v5.0, with reasoning)

- **The over-engineering cluster** — `latent_predicate_set`, `BeliefState`, `restoration_recipe_refs`,
  full resource-lifecycle type + resource lineage, `SessionGeneration` struct, typed dependency
  hypergraph, Pareto/QD archive, belief-state IR engine. Deferred until a concrete finding earns it
  (guardrail 4); each has an explicit earning trigger in `STATE-MODEL.md §7`.
- **Protocol reconstruction** (GraphQL/OpenAPI import, WebSocket adapter, `protocol_fingerprints`) — v6.0.
- **Mutating BFLA / destructive relation trials / resource factory (POST creation)** — blocked by the
  send-monopoly method gate; needs `allow_destructive` + cleanup obligations. Operator-approved
  destructive mode, deferred.
- **Continuous mid-run re-fingerprinting** — §6.1 is satisfied by pin-at-seed + compare-on-resume; the
  long-running-crawl-survives-redeploy variant waits until it is needed.
- **Grey-box target instrumentation** (DB-binlog / coverage fitness) — still black-box only.
- **Windows/macOS / non-Linux release engineering** — Linux musl static default remains the target.

## Traceability

| REQ-ID | Phase |
|---|---|
| PRINCIPAL-01, PRINCIPAL-02 | 27 |
| REVISION-01, REVISION-02, REVISION-03, REVISION-04 | 28 |
| STATE-01, STATE-02, STATE-03, STATE-04 | 29 |
| AUTHZ-01, AUTHZ-02, AUTHZ-03, AUTHZ-04, AUTHZ-05 | 30 |
| OUT-08, SEC-06, BUILD-10 | 31 |
| BUILD-09 | 32 |

_v5.0 requirement count: 19 (PRINCIPAL 2, REVISION 4, STATE 4, AUTHZ 5, OUT 1, SEC 1, BUILD 2)._
