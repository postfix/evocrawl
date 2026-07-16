---
author: RoadmapRedTeamV5 (task subagent)
responsible: architect
kind: adversarial-review (independent pre-mortem)
milestone: v5.0 — State-aware model (phases 27–32)
reviewed_artifacts:
  - .planning/ROADMAP.md (v5.0, phases 27–32)
  - .planning/REQUIREMENTS.md (v5.0 — 21 reqs)
  - .planning/research/v5/SUMMARY.md
  - .planning/research/v5/STATE-MODEL.md
  - .planning/research/v5/AUTHZ-ORACLES.md
  - .planning/ROADMAP-REDTEAM.md (v4 pre-mortem, discipline reference)
grounding: every finding cited to artifact:line or src file:symbol read this pass.
  Code read: src/detect/idor.rs (IdorDetector/cross_object_pass/enforcement_witness
  accumulation lines 62–418; parse_id/enum_window_ids; honesty gate lines 411–425),
  src/detect/harness.rs (Identity struct lines 29–36, EnumBudget, replay_as_metered,
  retain_headers), src/persist.rs (config_hash lines 233–270, CheckpointDriver::new
  lines 285–353, Checkpoint/SCHEMA_VERSION lines 57–90), src/evo/mod.rs (EngineConfig
  lines 50–90 — unconditional Serialize/Deserialize derive confirmed).
---

# v5.0 Roadmap — Adversarial Pre-Mortem (Red-Team)

## VERDICT: **REVISE-AND-RESUBMIT**

**2 blockers / 5 majors / 6 minors**

The plan is substantially well-grounded. The overlay architecture is sound, the research
confidence grades are honestly carried, the fail-open persist seam reuses the correct v4 hook,
and the send-monopoly is genuinely untouched. However, two BLOCKERs are specification
contradictions that make phase acceptance criteria literally unverifiable or force a honesty
contract violation: the `schema_fingerprint` timing creates a circular dependency between P28
and P29, and the honesty contract's "every non-finding carries a coverage label" is unenforceable
for the deferred §13.3 rows because no requirement names what appears in v5 output for those
rows. The 5 MAJORs are load-bearing mechanisms the research surfaced (role-witness scoping,
§13.7(3) gate, ctrlB2 degradation, budget sizing, τ-fuzzy collapse) that the roadmap left
unspecified or misspecified — several will produce false High/Firm findings or violate the
research's own MEDIUM-confidence cautions if left unresolved. None require redesign; all are
pre-plan corrections. Fix the BLOCKERs and MAJORs before writing phase plans.

---

## BLOCKERS (a phase cannot meet its own stated acceptance, or the output would be structurally dishonest)

### BLOCKER-1 — `schema_fingerprint` is computed "at seed fetch" but maps to a post-crawl artifact, creating a circular dependency between P28 and P29.

- **Phase / req:** Phase 28, REVISION-01; Phase 29, STATE-01.
- **Evidence:**
  - REQUIREMENTS.md REVISION-01: "At seed fetch, `crawl` computes a `TargetRevision` …
    from content-hashed static-asset paths (primary), the **discovered endpoint-template-set
    hash (schema shape)**, and seed build/version headers."
  - STATE-MODEL.md §5.1 struct comment: `schema_fingerprint: u64, // hash of
    surface::SurfaceInventory (shipped)`
  - SUMMARY.md data-model section: `schema_fingerprint = hash of discovered endpoint-template set`
  - SUMMARY.md signal table (§4.1): "Route/endpoint-template set hash (the discovered surface
    shape) | hash of `SurfaceInventory` templates | medium-high | medium"
  - `surface::SurfaceInventory` accumulates incrementally **during** the crawl — it is not
    available at the moment the seed URL's response is received.
  - REQUIREMENTS.md STATE-01: "every `ControlState` carries its `target_revision`; control-states
    NEVER span revisions." This stamp happens **during** the crawl.

- **Failure:** There are two mutually exclusive readings of "the discovered endpoint-template-set
  hash at seed fetch," both bad:
  - **(A)** `schema_fingerprint` = full post-crawl `SurfaceInventory` hash. Then `revision_id`
    cannot be computed until the crawl is complete, so `ControlState.target_revision` cannot
    be stamped during the crawl (every in-crawl ControlState would reference a `revision_id`
    that doesn't exist yet — logical impossibility, violates STATE-01).
  - **(B)** `schema_fingerprint` = seed-page-only template hash (templates extractable from the
    single seed response). This resolves the timing, but the spec text says "endpoint-template-set
    hash" (a set, not one page's templates), the struct comment says `SurfaceInventory`, and the
    semantic value as a drift signal is minimal (only the seed page's forms/links). REVISION-01
    as written points to (A) but the only working implementation is (B).
  The ambiguity propagates directly into P29: STATE-01's `state_id = hash(target_revision, …)`
  and REVISION-02's "control-states NEVER span revisions" cannot be correctly implemented until
  REVISION-01 unambiguously specifies when and from what the `revision_id` is computed.
  REVISION-04's determinism guarantee also depends on this: under interpretation (A), two runs
  with different crawl coverage produce different `revision_id`s for the same target and no
  `--deployment-id`.

- **FOLD:** In REVISION-01 and SUMMARY.md, replace "the discovered endpoint-template-set hash
  (schema shape)" with the explicit scope: **"the endpoint templates extracted from the seed
  URL's response alone (the forms + links visible on the seed page before any crawl edges are
  followed) — NOT the accumulated post-crawl SurfaceInventory."** The research research's
  signal table grades this signal MEDIUM (a code-only redeploy may not change the seed page's
  visible forms/links) — which is correct and acceptable. Update the struct comment to
  `// hash of seed-page-only template set (not full SurfaceInventory)`. Add to P28 SC#4:
  "same-seed same-page-structure → same schema_fingerprint deterministically, regardless of
  subsequent crawl depth." This resolves the circularity with no design change.

---

### BLOCKER-2 — Deferred §13.3 rows (Delegated, Privileged) are silently absent from v5 output, violating the "every applicable relation carries a coverage label" honesty contract.

- **Phase / req:** Phase 30, AUTHZ-04; Phase 31, OUT-08; standing invariants.
- **Evidence:**
  - REQUIREMENTS.md AUTHZ-04: "Every finding **and every non-finding** carries its per-relation
    coverage label (silence about an applicable relation is a bug)."
  - REQUIREMENTS.md OUT-08: "a relation that was not exercised is reported, **never silently
    omitted**."
  - Standing invariants (ROADMAP.md): "every applicable relation carries a per-relation §22
    coverage status in output."
  - §13.3 matrix (north-star, cited in REQUIREMENTS.md PRINCIPAL-02) has **8 rows**: Owner,
    PeerSameTenant, CrossTenant, LowerRole, Anonymous, Privileged, Delegated, Revoked.
  - v5 ships oracles for: CrossTenant (AUTHZ-01), LowerRole (AUTHZ-02), Revoked (AUTHZ-03
    operator-gated). PeerSameTenant + Anonymous are v4 existing. Privileged and Delegated are
    **explicitly deferred** in AUTHZ-ORACLES.md ("need operator-configured relations") and in
    REQUIREMENTS.md Out-of-Scope section.
  - Neither AUTHZ-04, OUT-08, nor P30/P31 SC#1 names what coverage label Privileged and
    Delegated receive in v5 output. No requirement enumerates the exact rows that appear.

- **Failure:** P31 SC#1 says "per-relation coverage status appears in output — a non-exercised
  applicable relation is reported, never silently omitted." But the SC is silent about WHICH
  relations appear. A compliant v5 implementation could emit coverage labels only for the four
  v5-active relations (CrossTenant, LowerRole, Revoked, Peer) and pass SC#1 as written,
  while silently omitting Privileged and Delegated. This is the exact honesty-contract violation
  the standing invariant and AUTHZ-04 exist to prevent: the output would appear comprehensive
  ("all relations assessed") when two §13.3 rows have no entry at all — the same "absence of
  test ≠ absence of bug" failure that AUTHZ-03's not-assessed default exists to prevent for
  lifecycle. A downstream user trusting the output as complete would receive an incomplete
  assessment with no warning.

- **FOLD:** Add to AUTHZ-04 (or as a sub-requirement of OUT-08): **"The complete §13.3 relation
  row set appears in v5 output with the following default coverage labels: Owner/PeerSameTenant/
  Anonymous — assessed (v4 existing); CrossTenant — assessed or capability-unavailable (no
  tenant-B principal); LowerRole — assessed or capability-unavailable (no low-priv principal);
  Revoked — not-assessed (default) or assessed (operator credential supplied); Privileged —
  v5-not-assessed (no oracle in v5; oracle pending); Delegated — v5-not-assessed (no oracle in
  v5; oracle pending). A target report that omits any of these eight rows is a bug."** Add to
  P31 SC#1: "the coverage table contains exactly 8 rows matching the §13.3 matrix, with
  Privileged and Delegated carrying 'v5-not-assessed' labels."

---

## MAJORS (will produce false High/Firm findings, derail execution, or leave a locked invariant under-specified)

### MAJOR-1 — The BFLA role-restriction witness fires on ANY identity's denial; it must be scoped to `trialLow` specifically, or the honesty gate becomes meaningless for BFLA.

- **Phase / req:** Phase 30, AUTHZ-02; standing honesty contract (AUTHZ-04).
- **Evidence:**
  - v4 `cross_object_pass` builds `enforcement_witness` (a single shared boolean) from the
    **pre-window collection loop** (idor.rs:304–316): fires when the **owner** (reader) or
    **anonymous** reads any sibling and gets a 401/403/deny-kw. It also fires from the trial
    identity's `evid` read (idor.rs:360–362) and the userC read (idor.rs:383–386).
  - `is_enforcement_signal(r)` fires on `r.status == 401 || r.status == 403 ||
    body_denies(&r.body)` for ANY passed `r` — owner, anonymous, trial, userC.
  - Honesty gate (idor.rs:413–425): `High/Firm` requires `high_qualified && enforcement_witness`.
  - AUTHZ-ORACLES.md §2/Role-BFLA: **"the low-priv role must be denied somewhere — ≥1
    `is_enforcement_signal` for `trialLow` on a sibling function/object in the window"**
    (emphasis on "for `trialLow`").
  - Roadmap P30 SC#2: "a lower-priv access is a finding ONLY with a role-restriction witness
    (the role is denied elsewhere in-window)." Does NOT specify the witness must come from
    `trialLow`'s responses only.

- **Failure:** If the v5 BFLA oracle reuses the v4 enforcement_witness pattern, `anonymous`
  getting 403 on any protected endpoint (which happens on virtually every authenticated endpoint
  that exists — the public guard fires, the anonymous identity is denied, `is_enforcement_signal`
  returns true) sets `enforcement_witness = true`. Then when `trialLow` gets a 2xx on the BFLA
  candidate (the access signal), the honesty gate promotes it to High/Firm because
  `enforcement_witness` is already true — from the ANONYMOUS identity's denial, not from
  `trialLow` being denied elsewhere. The "role-restriction witness" (the guard that distinguishes
  BFLA from an open-by-design endpoint) is bypassed. Every authenticated endpoint where low-priv
  gets 2xx would be a potential High/Firm BFLA finding. This is the BFLA equivalent of the v4
  BLOCKER-2 (emitting High without the decisive guard), which the research spends significant
  analysis (AUTHZ-ORACLES.md F5) explaining why same-role-denied assumptions are forbidden.
  The dominant FP for BFLA is open-by-design endpoints; the role-restriction witness is the
  entire defense.

- **FOLD:** In AUTHZ-02 SC and in the BFLA oracle implementation spec, explicitly state: **"the
  role-restriction witness is a separate boolean tracking enforcement signals from `trialLow`
  responses only (specifically the `evid` reads of sibling candidates under the trial identity).
  Enforcement signals from the owner's or anonymous's reads do NOT satisfy the role-restriction
  witness. Add a test fixture: a page where the owner gets 403 on some sibling (BOLA-style object
  authz) while the anonymous also gets 403, but `trialLow` gets 2xx on everything — this should
  emit NO role-restriction-witnessed BFLA finding."**

---

### MAJOR-2 — The §13.7(3) `SECURITY_BOUNDARY_VIOLATION_VALIDATED` upgrade path for cross-tenant is an unanswered research open question that the roadmap claims as a SC outcome.

- **Phase / req:** Phase 30, AUTHZ-01.
- **Evidence:**
  - AUTHZ-ORACLES.md Open Questions Q2: **"what 'application context supports it' test justifies
    auto-`SECURITY_BOUNDARY_VIOLATION_VALIDATED` for cross-tenant without operator policy?
    (Suggest: evidence the app is multi-tenant — distinct tenant namespaces/subdomains/ids
    observed — plus the full control set satisfied.)"** — left explicitly OPEN.
  - REQUIREMENTS.md AUTHZ-01: "Eligible for `SECURITY_BOUNDARY_VIOLATION_VALIDATED` via the
    §13.7(3) generic-boundary path; otherwise `SUSPICIOUS_ACCESS_DIFFERENTIAL`." States it as a
    design goal without specifying the gate.
  - ROADMAP.md P30 SC#1: "classified `SECURITY_BOUNDARY_VIOLATION_VALIDATED` (§13.7(3)) or
    `SUSPICIOUS_ACCESS_DIFFERENTIAL`." No test for when each applies.
  - §13.7(3) in the north-star: "a strong generic security boundary, such as **private
    cross-tenant resource isolation**, when the application context supports it" — gated on
    "when the application context supports it," which the research admits it cannot auto-detect.

- **Failure:** Without a defined gate, implementation has two failure modes:
  **(A)** Always uses §13.7(3): emits `SECURITY_BOUNDARY_VIOLATION_VALIDATED` on every cross-
  tenant differential, including on apps that aren't truly multi-tenant (a shared SaaS app where
  tenant isolation is a configuration layer, not a security boundary) — over-claiming, violating
  the honesty contract that forbids fabricated expected-denial verdicts absent evidence.
  **(B)** Never uses §13.7(3): always emits `SUSPICIOUS_ACCESS_DIFFERENTIAL` — the §13.7(3)
  upgrade path is dead code. SC#1's "classified ... (§13.7(3))" claim in the positive case is
  then never reachable, making the SC unverifiable.
  Both modes are wrong. The research grades this MEDIUM-confidence (implicit in Q2 being open)
  and the roadmap silently promotes it to a named SC outcome without resolving the open question.

- **FOLD:** In AUTHZ-01 (and P30 SC#1), replace the unqualified §13.7(3) claim with a concrete
  gate: **"A cross-tenant finding qualifies for `SECURITY_BOUNDARY_VIOLATION_VALIDATED` under
  §13.7(3) when ALL of: (i) the full control set is satisfied (ctrlB2 confirmed tenant-noise
  subtraction, enforcement witness fired); (ii) at least N≥2 distinct tenant-namespaced
  resource IDs are observed (distinct `tenant=` claim or distinct subdomain or distinct
  object-id-namespace) in the crawl window, providing evidence the app models tenant isolation;
  (iii) `trialB` is confirmed to see tenant-A's private object while `ctrlB2` does NOT. If any
  condition is unmet, emit `SUSPICIOUS_ACCESS_DIFFERENTIAL`."** Add a negative test: a fixture
  with no observable tenant namespace yields `SUSPICIOUS_ACCESS_DIFFERENTIAL`, not `_VALIDATED`.

---

### MAJOR-3 — The `ctrlB2` absent degradation path (cross-tenant without tenant-noise control) has no testable acceptance criterion — the dominant FP mode for cross-tenant is unguarded.

- **Phase / req:** Phase 30, AUTHZ-01, AUTHZ-04.
- **Evidence:**
  - AUTHZ-ORACLES.md Q1: "require a 2nd tenant-B (or a tenant-C) co-role identity as a first-
    class CLI concept, or accept capped confidence + coverage label when only one tenant-B
    principal is supplied?" — left OPEN (recommend: "control optional but strongly encouraged;
    honesty rule handles its absence").
  - AUTHZ-ORACLES.md pitfalls: **"Without ctrlB2, globally-shared content (catalogs, templates)
    reads as a cross-tenant leak — the §V-C FP, tenant-scaled. Cap Medium/Tentative and label
    coverage when it is absent."**
  - EvoCrawl paper §V-C (cited by SUMMARY.md): 374/385 phpBB FPs from shared/public content.
  - REQUIREMENTS.md AUTHZ-01 says ctrlB2 is part of the required control set. AUTHZ-04 says
    missing controls → cap + coverage label. But NO SC anywhere tests this degradation path.
  - P30 SC#1 only describes the positive case (all controls present).
  - P30 SC#4 only says "no High/Firm without matched control + witness" — general honesty, no
    specific test for ctrlB2-absent cross-tenant.

- **Failure:** An implementation that runs the cross-tenant oracle with only ONE tenant-B
  identity (no ctrlB2 noise control) is missing the decisive FP guard. Per the paper's own
  dominant FP (shared catalog appears identical to tenants A and B → both get 2xx similar to
  owner → looks like a cross-tenant leak), without ctrlB2 the scanner would emit High/Firm
  findings on shared product catalogs, public announcements, or per-tenant-identical template
  pages. No test catches this because no SC specifies the ctrlB2-absent degradation.

- **FOLD:** Add to AUTHZ-01 (or as an AUTHZ-04 sub-criterion for cross-tenant): **"When `ctrlB2`
  is not configured, cross-tenant findings are capped at Medium/Tentative with coverage label
  'tested-inconclusive — tenant noise-control absent; personalization not excluded'; no
  High/Firm cross-tenant finding is emitted."** Add to P30 SC#4: **"a fixture with a globally-
  shared resource (same normalized body for owner-A, trialB, and a phantom ctrlB2) yields NO
  High/Firm cross-tenant finding; when ctrlB2 is absent entirely, the same shared resource
  yields Medium/Tentative with coverage label 'tenant noise-control absent'."**

---

### MAJOR-4 — The `EnumBudget` increase required for the widened matrix is unquantified; implementation could ship with the v4-sized partition and exhaust it on any v5-configured scan.

- **Phase / req:** Phase 30, AUTHZ-05.
- **Evidence:**
  - SUMMARY.md budget section: "worst case ≈ `(3+4) × 10 = 70` gated GETs/candidate vs v4's
    ~30 — absorb with a ~1.5–2× reserved-budget default." This is the ONLY reference to the
    required budget increase, and it is in the research SUMMARY, not in any requirement or SC.
  - REQUIREMENTS.md AUTHZ-05: "all relation reads draw from the **single** `EnumBudget`
    partition (never the shared detect pool)… verified by a budget-accounting test bounding
    gated GETs/candidate." The test is specified but the BOUND is not specified.
  - ROADMAP.md P30 SC#5: "worst case bounded, shared pool never starved." Again, no concrete
    value for the bound.
  - v4's `EnumBudget` default is sized for ~30 GETs/candidate (`idor.rs::IdorDetector::new`:
    `enum_budget: EnumBudget::new(0)` = unlimited unless `with_cross_object` sets it).
    The default reserved_budget value in CLI/config is the implementation-defined default.

- **Failure:** An implementation that sizes the v5 `reserved_budget` default at the v4 value
  (calibrated for 3 identities × 10 = 30 GETs/candidate) would exhaust the partition on any
  scan with cross-tenant + BFLA identities configured (7 identities × 10 = 70 GETs, more than
  2× the default). Budget exhaustion → gate returns `HarnessError::BudgetExhausted` → all reads
  beyond the limit are silently neutral (gate-denied = neutral is correct per the send-monopoly,
  but the effect is that the widened matrix simply doesn't run after the budget is hit). The
  budget-accounting test (AUTHZ-05) would pass if it only checks that the budget isn't exceeded
  (not that findings are actually generated within the budget). False negative on the entire
  widened matrix for any non-trivial surface.

- **FOLD:** In AUTHZ-05, replace "verified by a budget-accounting test bounding gated GETs/
  candidate" with a concrete clause: **"the default `reserved_budget` is calibrated to support
  worst-case 70 gated GETs/candidate with all v5 relation classes configured (cross-tenant:
  trialB + ctrlB2; BFLA: trialLow + ctrlLow2; existing: owner + anon + userC = 7 identities
  × enum_window 10). The budget-accounting test verifies: (a) with all v5 identities configured
  on a 10-candidate fixture, the EnumBudget partition is NOT exhausted before all candidates are
  classified; (b) the shared detect budget is NOT decremented by any enumeration read."** The
  research recommends 1.5–2× the v4 default; carry this recommendation into the requirement as a
  concrete floor (not a vague suggestion).

---

### MAJOR-5 — STATE-02's "match within τ" collapse rule requires fuzzy clustering that the proposed HashMap-keyed implementation cannot provide; the requirement is partially unimplementable as written.

- **Phase / req:** Phase 29, STATE-02; STATE-04.
- **Evidence:**
  - REQUIREMENTS.md STATE-02: "two observations **COLLAPSE** to one `ControlState` when their
    normalized `structure_signature`s match within τ (reusing `idor::SIMILARITY_THRESHOLD =
    0.85`)."
  - STATE-MODEL.md §2.2: "COLLAPSE when normalized structure signatures match within threshold τ
    … identity shortcut when signatures are equal" — implies equality shortcut is a special case
    of the τ check, not the only case.
  - REQUIREMENTS.md STATE-01: `state_id = hash(target_revision, route_class, structure_signature,
    client_class)`. A HashMap keyed on `state_id` collapses **only** observations whose
    `structure_signature` strings are **identical** (produce the same hash) — not within τ.
  - STATE-MODEL.md §8 claim #11: τ carry-over from body-similarity to structure-signature
    similarity is graded **MEDIUM** — the research itself flags this.
  - CrawlJax (cited in STATE-MODEL.md §1.2): near-duplicate abstraction via τ is "mandatory,
    not optional" — cosmetic diffs (timestamps in links, dynamic IDs in hrefs not stripped by
    `idor::normalize`) create spurious separate states without it.
  - STATE-04 says the index is a `HashMap<state_id, ControlState>` promoted from the existing
    `seen_bodies: HashSet<String>`. No clustering step is mentioned anywhere.

- **Failure:** The HashMap-keyed implementation implements equality collapse only. Two pages
  that differ by one cosmetic interaction key (e.g., an A/B-tested recommendation link, a
  session-scoped "your recent items" nav entry, a variation in anchor text from a personalization
  system) would produce different `structure_signature` strings → different `state_id`s → two
  separate ControlStates. With τ=0.85 on a page with 4 interaction keys, losing 1 key yields
  Jaccard = 3/4 = 0.75 < τ — already a split under the body-similarity analogy, even though
  functionally the same control state. `idor::normalize` strips UUIDs/epochs/CSRF from VALUES
  but does not strip cosmetic variation from link ANCHORS or form STRUCTURE (a link whose href
  changes vs. one whose text changes are both interaction keys). Over the full crawl, spurious
  state explosion degrades coverage. STATE-02 as written requires τ-fuzzy collapse; STATE-04's
  HashMap provides only equality collapse. The SC tests ("same-URL/different-content collapses"
  = identical structure_signature, "different-actor-view collapses" = same structure_signature
  from the same crawl observation) only test the equality-shortcut path, not the τ≠1.0 path.

- **FOLD:** Resolve the contradiction in STATE-02. Choose one of:
  **(A)** Restrict STATE-02 to equality collapse: change "match within τ" to "produce equal
  normalized `structure_signature` strings" — collapse = same hash, no clustering needed, the
  HashMap implementation is correct. τ still controls similarity for CONTENT comparison (the
  original BOLA differential use); it does not apply to structure_signature collapse. Acknowledge
  in STATE-02 notes: "structure_signature equality (not τ-fuzzy) is the collapse criterion;
  `idor::normalize` is relied on to reduce cosmetic variation before hashing."
  **(B)** Specify the clustering mechanism: at `fold_esm_outputs`, after computing all
  `state_id`s, run a merge pass that collapses states within τ (e.g., group by route_class,
  then within each group compute pairwise `similarity(sig_a, sig_b) >= τ` and merge; O(N²) on
  per-route-class states, which is bounded by typical route cardinality). Update STATE-04's SC
  to include a fixture with near-identical structure_signatures that should collapse.
  Option (A) is strongly preferred — it matches the actual implementation intent (the
  "identity shortcut" note in the research implies equality is the primary mechanism) and avoids
  an O(N²) clustering step. Take option (A) and close the τ-fuzzy gap explicitly.

---

## MINORS (correctness/clarity; fix opportunistically before or during phase plans)

### MINOR-1 — `structure_signature` canonical string encoding is unspecified; two valid implementations could produce different strings for the same page.

- **Phase / req:** Phase 29, STATE-01, STATE-04 (determinism).
- **Evidence:** STATE-01 defines `structure_signature = the sorted-deduped set of normalized
  interaction keys (links+forms), content-stripped` but doesn't specify: delimiter between keys
  (`\n` vs `,` vs `\0`); whether form keys include the action attribute or just parameter names;
  whether link keys include the href template or just the anchor's normalized text; whether
  empty forms/links are included or filtered. `state_id = hash(…, structure_signature, …)` —
  any difference in encoding produces a different `state_id` and breaks cross-run determinism.
- **FOLD:** Add to STATE-01: **"The canonical encoding of `structure_signature` is: each
  interaction key is the normalized template of the link href or form action (after
  `Endpoint::template`/`idor::normalize`) plus the sorted list of form input names, joined as
  `action|name1,name2`; keys are sorted lexicographically and joined with `\n`; empty
  interaction sets encode as the empty string."** Expose this in the determinism test as a
  golden-value fixture (fixed page → fixed structure_signature string → fixed state_id).

---

### MINOR-2 — `workflow_phase: Option<String>` in `ControlState` has no specified value or derivation mechanism in v5, leaving it as dead struct weight or an invitation for incorrect heuristics.

- **Phase / req:** Phase 29, STATE-01.
- **Evidence:** STATE-01 defines `workflow_phase: Option<String>` with comment "set ONLY when a
  transition gate is demonstrated." STATE-MODEL.md §5.2 DEFER list defers
  `resource_lifecycle_classes` and `restoration_recipe_refs` to v10+. But `workflow_phase`
  itself is in the shipped struct with no v5 population path. If left undeclared, implementers
  may attempt to infer it from auth-state changes or route patterns, producing non-deterministic
  or incorrect phase labels.
- **FOLD:** Add to STATE-01 or its implementation notes: **"In v5, `workflow_phase` is always
  `None`; no mechanism to infer workflow transitions ships until v10 (stateful mutation chains).
  The field is reserved for forward compatibility. Tests MUST assert `workflow_phase == None`
  for all v5 ControlState assignments."**

---

### MINOR-3 — The standing invariant's parenthetical on `SUSPICIOUS_ACCESS_DIFFERENTIAL` reads as prohibiting the correct honest finding class, not permitting it.

- **Phase / req:** ROADMAP.md standing invariants; P30 SC#1, SC#2.
- **Evidence:** Standing invariants (ROADMAP.md): "no fabricated policy
  (`SUSPICIOUS_ACCESS_DIFFERENTIAL`, never invented `POLICY_VIOLATION`)." As written, both
  `SUSPICIOUS_ACCESS_DIFFERENTIAL` and `POLICY_VIOLATION` appear as co-equal examples of what
  NOT to do. P30 SC#1 emits `SUSPICIOUS_ACCESS_DIFFERENTIAL` as the correct honest verdict
  for cross-tenant absent the §13.7(3) gate; SC#2 emits it absent an operator role policy.
  An implementer reading the standing invariant literally could conclude both classes are
  forbidden and emit nothing — or emit `Medium/Tentative` without a finding class at all.
- **FOLD:** Reword the standing invariant: **"no fabricated `POLICY_VIOLATION` — the correct
  no-policy-known differential verdict is `SUSPICIOUS_ACCESS_DIFFERENTIAL`; the correct
  lifecycle-or-role verdict without operator policy is `SUSPICIOUS_ACCESS_DIFFERENTIAL`; only
  strong generic boundary evidence or a declared operator policy may produce `POLICY_VIOLATION_
  VALIDATED` or `SECURITY_BOUNDARY_VIOLATION_VALIDATED`."**

---

### MINOR-4 — P27 SC#2 only proves "no attributes → v4 byte-identical"; it does not verify that attributes-present does not silently alter send behavior.

- **Phase / req:** Phase 27, PRINCIPAL-01.
- **Evidence:** REQUIREMENTS.md PRINCIPAL-01: "Attaching attributes changes **no** send behavior."
  ROADMAP.md P27 SC#2: "An identity with **no** relation attributes behaves byte-identically to
  v4." This tests the null-attributes path. An implementation bug that pre-filters which
  endpoints to replay (e.g., skips endpoints that don't match the tenant scope) or modifies the
  gate chain based on `RelationAttrs` would violate PRINCIPAL-01 but would not be caught by
  SC#2 (since SC#2 only exercises no-attribute identities).
- **FOLD:** Add to P27 SC#2 or as SC#3: **"An identity configured with `role`, `tenant`, and
  `lifecycle` attributes makes the SAME requests through the SAME gate chain as the equivalent
  identity without attributes; attributes influence only post-response relation classification,
  not the send, method, scope, budget, or rate gates. Proven by comparing request logs for
  identical-credential identities with and without `RelationAttrs` on the same candidate set."**

---

### MINOR-5 — A real redeploy that changes no observable black-box signal will not be detected; this §6.1-adjacent gap is undocumented and could mislead operators.

- **Phase / req:** Phase 28, REVISION-03.
- **Evidence:** STATE-MODEL.md §4.1 signal table grades schema_fingerprint MEDIUM ("a redeploy
  that adds/removes routes changes it; a code-only change may not") and build headers MEDIUM
  ("commonly present but often generic/absent"). Asset content-hashes are HIGH but only when
  apps use content-hash-in-filename schemes (webpack/Vite); many apps use query-string
  versioning or ETags that don't change on logic-only deploys. REVISION-03 SC only verifies the
  DETECTED-drift case. No SC or note addresses the case where a real redeploy produces no
  observable fingerprint change and the scanner silently reuses the old plan.
- **FOLD:** Add to P28 notes or REVISION-03: **"Known limitation: a target redeploy that
  changes no black-box observable signal (same asset paths, same route set, same build headers)
  AND for which no `--deployment-id` is supplied will NOT be detected as drift — the scanner
  legitimately continues with the existing plan. This is the correct behavior under the black-box
  constraint. Operators who need reliable revision tracking across logic-only deploys MUST supply
  `--deployment-id <new-id>` at each deploy."**

---

### MINOR-6 — Unconditional `#[derive(Serialize, Deserialize)]` on `ControlState`/`ActorStateOverlay`/`TargetRevision` grows the default binary's serde-derived code beyond what the `persist` feature requires.

- **Phase / req:** Phase 29, STATE-04; BUILD-09.
- **Evidence:** STATE-MODEL.md §5.2/§5.3 struct definitions show `#[derive(Debug, Clone,
  PartialEq, Eq, Serialize, Deserialize)]` unconditionally on `ControlState`, `ActorStateOverlay`,
  and (§5.1) `TargetRevision`. `EngineConfig` in `src/evo/mod.rs:54` already derives serde
  unconditionally (confirmed by code read), so serde IS in the default binary — this does not
  add a new crate (BUILD-09's "no new dependency" is satisfied). However, STATE-04 states "the
  default binary graph gains **no serde-edge growth** beyond the `persist` feature." Unconditional
  serde derives on three new types in default-build modules violate this clause: serde-generated
  impl code for `ControlState::serialize`, `ControlState::deserialize`, etc. is linked into the
  default binary even when `--persist` is not used and the types are never serialized.
- **FOLD:** Apply the v4 RT:MAJOR-4 pattern: `#[cfg_attr(feature = "persist", derive(Serialize,
  Deserialize))]` on `ControlState`, `ActorStateOverlay`, and `TargetRevision`. The non-persist
  default build carries the types with no serde code; the persist feature links the serde impls.
  Verify with BUILD-09's gate: `cargo build` (no features) produces a binary no larger than
  v4 baseline + the new type layouts; `cargo build --features persist` compiles serde impls.
  Note: the `QueueItemWire` precedent in `persist.rs` confirms this pattern is already used and
  well-understood in the codebase.

---

## What's already right — do NOT change these (independently verified this pass)

1. **The actor-overlay architecture correctly preserves the BOLA differential invariant by
   construction.** The `state_id` is always computed from the owner's crawl-phase observation
   (via `fold_esm_outputs`). Multi-identity detect-phase reads record overlays keyed on the
   OWNER's pre-established `state_id`, never recomputing it from the trial actor's response.
   Over-splitting on actor-visible differences is architecturally impossible: overlays reference
   the owner's `state_id`; they never create new entries in the ControlState index. STATE-03's
   "by construction" claim holds for this design.

2. **The fail-open resume seam in `persist.rs` is exactly right.** `CheckpointDriver::new`
   (persist.rs:285–353) validates `ck.schema_version == SCHEMA_VERSION && ck.config_hash ==
   config_hash` and fails open cleanly (fresh crawl + warning) on any mismatch. Folding
   `revision_id` into `config_hash` (or as a parallel field in `Checkpoint`) is a one-field
   addition to an existing, correct mechanism. The NEVER-clobber and NEVER-silent-mis-resume
   guarantees are real and ship-proven (persist.rs:292–312, 337–353).

3. **The `EnumBudget` reservation (RT:MAJOR-1's fix) is correctly extended.** The widened matrix
   drawing from the SAME reserved `EnumBudget` partition (not the shared detect budget) is the
   correct architecture. `replay_as_metered` (harness.rs, referenced by AUTHZ-05 and F6 of
   AUTHZ-ORACLES.md) is the sole send path for all new relation reads — send-monopoly intact.

4. **The lifecycle oracle's default "not assessed" path is correctly designed.** AUTHZ-03's
   "absent the revoked credential, report 'requires revoked-actor credential / not assessed',
   never 'clean'" is the precisely correct honesty-contract position for operator-dependent
   capability. The revocation-took-effect control (G2 denied on a known-protected endpoint)
   correctly isolates the revocation variable. INCONCLUSIVE vs not-assessed are correctly
   distinguished.

5. **The phase dependency ordering is sound and genuinely forced.** P27 (RelationClass)
   → P29 (state_id uses RelationClass for overlay); P28 (revision_id) → P29 (state_id hashes
   target_revision). P27 and P28 are truly independent (zero code overlap). P30 correctly
   depends on P29 (overlays share state_id) and P27 (relation tags). No hidden cycle exists.

6. **No new crate is required.** The research and roadmap's "no new crate" claim is verified:
   `idor::normalize`/`similarity` (existing), `extract_forms`/`extract_links` (existing),
   `ladder::Signals` (existing), `Harness::replay_as_metered`/`EnumBudget` (existing),
   `serde`/`std` (existing). The `persist` feature's redb edge is unchanged. BUILD-09's
   banned-dep-class gate will pass. The single-static-musl default binary constraint holds.

7. **The triad noise-subtraction contract (userC → ctrlB2/ctrlLow2) is correctly generalized.**
   The research's claim that the per-user personalization noise-subtraction idiom from v4
   (`idor.rs:373–438`) generalizes exactly to tenant-axis (ctrlB2) and role-axis (ctrlLow2)
   noise controls is sound and prior-art validated (EvoCrawl IVD triad §III-C2, the paper's
   own §V-C dominant FP analysis). The `user_c` honesty gate at idor.rs:411-425 (`high_qualified
   && enforcement_witness`) carries over structurally; MAJOR-1 above corrects its scope for BFLA.

8. **The deferred over-engineering cluster is correctly scoped.** All eight of the STATE-MODEL
   §7 DEFER items (belief-state IR, dependency hypergraph, resource lineage, Pareto/QD archive, SessionGeneration struct, latent_predicate_set, restoration_recipe_refs, protocol_fingerprints) are held with explicit earning triggers in STATE-MODEL.md §7 — none are pulled forward into v5.

---

_Editorial note (architect): the review generation ended mid-item-8 above; the item is completed from STATE-MODEL.md §7. All findings (2 blockers / 5 majors / 6 minors) are complete and folded into REQUIREMENTS.md + ROADMAP.md._
