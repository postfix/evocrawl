---
author: architect
responsible: architect
phase: 27
phase_type: implementation
hard_bar: false
security_relevant: false
design_fork: true
---

# Phase 27: Principal & relation model — Context

**Gathered:** 2026-07-17
**Status:** Ready for planning

<domain>
## Phase Boundary

Extend the harness `Identity` with **data-only** `RelationAttrs { role, tenant, lifecycle }` (all
optional) and derive an explicit **`RelationClass`** per identity — the substrate the widened
relational-authz matrix (P30) and the actor-overlay (P29) key on — **without changing any send
behavior**.

In scope: the `RelationAttrs` tag on `Identity`; the `RelationClass` enum (8 §13.3 rows, verbatim);
a pure derivation function `RelationAttrs (+ owner reference) → RelationClass`; CLI + config wiring to
declare attributes on the **existing** owner / others / userC / anonymous identities.

Out of scope (belongs to later phases): the relation **oracles** and the widened matrix logic (P30);
the `ControlState`/`ActorStateOverlay` primitive and its persist round-trip (P29); surfacing
`RelationClass` in JSON/NDJSON/SARIF output + per-relation coverage labels (P31); adding the P30 trial
identity slots (tenant-B, tenant-C noise control, lower-role, revoked). This phase adds the plumbing
onto the four identities that already exist; it does **not** add new identities.

</domain>

<decisions>
## Implementation Decisions

### Derivation policy
- **D-01 (model):** RelationClass derivation is **hybrid** — structural for tenant/lifecycle, tagged
  for role. `tenant` is compared to the **owner's** tenant → `PeerSameTenant` (equal) /
  `CrossTenant` (differ). `lifecycle = Revoked` → `Revoked`. `role` → `LowerRole` **only when the
  identity is explicitly tagged as the low-privilege trial** (e.g. `role = "low"`), **never** a role
  hierarchy the scanner computes. This honors §13.3/F5: no `admin-always` / `same-role-denied` /
  role-ranking assumption (AUTHZ-ORACLES open-Q#4). `Privileged` and `Delegated` are **never
  auto-derived** in v5 (v5-not-assessed rows exist in the enum but no identity maps to them).
- **D-02 (multi-attr precedence):** `RelationClass` is **one value per identity**. When several
  relation-bearing attrs are set, a **fixed, documented precedence** resolves it:
  `Revoked > CrossTenant > LowerRole > PeerSameTenant`. A revoked cross-tenant identity classifies as
  `Revoked`. `Owner` and `Anonymous` sit **outside** this precedence (positional, see D-06). The
  precedence MUST be golden-tested for cross-run determinism.

### Declaration surface
- **D-03 (surface):** Declare attributes via **flat CLI flags** matching the v4 pattern —
  `--idor-role` / `--idor-tenant` / `--idor-lifecycle` (+ `--idor-userc-*` variants) — wired through
  `build_scan_identity`, **and** accepted in the existing config file (ROADMAP criterion 1 says "via
  CLI/config"). No `[[identity]]` registry in this phase.
- **D-04 (scope):** Phase 27 is **plumbing only** on the four identities that already exist
  (owner / others / userC / anonymous). It does **NOT** add the P30 trial identity slots. The richer
  identity registry, if ever needed, is a P30 concern and stays deferred.

### Attribute typing
- **D-05 (typing):** Newtypes + a `Lifecycle` enum: `RoleClass(String)`, `TenantId(String)`,
  `enum Lifecycle { Active, Revoked }`. The `Revoked` derivation is an enum match, not a fragile
  string compare. `Identity` gains **one** field, `relation: Option<RelationAttrs>`, where
  `None` == attribute-free == **byte-identical v4** (the clean anchor for the unchanged-v4-behavior
  test). Inside `RelationAttrs`: `role: Option<RoleClass>`, `tenant: Option<TenantId>`, `lifecycle`
  defaults `Active`.

### Owner-reference model
- **D-06 (structural Owner/Anon + owner reference):** `RelationClass::Owner` is assigned to
  `harness.owner()` structurally; `RelationClass::Anonymous` to the anonymous identity structurally —
  neither is attr-derived ("Owner" is a role in the differential, not an attribute). Every **other**
  identity is classified **relative to the owner's** `RelationAttrs` (the tenant comparison needs the
  owner's tenant as the reference frame).
- **D-07 (no-tenant honesty):** If the owner has **no** tenant attr but a trial carries `tenant = B`,
  cross-tenant **cannot** be proven → do **NOT** fabricate `CrossTenant`. Classify as
  `PeerSameTenant` (the honest default) and let P30's oracle carry the "owner tenant unknown"
  coverage status. Never assert a boundary from an absence.

### the architect's Discretion (research-default, noted, not separately discussed)
- **DX-01:** `RelationClass` is **not** surfaced in JSON/NDJSON/SARIF output in phase 27 — output +
  per-relation coverage labels are phase 31.
- **DX-02:** The derivation is a **pure function** (no I/O, no send coupling); a gate-denied read or
  the send path is untouched.
- **DX-03:** **No serde / persist coupling** in phase 27; the overlay's persist round-trip (with the
  `SCHEMA_VERSION` bump) is phase 29.
- **DX-04:** Exact module placement of the derivation fn (in `idor.rs` alongside the identities, or a
  small sibling module) is the planner/engineer's call.

</decisions>

<must_haves>
## Constraints (non-negotiable — these are NOT lenses)

- **MH-01 (byte-identical, RT:MINOR-4):** Attaching `RelationAttrs` changes **no** send behavior.
  `replay_as_metered`, the five-gate chain (scope→method→destructive→budget→rate), `OriginScopedJar`,
  and the reserved `EnumBudget` partition are byte-identical. An identity with `relation: None`, and
  an identity **with** `role`/`tenant`/`lifecycle` set, make the **same** requests through the **same**
  gates as the equivalent attribute-free identity — attrs influence only post-response relation
  classification. Proven by comparing request logs for identical-credential identities with vs
  without `RelationAttrs`, and by an unchanged-v4-behavior test.
- **MH-02 (enum shape, PRINCIPAL-02):** `RelationClass` encodes exactly the 8 §13.3 rows verbatim —
  `Owner, PeerSameTenant, CrossTenant, LowerRole, Anonymous, Privileged, Delegated, Revoked`.
- **MH-03 (standing invariants, every phase):** No new crate / no new dependency class; single-static
  -musl default graph unchanged; one gated send chokepoint; black-box only. Data-only, pure-Rust code
  on existing crates (`serde`/`std`).
- **MH-04 (deterministic derivation):** The derivation (including D-02 precedence) is a pure,
  RNG-free function; identical attrs ⇒ identical class across runs; golden-value tested.

</must_haves>

<disciplines>
## Lenses surfaced for this phase

> **Lenses, not rules.** Each entry is a perspective surfaced for this phase. Downstream agents engage
> with these: adopting, refining, or reasoning past them. Divergence-with-reasoning is a successful
> interaction.

~~~yaml
disciplines:
  - section: "inline"
    name: "conservative-relation-classification"
    scope: ["RelationClass derivation fn", "src/detect/idor.rs identity classification"]
    guidance: >
      Classify a relation only when the evidence grounds it. Do not assert a boundary from an
      absence: no CrossTenant without the owner's tenant as a reference (D-07); no LowerRole from a
      bare role difference — only from an explicit low-trial tag (D-01). When a relation cannot be
      grounded, prefer the more conservative class (PeerSameTenant) and leave the honest coverage gap
      for the downstream oracle to report.
    rationale: >
      P30 is the milestone's dominant false-positive risk (EvoCrawl §V-C); a fabricated CrossTenant /
      LowerRole label here propagates into a fabricated finding there. §13.3/F5 forbids role-hierarchy
      and same-role-denied assumptions. Conservative classification keeps the widened differential
      sound at its foundation.
    override_signals:
      - "the operator has EXPLICITLY declared the reference frame (e.g. owner tenant set in config), making a structural CrossTenant comparison sound rather than an inference from absence"
      - "an operator-declared relation intent for a specific identity supersedes structural inference — honor the declaration"
~~~

</disciplines>

<canonical_refs>
## Canonical References

**Downstream agents MUST read these before planning or implementing.**

### Requirements & roadmap (authoritative scope)
- `.planning/REQUIREMENTS.md` — **PRINCIPAL-01** (data-only `RelationAttrs`, byte-identical, RT:MINOR-4)
  and **PRINCIPAL-02** (the 8-row `RelationClass` enum). Lines 40-53.
- `.planning/ROADMAP.md` §"Phase 27 — Principal & relation model" (lines 76-93) + "Standing
  invariants (verified EVERY phase)" (lines 40-63).

### Research (source-cited, confidence-graded)
- `.planning/research/v5/AUTHZ-ORACLES.md` — **F6** (the minimal identity-model add: `RelationAttrs`
  tag on `Identity`; §6.2 Principal / §6.3 overlay shape; code read of `harness.rs:29`), the
  **relation-classification precondition table** (§ lines 328-348), and **open-Q#4** (role-ranking
  black-box → operator-declared or symmetric-suspicious; the basis for D-01). F5 (why admin-always /
  same-role-denied are unsound).
- `.planning/research/v5/STATE-MODEL.md` — §6.2 `Principal{role_attributes, tenant_attributes,
  declared_relations}` / §6.3 `ActorStateOverlay` — the north-star shape `RelationAttrs` reduces from.
- `.planning/research/v5/SUMMARY.md` — the minimal data model (`RelationAttrs`, `RelationClass`) +
  the SHIP/DEFER split (lines 18-40).

### North-star spec
- `docs/ideal_modern_dast_architecture_unified_evolutionary_v3.md` — §6.2 (Principal), §6.3
  (actor-overlay), §13.3 (the relational-authz matrix rows this enum encodes).

### Code (integration seams — read before editing)
- `src/detect/harness.rs` — `Identity` struct (line 29) + its 5 `Self{…}` constructors (`anonymous`
  line 41, `authenticated` 63, `authenticated_with_jar` 92, the evo-session share, and the internal
  owner); `harness.owner()` (line 550). Adding `relation: Option<RelationAttrs>` touches only these.
- `src/detect/idor.rs` — `IdorDetector` (line 72) holds `others` / `anonymous` / `user_c`; owner is
  `harness.owner()`. This is where the 4 identities live and where classification attaches.
- `src/main.rs` — `build_scan_identity` (line 46); the `Command::Scan` arm building owner / second /
  userC identities (lines 249-297).
- `src/cli.rs` — the `--idor-*` (327-372) + `--idor-userc-*` flag family the new attribute flags mirror.

</canonical_refs>

<code_context>
## Existing Code Insights

### Reusable Assets
- **`Identity` (`harness.rs:29`)** — `{label, client, auth_ctx}`; carries no relation attrs today.
  Gains one optional field. All construction is via the 5 `Self{…}` constructors — **no external
  struct-literal** construction exists (grep-verified), so the field addition is contained and the
  byte-identical (None) proof is structurally clean.
- **`build_scan_identity` (`main.rs:46`)** — the single funnel that builds every scan identity from
  flags; the natural place to thread `role`/`tenant`/`lifecycle` in.
- **`IdorDetector` (`idor.rs:72`)** — already holds `others`/`anonymous`/`user_c` and the owner via
  `harness.owner()`; the classification of the 4 identities attaches here.
- **`--idor-*` / `--idor-userc-*` flag family (`cli.rs:327-372`)** — the established per-identity flag
  pattern the three attribute flags extend.
- **Config override mechanism** — `Config::load(cli.config, overrides)` (main.rs:77) is the existing
  "CLI/config" seam for the config passthrough (D-03).

### Established Patterns
- **Send monopoly (5-gate chain in `harness.rs`)** — UNTOUCHED. Every read still flows through
  `replay_as_metered`; attrs never influence scope/method/destructive/budget/rate.
- **Reserved `EnumBudget` partition** — unchanged; classification is post-response, spends nothing.
- **Determinism discipline (v4)** — enumeration/derivation is RNG-free + golden-tested; the new
  derivation follows suit.

### Integration Points
- `Identity` struct + 5 constructors (harness.rs) — add + default the field.
- `idor.rs` — classify the 4 held identities against the owner reference.
- `main.rs build_scan_identity` + `Command::Scan` arm — parse + thread the new flags/config.
- `cli.rs` — define `--idor-role/-tenant/-lifecycle` (+ userc variants).

### Scope risk (grounded)
- **Contained.** No `Identity{…}` struct-literal exists outside the impl; adding a field breaks
  nothing external. The only edit surface for MH-01 is the 5 constructors defaulting `relation:None`.

</code_context>

<specifics>
## Specific Ideas

- The lower-role trial is identified by an **explicit tag** (e.g. `role = "low"`), matching
  AUTHZ-ORACLES' "trial tagged `role=low`" — the scanner never ranks roles.
- The multi-attr precedence `Revoked > CrossTenant > LowerRole > PeerSameTenant` is the operator's
  ratified resolution (D-02) and must appear in a golden fixture.

</specifics>

<deferred>
## Deferred Ideas

- **P30:** the relation oracles (cross-tenant, read-only BFLA, operator-gated lifecycle), the widened
  matrix logic, and the P30 trial identity slots (tenant-B, tenant-C noise control, lower-role,
  revoked).
- **P31:** surfacing `RelationClass` + per-relation coverage status in JSON/NDJSON/SARIF.
- **P29:** the `ControlState`/`ActorStateOverlay` primitive and the persist round-trip / `SCHEMA_VERSION`
  bump.
- An `[[identity]]` config registry — only if a future phase's identity count earns it; not v5-27.

</deferred>

## Records

```yaml
decision:
  record_author: architect
  accountable_owner: architect
  id: decision/p27-relation-derivation
  subject_ref: .planning/phases/27/CONTEXT.md
  statement: "Phase 27 RelationClass derivation policy + declaration surface + attribute typing + owner-reference model."
  author: architect
  status: locked
  dependency_scope: local_only
  chosen: "Hybrid derivation (structural tenant/lifecycle relative to the owner; role->LowerRole only on an explicit low-trial tag, never a computed hierarchy); one RelationClass per identity with fixed precedence Revoked>CrossTenant>LowerRole>PeerSameTenant; Owner/Anonymous positional; no CrossTenant fabricated when the owner has no tenant (classify Peer + coverage note). Declared via flat --idor-*/--idor-userc-* flags + config passthrough, plumbing only on the existing 4 identities. Typed as RoleClass(String)/TenantId(String)/enum Lifecycle{Active,Revoked} with Identity.relation: Option<RelationAttrs> where None == byte-identical v4."
  why: "P30 is the milestone's dominant-FP risk; conservative, evidence-grounded classification at the foundation keeps the widened differential sound. Honors §13.3/F5 (no role-hierarchy / same-role-denied assumption; AUTHZ open-Q#4). Data-only, no send-path change (RT:MINOR-4), no new crate (standing invariant). Flat flags keep v4 consistency and defer the registry until an identity count earns it."
  rejected_alternatives:
    - alternative: "Fully structural derivation (any role differing from owner -> LowerRole)"
      reason: "Assumes the differing role is 'lower' -- the exact role-hierarchy assumption §13.3/F5 warns produces false negatives + fabricated policy"
    - alternative: "Config-file [[identity]] registry now"
      reason: "Larger new surface inside a low-risk foundation phase; the extra identities it would serve are a P30 concern -- deferred until earned"
    - alternative: "Assume owner is tenant-A and classify any tenant-set trial as CrossTenant"
      reason: "Asserts a boundary from an absence -- an FP source P30 (dominant-FP) cannot afford"
```

```yaml
gate_result:
  record_author: architect
  accountable_owner: architect
  id: G27-1
  kind: design_gate
  gates_subject: phase-27-principal-relation-model
  evaluator: architect
  verdict: pass
  status: accepted
  method:
    - "Surfaced two genuine design forks (derivation policy: structural | operator-declared | hybrid; declaration surface: flat flags | config registry | flags+passthrough) and ratified with the co-driver"
    - "Grounded the ratified choice in AUTHZ-ORACLES F5/F6/open-Q#4 + the standing invariants"
```

---

*Phase: 27-principal-relation-model*
*Context gathered: 2026-07-17*
