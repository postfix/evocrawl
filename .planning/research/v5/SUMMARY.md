# v5.0 Research Synthesis — State-aware model

Synthesized in-band by the architect from the two targeted research passes:
`STATE-MODEL.md` (control-state/actor-overlay + target-revision pinning) and
`AUTHZ-ORACLES.md` (widened relational-authz matrix). Both are source-cited and
per-claim confidence-graded. This SUMMARY is the input to `REQUIREMENTS.md` + `ROADMAP.md`.

## Headline

v5.0 is **cheap and low-risk to build** because every piece reuses shipped v4 code:
the control-state signature reuses `idor::normalize`/`similarity` + the evo
`extract_forms`/`extract_links` harvester + `ladder::Signals`; the widened authz
matrix reuses `Harness::replay_as_metered`, the `EnumBudget` partition, the
public/soft-404/generic-template guards, the `enforcement_witness`, and the userC
noise-subtraction honesty contract **verbatim**. **No new crate** is required — the
single-static-musl default is untouched.

## The minimal data model (no new deps; all serde round-trip through `persist`)

- **`TargetRevision`** `{ revision_id, asset_fingerprints, schema_fingerprint, build_headers, deployment_id, first_seen, last_confirmed }` — §6.1. `revision_id = hash(deployment_id ⊕ sorted(asset_fingerprints) ⊕ schema_fingerprint ⊕ sorted(build_headers))`. Asset content-hashes are the primary black-box redeploy signal; operator `--deployment-id` is authoritative when present. Body hashes excluded from identity (too FP-prone).
- **`ControlState`** `{ state_id, target_revision, route_class, structure_signature, client_class, workflow_phase, confidence }` — §6.3, actor-independent. `state_id = hash(target_revision, route_class, structure_signature, client_class)`. `route_class` = shipped route templating (`surface::canonical` / `candidate::template_for_url`); `structure_signature` = sorted-deduped normalized interaction keys (links+forms) content-stripped; `client_class` = shipped `ladder::Signals` bitset.
- **`ActorStateOverlay`** `{ state_id, principal, relation, role, tenant, visible_actions, visible_fields, observation_evidence }` — §6.3, per-actor layer over a SHARED `state_id`. NEVER splits control state.
- **`RelationClass`** enum — verbatim §13.3 rows: `Owner, PeerSameTenant, CrossTenant, LowerRole, Anonymous, Privileged, Delegated, Revoked`.
- **`RelationAttrs { role, tenant, lifecycle }`** — data-only, attached to the harness `Identity`. **No change to `replay_as_metered`, the gate chain, or `EnumBudget`** — send-monopoly untouched.

## The two load-bearing correctness rules

1. **Control-state split/collapse (the fatal-if-wrong rule).** COLLAPSE when normalized structure-signatures match within τ (reuse `idor::SIMILARITY_THRESHOLD` = 0.85); ignore content AND actor-visible differences. SPLIT only when a **fixed-actor** replay proves the same action yields a divergent structure (Enemy-of-the-State's "identical request → different response", USENIX'12). **Over-splitting on actor-visible differences is CATASTROPHIC, not merely wasteful**: v4 BOLA soundness rests on owner and peer sharing ONE control state so the only free variable is the actor. Splitting per-actor destroys the differential baseline and the positive control. Actor ≠ structure.
2. **Generalized honesty contract (the No-High-without-control rule).** Every relation trial declares a **required control set**; `High/Firm` requires the matched noise/isolation control confirmed AND the enforcement/took-effect witness fired — else cap `Medium/Tentative` + attach a per-relation §22 coverage status. Silence about a relation is a bug. No `admin-always` / `same-role-denied` assumption (§13.3 forbids) → emit `SUSPICIOUS_ACCESS_DIFFERENTIAL`, never a fabricated `POLICY_VIOLATION`.

## Widened authz matrix — SHIP vs DEFER

**SHIP (sound, cheap, high-value):**
- **Cross-tenant isolation** — v4 peer oracle with the trial tagged `tenant=B` + a same-role tenant-B/C **tenant-noise control** (userC generalized to the tenant axis). Eligible for `SECURITY_BOUNDARY_VIOLATION_VALIDATED` via §13.7(3) generic-boundary path (no operator policy needed).
- **Read-only lower-privilege BFLA (differential-only)** — peer oracle with the trial tagged `role=low` + a **role-restriction witness** (low-priv denied elsewhere in-window ⇒ the target access is inconsistent enforcement, not open-by-design). Emits `SUSPICIOUS_ACCESS_DIFFERENTIAL` (no baked policy) absent an operator role policy.

**DEFER (unsound or non-black-box in v5):**
- **Lifecycle/revoked** — ship the *oracle* but **default "not assessed"**; forcing a genuine server-side revocation is not reliably black-box. Enable only with an operator-supplied revoked credential, guarded by a **revocation-took-effect control**. Honest default coverage: *"requires revoked-actor credential / not assessed"* — never "clean".
- **Mutating BFLA** (POST/PUT/DELETE, method-tampering) — blocked by the send-monopoly method gate absent `allow_destructive`; needs cleanup + side-effect validation. Operator-approved destructive mode only.
- **Delegated/shared, parent-member, resource-lifecycle transfer, dedicated admin trial** — need operator-configured relations the scanner cannot synthesize black-box, or add no sound signal (admin) in v5.

## Integration seams (real files/symbols — no rewrite)

- **`TargetRevision`:** computed once in `crawl::crawl_core` at seed fetch (reuses ladder bundle discovery + response headers); stamped on `AttackSurface`/`CrawlReport`; **mixed into `persist::config_hash`** so a resume against a drifted target takes the existing fail-open path (invalidate + re-investigate, never silent reuse). Requires a small **seed-only header widening** (`Server`/`X-Powered-By`/`X-*-Version`, ~4 names).
- **`ControlState` index:** promote the evo executor's `seen_bodies: HashSet<String>` (R_state novelty) to `HashMap<state_id, ControlState>` at the existing determinism barrier `crawl::apply_esm_batch` (which already `sort_by(page_url)` then folds bodies/surfaces with `idor::normalize` dedup → assignment stays deterministic). No new traversal/comparator.
- **`ActorStateOverlay` + widened matrix:** in the detect phase / `idor.rs`, where `others`+`anonymous`+`user_c` already exist and already replay the same request under each identity. v5 tags each with a `RelationClass` and records its read as an overlay keyed on the owner's `state_id`.
- **Budget:** one `EnumBudget` partition for ALL relations; **fetch-once, classify-against-all-relations** (never re-enumerate per relation); cap the trial-actor set to one representative + control per class. Worst case ≈ 70 gated GETs/candidate vs v4's ~30 — absorb with a ~1.5–2× reserved-budget default; shared detect pool never starved.
- **Persist coupling:** `ControlState`/`TargetRevision` serde round-trip ⇒ `SCHEMA_VERSION` auto-bump (as v4 MAJOR-5); default binary graph carries no serde-edge growth beyond the `persist` feature.
- **Output:** `report.rs` gains per-relation coverage-status labels + the new finding classes across JSON/NDJSON/SARIF.

## DEFER list (north-star fields NOT earned in v5)

`latent_predicate_set`, `BeliefState`, `restoration_recipe_refs`, full `resource_lifecycle_classes`
type + resource lineage, `SessionGeneration` struct, `protocol_fingerprints`/full `schema_fingerprints`
(→ v6 protocol adapters), continuous mid-run re-fingerprinting, typed dependency hypergraph, Pareto/QD
archive, belief-state IR engine — each with an explicit earning trigger in `STATE-MODEL.md §7`. Per the
8 guardrails: one primitive at a time; the over-engineering cluster waits until a finding earns it.

## Confidence

STATE-MODEL: 27 HIGH / 11 MEDIUM / 1 LOW. The two load-bearing rules (split-signal, over-split-is-fatal)
and the drift seam are HIGH. AUTHZ: cross-tenant + read-only BFLA soundness HIGH (OWASP API1/API5,
CWE-639/285, EvoCrawl §V-C, Autorize/AuthMatrix, PortSwigger); lifecycle black-box automatability
correctly graded LOW → deferred to operator-gated. MEDIUM knobs (τ carry-over, exact revision signal
combination) are shipped as tunable defaults, not claimed optimal.
