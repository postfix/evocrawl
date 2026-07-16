# v5.0 State Model — Control-State vs Actor-Overlay + Target-Revision Pinning

Research + minimal design for the **one** new v5.0 semantic primitive
(control-state separated from per-actor actor-overlay) and **target-revision pinning +
drift detection**. Grounded in the north-star spec
`docs/ideal_modern_dast_architecture_unified_evolutionary_v3.md` (§3.2, §6.1, §6.2, §6.3, §13)
and the shipped v4 code (`src/detect/harness.rs`, `src/detect/idor.rs`, `src/persist.rs`,
`src/crawl.rs`, `src/surface.rs`, `src/evo/`).

**Constraints honored (LOCKED):** black-box only (no target DB/coverage/instrumentation);
single static musl default (no new deps — every mechanism below reuses code already in the tree);
one gated send chokepoint (`harness.rs`); grow the model **one primitive at a time** (the
belief-state IR engine, dependency hypergraph, resource lineage, and Pareto/QD archive are
explicitly DEFERRED — see §7).

Confidence is graded **HIGH / MEDIUM / LOW** per major claim; a per-claim summary table is in §8.

---

## 1. Prior art: modeling state, not URL

The north-star's founding principle (§3.2) — *"A URL is an observation attribute, not a state
identity. The same URL may correspond to different control states, and different URLs may
represent the same control state."* — is not novel; it is the settled consensus of the
state-aware crawling literature. What follows is what each system actually does, and which parts
are reusable under our black-box + no-deps constraints.

### 1.1 Enemy of the State (Doupé, Cavedon, Kruegel, Vigna — USENIX Security 2012) — the load-bearing citation
- **Model:** a *symbolic Mealy machine* — `(input, current_state) → (output, next_state)`. State =
  *"anything that influences the web application's server-side code execution"* — DB, filesystem,
  memory, time — deliberately **agnostic to where the state lives**.
  Source: Doupé et al. 2012, §3.1.1. **HIGH.**
- **The externally-visible state-change signal (the key insight, and it is black-box by
  construction):** *"We detect that the state of the web application has changed when we make an
  identical request and get a different response. This is the only externally visible effect of a
  state-change."* Source: Doupé et al. 2012, §3.2. **HIGH.**
- **Page clustering is on NAVIGATION STRUCTURE, not content.** A page is modeled as the set of its
  links (anchors + forms), each a vector `⟨dompath, action, params, values⟩` stored in a prefix
  tree ("Abstract Page Tree"); pages cluster by shared link-vector prefixes, *not* by rendered
  text. Rationale, verbatim: *"the links describe how the user can interact with the web
  application. Therefore, changes to what a user can do (new or missing links) indicate when the
  state of the web application has changed."* Content changes are deliberately ignored.
  Source: Doupé et al. 2012, §3.2 / §4.1. **HIGH.**
- **State-changing-request attribution + state collapse:** a heuristic scores which request in a
  window caused the change (favoring newer, POST, previously-state-changing requests); returning to
  a prior state is solved as **graph coloring** (edges = "these two states cannot be equal").
  Source: §4.2–4.3. Relevant as background, **not** proposed for v5 (see DEFER, §7). **HIGH.**

**Takeaway for v5:** the minimal, black-box-legal notion of a *control state* is a **cluster keyed
on navigation/interaction structure** (which actions/links/forms are available), with **content
differences ignored**, and a **state split triggered only when an identical action yields a
materially different structure**. This maps 1:1 onto the north-star's ControlState (§6.3) and its
split rule (§6.3: *"Actor-visible differences do not automatically split control state. A split
occurs only when controlled replays demonstrate different workflow-control predicates…"*).

### 1.2 CrawlJax (Mesbah, van Deursen, Lenselink — ICWE 2008 / TWEB 2012) — the near-duplicate/collapse discipline
- Infers a **state-flow graph** of DOM states for AJAX apps where the URL does not change. State
  equality is decided by a **DOM comparator**, default string-equality, upgraded to **Levenshtein
  edit distance with a configurable similarity threshold τ ∈ [0,1]**. Source: Mesbah et al.,
  *Crawling Ajax by Inferring UI State Changes*, ICWE 2008; TWEB 2012. **HIGH.**
- **Near-duplicate abstraction is mandatory, not optional.** Cosmetic diffs (timestamps, dynamic
  IDs, ads, element reordering) must be *stripped/normalized* before comparison ("stripped-DOM" /
  comparator chain, e.g. a datetime comparator), or the graph explodes into functionally-identical
  duplicate states. *"no systematic means have been proposed to estimate [τ] automatically"* — it
  is an operator-tuned knob. Source: CrawlJax docs + Mesbah TWEB 2012. **HIGH** (mechanism),
  **MEDIUM** (the specific "no auto-τ" quote, secondary sources).

**Takeaway for v5:** we already ship exactly this normalization — `idor::normalize()` strips
UUIDs/epochs/CSRF-nonces and `idor::similarity()` is normalized-equality + Jaccard fallback
(`src/detect/idor.rs:730–772`). The v4 evo executor **already reuses `idor::normalize` as its
R_state novelty key** (`seen_bodies: HashSet<String>`, `default_executor.rs:631`). That set is a
*nascent, un-named control-state index*: two responses that normalize equal are "the same state"
today. v5 formalizes it; it invents no new comparator and adds no dep. **HIGH.**

### 1.3 BlackWidow (Eriksson, Pellegrino, Sabelfeld — IEEE S&P 2021)
- Builds an **inter-state navigation graph**, tracks inter-state dependencies (workflow edges), and
  incorporates JavaScript events as first-class edges to reach otherwise-hidden elements. It is the
  crawler EvoCrawl benchmarks against and beats on server-state exploration. Source: Eriksson et al.
  2021; EvoCrawl paper §I, §V. **HIGH** (existence/role), **MEDIUM** (internal detail, from
  secondary description).

### 1.4 The EvoCrawl paper itself (`.planning/reference/paper/2025-366-paper.pdf`)
- EvoCrawl's *fitness signal for "did state change"* is **grey-box: it queries the server-side
  database for a tainted value** to confirm a form submission ("A successful form submission is
  determined by inspecting the server-side web application's database … the ESM then queries
  whether the tainted value is injected into the database"). Source: paper §III-B4. **HIGH.**
  → **We CANNOT use this** (black-box constraint). Our shipped black-box substitute is `R_state`
  (normalized-response-body novelty via `idor::normalize`) + `R_surface` (novel forms/links) —
  `src/evo/fitness.rs`, `default_executor.rs`. This is the crux: v5's control-state must be
  observable *externally only*.
- EvoCrawl's **IVD** builds a **sitemap = navigation graph of URLs** (userA crawls, a replayer
  replays each edge to label it public/private, and a **triad control userC** at userB's privilege
  level subtracts per-user personalization noise). Source: paper §III-C2, §IV. **HIGH.** This is
  the direct ancestor of both our v4 differential replay *and* the actor-overlay idea: **one shared
  navigation structure, per-actor accessibility labels layered on top.** We already ship the triad
  as the `user_c` honesty contract (`idor.rs:77–80, 373–438`).

### 1.5 Production DAST: OWASP ZAP & Burp Suite
- **ZAP** models session/state operationally, not as a first-class state machine: a *Context* holds
  session-management + authentication config; the AJAX Spider drives a real browser, auto-logs-in,
  identifies session tokens (looks for `Authorization` header / JSON `AccessToken`/`token`), and has
  explicit **logout avoidance** to not fall out of state. Source: zaproxy.org (AJAX Spider / session
  management docs). **HIGH** (behavior), **MEDIUM** (exact token-name heuristics, secondary).
- **Burp Suite Target → Site map** aggregates observed + inferred content into a tree; grayed-out
  nodes = *predicted-but-not-yet-observed*. Crucially, Burp supports **comparing site maps under
  different conditions (authenticated vs. unauthenticated, or different user roles) to identify
  access-control vulnerabilities.** Source: portswigger.net (Target/Site map docs). **HIGH.**
  → This "same structure, per-role overlay, diff the overlays" is exactly the **actor-overlay**
  primitive, already validated in a shipping commercial tool.

**Synthesis.** The minimal useful *control state* = **a cluster of observations keyed on
interaction/navigation structure (available actions/links/forms) under a fixed target revision,
with content noise normalized away.** Two observations **collapse** to one state when their
normalized structure signatures match within τ; they **split** only when an *identical action
demonstrably yields a different structure* (Enemy-of-the-State's identical-request→different-output
signal) — never on content-only or actor-visible-only differences.

---

## 2. Control-state: the state-split / collapse decision rule

This is the heart of the primitive. It is fully black-box and reuses shipped code.

### 2.1 The state signature (what identity is keyed on)
For an observation `O = (route_class, response, client_signals)`:

- `route_class` = the normalized endpoint template already produced by
  `surface::canonical` / `Endpoint::template` / `candidate::template_for_url`
  (`/item/1` and `/item/2` → `/item/{id}`; query values dropped). **Signal: shipped.**
- `structure_signature` = the **sorted, deduped set of interaction keys** extractable *right now*
  from the response by `extract_forms` + `extract_links` (the evo `observe_surface` harvester,
  `default_executor.rs:502–528`), each key normalized via `idor::normalize`. This is
  Enemy-of-the-State's link-vector page model, spelled in the extractors we already own.
- `client_class` = the coarse `ladder::Signals` bitset already computed per page
  (`spa_markers`, `route_manifest`, `data_endpoints`, `unresolved_routes` — `ladder.rs:86–102`).

`state_id = hash(target_revision, route_class, structure_signature, client_class)`.

### 2.2 The rule
```
COLLAPSE (same ControlState) when:
    normalized structure signatures match within threshold τ
    (τ reuses idor::SIMILARITY_THRESHOLD = 0.85; identity shortcut when signatures are equal).
    → CONTENT differences are ignored (per Enemy-of-the-State §3.2, CrawlJax stripped-DOM).
    → ACTOR-visible differences are ignored (they become an ActorStateOverlay, §3).

SPLIT (new ControlState) only when a controlled replay DEMONSTRATES a structural difference:
    an identical action/request (same actor, same inputs) yields a structure_signature that
    diverges beyond τ — i.e. Enemy-of-the-State's "identical request → different response"
    (§1.1), which is the sole externally-visible evidence of a server-side state change.
    A workflow-phase gate or a resource-lifecycle transition that changes available actions is
    the same signal in different clothing.
```

**Why this rule and not "split on any observed difference":** splitting on content or actor
differences is precisely the FP explosion CrawlJax's near-duplicate abstraction exists to prevent
(§1.2) and the north-star forbids (§6.3, §22 principle 24: *"Concrete resource identifiers and
session generations do not fragment actor-independent control-state identity"*). See §3.2 for why
it is *catastrophic* specifically for our BOLA engine.

**Confidence: HIGH** that this is the correct minimal rule (three independent prior systems +
north-star converge on it); **MEDIUM** on the exact τ value carrying over from body-similarity to
structure-signature similarity (τ is an operator-tunable knob per §1.2 — ship the reused 0.85 as a
default, expose it, do not claim it is optimal).

---

## 3. Actor overlay: representing per-actor differences WITHOUT splitting control state

### 3.1 The representation
A `ControlState` is **actor-independent** (§6.3). Per-actor observation differences are recorded as
a *layer over the same `state_id`*, never as a new state:

- The overlay binds a **principal** (v4 `Identity.label`) + its v5 attributes (role, tenant,
  relation class) to a `state_id`.
- It records **what this actor sees** at that state (`visible_actions`, `visible_fields`) — the
  *delta* against the control state's structure, exactly Burp's "compare site maps across roles"
  (§1.5) and EvoCrawl's per-user public/private edge labeling (§1.4).
- It carries an **evidence handle** (a `ReproducibleRequest` + normalized body) for the honesty
  contract (§3.5 of the spec: evidence before conclusion).

The control state answers *"where in the workflow / what structure"*; the overlay answers *"what
can THIS principal do/see here."* The BOLA differential is then a comparison **across overlays that
share one `state_id`** — the only variable is the actor.

### 3.2 The FP / complexity trap (why over-splitting is fatal HERE, not just wasteful)
If you split control state on every actor-visible difference:

1. **State explosion** (the generic CrawlJax/near-duplicate cost, §1.2): N actors × M cosmetic
   deltas → up to N×M "states" that are one functional state. **MEDIUM–HIGH.**
2. **It destroys the BOLA differential (the specific, fatal cost).** v4's entire IDOR/BOLA soundness
   rests on owner and peer occupying the **same** control state so the *only* difference is the
   actor identity (`idor.rs` replays the *verbatim* request under owner → anonymous → each other and
   diffs `similarity(owner_body, other_body)`). If owner and peer are modeled as being in *different
   control states*, there is no shared baseline to diff — every trial reads as "different state,
   incomparable," collapsing both recall (real leaks look like state differences) and the positive
   control (`assert positive_control(owner_view…)`, §13.5). **HIGH** — this is a direct consequence
   of the shipped decision procedure in `src/detect/idor.rs:149–256`.
3. **It re-encodes as structure the exact noise the triad already subtracts.** Per-user
   personalization (username, email, avatar in the body) is what `user_c` noise-subtraction exists
   to cancel (`idor.rs:373–392`; EvoCrawl paper §III-C2). Promoting those diffs to a *state split*
   would re-introduce, as model structure, the noise we spent a whole control identity to remove.
   **HIGH.**

**Rule, restated for the overlay:** an actor-visible difference updates an *overlay field*; it is
promoted to a *control-state split* **only** if a controlled replay proves the same *action* yields
a different *structure* for a **fixed** actor (§2.2). Actor ≠ structure.

---

## 4. Target-revision fingerprinting (§6.1) + drift detection

### 4.1 Practical black-box fingerprint sources (graded by stability × drift-sensitivity)
A good revision fingerprint is **stable across benign re-observation** (low FP) yet **changes on a
real redeploy** (drift-sensitive). Candidate signals, black-box observable by EvoCrawl:

| Source | Observable via | Stability | Drift-sensitivity | Grade |
|---|---|---|---|---|
| **Operator-supplied deployment ID** (CLI/env) | new flag | perfect | perfect | **HIGH** — authoritative when present; §6.1 lists it explicitly |
| **Content-hashed static-asset paths** (`/assets/app.4f3a9c2b.js`) | already scanned by `jsanalyze`/`ladder` bundle discovery | high | high | **HIGH** — webpack/Vite emit `[contenthash]` filenames that change iff the built asset changes (webpack docs, "caching" guide) |
| **Build/version headers** (`X-Powered-By`, `Server`, `X-Build-Id`, `X-Version`, `X-App-Version`) | HTTP response headers (currently only 4 retained — see §5.3) | medium | medium | **MEDIUM** — commonly present but often generic/absent; OWASP notes many are stripped in prod |
| **Route/endpoint-template set hash** (the discovered surface shape) | hash of `SurfaceInventory` templates | medium-high | medium | **MEDIUM** — a redeploy that adds/removes routes changes it; a code-only change may not |
| **`ETag` / `Last-Modified` on the seed doc** | response headers | medium | medium | **MEDIUM** — RFC 9110 §8.8: entity-tag changes when the representation changes; per-resource, not app-wide |
| **API schema hash** (OpenAPI/GraphQL introspection digest) | not yet imported (v6) | high | high | **DEFER to v6** — no adapter shipped |
| **Selected response-body hashes** (normalized seed page) | `idor::normalize` + hash | low | high | **LOW as identity** — too noisy alone; usable only as a *tiebreak* |

**Minimal, stable-enough-yet-drift-sensitive fingerprint (the recommendation):**
```
revision_id = hash(
    deployment_id            // if operator-supplied → dominates (authoritative)
  ⊕ sorted(asset_fingerprints)   // content-hashed bundle paths — the primary auto signal
  ⊕ schema_fingerprint       // hash of discovered endpoint-template set
  ⊕ sorted(build_headers)    // Server / X-Powered-By / X-*-Version, when present
)
```
Rationale: asset content-hashes are the single most reliable black-box redeploy signal (they exist
precisely to bust caches on rebuild); the schema-shape and build headers are corroborating, cheap,
and already observed; the operator ID short-circuits everything when supplied. Raw response-body
hashes are **excluded** from identity (too FP-prone) but MAY be a low-weight tiebreak.
**Confidence: HIGH** on the signal ranking; **MEDIUM** on the exact combination earning its keep
before a finding demands it (start with asset-hashes + operator ID; add the rest lazily).

### 4.2 Drift detection + what "MUST NOT silently reuse old plans" implies for the redb frontier
§6.1: *"A changed fingerprint creates a new revision or a drift investigation; it MUST NOT silently
reuse old plans."* v4 persists state (`--persist`/`--resume`, opt-in redb frontier, `src/persist.rs`)
and **already has the exact seam** this rule needs:

- `persist::config_hash(seed, opts)` (`persist.rs:215`) hashes `SCHEMA_VERSION + seed + scope +
  includes`. On resume, `CheckpointDriver::new` (`persist.rs:285–312`) **fails open** — fresh crawl +
  warning, never a silent mis-resume — when `config_hash` mismatches or `schema_version` differs.
- **v5 change (minimal):** compute `revision_id` at seed fetch and **fold it into the resume
  validation** (either mix it into `config_hash`, or add a sibling `revision_id` field to
  `Checkpoint` and require equality alongside `config_hash`). Then a resume against a **drifted
  target** takes the existing fail-open path: **invalidate the persisted frontier/dedup/evo
  checkpoint and re-investigate from the seed**, with a warning — never silently reuse the old
  frontier. This is one added field + one added equality check in the already-shipped guard; it
  needs no new dep and no new failure machinery (the fail-open, never-clobber logic exists).
  **Confidence: HIGH** — the seam, the fail-open contract, and the "never silently resume a
  different run" guarantee are all already implemented (`persist.rs:15–18, 292–312, 337–356`); v5
  only widens the equality key from *config* to *config + revision*.
- **Live (non-resume) drift:** the fingerprint is computed once at seed; if a mid-crawl
  re-observation of the seed's asset-hashes/build-headers diverges, raise a *drift investigation*
  (mark the model revision stale, stop trusting cached control-states). For v5 the conservative,
  minimal behavior is: **pin at seed, compare on resume**; continuous mid-run re-fingerprinting is
  a nice-to-have, not required by §6.1's letter — DEFER the continuous variant.

---

## 5. Minimal Rust data model

Smallest structs that deliver value here. Every field maps to a signal EvoCrawl **already
observes** (cited), or is DEFERRED (§7). All are `serde`-friendly (they must round-trip through the
`persist` checkpoint) and use only std / existing-dep types — **no new crate**.

### 5.1 `TargetRevision` (§6.1)
```rust
/// A black-box-pinned target revision. A changed fingerprint ⇒ new revision or a drift
/// investigation; a persisted plan is NEVER silently reused across a fingerprint change (§6.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetRevision {
    /// Stable digest over the drift-sensitive signals below — the pinning identity (§4.1).
    pub revision_id: u64,                     // ← hash of the fields below
    /// Content-hashed static-asset paths seen in the seed HTML/bundles (primary auto signal).
    pub asset_fingerprints: Vec<String>,      // ← jsanalyze/ladder bundle discovery (shipped)
    /// Hash of the discovered endpoint-template set (surface shape).
    pub schema_fingerprint: u64,              // ← hash of surface::SurfaceInventory (shipped)
    /// Build/version headers observed on the seed (name→value, sorted; may be empty).
    pub build_headers: Vec<(String, String)>, // ← response headers (needs §5.3 header widening)
    /// Operator-supplied deployment id; authoritative when present.
    pub deployment_id: Option<String>,        // ← new CLI/env flag
    pub first_seen: u64,                      // unix secs (std::time)
    pub last_confirmed: u64,
}
```
DEFER from spec's §6.1 list: `manifest_revision`, `protocol_fingerprints` (needs the v6 protocol
adapters), full `schema_fingerprints` set (v6 OpenAPI/GraphQL import). — see §7.

### 5.2 `ControlState` (§6.3) — actor-independent
```rust
/// Actor-independent workflow location + structural class under one target revision (§6.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlState {
    /// hash(target_revision, route_class, structure_signature, client_class) — §2.1.
    pub state_id: u64,
    /// The revision this state belongs to; states NEVER span revisions (§6.1).
    pub target_revision: u64,                 // ← TargetRevision::revision_id
    /// Normalized route/location class.
    pub route_class: String,                  // ← surface::Endpoint::template (shipped)
    /// Discriminating signature: sorted set of normalized interaction keys (links+forms),
    /// content stripped. Two observations collapse iff this matches within τ (§2.2).
    pub structure_signature: String,          // ← extract_forms/extract_links + idor::normalize (shipped)
    /// Coarse client-state class bitset (SPA / route-manifest / data-endpoints / unresolved).
    pub client_class: u8,                     // ← ladder::Signals (shipped)
    /// Optional workflow-phase label, set ONLY when a transition gate is demonstrated (§2.2).
    pub workflow_phase: Option<String>,       // ← demonstrated structural transition (shipped signal)
    /// 0.0..=1.0 — how many independent observations confirmed this class.
    pub confidence: f64,
}
```
DEFER from spec's §6.3 list: `latent_predicate_set`, `restoration_recipe_refs`,
`stable_client_state_class` as a distinct field (folded into `client_class`),
`resource_lifecycle_classes` as a full type (represented only as `workflow_phase` when demonstrated).
— see §7.

### 5.3 `ActorStateOverlay` (§6.3) — the per-actor layer
```rust
/// Per-actor observation layer over a SHARED ControlState. Never splits the control state (§6.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActorStateOverlay {
    /// The shared control state this overlay observes.
    pub state_id: u64,                        // ← ControlState::state_id
    /// Principal label (the harness identity).
    pub principal: String,                    // ← harness::Identity.label (shipped)
    /// v5 principal attributes for the widened relational-authz matrix (§13.3).
    pub relation: RelationClass,              // ← NEW: the matrix key (see §6)
    pub role: Option<String>,                 // ← NEW: operator-declared role attr
    pub tenant: Option<String>,               // ← NEW: operator-declared tenant attr
    /// What THIS actor can see/do at state_id — the overlay delta (NEVER a split trigger).
    pub visible_actions: Vec<String>,         // ← extract_links/extract_forms under this identity (shipped)
    pub visible_fields: Vec<String>,          // ← form control names observed (shipped)
    /// Evidence handle for the honesty contract (§3.5): a reproducible request + normalized body.
    pub observation_evidence: Option<String>, // ← findings::ReproducibleRequest ref (shipped)
}

/// The §13.3 relation-matrix row this overlay represents — the key the widened BOLA engine trials.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RelationClass {
    Owner,             // owner, same tenant — positive control + resource fingerprint
    PeerSameTenant,    // non-owner, same role & tenant — horizontal object authz
    CrossTenant,       // same role, different tenant — tenant isolation
    LowerRole,         // lower privilege, same tenant — function + object authz
    Anonymous,         // no session — authentication boundary
    Privileged,        // admin/service actor — expected access or policy gap
    Delegated,         // delegated/shared actor — sharing semantics / overreach
    Revoked,           // stale/revoked/suspended — revocation & lifecycle authz
}
```
`RelationClass` is a verbatim encoding of the §13.3 relation matrix rows. It attaches to the
`others`/`user_c` identities the v4 `IdorDetector` already holds (`idor.rs:72–95`) — today they are
just labels; v5 gives each a relation class.

**§5.3 header widening (small, required):** `harness::retain_headers` currently keeps only 4 headers
(redirect/content signals — `harness.rs:858–878`). `TargetRevision.build_headers` needs `Server` /
`X-Powered-By` / `X-*-Version` from the **seed** response. Minimal change: retain those extra names
**for the seed fetch only** (not every request — keeps the hot path unchanged). **Confidence: HIGH**
this is a 4-name additive change with no send-plane impact.

### 5.4 `SessionGeneration` (§6.2) — DEFERRED to a thin binding, not a struct
The v4 `Identity` (`harness.rs:29–36`) already *is* the live authenticated session (own client +
cookie jar + auth context). §6.2's `SessionGeneration` (generation counter, expiry, rebind-on-proof)
is only needed for **delayed workflows** (§16.2), which v5 does not ship. **DEFER** the struct; the
overlay's `principal` label + the existing `Identity` cover v5's needs. **HIGH.**

---

## 6. Integration seam — where it attaches, and what it unlocks

### 6.1 Attaching to the crawl/evo pipeline WITHOUT a rewrite
1. **TargetRevision:** computed once in `crawl::crawl_core` at seed fetch, from the seed response
   headers + the asset/bundle discovery the ladder already performs. Stamped onto the
   `AttackSurface`/`CrawlReport` and mixed into `persist::config_hash` (§4.2). *One computation at
   one existing site.*
2. **ControlState index:** the evo executor **already maintains** `seen_bodies: HashSet<String>`
   (R_state novelty, `default_executor.rs:373,631`) — a set keyed on `idor::normalize`. Promote it
   from a `HashSet<normalized_body>` to a `HashMap<state_id, ControlState>` keyed on the §2.1
   signature. This is a data-structure widening at one determinism barrier
   (`crawl::fold_esm_outputs`, `crawl.rs:584–632`), where bodies + surfaces are already folded in
   stable, sorted order — so state assignment stays deterministic. *No new traversal, no new
   comparator (reuses `idor::normalize`/`similarity` + `extract_*`).*
3. **ActorStateOverlay:** built in the detect phase, where multiple identities already exist. The
   `IdorDetector` already holds `others` + `anonymous` + `user_c` (`idor.rs:72–95`) and already
   replays the same request under each. v5 records each identity's read *as an overlay keyed on the
   owner's `state_id`* instead of an anonymous `(endpoint, owner, other)` triple.

### 6.2 What it unlocks for the widened authz matrix (§13.3) — the payoff
The actor-overlay **is** what distinguishes relation trials. The widened matrix (cross-tenant /
role / lifecycle) is: *"for each `ControlState` reachable by the owner, enumerate one overlay per
`RelationClass` actor and run the differential."* Because all overlays share one `state_id`, the
differential's **only** free variable is the relation — which is exactly what makes the BOLA
conclusion sound (§3.2). Concretely, this reuses the v4 machinery unchanged:
- `Harness::replay_as` / `replay_as_metered` — the gated multi-identity replay (send-monopoly intact).
- `idor::normalize` / `similarity` — the shared comparator.
- The `user_c` triad noise-subtraction honesty contract (`idor.rs:373–438`) — **the No-High/Firm-
  without-userC rule carries over verbatim** to every new relation row (cross-tenant, lower-role,
  delegated, revoked). The overlay just supplies the relation label the finding reports and the
  shared state the trial diffs against.
- The §13.5 core experiment (`create fresh resource → owner positive control → per-relation trial →
  nonexistent-id control → classify`) becomes: *positive control establishes the owner overlay at a
  state_id; each relation trial is another overlay at the same state_id.*

**Confidence: HIGH** that the overlay is the correct seam for the widened matrix — it is the literal
generalization of what `idor.rs` already does (owner/peer/anon over a shared verbatim request) to
the full §13.3 relation set, and it matches Burp's shipped "diff site maps across roles" (§1.5) and
EvoCrawl's per-user edge labeling over a shared sitemap (§1.4).

---

## 7. DEFER list (north-star fields/types NOT earned yet)

Per the roadmap's *"one primitive at a time … over-engineering cluster deferred until a finding
earns it"* (`.planning/ROADMAP.md:403`). Each below is **explicitly out of v5** with the trigger
that would earn it:

| Deferred (spec ref) | Why not now | Earns its place when |
|---|---|---|
| `latent_predicate_set` (§6.3) | Needs active belief-state discrimination probes; no cheap black-box predicate oracle exists | a finding requires distinguishing a hidden server-side guard that structure alone can't reveal |
| `BeliefState { alternatives, discriminating_actions }` (§6.4) | v5 pins at seed + assigns a single state per observation; ambiguity is rare in BOLA replay | crawl hits genuine state ambiguity a *safe* discriminating action could resolve |
| `restoration_recipe_refs` (§6.3) | v4 BOLA replay is **verbatim, stateless GET** — no restoration recipe needed | stateful mutation chains ship (v10 §16) and a trial needs to restore a precondition state |
| `resource_lifecycle_classes` full type + `ResourceIdentityHypothesis` (§6.7) | Full resource lineage is the north-star's deferred over-engineering cluster | lifecycle/revocation findings (the `Revoked` relation) need versioned resource identity, not just a label |
| `SessionGeneration` struct (§6.2) | The live `Identity` already carries the session; generation/rebind is a delayed-workflow need | delayed/saga workflows ship (v10 §16.2) |
| `protocol_fingerprints`, full `schema_fingerprints` (§6.1) | No protocol adapters until v6 | GraphQL/OpenAPI import lands (v6) — then schema-hash is a first-class revision signal |
| Continuous mid-run re-fingerprinting (§4.2) | §6.1 is satisfied by pin-at-seed + compare-on-resume | a long-running crawl must survive a redeploy mid-run |
| Typed dependency hypergraph (§6.8), resource lineage, Pareto/QD archive, belief-state IR engine | Named over-engineering cluster; roadmap defers explicitly | a concrete finding class cannot be expressed without it |

---

## 8. Confidence summary (per major claim)

| # | Claim | Grade | Basis |
|---|---|---|---|
| 1 | Minimal control state = cluster on **navigation/interaction structure**, content ignored | **HIGH** | Enemy-of-the-State §3.2/§4.1; north-star §6.3; converges with CrawlJax/Burp |
| 2 | State-change = **identical action → materially different structure** (black-box legal) | **HIGH** | Doupé et al. 2012 §3.2 (the paper's key insight) |
| 3 | Near-duplicate/content noise MUST be normalized before compare; we already ship it (`idor::normalize`) | **HIGH** | CrawlJax stripped-DOM/τ; `src/detect/idor.rs:730–772`, reused at `default_executor.rs:631` |
| 4 | Over-splitting on actor-visible diffs is **fatal to the BOLA differential**, not merely wasteful | **HIGH** | direct consequence of shipped `idor.rs:149–256` + triad `user_c` (`idor.rs:373–438`) |
| 5 | Actor-overlay = per-role layer over one shared structure (prior-art-validated) | **HIGH** | Burp cross-role site-map diff; EvoCrawl IVD per-user edge labels (paper §III-C) |
| 6 | EvoCrawl's own state signal is grey-box (DB); we MUST use `R_state`/`R_surface` instead | **HIGH** | paper §III-B4; `src/evo/fitness.rs`, `default_executor.rs` |
| 7 | Content-hashed asset paths are the best black-box redeploy signal | **HIGH** | webpack `[contenthash]` caching semantics (webpack docs) |
| 8 | Build/version headers + ETag are corroborating but weaker drift signals | **MEDIUM** | often absent/generic in prod; RFC 9110 §8.8 (per-resource ETag) |
| 9 | The drift-invalidation seam already exists in `persist.rs`; v5 widens the resume key config→config+revision | **HIGH** | `persist.rs:15–18, 215, 285–312, 337–356` (fail-open, never-mis-resume) |
| 10 | The overlay is the correct seam that unlocks the widened §13.3 matrix, reusing all v4 machinery | **HIGH** | literal generalization of `idor.rs` differential; `Harness::replay_as`, `user_c` honesty contract carry over |
| 11 | τ carries over from body-similarity to structure-similarity at the shipped 0.85 default | **MEDIUM** | τ is an operator-tuned knob (CrawlJax: no auto-estimation); ship reused default, expose it, don't claim optimal |

---

## 9. Sources
- Doupé, Cavedon, Kruegel, Vigna. *Enemy of the State: A State-Aware Black-Box Web Vulnerability
  Scanner.* USENIX Security 2012. (Mealy-machine model; identical-request→different-response
  state-change signal; navigation-structure page clustering; graph-coloring state collapse.)
- Mesbah, van Deursen, Lenselink. *Crawling Ajax by Inferring User Interface State Changes.* ICWE
  2008 / *Crawling Ajax-Based Web Applications through Dynamic Analysis of UI State Changes*, ACM
  TWEB 2012. (State-flow graph; Levenshtein/τ DOM comparator; stripped-DOM near-duplicate
  abstraction.)
- Eriksson, Pellegrino, Sabelfeld. *Black Widow: Blackbox Data-driven Web Scanning.* IEEE S&P 2021.
  (Inter-state navigation graph; JS-event edges; server-state exploration.)
- Guo, Kawlay, Liu, Lie. *EvoCrawl: Exploring Web Application Code and State using Evolutionary
  Search.* NDSS 2025 (`.planning/reference/paper/2025-366-paper.pdf`). (Grey-box DB state signal —
  which we cannot use; IVD sitemap + triad userC noise-subtraction — which we ship as `user_c`.)
- OWASP ZAP documentation, zaproxy.org — AJAX Spider, session management, logout avoidance,
  session-token identification.
- PortSwigger / Burp Suite documentation, portswigger.net — Target Site map; comparing site maps
  across authentication/role conditions for access-control testing.
- IETF RFC 9110 (HTTP Semantics) §8.8 — Entity-tag (`ETag`) / `Last-Modified` validators.
- webpack documentation — "Caching" guide, `[contenthash]` output filenames.
- North-star: `docs/ideal_modern_dast_architecture_unified_evolutionary_v3.md` §3.2, §6.1–6.4, §13.
- v4 code: `src/detect/harness.rs`, `src/detect/idor.rs`, `src/persist.rs`, `src/crawl.rs`,
  `src/surface.rs`, `src/ladder.rs`, `src/evo/default_executor.rs`, `src/evo/fitness.rs`.
