---
author: architect
responsible: architect
phase: 28
phase_type: implementation
hard_bar: false
security_relevant: false
design_fork: false
requirements: [REVISION-01, REVISION-02, REVISION-03, REVISION-04]
---

# Phase 28 — Target-revision pinning & drift — CONTEXT

**Gathered:** 2026-07-17 · **Status:** Ready for planning
**Source:** REQUIREMENTS.md (REVISION-01..04), ROADMAP.md (P28 SC1-4 + standing invariants),
`.planning/research/v5/{STATE-MODEL.md §4, SUMMARY.md}`, shared execution context (locked contract).

<domain>
## Phase Boundary

Compute a black-box `TargetRevision` at seed and pin the crawl/model to it; a fingerprint change on
`--resume` takes the shipped fail-open path (invalidate + re-investigate from seed with a warning),
never a silent mis-resume (§6.1). This is a **low-risk data + wiring phase**: a new pure/RNG-free
`TargetRevision` type, a seed-only header widening, a stamp on `AttackSurface`/`CrawlReport`, a
`--deployment-id` CLI/env input, and a one-line fold of `revision_id` into the already-shipped
`persist::config_hash` fail-open seam.

**In scope:** REVISION-01..04. **Out of scope (this phase):** `ControlState`/`ActorStateOverlay`
(P29 — `TargetRevision` is the substrate they key on), the widened authz matrix (P30), continuous
mid-run re-fingerprinting (DEFERRED), OpenAPI/GraphQL `schema_fingerprints`/`protocol_fingerprints`
(→ v6).
</domain>

<decisions>
## Implementation Decisions (LOCKED by REQUIREMENTS/ROADMAP/research — recorded, not re-opened)

### Data model — `TargetRevision`
- Lives in a **new `src/revision.rs`** module (my discretion; keeps report.rs lean and gives the
  pure compute + fingerprint helpers a natural home + in-module unit tests).
- Fields: `revision_id: String`, `asset_fingerprints: Vec<String>`, `schema_fingerprint: String`,
  `build_headers: BTreeMap<String,String>`, `deployment_id: Option<String>`, `first_seen: u64`,
  `last_confirmed: u64` (unix secs).
- Derives: `Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default`. **Unconditional serde**
  (NOT the RT:MINOR-6 `cfg_attr(persist)` pattern) — `AttackSurface`/`CrawlReport` already derive
  serde unconditionally and are in the DEFAULT graph (JSON output is a core feature), so a field on
  them forces `TargetRevision` serde in the default graph regardless. serde is already a default
  dependency ⇒ **no new crate** (the invariant is about new crates, not existing serde).

### `revision_id` digest (REVISION-01, REVISION-04)
- Reuses the SAME std-hashing machinery as `persist::config_hash`:
  `std::collections::hash_map::DefaultHasher` (SipHash, fixed keys ⇒ stable across processes). A
  `u64` digest rendered as a stable 16-hex string. **No hashing crate added.**
- `--deployment-id` / `EVOCRAWL_DEPLOYMENT_ID` **dominance interpretation (my discretion, per
  REVISION-04 "deterministic regardless of auto signals"):** when `deployment_id` is `Some`, the
  digest is computed over the deployment id **alone** (auto signals EXCLUDED from the digest, though
  still recorded in the struct for observability). So the same `--deployment-id` yields the same
  `revision_id` even if assets/schema/headers differ — that is exactly "authoritative / dominant /
  deterministic regardless of auto signals". When `deployment_id` is `None`, the digest is over
  `sorted(asset_fingerprints) ⊕ schema_fingerprint ⊕ sorted(build_headers)`.
- `first_seen`/`last_confirmed` are metadata and are **NOT part of the digest** ⇒ `revision_id` is
  time-independent and deterministic (golden-tested).

### `schema_fingerprint` = SEED-page-only (REVISION-01, `[RT:BLOCKER-1]`)
- Computed from the **seed response's OWN forms + links** (extracted from the seed body BEFORE any
  crawl edge is followed) — NOT the post-crawl `SurfaceInventory`. So `revision_id` exists during the
  crawl and is independent of crawl depth/coverage: same seed page structure ⇒ same
  `schema_fingerprint` regardless of subsequent crawl depth (invariance-tested with a divergent
  simulated post-crawl surface).
- **Canonical encoding (fixed, documented):** reuse the shipped `surface::SurfaceInventory`
  (which uses `surface::canonical`, the same route templating as `candidate::template_for_url`):
  1. observe every seed link `fetch_url` and every seed form `action` URL into a `SurfaceInventory`;
     `into_endpoints()` yields deterministic **sorted** `Endpoint{template,params}` entries →
     encode each as `E <template> <sorted params joined ",">`.
  2. for each seed form, encode `F <METHOD> <canonical(action)> [<sorted input names joined ",">]`.
  3. all entries **sorted + deduped**, joined with `\n`; empty ⇒ `""`; `DefaultHasher` → 16-hex.

### `asset_fingerprints` = content-hashed static-asset paths (REVISION-01)
- Discovered on the **seed page**: `<script src>`, `<link href>`, `<img src>` — resolved against the
  seed base, **sorted + deduped** (deterministic ordering).
- The asset **path/URL string** is the fingerprint (webpack/Vite emit `[contenthash]` filenames that
  change iff the built asset changes). **Body hashes are EXCLUDED from identity** (FP-prone) — we
  never fetch or hash asset bodies (keeps it seed-only, no hot-path cost).

### `build_headers` = seed-only header widening (REVISION-02)
- Captured from the **seed response ONLY**: `Server`, `X-Powered-By`, and any `X-*version*` header
  (case-insensitive; covers `X-Version`/`X-App-Version`/`X-Api-Version`/`X-Build-Id`-style). Stored
  as a sorted `BTreeMap`. Does **NOT** alter the per-request hot path — see the seed-probe decision.

### Seed observation site (my discretion — how to get seed headers before `config_hash`)
- `TargetRevision` is computed by a **dedicated seed-only fingerprint probe** (one GET of the seed,
  via the same `client`+`AuthContext` the crawl uses) executed in `crawl::crawl_core` BEFORE the
  persist setup, so `revision_id` is available to fold into `config_hash` (which is computed before
  the concurrent loop / resume-restore). The probe captures headers + body for fingerprinting only.
- **The per-request hot path (`fetch_one`) is BYTE-IDENTICAL** — the probe is a separate, seed-only
  observation; `fetch_one`/`WorkerOutput`/`absorb`/the 5-gate chain are untouched. Cost: exactly
  **one extra seed GET per crawl** (the seed is fetched by the probe + once by the crawl loop). This
  is the honest price of pinning the revision before the pre-loop `config_hash`; it is bounded (one
  URL) and does not touch the send-monopoly detect/evo plane. Chosen over restructuring the
  concurrent loop's resume seam (higher risk, against the "reuse the shipped seam" mandate).

### Stamping (REVISION-02)
- `TargetRevision` stamped on `CrawlReport` (crawl.rs) and `AttackSurface` (report.rs, via
  `from_report`). The `AttackSurface` field uses `#[serde(default)]` for output back-compat (old
  JSON without the field still deserializes).

### Drift on resume (REVISION-03) — fold into `config_hash`, NO schema bump
- `persist::config_hash(seed, opts, revision_id)` gains `revision_id` as an input (folded into the
  existing `DefaultHasher`). A drifted `revision_id` ⇒ different `config_hash` ⇒ the EXISTING
  fail-open mismatch path (`CheckpointDriver::new`, persist.rs:293/308-312) fires: invalidate the
  persisted frontier/dedup/evo checkpoint and re-investigate from the seed **with the shipped
  warning** — never a silent reuse. **No `SCHEMA_VERSION` bump, no new persisted field** (preferred
  over adding a `Checkpoint.revision_id` field). `config_hash` still EXCLUDES run budgets.
- `[RT:MINOR-5]` **Known limitation (documented, not hidden):** a redeploy that changes NO black-box
  observable signal (same asset paths + same seed-page template set + same build headers) AND
  supplies no `--deployment-id` is NOT detected as drift — the scanner correctly continues the
  existing plan (correct under the black-box constraint). Operators needing cross-deploy revision
  tracking MUST supply a fresh `--deployment-id` per deploy.

### CLI (REVISION-04)
- `--deployment-id <ID>` on the `crawl` command + `EVOCRAWL_DEPLOYMENT_ID` env fallback, threaded
  directly into `CrawlOptions.deployment_id` in `main.rs` (the P15 direct-flag convention used by
  `--evo`, NOT figment/`ConfigOverrides`).
</decisions>

<must_haves>
## Must-haves (acceptance)
- `revision_id` determinism (SC4): same seed signals + same `--deployment-id` ⇒ identical
  `revision_id`; `--deployment-id` dominates auto signals.
- `schema_fingerprint` seed-only invariance (SC1, `[RT:BLOCKER-1]`): same seed forms/links ⇒ same
  fingerprint even when a simulated post-crawl surface differs; golden-value encoding fixture.
- Stamping (SC2): `TargetRevision` present on `AttackSurface`/`CrawlReport`; JSON round-trips;
  `#[serde(default)]` back-compat when absent.
- Drift-injected resume (SC3): persist R1, resume against a target computing R2 ⇒ checkpoint
  invalidated, fresh crawl from seed, warning; same-revision resume still resumes.
- Header widening non-regression: per-request hot path (`fetch_one`) byte-identical.
- Invariants: no new crate (`cargo tree -e no-dev` unchanged + banned-dep gate PASS, no
  musl/ldd leg); send-monopoly source-scan green; determinism (pure/RNG-free digest).
- `cargo test` ≥285 + new green; `cargo test --features persist` ≥292 + new green; ZERO new clippy
  findings vs the pre-existing baseline.
</must_haves>

<canonical_refs>
## Canonical References (read before implementing)
- `.planning/REQUIREMENTS.md` — REVISION-01..04 (lines 55-81) + locked constraints (13-31).
- `.planning/ROADMAP.md` — Phase 28 (95-118) + standing invariants (40-63).
- `.planning/research/v5/STATE-MODEL.md` — §4 (target-revision fingerprinting + drift seam),
  §5.1 (`TargetRevision` shape).
- `.planning/research/v5/SUMMARY.md` — data model + drift seam (lines 18-48).
- `.planning/phases/27/SUMMARY.md` — what P27 shipped (relation model, byte-identical anchor).
</canonical_refs>

<code_context>
## Code Context (real seams — grounded)
- `src/crawl.rs` — `crawl_core` (688); seed URL parsed at 693; `client` built 792, `auth`
  (`Arc<AuthContext>`) built 777; persist `config_hash` call at 861 (before the loop);
  `CrawlOptions` (69), `CrawlReport` (256); `CrawlReport::new` (289). The seed probe slots in after
  the client/auth are built (~800) and before the persist setup (859).
- `src/report.rs` — `AttackSurface` (265), `from_report` (319).
- `src/persist.rs` — `config_hash(seed, opts)` (215); fail-open mismatch path
  (`CheckpointDriver::new`, 285-368; mismatch warn 308-312). `config_hash` callers: crawl.rs:861 +
  tests/persist.rs (4 sites) — all updated to pass `revision_id`.
- `src/fetch.rs` — `FetchOutcome` (98) unchanged; the probe uses `AuthContext::send` (auth.rs:285)
  + `reqwest::Response::headers()`/`text()` directly (seed-only), NOT `fetch::fetch`.
- `src/extract.rs` — `extract_links`/`extract_forms` (55/60) reused for the seed's links/forms.
- `src/surface.rs` — `SurfaceInventory`/`canonical` (96-191), `Form`/`Input` — reused for the
  schema encoding; `Normalized { fetch_url, key }` (normalize.rs:39).
- `src/cli.rs` — `Crawl` command (36-268), `crawl_overrides` (420, `..`-destructures so a new field
  is inert there). `src/main.rs` — `Command::Crawl` (118-202); deployment_id threaded like `--evo`.
- Reuse (P27/earlier): `surface::canonical` route templating; `idor::normalize` is NOT needed this
  phase (schema uses route templating, not body normalization).
</code_context>

<deferred>
## Deferred (not this phase)
- Continuous mid-run re-fingerprinting (§6.1 satisfied by pin-at-seed + compare-on-resume).
- `ControlState.target_revision` stamping (P29 — this phase only defines/pins `TargetRevision`).
- `protocol_fingerprints` / OpenAPI-GraphQL `schema_fingerprints` (→ v6).
- Surfacing `TargetRevision` in NDJSON/SARIF coverage tables beyond JSON (P31 OUT-08 territory; JSON
  stamping ships here).
</deferred>

---
*Phase 28 — Target-revision pinning & drift · Context gathered 2026-07-17*
