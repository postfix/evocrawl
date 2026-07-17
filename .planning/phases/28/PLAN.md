---
author: architect
responsible: engineer
phase: 28
plan: 28-01
wave: 1
autonomous: true
requirements: [REVISION-01, REVISION-02, REVISION-03, REVISION-04]
---

# Phase 28 — PLAN 28-01 — Target-revision pinning & drift

<objective>
Ship `TargetRevision` (pure, RNG-free), pin it at the seed via a seed-only probe, stamp it on
`AttackSurface`/`CrawlReport`, accept `--deployment-id`/`EVOCRAWL_DEPLOYMENT_ID`, and fold
`revision_id` into `persist::config_hash` so a drifted target on `--resume` takes the shipped
fail-open path. Sequential in-band build (one cohesive change across revision/report/crawl/persist/
cli/main + tests). No new crate; the per-request hot path stays byte-identical.
</objective>

## Task 1 — `src/revision.rs` (new): the type + pure compute + fingerprint helpers
- `pub struct TargetRevision { revision_id, asset_fingerprints, schema_fingerprint, build_headers,
  deployment_id, first_seen, last_confirmed }`; derive `Debug, Clone, PartialEq, Eq, Serialize,
  Deserialize, Default`.
- `pub fn compute(seed_links: &[Normalized], seed_forms: &[Form], asset_paths: Vec<String>,
  build_headers: BTreeMap<String,String>, deployment_id: Option<String>, now: u64) -> TargetRevision`
  — sorts+dedups assets; computes `schema_fingerprint`; computes `revision_id` (deployment-dominant
  else auto); sets `first_seen = last_confirmed = now`.
- `fn schema_fingerprint(links, forms) -> String` — `SurfaceInventory` over link `fetch_url`s + form
  `action`s → sorted `E <template> <params>` entries; per-form `F <METHOD> <canonical(action)>
  [<sorted input names>]`; sort+dedup+`\n`-join → `DefaultHasher` → 16-hex; empty ⇒ `""` hashed.
- `fn revision_digest(assets_sorted, schema_fp, headers, deployment_id) -> u64` — `DefaultHasher`;
  `Some(dep)` ⇒ hash `("deployment", dep)` ONLY; `None` ⇒ hash assets ⊕ schema ⊕ headers.
- `pub fn extract_asset_paths(html: &str, base: &Url) -> Vec<String>` — `scraper` parse of
  `script[src]`, `link[href]`, `img[src]`; resolve via `base.join`; sort+dedup.
- `pub fn extract_build_headers(headers: &reqwest::header::HeaderMap) -> BTreeMap<String,String>` —
  `server`, `x-powered-by`, any `x-*version*` (lowercased name); values `to_str` lossy-skipped.
- Need `canonical` for the per-form action template → make `surface::canonical` `pub(crate)` (reuse,
  not reinvent). Reuse `surface::SurfaceInventory` for the link/action templates.
- In-module `#[cfg(test)] mod tests`: (a) determinism (same inputs ⇒ same `revision_id`, twice);
  (b) deployment dominance (different auto signals + same `--deployment-id` ⇒ same `revision_id`;
  different deployment-id ⇒ different); (c) schema seed-only invariance golden (fixed links/forms ⇒
  fixed encoding+fingerprint; a divergent extra "post-crawl" endpoint set does NOT change it);
  (d) asset ordering (unsorted input ⇒ sorted deterministic output); (e) build-header extraction
  (picks Server/X-Powered-By/X-*-Version, drops others); (f) `Default`/empty back-compat.

## Task 2 — `src/surface.rs`: expose `canonical`
- `fn canonical` → `pub(crate) fn canonical` (used by `revision::schema_fingerprint`). No behavior
  change.

## Task 3 — `src/report.rs`: stamp on `AttackSurface`
- Add `#[serde(default)] pub target_revision: TargetRevision` to `AttackSurface` (import
  `crate::revision::TargetRevision`).
- `from_report`: `target_revision: report.target_revision.clone()`.
- Update the report.rs unit tests' `AttackSurface { .. }` literals if any construct it directly
  (add `target_revision: TargetRevision::default()` or `..Default`-style).

## Task 4 — `src/crawl.rs`: options, report field, seed probe, config_hash fold
- `CrawlOptions`: add `pub deployment_id: Option<String>`; `from_config` sets `None`.
- `CrawlReport`: add `pub target_revision: TargetRevision`; `CrawlReport::new` sets
  `TargetRevision::default()`. (`CrawlReport` derives `Serialize` only — fine; `TargetRevision`
  derives `Serialize`.)
- New `async fn build_seed_revision(client: &reqwest::Client, auth: &AuthContext, seed: &Url,
  deployment_id: Option<String>) -> TargetRevision`: `auth.send(client.get(seed.clone()), seed)` →
  on success capture `resp.headers()` (→ `revision::extract_build_headers`) then `resp.text()` body
  → `extract_links`/`extract_forms`/`revision::extract_asset_paths` → `TargetRevision::compute(...,
  now())`. On any error/non-2xx-body: degrade (empty auto signals; `compute(&[],&[],vec![],
  BTreeMap::new(), deployment_id, now())`). `now()` = unix secs via `SystemTime`.
- In `crawl_core`, after `client` (792) + `ladder` (799) are built and BEFORE the persist block
  (859): `let target_revision = build_seed_revision(&client, &auth, &seed_url,
  opts.deployment_id.clone()).await; report.target_revision = target_revision.clone();`
  (place after `report` is created at 801; `auth` is the `Arc<AuthContext>` from 777 — deref).
- Persist call (861): `config_hash(seed, &opts, &target_revision.revision_id)`.

## Task 5 — `src/persist.rs`: fold `revision_id` into `config_hash`
- `pub fn config_hash(seed: &str, opts: &CrawlOptions, revision_id: &str) -> u64` — add
  `revision_id.hash(&mut h)` (after seed/scope, a stable position). Doc: run budgets still excluded;
  a drifted `revision_id` changes the hash ⇒ existing fail-open mismatch path fires (REVISION-03).

## Task 6 — `src/cli.rs` + `src/main.rs`: `--deployment-id`
- `cli.rs` `Crawl`: `#[arg(long = "deployment-id")] deployment_id: Option<String>,`. (`crawl_overrides`
  `..`-destructures — inert there.)
- `main.rs` `Command::Crawl` destructure: add `deployment_id`; after `opts` built:
  `opts.deployment_id = deployment_id.clone().or_else(|| std::env::var("EVOCRAWL_DEPLOYMENT_ID").ok());`

## Task 7 — Tests
- `tests/revision.rs` (default, `mod common;`): (a) STAMPING — crawl a `FixtureServer` seed with a
  form+links+asset, assert `report.target_revision.revision_id` non-empty + `schema_fingerprint`
  non-empty + assets captured; build `AttackSurface::from_report`, JSON round-trip
  (`to_string`→`from_str`) equal; deserialize a hand-written AttackSurface JSON WITHOUT
  `target_revision` (asserts `#[serde(default)]` back-compat). (b) DETERMINISM — two crawls of the
  same fixture ⇒ equal `revision_id`. (c) DEPLOYMENT — crawl with `deployment_id: Some("v9")` vs a
  DIFFERENT-asset fixture but same `deployment_id` ⇒ equal `revision_id`.
- `tests/persist.rs`: update the 4 `config_hash(...)` calls to pass a revision arg (`"r0"`); update
  `kill_mid_run_resume_completes_remaining_work` — the seed is now re-observed once per run by the
  pin-probe (drift check), so assert LEAVES (`/a../d`) each fetched exactly once (the real
  no-re-fetch invariant) rather than the seed count/total==5.
- `tests/revision_drift.rs` (new, `#![cfg(feature = "persist")]`, `mod common;`): DRIFT — run1
  persists against a fixture whose `/` references asset `app.v1.js`; mutate `/` to reference
  `app.v2.js`; run2 `--resume` ⇒ `revision_id` drifts ⇒ `config_hash` mismatch ⇒ fail-open ⇒ a
  previously-visited leaf is re-fetched (fresh crawl from seed), `stopped_reason == Completed`.
  SAME-REVISION — resume with `/` unchanged ⇒ leaves NOT re-fetched (normal resume still works).

## Verification bar
- `cargo build -p evocrawl` clean; `cargo test` ≥285+new all green; `cargo test --features persist`
  ≥292+new all green (capture real `test result:` lines).
- `cargo tree -p evocrawl -e no-dev` byte-identical vs HEAD; `scripts/banned-dep-gate.sh` PASS. NO
  musl/ldd leg.
- Send-monopoly source-scan tests green (within `cargo test`). ZERO new clippy findings vs baseline.

## Traceability
- REVISION-01 → Task 1/4 (compute at seed, seed-only schema, assets, headers).
- REVISION-02 → Task 3/4 (stamp on AttackSurface/CrawlReport; seed-only header widening; hot path
  untouched).
- REVISION-03 → Task 5 + `tests/revision_drift.rs` (config_hash fold → fail-open).
- REVISION-04 → Task 1/6 (`--deployment-id`/env dominance).
