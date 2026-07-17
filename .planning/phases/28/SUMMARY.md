# Phase 28 — SUMMARY (Target-revision pinning & drift)

**Status:** Complete · **Verdict:** PASS · **Requirements:** REVISION-01, REVISION-02, REVISION-03,
REVISION-04

## What shipped

A black-box `TargetRevision`, pinned at the seed, stamped on the report/surface, threaded from a new
`--deployment-id`, and folded into the shipped `persist::config_hash` fail-open seam so a drifted
target on `--resume` re-investigates from the seed instead of silently reusing a stale plan. Pure,
RNG-free, deterministic; no new crate; the per-request hot path is byte-identical.

- **Types** (`src/revision.rs`, new): `TargetRevision { revision_id: String, asset_fingerprints:
  Vec<String>, schema_fingerprint: String, build_headers: BTreeMap<String,String>, deployment_id:
  Option<String>, first_seen: u64, last_confirmed: u64 }` (`Serialize + Deserialize + Default`,
  unconditional — it rides on `AttackSurface`/`CrawlReport` which are already serde in the default
  graph). Pure constructor `TargetRevision::compute(seed_links, seed_forms, asset_paths,
  build_headers, deployment_id, now)`.
- **`revision_id` digest**: `DefaultHasher` (the SAME machinery as `persist::config_hash`; no hashing
  crate), rendered 16-hex. `--deployment-id`/`EVOCRAWL_DEPLOYMENT_ID` **dominant**: when present the
  digest is over the deployment id ALONE (auto signals excluded) ⇒ deterministic regardless of auto
  signals (REVISION-04). `first_seen`/`last_confirmed` are metadata, excluded from the digest ⇒
  time-independent.
- **`schema_fingerprint` (`[RT:BLOCKER-1]`)**: computed from the seed page's OWN links + form actions
  via the shipped route templating (`surface::SurfaceInventory`/`canonical`) — NOT the post-crawl
  surface. Fixed canonical encoding: sorted `E <template> <params>` + per-form `F <METHOD>
  <canonical(action)> [<sorted input names>]`, sorted+deduped, `\n`-joined, hashed. Invariant to
  crawl depth (golden-tested against a divergent simulated post-crawl surface).
- **`asset_fingerprints`**: seed page `<script src>`/`<link href>`/`<img src>`, resolved,
  sorted+deduped — the path string is the fingerprint (build `[contenthash]`); asset bodies NEVER
  fetched/hashed.
- **`build_headers`** (REVISION-02 seed-only widening): `Server`/`X-Powered-By`/`X-*version*`/
  `X-Build-Id` from the seed response ONLY (`extract_build_headers`).
- **Seed probe** (`crawl::build_seed_revision`): one seed-only authenticated GET before the crawl
  loop captures headers+body → `TargetRevision::compute`; fail-soft (degraded revision on
  error/non-HTML). The per-request hot path (`fetch_one`/`WorkerOutput`/`absorb`/5-gate chain) is
  BYTE-IDENTICAL — the probe is a separate observation, not on the detect/evo send plane.
- **Stamping** (REVISION-02): `CrawlReport.target_revision` + `AttackSurface.target_revision`
  (`#[serde(default)]` for output back-compat), set in `crawl_core` / `AttackSurface::from_report`.
- **Drift on resume** (REVISION-03): `persist::config_hash(seed, opts, revision_id)` folds
  `revision_id`; a drifted revision ⇒ different hash ⇒ existing `CheckpointDriver::new` fail-open
  mismatch path fires (invalidate frontier/dedup/evo + re-crawl from seed, with the shipped warning).
  **No `SCHEMA_VERSION` bump, no new persisted field.** `config_hash` still excludes run budgets.
- **CLI** (REVISION-04): `--deployment-id` on `crawl` + `EVOCRAWL_DEPLOYMENT_ID` env fallback,
  threaded into `CrawlOptions.deployment_id` in `main` (direct-flag convention, like `--evo`).

## Files touched

- `src/revision.rs` — **new** (type + pure `compute` + `schema_fingerprint`/`revision_digest`/
  `extract_asset_paths`/`extract_build_headers` + 7 in-module unit tests).
- `src/lib.rs` — `pub mod revision;`.
- `src/surface.rs` — `canonical` → `pub(crate)` (reuse for the form-action template).
- `src/report.rs` — `AttackSurface.target_revision` (`#[serde(default)]`) + stamp in `from_report`.
- `src/crawl.rs` — `CrawlReport.target_revision`; `CrawlOptions.deployment_id`; `build_seed_revision`
  probe; `config_hash` fold at the persist seam.
- `src/persist.rs` — `config_hash(seed, opts, revision_id)` (fold revision_id; drift → fail-open).
- `src/cli.rs` — `--deployment-id` on `crawl`. `src/main.rs` — thread it + env fallback.
- `tests/revision.rs` — **new** (default): stamping + JSON round-trip + `#[serde(default)]`
  back-compat + cross-crawl determinism + `--deployment-id` dominance.
- `tests/revision_drift.rs` — **new** (`persist`): drift-injected resume re-investigates; same-
  revision resume still resumes.
- `tests/persist.rs` — `config_hash` calls updated (revision arg); `kill_mid_run` re-asserted on the
  leaf no-re-fetch invariant (the seed is re-observed per run by the drift pin-probe).
- Test literal updates for the new fields: `AttackSurface { .. }` (bola/detect/evo_value/idor_cli/
  idor/sarif×2/xss/report sample), `CrawlOptions { .. }` base_opts (auth/crawl/evo_detect_e2e/
  evo_value/ladder/persist/qjs_tier4/sec_regression/surface).
- `.planning/phases/28/{CONTEXT,PLAN,SUMMARY,VERIFICATION}.md`.

## How each requirement is met
- **REVISION-01** — `compute` at seed; seed-only `schema_fingerprint` (`[RT:BLOCKER-1]`);
  content-hashed asset paths (bodies excluded); build headers; deployment-id authoritative.
- **REVISION-02** — stamped on `AttackSurface`/`CrawlReport`; seed-only header widening; per-request
  hot path byte-identical.
- **REVISION-03** — `revision_id` folded into `config_hash`; drift → shipped fail-open path
  (drift-injected resume test). `[RT:MINOR-5]` documented.
- **REVISION-04** — `--deployment-id`/env; dominant + deterministic.

## Invariants
- **No new crate** — `Cargo.toml`/`Cargo.lock` untouched; `cargo tree` graph unchanged;
  banned-dep-gate PASS (musl/ldd leg CI-only, not run locally).
- **Send-monopoly** — no new send path; probe on the crawl plane (`auth.send`, like `fetch_one`);
  `review03_/evo_send_monopoly_/send_monopoly_still_holds` green.
- **Seed-only hot path** — `fetch_one`/`WorkerOutput`/`absorb`/5-gate chain byte-identical.
- **Determinism** — pure/RNG-free digest; time excluded; golden + cross-crawl determinism tests.

## Tests
- `cargo test` (default): **295 passed, 0 failed** (HEAD 285; +7 revision unit + 3 revision
  integration).
- `cargo test --features persist`: **304 passed, 0 failed** (HEAD 292; + persist-gated drift/persist).
- clippy: **zero new findings** vs baseline.

## Honest caveats
- **Discretion — one extra seed GET per crawl.** The revision is pinned by a dedicated seed-only
  probe BEFORE the pre-loop `config_hash`, so on a fresh crawl the seed is fetched by the probe AND
  by the crawl loop (and re-observed once per `--resume` for drift detection). Bounded to one URL,
  off the per-request hot path. Chosen over restructuring the concurrent loop's resume seam (higher
  risk, against the "reuse the shipped seam" mandate). `kill_mid_run_resume_completes_remaining_work`
  was updated to assert the LEAF no-re-fetch invariant (the load-bearing one).
- **Discretion — deployment-id dominance excludes auto signals** from the digest (interpretation of
  REVISION-04 "deterministic regardless of auto signals"). Auto signals stay in the struct for
  observability.
- **`[RT:MINOR-5]`** a redeploy changing NO black-box signal AND no `--deployment-id` is not detected
  as drift (correct under the black-box constraint) — documented; operators supply a fresh
  `--deployment-id` per deploy for cross-deploy tracking.
- **`config_hash` fold, not a Checkpoint field** — preferred per the contract; no `SCHEMA_VERSION`
  bump this phase; the P29 `ControlState`/persist-schema work carries the bump.
