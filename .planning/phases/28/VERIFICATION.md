---
author: qa
responsible: qa
phase: 28
verdict: pass
requirements: [REVISION-01, REVISION-02, REVISION-03, REVISION-04]
---

# Phase 28 — VERIFICATION (Target-revision pinning & drift)

**Verdict: PASS.** All 4 requirements (REVISION-01..04) and 4 success criteria (SC1-4) met against
code reality (not the summary). Standing invariants hold. Real command output pasted below.

## Success criteria → evidence

| SC | Criterion | Evidence | Result |
|----|-----------|----------|--------|
| SC1 | Stable `revision_id` from content-hashed asset paths + **seed-page-only** endpoint-template hash `[RT:BLOCKER-1]` + seed build headers; same seed structure ⇒ same `schema_fingerprint` regardless of crawl depth | `revision::tests::schema_fingerprint_is_seed_only_and_golden` (a divergent simulated post-crawl surface does NOT change the seed fingerprint; golden 16-hex; dynamic-id collapse + reorder invariant) + `revision_id_is_deterministic` + `tests/revision.rs::revision_id_is_deterministic_across_crawls` | **PASS** |
| SC2 | `TargetRevision` stamped on `AttackSurface`/`CrawlReport`; seed-only header widening leaves the per-request hot path unchanged | `tests/revision.rs::revision_is_stamped_and_roundtrips` (stamped on report + surface; JSON round-trips; `#[serde(default)]` back-compat when absent) + `fetch_one`/`WorkerOutput`/`absorb` BYTE-IDENTICAL (probe is a separate seed-only observation; `review03_send_monopoly_no_direct_reqwest_in_detect` green) | **PASS** |
| SC3 | `--resume` against a **drifted** target invalidates the checkpoint + re-investigates from seed with a warning; never a silent reuse | `tests/revision_drift.rs::drift_on_resume_reinvestigates_from_seed` (asset drift v1→v2 ⇒ leaf re-crawled; whole site re-investigated; `Completed`) + `same_revision_resume_still_resumes` (no drift ⇒ leaf NOT re-crawled) + shipped `config_hash mismatch` warning path | **PASS** |
| SC4 | Same target + same `--deployment-id` ⇒ same `revision_id` (deterministic); `--deployment-id` dominates auto signals | `revision::tests::{revision_id_is_deterministic, deployment_id_dominates_auto_signals}` + `tests/revision.rs::deployment_id_dominates_across_targets` (two different targets + same id ⇒ same revision_id) | **PASS** |

## Requirements → status
- **REVISION-01** MET — `TargetRevision::compute` at seed; `schema_fingerprint` from the seed's OWN
  links+forms (`[RT:BLOCKER-1]`); content-hashed asset paths (bodies excluded); build headers;
  `--deployment-id` authoritative.
- **REVISION-02** MET — stamped on `AttackSurface` (`#[serde(default)]`) + `CrawlReport`; seed-only
  header widening (`extract_build_headers`) — the per-request hot path (`fetch_one`) is byte-identical.
- **REVISION-03** MET — `revision_id` folded into `persist::config_hash`; a drifted revision ⇒
  different hash ⇒ existing fail-open mismatch path invalidates the checkpoint + re-investigates from
  seed (drift integration test). No `SCHEMA_VERSION` bump, no new persisted field. `[RT:MINOR-5]`
  documented.
- **REVISION-04** MET — `--deployment-id` + `EVOCRAWL_DEPLOYMENT_ID`; dominant/deterministic.

## Real command output

### `cargo build -p evocrawl` (default)
```
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 3.76s
```

### `cargo test` (default) — aggregate 295 passed / 0 failed (HEAD was 285; +10)
```
     Running unittests src/lib.rs
test result: ok. 143 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
     Running tests/revision.rs
test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
... (all binaries: 0 failed) ...
DEFAULT AGGREGATE: 295 passed total
```
(`revision::tests::*` = 7 pure unit tests inside the 143 lib total.)

### `cargo test --features persist` — aggregate 304 passed / 0 failed (HEAD was 292; +12)
```
     Running unittests src/lib.rs
test result: ok. 144 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
     Running tests/persist.rs
test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
     Running tests/revision.rs
test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
     Running tests/revision_drift.rs
test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
... (all binaries: 0 failed) ...
PERSIST AGGREGATE: 304 passed total
```

### No new crate — `cargo tree` + banned-dep gate
```
$ git status --porcelain Cargo.toml Cargo.lock evocrawl-sidecar/Cargo.toml
(empty — manifest + lockfile untouched ⇒ dependency graph definitionally unchanged)

$ bash scripts/banned-dep-gate.sh
  OK: no redb/browser/OpenSSL/native-tls/*-sys in the default graph.
== musl static-link + ldd + reproducibility: CI-ONLY ==
  SKIPPED here (musl toolchain absent locally; runs in CI).
PASS: default binary graph carries no banned dependency class (BUILD-07).
```
(The musl-link/ldd leg was NOT run locally, per the phase directive — it is CI-only.)

### Send-monopoly source-scan (within `cargo test`)
```
test review03_send_monopoly_no_direct_reqwest_in_detect ... ok
test evo_send_monopoly_no_direct_reqwest_in_evo ... ok
test send_monopoly_still_holds ... ok
test bola_pass_holds_send_monopoly ... ok
```
The seed probe uses the CRAWL plane's `auth.send` (like `fetch_one`); it adds NO detect/evo send
path — the module-scoped scans stay green.

### clippy — ZERO new findings vs baseline
```
$ cargo clippy --all-targets  → all warnings map to PRE-EXISTING sites:
  src/config.rs:456-457, src/detect/sarif.rs:171, and untouched test-file lines
  (detect_integration/idor_integration/sec_regression/smoke).
  NONE in src/revision.rs, src/crawl.rs, src/report.rs, src/persist.rs, src/surface.rs,
  src/cli.rs, src/main.rs, tests/revision.rs, tests/revision_drift.rs.
```
(A `doc_lazy_continuation` finding introduced by revision.rs's module doc was found and FIXED
before this verdict — a `+ links` line-start had parsed as a markdown bullet.)

### CLI wiring smoke
```
$ evocrawl crawl --help | grep -A1 deployment-id
      --deployment-id <DEPLOYMENT_ID>
          Operator-supplied deployment id. When set (or via `EVOCRAWL_DEPLOYMENT_ID`) ...
```

## Invariants
- **no-new-crate** — OK (Cargo.toml/Cargo.lock untouched; banned-dep gate PASS; scraper/serde/std
  already in the graph).
- **send-monopoly** — OK (source-scan tests green; probe on the crawl plane, not detect/evo).
- **seed-only-hotpath-unchanged** — OK (`fetch_one`/`WorkerOutput`/`absorb`/the 5-gate chain
  untouched; the probe is a separate seed-only GET).
- **determinism** — OK (`revision_id`/`schema_fingerprint` pure/RNG-free; time excluded from the
  digest; golden + cross-crawl determinism tests).

## Honest caveats
- **One extra seed GET per crawl** (discretion): the revision is pinned by a dedicated seed-only
  probe before the pre-loop `config_hash`, so the seed is fetched by the probe AND by the crawl loop
  (and re-observed on each `--resume` for drift detection). Bounded to one URL, off the hot path;
  `tests/persist.rs::kill_mid_run_resume_completes_remaining_work` was updated to assert the LEAF
  no-re-fetch invariant (the load-bearing one) rather than the seed count.
- **`[RT:MINOR-5]`** a redeploy changing NO black-box signal AND no `--deployment-id` is not detected
  as drift (correct under black-box) — documented, operators supply a fresh `--deployment-id`.
