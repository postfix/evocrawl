# Phase 23 — VERIFICATION (PERSIST-01..05 → evidence)

Each success criterion mapped to the concrete test / evidence that proves it. `cargo build/test/clippy`
is the authoritative gating bar (SMTC LSP is COLD); ldd/musl is UNAVAILABLE on this substrate, so the
banned-dep-CLASS invariant is verified via `cargo tree -p evocrawl -e no-dev`.

| Criterion | Requirement | Proof | Status |
|---|---|---|---|
| SC1 | `--persist` checkpoints frontier (`QueueItem`s + `next_seq` + `scored`) + `visited` + `evo_seen` + (evo) `EngineConfig`+generation+`Population` via one Immediate commit; absent the flag byte-identical | `Checkpoint`/`FrontierSnapshot`/`EvoSnapshot` schema written by `RedbStore::save` (one `Durability::Immediate` commit); exercised by `kill_mid_run_resume_completes_remaining_work` (frontier+visited) and `evo_resume_byte_identical_decision_log` (evo fields). Absent-flag byte-identity: default `cargo tree` no redb + default suite 258 green + all persist code `#[cfg]`-gated | **PASS** |
| SC2 | `--resume` continues; already-crawled surface NOT re-fetched; frontier/evo resume; kill→resume→completes test | `kill_mid_run_resume_completes_remaining_work`: run1 (max_pages=2) stops+checkpoints, run2 resumes → `Completed`; each of `/`,`/a`,`/b`,`/c`,`/d` fetched **exactly once across both runs**; total = 5 | **PASS** |
| SC3 | Resumed evo continues the SAME GA decision stream via ChaCha `(seed,stream,word_pos)`; checkpoint-mid vs run-to-completion byte-identical decision log on canned responses; live non-repro documented | `evo_resume_byte_identical_decision_log`: run-to-completion `RunLog` vs [run K gens → capture `(stream,word_pos)`+working population → round-trip through `RedbStore` → fresh `Engine` restore → continue] — asserts struct-equal AND JSON byte-identical. Live-network non-reproducibility documented in `persist.rs` header + CONTEXT (GA-layer determinism only, RT:MAJOR-6) | **PASS** |
| SC4 | Atomic/crash-safe (mid-checkpoint crash → prior valid checkpoint; re-dispatched work idempotently deduped); corrupt / incompatible-`schema_version` / mismatched-`config_hash` fail open (fresh + warning, never crash/mis-resume); pre-`Action::Upload` fails open cleanly | Atomicity: single-blob `Durability::Immediate` commit (redb god-byte swap) + `checkpoint_overwrite_is_atomic_last_wins` (last commit wins, prior intact). Idempotent re-dispatch: `visited`/`evo_seen` restored on resume ⇒ no double-fetch (proven by SC2's exactly-once). Fail-open: `corrupt_db_fails_open`, `config_hash_mismatch_fails_open`, `stale_schema_pre_upload_fails_open` (schema `SCHEMA_VERSION-1` ⇒ no resume, no panic) | **PASS** |
| SC5 | Behind off-by-default `persist` feature + `FrontierStore` seam (`NoopStore` + `RedbStore`); serde/`url` not in default; default build byte-identical (or tree shows no redb & no url/serde edge); per-host rate NOT persisted; `rustc>=1.90` assertion | Feature `persist = ["dep:redb"]`; `FrontierStore`+`NoopStore`+`RedbStore` in `persist.rs`. **`cargo tree -p evocrawl -e no-dev` default: NO redb, NO banned class**; persist adds **exactly one crate (`redb v4`)** — NO `url/serde` edge introduced (URL checkpointed as String via `QueueItemWire`; `QueueItem` has no serde derive). Rate state absent from `Checkpoint` schema. `rust-version = "1.90"` asserts redb MSRV at build (met by 1.96). Default binary: +224 bytes = crawl entry-point wrapper only, NOT persist code (see caveat below) | **PASS** |
| SC6 | Standing invariants hold | send-monopoly tests green under both builds (`review03_…`, `evo_send_monopoly_…`, `send_monopoly_still_holds`); deterministic network-free tests (all new tests seed-fixed / canned / in-process fixture); two-pass seam & black-box untouched (no detect/evo behavior change); default graph banned-class-free | **PASS** |

## PERSIST-0N requirement IDs → proving test
- **PERSIST-01** → schema written by `RedbStore::save`; `kill_mid_run_resume_completes_remaining_work` + `evo_resume_byte_identical_decision_log`.
- **PERSIST-02** → `kill_mid_run_resume_completes_remaining_work`.
- **PERSIST-03** → `evo_resume_byte_identical_decision_log`.
- **PERSIST-04** → `corrupt_db_fails_open`, `config_hash_mismatch_fails_open`, `stale_schema_pre_upload_fails_open`, `checkpoint_overwrite_is_atomic_last_wins`.
- **PERSIST-05** → `cargo tree` (default no redb / persist +redb-only) + default suite unchanged (258) + `NoopStore`/`RedbStore` seam + `rust-version` MSRV.

## Honesty caveat (default binary byte-identity)
The default DEPENDENCY GRAPH is byte-identical (no redb, no new crate, no new `url/serde` edge) — the
load-bearing standing invariant. The compiled default *binary* differs from the pre-P23 baseline by
**+224 bytes** (6528400 → 6528624) solely because the crawl entry point was refactored into a `crawl`
wrapper + shared `crawl_core` (needed so `crawl_resumable` can share the loop while `crawl` keeps its
stable 2-arg signature). This is a pure, behavior-preserving structural change — proven equivalent by
the full default suite (258 green) — NOT persist code leaking in (all persistence is
`#[cfg(feature="persist")]`, redb/serde-of-`Url` absent from the default graph). A literal byte-identical
binary would require duplicating the ~380-line crawl loop across `cfg`, which was judged a worse
engineering outcome than a documented +224-byte wrapper.

## Live-network non-reproducibility (RT:MAJOR-6, documented not over-promised)
Only GA-layer resume on canned/seed responses is bit-reproducible (proven by SC3). Live-network runs
are NOT bit-reproducible (response timing/content vary); documented in `src/persist.rs` module header
and CONTEXT.md.
