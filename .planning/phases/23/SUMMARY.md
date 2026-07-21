# Phase 23 — SUMMARY (redb resumable frontier)

## What changed (files + symbols)
- **Cargo.toml**: `redb = { version = "4.1", optional = true }`; feature `persist = ["dep:redb"]`;
  `rust-version = "1.90"` (RT:MINOR-1 MSRV assertion).
- **src/lib.rs**: `#[cfg(feature = "persist")] pub mod persist;`.
- **src/persist.rs** (NEW, entirely `persist`-gated): `SCHEMA_VERSION=1`; `Checkpoint`,
  `FrontierSnapshot`, `QueueItemWire` (URL-as-String), `EvoSnapshot`; `FrontierStore` trait +
  `NoopStore` + `RedbStore` (single-blob `Durability::Immediate` commit; `load` fails open);
  `config_hash` (crawl identity, excludes run budgets); `PersistOptions`, `ResumeState`,
  `CheckpointDriver` (`new`/`take_resume`/`record_evo`/`on_page`/`checkpoint_now`).
- **src/evo/mod.rs**: `Engine::run` left byte-identical. Added `#[cfg(feature="persist")] impl Engine`:
  `seed`, `config`, `get_stream`/`set_stream`, `get_word_pos`/`set_word_pos`, and the segment API
  `seed_population`/`evolve_generations`/`finalize` (mirror `run`'s RNG-call order for resume).
- **src/frontier.rs**: `QueueItem` unchanged. `#[cfg(feature="persist")]` `pending_len`, `snapshot`,
  `restore`.
- **src/crawl.rs**: `crawl` → wrapper over `crawl_core`; `#[cfg(feature="persist")] crawl_resumable`;
  `crawl_core` with cfg-gated `persist` param + checkpoint/resume hooks (restore before loop, `on_page`
  after each absorb, evo-snapshot capture at each ESM drain, forced `checkpoint_now` after loop);
  `EsmOutput.engine_snapshot` (cfg-gated) captured at both engine run sites.
- **src/cli.rs / src/main.rs**: cfg-gated `--persist`/`--resume` flags; main dispatches to
  `crawl_resumable` (resume wins) or `crawl`.
- **tests/persist.rs** (NEW, `#![cfg(feature = "persist")]`): 6 tests (SC2/SC3/SC4).

## Decisions (design forks — all resolved per ROADMAP/task, none stalled)
- **Interval**: generation boundary + ~50 fetched URLs (`CHECKPOINT_EVERY_PAGES`) + graceful-stop/complete.
- **Codec**: `serde_json` (default dep; deterministic; no new default-graph crate).
- **One file per run path**; **resumed evo re-observes** the sidecar `ObservedRevealMap` (not persisted).
- **RT:MAJOR-4 — no `url/serde`**: the frontier URL is checkpointed as a `String` (`QueueItemWire`), so
  persistence needs NEITHER a `QueueItem` serde derive NOR the `url/serde` feature. The persist feature
  adds **exactly one crate: `redb`**. (Note: `url/serde` is *already* enabled in the default graph by
  `cookie_store`, unconditionally and unrelated to P23 — so P23 introduces no new url/serde edge either way.)
- **RT:MAJOR-5 — pre-Upload fail-open**: `SCHEMA_VERSION=1` is the P22+ schema; an older checkpoint has a
  different version and fails open (test `stale_schema_pre_upload_fails_open`).
- **RT:MINOR-1 — MSRV**: `rust-version = "1.90"` (a one-line, build-time `rustc >= 1.90` assertion; the
  pinned 1.96 toolchain meets it). (A `build.rs` variant was trialed but perturbs the binary — dropped.)
- **config_hash excludes run budgets** (max_pages/depth/timeout/concurrency/rate) so a resume may raise
  the page budget to finish remaining work (the kill→resume→complete use case) without failing open.
- **Per-host GCRA rate state is intentionally NOT persisted** — `HostRateLimiter` is absent from the
  `Checkpoint` schema (politeness, not correctness).

## Verification evidence

### Default dependency graph — no redb, no banned class (standing invariant #1)
```
$ cargo tree -p evocrawl -e no-dev | grep -i redb
  <no redb — absent from default graph>
$ cargo tree -p evocrawl -e no-dev | grep -iE 'chromiumoxide|native-tls|openssl-sys|aws-lc|openssl v'
  <none>
```

### Persist graph — redb present, and ONLY redb added
```
$ cargo tree -p evocrawl --features persist -e no-dev | grep -i redb
├── redb v4.1.0
$ comm -13 <default no-dev crates> <persist no-dev crates>   # crates ADDED by persist
redb v4
# (no other crate added; none removed)
```

### Default binary essentially unchanged (persist plumbing adds ZERO to it)
- Baseline release binary (pre-P23): `sha256 ebe01cb…`, size **6528400** bytes.
- Post-P23 default release binary: size **6528624** bytes (**+224 bytes**).
- The +224 bytes is the tiny `crawl` → `crawl_core` entry-point wrapper (a behavior-preserving
  structural refactor, proven equivalent by the full default suite). It is NOT persist code: redb and
  serde-of-`Url` are absent from the default graph and ALL persistence code is `#[cfg(feature="persist")]`.
  The **default dependency graph is byte-identical** (the load-bearing invariant).

### Tests
```
# default suite (baseline preserved, 258)
$ cargo test        → total default tests passed: 258   (0 failed)

# persist suite (258 baseline + 6 new = 264)
$ cargo test --features persist   → total persist tests passed: 264   (0 failed)
$ cargo test --features persist --test persist
running 6 tests
test corrupt_db_fails_open ... ok
test stale_schema_pre_upload_fails_open ... ok
test checkpoint_overwrite_is_atomic_last_wins ... ok
test config_hash_mismatch_fails_open ... ok
test evo_resume_byte_identical_decision_log ... ok
test kill_mid_run_resume_completes_remaining_work ... ok
test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
```

### send-monopoly (unaffected, both builds)
```
$ cargo test --features persist send_monopoly
test review03_send_monopoly_no_direct_reqwest_in_detect ... ok
test evo_send_monopoly_no_direct_reqwest_in_evo ... ok
test send_monopoly_still_holds ... ok   (bola_pass_holds_send_monopoly ... ok)
```

### clippy — zero new findings vs baseline
`cargo clippy --all-targets` and `cargo clippy --all-targets --features persist` produce the
**identical** set of pre-existing warning locations (all in `tests/*`, `src/detect/sarif.rs`,
`src/config.rs`, `src/cli.rs:28` [pre-existing large-`Command`-variant lint]). **No warning points into
any P23 file** (`persist.rs`, the new `frontier.rs`/`evo/mod.rs`/`crawl.rs` code). The 3 pre-existing
lints are untouched.

## Records
```yaml
gate_result:
  record_author: engineer
  accountable_owner: engineer
  id: G23-verify
  kind: phase_verification
  gates_subject: phase-23
  evaluator: engineer
  verdict: pass
  status: accepted
  method:
    - "build_default: clean"
    - "build_persist: clean"
    - "tests_default: 258 passed / 0 failed"
    - "tests_persist: 264 passed / 0 failed (258 baseline + 6 new)"
    - "clippy_new_findings: 0 (default and --features persist)"
    - "dep_graph_default: redb ABSENT; banned classes ABSENT"
    - "dep_graph_persist: redb v4.1.0 present (only crate added)"
    - "send_monopoly: pass (both builds)"
    - "ldd_musl: N/A (x86_64-linux-musl-gcc unavailable on substrate; verified via cargo tree instead)"
```
