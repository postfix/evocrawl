# Phase 23 — PLAN (redb resumable frontier)

## Design-fork resolutions (taken, per ROADMAP Plan note + task)
- **Checkpoint interval**: generation boundary (evo snapshot captured per completed ESM engine) +
  every ~50 fetched URLs (`CHECKPOINT_EVERY_PAGES`) + a forced checkpoint on graceful stop/completion.
- **Serde codec**: `serde_json` (already a default dep; deterministic given stable field order; adds
  no new default-graph crate; small persist-gated surface). No bincode needed.
- **One file per run path** (`--persist <path>` / `--resume <path>`), not run-id-keyed.
- **Resumed evo re-observes** the sidecar `ObservedRevealMap` (NOT persisted).
- **url/serde avoidance (RT:MAJOR-4)**: checkpoint the frontier URL as a `String`
  (`persist::QueueItemWire`) instead of serde-deriving `Url`, so the persist feature pulls ONLY redb.
- **MSRV (RT:MINOR-1)**: `rust-version = "1.90"` in Cargo.toml asserts redb's MSRV at build time
  (met by the pinned 1.96 toolchain). (build.rs was trialed but perturbs the binary — dropped.)

## Files & symbols
1. `Cargo.toml`
   - `redb = { version = "4.1", optional = true }`; `persist = ["dep:redb"]`; `rust-version = "1.90"`.
2. `src/lib.rs`
   - `#[cfg(feature = "persist")] pub mod persist;`
3. `src/persist.rs` (NEW, entirely `persist`-gated)
   - `SCHEMA_VERSION: u32 = 1` (covers `Action::Upload`); `TABLE`/`KEY`; `CHECKPOINT_EVERY_PAGES = 50`.
   - `Checkpoint`, `FrontierSnapshot { queue: Vec<QueueItemWire>, next_seq, scored, visited }`,
     `QueueItemWire` (+`from_item`/`into_item`), `EvoSnapshot { config, generation, population,
     rng_stream, rng_word_pos }`.
   - `trait FrontierStore { save, load }`; `NoopStore`; `RedbStore` (single-blob Immediate commit;
     `load` returns `None` on any failure → fail-open).
   - `config_hash(seed, &CrawlOptions)` — hashes crawl IDENTITY (target/scope/policy/evo), NOT run
     budgets (max_pages/depth/timeout/concurrency/rate), so resume may raise the budget.
   - `PersistOptions { path, resume }`; `ResumeState`; `CheckpointDriver { new, take_resume,
     record_evo, on_page, checkpoint_now }` — `new` opens the store & validates on resume (fail-open).
4. `src/evo/mod.rs`
   - `Engine::run` UNCHANGED (byte-identical default). New `#[cfg(feature="persist")] impl Engine`:
     `seed/config/get_stream/set_stream/get_word_pos/set_word_pos`, and the segment API
     `seed_population` / `evolve_generations` / `finalize` (mirror `run`'s RNG order for resume).
5. `src/frontier.rs`
   - `QueueItem` unchanged (no serde). `#[cfg(feature="persist")]` methods: `pending_len`,
     `snapshot() -> (Vec<QueueItem>, u64, bool, Vec<String>)`, `restore(...)`.
6. `src/crawl.rs`
   - `crawl(seed, opts)` → thin wrapper over `crawl_core`. `#[cfg(feature="persist")] crawl_resumable`.
   - `crawl_core(seed, opts, #[cfg(feature="persist")] persist: Option<PersistOptions>)` = the loop
     with `#[cfg(feature="persist")]` hooks: build `CheckpointDriver`, restore before the loop,
     `on_page` after each absorb, capture `EvoSnapshot` at each ESM drain, `checkpoint_now` after loop.
   - `EsmOutput` gains `#[cfg(feature="persist")] engine_snapshot: Option<EvoSnapshot>`; both engine
     run sites capture it.
7. `src/cli.rs` / `src/main.rs`
   - `#[cfg(feature="persist")]` `--persist`/`--resume` flags on `Crawl`; main dispatches to
     `crawl_resumable` (resume wins) or `crawl`.

## Tests (`tests/persist.rs`, `#![cfg(feature = "persist")]`)
- `kill_mid_run_resume_completes_remaining_work` (SC2): fixture site, run1 max_pages=2 (stops+checkpoints),
  run2 resume → completes; each path fetched exactly once across both runs.
- `evo_resume_byte_identical_decision_log` (SC3): run-to-completion vs checkpoint-at-gen-K then restore
  ChaCha `(stream, word_pos)` + working population through `RedbStore` → identical `RunLog` (struct + JSON).
- `corrupt_db_fails_open`, `config_hash_mismatch_fails_open`, `stale_schema_pre_upload_fails_open` (SC4).
- `checkpoint_overwrite_is_atomic_last_wins` (SC4 atomicity proxy).

## Verification bar
- `cargo build` (default) clean; `cargo tree -e no-dev` default: NO redb / NO banned class; persist:
  redb present (only crate added). `cargo build --features persist` clean.
- `cargo test` GREEN (258 baseline); `cargo test --features persist` GREEN (264 = 258 + 6).
- `cargo clippy --all-targets` and `--features persist`: zero new findings vs baseline.
- send-monopoly tests pass under both builds.
