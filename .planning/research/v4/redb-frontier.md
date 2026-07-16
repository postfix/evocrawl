# v4.0 Research — redb Resumable Frontier

**Researcher:** RedbFrontier · **Date:** 2026-07-16 · **Scope:** durable, opt-in, resumable crawl/evo frontier
**Confidence legend:** HIGH = official docs/source read · MEDIUM = secondary source · LOW = inference

## Summary

`redb` **4.1.0** is a pure-Rust, ACID, LMDB-inspired embedded KV store (copy-on-write B-trees, MVCC:
single writer + concurrent readers, crash-safe by default). It has **zero C/`-sys` dependencies on
Linux** (the only `libc` dep is `[target.'cfg(target_os = "wasi")']`-gated), so it links cleanly into
the `x86_64-unknown-linux-musl` static binary with no OpenSSL/cc coupling — it satisfies the locked
single-static-musl constraint as long as it is a **feature-gated, off-by-default** dependency. It is the
right choice over `sled` (beta, unstable on-disk format, low maintenance) because redb has a stable
1.0+ file format and API and configurable per-transaction durability. The whole v4 durability feature
is a *checkpoint layer beside* the existing in-memory `Frontier`/`Engine` — not a rewrite: we snapshot
`QueueItem`s, the visited set, evo `EngineConfig`+population, and the **ChaCha RNG word-position** to a
redb file on a periodic batched commit, and rebuild the in-memory structures on resume.

---

## Findings (with sources)

### 1. Version & API surface — HIGH

- **Current version: `redb` 4.1.0** (crates.io / docs.rs / master `Cargo.toml`). Edition 2024,
  `rust-version = "1.90"`. EvoCrawl is already edition 2024, so no toolchain regression — but redb's
  MSRV 1.90 is a real gate to verify against the pinned toolchain (see Pitfalls).
  Source: `https://raw.githubusercontent.com/cberner/redb/master/Cargo.toml` (`version = "4.1.0"`,
  `edition = "2024"`, `rust-version = "1.90"`).
- **Core types** (docs.rs 4.1.0):
  - `Database` — `Database::create(path)` (open-or-create), `Database::open(path)` (must exist),
    `Database::builder() -> Builder`, `begin_write() -> WriteTransaction`, `begin_read() ->
    ReadTransaction` (via `ReadableDatabase`), `check_integrity(&mut self) -> Result<bool>`,
    `compact(&mut self) -> Result<bool>`. "Multiple reads may be performed concurrently … Only a
    single write may be in progress at a time."
  - `Builder` — `new()`, `set_cache_size(bytes)`, `set_repair_callback(fn(&mut RepairSession))`,
    `create/open/open_read_only(path)`, `create_file(File)`, `create_with_backend(impl StorageBackend)`.
  - `TableDefinition<K, V>` — `const TABLE: TableDefinition<&str, u64> = TableDefinition::new("name")`;
    typed key/value (not raw `[u8]`). `MultimapTableDefinition<K,V>` for one-key→many-values.
  - `WriteTransaction` — `open_table(def) -> Table`, `commit(self)`, `abort(self)`,
    `set_durability(Durability)`, `set_two_phase_commit(bool)`, `set_quick_repair(bool)`,
    `delete_table`, `list_tables`, `stats()`, plus **persistent/ephemeral savepoints**
    (`persistent_savepoint() -> u64`, `restore_savepoint(&Savepoint)`).
  - `Table` — `BTreeMap`-like: `insert(k, v)`, `get(k) -> Option<AccessGuard>` (`.value()` for zero-copy
    read), `remove(k)`, `range(..)`, `extract_if`, `pop_first/last`, `drain`.
  Sources: docs.rs `struct.Database.html`, `struct.WriteTransaction.html`, `struct.Builder.html`,
  crate root `https://docs.rs/redb/latest/redb/` (all footer-tagged `4.1.0`).
- **Durability model — HIGH.** In 4.1.0 the `Durability` enum has **only two variants**: `None`
  ("not persisted to disk unless followed by a commit with `Durability::Immediate`"; also "Pages are
  only freed during commits with higher durability levels" → `None`-only usage grows the file) and
  `Immediate` ("guaranteed to be persistent as soon as `WriteTransaction::commit` returns"). The
  historical `Eventual`/`Paranoid` variants were removed; 2-phase commit is now the separate
  `set_two_phase_commit(true)` toggle (**default: disabled**), and `set_quick_repair(true)` (**default:
  disabled**) stores allocator state per commit to avoid a full-scan rebuild on recovery.
  Source: master `src/transactions.rs` lines ~368-378 (`pub enum Durability { None, Immediate }`),
  docs.rs `enum.Durability.html`, DeepWiki "Durability Modes".
- **MVCC & crash safety — HIGH.** Design doc: "supports a single writer and multiple concurrent
  readers. redb uses MVCC to provide isolation … serializable." Crash safety is via a **single "god
  byte"** bitfield in the 64-byte header whose `primary_bit` atomically flips between two 128-byte
  **commit slots**; each slot carries a checksum (xxhash, non-cryptographic) and a transaction id, and
  all data structures except the header are **copy-on-write**. A `recovery_required` flag drives either
  a full B-tree walk repair or (with quick-repair) an allocator-state reload. "redb relies on the fact
  that this is a single byte to perform atomic commits." → a torn commit falls back to the last valid
  slot; **no partial checkpoint is ever observed** (all-or-nothing per `commit()`).
  Source: `https://raw.githubusercontent.com/cberner/redb/master/docs/design.md` (File format / god byte).

### 2. Pure-Rust / musl static link — HIGH

- redb's `[dependencies]` are **only** `log` (optional), `chrono` (optional), `uuid` (optional) — **all
  optional and none enabled by default**. The sole `libc` dependency is `[target.'cfg(target_os =
  "wasi")'.dependencies]`, i.e. **not compiled for `x86_64-unknown-linux-musl`**. No `cc`/`bindgen`/
  `*-sys` crates. Storage is plain `read()/write()` syscalls + a user-space cache (mmap was
  deliberately removed for memory-safety), so there is no mmap/OpenSSL/C linkage to break musl-static.
  Source: master `Cargo.toml` (`[dependencies]` block; wasi-only `libc`); redb design/history
  (`www.redb.org`, Reddit maintainer notes on removing mmap).
- **Confirmed pure Rust** ("An embedded key-value database in pure Rust" — GitHub README / crate root).
  redb is *absent* from the current `Cargo.lock` (grep: no `redb` entry), confirming it is not yet
  pulled — adding it under an off-by-default feature keeps the default graph byte-identical when the
  feature is off, exactly like the existing `mimalloc`/`rquickjs` risk-spike deps.
- **Binary-size impact — MEDIUM/LOW.** redb is a single moderate crate (no transitive graph when its
  optional features are off). Estimated static-size add on the size-optimized `opt-level="z"` + fat-LTO
  + `strip` release profile is on the order of a few hundred KB of `.text` [INFERENCE — verify with
  `cargo build --release --features persist --target x86_64-unknown-linux-musl` + `size`]. Because it is
  feature-gated, the **default** binary size is unchanged (0 bytes) — the constraint is met by
  construction. Verify with a bloat diff before shipping.

### 3. What must be checkpointed to resume — HIGH (repo-grounded)

Read of `src/frontier.rs`, `src/crawl.rs`, `src/evo/mod.rs`:

- **Frontier queue** (`Frontier.queue: VecDeque<QueueItem>`): each `QueueItem { url: Url, depth:
  usize, redirect_hops: usize, score: f64, seq: u64 }` (frontier.rs:18-31). Plus `Frontier.next_seq:
  u64` (the monotonic insertion counter — the deterministic scored-mode tie-break) and the `scored:
  bool` mode flag (set by `enable_scored()` under `--evo`).
- **Visited/seen set** (`Frontier.visited: DashSet<String>`): the normalized dedup keys
  (`normalize::Normalized.key`, a `String`; normalize.rs:38-43). Guarantees "each canonical URL is
  fetched at most once per run" — must survive resume or the crawl re-fetches everything.
- **Evo-feedback dedup** (`crawl.rs` coordinator local `evo_seen: HashSet<String>`) — the
  `idor::normalize` content-dedup set for evo-discovered URL feedback.
- **Evo population/generation/seed** (`src/evo/mod.rs`): `EngineConfig { seed: u64, population_size,
  generations, max_sequence_len, top_k, mutation_rate, random_combo_rate, weights }` (all `Serialize`);
  the current generation index; and the live `Population = Vec<Scored<Sequence>>` (`gene.rs`; `Scored`
  and `Sequence` already derive `Serialize`/`Deserialize`). `Engine` owns `rng: ChaCha8Rng` — see §5.
- **Per-host rate state** (`crawl.rs`: `Arc<HostRateLimiter>` over `governor` GCRA): in-memory token
  state. **Recommendation: do NOT persist it** — it is politeness, not correctness. On resume, start a
  fresh limiter (conservative: at worst a brief initial burst allowance). Persisting GCRA internals is
  brittle and unnecessary. [MEDIUM]
- **Progress counters:** `spawned` page count, `StopReason`, `CrawlReport` accumulation, and the
  `max_pages`/`depth`/`deadline` budget baselines so resume respects the remaining budget.

**Minimal durable schema (see "Recommended approach").** Keep writes cheap by **committing
periodically in a batch**, not per-URL: a single `WriteTransaction` per checkpoint interval (e.g. every
N accepted URLs or every T seconds) with `Durability::Immediate`. redb frees pages only at
`Immediate`, so avoid a steady stream of `Durability::None` commits. The crash-loss window is then
"work since the last checkpoint commit" — tune N/T to trade throughput vs replay-on-resume. Because a
`commit()` is atomic (god-byte flip), a mid-checkpoint crash simply resumes from the *previous* valid
checkpoint; the only cost is re-fetching the URLs enqueued since then (idempotent — dedup absorbs them).

### 4. Resumability patterns & prior art — HIGH/MEDIUM

- **Schema versioning:** store a `meta` table with `schema_version: u32` and refuse/upgrade on
  mismatch. redb's own file format is forward/backward compatible, but *your* serialized value layout
  (bincode/serde_json of `QueueItem` etc.) is not — version it explicitly.
- **Run-id keying:** key every row by `run_id` (a `u64`/`Uuid` derived from seed URL + config hash +
  start time) so one db file can hold multiple runs and resume targets the right one; refuse to resume
  if the config/seed hash differs (determinism guard).
- **Atomic checkpoint:** one `WriteTransaction::commit()` per checkpoint is already atomic (§1). For a
  *multi-table* consistent snapshot, write all tables inside the **same** write txn — redb gives you
  cross-table atomicity for free (single writer, serializable). Optionally take a
  `persistent_savepoint()` before a risky compaction.
- **Corruption recovery:** redb self-heals via commit-slot fallback + `recovery_required`; expose
  `Database::check_integrity()` on open behind the resume path, and set a `Builder::set_repair_callback`
  to log long repairs. If the db is unreadable, fail *open* (start a fresh crawl) rather than crash.
- **Prior art — sled vs redb (MEDIUM):** `sled` is beta, explicitly warns its **on-disk format will
  change requiring manual migrations before 1.0**, updated infrequently, and its own README suggests
  SQLite when reliability is paramount. `redb` reached stable 1.0 (June 2023), guarantees file-format
  backward compat + stable API, is actively maintained, ACID + MVCC + crash-safe, extensively fuzzed.
  Both are **single-process only** (no concurrent openers) — fine for one crawl process; guard against
  two crawlers sharing one db path. Trade-off: redb can show higher write amplification than sled in
  some benchmarks — irrelevant at frontier checkpoint volumes. **Verdict: redb.**
  Source: web synthesis of crates.io/GitHub/redb.org/Reddit (2024) — see search citations.

### 5. Determinism on resume — HIGH

- The evo RNG is a single `rand_chacha::ChaCha8Rng` seeded via `ChaCha8Rng::seed_from_u64(cfg.seed)`
  (`evo/mod.rs:Engine::new`), chosen over `StdRng` precisely because ChaCha is the **portable,
  reproducible** stream (the code comment cites `StdRng` as documented non-portable). To resume a run
  **bit-identically** you must restore the exact stream position, not just re-seed.
- `ChaCha8Rng` (rand_chacha 0.9.0) exposes exactly the needed state accessors:
  `get_word_pos() -> u128` / `set_word_pos(u128)` (offset from stream start, in 32-bit words),
  `get_stream() -> u64` / `set_stream(u64)`, `get_seed() -> [u8;32]`. It **also derives
  `Serialize`/`Deserialize`** (behind rand_chacha's `serde` feature). Source: docs.rs
  `rand_chacha 0.9.0 struct.ChaCha8Rng.html`.
- **Recommended:** persist `(seed: u64, stream: u64, word_pos: u128)` and on resume rebuild via
  `seed_from_u64(seed)` → `set_stream(stream)` → `set_word_pos(word_pos)`. This is compact, explicit,
  and avoids taking a serde dependency on the RNG's internal representation. (Serde-blob is the fallback
  if word-pos edge cases surface.) Combined with the existing **sorted-generation barrier**
  (`sort_population`, EVO-03) — which already removes evaluation/scheduling-order nondeterminism — a
  resumed run continues the *same* decision stream. **Caveat (RT:MAJOR-6, already documented):** live
  runs are only replayable-after-the-fact by seed, **not** bit-reproducible, because network responses
  vary; resume determinism holds for the *GA decision layer* (given identical observations), not for
  target I/O. State this honestly in the flag's docs.
- Also persist `next_seq` (frontier) and any other monotonic counters (e.g. `PROBE_COUNTER`-style
  atomics if a resumed run must not collide marker ids) so post-resume ordering/ids stay unique &
  ordered. [MEDIUM — audit each `AtomicU*` counter that stamps persisted artifacts.]

---

## Recommended approach

**Concrete durable schema (redb tables).** Values serialized with a versioned serde codec (serde_json
is already a dep; bincode optional for compactness). All keyed under a `run_id`.

```
// ── meta / run header ──────────────────────────────────────────────
const META:      TableDefinition<&str, &[u8]>   = TableDefinition::new("meta");
//   "schema_version" -> u32
//   "run_id"         -> u64/Uuid
//   "config_hash"    -> [u8;32]   (seed URL + CrawlOptions + EngineConfig digest; resume guard)
//   "stop_reason"    -> enum
//   "spawned"        -> u64       (pages already dispatched; remaining budget = max_pages - spawned)
//
// ── frontier queue (ordered work) ──────────────────────────────────
const FRONTIER:  TableDefinition<u64, &[u8]>     = TableDefinition::new("frontier");
//   key = seq (u64, monotonic)  -> serialized QueueItem { url, depth, redirect_hops, score }
//   range-scan by seq rebuilds FIFO order; scored-mode re-sorts in memory on load.
//   "next_seq" lives in META. Pop-on-dispatch => remove(seq) at (or batched near) dispatch.
//
// ── visited / dedup sets ───────────────────────────────────────────
const VISITED:   TableDefinition<&str, ()>       = TableDefinition::new("visited");   // Normalized.key
const EVO_SEEN:  TableDefinition<&str, ()>       = TableDefinition::new("evo_seen");  // idor content-dedup
//
// ── evo / GA state ─────────────────────────────────────────────────
const EVO_META:  TableDefinition<&str, &[u8]>    = TableDefinition::new("evo_meta");
//   "engine_config" -> EngineConfig (serde)
//   "generation"    -> usize        (current index)
//   "rng"           -> (seed:u64, stream:u64, word_pos:u128)   // deterministic resume, §5
const EVO_POP:   TableDefinition<u64, &[u8]>     = TableDefinition::new("evo_pop");
//   key = ordinal -> Scored<Sequence> (serde); the sorted-barrier population snapshot
```

**Commit discipline.** One `WriteTransaction` per checkpoint (batched), `set_durability(Durability::
Immediate)`, `set_quick_repair(true)` for fast recovery on large frontiers. Checkpoint trigger: every N
accepted URLs *or* every T seconds *or* at each generation boundary, whichever first — plus a final
checkpoint on `StopReason::{Signal, Deadline, MaxPages}` in the existing graceful-stop path. Use
`Durability::None` only within a checkpoint if micro-batching multiple sub-writes, always terminated by
one `Immediate` commit. On open: `Database::create(path)` (open-or-create); if `check_integrity()`
returns needs-repair, let redb repair (log via `set_repair_callback`); on unreadable/incompatible
`schema_version` or mismatched `config_hash`, **fail open** (fresh crawl) — never abort the process.

**Opt-in flag design (OFF by default — mirrors `mimalloc`/`rquickjs` precedent).**

- **Cargo feature** `persist` (Cargo.toml already reserves this: *"persist (redb) remains a
  v2-optional/experimental flag — intentionally not declared here."*). Add
  `persist = ["dep:redb"]` and `redb = { version = "4.1", optional = true }`. The **default feature
  set is unchanged**, so the default musl-static binary neither links nor grows. All redb-touching code
  sits behind `#[cfg(feature = "persist")]`.
- **CLI flag** (feature-gated in `cli.rs::Crawl`): `--persist <PATH>` (checkpoint db file; presence
  ⇒ durability on) and `--resume <PATH>` (reopen + continue). Absent ⇒ today's pure in-memory behavior,
  byte-identical. Optionally `--checkpoint-interval <N|Ns>`.
- **Trait seam:** introduce a `FrontierStore` trait with a no-op in-memory impl (default) and a
  `RedbStore` impl (feature `persist`). `Frontier`/`Engine` call `store.checkpoint(&self)` at the
  coordinator's existing determinism barrier — keeps redb out of the hot path and out of the default
  build. This preserves the send-monopoly/black-box invariants (persistence is local disk I/O only, no
  new egress).

**Why this is the single most important recommendation:** gate redb behind an off-by-default `persist`
Cargo feature + a `RedbStore: FrontierStore` seam and checkpoint at the coordinator's determinism
barrier — that one decision simultaneously (a) keeps the default single-static-musl binary byte-for-byte
unchanged, (b) confines all durability code to a testable seam, and (c) makes deterministic resume a
matter of restoring `(seq, visited, population, ChaCha word_pos)` — nothing in the hot path, nothing in
the default graph.

## Integration points (real files/symbols)

- `Cargo.toml` — reserved comment `# persist (redb) remains a v2-optional/experimental flag — intentionally not declared here.`; add `[features] persist = ["dep:redb"]` + `redb = { version = "4.1", optional = true }` (+ `rand_chacha` `serde` feature only if choosing serde-blob RNG).
- `src/frontier.rs` — `Frontier { queue: VecDeque<QueueItem>, visited: DashSet<String>, scored: bool, next_seq: u64 }`, `QueueItem`, `enqueue`/`push_scored`/`pop`/`enable_scored`. Add `Serialize` for `QueueItem` (currently only `Debug, Clone`) and a `FrontierStore` checkpoint hook.
- `src/crawl.rs` — coordinator loop (~700-870): `frontier`, `evo_seen`, `spawned`, `StopReason`, graceful-stop drain, `HostRateLimiter` (do NOT persist), `EvoCtx`. Checkpoint call site = the ESM determinism barrier / `apply_esm_batch`.
- `src/evo/mod.rs` — `EngineConfig` (Serialize), `Engine { cfg, rng: ChaCha8Rng }`, `Engine::new`/`run`, `RunLog`, `sort_population` (EVO-03 barrier), `Population`.
- `src/evo/gene.rs` — `Scored<T>`, `Sequence`, `Population` (already `Serialize`/`Deserialize`).
- `src/normalize.rs` — `Normalized.key: String` (the VISITED table key type).
- `src/cli.rs` — `Commands::Crawl` (add feature-gated `--persist`/`--resume`).

## Pitfalls & risks

- **MSRV 1.90 / edition 2024:** redb 4.1 master requires `rust-version = "1.90"`. Verify the pinned
  toolchain builds it under musl before committing; an older secondary source cited MSRV 1.85 — trust
  the crate's own `Cargo.toml` (1.90). [HIGH]
- **`Durability::None` file growth:** redb frees pages only on `>= Immediate` commits — a stream of
  `None` commits bloats the file. Always terminate checkpoints with `Immediate`. [HIGH]
- **Single-process lock:** redb allows only one process to open a db file. Guard against two crawlers
  sharing a `--persist` path (advisory lock / clear error). [HIGH]
- **Serialized-value versioning ≠ redb file-format versioning:** redb guarantees *its* format compat,
  not your `QueueItem`/`Population` serde layout. Bump `schema_version` and migrate/refuse on mismatch. [HIGH]
- **Determinism honesty (RT:MAJOR-6):** resume is bit-deterministic only for the GA *decision* layer
  given identical observations; live network responses are not reproducible. Do not over-promise. [HIGH]
- **Frontier `pop` timing vs checkpoint:** an item popped-and-dispatched but not yet completed at crash
  time will be re-dispatched on resume — fine (dedup absorbs it) but means checkpoints reflect
  *accepted*, not *completed*, work; the crash-loss window is bounded by checkpoint interval, and
  re-fetches are idempotent. [MEDIUM]
- **Counter uniqueness across resume:** persist every monotonic id/counter that stamps a durable
  artifact (`next_seq`, probe/marker atomics) or resumed runs risk id collisions. [MEDIUM]
- **Binary-size add unverified:** feature-off = 0 bytes; feature-on add is [INFERENCE] a few hundred KB
  — measure with a real musl release build before sign-off. [LOW]

## Open questions

1. **Checkpoint granularity:** default N/T interval? Suggest generation-boundary + every ~500 accepted
   URLs + graceful-stop, tunable via `--checkpoint-interval`. Needs a throughput vs replay measurement.
2. **Serde codec:** serde_json (already a dep, human-inspectable) vs bincode (compact/fast). Frontier
   volumes are small — lean serde_json unless size profiling says otherwise.
3. **RNG persistence form:** explicit `(seed, stream, word_pos)` (recommended, no new feature) vs
   rand_chacha `serde` feature blob. Confirm `word_pos` round-trips across the exact generation the
   engine paused on.
4. **Multi-file vs single-file layout:** one redb file per run (simple GC — delete file) vs one shared
   file keyed by `run_id` (needs a retention/compaction policy). Recommend one-file-per-run for v4.
5. **Sidecar (Tier-5) evo state:** does resumed evo need the sidecar's accumulated `ObservedRevealMap`
   persisted, or is re-observation on resume acceptable? Likely re-observe (black-box), but confirm the
   PM↔ESM loop degrades gracefully across a resume boundary.
