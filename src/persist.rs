//! Resumable, durable crawl frontier via redb (PERSIST-01..05) — OFF by default.
//!
//! The entire module is `persist`-feature-gated (see `lib.rs`), so the default single-static-musl
//! binary neither links redb nor compiles any of this. The persistence seam is the
//! [`FrontierStore`] trait, with a no-op in-memory default ([`NoopStore`]) and a redb-backed
//! [`RedbStore`] (PERSIST-05).
//!
//! ## Atomicity / crash-safety (PERSIST-04)
//! A checkpoint is a SINGLE JSON blob written under one key in one redb write transaction committed
//! with [`Durability::Immediate`]. redb swaps its commit "god byte" atomically, so a crash
//! mid-checkpoint leaves the *previous* committed checkpoint fully intact — never a torn one. Work
//! that was re-dispatched but not yet completed is absorbed idempotently by the restored `visited` /
//! `evo_seen` dedup sets on resume.
//!
//! ## Fail-open (PERSIST-04)
//! A corrupt file, an incompatible [`SCHEMA_VERSION`] (e.g. a pre-`Action::Upload` checkpoint,
//! RT:MAJOR-5), or a mismatched `config_hash` (a different crawl/target) all **fail open**: the run
//! starts fresh with a warning and NEVER crashes, and NEVER silently resumes a different run.
//!
//! ## Determinism (PERSIST-03, RT:MAJOR-6)
//! The evo snapshot persists the ChaCha `(seed, stream, word_pos)` so a resumed engine continues
//! the identical GA decision stream — GA-layer determinism only (a fixed seed + canned/seed
//! responses). Live-network runs are NOT bit-reproducible; that limit is documented, not promised.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use redb::{Database, Durability, ReadableDatabase, TableDefinition};
use serde::{Deserialize, Serialize};

use url::Url;

use crate::crawl::CrawlOptions;
use crate::evo::{EngineConfig, Population};
use crate::frontier::{Frontier, QueueItem};
use crate::state::ControlState;

/// Persisted-schema version. **Bump on ANY change to a persisted type's shape.** Version `2` (v5,
/// STATE-04) adds the [`ControlState`] index to the checkpoint; version `1` was the P22+ schema
/// whose gene enum includes [`crate::evo::Action::Upload`]. A checkpoint with any other version
/// fails open cleanly (fresh crawl + warning), never mis-resuming an older shape (RT:MAJOR-5). The
/// bump auto-invalidates every v1 checkpoint two ways: the load-time `schema_version` check
/// ([`CheckpointDriver::new`]) AND the `config_hash` fold (`SCHEMA_VERSION` is hashed into it).
pub const SCHEMA_VERSION: u32 = 2;

/// Default checkpoint interval in crawled pages (design fork): checkpoint every ~50 fetched URLs, on
/// each evo generation boundary (captured via [`CheckpointDriver::record_evo`]), and on graceful
/// stop / completion (a forced final checkpoint).
const CHECKPOINT_EVERY_PAGES: usize = 50;

/// Single redb table holding the one checkpoint blob (one file per run path — design fork).
const TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("evocrawl_checkpoint");
/// The single key under which the current checkpoint blob lives.
const KEY: &str = "state";

// ── Persisted state ─────────────────────────────────────────────────────────────

/// The full durable checkpoint (PERSIST-01): everything needed to resume a crawl/evo run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Checkpoint {
    /// Persisted-schema version — validated against [`SCHEMA_VERSION`] on load (fail-open).
    pub schema_version: u32,
    /// Hash of the crawl-identity config — validated on load so a checkpoint never resumes a
    /// different target/config (fail-open).
    pub config_hash: u64,
    /// The frontier queue + dedup state.
    pub frontier: FrontierSnapshot,
    /// The evo content-dedup set (`idor::normalize` keys) so evo-surfaced URLs aren't re-enqueued.
    pub evo_seen: Vec<String>,
    /// The deterministic control-state index (STATE-04): every [`ControlState`] assigned at the
    /// `crawl::apply_esm_batch` barrier, serialized sorted by `state_id` for a stable blob.
    pub control_states: Vec<ControlState>,
    /// The evo engine snapshot (present only under `--evo`).
    pub evo: Option<EvoSnapshot>,
}

/// Frontier checkpoint: the ordered queue, the seq counter, the scored-mode flag, and visited keys.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FrontierSnapshot {
    /// The remaining ordered work (queue items + `next_seq` + `scored`, PERSIST-01), stored as
    /// [`QueueItemWire`] so persistence needs no serde-of-`Url` (RT:MAJOR-4).
    pub queue: Vec<QueueItemWire>,
    /// Monotonic insertion counter (the scored-mode tie-break).
    pub next_seq: u64,
    /// Whether scored-priority pop is engaged (evo).
    pub scored: bool,
    /// The visited dedup keys — already-crawled surface that resume must NOT re-fetch (PERSIST-02).
    pub visited: Vec<String>,
}

/// Serializable mirror of [`QueueItem`] with the URL as a `String`. Persisting the URL as text (vs
/// `serde`-deriving `Url`) keeps the persist feature free of any `url/serde` edge (RT:MAJOR-4): the
/// default build's `QueueItem` is untouched.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueueItemWire {
    /// The fetch URL, as a string (re-parsed on resume).
    pub url: String,
    /// Depth from the seed.
    pub depth: usize,
    /// Redirect hops taken to reach this item.
    pub redirect_hops: usize,
    /// Scored-mode priority.
    pub score: f64,
    /// Monotonic insertion index.
    pub seq: u64,
}

impl QueueItemWire {
    /// Project a live [`QueueItem`] to its wire form.
    fn from_item(q: &QueueItem) -> Self {
        Self {
            url: q.url.to_string(),
            depth: q.depth,
            redirect_hops: q.redirect_hops,
            score: q.score,
            seq: q.seq,
        }
    }

    /// Re-hydrate a [`QueueItem`], returning `None` if the persisted URL no longer parses (a
    /// corrupt item is skipped rather than aborting the whole resume — fail-open per item).
    fn into_item(self) -> Option<QueueItem> {
        let url = Url::parse(&self.url).ok()?;
        Some(QueueItem {
            url,
            depth: self.depth,
            redirect_hops: self.redirect_hops,
            score: self.score,
            seq: self.seq,
        })
    }
}

/// Evo engine checkpoint (PERSIST-01/03): the config, a generation index, the population, and the
/// ChaCha RNG position `(stream, word_pos)` restored via [`crate::evo::Engine::set_stream`] /
/// [`crate::evo::Engine::set_word_pos`] to continue the identical decision stream.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvoSnapshot {
    /// The GA hyperparameters + seed.
    pub config: EngineConfig,
    /// Generation index of the captured engine (a completed per-page engine ⇒ `generations`).
    pub generation: usize,
    /// The scored population at the snapshot.
    pub population: Population,
    /// ChaCha stream number.
    pub rng_stream: u64,
    /// ChaCha word position (offset from stream start, in 32-bit words).
    pub rng_word_pos: u128,
}

// ── The store seam (PERSIST-05) ──────────────────────────────────────────────────

/// The persistence seam. The default (no `--persist`/`--resume`) is the no-op [`NoopStore`]; the
/// redb-backed [`RedbStore`] provides real durability.
pub trait FrontierStore {
    /// Persist a checkpoint atomically (one Immediate redb commit). Errors are surfaced to the
    /// caller, which logs and continues (a failed write leaves the prior checkpoint intact).
    fn save(&mut self, ckpt: &Checkpoint) -> anyhow::Result<()>;
    /// Load the last committed checkpoint, or `None` if absent / unreadable (fail-open).
    fn load(&self) -> Option<Checkpoint>;
}

/// No-op in-memory store: used when persistence is not requested (PERSIST-05). Never touches disk.
#[derive(Debug, Default)]
pub struct NoopStore;

impl FrontierStore for NoopStore {
    fn save(&mut self, _ckpt: &Checkpoint) -> anyhow::Result<()> {
        Ok(())
    }
    fn load(&self) -> Option<Checkpoint> {
        None
    }
}

/// redb-backed durable store (PERSIST-01/04). One database file per `--persist`/`--resume` path.
pub struct RedbStore {
    db: Database,
}

impl RedbStore {
    /// Open (or create) the redb file at `path`. Errors if the file exists but is not a valid redb
    /// database (corrupt) — the caller fails open.
    pub fn open(path: &Path) -> anyhow::Result<Self> {
        let db = Database::create(path)?;
        Ok(Self { db })
    }
}

impl FrontierStore for RedbStore {
    fn save(&mut self, ckpt: &Checkpoint) -> anyhow::Result<()> {
        // One blob, one key, one Immediate commit → atomic + crash-safe (PERSIST-04).
        let bytes = serde_json::to_vec(ckpt)?;
        let mut wtxn = self.db.begin_write()?;
        wtxn.set_durability(Durability::Immediate)?;
        {
            let mut table = wtxn.open_table(TABLE)?;
            table.insert(KEY, bytes.as_slice())?;
        }
        wtxn.commit()?;
        Ok(())
    }

    fn load(&self) -> Option<Checkpoint> {
        // Every failure path (unopenable txn/table, missing key, malformed blob) ⇒ None ⇒ fail-open.
        let rtxn = self.db.begin_read().ok()?;
        let table = rtxn.open_table(TABLE).ok()?;
        let guard = table.get(KEY).ok()??;
        serde_json::from_slice::<Checkpoint>(guard.value()).ok()
    }
}

// ── Config identity hash ─────────────────────────────────────────────────────────

/// A deterministic hash of the crawl-**identity**-defining config: the target, the scope, the crawl
/// policy (what is crawlable) + evo config, and the seed-pinned `revision_id` (REVISION-03). Two
/// runs with the same identity AND the same target revision share a hash, so a resume against a
/// *different target/scope/policy* OR a **drifted target revision** fails open (PERSIST-04 /
/// REVISION-03): the drifted `revision_id` changes the hash ⇒ the existing mismatch path invalidates
/// the checkpoint and re-investigates from the seed with a warning, never a silent mis-resume.
/// **Run BUDGETS are deliberately excluded** (`max_pages`, `max_depth`, `crawl_timeout`,
/// `concurrency`, `rate`): a resume legitimately raises the page budget to finish remaining work, so
/// those must not invalidate the checkpoint. Uses `DefaultHasher` (fixed SipHash keys ⇒ stable
/// across processes).
pub fn config_hash(seed: &str, opts: &CrawlOptions, revision_id: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    SCHEMA_VERSION.hash(&mut h);
    seed.hash(&mut h);
    // REVISION-03: a drifted target revision changes the identity hash → fail-open re-investigation.
    revision_id.hash(&mut h);
    opts.scope_hosts.hash(&mut h);
    opts.includes.hash(&mut h);
    opts.excludes.hash(&mut h);
    opts.destructive_filter.hash(&mut h);
    opts.respect_robots.hash(&mut h);
    opts.destructive_blocklist.hash(&mut h);
    match &opts.evo {
        Some(evo) => {
            1u8.hash(&mut h);
            // Serialize the (Serialize-deriving) EngineConfig for a stable, complete field hash
            // (covers the f64 weights/rates without hand-hashing bit patterns).
            if let Ok(j) = serde_json::to_string(&evo.engine) {
                j.hash(&mut h);
            }
            evo.egress.submit_forms.hash(&mut h);
            evo.egress.max_requests.hash(&mut h);
        }
        None => 0u8.hash(&mut h),
    }
    h.finish()
}

// ── Options + the crawl-loop driver ──────────────────────────────────────────────

/// Resolved `--persist`/`--resume` options threaded into the crawl (see `crawl::crawl_resumable`).
#[derive(Debug, Clone)]
pub struct PersistOptions {
    /// The redb checkpoint file (one file per run path — design fork).
    pub path: PathBuf,
    /// `true` ⇒ resume from the last checkpoint; `false` ⇒ start fresh, checkpointing as we go.
    pub resume: bool,
}

/// A checkpoint re-hydrated into live crawl types (queue items with parsed `Url`s), ready to install
/// into the frontier + dedup sets before the crawl loop (PERSIST-02).
#[derive(Debug)]
pub struct ResumeState {
    /// Remaining ordered work (parsed `QueueItem`s; unparseable persisted URLs are dropped).
    pub queue: Vec<QueueItem>,
    /// Monotonic insertion counter to restore.
    pub next_seq: u64,
    /// Whether scored-priority pop was engaged.
    pub scored: bool,
    /// Visited dedup keys to restore (already-crawled surface not re-fetched).
    pub visited: Vec<String>,
    /// Evo content-dedup keys to restore.
    pub evo_seen: Vec<String>,
    /// Control-state index to restore (STATE-04).
    pub control_states: Vec<ControlState>,
    /// Evo engine snapshot to restore (present only for `--evo` checkpoints).
    pub evo: Option<EvoSnapshot>,
}

/// Drives checkpoint/resume across the crawl loop. Holds the (optional) store — `None` means
/// persistence is disabled for the run (a fail-open outcome: the crawl still runs, in-memory).
pub struct CheckpointDriver {
    store: Option<RedbStore>,
    config_hash: u64,
    since_last: usize,
    latest_evo: Option<EvoSnapshot>,
    /// The validated checkpoint to resume from (taken once by the crawl before the loop).
    to_resume: Option<Checkpoint>,
}

impl CheckpointDriver {
    /// Build the driver from resolved options + the crawl's config hash. Opens the store and, when
    /// resuming, loads + validates the checkpoint. All failures fail open (warn + fresh crawl).
    pub fn new(opts: &PersistOptions, config_hash: u64) -> Self {
        let mut to_resume = None;
        let store = if opts.resume {
            match RedbStore::open(&opts.path) {
                Ok(s) => {
                    match s.load() {
                        Some(ck)
                            if ck.schema_version == SCHEMA_VERSION
                                && ck.config_hash == config_hash =>
                        {
                            tracing::info!(
                                path = %opts.path.display(),
                                "resuming crawl from checkpoint"
                            );
                            to_resume = Some(ck);
                        }
                        Some(ck) if ck.schema_version != SCHEMA_VERSION => {
                            tracing::warn!(
                                found = ck.schema_version,
                                expected = SCHEMA_VERSION,
                                "checkpoint schema_version incompatible (stale/pre-Upload); starting a fresh crawl"
                            );
                        }
                        Some(_) => {
                            tracing::warn!(
                                "checkpoint config_hash mismatch (different target/config); starting a fresh crawl"
                            );
                        }
                        None => {
                            tracing::warn!(
                                "no valid checkpoint to resume (missing/corrupt blob); starting a fresh crawl"
                            );
                        }
                    }
                    Some(s)
                }
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        path = %opts.path.display(),
                        "resume database unreadable (corrupt); starting a fresh crawl with persistence disabled"
                    );
                    None
                }
            }
        } else {
            // Persist-only: start a fresh checkpoint stream. If an existing file is unopenable
            // (corrupt), remove + recreate; if that still fails, disable persistence (fail-open).
            match RedbStore::open(&opts.path) {
                Ok(s) => Some(s),
                Err(_) => {
                    // SEC review Info-1: only delete-and-recreate a file that is empty or already a
                    // redb database — NEVER silently clobber an operator's unrelated file mistakenly
                    // passed to --persist. Otherwise fail open (persistence disabled).
                    if safe_to_recreate(&opts.path) {
                        let _ = std::fs::remove_file(&opts.path);
                        match RedbStore::open(&opts.path) {
                            Ok(s) => Some(s),
                            Err(e) => {
                                tracing::warn!(
                                    error = %e,
                                    path = %opts.path.display(),
                                    "persist database could not be created; persistence disabled"
                                );
                                None
                            }
                        }
                    } else {
                        tracing::warn!(
                            path = %opts.path.display(),
                            "persist path is an existing non-redb file; refusing to overwrite it — persistence disabled (fail-open)"
                        );
                        None
                    }
                }
            }
        };
        Self {
            store,
            config_hash,
            since_last: 0,
            latest_evo: None,
            to_resume,
        }
    }

    /// Take the validated resume checkpoint (re-hydrated into live crawl types), if any. Called once
    /// before the crawl loop.
    pub fn take_resume(&mut self) -> Option<ResumeState> {
        let ck = self.to_resume.take()?;
        let queue: Vec<QueueItem> = ck
            .frontier
            .queue
            .into_iter()
            .filter_map(QueueItemWire::into_item)
            .collect();
        Some(ResumeState {
            queue,
            next_seq: ck.frontier.next_seq,
            scored: ck.frontier.scored,
            visited: ck.frontier.visited,
            evo_seen: ck.evo_seen,
            control_states: ck.control_states,
            evo: ck.evo,
        })
    }

    /// Record the most recent completed evo engine snapshot (generation boundary capture). The next
    /// checkpoint carries it (PERSIST-01/03).
    pub fn record_evo(&mut self, snap: EvoSnapshot) {
        self.latest_evo = Some(snap);
    }

    /// Called after each fetched page: checkpoint every [`CHECKPOINT_EVERY_PAGES`] pages.
    pub fn on_page(
        &mut self,
        frontier: &Frontier,
        evo_seen: &HashSet<String>,
        control_states: &HashMap<u64, ControlState>,
    ) {
        self.since_last += 1;
        if self.since_last >= CHECKPOINT_EVERY_PAGES {
            self.write(frontier, evo_seen, control_states);
        }
    }

    /// Force a checkpoint now (graceful stop / completion — design fork).
    pub fn checkpoint_now(
        &mut self,
        frontier: &Frontier,
        evo_seen: &HashSet<String>,
        control_states: &HashMap<u64, ControlState>,
    ) {
        self.write(frontier, evo_seen, control_states);
    }

    fn write(
        &mut self,
        frontier: &Frontier,
        evo_seen: &HashSet<String>,
        control_states: &HashMap<u64, ControlState>,
    ) {
        self.since_last = 0;
        let Some(store) = self.store.as_mut() else {
            return;
        };
        let (queue, next_seq, scored, visited) = frontier.snapshot();
        let queue: Vec<QueueItemWire> = queue.iter().map(QueueItemWire::from_item).collect();
        let mut evo_seen: Vec<String> = evo_seen.iter().cloned().collect();
        evo_seen.sort_unstable();
        // Serialize the control-state index sorted by `state_id` for a stable, deterministic blob.
        let mut control_states: Vec<ControlState> = control_states.values().cloned().collect();
        control_states.sort_by_key(|c| c.state_id);
        let ckpt = Checkpoint {
            schema_version: SCHEMA_VERSION,
            config_hash: self.config_hash,
            frontier: FrontierSnapshot {
                queue,
                next_seq,
                scored,
                visited,
            },
            evo_seen,
            control_states,
            evo: self.latest_evo.clone(),
        };
        if let Err(e) = store.save(&ckpt) {
            // A failed write leaves the prior committed checkpoint intact (crash-safe) — warn only.
            tracing::warn!(error = %e, "checkpoint write failed; prior checkpoint remains valid");
        }
    }
}

/// Whether the persist-only branch may delete-and-recreate `path`: true only when the file is empty
/// or already a redb database (its content begins with redb's `redb` magic prefix). Guards against
/// silently clobbering an operator's unrelated file mistakenly passed to `--persist`
/// (security-review Info-1); a short/foreign file is preserved and persistence fails open instead.
fn safe_to_recreate(path: &std::path::Path) -> bool {
    use std::io::Read;
    match std::fs::File::open(path) {
        Ok(mut f) => {
            let mut buf = [0u8; 4];
            match f.read(&mut buf) {
                Ok(0) => true,                 // empty file — nothing to lose
                Ok(n) => &buf[..n] == b"redb", // redb magic prefix — our own (corrupt) db
                Err(_) => false,               // unreadable content — do not delete
            }
        }
        Err(_) => true, // no such file / cannot open — nothing to delete
    }
}

#[cfg(test)]
mod guard_tests {
    use super::safe_to_recreate;
    use std::io::Write;

    fn tmp(name: &str) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "evocrawl_persist_guard_{}_{name}",
            std::process::id()
        ));
        p
    }

    #[test]
    fn allows_empty_and_redb_but_preserves_foreign_file() {
        // empty file → safe to recreate
        let empty = tmp("empty");
        std::fs::File::create(&empty).unwrap();
        assert!(safe_to_recreate(&empty));
        std::fs::remove_file(&empty).ok();

        // redb-magic file → our own (possibly corrupt) db → safe to recreate
        let redb = tmp("redb");
        std::fs::File::create(&redb)
            .unwrap()
            .write_all(b"redb\x1a\x0a garbage")
            .unwrap();
        assert!(safe_to_recreate(&redb));
        std::fs::remove_file(&redb).ok();

        // operator's unrelated file → MUST be preserved (never deletable)
        let foreign = tmp("notes");
        std::fs::File::create(&foreign)
            .unwrap()
            .write_all(b"important operator notes")
            .unwrap();
        assert!(!safe_to_recreate(&foreign));
        std::fs::remove_file(&foreign).ok();

        // missing file → nothing to lose
        let missing = tmp("missing");
        std::fs::remove_file(&missing).ok();
        assert!(safe_to_recreate(&missing));
    }
}
