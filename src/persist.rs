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
//! starts fresh with a warning and NEVER silently resumes a different run.
//!
//! Which file may be replaced is decided by a positive list of `redb` error variants
//! (`RedbStore::classify_open_error`), for `--resume` and `--persist` alike: only
//! `Storage(Corrupted)` (a file cut short, or damaged: the file is opened with
//! `set_check_integrity_on_open`, so damage in the middle returns this error instead of the panic
//! that a plain open of `redb` can give; `redb` 4.1.0 panicked even on a file cut short, which is why
//! `Cargo.lock` pins 4.6.0) and only when the first bytes are the `redb` magic. A file is replaced
//! without deleting it: it is opened, locked, cut to length 0 and handed to `redb` under that lock
//! (`RedbStore::replace_damaged`), so two runs cannot delete each other's new database, and a
//! symbolic link stays a link. A file that another run holds open (`DatabaseAlreadyOpen`,
//! `LockProtocolMismatch`) is never replaced. Every other error leaves the file byte for byte as it
//! is, and the run warns and goes on without storing: no permission, a full disk, too many open
//! files, a file that is not a redb database, and `UpgradeRequired` (a healthy database in an older
//! format; EvoCrawl has never written one, so it belongs to another program).
//!
//! ## Pages in flight, deferred pages (resume-v1-3, resume-v1-4)
//! A page that a worker is fetching has left the queue and its key is in the visited set, so a
//! checkpoint of the queue alone would hold it as done. The crawl passes the entries in flight to each
//! checkpoint, and they are stored at the FRONT of the queue (flagged `in_flight`); an entry leaves
//! the list the moment its result is merged. A page that ends the process each time it is fetched
//! would then be requested by every run: each restore of an entry that was in flight (or was restored
//! before and is still queued) raises its `tries`, the raised count is written to the file before the
//! page is requested again, and an entry above [`MAX_RESTORES`] is not requested again (it is named
//! in the errors of the report). Entries that the limits of a run refuse only for their depth or
//! their redirect hops are kept in `frontier.deferred` and written with every checkpoint, so a later
//! run with larger limits fetches them; they only ever come from the restored queue and the restored
//! list, so the stored total does not grow from run to run.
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
/// Version `3` adds [`Checkpoint::identity_hash`]; a version `2` checkpoint starts again once. The
/// fields `deferred`, `in_flight` and `tries` were added to version `3` with defaults (an older reader
/// of version `3` ignores them and takes an in-flight entry for a queued one, which it is), so the
/// version is not raised for them, nor for [`Checkpoint::secret`] of a `secretscan` build (a version
/// of its own would make a plain `persist` build drop every checkpoint); the identity key of this
/// version also holds `--deployment-id`, so a checkpoint of the same version with another key starts
/// again through the key mismatch.
pub const SCHEMA_VERSION: u32 = 3;

/// Default checkpoint interval in crawled pages (design fork): checkpoint every ~50 fetched URLs, on
/// each evo generation boundary (captured via [`CheckpointDriver::record_evo`]), and on graceful
/// stop / completion (a forced final checkpoint).
const CHECKPOINT_EVERY_PAGES: usize = 50;

/// How often a restored page that was in flight (or was restored and still not finished) is
/// requested again. A page that ends the process each time it is fetched is requested by this many
/// runs after the one that first lost it, and then named in the errors of the report instead
/// (resume-v1-4).
pub const MAX_RESTORES: u32 = 2;

/// Single redb table holding the one checkpoint blob (one file per run path — design fork).
const TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("evocrawl_checkpoint");
/// The single key under which the current checkpoint blob lives.
const KEY: &str = "state";

// ── Persisted state ─────────────────────────────────────────────────────────────

/// What the secret scan of the earlier runs of a crawl must tell a resumed run: three flags and the
/// authorities that serve the site. No credential, no hash and no count.
#[cfg(feature = "secretscan")]
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SecretCarry {
    /// An earlier run found a credential.
    pub found: bool,
    /// The secret scan of an earlier run was partial.
    pub partial: bool,
    /// Some script got no full-script harvest.
    pub literal_incomplete: bool,
    /// The authorities of the seed and of its redirect chain.
    pub first_party: Vec<String>,
}

/// The full durable checkpoint (PERSIST-01): everything needed to resume a crawl/evo run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Checkpoint {
    /// Persisted-schema version — validated against [`SCHEMA_VERSION`] on load (fail-open).
    pub schema_version: u32,
    /// Hash of the crawl-identity config — validated on load so a checkpoint never resumes a
    /// different target/config (fail-open).
    pub config_hash: u64,
    /// The same key without the revision of the start page ([`identity_hash`]). A run that cannot
    /// observe the start page has no revision; it resumes a checkpoint of equal identity and keeps
    /// `config_hash` as stored. (A checkpoint of an older schema has neither this field nor
    /// `revision_known`: it is read with the defaults, so that its schema version is compared and
    /// named, resume-v1-10.)
    #[serde(default)]
    pub identity_hash: u64,
    /// Whether the run that stored `config_hash` could observe the start page. A run that sees the
    /// page resumes a checkpoint whose revision was unknown (nothing is known to have changed), puts
    /// the start page back into the queue, and stores with its own key from then on; two known
    /// revisions that differ start afresh.
    #[serde(default)]
    pub revision_known: bool,
    /// The frontier queue + dedup state.
    pub frontier: FrontierSnapshot,
    /// The evo content-dedup set (`idor::normalize` keys) so evo-surfaced URLs aren't re-enqueued.
    pub evo_seen: Vec<String>,
    /// The deterministic control-state index (STATE-04): every [`ControlState`] assigned at the
    /// `crawl::apply_esm_batch` barrier, serialized sorted by `state_id` for a stable blob.
    pub control_states: Vec<ControlState>,
    /// The evo engine snapshot (present only under `--evo`).
    pub evo: Option<EvoSnapshot>,
    /// The state of the secret scan; `None` when the writer was a build without `secretscan`.
    #[cfg(feature = "secretscan")]
    #[serde(default)]
    pub secret: Option<SecretCarry>,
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
    /// Queued entries that the limits of a run refused only for their depth or their redirect hops,
    /// kept for a run that allows them (resume-v1-3). A reader that does not know the field ignores it.
    #[serde(default)]
    pub deferred: Vec<QueueItemWire>,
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
    /// The page was being fetched when this checkpoint was written (stored at the front of the
    /// queue). A reader that does not know the field takes it for a queued entry, which it is.
    #[serde(default)]
    pub in_flight: bool,
    /// How often a run restored this entry after it was in flight, or after it was restored and
    /// still not finished (see [`MAX_RESTORES`]).
    #[serde(default)]
    pub tries: u32,
}

impl QueueItemWire {
    /// Project a live [`QueueItem`] to its wire form.
    fn from_item(q: &QueueItem, in_flight: bool, tries: u32) -> Self {
        Self {
            url: q.url.to_string(),
            depth: q.depth,
            redirect_hops: q.redirect_hops,
            score: q.score,
            seq: q.seq,
            in_flight,
            tries,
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
    /// The builder of every open: with the check of integrity, a file that is damaged inside (not
    /// only cut short) returns `Storage(Corrupted)`, where a plain open can panic (resume-v1-5).
    fn builder() -> redb::Builder {
        let mut b = redb::Builder::new();
        b.set_check_integrity_on_open(true);
        b
    }

    /// Open (or create) the redb file at `path`. Errors if the file exists but is not a valid redb
    /// database (corrupt) — the caller fails open.
    pub fn open(path: &Path) -> anyhow::Result<Self> {
        let db = Self::builder().create(path)?;
        Ok(Self { db })
    }

    /// Replace a damaged database of ours without deleting its file (resume-v1-9): open the file
    /// (through a symbolic link, never creating one), take its lock, check the `redb` magic again
    /// under the lock, cut it to length 0 and hand it to `redb` under that lock. A run that finds the
    /// lock taken gets [`ReplaceError::InUse`]. The lock is an `flock` on the open file; `redb` takes
    /// its own locks on the same open file, so ours stays until `redb` holds the file, and a run that
    /// opens the file meanwhile is refused as in use. What is not covered: the time between the first
    /// failed open and the lock, in which another run may have replaced the file and ended; its
    /// finished database is then replaced as well.
    fn replace_damaged(path: &Path) -> Result<Self, ReplaceError> {
        use std::fs::{OpenOptions, TryLockError};
        let mut file = OpenOptions::new().read(true).write(true).open(path).map_err(ReplaceError::Other)?;
        match file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Err(ReplaceError::InUse),
            Err(TryLockError::Error(e)) => return Err(ReplaceError::Other(e)),
        }
        if !starts_with_redb_magic(&mut file) {
            return Err(ReplaceError::NotOurs);
        }
        file.set_len(0).map_err(ReplaceError::Other)?;
        let backend = redb::backends::FileBackend::new(file).map_err(|e| ReplaceError::Open(e.into()))?;
        let db = Self::builder()
            .create_with_backend(backend)
            .map_err(|e| ReplaceError::Open(e.into()))?;
        Ok(Self { db })
    }

    /// What an error from [`RedbStore::open`] says about the file. Decided by the error variant of
    /// `redb`, never by its text. Only a positive list may lead to the replacement of the file.
    pub fn classify_open_error(error: &anyhow::Error) -> OpenFailure {
        use redb::{DatabaseError, StorageError};
        match error.downcast_ref::<DatabaseError>() {
            // another run holds the file, with this or another generation of redb
            Some(DatabaseError::DatabaseAlreadyOpen | DatabaseError::LockProtocolMismatch) => {
                OpenFailure::InUse
            }
            // the file is damaged (also one cut short, or one with damage inside)
            Some(DatabaseError::Storage(StorageError::Corrupted(_))) => OpenFailure::Damaged,
            // anything else: no permission, a full disk, too many open files, another I/O error, a
            // file that is not a redb database at all, and `UpgradeRequired`, a healthy database in
            // an older format (EvoCrawl has only ever written the current one, so the file belongs to
            // another program): the file is not known to be ours and damaged
            _ => OpenFailure::Other,
        }
    }

    /// Is `error` (from [`RedbStore::open`]) the refusal of a database that another run holds?
    pub fn is_in_use(error: &anyhow::Error) -> bool {
        Self::classify_open_error(error) == OpenFailure::InUse
    }
}

/// Why [`RedbStore::replace_damaged`] did not give a store.
#[derive(Debug)]
enum ReplaceError {
    /// Another run holds the file.
    InUse,
    /// Under the lock the file no longer starts with the `redb` magic: not ours, left as it is.
    NotOurs,
    /// The file could not be opened or cut.
    Other(std::io::Error),
    /// `redb` did not open the cut file.
    Open(anyhow::Error),
}

/// What a failed [`RedbStore::open`] means for the file (see [`RedbStore::classify_open_error`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenFailure {
    /// Another run holds the file: leave it, run without storing.
    InUse,
    /// A damaged database of ours: may be replaced, when [`safe_to_recreate`] agrees.
    Damaged,
    /// Not known to be damaged: leave it, run without storing.
    Other,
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
/// policy (what is crawlable) + evo config, the `--deployment-id`, and the seed-pinned `revision_id` (REVISION-03). Two
/// runs with the same identity AND the same target revision share a hash, so a resume against a
/// *different target/scope/policy* OR a **drifted target revision** fails open (PERSIST-04 /
/// REVISION-03): the drifted `revision_id` changes the hash ⇒ the existing mismatch path invalidates
/// the checkpoint and re-investigates from the seed with a warning, never a silent mis-resume.
/// **Run BUDGETS are deliberately excluded** (`max_pages`, `max_depth`, `crawl_timeout`,
/// `concurrency`, `rate`): a resume legitimately raises the page budget to finish remaining work, so
/// those must not invalidate the checkpoint. Uses `DefaultHasher` (fixed SipHash keys ⇒ stable
/// across processes).
pub fn config_hash(seed: &str, opts: &CrawlOptions, revision_id: &str) -> u64 {
    identity_hash_with(seed, opts, Some(revision_id))
}

/// The key of [`config_hash`] without the revision of the start page: what a run that cannot see
/// the start page (an unknown revision) shares with the run that stored the checkpoint.
pub fn identity_hash(seed: &str, opts: &CrawlOptions) -> u64 {
    identity_hash_with(seed, opts, None)
}

fn identity_hash_with(seed: &str, opts: &CrawlOptions, revision_id: Option<&str>) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    SCHEMA_VERSION.hash(&mut h);
    seed.hash(&mut h);
    // The deployment ID that the operator passes is known when the start page is not, and it decides
    // the revision (`revision.rs`): a new ID is another identity (resume-v1-2).
    opts.deployment_id.hash(&mut h);
    // REVISION-03: a drifted target revision changes the identity hash → fail-open re-investigation.
    if let Some(revision_id) = revision_id {
        revision_id.hash(&mut h);
    }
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
    /// Remaining ordered work (parsed `QueueItem`s; unparseable persisted URLs are dropped). The
    /// pages that were in flight when the checkpoint was written come first.
    pub queue: Vec<QueueItem>,
    /// Entries that an earlier run refused only for their depth or redirect hops (resume-v1-3).
    pub deferred: Vec<QueueItem>,
    /// Addresses of queued pages that ended earlier runs more than [`MAX_RESTORES`] times: they are
    /// not requested again (resume-v1-4).
    pub abandoned: Vec<String>,
    /// The run that stored the checkpoint could not see the start page and this one can: the start
    /// page goes back into the queue (resume-v1-1).
    pub requeue_seed: bool,
    /// Some entry's count of restores was raised: the crawl must store a checkpoint before it
    /// requests any page, so the count is on disk if the page ends the process (resume-v1-4).
    pub needs_save: bool,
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
    /// The state of the secret scan of the earlier runs. A checkpoint that records none reads as a
    /// partial scan.
    #[cfg(feature = "secretscan")]
    pub secret: SecretCarry,
}

/// Drives checkpoint/resume across the crawl loop. Holds the (optional) store — `None` means
/// persistence is disabled for the run (a fail-open outcome: the crawl still runs, in-memory).
pub struct CheckpointDriver {
    store: Option<RedbStore>,
    config_hash: u64,
    identity_hash: u64,
    /// Whether `config_hash` holds a revision that was observed (stored with each checkpoint).
    revision_known: bool,
    since_last: usize,
    latest_evo: Option<EvoSnapshot>,
    /// The validated checkpoint to resume from (taken once by the crawl before the loop).
    to_resume: Option<Checkpoint>,
    /// The start page goes back into the queue (see [`ResumeState::requeue_seed`]).
    requeue_seed: bool,
    /// The entries that this run's limits refuse only for depth or redirect hops, stored with each
    /// checkpoint (set once by the crawl after the restore).
    deferred: Vec<QueueItem>,
    /// The restore count of each address that was restored before and has not finished (stored as
    /// `tries` of its entry).
    attempts: HashMap<String, u32>,
    /// The state of the secret scan of this crawl, earlier runs included; stored with each
    /// checkpoint.
    #[cfg(feature = "secretscan")]
    secret: SecretCarry,
}

impl CheckpointDriver {
    /// Build the driver for a crawl whose start page revision is known (see [`Self::for_crawl`]).
    pub fn new(opts: &PersistOptions, config_hash: u64) -> Self {
        Self::for_crawl(opts, config_hash, config_hash, true)
    }

    /// Build the driver from resolved options + the crawl's keys. `revision_known` is false when
    /// the start page could not be observed; `config_hash` then holds an empty revision and
    /// `identity_hash` is what that run can compare. Opens the store and, when resuming, loads +
    /// validates the checkpoint. All failures fail open (warn + fresh crawl, or no storing).
    ///
    /// * `--resume` and a known revision: an equal key resumes; a checkpoint stored without a known
    ///   revision and of equal identity resumes too (and the start page is read again, because the
    ///   run that stored it could not read its links) and is stored with the new key; two known
    ///   revisions that differ start afresh and replace the checkpoint.
    /// * `--resume` and an unknown revision: an equal identity resumes and keeps the stored key
    ///   (changes of the start page cannot be seen, so the run says so, also when the keys are
    ///   equal); another identity keeps the file and runs without storing, because an unknown
    ///   revision is not a changed one. The identity holds the deployment ID, so a new ID is another
    ///   identity.
    /// * A checkpoint of another schema version starts afresh and is replaced, unless the revision is
    ///   unknown: that run keeps every file it cannot compare.
    /// * `--persist` starts a new checkpoint whatever the revision: it replaces an old one.
    /// * A file that another run holds open, or that cannot be opened for another reason than
    ///   damage, is never replaced; one that is damaged and ours is replaced (see
    ///   [`Self::after_open_error`]).
    pub fn for_crawl(
        opts: &PersistOptions,
        config_hash: u64,
        identity_hash: u64,
        revision_known: bool,
    ) -> Self {
        let mut to_resume = None;
        let mut config_hash = config_hash;
        let mut requeue_seed = false;
        // what the checkpoint written by this run says about its key: a known revision stays known
        let mut stored_known = revision_known;
        let store = if opts.resume {
            match RedbStore::open(&opts.path) {
                Ok(s) => match s.load() {
                    None => {
                        tracing::warn!(
                            "no valid checkpoint to resume (missing/corrupt blob); starting a fresh crawl"
                        );
                        Some(s)
                    }
                    Some(ck) if ck.schema_version != SCHEMA_VERSION => {
                        tracing::warn!(
                            found = ck.schema_version,
                            expected = SCHEMA_VERSION,
                            "checkpoint schema_version incompatible (stale/pre-Upload); starting a fresh crawl"
                        );
                        if revision_known {
                            Some(s)
                        } else {
                            tracing::warn!(
                                "the revision of the start page is unknown: the stored checkpoint is kept \
                                 and this crawl runs without storing (use --persist to replace it)"
                            );
                            None
                        }
                    }
                    Some(ck) if ck.config_hash == config_hash => {
                        if revision_known {
                            tracing::info!(path = %opts.path.display(), "resuming crawl from checkpoint");
                            // equal keys, but the run that stored it could not read the start page
                            requeue_seed = !ck.revision_known;
                        } else {
                            Self::warn_unseen(&opts.path);
                        }
                        stored_known = revision_known || ck.revision_known;
                        to_resume = Some(ck);
                        Some(s)
                    }
                    Some(ck) if revision_known && !ck.revision_known && ck.identity_hash == identity_hash => {
                        // The run that stored it could not see the start page; this one can, and
                        // nothing is known to have changed: resume, read the start page again (its
                        // links were never read), and store with the observed key.
                        tracing::info!(
                            path = %opts.path.display(),
                            "resuming a checkpoint that was stored without seeing the start page"
                        );
                        requeue_seed = true;
                        to_resume = Some(ck);
                        Some(s)
                    }
                    Some(ck) if !revision_known && ck.identity_hash == identity_hash => {
                        Self::warn_unseen(&opts.path);
                        config_hash = ck.config_hash;
                        stored_known = ck.revision_known;
                        to_resume = Some(ck);
                        Some(s)
                    }
                    Some(_) if !revision_known => {
                        tracing::warn!(
                            "the revision of the start page is unknown and the stored checkpoint has \
                             another key; the stored checkpoint is kept and this crawl runs without \
                             storing (use --persist to replace it)"
                        );
                        None
                    }
                    Some(_) => {
                        tracing::warn!(
                            "checkpoint config_hash mismatch (different target/config); starting a fresh crawl"
                        );
                        Some(s)
                    }
                },
                Err(e) => Self::after_open_error(&e, &opts.path, "resume"),
            }
        } else {
            // Persist-only: start a fresh checkpoint stream; an unopenable file is handled as for
            // `--resume` (replaced only when it is damaged and ours).
            match RedbStore::open(&opts.path) {
                Ok(s) => Some(s),
                Err(e) => Self::after_open_error(&e, &opts.path, "persist"),
            }
        };
        Self {
            store,
            config_hash,
            identity_hash,
            revision_known: stored_known,
            since_last: 0,
            latest_evo: None,
            to_resume,
            requeue_seed,
            deferred: Vec::new(),
            attempts: HashMap::new(),
            #[cfg(feature = "secretscan")]
            secret: Default::default(),
        }
    }

    /// The warning of a run that resumes without being able to see the start page.
    fn warn_unseen(path: &Path) {
        tracing::warn!(
            path = %path.display(),
            "the revision of the start page is unknown; resuming the stored checkpoint \
             and keeping its key. Changes of the start page cannot be seen; use \
             --persist to start a new checkpoint"
        );
    }

    /// What to do after `RedbStore::open` failed with `e`, for both modes (`mode` only names it in
    /// the warning). Only a database that is damaged and ours (`OpenFailure::Damaged`, and
    /// [`safe_to_recreate`] agrees) is replaced, without deleting its file
    /// ([`RedbStore::replace_damaged`]); a database in use, and a file that cannot be opened for
    /// another reason (no permission, a full disk, a foreign file, a healthy database in an older
    /// format), stays as it is, and the crawl runs without storing.
    fn after_open_error(e: &anyhow::Error, path: &Path, mode: &str) -> Option<RedbStore> {
        match RedbStore::classify_open_error(e) {
            OpenFailure::InUse => {
                Self::warn_in_use(path);
                None
            }
            OpenFailure::Damaged if safe_to_recreate(path) && path.exists() => {
                tracing::warn!(
                    error = %e,
                    path = %path.display(),
                    mode,
                    "checkpoint database damaged; replacing it with a new checkpoint file and starting a fresh crawl"
                );
                match RedbStore::replace_damaged(path) {
                    Ok(s) => Some(s),
                    Err(ReplaceError::InUse) => {
                        Self::warn_in_use(path);
                        None
                    }
                    Err(ReplaceError::NotOurs) => {
                        tracing::warn!(
                            path = %path.display(),
                            "the file is not a redb database of ours; leaving it as it is and crawling without storing"
                        );
                        None
                    }
                    Err(ReplaceError::Other(err)) => {
                        tracing::warn!(
                            error = %err,
                            path = %path.display(),
                            "the damaged checkpoint could not be replaced; leaving it and crawling without storing"
                        );
                        None
                    }
                    Err(ReplaceError::Open(err)) => {
                        tracing::warn!(
                            error = %err,
                            path = %path.display(),
                            "redb could not open the checkpoint file that was cut; crawling without storing"
                        );
                        None
                    }
                }
            }
            // A damaged file without `redb` magic is another run's, not a foreign file, when that run
            // holds its lock: it locks before it cuts the file, and keeps the lock until `redb` has it.
            // The lock is therefore checked after the content has been read (a check before could
            // pass just before the other run locks and cuts).
            OpenFailure::Damaged if held_by_another_run(path) => {
                Self::warn_in_use(path);
                None
            }
            _ => {
                tracing::warn!(
                    error = %e,
                    path = %path.display(),
                    mode,
                    "checkpoint file could not be opened and is not known to be damaged; leaving it as it is and crawling without storing"
                );
                None
            }
        }
    }

    fn warn_in_use(path: &Path) {
        tracing::warn!(
            path = %path.display(),
            "the checkpoint file is in use by another run; this crawl runs without storing and leaves the file"
        );
    }

    /// Take the validated resume checkpoint (re-hydrated into live crawl types), if any. Called once
    /// before the crawl loop. An entry that was in flight, or was restored before and is still not
    /// finished, gets its count of restores raised; one above [`MAX_RESTORES`] is left out and named.
    pub fn take_resume(&mut self) -> Option<ResumeState> {
        let ck = self.to_resume.take()?;
        let mut queue = Vec::with_capacity(ck.frontier.queue.len());
        let mut abandoned = Vec::new();
        let mut needs_save = false;
        for w in ck.frontier.queue {
            let tries = if w.in_flight || w.tries > 0 { w.tries.saturating_add(1) } else { 0 };
            if tries > MAX_RESTORES {
                abandoned.push(w.url);
                continue;
            }
            if tries > 0 {
                needs_save = true;
                self.attempts.insert(w.url.clone(), tries);
            }
            queue.extend(w.into_item());
        }
        let deferred = ck.frontier.deferred.into_iter().filter_map(QueueItemWire::into_item).collect();
        // kept, so that a checkpoint written before the crawl records its own state still holds it
        #[cfg(feature = "secretscan")]
        {
            self.secret = ck.secret.unwrap_or_else(|| SecretCarry { partial: true, literal_incomplete: true, ..Default::default() });
        }
        Some(ResumeState {
            #[cfg(feature = "secretscan")]
            secret: self.secret.clone(),
            queue,
            deferred,
            needs_save: needs_save || !abandoned.is_empty(),
            abandoned,
            requeue_seed: self.requeue_seed,
            next_seq: ck.frontier.next_seq,
            scored: ck.frontier.scored,
            visited: ck.frontier.visited,
            evo_seen: ck.evo_seen,
            control_states: ck.control_states,
            evo: ck.evo,
        })
    }

    /// The entries that this run's limits refuse only for depth or redirect hops; stored with every
    /// checkpoint from now on.
    pub fn set_deferred(&mut self, deferred: Vec<QueueItem>) {
        self.deferred = deferred;
    }

    /// Take over the state of the secret scan as the report holds it now; the next checkpoint
    /// carries it.
    #[cfg(feature = "secretscan")]
    pub fn record_secret(&mut self, now: SecretCarry) {
        self.secret.found |= now.found;
        self.secret.partial |= now.partial;
        self.secret.literal_incomplete |= now.literal_incomplete;
        self.secret.first_party = now.first_party;
    }

    /// Record the most recent completed evo engine snapshot (generation boundary capture). The next
    /// checkpoint carries it (PERSIST-01/03).
    pub fn record_evo(&mut self, snap: EvoSnapshot) {
        self.latest_evo = Some(snap);
    }

    /// Called after each fetched page: checkpoint every [`CHECKPOINT_EVERY_PAGES`] pages.
    /// `in_flight` are the pages that workers are fetching now (their results are not merged yet).
    pub fn on_page(
        &mut self,
        frontier: &Frontier,
        in_flight: &[&QueueItem],
        evo_seen: &HashSet<String>,
        control_states: &HashMap<u64, ControlState>,
    ) {
        self.since_last += 1;
        if self.since_last >= CHECKPOINT_EVERY_PAGES {
            self.write(frontier, in_flight, evo_seen, control_states);
        }
    }

    /// Force a checkpoint now (graceful stop / completion — design fork, and right after a restore
    /// that raised a count of restores).
    pub fn checkpoint_now(
        &mut self,
        frontier: &Frontier,
        in_flight: &[&QueueItem],
        evo_seen: &HashSet<String>,
        control_states: &HashMap<u64, ControlState>,
    ) {
        self.write(frontier, in_flight, evo_seen, control_states);
    }

    fn write(
        &mut self,
        frontier: &Frontier,
        in_flight: &[&QueueItem],
        evo_seen: &HashSet<String>,
        control_states: &HashMap<u64, ControlState>,
    ) {
        self.since_last = 0;
        let Some(store) = self.store.as_mut() else {
            return;
        };
        let (queue, next_seq, scored, visited) = frontier.snapshot();
        let tries = |q: &QueueItem| self.attempts.get(q.url.as_str()).copied().unwrap_or(0);
        // The pages in flight left the queue when they were popped, and their keys are in the
        // visited set: they are written at the front of the queue, where a restore requests them
        // first (resume-v1-4).
        let queue: Vec<QueueItemWire> = in_flight
            .iter()
            .map(|q| QueueItemWire::from_item(q, true, tries(q)))
            .chain(queue.iter().map(|q| QueueItemWire::from_item(q, false, tries(q))))
            .collect();
        let deferred: Vec<QueueItemWire> =
            self.deferred.iter().map(|q| QueueItemWire::from_item(q, false, 0)).collect();
        let mut evo_seen: Vec<String> = evo_seen.iter().cloned().collect();
        evo_seen.sort_unstable();
        // Serialize the control-state index sorted by `state_id` for a stable, deterministic blob.
        let mut control_states: Vec<ControlState> = control_states.values().cloned().collect();
        control_states.sort_by_key(|c| c.state_id);
        let ckpt = Checkpoint {
            schema_version: SCHEMA_VERSION,
            config_hash: self.config_hash,
            identity_hash: self.identity_hash,
            revision_known: self.revision_known,
            frontier: FrontierSnapshot {
                queue,
                next_seq,
                scored,
                visited,
                deferred,
            },
            evo_seen,
            control_states,
            evo: self.latest_evo.clone(),
            #[cfg(feature = "secretscan")]
            secret: Some(self.secret.clone()),
        };
        if let Err(e) = store.save(&ckpt) {
            // A failed write leaves the prior committed checkpoint intact (crash-safe) — warn only.
            tracing::warn!(error = %e, "checkpoint write failed; prior checkpoint remains valid");
        }
    }
}

/// Is the file empty or does it begin with the `redb` magic prefix (from the start of the file)?
/// An unreadable one is not.
fn starts_with_redb_magic(f: &mut std::fs::File) -> bool {
    use std::io::{Read, Seek, SeekFrom};
    let mut buf = [0u8; 4];
    if f.seek(SeekFrom::Start(0)).is_err() {
        return false;
    }
    match f.read(&mut buf) {
        Ok(0) => true,                 // empty file — nothing to lose
        Ok(n) => &buf[..n] == b"redb", // redb magic prefix — our own (corrupt) db
        Err(_) => false,               // unreadable content — do not touch
    }
}

/// Does another run hold the lock of `path` (see [`RedbStore::replace_damaged`])? A file that cannot
/// be opened or locked here is not reported as held.
fn held_by_another_run(path: &std::path::Path) -> bool {
    std::fs::File::open(path).is_ok_and(|f| matches!(f.try_lock(), Err(std::fs::TryLockError::WouldBlock)))
}

/// Whether `path` may be replaced after `redb` found it damaged: true only when the file is empty or
/// already a redb database (its content begins with redb's `redb` magic prefix), or does not exist.
/// Guards against silently clobbering an operator's unrelated file mistakenly passed to `--persist`
/// (security-review Info-1); a short/foreign file is preserved and persistence fails open instead.
fn safe_to_recreate(path: &std::path::Path) -> bool {
    match std::fs::File::open(path) {
        Ok(mut f) => starts_with_redb_magic(&mut f),
        // Only a file that does not exist has nothing to lose. One that cannot be opened (no
        // permission, a directory, an I/O error) is somebody's file and stays.
        Err(e) => e.kind() == std::io::ErrorKind::NotFound,
    }
}

#[cfg(test)]
mod classify_tests {
    use super::{OpenFailure, RedbStore};
    use redb::{DatabaseError, StorageError};

    fn classify(e: DatabaseError) -> OpenFailure {
        RedbStore::classify_open_error(&anyhow::Error::from(e))
    }

    /// Only a positive list leads to the replacement of a file.
    #[test]
    fn only_corruption_and_an_old_format_may_be_replaced() {
        assert_eq!(classify(DatabaseError::Storage(StorageError::Corrupted("x".into()))), OpenFailure::Damaged);
        // a healthy database of another program in an older format: EvoCrawl never wrote one (resume-v1-6)
        assert_eq!(classify(DatabaseError::UpgradeRequired(2)), OpenFailure::Other);
        assert_eq!(classify(DatabaseError::DatabaseAlreadyOpen), OpenFailure::InUse);
        assert_eq!(classify(DatabaseError::LockProtocolMismatch), OpenFailure::InUse);
        for kind in [
            std::io::ErrorKind::PermissionDenied,
            std::io::ErrorKind::StorageFull,
            std::io::ErrorKind::InvalidData,
            std::io::ErrorKind::Other,
        ] {
            let io = StorageError::Io(std::io::Error::new(kind, "x"));
            assert_eq!(classify(DatabaseError::Storage(io)), OpenFailure::Other, "{kind:?}");
        }
        assert_eq!(classify(DatabaseError::RepairAborted), OpenFailure::Other);
        assert_eq!(classify(DatabaseError::TransactionInProgress), OpenFailure::Other);
        assert_eq!(classify(DatabaseError::Storage(StorageError::PreviousIo)), OpenFailure::Other);
        // an error that is not from redb at all
        assert_eq!(RedbStore::classify_open_error(&anyhow::anyhow!("something else")), OpenFailure::Other);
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

    /// A file that cannot be opened (no permission, a directory) is somebody's file: not safe to
    /// recreate (resume-v1-11).
    #[test]
    fn a_file_that_cannot_be_opened_is_not_safe_to_recreate() {
        use std::os::unix::fs::PermissionsExt;
        let locked = tmp("locked");
        std::fs::File::create(&locked).unwrap().write_all(b"redb and more").unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::File::open(&locked).is_ok() {
            eprintln!("skipped: this user can read a mode 000 file (root?)");
        } else {
            assert!(!safe_to_recreate(&locked));
        }
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::remove_file(&locked).ok();
        // a directory can be opened, but reading it fails
        let dir = tmp("dir");
        std::fs::create_dir(&dir).unwrap();
        assert!(!safe_to_recreate(&dir));
        std::fs::remove_dir(&dir).ok();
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

#[cfg(test)]
mod busy_message_tests {
    use super::CheckpointDriver;
    use redb::{DatabaseError, StorageError};
    use std::io::Write;
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    struct Buf(Arc<Mutex<Vec<u8>>>);
    impl Write for Buf {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Buf {
        type Writer = Buf;
        fn make_writer(&'a self) -> Buf {
            self.clone()
        }
    }

    /// While another run holds the file between cutting it and writing the `redb` header (length 0,
    /// or no `redb` magic yet), a run that found the file damaged just before says that the file is
    /// in use, not that it is "not known to be damaged".
    #[test]
    fn a_file_held_by_a_run_that_is_recreating_it_is_reported_as_in_use() {
        // a global sink first: a callsite reached by a thread without a subscriber is not cached as disabled
        let _ = tracing::subscriber::set_global_default(
            tracing_subscriber::fmt().with_writer(std::io::sink).with_max_level(tracing::Level::WARN).finish(),
        );
        for content in [&b""[..], &[0u8; 64][..]] {
            let path = std::env::temp_dir().join(format!("evocrawl_busy_{}_{}.redb", std::process::id(), content.len()));
            std::fs::write(&path, content).unwrap();
            let holder = std::fs::OpenOptions::new().read(true).write(true).open(&path).unwrap();
            holder.try_lock().unwrap();
            let log = Buf::default();
            let sub = tracing_subscriber::fmt().with_writer(log.clone()).with_ansi(false).with_max_level(tracing::Level::WARN).finish();
            let store = {
                let _guard = tracing::subscriber::set_default(sub);
                let damaged = anyhow::Error::from(DatabaseError::Storage(StorageError::Corrupted("x".into())));
                CheckpointDriver::after_open_error(&damaged, &path, "persist")
            };
            let warnings = String::from_utf8_lossy(&log.0.lock().unwrap()).into_owned();
            assert!(store.is_none());
            assert!(warnings.contains("in use by another run"), "{} bytes: {warnings}", content.len());
            assert!(!warnings.contains("not known to be damaged"), "{warnings}");
            drop(holder);
            std::fs::remove_file(&path).ok();
        }
    }
}
