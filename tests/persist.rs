//! Phase 23 — resumable, durable frontier (PERSIST-01..05). Entirely `persist`-feature-gated: under
//! the default `cargo test` this file compiles to nothing, so the default suite is unaffected.
//!
//! Coverage map (each success criterion → its proving test):
//! - SC2 (PERSIST-02): `kill_mid_run_resume_completes_remaining_work` — already-crawled surface is
//!   not re-fetched; the frontier resumes remaining ordered work.
//! - SC3 (PERSIST-03): `evo_resume_byte_identical_decision_log` — checkpoint-mid-run vs
//!   run-to-completion byte-identical decision log on canned (Echo) responses, via ChaCha
//!   `(stream, word_pos)` restore round-tripped through the redb store.
//! - SC4 (PERSIST-04): `corrupt_db_fails_open`, `config_hash_mismatch_fails_open`,
//!   `stale_schema_pre_upload_fails_open`, `checkpoint_overwrite_is_atomic_last_wins`.
#![cfg(feature = "persist")]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use dashmap::DashMap;

use evocrawl::crawl::{CrawlOptions, StopReason, crawl_resumable};
use evocrawl::destructive::default_blocklist;
use evocrawl::evo::{
    Action, EchoExecutor, ElementRef, Engine, EngineConfig, Gene, NoReveal, RunLog, Scored,
    Sequence, WeightedFitness,
};
use evocrawl::persist::{
    Checkpoint, CheckpointDriver, EvoSnapshot, FrontierSnapshot, FrontierStore, PersistOptions,
    QueueItemWire, RedbStore, SCHEMA_VERSION, config_hash,
};

use common::{FixtureRequest, FixtureServer};
use evocrawl::state::ControlState;

// ── helpers ──────────────────────────────────────────────────────────────────────

/// A unique temp redb path (removed if it already exists so each test starts clean).
fn tmp_path(tag: &str) -> std::path::PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let n = N.fetch_add(1, Ordering::SeqCst);
    let pid = std::process::id();
    let p = std::env::temp_dir().join(format!("evocrawl_p23_{tag}_{pid}_{n}.redb"));
    let _ = std::fs::remove_file(&p);
    p
}

/// Test-baseline crawl options (politeness off; matches tests/crawl.rs::base_opts).
fn base_opts() -> CrawlOptions {
    CrawlOptions {
        concurrency: 1,
        max_depth: 10,
        max_pages: 1000,
        crawl_timeout: None,
        request_timeout: Duration::from_secs(5),
        max_redirects: 10,
        scope_hosts: Vec::new(),
        includes: Vec::new(),
        excludes: Vec::new(),
        rate_per_sec: 0,
        respect_robots: false,
        destructive_filter: true,
        destructive_blocklist: default_blocklist(),
        user_agent: "evocrawl-test/0.1".to_string(),
        auth: evocrawl::auth::Auth::None,
        cookies_txt: None,
        cookies_json: None,
        headers_file: None,
        relogin_max_attempts: 3,
        relogin_backoff: Duration::from_millis(1),
        relogin_markers: Vec::new(),
        ladder: evocrawl::ladder::LadderConfig::default(),
        evo: None,
        deployment_id: None,
    }
}

/// A small linked fixture site: `/` links to four leaves, each fetched at most once. Returns the
/// server plus a shared per-path hit counter (survives across crawl calls against the same server).
async fn linked_site() -> (FixtureServer, Arc<DashMap<String, usize>>) {
    let server = FixtureServer::new().await;
    let counts: Arc<DashMap<String, usize>> = Arc::new(DashMap::new());
    let register = |path: &str, body: String| {
        let counts = counts.clone();
        let path_owned = path.to_string();
        server.register(
            path,
            Arc::new(move |_req: &FixtureRequest| {
                *counts.entry(path_owned.clone()).or_insert(0) += 1;
                (200, "text/html".to_string(), body.clone())
            }),
        );
    };
    register(
        "/",
        "<a href='/a'>a</a><a href='/b'>b</a><a href='/c'>c</a><a href='/d'>d</a>".to_string(),
    );
    for leaf in ["/a", "/b", "/c", "/d"] {
        register(leaf, format!("<p>leaf {leaf}</p>"));
    }
    (server, counts)
}

/// A deterministic gene pool for the engine-level determinism test.
fn sample_pool() -> Vec<Gene> {
    vec![
        Gene::new(ElementRef::new("user"), Action::TypeText, Some("u".into())),
        Gene::new(ElementRef::new("email"), Action::TypeText, Some("e".into())),
        Gene::new(ElementRef::new("opt"), Action::Select, Some("a".into())),
        Gene::new(ElementRef::new("go"), Action::Submit, None),
    ]
}

// ── SC2 (PERSIST-02): kill-mid-run → resume → completes-remaining-work ─────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn kill_mid_run_resume_completes_remaining_work() {
    let (server, counts) = linked_site().await;
    let base = server.base_url();
    let path = tmp_path("resume");

    // Run 1: cap at 2 pages → stops (MaxPages), writing a checkpoint (frontier + visited).
    let report1 = crawl_resumable(
        &base,
        CrawlOptions {
            max_pages: 2,
            concurrency: 1,
            ..base_opts()
        },
        PersistOptions {
            path: path.clone(),
            resume: false,
        },
    )
    .await
    .unwrap();
    assert_eq!(report1.stopped_reason, StopReason::MaxPages);
    // Run 1's loop fetched exactly 2 pages (the seed `/` + one leaf `/a`) under the page budget; the
    // seed is ALSO observed once by the revision pin-probe (P28), so leaf `/a` is the clean budget
    // signal and `/b` was never reached.
    assert_eq!(
        counts.get("/a").map(|v| *v).unwrap_or(0),
        1,
        "run 1 reached the first leaf"
    );
    assert_eq!(
        counts.get("/b").map(|v| *v).unwrap_or(0),
        0,
        "run 1 stopped at the page budget"
    );

    // Run 2: resume — already-crawled surface must NOT be re-fetched; remaining work completes.
    let report2 = crawl_resumable(
        &base,
        CrawlOptions {
            max_pages: 1000,
            concurrency: 1,
            ..base_opts()
        },
        PersistOptions {
            path: path.clone(),
            resume: true,
        },
    )
    .await
    .unwrap();
    assert_eq!(report2.stopped_reason, StopReason::Completed);

    // PERSIST-02 invariant: no already-crawled LEAF is re-fetched on resume — each leaf is fetched
    // EXACTLY once across BOTH runs (the restored `visited` survived). The seed `/` is re-observed by
    // the P28 revision pin-probe on each run (drift detection re-reads the seed), so it is fetched
    // more than once by design — the leaf counts are the load-bearing no-re-fetch signal.
    for p in ["/a", "/b", "/c", "/d"] {
        assert_eq!(
            counts.get(p).map(|v| *v).unwrap_or(0),
            1,
            "{p} must be fetched exactly once across both runs (no leaf re-fetch on resume)"
        );
    }
    assert!(
        counts.get("/").map(|v| *v).unwrap_or(0) >= 2,
        "the seed is re-observed by the revision pin-probe on each run (drift detection)"
    );

    let _ = std::fs::remove_file(&path);
}

// ── SC3 (PERSIST-03): byte-identical decision log after RNG-position resume ─────────

#[tokio::test]
async fn evo_resume_byte_identical_decision_log() {
    let cfg = EngineConfig {
        seed: 0xC0FFEE,
        generations: 8,
        ..Default::default()
    };
    let pool = sample_pool();
    let fitness = WeightedFitness::new(cfg.weights);

    // (A) Run the whole GA to completion.
    let mut a = Engine::new(cfg);
    let mut exec_a = EchoExecutor::new();
    let log_a = a.run(&pool, &mut exec_a, &fitness, &NoReveal).await;

    // (B) Run only the first K generations, then capture the RNG position + working population.
    const K: usize = 3;
    let mut b = Engine::new(cfg);
    let mut exec_b = EchoExecutor::new();
    let mut log_b = RunLog {
        seed: cfg.seed,
        ..Default::default()
    };
    let seqs = b.seed_population(&pool);
    let mid = b
        .evolve_generations(
            &pool,
            &mut exec_b,
            &fitness,
            &NoReveal,
            0,
            K,
            seqs,
            &mut log_b,
        )
        .await;
    let snap = EvoSnapshot {
        config: b.config(),
        generation: K,
        // The working set entering generation K (re-evaluated on resume), stored as a Population.
        population: mid.iter().map(|s| Scored::new(s.clone(), 0.0)).collect(),
        rng_stream: b.get_stream(),
        rng_word_pos: b.get_word_pos(),
    };

    // Round-trip the snapshot through the redb store (this is exactly what a checkpoint persists).
    let path = tmp_path("rng");
    let mut store = RedbStore::open(&path).unwrap();
    store
        .save(&Checkpoint {
            schema_version: SCHEMA_VERSION,
            config_hash: 0,
            identity_hash: 0,
            revision_known: true,
            frontier: FrontierSnapshot {
                queue: Vec::new(),
                next_seq: 0,
                scored: true,
                visited: Vec::new(),
                deferred: Vec::new(),
            },
            evo_seen: Vec::new(),
            control_states: Vec::new(),
            evo: Some(snap),
        })
        .unwrap();
    let loaded = store.load().expect("checkpoint round-trips").evo.unwrap();

    // (C) Fresh engine (same seed) + restore the ChaCha (stream, word_pos) + working population;
    //     continue the remaining generations.
    let mut c = Engine::new(cfg);
    c.set_stream(loaded.rng_stream);
    c.set_word_pos(loaded.rng_word_pos);
    let mut exec_c = EchoExecutor::new();
    let restored: Vec<Sequence> = loaded.population.iter().map(|s| s.item.clone()).collect();
    let tail = c
        .evolve_generations(
            &pool,
            &mut exec_c,
            &fitness,
            &NoReveal,
            K,
            cfg.generations - K,
            restored,
            &mut log_b,
        )
        .await;
    log_b.final_population = c.finalize(&tail, &mut exec_c, &fitness).await;

    // The resumed decision log is byte-identical to the run-to-completion log (PERSIST-03).
    assert_eq!(log_a, log_b, "resumed run diverged structurally");
    assert_eq!(
        serde_json::to_string(&log_a).unwrap(),
        serde_json::to_string(&log_b).unwrap(),
        "resumed decision log is not byte-identical"
    );
    let _ = std::fs::remove_file(&path);
}

// ── SC4 (PERSIST-04): fail-open on corrupt / config-mismatch / stale-schema ─────────

#[test]
fn corrupt_db_fails_open() {
    let path = tmp_path("corrupt");
    // Write bytes that are not a valid redb database.
    std::fs::write(
        &path,
        b"this is not a redb database \x00\x01\x02 corrupt garbage",
    )
    .unwrap();

    // Resuming a corrupt db must fail open (no resume state, NO panic).
    let mut driver = CheckpointDriver::new(
        &PersistOptions {
            path: path.clone(),
            resume: true,
        },
        12345,
    );
    assert!(
        driver.take_resume().is_none(),
        "a corrupt db must fail open (no resume), not crash"
    );
    let _ = std::fs::remove_file(&path);
}

#[test]
fn config_hash_mismatch_fails_open() {
    let path = tmp_path("cfgmismatch");
    let opts = base_opts();
    let hash_a = config_hash("http://a.example/", &opts, "r0");
    let hash_b = config_hash("http://b.example/", &opts, "r0");
    assert_ne!(hash_a, hash_b, "different seeds must hash differently");

    // Persist a valid checkpoint stamped with config A's hash.
    let mut store = RedbStore::open(&path).unwrap();
    store
        .save(&Checkpoint {
            schema_version: SCHEMA_VERSION,
            config_hash: hash_a,
            identity_hash: 0,
            revision_known: true,
            frontier: FrontierSnapshot {
                queue: vec![QueueItemWire {
                    url: "http://a.example/x".into(),
                    depth: 1,
                    redirect_hops: 0,
                    score: 0.0,
                    seq: 0,
                    in_flight: false,
                    tries: 0,
                }],
                next_seq: 1,
                scored: false,
                visited: vec!["http://a.example/".into()],
                deferred: Vec::new(),
            },
            evo_seen: Vec::new(),
            control_states: Vec::new(),
            evo: None,
        })
        .unwrap();
    drop(store);

    // Resuming with config B's hash must fail open (never resume a different run's checkpoint).
    let mut driver = CheckpointDriver::new(
        &PersistOptions {
            path: path.clone(),
            resume: true,
        },
        hash_b,
    );
    assert!(
        driver.take_resume().is_none(),
        "a config_hash mismatch must fail open, never mis-resume"
    );
    drop(driver); // release the exclusive redb lock before opening a second handle

    // Sanity: the SAME hash DOES resume (proves the guard isn't rejecting everything).
    let mut driver_ok = CheckpointDriver::new(
        &PersistOptions {
            path: path.clone(),
            resume: true,
        },
        hash_a,
    );
    let resumed = driver_ok.take_resume().expect("matching hash resumes");
    assert_eq!(resumed.queue.len(), 1);
    assert_eq!(resumed.visited, vec!["http://a.example/".to_string()]);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn stale_schema_pre_upload_fails_open() {
    // A pre-`Action::Upload` checkpoint carries an OLDER schema_version. It must fail open cleanly,
    // never mis-resuming its stale gene enum (RT:MAJOR-5).
    let path = tmp_path("staleschema");
    let hash = config_hash("http://x.example/", &base_opts(), "r0");
    let mut store = RedbStore::open(&path).unwrap();
    store
        .save(&Checkpoint {
            schema_version: SCHEMA_VERSION - 1, // simulate an older (pre-Upload) schema
            config_hash: hash,
            identity_hash: 0,
            revision_known: true,
            frontier: FrontierSnapshot {
                queue: Vec::new(),
                next_seq: 0,
                scored: false,
                visited: vec!["http://x.example/".into()],
                deferred: Vec::new(),
            },
            evo_seen: Vec::new(),
            control_states: Vec::new(),
            evo: None,
        })
        .unwrap();
    drop(store);

    let mut driver = CheckpointDriver::new(
        &PersistOptions {
            path: path.clone(),
            resume: true,
        },
        hash,
    );
    assert!(
        driver.take_resume().is_none(),
        "an incompatible schema_version must fail open, never mis-resume"
    );
    let _ = std::fs::remove_file(&path);
}

#[test]
fn checkpoint_overwrite_is_atomic_last_wins() {
    // Each checkpoint is a single Immediate commit of one blob: a later commit replaces the earlier
    // one atomically (redb god-byte swap), and load always returns the last fully-committed state.
    let path = tmp_path("atomic");
    let hash = config_hash("http://x.example/", &base_opts(), "r0");
    let mk = |visited: Vec<String>| Checkpoint {
        schema_version: SCHEMA_VERSION,
        config_hash: hash,
        identity_hash: 0,
        revision_known: true,
        frontier: FrontierSnapshot {
            queue: Vec::new(),
            next_seq: 0,
            scored: false,
            visited,
            deferred: Vec::new(),
        },
        evo_seen: Vec::new(),
        control_states: Vec::new(),
        evo: None,
    };
    let mut store = RedbStore::open(&path).unwrap();
    store.save(&mk(vec!["http://x.example/a".into()])).unwrap();
    store
        .save(&mk(vec![
            "http://x.example/a".into(),
            "http://x.example/b".into(),
        ]))
        .unwrap();
    drop(store); // release the exclusive redb lock before re-opening
    // Re-open (fresh handle) and confirm the last-committed checkpoint is intact + current.
    let store2 = RedbStore::open(&path).unwrap();
    let loaded = store2.load().expect("committed checkpoint survives");
    assert_eq!(loaded.frontier.visited.len(), 2, "last commit wins");
    let _ = std::fs::remove_file(&path);
}

// ── STATE-04: the control-state index round-trips through the checkpoint ────────────
#[test]
fn control_state_index_survives_checkpoint_roundtrip() {
    let path = tmp_path("cstate");
    let hash = config_hash("http://x.example/", &base_opts(), "r0");
    // Two distinct control states (distinct structure ⇒ distinct state_id), one re-confirmed so its
    // confidence is non-default — round-tripping it byte-exact proves the f64 survives too.
    let cs1 = ControlState::new("rev-abc", "http://x.example/", "sigA|", 0);
    let mut cs2 = ControlState::new("rev-abc", "http://x.example/item/{id}", "sigB|name", 3);
    cs2.confirm();
    assert_ne!(cs1.state_id, cs2.state_id);
    let mut states = vec![cs1, cs2];
    states.sort_by_key(|c| c.state_id);

    let mut store = RedbStore::open(&path).unwrap();
    store
        .save(&Checkpoint {
            schema_version: SCHEMA_VERSION,
            config_hash: hash,
            identity_hash: 0,
            revision_known: true,
            frontier: FrontierSnapshot {
                queue: Vec::new(),
                next_seq: 0,
                scored: false,
                visited: Vec::new(),
                deferred: Vec::new(),
            },
            evo_seen: Vec::new(),
            control_states: states.clone(),
            evo: None,
        })
        .unwrap();
    drop(store);

    // Resume through the REAL driver path → the index is restored verbatim (STATE-04).
    let mut driver = CheckpointDriver::new(
        &PersistOptions {
            path: path.clone(),
            resume: true,
        },
        hash,
    );
    let resumed = driver
        .take_resume()
        .expect("matching hash + schema resumes");
    let mut restored = resumed.control_states;
    restored.sort_by_key(|c| c.state_id);
    assert_eq!(
        restored, states,
        "control-state index must survive save/restore verbatim (incl. confidence + workflow_phase)"
    );
    assert!(
        restored.iter().all(|c| c.workflow_phase.is_none()),
        "every persisted v5 ControlState has workflow_phase == None"
    );
    drop(driver);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn schema_v1_checkpoint_fails_open() {
    // A v1 (SCHEMA_VERSION == 1) checkpoint predates the STATE-04 control-state index. On resume it
    // MUST fail open (fresh crawl + warning), never mis-resuming an older shape. (SCHEMA_VERSION is
    // now 3, bodies-v2-1 added the key without the revision; a bump auto-invalidates every older
    // checkpoint.)
    let path = tmp_path("schemav1");
    let hash = config_hash("http://x.example/", &base_opts(), "r0");
    // Changed from `assert_eq!(SCHEMA_VERSION, 2, ...)`: the schema is 3 since bodies-v2-1 (the key
    // without the revision), and the test is about a checkpoint older than that.
    assert_eq!(SCHEMA_VERSION, 3, "bodies-v2-1 bumped the schema to 3");
    let mut store = RedbStore::open(&path).unwrap();
    store
        .save(&Checkpoint {
            schema_version: 1, // an explicit pre-STATE-04 checkpoint
            config_hash: hash,
            identity_hash: 0,
            revision_known: true,
            frontier: FrontierSnapshot {
                queue: Vec::new(),
                next_seq: 0,
                scored: false,
                visited: vec!["http://x.example/".into()],
                deferred: Vec::new(),
            },
            evo_seen: Vec::new(),
            control_states: Vec::new(),
            evo: None,
        })
        .unwrap();
    drop(store);

    let mut driver = CheckpointDriver::new(
        &PersistOptions {
            path: path.clone(),
            resume: true,
        },
        hash,
    );
    assert!(
        driver.take_resume().is_none(),
        "a SCHEMA_VERSION-1 checkpoint must fail open, never mis-resume"
    );
    let _ = std::fs::remove_file(&path);
}

// ── bodies-v2-1, -2, -4: the key without the revision, `--persist` and a file in use ─────────────

use evocrawl::persist::identity_hash;

/// A checkpoint of one queued page, stamped with the two keys.
fn stamped(path: &std::path::Path, config: u64, identity: u64, known: bool) {
    let mut store = RedbStore::open(path).unwrap();
    store
        .save(&Checkpoint {
            schema_version: SCHEMA_VERSION,
            config_hash: config,
            identity_hash: identity,
            revision_known: known,
            frontier: FrontierSnapshot {
                queue: vec![QueueItemWire {
                    url: "http://a.example/x".into(),
                    depth: 1,
                    redirect_hops: 0,
                    score: 0.0,
                    seq: 0,
                    in_flight: false,
                    tries: 0,
                }],
                next_seq: 1,
                scored: false,
                visited: vec!["http://a.example/".into()],
                deferred: Vec::new(),
            },
            evo_seen: Vec::new(),
            control_states: Vec::new(),
            evo: None,
        })
        .unwrap();
}

fn stored_config(path: &std::path::Path) -> Option<u64> {
    RedbStore::open(path).ok()?.load().map(|c| c.config_hash)
}

#[test]
fn the_identity_hash_ignores_the_revision_and_nothing_else() {
    let opts = base_opts();
    assert_ne!(config_hash("http://a.example/", &opts, "r0"), config_hash("http://a.example/", &opts, "r1"));
    assert_eq!(identity_hash("http://a.example/", &opts), identity_hash("http://a.example/", &opts));
    assert_ne!(identity_hash("http://a.example/", &opts), identity_hash("http://b.example/", &opts));
    let mut other = base_opts();
    other.excludes.push("/skip".into());
    assert_ne!(identity_hash("http://a.example/", &opts), identity_hash("http://a.example/", &other));
}

/// An unknown revision with an equal identity resumes, and the next checkpoint keeps the stored key.
#[test]
fn an_unknown_revision_with_the_same_identity_resumes_and_keeps_the_stored_key() {
    let path = tmp_path("unknown_same");
    stamped(&path, 111, 7, true);
    let mut driver = CheckpointDriver::for_crawl(&PersistOptions { path: path.clone(), resume: true }, 222, 7, false);
    assert!(driver.take_resume().is_some(), "resumes");
    driver.checkpoint_now(&evocrawl::frontier::Frontier::new(), &[], &Default::default(), &Default::default());
    drop(driver);
    assert_eq!(stored_config(&path), Some(111), "the stored key is kept");
    let _ = std::fs::remove_file(&path);
}

/// An unknown revision with another identity keeps the file and stores nothing.
#[test]
fn an_unknown_revision_with_another_identity_keeps_the_checkpoint() {
    let path = tmp_path("unknown_other");
    stamped(&path, 111, 7, true);
    let mut driver = CheckpointDriver::for_crawl(&PersistOptions { path: path.clone(), resume: true }, 222, 8, false);
    assert!(driver.take_resume().is_none());
    driver.checkpoint_now(&evocrawl::frontier::Frontier::new(), &[], &Default::default(), &Default::default());
    drop(driver);
    assert_eq!(stored_config(&path), Some(111));
    let _ = std::fs::remove_file(&path);
}

/// `--persist` replaces a checkpoint of another key whatever the revision.
#[test]
fn persist_replaces_the_checkpoint_when_the_revision_is_unknown() {
    let path = tmp_path("persist_unknown");
    stamped(&path, 111, 7, true);
    let mut driver = CheckpointDriver::for_crawl(&PersistOptions { path: path.clone(), resume: false }, 222, 8, false);
    assert!(driver.take_resume().is_none());
    driver.checkpoint_now(&evocrawl::frontier::Frontier::new(), &[], &Default::default(), &Default::default());
    drop(driver);
    assert_eq!(stored_config(&path), Some(222));
    let _ = std::fs::remove_file(&path);
}

/// A known revision of another key replaces the checkpoint with `--resume`, as before.
#[test]
fn a_known_revision_of_another_key_starts_afresh_and_replaces() {
    let path = tmp_path("known_other");
    stamped(&path, 111, 7, true);
    let mut driver = CheckpointDriver::for_crawl(&PersistOptions { path: path.clone(), resume: true }, 222, 7, true);
    assert!(driver.take_resume().is_none());
    driver.checkpoint_now(&evocrawl::frontier::Frontier::new(), &[], &Default::default(), &Default::default());
    drop(driver);
    assert_eq!(stored_config(&path), Some(222));
    let _ = std::fs::remove_file(&path);
}

/// A database that another handle holds is recognized by the variant of the error, and
/// `safe_to_recreate` does not delete a file that cannot be opened for another reason.
#[test]
fn a_database_in_use_is_recognized_by_its_error_variant() {
    let path = tmp_path("in_use");
    let held = RedbStore::open(&path).unwrap();
    let err = RedbStore::open(&path).err().expect("the second open is refused");
    assert!(RedbStore::is_in_use(&err), "{err:?}");
    drop(held);
    // a file that is not a database is another error
    let text = tmp_path("not_db");
    std::fs::write(&text, b"just some text, longer than a header ".repeat(200)).unwrap();
    let err = RedbStore::open(&text).err().expect("not a database");
    assert!(!RedbStore::is_in_use(&err), "{err:?}");
    let _ = std::fs::remove_file(&text);
    let _ = std::fs::remove_file(&path);
}

/// The reverse of bodies-v2-1: stored without a known revision, resumed by a run that sees the page.
#[test]
fn a_checkpoint_stored_without_a_known_revision_resumes_and_is_stored_with_the_new_key() {
    let path = tmp_path("rev_reverse");
    stamped(&path, 111, 7, false);
    let mut driver = CheckpointDriver::for_crawl(&PersistOptions { path: path.clone(), resume: true }, 222, 7, true);
    assert!(driver.take_resume().is_some(), "resumes");
    driver.checkpoint_now(&evocrawl::frontier::Frontier::new(), &[], &Default::default(), &Default::default());
    drop(driver);
    assert_eq!(stored_config(&path), Some(222), "stored with the observed key");
    // now both are known: another known key starts afresh
    let mut driver = CheckpointDriver::for_crawl(&PersistOptions { path: path.clone(), resume: true }, 333, 7, true);
    assert!(driver.take_resume().is_none());
    drop(driver);
    // another identity does not resume
    stamped(&path, 111, 7, false);
    let mut driver = CheckpointDriver::for_crawl(&PersistOptions { path: path.clone(), resume: true }, 222, 8, true);
    assert!(driver.take_resume().is_none());
    let _ = std::fs::remove_file(&path);
}

// ── crawl-resume-4 ────────────────────────────────────────────────────────────────────────

#[derive(Clone, Default)]
struct LogBuf(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for LogBuf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogBuf {
    type Writer = LogBuf;
    fn make_writer(&'a self) -> LogBuf {
        self.clone()
    }
}

fn warnings_of(log: &LogBuf) -> String {
    String::from_utf8_lossy(&log.0.lock().unwrap()).into_owned()
}

/// A global subscriber that discards everything, installed once before any scoped one. `tracing`
/// caches whether a callsite is enabled; while a single subscriber exists, a callsite first reached
/// by a thread without a subscriber is cached as "never", and a test thread that captures its
/// warnings later sees nothing. With the global subscriber present, every callsite is registered
/// against all subscribers, scoped ones included, whichever thread reaches it first.
fn init_tracing() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let sub = tracing_subscriber::fmt().with_writer(std::io::sink).with_max_level(tracing::Level::WARN).finish();
        let _ = tracing::subscriber::set_global_default(sub);
    });
}

fn capture() -> (LogBuf, tracing::subscriber::DefaultGuard) {
    init_tracing();
    let log = LogBuf::default();
    let sub = tracing_subscriber::fmt().with_writer(log.clone()).with_ansi(false).with_max_level(tracing::Level::WARN).finish();
    (log, tracing::subscriber::set_default(sub))
}

/// resume-v1-10: a checkpoint of version 2 has no `identity_hash` and no `revision_known`, so it
/// could not be read at all and was reported as a "missing/corrupt blob". With defaults for the two
/// fields it is read, and the warning names the versions. Both revision cases.
#[test]
fn a_checkpoint_of_version_2_is_refused_with_the_versions_named() {
    for known in [true, false] {
        let path = tmp_path("v2");
        {
            let db = redb::Database::create(&path).unwrap();
            let tx = db.begin_write().unwrap();
            {
                let mut t = tx.open_table(redb::TableDefinition::<&str, &[u8]>::new("evocrawl_checkpoint")).unwrap();
                let blob = br#"{"schema_version":2,"config_hash":5,"frontier":{"queue":[],"next_seq":0,"scored":false,"visited":[]},"evo_seen":[],"control_states":[],"evo":null}"#;
                t.insert("state", blob.as_slice()).unwrap();
            }
            tx.commit().unwrap();
        }
        let (log, guard) = capture();
        let driver = CheckpointDriver::for_crawl(&PersistOptions { path: path.clone(), resume: true }, 5, 5, known);
        drop(driver);
        drop(guard);
        let warnings = warnings_of(&log);
        assert!(warnings.contains("found=2") && warnings.contains("expected=3"), "known {known}: {warnings}");
        let _ = std::fs::remove_file(&path);
    }
}

/// resume-v1-9: two runs that start on one damaged file at the same moment. The first replaces the
/// file and holds it; the second must find it in use and leave it, not delete the first's new
/// database (before: in about 7 of 100 rounds both replaced it, and one stored into a deleted file).
#[test]
fn two_runs_that_start_on_one_damaged_file_do_not_delete_each_others_database() {
    use std::sync::Barrier;
    for round in 0..100 {
        let path = tmp_path("race");
        stamped(&path, 1, 1, true);
        let len = std::fs::metadata(&path).unwrap().len();
        std::fs::OpenOptions::new().write(true).open(&path).unwrap().set_len(len / 2).unwrap();
        let barrier = Arc::new(Barrier::new(2));
        init_tracing();
        let log = LogBuf::default();
        let handles: Vec<_> = [111u64, 222]
            .into_iter()
            .map(|config| {
                let (barrier, log, path) = (barrier.clone(), log.clone(), path.clone());
                std::thread::spawn(move || {
                    let sub = tracing_subscriber::fmt().with_writer(log).with_ansi(false).with_max_level(tracing::Level::WARN).finish();
                    let _guard = tracing::subscriber::set_default(sub);
                    barrier.wait();
                    let mut driver = CheckpointDriver::for_crawl(&PersistOptions { path, resume: false }, config, config, true);
                    driver.checkpoint_now(&evocrawl::frontier::Frontier::new(), &[], &Default::default(), &Default::default());
                    driver
                })
            })
            .collect();
        let drivers: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let warnings = warnings_of(&log);
        assert_eq!(warnings.matches("in use by another run").count(), 1, "round {round}: exactly one run finds the file in use: {warnings}");
        drop(drivers);
        let stored = stored_config(&path);
        assert!(matches!(stored, Some(111) | Some(222)), "round {round}: {stored:?}");
        let _ = std::fs::remove_file(&path);
    }
}

/// resume-v1-5: damage inside the file (not only a file cut short). Each page of a database that
/// holds a checkpoint is overwritten in turn, and `--persist` and `--resume` must neither panic nor
/// leave the file without a store that works: a damaged page that the checkpoint depends on makes
/// `redb` report `Corrupted` (it is checked when the file is opened), so the file is replaced; a page
/// that nothing depends on changes nothing. (Before: `redb` panicked inside the tree on some pages.)
#[test]
fn damage_to_any_page_of_the_file_neither_panics_nor_loses_the_store() {
    let base = tmp_path("sweep_base");
    {
        let mut store = RedbStore::open(&base).unwrap();
        let queue: Vec<QueueItemWire> = (0..300)
            .map(|i| QueueItemWire { url: format!("http://a.example/q{i}"), depth: 1, redirect_hops: 0, score: 0.0, seq: i, in_flight: false, tries: 0 })
            .collect();
        store
            .save(&Checkpoint {
                schema_version: SCHEMA_VERSION,
                config_hash: 7,
                identity_hash: 7,
                revision_known: true,
                frontier: FrontierSnapshot { queue, next_seq: 300, scored: false, visited: (0..300).map(|i| format!("k{i}")).collect(), deferred: Vec::new() },
                evo_seen: Vec::new(),
                control_states: Vec::new(),
                evo: None,
            })
            .unwrap();
    }
    let healthy = std::fs::read(&base).unwrap();
    let pages = healthy.len() / 4096;
    assert!(pages >= 8, "{pages} pages");
    let mut replaced = 0;
    for page in 1..pages {
        for resume in [true, false] {
            let path = tmp_path("sweep");
            let mut bytes = healthy.clone();
            bytes[page * 4096..(page + 1) * 4096].fill(0xAB);
            std::fs::write(&path, &bytes).unwrap();
            let mut driver = CheckpointDriver::for_crawl(&PersistOptions { path: path.clone(), resume }, 9, 9, true);
            driver.checkpoint_now(&evocrawl::frontier::Frontier::new(), &[], &Default::default(), &Default::default());
            drop(driver);
            assert_eq!(stored_config(&path), Some(9), "page {page}, resume {resume}: nothing was stored");
            replaced += 1;
            let _ = std::fs::remove_file(&path);
        }
    }
    assert_eq!(replaced, 2 * (pages - 1));
    let _ = std::fs::remove_file(&base);
}

// ── resume-v1-3 and resume-v1-4: deferred pages, pages in flight, and a page that ends the run ──

fn item(url: &str, seq: u64) -> evocrawl::frontier::QueueItem {
    evocrawl::frontier::QueueItem { url: url::Url::parse(url).unwrap(), depth: 1, redirect_hops: 0, score: 0.0, seq }
}

fn queue_of(path: &std::path::Path) -> Vec<QueueItemWire> {
    RedbStore::open(path).unwrap().load().unwrap().frontier.queue
}

/// A frontier that holds `urls` in the queue, as a restore builds it.
fn frontier_of(urls: &[&str]) -> evocrawl::frontier::Frontier {
    let queue: Vec<_> = urls.iter().enumerate().map(|(i, u)| item(u, i as u64)).collect();
    evocrawl::frontier::Frontier::restore(queue, urls.len() as u64, false, Vec::new())
}

/// The pages that workers are fetching are written at the front of the stored queue, flagged, before
/// the pages that wait; a page whose result is merged is not in the list and not in the file.
#[test]
fn pages_in_flight_are_written_at_the_front_of_the_queue() {
    let path = tmp_path("inflight");
    let mut driver = CheckpointDriver::for_crawl(&PersistOptions { path: path.clone(), resume: false }, 1, 1, true);
    let (a, b) = (item("http://a.example/a", 10), item("http://a.example/b", 11));
    driver.checkpoint_now(&frontier_of(&["http://a.example/c", "http://a.example/d"]), &[&a, &b], &Default::default(), &Default::default());
    drop(driver);
    let queue = queue_of(&path);
    let seen: Vec<(&str, bool)> = queue.iter().map(|q| (q.url.rsplit('/').next().unwrap(), q.in_flight)).collect();
    assert_eq!(seen, vec![("a", true), ("b", true), ("c", false), ("d", false)]);
    // `a` finished: its result is merged, the next checkpoint does not list it
    let mut driver = CheckpointDriver::for_crawl(&PersistOptions { path: path.clone(), resume: false }, 1, 1, true);
    driver.checkpoint_now(&frontier_of(&["http://a.example/c", "http://a.example/d"]), &[&b], &Default::default(), &Default::default());
    drop(driver);
    let urls: Vec<String> = queue_of(&path).into_iter().map(|q| q.url).collect();
    assert_eq!(urls, vec!["http://a.example/b", "http://a.example/c", "http://a.example/d"]);
    let _ = std::fs::remove_file(&path);
}

/// A restore raises the count of an entry that was in flight and requires a checkpoint before any
/// page is requested; an entry that only waited keeps count 0 and needs none.
#[test]
fn a_restore_counts_the_entry_that_was_in_flight() {
    let path = tmp_path("counted");
    let mut driver = CheckpointDriver::for_crawl(&PersistOptions { path: path.clone(), resume: false }, 1, 1, true);
    let a = item("http://a.example/a", 10);
    driver.checkpoint_now(&frontier_of(&["http://a.example/c"]), &[&a], &Default::default(), &Default::default());
    drop(driver);
    let mut driver = CheckpointDriver::for_crawl(&PersistOptions { path: path.clone(), resume: true }, 1, 1, true);
    let resumed = driver.take_resume().unwrap();
    assert!(resumed.needs_save, "the raised count must be stored before the page is requested");
    let urls: Vec<&str> = resumed.queue.iter().map(|q| q.url.as_str()).collect();
    assert_eq!(urls, vec!["http://a.example/a", "http://a.example/c"]);
    let frontier = evocrawl::frontier::Frontier::restore(resumed.queue, resumed.next_seq, resumed.scored, resumed.visited);
    driver.checkpoint_now(&frontier, &[], &Default::default(), &Default::default());
    drop(driver);
    let tries: Vec<(&str, u32)> = vec![("a", 1), ("c", 0)];
    let stored: Vec<(String, u32)> = queue_of(&path).into_iter().map(|q| (q.url, q.tries)).collect();
    for (name, n) in tries {
        assert!(stored.iter().any(|(u, t)| u.ends_with(&format!("/{name}")) && *t == n), "{name}: {stored:?}");
    }
    // a checkpoint of waiting entries only needs no save
    let mut driver = CheckpointDriver::for_crawl(&PersistOptions { path: path.clone(), resume: false }, 1, 1, true);
    driver.checkpoint_now(&frontier_of(&["http://a.example/c"]), &[], &Default::default(), &Default::default());
    drop(driver);
    let mut driver = CheckpointDriver::for_crawl(&PersistOptions { path: path.clone(), resume: true }, 1, 1, true);
    assert!(!driver.take_resume().unwrap().needs_save);
    let _ = std::fs::remove_file(&path);
}

/// A page that ends the process each time it is requested does not make a loop of runs: each run
/// restores it, stores the raised count, and dies; after `MAX_RESTORES` restores it is left out and
/// named. Runs here end right after the first checkpoint, as the process of such a page does.
#[test]
fn a_page_that_ends_every_run_is_requested_a_bounded_number_of_times() {
    let path = tmp_path("poison");
    let mut driver = CheckpointDriver::for_crawl(&PersistOptions { path: path.clone(), resume: false }, 1, 1, true);
    let poison = item("http://a.example/poison", 10);
    // the run that first loses it: it was in flight at a periodic checkpoint and the process ended
    driver.checkpoint_now(&frontier_of(&["http://a.example/c"]), &[&poison], &Default::default(), &Default::default());
    drop(driver);
    let mut requested = 1;
    let mut abandoned = Vec::new();
    for _run in 0..10 {
        let mut driver = CheckpointDriver::for_crawl(&PersistOptions { path: path.clone(), resume: true }, 1, 1, true);
        let resumed = driver.take_resume().unwrap();
        if resumed.queue.iter().any(|q| q.url.path().ends_with("/poison")) {
            requested += 1;
        }
        abandoned.extend(resumed.abandoned.clone());
        let frontier = evocrawl::frontier::Frontier::restore(resumed.queue, resumed.next_seq, resumed.scored, resumed.visited);
        // the run stores what it restored (when it needs to), then the process ends at the page
        if resumed.needs_save {
            driver.checkpoint_now(&frontier, &[], &Default::default(), &Default::default());
        }
        drop(driver);
    }
    assert_eq!(requested, 1 + evocrawl::persist::MAX_RESTORES as usize, "requested {requested} times");
    assert_eq!(abandoned, vec!["http://a.example/poison".to_string()]);
    let _ = std::fs::remove_file(&path);
}

/// Entries deferred by a run are stored with every checkpoint and given back by a restore; the
/// checkpoint of the previous shape (no `deferred`, no `in_flight`, no `tries`) is still read.
#[test]
fn deferred_entries_are_stored_and_a_checkpoint_without_the_new_fields_is_read() {
    let path = tmp_path("deferred");
    let mut driver = CheckpointDriver::for_crawl(&PersistOptions { path: path.clone(), resume: false }, 1, 1, true);
    driver.set_deferred(vec![item("http://a.example/deep", 5)]);
    driver.checkpoint_now(&frontier_of(&[]), &[], &Default::default(), &Default::default());
    drop(driver);
    let ck = RedbStore::open(&path).unwrap().load().unwrap();
    assert_eq!(ck.frontier.deferred.len(), 1);
    let mut driver = CheckpointDriver::for_crawl(&PersistOptions { path: path.clone(), resume: true }, 1, 1, true);
    let resumed = driver.take_resume().unwrap();
    assert_eq!(resumed.deferred.len(), 1);
    drop(driver);
    let _ = std::fs::remove_file(&path);
    // the shape that the code before this change wrote
    let old = tmp_path("old_shape");
    {
        let db = redb::Database::create(&old).unwrap();
        let tx = db.begin_write().unwrap();
        {
            let mut t = tx.open_table(redb::TableDefinition::<&str, &[u8]>::new("evocrawl_checkpoint")).unwrap();
            let blob = format!(
                r#"{{"schema_version":{SCHEMA_VERSION},"config_hash":5,"identity_hash":5,"revision_known":true,"frontier":{{"queue":[{{"url":"http://a.example/x","depth":1,"redirect_hops":0,"score":0.0,"seq":0}}],"next_seq":1,"scored":false,"visited":[]}},"evo_seen":[],"control_states":[],"evo":null}}"#
            );
            t.insert("state", blob.as_bytes()).unwrap();
        }
        tx.commit().unwrap();
    }
    let ck = RedbStore::open(&old).unwrap().load().expect("read with defaults");
    assert!(ck.frontier.deferred.is_empty());
    assert!(!ck.frontier.queue[0].in_flight && ck.frontier.queue[0].tries == 0);
    let _ = std::fs::remove_file(&old);
}
