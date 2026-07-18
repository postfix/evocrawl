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
            frontier: FrontierSnapshot {
                queue: Vec::new(),
                next_seq: 0,
                scored: true,
                visited: Vec::new(),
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
            frontier: FrontierSnapshot {
                queue: vec![QueueItemWire {
                    url: "http://a.example/x".into(),
                    depth: 1,
                    redirect_hops: 0,
                    score: 0.0,
                    seq: 0,
                }],
                next_seq: 1,
                scored: false,
                visited: vec!["http://a.example/".into()],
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
            frontier: FrontierSnapshot {
                queue: Vec::new(),
                next_seq: 0,
                scored: false,
                visited: vec!["http://x.example/".into()],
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
        frontier: FrontierSnapshot {
            queue: Vec::new(),
            next_seq: 0,
            scored: false,
            visited,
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
            frontier: FrontierSnapshot {
                queue: Vec::new(),
                next_seq: 0,
                scored: false,
                visited: Vec::new(),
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
    // now 2; a bump auto-invalidates every v1 checkpoint.)
    let path = tmp_path("schemav1");
    let hash = config_hash("http://x.example/", &base_opts(), "r0");
    assert_eq!(SCHEMA_VERSION, 2, "v5 STATE-04 bumped the schema to 2");
    let mut store = RedbStore::open(&path).unwrap();
    store
        .save(&Checkpoint {
            schema_version: 1, // an explicit pre-STATE-04 checkpoint
            config_hash: hash,
            frontier: FrontierSnapshot {
                queue: Vec::new(),
                next_seq: 0,
                scored: false,
                visited: vec!["http://x.example/".into()],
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
