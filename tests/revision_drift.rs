//! Phase 28 — drift-on-resume (REVISION-03), `persist`-feature-gated (compiles to nothing on the
//! default `cargo test`).
//!
//! The seed-pinned `revision_id` is folded into `persist::config_hash`, so a `--resume` against a
//! **drifted** target (a changed black-box fingerprint) changes the identity hash and takes the
//! shipped fail-open path: invalidate the persisted frontier/dedup/evo checkpoint and re-investigate
//! from the seed (with the shipped `config_hash mismatch` warning) — never a silent mis-resume.
//!
//! Proof is behavioral: a LEAF that was crawled + checkpointed in run 1 is **re-crawled** in run 2
//! when the seed's asset fingerprint drifts (checkpoint invalidated ⇒ fresh crawl from the seed),
//! whereas the same-revision resume does NOT re-crawl it (normal resume still works).
#![cfg(feature = "persist")]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use dashmap::DashMap;

use evocrawl::crawl::{CrawlOptions, StopReason, crawl_resumable};
use evocrawl::destructive::default_blocklist;
use evocrawl::persist::PersistOptions;

use common::{FixtureRequest, FixtureServer};

fn tmp_path(tag: &str) -> std::path::PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let n = N.fetch_add(1, Ordering::SeqCst);
    let pid = std::process::id();
    let p = std::env::temp_dir().join(format!("evocrawl_p28_{tag}_{pid}_{n}.redb"));
    let _ = std::fs::remove_file(&p);
    p
}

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
        relogin_max_attempts: 0,
        relogin_backoff: Duration::from_millis(1),
        relogin_markers: Vec::new(),
        ladder: evocrawl::ladder::LadderConfig::default(),
        evo: None,
        deployment_id: None,
    }
}

/// A linked site whose seed `/` references a content-hashed script asset; the leaves are static.
/// Returns the server + a per-path hit counter (survives across crawl calls against the same server).
async fn drift_site() -> (FixtureServer, Arc<DashMap<String, usize>>) {
    let server = FixtureServer::new().await;
    let counts: Arc<DashMap<String, usize>> = Arc::new(DashMap::new());
    register_seed(&server, &counts, "app.v1.js");
    for leaf in ["/a", "/b", "/c", "/d"] {
        let counts = counts.clone();
        let p = leaf.to_string();
        server.register(
            leaf,
            Arc::new(move |_r: &FixtureRequest| {
                *counts.entry(p.clone()).or_insert(0) += 1;
                (200, "text/html".to_string(), "<p>leaf</p>".to_string())
            }),
        );
    }
    (server, counts)
}

/// (Re)register the seed `/` to reference `asset` — mutating it between runs drifts the revision.
fn register_seed(server: &FixtureServer, counts: &Arc<DashMap<String, usize>>, asset: &str) {
    let counts = counts.clone();
    let body = format!(
        "<a href='/a'>a</a><a href='/b'>b</a><a href='/c'>c</a><a href='/d'>d</a>\
         <script src='/assets/{asset}'></script>"
    );
    server.register(
        "/",
        Arc::new(move |_r: &FixtureRequest| {
            *counts.entry("/".to_string()).or_insert(0) += 1;
            (200, "text/html".to_string(), body.clone())
        }),
    );
}

/// SC3: a drifted target on `--resume` invalidates the checkpoint and re-investigates from the seed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn drift_on_resume_reinvestigates_from_seed() {
    let (server, counts) = drift_site().await;
    let base = server.base_url();
    let path = tmp_path("drift");

    // Run 1: cap at 2 pages → checkpoint stamped with revision R1 (asset app.v1.js). Leaf /a crawled.
    let r1 = crawl_resumable(
        &base,
        CrawlOptions {
            max_pages: 2,
            ..base_opts()
        },
        PersistOptions {
            path: path.clone(),
            resume: false,
        },
    )
    .await
    .unwrap();
    assert_eq!(r1.stopped_reason, StopReason::MaxPages);
    assert_eq!(
        counts.get("/a").map(|v| *v).unwrap_or(0),
        1,
        "run 1 crawled leaf /a"
    );

    // DRIFT: redeploy — the seed now references app.v2.js ⇒ revision_id changes ⇒ config_hash differs.
    register_seed(&server, &counts, "app.v2.js");

    // Run 2: resume against the DRIFTED target → fail-open → fresh crawl from the seed (the shipped
    // `config_hash mismatch` warning fires). The previously-checkpointed leaf /a is RE-crawled.
    let r2 = crawl_resumable(
        &base,
        CrawlOptions {
            max_pages: 1000,
            ..base_opts()
        },
        PersistOptions {
            path: path.clone(),
            resume: true,
        },
    )
    .await
    .unwrap();
    assert_eq!(r2.stopped_reason, StopReason::Completed);
    assert!(
        counts.get("/a").map(|v| *v).unwrap_or(0) >= 2,
        "a drifted target must re-investigate from the seed (leaf /a re-crawled), not silently reuse \
         the checkpoint"
    );
    // Every leaf is present in the fresh crawl (the whole site was re-investigated).
    for p in ["/a", "/b", "/c", "/d"] {
        assert!(
            counts.get(p).map(|v| *v).unwrap_or(0) >= 1,
            "{p} re-investigated after drift"
        );
    }

    let _ = std::fs::remove_file(&path);
}

/// Control: with NO drift (same revision), `--resume` still resumes normally — a checkpointed leaf
/// is NOT re-crawled. Proves the drift guard is not rejecting every resume.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn same_revision_resume_still_resumes() {
    let (server, counts) = drift_site().await;
    let base = server.base_url();
    let path = tmp_path("nodrift");

    let r1 = crawl_resumable(
        &base,
        CrawlOptions {
            max_pages: 2,
            ..base_opts()
        },
        PersistOptions {
            path: path.clone(),
            resume: false,
        },
    )
    .await
    .unwrap();
    assert_eq!(r1.stopped_reason, StopReason::MaxPages);
    assert_eq!(
        counts.get("/a").map(|v| *v).unwrap_or(0),
        1,
        "run 1 crawled leaf /a once"
    );

    // No drift: the seed is unchanged ⇒ revision_id matches ⇒ the checkpoint resumes.
    let r2 = crawl_resumable(
        &base,
        CrawlOptions {
            max_pages: 1000,
            ..base_opts()
        },
        PersistOptions {
            path: path.clone(),
            resume: true,
        },
    )
    .await
    .unwrap();
    assert_eq!(r2.stopped_reason, StopReason::Completed);
    assert_eq!(
        counts.get("/a").map(|v| *v).unwrap_or(0),
        1,
        "same-revision resume must NOT re-crawl the already-visited leaf /a (normal resume works)"
    );

    let _ = std::fs::remove_file(&path);
}
