//! Phase 28 — target-revision pinning (REVISION-01/02/04), default-build integration tests.
//!
//! Net-free (in-process `FixtureServer`), deterministic. Covers:
//! - SC2: `TargetRevision` stamped on `CrawlReport`/`AttackSurface`; JSON round-trips;
//!   `#[serde(default)]` back-compat when the field is absent from older surface JSON.
//! - SC4: `revision_id` determinism across two crawls of the same seed.
//! - REVISION-04: `--deployment-id` dominates — same id ⇒ same `revision_id` across DIFFERENT
//!   targets; distinct auto signals differ when no id is supplied.

mod common;

use std::sync::Arc;
use std::time::Duration;

use evocrawl::crawl::{CrawlOptions, crawl};
use evocrawl::destructive::default_blocklist;
use evocrawl::report::AttackSurface;

use common::{FixtureRequest, FixtureServer};

fn base_opts() -> CrawlOptions {
    CrawlOptions {
        concurrency: 1,
        max_depth: 5,
        max_pages: 50,
        crawl_timeout: None,
        request_timeout: Duration::from_secs(5),
        max_redirects: 5,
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

/// A seed page with a form (login), a nav link, and a content-hashed script asset.
fn seed_html(asset: &str) -> String {
    format!(
        "<html><body>\
         <a href='/a'>a</a>\
         <form method='POST' action='/login'>\
           <input name='user' type='text'>\
           <input name='pass' type='password'>\
         </form>\
         <script src='/assets/{asset}'></script>\
         </body></html>"
    )
}

async fn site(asset: &'static str) -> FixtureServer {
    let server = FixtureServer::new().await;
    let body = seed_html(asset);
    server.register(
        "/",
        Arc::new(move |_req: &FixtureRequest| (200, "text/html".to_string(), body.clone())),
    );
    server.register(
        "/a",
        Arc::new(|_req: &FixtureRequest| (200, "text/html".to_string(), "<p>a</p>".to_string())),
    );
    server
}

/// SC2: the revision is computed, stamped on the report + surface, and JSON-round-trips; older
/// surface JSON without the field still deserializes (`#[serde(default)]`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revision_is_stamped_and_roundtrips() {
    let server = site("app.4f3a9c2b.js").await;
    let base = server.base_url();

    let report = crawl(&base, base_opts()).await.unwrap();
    let rev = &report.target_revision;
    assert_eq!(
        rev.revision_id.len(),
        16,
        "revision_id is a 16-hex digest: {rev:?}"
    );
    assert_eq!(
        rev.schema_fingerprint.len(),
        16,
        "schema_fingerprint present"
    );
    assert!(
        rev.asset_fingerprints
            .iter()
            .any(|a| a.ends_with("/assets/app.4f3a9c2b.js")),
        "the seed's content-hashed script asset is captured: {:?}",
        rev.asset_fingerprints
    );

    // Stamped identically onto the AttackSurface.
    let surface = AttackSurface::from_report(&report);
    assert_eq!(
        surface.target_revision, *rev,
        "surface carries the same revision"
    );

    // JSON round-trip.
    let json = serde_json::to_string(&surface).unwrap();
    assert!(
        json.contains("target_revision"),
        "revision appears in output JSON"
    );
    let back: AttackSurface = serde_json::from_str(&json).unwrap();
    assert_eq!(
        back.target_revision, surface.target_revision,
        "revision round-trips"
    );

    // Back-compat: an older surface JSON (no `target_revision` key) still deserializes to default.
    let legacy = r#"{"seed":"http://x/","stopped_reason":"completed","pages":[],"forms":[],
        "endpoints":[],"discovered_endpoints":[]}"#;
    let old: AttackSurface = serde_json::from_str(legacy).unwrap();
    assert_eq!(
        old.target_revision,
        evocrawl::revision::TargetRevision::default(),
        "absent target_revision defaults (serde back-compat)"
    );
}

/// SC4: same seed ⇒ identical `revision_id` across two independent crawls.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revision_id_is_deterministic_across_crawls() {
    let server = site("app.aa11bb22.js").await;
    let base = server.base_url();

    let r1 = crawl(&base, base_opts()).await.unwrap();
    let r2 = crawl(&base, base_opts()).await.unwrap();
    assert_eq!(
        r1.target_revision.revision_id, r2.target_revision.revision_id,
        "same seed signals ⇒ identical revision_id"
    );
    assert!(!r1.target_revision.revision_id.is_empty());
}

/// REVISION-04: `--deployment-id` dominates — two DIFFERENT targets (different asset ⇒ different auto
/// revision) collapse to the SAME `revision_id` when given the same deployment id; and they differ
/// when no id is supplied.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deployment_id_dominates_across_targets() {
    let server_a = site("app.v1.js").await;
    let server_b = site("app.v2.js").await;

    // No deployment id: different assets (and ports) ⇒ different revision_id.
    let auto_a = crawl(&server_a.base_url(), base_opts()).await.unwrap();
    let auto_b = crawl(&server_b.base_url(), base_opts()).await.unwrap();
    assert_ne!(
        auto_a.target_revision.revision_id, auto_b.target_revision.revision_id,
        "distinct auto signals differ without --deployment-id"
    );

    // Same deployment id on both ⇒ identical revision_id regardless of the auto signals.
    let with_id = |id: &str| CrawlOptions {
        deployment_id: Some(id.to_string()),
        ..base_opts()
    };
    let dep_a = crawl(&server_a.base_url(), with_id("release-7"))
        .await
        .unwrap();
    let dep_b = crawl(&server_b.base_url(), with_id("release-7"))
        .await
        .unwrap();
    assert_eq!(
        dep_a.target_revision.revision_id, dep_b.target_revision.revision_id,
        "same --deployment-id dominates divergent auto signals (REVISION-04)"
    );
    assert_ne!(
        dep_a.target_revision.revision_id, auto_a.target_revision.revision_id,
        "the deployment-id revision differs from the auto revision"
    );
}
