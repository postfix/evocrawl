//! A resumed crawl keeps what the secret scan of the earlier runs must tell: whether they found
//! credentials, how complete they were, and which authorities serve the site. Every credential is
//! synthetic and built at run time from parts; assertions use fixed messages so a failure never
//! prints a value.
#![cfg(all(feature = "secretscan", feature = "persist"))]

mod common;

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use common::FixtureServer;
use evocrawl::crawl::{crawl_resumable, CrawlOptions, CrawlReport};
use evocrawl::frontier::Frontier;
use evocrawl::persist::{CheckpointDriver, FrontierStore, PersistOptions, RedbStore, SecretCarry};
use redb::ReadableDatabase;
use evocrawl::report::AttackSurface;
use serde_json::Value;

fn opts(max_pages: usize, scope_hosts: Vec<String>) -> CrawlOptions {
    CrawlOptions {
        concurrency: 1,
        max_depth: 3,
        max_pages,
        crawl_timeout: None,
        request_timeout: Duration::from_secs(10),
        max_redirects: 3,
        scope_hosts,
        includes: Vec::new(),
        excludes: Vec::new(),
        rate_per_sec: 0,
        respect_robots: false,
        destructive_filter: true,
        destructive_blocklist: evocrawl::destructive::default_blocklist(),
        user_agent: "evocrawl-secretscan-test/0.1".to_string(),
        auth: evocrawl::auth::Auth::None,
        cookies_txt: None,
        cookies_json: None,
        headers_file: None,
        relogin_max_attempts: 1,
        relogin_backoff: Duration::from_millis(1),
        relogin_markers: Vec::new(),
        ladder: evocrawl::ladder::LadderConfig::default(),
        evo: None,
        deployment_id: None,
    }
}

fn tok(n: u32) -> String {
    ["ghp", "_", "Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op", &format!("{n:06}")].concat()
}

fn serve(server: &FixtureServer, path: &str, content_type: &'static str, body: String) {
    server.register(path, Arc::new(move |_| (200, content_type.into(), body.clone())));
}

/// A checkpoint file of one test, removed when the test ends.
struct Store(PathBuf);

impl Store {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("evocrawl-secretscan-resume-{}-{name}.redb", std::process::id()));
        let _ = std::fs::remove_file(&path);
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

async fn run(seed: &str, store: &Store, resume: bool, options: CrawlOptions) -> CrawlReport {
    crawl_resumable(seed, options, PersistOptions { path: store.path().to_owned(), resume }).await.expect("crawl")
}

/// Every output of a crawl report, and of a passive scan of its surface.
fn outputs(report: &CrawlReport) -> Vec<String> {
    let surface = AttackSurface::from_report(report);
    let mut ndjson = Vec::new();
    surface.write_ndjson(&mut ndjson).unwrap();
    let scan = evocrawl::detect::render_passive_surface(surface.clone());
    let mut scan_ndjson = Vec::new();
    scan.write_ndjson(&mut scan_ndjson).unwrap();
    vec![
        serde_json::to_string(report).unwrap(),
        report.summary(),
        serde_json::to_string(&surface).unwrap(),
        String::from_utf8(ndjson).unwrap(),
        serde_json::to_string(&scan).unwrap(),
        String::from_utf8(scan_ndjson).unwrap(),
        serde_json::to_string(&evocrawl::detect::sarif::to_sarif(&scan)).unwrap(),
    ]
}

fn surface(report: &CrawlReport) -> Value {
    serde_json::to_value(AttackSurface::from_report(report)).unwrap()
}

/// The note of one row of the coverage table.
fn noted(report: &CrawlReport, row: &str) -> bool {
    let scan = serde_json::to_value(evocrawl::detect::render_passive_surface(AttackSurface::from_report(report))).unwrap();
    let rows = scan["secret_coverage_table"].as_array().unwrap();
    rows.iter().find(|r| r["capability"] == row).unwrap()["note"].as_str().unwrap().contains("; partial:")
}

fn finds(report: &CrawlReport, value: &str) -> bool {
    report.secret_findings.iter().any(|f| f.value.expose() == value)
}

/// `/` holds token 1 and links `/p?k=<token 1>`; `/p` does not hold it.
async fn leaking_site() -> (FixtureServer, String) {
    let server = FixtureServer::new().await;
    let t = tok(1);
    serve(&server, "/", "text/html", format!(r#"<script>x("{t}");</script><a href="/p?k={t}">p</a>"#));
    serve(&server, "/p", "text/html", "<p>nothing</p>".into());
    (server, t)
}

#[tokio::test]
async fn a_resumed_crawl_withholds_addresses_that_can_hold_an_earlier_credential() {
    let (server, t) = leaking_site().await;
    let store = Store::new("leak");
    let first = run(&server.base_url(), &store, false, opts(1, Vec::new())).await;
    assert!(finds(&first, &t), "the first run reports the credential");
    let second = run(&server.base_url(), &store, true, opts(10, Vec::new())).await;
    assert_eq!(second.pages_fetched(), 1, "the queued page");
    for (i, text) in outputs(&second).iter().enumerate() {
        assert!(!text.contains(&t), "output {i} holds the earlier credential");
    }
    assert_eq!(surface(&second)["secret_coverage"], "partial");
    assert!(noted(&second, "github"));
}

#[tokio::test]
async fn after_a_clean_first_run_the_resumed_report_is_complete() {
    let server = FixtureServer::new().await;
    let t = tok(2);
    serve(&server, "/", "text/html", r#"<a href="/p?k=ordinary">p</a>"#.into());
    serve(&server, "/p", "text/html", format!(r#"<script>x("{t}");</script>"#));
    let store = Store::new("clean");
    run(&server.base_url(), &store, false, opts(1, Vec::new())).await;
    let second = run(&server.base_url(), &store, true, opts(10, Vec::new())).await;
    assert!(finds(&second, &t), "a credential of the resumed run is reported");
    let value = surface(&second);
    assert!(value.get("secret_coverage").is_none());
    assert!(value["pages"].to_string().contains("/p?k=ordinary"), "the address is shown");
    assert!(!noted(&second, "github") && !noted(&second, "entropy"));
}

#[tokio::test]
async fn a_partial_first_run_stays_partial_without_any_finding() {
    let server = FixtureServer::new().await;
    serve(&server, "/", "text/html", r#"<a href="/big.txt">b</a><a href="/p">p</a>"#.into());
    serve(&server, "/big.txt", "text/plain", " ".repeat(10 * 1024 * 1024 + 1));
    serve(&server, "/p", "text/html", "<p>nothing</p>".into());
    let store = Store::new("partial");
    let first = run(&server.base_url(), &store, false, opts(2, Vec::new())).await;
    assert!(first.secret_findings.is_empty());
    assert_eq!(surface(&first)["secret_coverage"], "partial");
    let second = run(&server.base_url(), &store, true, opts(10, Vec::new())).await;
    assert_eq!(surface(&second)["secret_coverage"], "partial");
    assert!(noted(&second, "github"));
}

#[tokio::test]
async fn a_third_run_is_still_partial_after_a_second_without_findings() {
    let server = FixtureServer::new().await;
    let t = tok(3);
    serve(&server, "/", "text/html", format!(r#"<script>x("{t}");</script><a href="/a">a</a><a href="/b?k={t}">b</a>"#));
    serve(&server, "/a", "text/html", "<p>nothing</p>".into());
    serve(&server, "/b", "text/html", "<p>nothing</p>".into());
    let store = Store::new("third");
    run(&server.base_url(), &store, false, opts(1, Vec::new())).await;
    let second = run(&server.base_url(), &store, true, opts(1, Vec::new())).await;
    assert!(second.secret_findings.is_empty());
    let third = run(&server.base_url(), &store, true, opts(1, Vec::new())).await;
    assert_eq!(third.pages_fetched(), 1);
    assert_eq!(surface(&third)["secret_coverage"], "partial");
    for (i, text) in outputs(&third).iter().enumerate() {
        assert!(!text.contains(&t), "output {i} holds the earlier credential");
    }
}

#[tokio::test]
async fn a_resumed_redirected_seed_keeps_its_own_bundle_first_party() {
    let typed = FixtureServer::new().await;
    let site = FixtureServer::new().await;
    let t = tok(4);
    let to = format!("{}/", site.base_url());
    typed.register_raw("/", Arc::new(move |_| (302, vec![("Location".to_owned(), to.clone())], String::new())));
    serve(&site, "/", "text/html", r#"<script src="/app.js"></script>"#.into());
    serve(&site, "/app.js", "application/javascript", format!("foo(\"{t}\");"));
    let scope = vec![format!("127.0.0.1:{}", site.port())];
    let store = Store::new("redirect");
    let first = run(&typed.base_url(), &store, false, opts(1, scope.clone())).await;
    assert!(first.secret_findings.is_empty(), "stopped after the start page");
    let second = run(&typed.base_url(), &store, true, opts(10, scope)).await;
    assert!(finds(&second, &t));
    assert!(second.secret_findings.iter().all(|f| !f.third_party));
}

#[tokio::test]
async fn a_checkpoint_without_secret_state_resumes_as_partial_with_both_notes() {
    let server = FixtureServer::new().await;
    serve(&server, "/", "text/html", r#"<a href="/p?k=ordinary">p</a>"#.into());
    serve(&server, "/p", "text/html", "<p>nothing</p>".into());
    let store = Store::new("unrecorded");
    run(&server.base_url(), &store, false, opts(1, Vec::new())).await;
    {
        let mut db = RedbStore::open(store.path()).unwrap();
        let mut checkpoint = db.load().unwrap();
        assert!(checkpoint.secret.take().is_some());
        db.save(&checkpoint).unwrap();
    }
    let second = run(&server.base_url(), &store, true, opts(10, Vec::new())).await;
    assert_eq!(second.pages_fetched(), 1);
    assert_eq!(surface(&second)["secret_coverage"], "partial");
    assert!(noted(&second, "github") && noted(&second, "entropy") && noted(&second, "script-literals"));
    assert!(second.secret_literal_incomplete);
}

#[test]
fn a_periodic_checkpoint_holds_the_recorded_state() {
    let store = Store::new("periodic");
    let mut driver = CheckpointDriver::new(&PersistOptions { path: store.path().to_owned(), resume: false }, 1);
    let (frontier, evo_seen, states) = (Frontier::new(), HashSet::new(), HashMap::new());
    driver.record_secret(SecretCarry { found: true, partial: false, literal_incomplete: true, first_party: vec!["a.invalid:443".to_owned()] });
    // the flags only rise; the list is the newest one
    driver.record_secret(SecretCarry { found: false, partial: true, literal_incomplete: false, first_party: vec!["b.invalid:443".to_owned()] });
    for _ in 0..50 {
        driver.on_page(&frontier, &[], &evo_seen, &states);
    }
    drop(driver);
    let secret = RedbStore::open(store.path()).unwrap().load().expect("the 50th page writes").secret.unwrap();
    assert!(secret.found && secret.partial && secret.literal_incomplete);
    assert_eq!(secret.first_party, ["b.invalid:443"]);
}

#[tokio::test]
async fn the_stored_state_holds_flags_and_authorities_only() {
    let (server, t) = leaking_site().await;
    let store = Store::new("stored");
    run(&server.base_url(), &store, false, opts(1, Vec::new())).await;
    let db = redb::Database::open(store.path()).unwrap();
    let read = db.begin_read().unwrap();
    let table = read.open_table(redb::TableDefinition::<&str, &[u8]>::new("evocrawl_checkpoint")).unwrap();
    let blob = table.get("state").unwrap().unwrap().value().to_vec();
    let secret = serde_json::from_slice::<Value>(&blob).unwrap()["secret"].clone();
    let keys: std::collections::BTreeSet<&str> = secret.as_object().expect("the stored state").keys().map(String::as_str).collect();
    assert_eq!(keys, ["first_party", "found", "literal_incomplete", "partial"].into());
    assert!(secret["found"] == true);
    assert!(!secret.to_string().contains(&t), "the state holds the credential");
}
