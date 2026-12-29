//! SLICE-4: the honesty rule for the coverage table (OUT-23, SEC-22). A surface without a recorded
//! body scan never renders a provider row other than `unavailable`; a completed scan without findings
//! renders them `supported`. Every credential here is synthetic.
#![cfg(feature = "secretscan")]

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use common::FixtureServer;
use evocrawl::crawl::{crawl, CrawlOptions};
use evocrawl::report::AttackSurface;
use serde_json::{json, Value};

const MAX: usize = 10 * 1024 * 1024;
const PROVIDERS: [&str; 15] = [
    "github", "npm", "gitlab", "aws", "gcp", "openai", "private-key", "jwt", "google", "stripe", "slack", "twilio", "sendgrid", "azure",
    "anthropic",
];

fn opts() -> CrawlOptions {
    CrawlOptions {
        concurrency: 2,
        max_depth: 1,
        max_pages: 20,
        crawl_timeout: None,
        request_timeout: Duration::from_secs(10),
        max_redirects: 3,
        scope_hosts: Vec::new(),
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

fn scratch(name: &str) -> std::path::PathBuf {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(".scratch/test-tmp");
    std::fs::create_dir_all(&dir).unwrap();
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    dir.join(format!("unavailable-{}-{}-{name}", std::process::id(), NEXT.fetch_add(1, Ordering::SeqCst)))
}

/// Run `evocrawl scan` (this build) on `surface` and return its stdout.
async fn cli_scan(bin: impl AsRef<std::ffi::OsStr>, surface: &Value, format: &str) -> String {
    let path = scratch("surface.json");
    std::fs::write(&path, serde_json::to_vec(surface).unwrap()).unwrap();
    let output = tokio::process::Command::new(bin).arg("scan").arg(&path).arg("--format").arg(format).output().await.unwrap();
    std::fs::remove_file(&path).unwrap();
    assert!(output.status.success(), "scan failed");
    String::from_utf8(output.stdout).unwrap()
}

fn rows_of_json(report: &Value) -> Vec<Value> {
    report["secret_coverage_table"].as_array().expect("table").clone()
}

fn rows_of_ndjson(text: &str) -> Vec<Value> {
    text.lines().map(|l| serde_json::from_str::<Value>(l).unwrap()).filter(|r| r["kind"] == "secret_coverage").collect()
}

fn rows_of_sarif(sarif: &Value) -> Vec<Value> {
    sarif["runs"][0]["properties"]["evocrawl/secret_coverage_table"].as_array().expect("sarif table").clone()
}

/// The table in all three formats of the same scan.
async fn tables(surface: &Value) -> [Vec<Value>; 3] {
    let bin = env!("CARGO_BIN_EXE_evocrawl");
    [
        rows_of_json(&serde_json::from_str(&cli_scan(bin, surface, "json").await).unwrap()),
        rows_of_ndjson(&cli_scan(bin, surface, "ndjson").await),
        rows_of_sarif(&serde_json::from_str(&cli_scan(bin, surface, "sarif").await).unwrap()),
    ]
}

fn status(rows: &[Value], capability: &str) -> String {
    rows.iter().find(|r| r["capability"] == capability).unwrap_or_else(|| panic!("no row {capability}"))["status"].as_str().unwrap().to_owned()
}

fn assert_table(rows: &[Value], providers: &str, literals: &str, entropy: &str) {
    assert_eq!(rows.len(), 18);
    let order: Vec<&str> = rows.iter().map(|r| r["capability"].as_str().unwrap()).collect();
    assert_eq!(order[..15], PROVIDERS);
    assert_eq!(order[15..], ["script-literals", "entropy", "validity"]);
    assert!(rows.iter().all(|r| r["adapter"] == "secretscan"));
    for provider in PROVIDERS {
        assert_eq!(status(rows, provider), providers, "{provider}");
    }
    assert_eq!(status(rows, "script-literals"), literals);
    assert_eq!(status(rows, "entropy"), entropy);
    assert_eq!(status(rows, "validity"), "not_observed");
}

fn scalar(report: &Value) -> &str {
    report["secret_coverage"].as_str().unwrap()
}

async fn clean_crawl_surface(server: &FixtureServer) -> Value {
    server.register("/", Arc::new(|_| (200, "text/html".into(), "<a href=\"/data.json\">d</a><a href=\"/missing\">m</a>".into())));
    server.register("/data.json", Arc::new(|_| (200, "application/json".into(), "{\"a\":\"nothing here\"}".into())));
    server.register("/missing", Arc::new(|_| (404, "text/plain".into(), "no such page".into())));
    let report = crawl(&server.base_url(), opts()).await.unwrap();
    serde_json::to_value(AttackSurface::from_report(&report)).unwrap()
}

#[tokio::test]
async fn a_body_less_reload_and_a_completed_scan_report_different_provider_rows() {
    let server = FixtureServer::new().await;
    let requests = Arc::new(AtomicUsize::new(0));
    let counter = requests.clone();
    server.register_fallback(Arc::new(move |_| {
        counter.fetch_add(1, Ordering::SeqCst);
        (200, "text/html".into(), String::new())
    }));
    // 1. no secret fields at all
    let bodyless = serde_json::to_value(common::blank_surface(format!("{}/", server.base_url()))).unwrap();
    assert!(bodyless.get("secret_scanned_bodies").is_none() && bodyless.get("secret_findings").is_none());
    for rows in tables(&bodyless).await {
        assert_table(&rows, "unavailable", "unavailable", "unavailable");
    }
    let report: Value = serde_json::from_str(&cli_scan(env!("CARGO_BIN_EXE_evocrawl"), &bodyless, "json").await).unwrap();
    assert_eq!(scalar(&report), "unavailable");
    assert!(report["findings"].as_array().unwrap().iter().all(|f| f["kind"] != "secret: exposed"));
    assert_eq!(requests.load(Ordering::SeqCst), 0);

    // 2. a completed crawl that found nothing
    let crawled = clean_crawl_surface(&server).await;
    assert!(crawled["secret_scanned_bodies"].as_u64().unwrap() >= 3);
    assert!(crawled.get("secret_findings").is_none());
    requests.store(0, Ordering::SeqCst);
    // the fixture has no script: no literal extraction is recorded, and the entropy rule ran
    for rows in tables(&crawled).await {
        assert_table(&rows, "supported", "unavailable", "degraded");
    }
    let report: Value = serde_json::from_str(&cli_scan(env!("CARGO_BIN_EXE_evocrawl"), &crawled, "json").await).unwrap();
    assert_eq!(scalar(&report), "unavailable");
    assert!(report["findings"].as_array().unwrap().iter().all(|f| f["kind"] != "secret: exposed"));

    // 6. the feature-off reader still reads the surface and has no table
    if let Some(default_bin) = std::env::var_os("EVOCRAWL_DEFAULT_TEST_BIN") {
        let text = cli_scan(default_bin, &crawled, "json").await;
        assert!(!text.contains("secret_coverage_table"));
    }
}

#[tokio::test]
async fn a_crawl_whose_only_eligible_body_was_rejected_is_partial_and_unavailable() {
    // a raw listener: the seed page advertises more than the limit and sends nothing
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf).await;
                let head = format!("HTTP/1.1 200 X\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", MAX + 1);
                let _ = stream.write_all(head.as_bytes()).await;
                tokio::time::sleep(Duration::from_secs(30)).await;
            });
        }
    });
    let report = crawl(&format!("http://127.0.0.1:{port}/"), opts()).await.unwrap();
    let surface = serde_json::to_value(AttackSurface::from_report(&report)).unwrap();
    assert!(surface.get("secret_scanned_bodies").is_none());
    let mut ndjson = Vec::new();
    AttackSurface::from_report(&report).write_ndjson(&mut ndjson).unwrap();
    let meta: Value = serde_json::from_slice(ndjson.split(|b| *b == b'\n').next().unwrap()).unwrap();
    assert!(meta.get("secret_scanned_bodies").is_none(), "no scanned count in the NDJSON meta of a rejected-only crawl");
    let bin = env!("CARGO_BIN_EXE_evocrawl");
    let json: Value = serde_json::from_str(&cli_scan(bin, &surface, "json").await).unwrap();
    assert_eq!(scalar(&json), "partial_unavailable");
    let rows = rows_of_json(&json);
    for provider in PROVIDERS {
        assert_eq!(status(&rows, provider), "unavailable");
        let note = rows.iter().find(|r| r["capability"] == provider).unwrap()["note"].as_str().unwrap().to_owned();
        assert!(note.ends_with("; partial: a capture, size or finding limit stopped part of the examination"), "{provider}");
    }
}

#[tokio::test]
async fn a_withheld_seed_surface_with_a_body_scan_renders_supported_rows_in_all_formats() {
    let mut surface = common::blank_surface("[withheld]");
    surface.secret_scanned_bodies = 3;
    let report = evocrawl::detect::render_passive_surface(surface);
    assert_table(&rows_of_json(&serde_json::to_value(&report).unwrap()), "supported", "unavailable", "degraded");
    let mut ndjson = Vec::new();
    report.write_ndjson(&mut ndjson).unwrap();
    assert_table(&rows_of_ndjson(&String::from_utf8(ndjson).unwrap()), "supported", "unavailable", "degraded");
    assert_table(&rows_of_sarif(&evocrawl::detect::sarif::to_sarif(&report)), "supported", "unavailable", "degraded");
}

#[tokio::test]
async fn an_older_surface_with_findings_and_no_count_keeps_them_and_reports_unavailable_rows() {
    let server = FixtureServer::new().await;
    let value = ["ghp", "_", "Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op", "000009"].concat();
    let mut surface = serde_json::to_value(common::blank_surface(format!("{}/", server.base_url()))).unwrap();
    surface["secret_findings"] = json!([{"provider": "github", "source_kind": "inline_script", "url": format!("{}/", server.base_url()), "value": value}]);
    let report: Value = serde_json::from_str(&cli_scan(env!("CARGO_BIN_EXE_evocrawl"), &surface, "json").await).unwrap();
    assert!(report["findings"].as_array().unwrap().iter().any(|f| f["kind"] == "secret: exposed" && f["evidence"] == value.as_str()));
    assert_table(&rows_of_json(&report), "unavailable", "unavailable", "unavailable");
}
