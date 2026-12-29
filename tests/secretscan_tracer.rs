//! Slice 1 tracer bullet (secret-exposure-detection): a credential planted in an inline script is
//! found during the crawl and appears VERBATIM in the SARIF report, while never appearing in the
//! request snapshot or in any `Debug` render.
//!
//! The headline control is INVERTED from the original SECRET-02 requirement: it asserts the report
//! CONTAINS the credential (2026-09-07 product decision), not that it is redacted. The two leak
//! controls guard the channels that decision did NOT move — the request snapshot and debug output.
//!
//! Every credential here is synthetic fixture data, never a real key.
#![cfg(feature = "secretscan")]

mod common;

use std::sync::Arc;

use common::FixtureServer;
use evocrawl::crawl::{crawl, CrawlOptions};
use evocrawl::detect::harness::{Identity, ScanConfig};
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::scope::Scope;
use std::sync::atomic::AtomicUsize;
use evocrawl::detect::{run_scan, sarif, DetectorRegistry};
use evocrawl::report::AttackSurface;

/// Synthetic GitHub-PAT-shaped token: `ghp_` + exactly 36 base62 chars. NOT a real credential.
const PLANTED: &str = "ghp_0123456789abcdefghij0123456789abcdEF";

fn opts() -> CrawlOptions {
    CrawlOptions {
        concurrency: 2,
        max_depth: 1,
        max_pages: 10,
        crawl_timeout: None,
        request_timeout: std::time::Duration::from_secs(5),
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
        relogin_backoff: std::time::Duration::from_millis(1),
        relogin_markers: Vec::new(),
        ladder: evocrawl::ladder::LadderConfig::default(),
        evo: None,
        deployment_id: None,
    }
}

/// Crawl a fixture whose landing page embeds the planted token in an inline `<script>`, then scan
/// the resulting surface. Returns the SARIF value and the whole scan report for assertion.
async fn crawl_scan() -> (serde_json::Value, evocrawl::detect::ScanReport) {
    let server = FixtureServer::new().await;
    let page = format!(
        "<!doctype html><html><body><script>const API_KEY = \"{PLANTED}\";</script></body></html>"
    );
    server.register(
        "/",
        Arc::new(move |_req| (200, "text/html".to_string(), page.clone())),
    );

    let report = crawl(&server.base_url(), opts()).await.expect("crawl");
    // The passive scan ran during the crawl; the surface now carries the finding.
    assert!(
        !report.secret_findings.is_empty(),
        "the in-crawl scan found no planted credential"
    );

    let surface = AttackSurface::from_report(&report);
    let seed = url::Url::parse(&server.base_url()).unwrap();
    let config = Arc::new(ScanConfig {
        scope: Scope::new(&seed, &[], &[], &[]),
        allow_destructive: false,
        destructive_blocklist: vec![],
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(1000)),
        budget_max: 1000,
    });
    let identity = Arc::new(Identity::anonymous().unwrap());
    let scan = run_scan(surface, DetectorRegistry::default(), config, identity)
        .await
        .expect("scan");
    let sarif = sarif::to_sarif(&scan);
    (sarif, scan)
}

/// The inverted headline control: the credential appears verbatim in the SARIF message.
#[tokio::test]
async fn sarif_contains_the_credential() {
    let (sarif, _scan) = crawl_scan().await;
    let text = serde_json::to_string(&sarif).unwrap();
    assert!(
        text.contains(PLANTED),
        "SARIF does not carry the credential verbatim — triage cannot revoke it from the report"
    );
    // And it is attached to an secret: exposed rule, not smuggled into some unrelated field.
    assert!(text.contains("secret: exposed"), "no secret: exposed rule in SARIF");
}

#[tokio::test]
async fn json_and_ndjson_contain_the_credential() {
    let (_, scan) = crawl_scan().await;
    let json = serde_json::to_value(&scan).unwrap();
    assert!(json["findings"].as_array().unwrap().iter().any(|finding| {
        finding["kind"] == "secret: exposed" && finding["confidence"] == "tentative" && finding["evidence"] == PLANTED
    }));

    let mut ndjson = Vec::new();
    scan.write_ndjson(&mut ndjson).unwrap();
    assert!(String::from_utf8(ndjson).unwrap().lines().any(|line| {
        let record: serde_json::Value = serde_json::from_str(line).unwrap();
        record["kind"] == "finding" && record["finding_kind"] == "secret: exposed" && record["evidence"] == PLANTED
    }));
}

#[tokio::test]
async fn surface_ndjson_contains_the_credential() {
    let (_, scan) = crawl_scan().await;
    let mut ndjson = Vec::new();
    scan.surface.write_ndjson(&mut ndjson).unwrap();
    assert!(String::from_utf8(ndjson).unwrap().lines().any(|line| {
        let record: serde_json::Value = serde_json::from_str(line).unwrap();
        record["kind"] == "secret_finding" && record["value"] == PLANTED
    }));
}

/// Leak control 1: the reproducible request snapshot never carries the credential.
#[tokio::test]
async fn request_snapshot_never_contains_the_credential() {
    let (_sarif, scan) = crawl_scan().await;
    let secret = scan
        .findings
        .iter()
        .find(|f| f.kind == "secret: exposed")
        .expect("an secret: exposed finding");
    let req = serde_json::to_string(&secret.request).unwrap();
    assert!(
        !req.contains(PLANTED),
        "the credential leaked into the request snapshot"
    );
}

/// Leak control 2: no `Debug` render of a finding carrying the credential prints it.
#[tokio::test]
async fn debug_never_prints_the_credential() {
    let (_sarif, scan) = crawl_scan().await;
    let sf = &scan.surface.secret_findings[0];
    let dbg = format!("{sf:?}");
    assert!(
        !dbg.contains(PLANTED),
        "SecretFinding Debug leaked the credential into a log-reachable channel"
    );
    assert!(dbg.contains("redacted"), "expected a redacted marker in Debug");
    assert!(!format!("{scan:?}").contains(PLANTED), "ScanReport Debug leaked the credential");
}

const REJECTED: &str = "ghp_QRSTUVWXYZqrstuvwxyzQRSTUVqrstuvwXYZ";

fn assert_confined(mut surface: serde_json::Value, secret: &str) {
    for finding in surface["secret_findings"].as_array_mut().into_iter().flatten() {
        finding.as_object_mut().unwrap().remove("value");
        finding.as_object_mut().unwrap().remove("url");
    }
    for finding in surface["findings"].as_array_mut().into_iter().flatten() {
        if finding["kind"] == "secret: exposed" {
            finding.as_object_mut().unwrap().remove("evidence");
        }
    }
    assert!(!surface.to_string().contains(secret), "ordinary report metadata disclosed a credential");
}

#[test]
fn partial_finding_location_is_confined_after_reload() {
    use evocrawl::detect::render_passive_surface;
    use evocrawl::secretscan::{scan_body, SourceKind};

    let mut surface: AttackSurface = serde_json::from_value(serde_json::json!({
        "seed": "[withheld]", "stopped_reason": "completed",
        "pages": [], "forms": [], "endpoints": [], "discovered_endpoints": [],
        "secret_coverage": "partial"
    })).unwrap();
    surface.secret_findings = scan_body(
        PLANTED,
        &format!("https://example.invalid/{REJECTED}"),
        SourceKind::InlineScript,
    );
    let safe = "https://example.invalid/safe%20path";
    surface.secret_findings.extend(scan_body(PLANTED, safe, SourceKind::InlineScript));
    let serialized = serde_json::to_string(&surface).unwrap();
    let scan = render_passive_surface(serde_json::from_str(&serialized).unwrap());
    assert_eq!(scan.surface.secret_findings[1].url, safe);
    let mut ndjson = Vec::new();
    scan.write_ndjson(&mut ndjson).unwrap();
    let json = serde_json::to_string(&scan).unwrap();
    let ndjson = String::from_utf8(ndjson).unwrap();
    assert!(json.contains(safe) && ndjson.contains(safe));
    for output in [json, ndjson, serde_json::to_string(&sarif::to_sarif(&scan)).unwrap()] {
        assert!(output.contains(PLANTED));
        assert!(!output.contains(REJECTED), "rejected value leaked into output");
    }
}

#[test]
fn complete_locations_respect_encoding_and_record_ownership() {
    use evocrawl::secretscan::{scan_body, SourceKind};

    let safe = "https://example.invalid/safe%20path";
    let mut surface: AttackSurface = serde_json::from_value(serde_json::json!({
        "seed": safe, "stopped_reason": "completed",
        "pages": [], "forms": [], "endpoints": [], "discovered_endpoints": []
    })).unwrap();
    let own = format!("https://example.invalid/{PLANTED}");
    let other = format!("https://example.invalid/%67{}", &REJECTED[1..]);
    for location in [&own, &other, "https://example.invalid/%zz", safe] {
        surface.secret_findings.extend(scan_body(PLANTED, location, SourceKind::InlineScript));
    }
    surface.secret_findings.extend(scan_body(REJECTED, safe, SourceKind::InlineScript));
    surface.redact_secret_locations();

    let locations: Vec<_> = surface.secret_findings.iter().map(|finding| finding.url.as_str()).collect();
    let marker = "https://redacted.invalid/";
    assert!(surface.seed == safe, "benign encoded seed was withheld");
    let expected = [own.as_str(), marker, marker, safe, safe];
    assert!(locations == expected, "finding locations violated ownership or encoding rules");

    let scan = evocrawl::detect::render_passive_surface(surface);
    let json = serde_json::to_value(&scan).unwrap();
    for (finding, url) in json["secret_findings"].as_array().unwrap().iter().zip(expected) {
        assert!(finding["url"] == url, "unexpected JSON finding location");
    }
    let mut ndjson = Vec::new();
    scan.write_ndjson(&mut ndjson).unwrap();
    let records: Vec<serde_json::Value> = std::str::from_utf8(&ndjson).unwrap().lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .filter(|line: &serde_json::Value| line["kind"] == "secret_finding")
        .collect();
    assert_eq!(records.len(), expected.len());
    for (finding, url) in records.iter().zip(expected) {
        assert!(finding["url"] == url, "unexpected NDJSON finding location");
    }
    let mut sarif = sarif::to_sarif(&scan);
    let results = sarif["runs"][0]["results"].as_array_mut().unwrap();
    assert_eq!(results.len(), expected.len());
    for result in results {
        result.as_object_mut().unwrap().remove("message");
    }
    let ordinary_sarif = sarif.to_string();
    assert!(!ordinary_sarif.contains(PLANTED) && !ordinary_sarif.contains(REJECTED));
    assert!(!ordinary_sarif.contains(&other), "encoded overlap reached SARIF");
}

#[test]
fn retained_secret_labels_confine_debug() {
    use evocrawl::detect::render_passive_surface;
    use evocrawl::secretscan::{scan_body, SourceKind};
    let mut surface: AttackSurface = serde_json::from_value(serde_json::json!({
        "seed": "[withheld]", "stopped_reason": "completed",
        "pages": [], "forms": [], "endpoints": [], "discovered_endpoints": []
    })).unwrap();
    surface.secret_findings = scan_body(PLANTED, "https://example.invalid/", SourceKind::InlineScript);
    let mut finding = render_passive_surface(surface).findings.remove(0);
    for label in ["secret: exposed", "exposed-secret"] {
        finding.kind = label.to_owned();
        assert!(!format!("{finding:?}").contains(PLANTED), "secret finding leaked to Debug");
    }
    finding.kind = "ordinary".to_owned();
    finding.evidence = "ordinary evidence".to_owned();
    assert!(format!("{finding:?}").contains("ordinary evidence"));
}

#[test]
fn form_attribute_projection_confines_normalized_matches() {
    use evocrawl::secretscan::{scan_body, Coverage, SourceKind};
    use evocrawl::surface::{Form, Input, PageForm};

    let mut surface: AttackSurface = serde_json::from_value(serde_json::json!({
        "seed": "https://example.invalid/", "stopped_reason": "completed",
        "pages": [], "forms": [], "endpoints": [], "discovered_endpoints": []
    })).unwrap();
    surface.secret_findings = scan_body(PLANTED, &surface.seed, SourceKind::InlineScript);
    for (method, enctype, kind) in [
        ("POST".to_owned(), "multipart/form-data".to_owned(), "text".to_owned()),
        (PLANTED.to_ascii_uppercase(), PLANTED.to_ascii_lowercase(), PLANTED.to_ascii_lowercase()),
    ] {
        // the address of the page is one allocation, shared by the page and its action
        let page: std::sync::Arc<str> = surface.seed.clone().into();
        surface.forms.push(PageForm {
            url: page.clone(),
            form: Form {
                method, enctype: Some(enctype), action: page,
                inputs: vec![Input { name: "field".to_owned(), kind, value: None, placeholder: None }],
            },
        });
    }

    let mut complete = surface.clone();
    complete.redact_secret_locations();
    assert_eq!(complete.forms[0], surface.forms[0]);
    assert_eq!(complete.secret_findings[0].url, surface.seed);

    surface.secret_coverage = Coverage::Partial;
    surface.redact_secret_locations();
    for form in complete.forms[1..].iter().chain(&surface.forms) {
        let marker = "https://redacted.invalid/";
        assert_eq!(form.form.method, marker);
        assert_eq!(form.form.enctype.as_deref(), Some(marker));
        assert_eq!(form.form.inputs[0].kind, marker);
    }
}

async fn crawl_overlap(partial: bool) {
    use std::sync::atomic::Ordering;
    let server = FixtureServer::new().await;
    let requests = Arc::new(AtomicUsize::new(0));
    let seed_match = if partial { REJECTED } else { PLANTED };
    let seed = format!("{}/?seed={seed_match}", server.base_url());
    let redirect_path = format!("/destination/{seed_match}");
    let body = if partial {
        format!("<script>{} {REJECTED}</script>", format!("{PLANTED} ").repeat(300))
    } else {
        format!("<script>{PLANTED}</script><form action='/submit/{PLANTED}'></form><a href='/safe'>safe</a>")
    };
    let landing = redirect_path.clone();
    let seed_requests = requests.clone();
    server.register_raw("/", Arc::new(move |request| {
        assert!(request.query.contains(seed_match));
        seed_requests.fetch_add(1, Ordering::SeqCst);
        (302, vec![("Location".to_owned(), landing.clone())], String::new())
    }));
    let destination_requests = requests.clone();
    server.register(&redirect_path, Arc::new(move |_| {
        destination_requests.fetch_add(1, Ordering::SeqCst);
        (200, "text/html".to_owned(), body.clone())
    }));

    let report = crawl(&seed, opts()).await.expect("crawl");
    assert!(requests.load(Ordering::SeqCst) >= 2, "seed and redirect should receive requests");
    assert!(report.was_fetched(&format!("{}{redirect_path}", server.base_url())));
    assert!(!format!("{report:?}").contains(seed_match));
    let surface = AttackSurface::from_report(&report);
    let json = serde_json::to_value(&surface).unwrap();
    assert!(json["seed"] == "[withheld]");
    assert!(json["secret_findings"][0]["value"] == PLANTED);
    assert_confined(json.clone(), seed_match);
    if partial {
        assert!(json["secret_coverage"] == "partial");
        assert!(!serde_json::to_string(&report).unwrap().contains(REJECTED));
        assert!(json["secret_findings"][0]["url"] == "https://redacted.invalid/");
        assert!(json["pages"][0]["url"] == "https://redacted.invalid/");
        assert!(!json.to_string().contains(REJECTED));
    } else {
        assert!(surface.pages.iter().any(|page| page.url == format!("{}/safe", server.base_url())));
    }

    let scratch = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(".scratch/test-tmp");
    std::fs::create_dir_all(&scratch).unwrap();
    let path = scratch.join(format!("tracer-reload-{}-{partial}.json", std::process::id()));
    let cli_path = path.with_extension("crawl.json");
    let cli = tokio::process::Command::new(env!("CARGO_BIN_EXE_evocrawl"))
        .arg("crawl").arg(&seed).arg("-o").arg(&cli_path)
        .env("RUST_LOG", "info").output().await.unwrap();
    assert!(cli.status.success(), "feature-enabled CLI crawl failed");
    assert!(!String::from_utf8_lossy(&cli.stderr).contains(seed_match));
    assert!(!String::from_utf8_lossy(&cli.stdout).contains(seed_match));
    let cli_surface: serde_json::Value = serde_json::from_slice(&std::fs::read(&cli_path).unwrap()).unwrap();
    std::fs::remove_file(cli_path).unwrap();
    assert!(cli_surface["seed"] == "[withheld]");
    assert_confined(cli_surface, seed_match);
    std::fs::write(&path, serde_json::to_vec(&surface).unwrap()).unwrap();
    requests.store(0, Ordering::SeqCst);
    let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_evocrawl"))
        .arg("scan").arg(&path).output().await.unwrap();
    if let Some(default_bin) = std::env::var_os("EVOCRAWL_DEFAULT_TEST_BIN") {
        let default = tokio::process::Command::new(default_bin)
            .arg("scan").arg(&path).output().await.unwrap();
        assert!(!default.status.success(), "feature-off reader accepted a withheld seed");
        assert!(String::from_utf8_lossy(&default.stderr).contains("relative URL"));
        assert_eq!(requests.load(Ordering::SeqCst), 0);
    }
    std::fs::remove_file(path).unwrap();
    assert!(output.status.success(), "feature-enabled reload failed");
    assert_eq!(requests.load(Ordering::SeqCst), 0);
    assert!(!String::from_utf8_lossy(&output.stderr).contains(seed_match));
    let scan: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(scan["seed"] == "[withheld]");
    assert!(scan["findings"][0]["evidence"] == PLANTED);
    assert!(scan["secret_coverage"] == if partial { "partial_unavailable" } else { "unavailable" });
    assert_confined(scan, seed_match);
}

#[tokio::test]
async fn overlapping_seed_and_redirect_render_passively() {
    crawl_overlap(false).await;
}

#[tokio::test]
async fn worker_loss_redacts_locations_and_renders_passively() {
    crawl_overlap(true).await;
}

#[tokio::test]
async fn unmatched_valid_seed_remains_operational() {
    let server = FixtureServer::new().await;
    let seed = format!("{}/safe", server.base_url());
    let crawl_report = crawl(&seed, opts()).await.expect("crawl");
    let surface = AttackSurface::from_report(&crawl_report);
    assert!(surface.secret_findings.is_empty());
    assert!(surface.seed == seed);
    assert!(surface.pages.iter().any(|page| page.url == seed));

    let scratch = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(".scratch/test-tmp");
    std::fs::create_dir_all(&scratch).unwrap();
    let path = scratch.join(format!("tracer-valid-{}.json", std::process::id()));
    std::fs::write(&path, serde_json::to_vec(&surface).unwrap()).unwrap();
    let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_evocrawl"))
        .arg("scan").arg(&path).output().await.unwrap();
    std::fs::remove_file(path).unwrap();
    assert!(output.status.success(), "valid-seed scan failed");
    let scan: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(scan["seed"] == seed);
    assert!(scan["secret_coverage"] == "unavailable");
}

#[tokio::test]
async fn aggregate_loss_redacts_unretained_match_locations() {
    let server = FixtureServer::new().await;
    let seed = format!("{}/?seed={REJECTED}", server.base_url());
    let pages = (0..20).map(|i| format!("<a href='/page{i:02}'>page</a>")).collect::<String>();
    let index = format!("{pages}<a href='/unretained-match'>last</a>");
    server.register("/", Arc::new(move |_| (200, "text/html".into(), index.clone())));
    // each page plants its own 200 distinct tokens (page 0 also plants PLANTED), so cross-URL merge
    // cannot collapse them: together they exceed the aggregate bound and the last page loses its match
    for i in 0..20 {
        let tokens: String = (0..200).map(|j| format!("ghp_{:05}abcdefghijklmnopqrstuvwxyzABCDE ", i * 1000 + j)).collect();
        let body = format!("<script>{}{tokens}</script>", if i == 0 { format!("{PLANTED} ") } else { String::new() });
        server.register(&format!("/page{i:02}"), Arc::new(move |_| (200, "text/html".into(), body.clone())));
    }
    server.register("/unretained-match", Arc::new(|_| (200, "text/html".into(), format!("<script>{REJECTED}</script>"))));

    let mut options = opts();
    options.max_pages = 24;
    let report = crawl(&seed, options).await.unwrap();
    assert!(report.was_fetched(&format!("{}/unretained-match", server.base_url())));
    assert!(report.secret_findings.iter().any(|finding| finding.value.expose() == PLANTED));
    assert!(report.secret_findings.iter().all(|finding| finding.value.expose() != REJECTED));
    let value = serde_json::to_value(&report).unwrap();
    assert!(value["secret_coverage"] == "partial");
    assert!(value["seed"] == "[withheld]");
    assert!(!value.to_string().contains(REJECTED));
    let scan = evocrawl::detect::render_passive_surface(AttackSurface::from_report(&report));
    let value = serde_json::to_value(&scan).unwrap();
    assert!(value["secret_coverage"] == "partial_unavailable");
    assert!(!value.to_string().contains(REJECTED));
    assert!(!format!("{scan:?}").contains(REJECTED));
}
