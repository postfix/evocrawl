//! SLICE-6 (SECRET-08, BUILD-40): one report finding per credential with the complete set of typed
//! serving locations, merged across capture sources and equal-content URLs, within a bound that does
//! not depend on completion order. Every credential is synthetic and built at run time.
#![cfg(feature = "secretscan")]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::FixtureServer;
use evocrawl::crawl::{crawl, CrawlOptions};
use evocrawl::detect::findings::Severity;
use evocrawl::report::AttackSurface;
use serde_json::{json, Value};

fn opts(concurrency: usize, max_pages: usize, scope_hosts: Vec<String>) -> CrawlOptions {
    CrawlOptions {
        concurrency,
        max_depth: 2,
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

/// Every output of one passive scan of `surface`: scan JSON, scan NDJSON and SARIF.
struct Outputs {
    surface_json: Value,
    surface_ndjson: String,
    scan_json: Value,
    scan_ndjson: String,
    sarif: Value,
}

fn outputs(surface: AttackSurface) -> Outputs {
    let mut surface_ndjson = Vec::new();
    surface.write_ndjson(&mut surface_ndjson).unwrap();
    let surface_json = serde_json::to_value(&surface).unwrap();
    let report = evocrawl::detect::render_passive_surface(surface);
    let mut scan_ndjson = Vec::new();
    report.write_ndjson(&mut scan_ndjson).unwrap();
    Outputs {
        surface_json,
        surface_ndjson: String::from_utf8(surface_ndjson).unwrap(),
        scan_json: serde_json::to_value(&report).unwrap(),
        scan_ndjson: String::from_utf8(scan_ndjson).unwrap(),
        sarif: evocrawl::detect::sarif::to_sarif(&report),
    }
}

fn ndjson_records(text: &str, kind: &str) -> Vec<Value> {
    text.lines().map(|l| serde_json::from_str::<Value>(l).unwrap()).filter(|r| r["kind"] == kind).collect()
}

fn with_value<'a>(records: &'a [Value], field: &str, value: &str) -> &'a Value {
    records.iter().find(|r| r[field] == value || r[field].as_str().is_some_and(|s| s.starts_with(&format!("{value}\n")))).expect("record for the credential")
}

/// `(path, source_kind)` of the secondary locations of a surface record.
fn secondary(record: &Value) -> Vec<(String, String)> {
    record["locations"].as_array().map_or_else(Vec::new, |set| {
        set.iter().map(|l| (url::Url::parse(l["url"].as_str().unwrap()).unwrap().path().to_owned(), l["source_kind"].as_str().unwrap().to_owned())).collect()
    })
}

struct Fixture {
    main: FixtureServer,
    second: FixtureServer,
    t: String,
    t2: String,
    u: String,
}

async fn fixture() -> Fixture {
    let main = FixtureServer::new().await;
    let second = FixtureServer::new().await;
    let (t, t2, u) = (tok(1), tok(2), tok(3));
    serve(
        &main,
        "/",
        "text/html",
        format!(
            r#"<html><body><script>x("{t}");</script><script src="/app.js"></script><script src="/a/vendor.js"></script><script src="/b/vendor.js"></script><script src="/other.js"></script><script src="{}/lib.js"></script><a href="/api/config">c</a></body></html>"#,
            second.base_url().trim_end_matches('/')
        ),
    );
    serve(&main, "/app.js", "application/javascript", format!("foo(\"{t}\");"));
    serve(&main, "/api/config", "application/json", format!(r#"{{"key":"{t}"}}"#));
    for path in ["/a/vendor.js", "/b/vendor.js"] {
        serve(&main, path, "application/javascript", format!("var v = \"{t}\"; /* vendor */"));
    }
    serve(&main, "/other.js", "application/javascript", format!("foo(\"{t2}\");"));
    serve(&second, "/lib.js", "application/javascript", format!("foo(\"{u}\");"));
    Fixture { main, second, t, t2, u }
}

#[tokio::test]
async fn one_credential_served_from_many_places_is_one_finding_with_every_location() {
    let f = fixture().await;
    let scope = vec![format!("127.0.0.1:{}", f.second.port())];
    let report = crawl(&f.main.base_url(), opts(2, 50, scope)).await.unwrap();
    let out = outputs(AttackSurface::from_report(&report));
    // surface JSON: one record for T, primary at `/` inline, four typed secondary locations
    let findings = out.surface_json["secret_findings"].as_array().unwrap().clone();
    assert_eq!(findings.iter().filter(|r| r["value"] == f.t.as_str()).count(), 1, "T is reported once");
    let t = with_value(&findings, "value", &f.t);
    assert_eq!((url::Url::parse(t["url"].as_str().unwrap()).unwrap().path(), t["source_kind"].as_str().unwrap()), ("/", "inline_script"));
    let mut expected = vec![
        ("/a/vendor.js".to_owned(), "external_bundle".to_owned()),
        ("/b/vendor.js".to_owned(), "external_bundle".to_owned()),
        ("/app.js".to_owned(), "external_bundle".to_owned()),
        ("/api/config".to_owned(), "api_json".to_owned()),
    ];
    let mut got = secondary(t);
    got.sort();
    expected.sort();
    assert_eq!(got, expected, "the secondary locations of T");
    // surface NDJSON carries the same record
    let records = ndjson_records(&out.surface_ndjson, "secret_finding");
    assert_eq!(with_value(&records, "value", &f.t)["locations"], t["locations"]);
    // T' differs by one character: its own finding, one location
    assert!(with_value(&findings, "value", &f.t2).get("locations").is_none());
    // U is served by another authority: third party, surface severity High, scan severity Medium
    let u = with_value(&findings, "value", &f.u);
    assert_eq!((u["third_party"].clone(), u["severity"].clone()), (json!(true), serde_json::to_value(Severity::High).unwrap()));
    let scan = out.scan_json["findings"].as_array().unwrap().clone();
    assert_eq!(with_value(&scan, "evidence", &f.u)["severity"], serde_json::to_value(Severity::Medium).unwrap());
    assert_eq!(with_value(&scan, "evidence", &f.t)["severity"], serde_json::to_value(Severity::High).unwrap());
    // scan JSON, scan NDJSON and SARIF: the payload counts, the evidence line parses to the set
    let line = format!("{}\nalso served at: ", f.t);
    let check = |evidence: &str, payload: &str| {
        assert_eq!(payload, "github credential in inline script and 4 more locations");
        let set: Value = serde_json::from_str(evidence.strip_prefix(&line).expect("the evidence line")).unwrap();
        assert_eq!(set, t["locations"]);
    };
    let one = with_value(&scan, "evidence", &f.t);
    check(one["evidence"].as_str().unwrap(), one["payload"].as_str().unwrap());
    let nd = ndjson_records(&out.scan_ndjson, "finding");
    let one = with_value(&nd, "evidence", &f.t);
    assert_eq!(one["finding_kind"], "secret: exposed");
    check(one["evidence"].as_str().unwrap(), one["payload"].as_str().unwrap());
    let results = out.sarif["runs"][0]["results"].as_array().unwrap();
    let result = results.iter().find(|r| r["message"]["text"].as_str().unwrap().contains(&line)).expect("the SARIF result of T");
    assert_eq!(result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], f.main.base_url().trim_end_matches('/'));
    assert!(result["message"]["text"].as_str().unwrap().contains("/api/config"));
    // a single-location credential keeps its value as the whole evidence
    assert_eq!(with_value(&scan, "evidence", &f.t2)["evidence"], f.t2.as_str());
}

#[tokio::test]
async fn a_legacy_surface_without_the_new_keys_renders_one_location() {
    let value = tok(9);
    let mut surface = serde_json::to_value(common::blank_surface("http://127.0.0.1:1/")).unwrap();
    surface["secret_findings"] = json!([{"provider": "github", "source_kind": "inline_script", "url": "http://127.0.0.1:1/", "value": value}]);
    let surface: AttackSurface = serde_json::from_value(surface).unwrap();
    let out = outputs(surface);
    let finding = &out.scan_json["findings"][0];
    assert_eq!(finding["evidence"], value.as_str());
    assert_eq!(finding["payload"], "github credential in inline script");
}

#[tokio::test]
async fn a_serving_location_that_holds_another_credential_is_withheld_alone() {
    let main = FixtureServer::new().await;
    let (t, other) = (tok(1), tok(2));
    serve(&main, "/", "text/html", format!(r#"<script src="/app.js"></script><script src="/leak/{other}.js"></script><script src="/other.js"></script>"#));
    serve(&main, "/app.js", "application/javascript", format!("foo(\"{t}\");"));
    serve(&main, &format!("/leak/{other}.js"), "application/javascript", format!("foo(\"{t}\");"));
    serve(&main, "/other.js", "application/javascript", format!("foo(\"{other}\");"));
    let report = crawl(&main.base_url(), opts(2, 50, Vec::new())).await.unwrap();
    let out = outputs(AttackSurface::from_report(&report));
    let findings = out.surface_json["secret_findings"].as_array().unwrap().clone();
    let record = with_value(&findings, "value", &t);
    let urls: Vec<String> = std::iter::once(record["url"].clone()).chain(record["locations"].as_array().unwrap().iter().map(|l| l["url"].clone())).map(|u| u.as_str().unwrap().to_owned()).collect();
    assert_eq!(urls.len(), 2);
    assert!(urls.iter().any(|u| u == "https://redacted.invalid/"), "the location with the other credential is withheld");
    assert!(urls.iter().all(|u| !u.contains(&other)));
    // the scan evidence is built from the withheld locations
    let scan = out.scan_json["findings"].as_array().unwrap().clone();
    let evidence = with_value(&scan, "evidence", &t)["evidence"].as_str().unwrap().to_owned();
    assert!(!evidence.contains(&format!("/leak/{other}")) && evidence.contains("https://redacted.invalid/"));
}

/// A fixture of 300 bundles that each serve the same 8 tokens and 2 tokens of their own, under long
/// addresses (so that the aggregate bound is reached).
async fn stress_server() -> (FixtureServer, usize) {
    let server = FixtureServer::new().await;
    let shared: Vec<String> = (0..8).map(|n| tok(900 + n)).collect();
    let name = "vendor-chunk-".repeat(10);
    let page: String = (0..300).map(|n| format!(r#"<script src="/bundles/{n:04}/{name}.js"></script>"#)).collect();
    serve(&server, "/", "text/html", page);
    let shared2 = shared.clone();
    server.register_fallback(Arc::new(move |req| {
        let n: u32 = req.path.split('/').nth(2).and_then(|s| s.parse().ok()).unwrap_or(0);
        let own = [tok(10_000 + n * 2), tok(10_000 + n * 2 + 1)];
        let body: String = shared2.iter().chain(own.iter()).map(|t| format!("f(\"{t}\");")).collect();
        (200, "application/javascript".into(), body)
    }));
    (server, shared.len())
}

async fn stress(server: &FixtureServer, concurrency: usize) -> AttackSurface {
    let report = crawl(&server.base_url(), opts(concurrency, 400, Vec::new())).await.unwrap();
    AttackSurface::from_report(&report)
}

#[tokio::test]
async fn three_hundred_bundles_stay_within_the_bound_whatever_the_concurrency() {
    let (server, shared) = stress_server().await;
    let one = stress(&server, 1).await;
    let eight = stress(&server, 8).await;
    assert!(one.secret_findings == eight.secret_findings, "the retained set does not depend on the order of completion");
    assert_eq!(serde_json::to_value(&one).unwrap()["secret_coverage"], "partial");
    let retained = &one.secret_findings;
    // the byte cost of a record, by its documented formula
    let cost: usize = retained
        .iter()
        .map(|f| {
            std::mem::size_of::<evocrawl::secretscan::SecretFinding>() + f.provider.len() + f.value.expose().len() + f.url.len()
                + f.locations.iter().map(|l| std::mem::size_of::<evocrawl::secretscan::SecretLocation>() + l.url.len()).sum::<usize>()
        })
        .sum();
    assert!(cost <= 512 * 1024, "retained cost is within the aggregate bound");
    let identities: std::collections::HashSet<(&str, &str)> = retained.iter().map(|f| (f.provider.as_str(), f.value.expose())).collect();
    assert_eq!(identities.len(), retained.len(), "one record per credential");
    assert!(retained.len() > shared, "the shared tokens and some of the unique ones are retained");
    for f in retained {
        assert_eq!(f.value.expose().len(), 40, "an admitted value is complete");
        assert!(f.all_locations().iter().all(|l| l.url.contains("/bundles/") && l.url.ends_with(".js")), "an admitted location is complete");
    }
    let out = outputs(one);
    let sizes = [
        out.surface_json.to_string().len(),
        out.surface_ndjson.len(),
        out.scan_json.to_string().len(),
        out.scan_ndjson.len(),
        out.sarif.to_string().len(),
    ];
    assert!(sizes.iter().all(|s| *s <= 4 << 20), "every output stays within 4 MiB: {sizes:?}");
}

fn redirect(server: &FixtureServer, path: &str, to: String) {
    server.register_raw(path, Arc::new(move |_| (302, vec![("Location".to_owned(), to.clone())], String::new())));
}

/// `(third_party, scan severity)` of the finding of `value` in a crawl of `seed`.
async fn party_of(seed: &str, concurrency: usize, scope: Vec<String>, value: &str) -> (bool, Value) {
    let report = crawl(seed, opts(concurrency, 50, scope)).await.unwrap();
    let out = outputs(AttackSurface::from_report(&report));
    let findings = out.surface_json["secret_findings"].as_array().unwrap().clone();
    let record = with_value(&findings, "value", value);
    let scan = out.scan_json["findings"].as_array().unwrap().clone();
    (record["third_party"] == json!(true), with_value(&scan, "evidence", value)["severity"].clone())
}

#[tokio::test]
async fn a_redirected_seed_keeps_its_own_bundle_first_party() {
    let typed = FixtureServer::new().await;
    let site = FixtureServer::new().await;
    let t = tok(1);
    serve(&site, "/", "text/html", r#"<script src="/app.js"></script>"#.into());
    serve(&site, "/app.js", "application/javascript", format!("foo(\"{t}\");"));
    let at = site.base_url();
    redirect(&typed, "/", format!("{at}/step"));
    redirect(&site, "/step", format!("{at}/"));
    let scope = vec![format!("127.0.0.1:{}", site.port())];
    let high = serde_json::to_value(Severity::High).unwrap();
    for concurrency in [1, 8] {
        let direct = party_of(&at, concurrency, Vec::new(), &t).await;
        assert_eq!(direct, (false, high.clone()));
        let redirected = party_of(&typed.base_url(), concurrency, scope.clone(), &t).await;
        assert_eq!(redirected, direct, "concurrency {concurrency}");
    }
}

#[tokio::test]
async fn a_redirect_from_a_link_does_not_make_its_target_first_party() {
    let main = FixtureServer::new().await;
    let other = FixtureServer::new().await;
    let t = tok(1);
    serve(&main, "/", "text/html", r#"<a href="/out">o</a>"#.into());
    redirect(&main, "/out", format!("{}/lib.js", other.base_url()));
    serve(&other, "/lib.js", "application/javascript", format!("foo(\"{t}\");"));
    let scope = vec![format!("127.0.0.1:{}", other.port())];
    let medium = serde_json::to_value(Severity::Medium).unwrap();
    assert_eq!(party_of(&main.base_url(), 2, scope, &t).await, (true, medium));
}
