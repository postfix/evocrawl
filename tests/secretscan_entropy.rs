//! SLICE-7 (SECRET-05): the entropy heuristic over named script and JSON values, and the curated
//! false-positive fixture. Every value here is synthetic; assertions use fixed messages so a failure
//! never prints a value.
#![cfg(feature = "secretscan")]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::FixtureServer;
use evocrawl::crawl::{crawl, CrawlOptions};
use evocrawl::detect::findings::{Confidence, Severity};
use evocrawl::report::AttackSurface;
use serde_json::{json, Value};

fn opts() -> CrawlOptions {
    CrawlOptions {
        concurrency: 2,
        max_depth: 2,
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

fn serve(server: &FixtureServer, path: &str, content_type: &'static str, body: String) {
    server.register(path, Arc::new(move |_| (200, content_type.into(), body.clone())));
}

/// 32 distinct base64 characters each: 5.0 bits per byte, no benign shape.
const NAMED_JS: &str = "Zq8Lm2Vx9Rt4Yk7Pn3Wd6Hs1Bc5Fg0Ja";
const NAMED_JSON: &str = "Kp4Xw7Rb2Nz9Qd5Mv8Cj3Ht6Ly1Sf0Ge";
const UNNAMED_JS: &str = "Tx5Bn8Wq2Lk7Vr4Dm9Zc3Hs6Yf1Pg0Ja";
const UNNAMED_JSON: &str = "Gd3Fs8Xq5Ln2Vb9Rm4Zt7Kc6Hw1Yp0Je";

/// All five formats of one surface: surface JSON, surface NDJSON, scan JSON, scan NDJSON, SARIF.
fn five(surface: AttackSurface) -> [String; 5] {
    let mut nd = Vec::new();
    surface.write_ndjson(&mut nd).unwrap();
    let surface_json = serde_json::to_string(&surface).unwrap();
    let report = evocrawl::detect::render_passive_surface(surface);
    let mut scan_nd = Vec::new();
    report.write_ndjson(&mut scan_nd).unwrap();
    [
        surface_json,
        String::from_utf8(nd).unwrap(),
        serde_json::to_string(&report).unwrap(),
        String::from_utf8(scan_nd).unwrap(),
        evocrawl::detect::sarif::to_sarif(&report).to_string(),
    ]
}

async fn crawl_surface(server: &FixtureServer) -> AttackSurface {
    let report = crawl(&server.base_url(), opts()).await.unwrap();
    AttackSurface::from_report(&report)
}

#[tokio::test]
async fn a_named_high_entropy_value_is_a_tentative_medium_finding_in_all_five_formats() {
    let server = FixtureServer::new().await;
    serve(&server, "/", "text/html", r#"<script src="/app.js"></script><a href="/api/data">d</a>"#.into());
    serve(&server, "/app.js", "application/javascript", format!("const clientSecret = \"{NAMED_JS}\";\nconst label = \"{UNNAMED_JS}\";\nfoo(\"{UNNAMED_JS}\");\n"));
    serve(&server, "/api/data", "application/json", format!(r#"{{"clientSecret":"{NAMED_JSON}","label":"{UNNAMED_JSON}","list":["{UNNAMED_JSON}"]}}"#));
    let surface = crawl_surface(&server).await;
    // never Firm, and exactly the two named values
    assert!(surface.secret_findings.iter().all(|f| f.confidence != Confidence::Firm), "no entropy finding is ever Firm");
    let mut values: Vec<&str> = surface.secret_findings.iter().map(|f| f.value.expose()).collect();
    values.sort_unstable();
    let mut expected = [NAMED_JS, NAMED_JSON];
    expected.sort_unstable();
    assert_eq!(values, expected, "the named values only");
    assert!(surface.secret_findings.iter().all(|f| f.provider == "entropy" && f.confidence == Confidence::Tentative && f.severity == Severity::Medium));
    let outputs = five(surface);
    for (index, text) in outputs.iter().enumerate() {
        for value in [NAMED_JS, NAMED_JSON] {
            assert!(text.contains(value), "format {index} reports a named value");
        }
        for value in [UNNAMED_JS, UNNAMED_JSON] {
            assert!(!text.contains(value), "format {index} reports an unnamed value");
        }
    }
    // the contexts are named values, in the surface and as scan findings of the entropy provider
    let surface_json: Value = serde_json::from_str(&outputs[0]).unwrap();
    assert!(surface_json["secret_findings"].as_array().unwrap().iter().all(|f| f["context"] == "named_value"));
    let scan: Value = serde_json::from_str(&outputs[2]).unwrap();
    for f in scan["findings"].as_array().unwrap() {
        assert_eq!((f["param"].as_str(), f["kind"].as_str(), f["confidence"].as_str()), (Some("entropy"), Some("secret: exposed"), Some("tentative")));
        assert_eq!(f["severity"], serde_json::to_value(Severity::Medium).unwrap());
    }
    // no wording of liveness or validity outside the value fields
    let sarif: Value = serde_json::from_str(&outputs[4]).unwrap();
    for f in scan["findings"].as_array().unwrap() {
        let text = f["payload"].as_str().unwrap().to_ascii_lowercase();
        assert!(!["valid", "live", "active"].iter().any(|w| text.contains(w)), "no liveness claim in a payload");
    }
    for r in sarif["runs"][0]["results"].as_array().unwrap() {
        let message = r["message"]["text"].as_str().unwrap().replace(NAMED_JS, "").replace(NAMED_JSON, "").to_ascii_lowercase();
        assert!(!["valid", "live", "active"].iter().any(|w| message.contains(w)), "no liveness claim in a message");
    }
}

#[tokio::test]
async fn the_curated_false_positive_fixture_gives_no_finding_of_any_provider() {
    let server = FixtureServer::new().await;
    // a minified bundle with assignments of benign shapes under names that look like credentials
    let minified: String = (0..300).map(|i| format!("function f{i}(e,t){{return e.a{i}=t.b{i}+{i}*2,e}}")).collect();
    let png = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==".repeat(8);
    let html = format!(
        r#"<html><head><script src="/min.js" integrity="sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC"></script></head>
<body><img src="data:image/png;base64,{png}">
<pre>export API_KEY="your-api-key-here"</pre>
<script>
var apiToken = "<your-api-key>"; var csrfToken = "{NAMED_JS}"; var sessionId = "123e4567-e89b-12d3-a456-426614174000";
var commitHash = "da39a3ee5e6b4b0d3255bfef95601890afd80709"; var authId = "507f1f77bcf86cd799439011";
var requestToken = "01ARZ3NDEKTSV4RRFFQ69G5FAV"; var awsKey = "AKIAIOSFODNN7EXAMPLE"; var integrity = "sha256-{NAMED_JSON}=";
var passwordHash = "5f4dcc3b5aa765d61d8327deb882cf99";
</script></body></html>"#
    );
    serve(&server, "/", "text/html", html);
    serve(&server, "/min.js", "application/javascript", minified);
    serve(&server, "/api/user", "application/json", json!({"id": "507f1f77bcf86cd799439011", "uuid": "123e4567-e89b-12d3-a456-426614174000", "csrfToken": NAMED_JS, "etag": "da39a3ee5e6b4b0d3255bfef95601890afd80709"}).to_string());
    let surface = crawl_surface(&server).await;
    assert!(surface.secret_findings.is_empty(), "the curated false-positive fixture gives no finding");
    for text in five(surface) {
        assert!(!text.contains(NAMED_JS) && !text.contains(NAMED_JSON), "a benign value reached an output");
    }
}

#[tokio::test]
async fn a_partial_surface_withholds_a_location_that_could_hold_a_dropped_entropy_value() {
    let mut surface = common::blank_surface("http://127.0.0.1:1/");
    surface.secret_coverage = evocrawl::secretscan::Coverage::Partial;
    let found = serde_json::from_value(json!({
        "provider": "entropy", "source_kind": "external_bundle", "url": "http://127.0.0.1:1/app.js", "value": NAMED_JS,
        "confidence": "tentative", "severity": "medium", "context": "named_value",
        "locations": [{"url": format!("http://127.0.0.1:1/x/{UNNAMED_JS}.js"), "source_kind": "api_json"}, {"url": "http://127.0.0.1:1/b.js", "source_kind": "external_bundle"}],
    }))
    .unwrap();
    surface.secret_findings.push(found);
    // a crawl redacts its surface when it builds it; a hand-built one is redacted by the same call
    surface.redact_secret_locations();
    for text in five(surface) {
        assert!(!text.contains(UNNAMED_JS), "the location that holds a random run is withheld");
        assert!(text.contains("redacted.invalid"), "and replaced by the placeholder");
    }
}
