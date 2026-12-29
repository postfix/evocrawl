//! SLICE-5 (SECRET-06): credentials in script string literals are read from the syntax tree, with
//! the context of the literal that holds them. Every credential is synthetic and built at run time
//! from parts; assertions use fixed messages so a failure never prints a value.
#![cfg(feature = "secretscan")]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::FixtureServer;
use evocrawl::crawl::{crawl, CrawlOptions};
use evocrawl::ladder::LadderConfig;
use evocrawl::report::AttackSurface;
use serde_json::Value;

fn opts(ladder: LadderConfig) -> CrawlOptions {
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
        ladder,
        evo: None,
        deployment_id: None,
    }
}

/// A synthetic GitHub-shaped token, distinct for each `n`.
fn tok(n: u32) -> String {
    ["ghp", "_", "Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op", &format!("{n:06}")].concat()
}

/// `value` written only with `\u` escapes.
fn escaped(value: &str) -> String {
    value.chars().map(|c| format!("\\u{:04x}", c as u32)).collect()
}

fn serve(server: &FixtureServer, path: &'static str, content_type: &'static str, body: String) {
    server.register(path, Arc::new(move |_| (200, content_type.into(), body.clone())));
}

async fn surface_of(server: &FixtureServer, ladder: LadderConfig) -> (AttackSurface, Value) {
    let report = crawl(&server.base_url(), opts(ladder)).await.unwrap();
    let surface = AttackSurface::from_report(&report);
    let value = serde_json::to_value(&surface).unwrap();
    (surface, value)
}

/// The surface finding that holds `value`: `(source_kind, context)`.
fn place(surface: &Value, value: &str) -> Option<(String, String)> {
    let finding = surface["secret_findings"].as_array()?.iter().find(|f| f["value"] == value)?;
    let context = finding.get("context").and_then(Value::as_str).unwrap_or("byte_run");
    Some((finding["source_kind"].as_str().unwrap().to_owned(), context.to_owned()))
}

fn row_status(report: &Value, capability: &str) -> String {
    report["secret_coverage_table"].as_array().unwrap().iter().find(|r| r["capability"] == capability).unwrap()["status"].as_str().unwrap().to_owned()
}

fn row_note(report: &Value, capability: &str) -> String {
    report["secret_coverage_table"].as_array().unwrap().iter().find(|r| r["capability"] == capability).unwrap()["note"].as_str().unwrap().to_owned()
}

async fn fixture() -> (FixtureServer, [String; 5]) {
    let server = FixtureServer::new().await;
    let (a, b, c, d, e) = (tok(1), tok(2), tok(3), tok(4), tok(5));
    serve(&server, "/", "text/html", format!(r#"<html><body><script src="/app.js"></script><script>baz("{e}");</script></body></html>"#));
    serve(&server, "/app.js", "application/javascript", format!("foo(\"{a}\");\nvar re = /{b}/;\nbar(\"{}\");\nconst apiKey = \"{d}\";\n", escaped(&c)));
    (server, [a, b, c, d, e])
}

#[tokio::test]
async fn script_literals_are_read_from_the_syntax_tree_with_their_context() {
    let (server, [a, b, c, d, e]) = fixture().await;
    let (surface, value) = surface_of(&server, LadderConfig::default()).await;
    let bundle = |context: &str| ("external_bundle".to_owned(), context.to_owned());
    assert_eq!(place(&value, &a), Some(bundle("literal")), "A: a string literal");
    assert_eq!(place(&value, &b), Some(bundle("byte_run")), "B: a regex literal is found by the raw pass only");
    assert_eq!(place(&value, &c), Some(bundle("literal")), "C: written only with escapes, reported decoded");
    assert_eq!(place(&value, &d), Some(bundle("named_value")), "D: the value of a named declarator");
    assert_eq!(place(&value, &e), Some(("inline_script".to_owned(), "literal".to_owned())), "E: an inline script");
    // scan JSON: the literal comes before the byte run
    let report = evocrawl::detect::render_passive_surface(surface);
    let json = serde_json::to_value(&report).unwrap();
    let order: Vec<&str> = json["findings"].as_array().unwrap().iter().map(|f| f["evidence"].as_str().unwrap()).collect();
    let at = |v: &String| order.iter().position(|x| x == v).expect("finding in scan");
    assert!(at(&d) < at(&a) && at(&a) < at(&b), "named value, then literal, then byte run");
    assert_eq!(row_status(&json, "script-literals"), "supported");
}

#[tokio::test]
async fn without_tier_two_nothing_is_read_from_the_tree() {
    let (server, [a, _, c, _, _]) = fixture().await;
    let ladder = LadderConfig { tier2: false, ..LadderConfig::default() };
    let (surface, value) = surface_of(&server, ladder).await;
    assert_eq!(place(&value, &a), Some(("external_bundle".to_owned(), "byte_run".to_owned())));
    assert_eq!(place(&value, &c), None, "the escaped token is invisible to the raw pass");
    let json = serde_json::to_value(evocrawl::detect::render_passive_surface(surface)).unwrap();
    assert_eq!(row_status(&json, "script-literals"), "unavailable");
}

#[tokio::test]
async fn a_script_the_walk_could_not_read_in_full_limits_only_the_literal_rows() {
    // a syntax error: with the error-tolerant walk (`jstier2_ts`) the script is read in full
    let server = FixtureServer::new().await;
    let a = tok(1);
    serve(&server, "/", "text/html", r#"<script src="/bad.js"></script>"#.into());
    serve(&server, "/bad.js", "application/javascript", format!("f(\"{a}\"); var = = ;"));
    let (surface, value) = surface_of(&server, LadderConfig::default()).await;
    // the raw pass read every byte, so the provider rows stay complete either way
    assert!(value.get("secret_coverage").is_none());
    assert_eq!(surface.secret_literal_incomplete, !cfg!(feature = "jstier2_ts"));
    assert!(place(&value, &a).is_some());
    // a script above the token limit in a library crawl (no child process) is not parsed
    let server = FixtureServer::new().await;
    serve(&server, "/", "text/html", r#"<script src="/big.js"></script>"#.into());
    serve(&server, "/big.js", "application/javascript", format!("f(\"{a}\");{}", "var a=1;".repeat(1000)));
    let (surface, value) = surface_of(&server, LadderConfig::default()).await;
    assert!(value.get("secret_coverage").is_none());
    assert!(surface.secret_literal_incomplete);
    assert_eq!(place(&value, &a), Some(("external_bundle".to_owned(), "byte_run".to_owned())));
    let json = serde_json::to_value(evocrawl::detect::render_passive_surface(surface)).unwrap();
    for row in ["script-literals", "entropy"] {
        assert!(row_note(&json, row).contains("; partial:"), "{row}");
    }
    assert!(!row_note(&json, "github").contains("; partial:"));
}

#[cfg(feature = "jstier2_ts")]
#[tokio::test]
async fn a_bundle_whose_parse_panics_is_still_read_by_the_error_tolerant_walk() {
    let server = FixtureServer::new().await;
    let a = tok(1);
    serve(&server, "/", "text/html", r#"<script src="/broken.js"></script>"#.into());
    serve(&server, "/broken.js", "application/javascript", format!("function( {{ f(\"{a}\") ;;; <<< garbage"));
    let (_, value) = surface_of(&server, LadderConfig::default()).await;
    assert_eq!(place(&value, &a), Some(("external_bundle".to_owned(), "literal".to_owned())));
    assert!(value.get("secret_coverage").is_none());
}

/// A value the entropy rule reports under a credential name, with no provider signature.
fn custom() -> String {
    ["kQ7xV2mN9pL4", "wR8tY3uZ6aB1cD5eF0g"].concat()
}

fn noted(report: &Value, row: &str) -> bool {
    row_note(report, row).contains("; partial:")
}

#[tokio::test]
async fn data_scripts_of_a_page_are_walked_as_json() {
    let server = FixtureServer::new().await;
    let (named, t) = (custom(), tok(1));
    let data = format!(r#"{{"clientSecret":"{named}","k":"{}"}}"#, escaped(&t));
    serve(&server, "/", "text/html", format!(r#"<html><body><script type="application/json">{data}</script></body></html>"#));
    let (surface, value) = surface_of(&server, LadderConfig::default()).await;
    let expected = Some(("inline_script".to_owned(), "named_value".to_owned()));
    assert_eq!(place(&value, &named), expected, "the named custom value");
    assert_eq!(place(&value, &t), expected, "the escaped token");
    assert_eq!(value["secret_findings"].as_array().unwrap().len(), 2, "each once");
    assert!(value["secret_findings"].as_array().unwrap().iter().all(|f| f.get("locations").is_none()));
    assert!(value.get("secret_coverage").is_none() && !surface.secret_literal_incomplete);
    let json = serde_json::to_value(evocrawl::detect::render_passive_surface(surface)).unwrap();
    assert!(!noted(&json, "entropy") && !noted(&json, "script-literals"));
}

/// The surface of a crawl of `/` (which links `/x`) and `/x`, served with `status`.
async fn crawl_of_linked(status: u16, content_type: &'static str, body: &str) -> (AttackSurface, Value) {
    let server = FixtureServer::new().await;
    serve(&server, "/", "text/html", r#"<a href="/x">x</a>"#.into());
    let body = body.to_owned();
    server.register("/x", Arc::new(move |_| (status, content_type.into(), body.clone())));
    let (surface, _) = surface_of(&server, LadderConfig::default()).await;
    let json = serde_json::to_value(evocrawl::detect::render_passive_surface(surface.clone())).unwrap();
    (surface, json)
}

#[tokio::test]
async fn a_script_that_no_walk_reads_limits_only_the_literal_rows() {
    for (case, status, content_type, body) in [
        ("500 page with inline script", 500, "text/html", "<html><script>var a = 1;</script></html>"),
        ("404 JavaScript", 404, "application/javascript", "var a = 1;"),
        ("text/template", 200, "text/html", r#"<script type="text/template"><p>{{x}}</p></script>"#),
        ("data script that is not JSON", 200, "text/html", r#"<script type="application/json">)]}' {}</script>"#),
    ] {
        let (surface, json) = crawl_of_linked(status, content_type, body).await;
        assert!(surface.secret_literal_incomplete, "{case}");
        assert!(noted(&json, "script-literals") && noted(&json, "entropy"), "{case}");
        assert!(!noted(&json, "github"), "{case}");
        assert!(serde_json::to_value(&surface).unwrap().get("secret_coverage").is_none(), "{case}");
    }
}

#[tokio::test]
async fn a_page_with_no_script_text_to_walk_has_no_note() {
    for (case, status, body) in [
        ("404 page with only a script address", 404, r#"<html><script src="/a.js"></script></html>"#),
        ("blank data scripts", 200, "<script type=\"text/template\">  </script><script type=\"application/json\">\n</script>"),
    ] {
        let (surface, _) = crawl_of_linked(status, "text/html", body).await;
        assert!(!surface.secret_literal_incomplete, "{case}");
    }
}
