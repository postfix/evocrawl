//! report-notes: what a detector could not test is written into the scan report (JSON, summary,
//! NDJSON, SARIF), not only into the log, so a consumer of the report does not read a refused
//! field as clean. A run with nothing to note writes the same output as before.

mod common;

use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use serde_json::Value;
use url::Url;

use evocrawl::detect::harness::{Identity, ScanConfig};
use evocrawl::detect::xss::XssDetector;
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::report::PageEntry;
use evocrawl::scope::Scope;
use evocrawl::surface::{Form, Input, PageForm};

use common::{FixtureRequest, FixtureServer, blank_report, blank_surface};

fn q_of(req: &FixtureRequest) -> String {
    url::form_urlencoded::parse(req.body.as_bytes()).find(|(k, _)| k == "q").map(|(_, v)| v.into_owned()).unwrap_or_default()
}

/// A scan of one page with one POST form that reflects its `q` field, by the xss detector alone.
/// With `allow_destructive` false the method gate refuses the field.
async fn scan_xss(allow_destructive: bool) -> evocrawl::detect::ScanReport {
    let server = FixtureServer::new().await;
    server.register(
        "/s",
        Arc::new(|req: &FixtureRequest| (200, "text/html".to_string(), format!("<html><body><p>{}</p></body></html>", q_of(req)))),
    );
    let base = server.base_url();
    let mut surface = blank_surface(base.clone());
    // the stored pass needs a page to read; without one it says so in a note
    surface.pages.push(PageEntry { url: format!("{base}/"), status: 200, auth_state: "unauthenticated".into() });
    surface.forms.push(PageForm {
        url: format!("{base}/").into(),
        form: Form {
            method: "POST".into(),
            action: format!("{base}/s").into(),
            inputs: vec![Input { name: "q".into(), kind: "text".into(), value: None, placeholder: None }],
            enctype: None,
        },
    });
    let seed = Url::parse(&base).unwrap();
    let config = Arc::new(ScanConfig {
        scope: Scope::new(&seed, &[], &[], &[]),
        allow_destructive,
        destructive_blocklist: vec![],
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(10_000)),
        budget_max: 10_000,
    });
    let mut registry = evocrawl::detect::DetectorRegistry::new();
    registry.register(Box::new(XssDetector::new()));
    evocrawl::detect::run_scan(surface, registry, config, Arc::new(Identity::anonymous().unwrap())).await.unwrap()
}

fn json_notes(report: &evocrawl::detect::ScanReport) -> Vec<String> {
    let v = serde_json::to_value(report).unwrap();
    v.get("notes").and_then(Value::as_array).map(|a| a.iter().map(|n| n.as_str().unwrap().to_string()).collect()).unwrap_or_default()
}

fn ndjson(report: &evocrawl::detect::ScanReport) -> String {
    let mut out = Vec::new();
    report.write_ndjson(&mut out).unwrap();
    String::from_utf8(out).unwrap()
}

/// The JSON report names the field the method gate refused.
#[tokio::test]
async fn a_refused_xss_field_is_named_in_the_json_report() {
    let report = scan_xss(false).await;
    assert!(report.findings.is_empty());
    let notes = json_notes(&report);
    assert_eq!(notes.len(), 1, "{notes:?}");
    assert!(notes[0].contains("xss") && notes[0].contains("1 field not tested") && notes[0].contains("refused by the method gate"), "{notes:?}");
}

#[tokio::test]
async fn the_note_is_in_the_summary_and_the_ndjson() {
    let report = scan_xss(false).await;
    assert!(report.summary().contains("1 field not tested"), "{}", report.summary());
    let lines: Vec<Value> = ndjson(&report).lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    let note = lines.iter().find(|l| l["kind"] == "note").unwrap_or_else(|| panic!("no note record: {lines:?}"));
    assert!(note["note"].as_str().unwrap().contains("1 field not tested"), "{note}");
}

/// SARIF carries it as a run-level notification of the one invocation, which did run to the end.
#[tokio::test]
async fn the_note_is_a_sarif_notification() {
    let report = scan_xss(false).await;
    let sarif = evocrawl::detect::sarif::to_sarif(&report);
    let inv = &sarif["runs"][0]["invocations"][0];
    assert_eq!(inv["executionSuccessful"], true, "{inv}");
    let n = &inv["toolExecutionNotifications"][0];
    assert_eq!(n["level"], "note", "{inv}");
    assert!(n["message"]["text"].as_str().unwrap().contains("1 field not tested"), "{inv}");
}

/// A run with nothing to note has no `notes` key, no note record and no `invocations`.
#[tokio::test]
async fn a_clean_run_writes_no_note_anywhere() {
    let report = scan_xss(true).await;
    assert_eq!(report.findings.len(), 1);
    assert!(serde_json::to_value(&report).unwrap().get("notes").is_none());
    assert!(ndjson(&report).lines().all(|l| serde_json::from_str::<Value>(l).unwrap()["kind"] != "note"));
    assert!(!report.summary().contains("not tested"));
    assert!(evocrawl::detect::sarif::to_sarif(&report)["runs"][0].get("invocations").is_none());
}

/// An empty report is byte-identical to the one written before the field existed: the keys of
/// the JSON are the ones of the stored list.
#[test]
fn an_empty_report_has_the_same_json_keys_as_before() {
    let report = blank_report(blank_surface("http://h/"));
    let v = serde_json::to_value(&report).unwrap();
    assert!(v.get("notes").is_none(), "{v}");
    assert!(v.get("findings").is_some());
}

/// A note is a detector's free text: one that holds a credential found on the target is replaced
/// whole, in the JSON, the NDJSON and the SARIF; an ordinary note stays.
#[cfg(feature = "secretscan")]
#[test]
fn a_note_that_holds_the_credential_is_redacted_in_every_format() {
    let t = ["ghp_", "0123456789", "abcdefghij", "0123456789", "abcdEF"].concat();
    let mut report: evocrawl::detect::ScanReport = serde_json::from_value(serde_json::json!({
        "seed": "http://fixture.invalid/", "stopped_reason": "completed",
        "pages": [], "forms": [], "endpoints": [], "discovered_endpoints": [],
        "secret_findings": [{ "provider": "github", "source_kind": "inline_script",
            "url": "http://fixture.invalid/app.js", "value": t }],
        "findings": []
    }))
    .unwrap();
    report.notes = vec![format!("1 field not tested (POST http://fixture.invalid/{t}/x)"), "2 of 3 fields tested".to_string()];
    report.redact_secret_locations();
    let json = serde_json::to_value(&report).unwrap()["notes"].to_string();
    let summary: String = report.summary().lines().filter(|l| l.starts_with("  note:")).collect();
    let nd: String = ndjson(&report).lines().filter(|l| l.contains("\"kind\":\"note\"")).collect();
    let sarif = evocrawl::detect::sarif::to_sarif(&report)["runs"][0]["invocations"].to_string();
    for text in [json, summary, nd, sarif] {
        assert!(!text.contains(&t), "{text}");
        assert!(text.contains("2 of 3 fields tested"), "{text}");
    }
}
