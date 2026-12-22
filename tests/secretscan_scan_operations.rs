//! Operations that a scan adds AFTER the input surface was redacted (OpenAPI, GraphQL, ...) are
//! withheld from every output format when their text holds a credential that the crawl reported.
//!
//! The scan must still SEND its requests to the real operation URLs, so redaction happens at the
//! output boundary, after the detectors ran. The credential is assembled at run time and never
//! printed; assertion messages name the place that leaked, not the value.
//!   cargo test --features secretscan,proto-openapi,proto-graphql --test secretscan_scan_operations
//! The log test also runs without `secretscan`, where the scan keeps its messages.
#![cfg(all(feature = "proto-openapi", feature = "proto-graphql"))]

#[cfg(feature = "secretscan")]
mod common;

#[cfg(feature = "secretscan")]
use std::sync::atomic::{AtomicUsize, Ordering};
#[cfg(feature = "secretscan")]
use std::sync::Arc;

#[cfg(feature = "secretscan")]
use common::FixtureServer;
use serde_json::{json, Value};

#[cfg(feature = "secretscan")]
const REDACTED: &str = "https://redacted.invalid/";

/// A GitHub-PAT-shaped synthetic token, assembled from parts.
fn token() -> String {
    ["ghp_", "0123456789", "abcdefghij", "0123456789", "abcdEF"].concat()
}

/// Paths (JSON-pointer style, object keys included) of every string in `value` that holds `needle`.
#[cfg(feature = "secretscan")]
fn leaks(value: &Value, needle: &str) -> Vec<String> {
    fn walk(value: &Value, needle: &str, path: &str, out: &mut Vec<String>) {
        match value {
            Value::String(text) if text.contains(needle) => out.push(path.to_owned()),
            Value::Array(items) => {
                items.iter().enumerate().for_each(|(i, item)| walk(item, needle, &format!("{path}/{i}"), out));
            }
            Value::Object(map) => {
                for (key, item) in map {
                    if key.contains(needle) {
                        out.push(format!("{path}/<key>"));
                    }
                    walk(item, needle, &format!("{path}/{key}"), out);
                }
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    walk(value, needle, "", &mut out);
    out
}

/// The only places the credential may appear: the finding that reports it. In SARIF that is the
/// message of the `secret: exposed` result alone (see `without_secret_messages`).
#[cfg(feature = "secretscan")]
fn is_the_report_of_the_secret(path: &str) -> bool {
    path.ends_with("/value") || path.ends_with("/evidence")
}

#[cfg(feature = "secretscan")]
struct Scan {
    json: Value,
    ndjson: Vec<Value>,
    sarif: Value,
    token_path_hits: usize,
    ordinary_hits: usize,
}

#[cfg(feature = "secretscan")]
/// Crawl a page that exposes the token, then scan its surface with an OpenAPI description and a
/// GraphQL schema whose text holds the same token. One scan per output format.
async fn run() -> Scan {
    let token = token();
    let server = FixtureServer::new().await;
    let page = format!("<html><body><script>const KEY = \"{token}\";</script></body></html>");
    server.register("/", Arc::new(move |_| (200, "text/html".to_string(), page.clone())));
    let token_hits = Arc::new(AtomicUsize::new(0));
    let ordinary_hits = Arc::new(AtomicUsize::new(0));
    for (path, counter) in [(format!("/api/{token}/profile"), &token_hits), ("/api/ordinary".to_string(), &ordinary_hits)] {
        let counter = counter.clone();
        server.register(
            &path,
            Arc::new(move |_| {
                counter.fetch_add(1, Ordering::SeqCst);
                (200, "application/json".to_string(), "{\"ok\":true}".to_string())
            }),
        );
    }
    let introspection = json!({ "data": { "__schema": {
        "queryType": { "name": "Query" }, "mutationType": null,
        "types": [{ "kind": "OBJECT", "name": "Query", "fields": [
            { "name": token, "args": [], "type": { "kind": "SCALAR", "name": "String" } },
            { "name": "ordinaryField", "args": [], "type": { "kind": "SCALAR", "name": "String" } }
        ] }]
    } } })
    .to_string();
    server.register(
        "/graphql",
        Arc::new(move |req| {
            let body = if req.body.contains("__schema") { introspection.clone() } else { "{}".to_string() };
            (200, "application/json".to_string(), body)
        }),
    );

    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(".scratch/test-tmp");
    std::fs::create_dir_all(&dir).unwrap();
    let stem = format!("scanops-{}", std::process::id());
    let (surface_path, spec_path) = (dir.join(format!("{stem}.surface.json")), dir.join(format!("{stem}.spec.json")));
    let crawl = tokio::process::Command::new(env!("CARGO_BIN_EXE_evocrawl"))
        .arg("crawl").arg(server.base_url()).arg("-o").arg(&surface_path)
        .output().await.unwrap();
    assert!(crawl.status.success(), "crawl failed");
    let surface: Value = serde_json::from_slice(&std::fs::read(&surface_path).unwrap()).unwrap();
    assert!(surface["secret_findings"][0]["value"] == token.as_str(), "the crawl did not report the token");
    let spec = json!({
        "openapi": "3.1.0", "info": { "title": "t", "version": "1" },
        "servers": [{ "url": server.base_url() }],
        "paths": {
            format!("/api/{token}/profile"): { "get": { "responses": { "200": { "description": "ok" } } } },
            "/api/ordinary": { "get": { "responses": { "200": { "description": "ok" } } } }
        }
    });
    std::fs::write(&spec_path, spec.to_string()).unwrap();

    let mut outputs = Vec::new();
    for format in ["json", "ndjson", "sarif"] {
        let out = tokio::process::Command::new(env!("CARGO_BIN_EXE_evocrawl"))
            .arg("scan").arg(&surface_path)
            .arg("--openapi-spec").arg(&spec_path)
            .arg("--graphql-endpoint").arg(format!("{}/graphql", server.base_url()))
            .arg("--format").arg(format)
            .output().await.unwrap();
        assert!(out.status.success(), "scan --format {format} failed");
        assert!(!String::from_utf8_lossy(&out.stderr).contains(&token), "stderr of {format} holds the token");
        outputs.push(String::from_utf8(out.stdout).unwrap());
    }
    std::fs::remove_file(&surface_path).unwrap();
    std::fs::remove_file(&spec_path).unwrap();
    Scan {
        json: serde_json::from_str(&outputs[0]).unwrap(),
        ndjson: outputs[1].lines().map(|line| serde_json::from_str(line).unwrap()).collect(),
        sarif: serde_json::from_str(&outputs[2]).unwrap(),
        token_path_hits: token_hits.load(Ordering::SeqCst),
        ordinary_hits: ordinary_hits.load(Ordering::SeqCst),
    }
}

#[cfg(feature = "secretscan")]
/// SARIF with the message of each `secret: exposed` result removed: that message interpolates the
/// finding's `evidence`, which is the report of the secret. Every other result keeps its message.
#[cfg(feature = "secretscan")]
fn without_secret_messages(sarif: &Value) -> Value {
    let mut sarif = sarif.clone();
    for run in sarif["runs"].as_array_mut().into_iter().flatten() {
        for result in run["results"].as_array_mut().into_iter().flatten() {
            if result["ruleId"] == "secret: exposed" {
                result.as_object_mut().unwrap().remove("message");
            }
        }
    }
    sarif
}

#[cfg(feature = "secretscan")]
fn assert_only_the_secret_reports_it(format: &str, value: &Value) {
    let token = token();
    let value = &if format == "sarif" { without_secret_messages(value) } else { value.clone() };
    let stray: Vec<String> = leaks(value, &token).into_iter().filter(|p| !is_the_report_of_the_secret(p)).collect();
    assert!(stray.is_empty(), "{format} output holds the token outside its own finding, at {stray:?}");
}

#[cfg(feature = "secretscan")]
#[tokio::test]
async fn operations_added_during_the_scan_do_not_carry_the_credential() {
    let scan = run().await;

    // the requests to the real operation URLs went out
    assert!(scan.token_path_hits >= 1, "the operation URL was not requested");
    assert!(scan.ordinary_hits >= 1, "the ordinary operation was not requested");

    // JSON
    assert_only_the_secret_reports_it("json", &scan.json);
    let rest = scan.json["rest_operations"].as_array().expect("rest_operations");
    assert!(rest.iter().any(|op| op["path"] == REDACTED), "the credential operation is withheld, not dropped");
    assert!(rest.iter().any(|op| op["path"] == "/api/ordinary" && op["method"] == "GET"), "ordinary operation unchanged");
    let graphql = scan.json["graphql_operations"].as_array().expect("graphql_operations");
    assert!(graphql.iter().any(|op| op["name"] == REDACTED));
    assert!(graphql.iter().any(|op| op["name"] == "ordinaryField"));
    assert!(scan.json["secret_findings"][0]["value"] == token().as_str(), "the finding keeps its value");
    assert!(scan.json["findings"].as_array().unwrap().iter().any(|f| f["evidence"] == token().as_str()));

    // NDJSON: every record
    scan.ndjson.iter().for_each(|record| assert_only_the_secret_reports_it("ndjson", record));
    assert!(scan.ndjson.iter().any(|r| r["kind"] == "finding" && r["evidence"] == token().as_str()));

    // SARIF
    assert_only_the_secret_reports_it("sarif", &scan.sarif);
}

/// A scan report, as the scan leaves it, whose discovered operations and links hold the token.
#[cfg(all(feature = "discover", feature = "secretscan"))]
fn report_with_discovery() -> evocrawl::detect::ScanReport {
    let token = token();
    serde_json::from_value(json!({
        "seed": "http://fixture.invalid/", "stopped_reason": "completed",
        "pages": [], "forms": [], "endpoints": [], "discovered_endpoints": [],
        "secret_findings": [{ "provider": "github", "source_kind": "inline_script",
            "url": "http://fixture.invalid/app.js", "value": token }],
        "findings": [],
        "discovered_operations": [
            { "adapter": "openapi", "id": format!("GET /api/{token}"), "method": "GET",
              "endpoint": format!("http://fixture.invalid/api/{token}"), "evidence": [format!("observed:{token}")],
              "reachable": true, "inferred_schema": json!({ "params": [token] }).to_string() },
            { "adapter": "openapi", "id": "GET /ordinary", "method": "GET",
              "endpoint": "http://fixture.invalid/ordinary", "evidence": ["observed", "50% of calls"],
              "reachable": true, "inferred_schema": "{\"params\":[\"100% sure\"]}" }
        ],
        "discovery_links": [
            { "producer": format!("GET /api/{token}"), "consumer": "GET /ordinary", "identifier": "id" },
            { "producer": "GET /ordinary", "consumer": "GET /ordinary", "identifier": "100%_done" }
        ]
    }))
    .expect("report")
}

#[cfg(all(feature = "discover", feature = "secretscan"))]
fn every_format(report: &evocrawl::detect::ScanReport) -> Vec<(&'static str, Value)> {
    let mut ndjson = Vec::new();
    report.write_ndjson(&mut ndjson).unwrap();
    let records: Vec<Value> =
        String::from_utf8(ndjson).unwrap().lines().map(|line| serde_json::from_str(line).unwrap()).collect();
    vec![
        ("json", serde_json::to_value(report).unwrap()),
        ("ndjson", Value::Array(records)),
        ("sarif", evocrawl::detect::sarif::to_sarif(report)),
    ]
}

#[cfg(all(feature = "discover", feature = "secretscan"))]
#[test]
fn discovered_operations_and_links_do_not_carry_the_credential_in_any_format() {
    let mut report = report_with_discovery();
    let before = every_format(&report);
    assert!(
        before.iter().all(|(_, value)| !leaks(value, &token()).is_empty()),
        "the fixture must leak before redaction"
    );
    report.redact_secret_locations();
    for (format, value) in every_format(&report) {
        assert_only_the_secret_reports_it(format, &value);
    }
    let json = serde_json::to_value(&report).unwrap();
    let operations = json["discovered_operations"].as_array().unwrap();
    assert_eq!(operations.len(), 2, "withheld, not dropped");
    assert!(operations.iter().any(|op| op["id"] == "GET /ordinary"
        && op["endpoint"] == "http://fixture.invalid/ordinary"
        && op["evidence"] == json!(["observed", "50% of calls"])
        && op["inferred_schema"] == "{\"params\":[\"100% sure\"]}"));
    // text with a `%` that starts no escape is page text, not a malformed location
    assert!(json["discovery_links"].as_array().unwrap().iter().any(|link| link["producer"] == "GET /ordinary" && link["identifier"] == "100%_done"));
    assert!(json["secret_findings"][0]["value"] == token().as_str());
}

#[cfg(all(feature = "discover", feature = "secretscan"))]
#[test]
fn a_second_redaction_changes_nothing() {
    let mut report = report_with_discovery();
    report.redact_secret_locations();
    let once = serde_json::to_value(&report).unwrap();
    report.redact_secret_locations();
    assert_eq!(once, serde_json::to_value(&report).unwrap());
}

// ── findings of other detectors and scan logs ─────────────────────────────────

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let hex = |b: u8| (b as char).to_digit(16);
        match bytes.get(i..i + 3) {
            Some([b'%', high, low]) if hex(*high).is_some() && hex(*low).is_some() => {
                out.push((hex(*high).unwrap() * 16 + hex(*low).unwrap()) as u8);
                i += 3;
            }
            _ => {
                out.push(bytes[i]);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// A server for one scan. `/` exposes the token; `/api/.../42` is an ordinary read; any other path
/// under `/api` either reflects its last segment as HTML (a reflected-XSS target) or, with `drop`,
/// closes the connection without a reply (the detector's request then fails).
async fn serve(drop: bool) -> (u16, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let page = format!("<html><body><script>const KEY = \"{}\";</script></body></html>", token());
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else { break };
            let page = page.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16384];
                let Ok(n) = stream.read(&mut buf).await else { return };
                let head = String::from_utf8_lossy(&buf[..n]).into_owned();
                let target = head.split_whitespace().nth(1).unwrap_or("/");
                let path = target.split('?').next().unwrap_or("/");
                let last = path.rsplit('/').next().unwrap_or("");
                let body = if path == "/" {
                    page
                } else if !path.starts_with("/api/") {
                    String::new()
                } else if last == "42" {
                    "<html><body>profile</body></html>".to_owned()
                } else if drop {
                    return;
                } else {
                    format!("<html><body>{}</body></html>", percent_decode(last))
                };
                let status = if body.is_empty() { "404 Not Found" } else { "200 OK" };
                let reply = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(reply.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (port, handle)
}

/// Crawl the server, then scan the surface once per format with `spec` (a function of the token
/// path prefix). Returns `(stdout, stderr)` per format.
async fn scan_with(case: &str, drop: bool, spec: Value, formats: &[&str]) -> Vec<(String, String)> {
    scan_with_args(case, drop, spec, formats, &[], None).await
}

/// `scan_with` with more arguments for the scan (`{base}` in one is replaced by the server's base
/// URL) and a `RUST_LOG` value.
async fn scan_with_args(
    case: &str,
    drop: bool,
    spec: Value,
    formats: &[&str],
    args: &[&str],
    rust_log: Option<&str>,
) -> Vec<(String, String)> {
    let (port, _server) = serve(drop).await;
    let base = format!("http://127.0.0.1:{port}");
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(".scratch/test-tmp");
    std::fs::create_dir_all(&dir).unwrap();
    let stem = format!("{case}-{}", std::process::id());
    let (surface_path, spec_path) = (dir.join(format!("{stem}.surface.json")), dir.join(format!("{stem}.spec.json")));
    let crawl = tokio::process::Command::new(env!("CARGO_BIN_EXE_evocrawl"))
        .arg("crawl").arg(&base).arg("-o").arg(&surface_path)
        .output().await.unwrap();
    assert!(crawl.status.success(), "crawl failed");
    let mut spec = spec;
    if spec.get("servers").is_none() {
        spec["servers"] = json!([{ "url": base }]);
    }
    // `{base}` and `{host}` in the description are the server's URL and `host:port`
    let spec_text = spec.to_string().replace("{base}", &base).replace("{host}", &format!("127.0.0.1:{port}"));
    std::fs::write(&spec_path, spec_text).unwrap();
    let mut outputs = Vec::new();
    for format in formats {
        let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_evocrawl"));
        command.arg("scan").arg(&surface_path).arg("--openapi-spec").arg(&spec_path).arg("--format").arg(format);
        command.args(args.iter().map(|arg| arg.replace("{base}", &base)));
        match rust_log {
            Some(level) => command.env("RUST_LOG", level),
            None => command.env_remove("RUST_LOG"),
        };
        let out = command.output().await.unwrap();
        assert!(out.status.success(), "scan --format {format} failed");
        outputs.push((String::from_utf8(out.stdout).unwrap(), String::from_utf8_lossy(&out.stderr).into_owned()));
    }
    std::fs::remove_file(&surface_path).unwrap();
    std::fs::remove_file(&spec_path).unwrap();
    outputs
}

fn get_operation() -> Value {
    json!({ "get": { "responses": { "200": { "description": "ok" } } } })
}

#[cfg(feature = "secretscan")]
#[tokio::test]
async fn findings_of_other_detectors_do_not_carry_the_credential() {
    let token = token();
    let spec = json!({
        "openapi": "3.1.0", "info": { "title": "t", "version": "1" },
        "paths": { format!("/api/{token}/42"): get_operation(), "/api/ordinary/42": get_operation() }
    });
    let outputs = scan_with("otherfindings", false, spec, &["json", "ndjson", "sarif"]).await;
    for (_, stderr) in &outputs {
        assert!(!stderr.contains(&token), "stderr holds the token");
    }
    let json: Value = serde_json::from_str(&outputs[0].0).unwrap();
    let ndjson: Vec<Value> = outputs[1].0.lines().map(|line| serde_json::from_str(line).unwrap()).collect();
    let sarif: Value = serde_json::from_str(&outputs[2].0).unwrap();
    assert_only_the_secret_reports_it("json", &json);
    ndjson.iter().for_each(|record| assert_only_the_secret_reports_it("ndjson", record));
    assert_only_the_secret_reports_it("sarif", &sarif);

    // the finding on the credential operation is withheld, not dropped; the one on the ordinary
    // operation (the control) keeps its request, curl command included
    let findings = json["findings"].as_array().unwrap();
    let others: Vec<&Value> = findings.iter().filter(|f| f["kind"] != "secret: exposed").collect();
    assert!(others.iter().any(|f| f["request"]["url"] == REDACTED), "the finding on the credential operation is withheld");
    let control = others.iter().find(|f| f["request"]["url"].as_str().is_some_and(|u| u.contains("/api/ordinary/"))).expect("a finding on the ordinary operation");
    let url = control["request"]["url"].as_str().unwrap();
    assert!(control["endpoint"].as_str().unwrap().contains("ordinary"));
    assert_eq!(control["request"]["curl"].as_str().unwrap(), format!("curl -X GET --globoff '{url}'"));
    assert!(sarif["runs"][0]["results"].as_array().unwrap().iter().any(|r| r["message"]["text"].as_str().is_some_and(|m| m.contains("ordinary"))));
}

/// Both inputs of the log defect: a detector request that fails (the warning named the candidate
/// URL) and a body schema that is cut (the warning named the path).
#[tokio::test]
async fn scan_logs_hold_no_raw_target_text() {
    let token = token();
    let failing = json!({
        "openapi": "3.1.0", "info": { "title": "t", "version": "1" },
        "paths": { format!("/api/{token}/42"): get_operation() }
    });
    let mut deep = json!({ "type": "string" });
    for _ in 0..40 {
        deep = json!({ "type": "object", "properties": { "a": deep } });
    }
    let cut = json!({
        "openapi": "3.1.0", "info": { "title": "t", "version": "1" },
        "paths": { format!("/api/{token}/x"): { "post": {
            "requestBody": { "content": { "application/json": { "schema": deep } } },
            "responses": { "200": { "description": "ok" } }
        } } }
    });
    for (case, drop, spec, message) in [
        ("logfail", true, failing, "detector error on candidate"),
        ("logcut", false, cut, "request body schema cut"),
    ] {
        let (_, stderr) = scan_with(case, drop, spec, &["json"]).await.remove(0);
        assert!(stderr.contains(message), "{case}: the warning was not logged: {stderr}");
        // with the feature on the credential is withheld from logs; the default build keeps its message
        assert_eq!(stderr.contains(&token), !cfg!(feature = "secretscan"), "{case}: stderr token presence");
    }
}

/// A scan report as the scan leaves it: the secret finding, a finding of another detector that
/// holds the token in every field, and an ordinary finding.
#[cfg(feature = "secretscan")]
fn report_with_findings() -> evocrawl::detect::ScanReport {
    let t = token();
    let request = |url: String, curl: String, header: &str, body: Option<String>| {
        json!({ "method": "GET", "url": url, "headers": [["X-Trace", header]], "curl": curl, "body": body })
    };
    serde_json::from_value(json!({
        "seed": "http://fixture.invalid/", "stopped_reason": "completed",
        "pages": [], "forms": [], "endpoints": [], "discovered_endpoints": [],
        "secret_findings": [{ "provider": "github", "source_kind": "inline_script",
            "url": "http://fixture.invalid/app.js", "value": t }],
        "findings": [
            { "kind": "secret: exposed", "severity": "high", "confidence": "firm", "cwe": 798,
              "endpoint": "http://fixture.invalid/app.js", "param": "github",
              "payload": "github credential in inline script", "evidence": t,
              "request": { "method": "GET", "url": "http://fixture.invalid/", "headers": [],
                           "curl": "curl http://fixture.invalid/", "body": null } },
            { "kind": "xss", "severity": "high", "confidence": "firm", "cwe": 79,
              "endpoint": format!("http://fixture.invalid/api/{t}/{{id}}"), "param": format!("p-{t}"),
              "payload": format!("<b>{t}</b>"), "evidence": format!("reflected near {t}"),
              "request": request(format!("http://fixture.invalid/api/{t}/1"),
                                 format!("curl -X GET 'http://fixture.invalid/api/{t}/1' -H 'X-Trace: {t}'"),
                                 &t, Some(format!("a={t}"))) },
            { "kind": "xss", "severity": "high", "confidence": "firm", "cwe": 79,
              "endpoint": "http://fixture.invalid/api/ordinary/{id}", "param": "q",
              "payload": "<b>x</b>", "evidence": "reflected near x",
              "request": request("http://fixture.invalid/api/ordinary/1".to_owned(),
                                 "curl -X GET 'http://fixture.invalid/api/ordinary/1' -H 'X-Trace: ok'".to_owned(),
                                 "ok", Some("a=1".to_owned())) }
        ],
        "finding_fidelity": [
            { "endpoint": "-", "kind": "secret: exposed", "evo_derived": false, "confirmation": "observed" },
            { "endpoint": format!("http://fixture.invalid/api/{t}/{{id}}"), "kind": "xss",
              "evo_derived": false, "confirmation": "structural" },
            { "endpoint": "http://fixture.invalid/api/ordinary/{id}", "kind": "xss",
              "evo_derived": false, "confirmation": "structural" }
        ]
    }))
    .expect("report")
}

#[cfg(feature = "secretscan")]
#[test]
fn every_text_field_of_another_detectors_finding_is_redacted_except_evidence() {
    let before = serde_json::to_value(report_with_findings()).unwrap();
    let mut report = report_with_findings();
    report.redact_secret_locations();
    let after = serde_json::to_value(&report).unwrap();
    let stray: Vec<String> =
        leaks(&after, &token()).into_iter().filter(|p| !is_the_report_of_the_secret(p)).collect();
    assert!(stray.is_empty(), "the token remains at {stray:?}");
    // the secret finding and the ordinary finding are byte-identical, the evidence is accepted as it is
    assert_eq!(after["findings"][0], before["findings"][0]);
    assert_eq!(after["findings"][2], before["findings"][2]);
    assert_eq!(after["finding_fidelity"][0], before["finding_fidelity"][0]);
    assert_eq!(after["finding_fidelity"][2], before["finding_fidelity"][2]);
    assert_eq!(after["findings"][1]["evidence"], before["findings"][1]["evidence"]);
    assert_eq!(after["findings"][1]["kind"], "xss");
    assert_eq!(after["findings"][1]["endpoint"], REDACTED);
    assert_eq!(after["finding_fidelity"][1]["endpoint"], REDACTED);
    // a second pass changes nothing
    report.redact_secret_locations();
    assert_eq!(after, serde_json::to_value(&report).unwrap());
}

// ── security-v4-1: the operator's own document URLs ───────────────────────────────────────────────

/// `--asyncapi-doc` and `--soap-wsdl` name a URL that holds the token and answers 404: the warning
/// that the document was not recovered names the flag, and the URL only in the default build.
#[cfg(all(feature = "proto-asyncapi", feature = "proto-soap"))]
#[tokio::test]
async fn a_document_url_that_fails_is_not_logged_with_the_secretscan_feature() {
    let token = token();
    let spec = json!({ "openapi": "3.1.0", "info": { "title": "t", "version": "1" }, "paths": { "/api/ordinary/42": get_operation() } });
    for (case, flag, path) in [("logasync", "--asyncapi-doc", "asyncapi.json"), ("logsoap", "--soap-wsdl", "service.wsdl")] {
        let args = [flag, &format!("{{base}}/specs/{token}/{path}")];
        let (_, stderr) = scan_with_args(case, false, spec.clone(), &["json"], &args, None).await.remove(0);
        assert!(stderr.contains(&format!("{flag} ")) && stderr.contains("not recovered"), "{case}: the warning was not logged: {stderr}");
        assert_eq!(stderr.contains(&token), !cfg!(feature = "secretscan"), "{case}: stderr token presence");
    }
}

// ── security-v4-2: only EvoCrawl's own log lines, and a count of dropped parameters ───────────────

/// `stderr` without its terminal colour codes.
fn plain(stderr: &str) -> String {
    let mut plain = String::new();
    let mut chars = stderr.chars();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            chars.by_ref().find(|c| c.is_ascii_alphabetic());
        } else {
            plain.push(c);
        }
    }
    plain
}

/// The target of each log line of `stderr` (`<time> <LEVEL> <target>: <message>`).
#[cfg(feature = "secretscan")]
fn log_targets(stderr: &str) -> Vec<String> {
    plain(stderr)
        .lines()
        .filter(|line| line.starts_with("20"))
        .filter_map(|line| line.split_whitespace().nth(2))
        .map(|target| target.trim_end_matches(':').to_owned())
        .collect()
}

/// One operation with a valid parameter reference and two broken ones, one of them holding the token.
fn spec_with_broken_parameters() -> Value {
    let token = token();
    json!({
        "openapi": "3.1.0", "info": { "title": "t", "version": "1" },
        "components": { "parameters": { "Good": { "name": "good_q", "in": "query", "schema": { "type": "string" } } } },
        "paths": { "/api/ordinary/42": { "get": {
            "parameters": [
                { "$ref": "#/components/parameters/Good" },
                { "$ref": format!("/common/{token}.json#/p") },
                { "$ref": format!("#/components/parameters/{token}") }
            ],
            "responses": { "200": { "description": "ok" } }
        } } }
    })
}

#[tokio::test]
async fn an_unresolvable_parameter_is_counted_not_named_and_a_valid_one_is_imported() {
    let token = token();
    let outputs = scan_with_args("logparam", false, spec_with_broken_parameters(), &["json"], &[], None).await;
    let (stdout, stderr) = &outputs[0];
    let stderr = &plain(stderr);
    assert!(stderr.contains("could not be resolved") && stderr.contains("count=2"), "the count was not logged: {stderr}");
    assert_eq!(stderr.matches("could not be resolved").count(), 1, "one warning: {stderr}");
    // the default build keeps the library's own line
    assert_eq!(stderr.contains(&token), !cfg!(feature = "secretscan"), "stderr token presence");
    let json: Value = serde_json::from_str(stdout).unwrap();
    let rest = json["rest_operations"].as_array().unwrap();
    let op = rest.iter().find(|op| op["path"] == "/api/ordinary/42").expect("the operation");
    assert!(op["params"].as_array().unwrap().iter().any(|p| p["name"] == "good_q"), "the valid reference was not imported");
}

/// `RUST_LOG` and `--log-level` values, and the line of EvoCrawl that must still be written (none: a
/// setting that names no crate of EvoCrawl writes no line at all).
#[cfg(feature = "secretscan")]
const LOG_SETTINGS: &[(Option<&str>, &[&str], Option<&str>)] = &[
    (Some(""), &[], None),
    (Some("hyper=debug"), &[], None),
    (Some("oas3"), &[], None),
    (Some("oas3=error"), &[], None),
    (Some("oas3=trace"), &[], None),
    (Some("[x]=debug"), &[], None),
    (Some("[x{f=a.*}]=trace"), &[], None),
    (Some("evocrawl::x[span]=debug"), &[], None),
    (None, &["--log-level", "hyper=debug"], None),
    (None, &["--log-level", "oas3=trace"], None),
    (None, &[], Some("could not be resolved")),
    (Some("trace"), &[], Some("could not be resolved")),
    (Some("oas3=trace,debug"), &[], Some("could not be resolved")),
    (Some("info"), &[], Some("could not be resolved")),
    (Some("error,evocrawl=warn"), &[], Some("could not be resolved")),
    (None, &["--log-level", "error,evocrawl=warn"], Some("could not be resolved")),
];

#[cfg(feature = "secretscan")]
#[tokio::test]
async fn only_log_lines_of_evocrawl_reach_stderr_whatever_rust_log_says() {
    let token = token();
    for &(rust_log, args, expected) in LOG_SETTINGS {
        let label = format!("RUST_LOG={rust_log:?} {args:?}");
        let (_, stderr) = scan_with_args("logtargets", false, spec_with_broken_parameters(), &["json"], args, rust_log).await.remove(0);
        assert!(!stderr.contains(&token), "{label}: stderr holds the token");
        let foreign: Vec<String> = log_targets(&stderr).into_iter().filter(|t| !(t == "evocrawl" || t.starts_with("evocrawl::") || t.starts_with("evocrawl_"))).collect();
        assert!(foreign.is_empty(), "{label}: lines of other crates: {foreign:?}");
        match expected {
            Some(text) => assert!(plain(&stderr).contains(text), "{label}: the warning of EvoCrawl was not written: {stderr}"),
            None => assert!(!plain(&stderr).contains("WARN") && !plain(&stderr).contains("ERROR"), "{label}: a line was written: {stderr}"),
        }
    }
}

/// With `--log-level debug` the line about the configuration holds no text of the operator's URLs.
#[cfg(feature = "secretscan")]
#[tokio::test]
async fn the_debug_line_about_the_configuration_holds_no_login_url() {
    let token = token();
    let (port, _server) = serve(false).await;
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(".scratch/test-tmp");
    std::fs::create_dir_all(&dir).unwrap();
    let out_path = dir.join(format!("logdebug-{}.surface.json", std::process::id()));
    let out = tokio::process::Command::new(env!("CARGO_BIN_EXE_evocrawl"))
        .env_remove("RUST_LOG")
        .args(["--log-level", "debug", "crawl"]).arg(format!("http://127.0.0.1:{port}"))
        .arg("--form-login-url").arg(format!("http://127.0.0.1:{port}/login/{token}"))
        .arg("-o").arg(&out_path)
        .output().await.unwrap();
    let _ = std::fs::remove_file(&out_path);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(plain(&stderr).contains("configuration loaded"), "the debug line was not written: {stderr}");
    assert!(!stderr.contains(&token), "stderr holds the token");
}

// ── security-v4-3: page text with control characters ──────────────────────────────────────────────

/// A report whose secret finding is the token and whose other findings carry the given texts.
#[cfg(feature = "secretscan")]
fn report_with_crlf(findings: Vec<Value>) -> evocrawl::detect::ScanReport {
    let t = token();
    let mut all = vec![json!({ "kind": "secret: exposed", "severity": "high", "confidence": "firm", "cwe": 798,
        "endpoint": "http://fixture.invalid/app.js", "param": "github",
        "payload": "github credential in inline script", "evidence": t,
        "request": { "method": "GET", "url": "http://fixture.invalid/", "headers": [], "curl": "curl http://fixture.invalid/", "body": null } })];
    all.extend(findings);
    serde_json::from_value(json!({
        "seed": "http://fixture.invalid/", "stopped_reason": "completed",
        "pages": [], "forms": [], "endpoints": [], "discovered_endpoints": [],
        "secret_findings": [{ "provider": "github", "source_kind": "inline_script", "url": "http://fixture.invalid/app.js", "value": t }],
        "findings": all, "finding_fidelity": []
    }))
    .expect("report")
}

#[cfg(feature = "secretscan")]
fn crlf_finding(payload: &str, curl: &str, header: &str, body: &str) -> Value {
    json!({ "kind": "header injection", "severity": "high", "confidence": "firm", "cwe": 113,
        "endpoint": "http://fixture.invalid/p", "param": "q", "payload": payload, "evidence": "reflected",
        "request": { "method": "GET", "url": "http://fixture.invalid/p", "headers": [["X-Trace", header]], "curl": curl, "body": body } })
}

#[cfg(feature = "secretscan")]
#[test]
fn text_with_control_characters_is_kept_unless_it_holds_a_value() {
    let t = token();
    let (head, tail) = t.split_at(10);
    let safe_curl = "curl -X GET 'http://fixture.invalid/p?x=%0d%0aSet-Cookie:a'";
    let mut report = report_with_crlf(vec![
        crlf_finding("x\r\nSet-Cookie: a=b", safe_curl, "a\r\nb", "a=%0d%0a"),
        // the value is split by a control character, raw or percent-encoded, and in every field
        crlf_finding(&format!("{head}\r\n{tail}"), safe_curl, "ok", "ok"),
        crlf_finding("ok", &format!("curl 'http://fixture.invalid/p?x={head}%0d%0a{tail}'"), "ok", "ok"),
        crlf_finding("ok", safe_curl, &format!("{head}\u{1}{tail}"), "ok"),
        crlf_finding("ok", safe_curl, "ok", &format!("{head}%0a{tail}")),
        // double encoding without a value
        crlf_finding("a%250d%250ab", safe_curl, "ok", "ok"),
    ]);
    report.redact_secret_locations();
    let json = serde_json::to_value(&report).unwrap();
    let f = |i: usize| &json["findings"][i];
    let (payload, curl, headers, body) = (|i: usize| f(i)["payload"].clone(), |i: usize| f(i)["request"]["curl"].clone(), |i: usize| f(i)["request"]["headers"][0][1].clone(), |i: usize| f(i)["request"]["body"].clone());
    assert_eq!(payload(1), "x\r\nSet-Cookie: a=b");
    assert_eq!(curl(1), safe_curl);
    assert_eq!(headers(1), "a\r\nb");
    assert_eq!(body(1), "a=%0d%0a");
    assert_eq!(payload(2), REDACTED, "a value split by CRLF in the payload");
    assert_eq!(curl(3), REDACTED, "a value split by an encoded CRLF in the command");
    assert_eq!(headers(4), REDACTED, "a value split by a control character in a header");
    assert_eq!(body(5), REDACTED, "a value split by an encoded line feed in the body");
    // double encoding is compared layer by layer; only escapes left after the last layer fail closed
    assert_eq!(payload(6), "a%250d%250ab", "double encoding without a value is kept");
    assert_eq!(f(0)["evidence"], t.as_str(), "the secret finding keeps its value");
    assert_eq!(payload(0), "github credential in inline script");
}

// ── code-review-v4-1: injection findings keep their request when an unrelated token is reported ──

/// A server with three injection defects, none of which holds the token: an ERB template that
/// evaluates `<%= a*b %>`, a file read that follows `../`, and a header that reflects its value.
/// With `with_token` the start page also holds the token in a script.
#[cfg(all(feature = "secretscan", feature = "inject"))]
async fn serve_injectable(with_token: bool) -> (u16, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let script = if with_token { format!("<script>const KEY = \"{}\";</script>", token()) } else { String::new() };
    let page = format!("<html><body>{script}<a href=\"/ssti?q=1\">a</a><a href=\"/file?f=a.txt\">b</a><a href=\"/hdr?h=1\">c</a></body></html>");
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else { break };
            let page = page.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16384];
                let Ok(n) = stream.read(&mut buf).await else { return };
                let head = String::from_utf8_lossy(&buf[..n]).into_owned();
                let target = head.split_whitespace().nth(1).unwrap_or("/").to_owned();
                let (path, query) = target.split_once('?').unwrap_or((&target, ""));
                let value = percent_decode(&query.split_once('=').map_or("", |(_, v)| v).replace('+', " "));
                let mut extra = String::new();
                // any page but the start page reads "files": the probes of a family share a small budget,
                // so the one request that fires must not depend on which candidate is probed first
                let asked = percent_decode(&percent_decode(&target));
                let body = match path {
                    "/" => page,
                    _ if asked.contains("../") && asked.contains("etc/passwd") => "root:x:0:0:root:/root:/bin/sh\n".to_owned(),
                    "/ssti" => {
                        // `<%= a*b %>` becomes the product
                        match (value.find("<%="), value.find("%>")) {
                            (Some(open), Some(close)) if open < close => {
                                let product: Option<u64> = value[open + 3..close].split_once('*').and_then(|(a, b)| Some(a.trim().parse::<u64>().ok()? * b.trim().parse::<u64>().ok()?));
                                format!("<html><body>{}{}{}</body></html>", &value[..open], product.map_or(String::new(), |p| p.to_string()), &value[close + 2..])
                            }
                            _ => "<html><body>ok</body></html>".to_owned(),
                        }
                    }
                    "/hdr" => {
                        extra = format!("X-Echo: {value}\r\n");
                        "<html><body>h</body></html>".to_owned()
                    }
                    _ => String::new(),
                };
                let status = if body.is_empty() { "404 Not Found" } else { "200 OK" };
                let reply = format!("HTTP/1.1 {status}\r\n{extra}Content-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = stream.write_all(reply.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (port, handle)
}

#[cfg(all(feature = "secretscan", feature = "inject"))]
#[tokio::test]
async fn injection_findings_keep_their_request_with_and_without_an_unrelated_token() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(".scratch/test-tmp");
    std::fs::create_dir_all(&dir).unwrap();
    for with_token in [false, true] {
        let (port, _server) = serve_injectable(with_token).await;
        let base = format!("http://127.0.0.1:{port}");
        let surface_path = dir.join(format!("injectable-{with_token}-{}.surface.json", std::process::id()));
        let crawl = tokio::process::Command::new(env!("CARGO_BIN_EXE_evocrawl")).arg("crawl").arg(&base).arg("-o").arg(&surface_path).output().await.unwrap();
        assert!(crawl.status.success(), "crawl failed");
        let mut outputs = Vec::new();
        for format in ["json", "sarif"] {
            let out = tokio::process::Command::new(env!("CARGO_BIN_EXE_evocrawl"))
                .arg("scan").arg(&surface_path).arg("--format").arg(format).output().await.unwrap();
            assert!(out.status.success(), "scan --format {format} failed");
            outputs.push(serde_json::from_slice::<Value>(&out.stdout).unwrap());
        }
        std::fs::remove_file(&surface_path).unwrap();
        let (json, sarif) = (&outputs[0], &outputs[1]);
        for kind in ["ssti", "path-traversal", "header-injection"] {
            let finding = json["findings"].as_array().unwrap().iter().find(|f| f["kind"] == kind)
                .unwrap_or_else(|| panic!("with_token={with_token}: no {kind} finding; kinds {:?} {}", json["findings"].as_array().unwrap().iter().map(|f| f["kind"].clone()).collect::<Vec<_>>(), json["family_coverage"]));
            for (field, text) in [
                ("request.url", &finding["request"]["url"]), ("request.curl", &finding["request"]["curl"]),
                ("payload", &finding["payload"]), ("endpoint", &finding["endpoint"]),
            ] {
                assert!(text.as_str().is_some_and(|t| t != REDACTED && !t.is_empty()), "with_token={with_token}: {kind} {field} is {text}");
            }
            let result = sarif["runs"][0]["results"].as_array().unwrap().iter().find(|r| r["ruleId"] == kind)
                .unwrap_or_else(|| panic!("with_token={with_token}: no {kind} result"));
            let uri = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].as_str().unwrap_or_default();
            assert!(!uri.is_empty() && uri != REDACTED, "with_token={with_token}: {kind} SARIF location is {uri}");
        }
    }
}

// ── operator text: the `fetch` URL, `--oast-server` and the gRPC-Web endpoints ────────────────────

#[cfg(all(feature = "secretscan", feature = "oast-interactsh"))]
/// A server that answers every request with 200 and `{}` (a collaborator that accepts a registration).
async fn collaborator_server() -> u16 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let _ = stream.read(&mut buf).await;
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}").await;
                let _ = stream.shutdown().await;
            });
        }
    });
    port
}

#[cfg(feature = "secretscan")]
/// A port nothing listens on.
fn dead_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

/// `fetch` writes the final URL to stdout, as before; its log line names the URL only in the default build.
#[cfg(feature = "secretscan")]
#[tokio::test]
async fn the_fetch_log_line_holds_no_url_but_the_output_keeps_it() {
    let token = token();
    let (port, _server) = serve(false).await;
    let out = tokio::process::Command::new(env!("CARGO_BIN_EXE_evocrawl"))
        .env_remove("RUST_LOG")
        .args(["--log-level", "info", "fetch"]).arg(format!("http://127.0.0.1:{port}/api/ordinary/42?k={token}"))
        .output().await.unwrap();
    let (stdout, stderr) = (String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(stdout.contains(&token), "the output of fetch keeps the final URL: {stdout}");
    assert!(plain(&stderr).contains("fetching"), "the line was not written: {stderr}");
    assert!(!stderr.contains(&token) && !stderr.contains(&port.to_string()), "stderr holds the URL: {stderr}");
}

/// A `fetch` that fails (a refused address, and a server that redirects without end) exits with an
/// error that holds no part of the URL when `secretscan` is on.
#[cfg(feature = "secretscan")]
#[tokio::test]
async fn the_error_of_a_failed_fetch_holds_no_url() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let token = token();
    let refused = dead_port();
    let looping = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let looping_port = looping.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = looping.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let _ = stream.read(&mut buf).await;
                let reply = format!("HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{looping_port}/next-{token_part}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", token_part = "marker-loop-3f1");
                let _ = stream.write_all(reply.as_bytes()).await;
            });
        }
    });
    for (port, marker) in [(refused, token.as_str()), (looping_port, "marker-loop-3f1")] {
        let out = tokio::process::Command::new(env!("CARGO_BIN_EXE_evocrawl"))
            .env_remove("RUST_LOG")
            .args(["--log-level", "error", "fetch"]).arg(format!("http://127.0.0.1:{port}/start?k={token}"))
            .output().await.unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "the fetch should fail");
        assert!(!stderr.contains(marker) && !stderr.contains(&port.to_string()) && !stderr.contains(&token), "stderr holds the URL: {stderr}");
    }
}

/// `--oast-server`: the log lines for a registration that works and for one that fails hold no
/// operator text (the server's address) when `secretscan` is on.
#[cfg(all(feature = "secretscan", feature = "oast-interactsh"))]
#[tokio::test]
async fn the_oast_server_log_lines_hold_no_server_address() {
    let spec = json!({ "openapi": "3.1.0", "info": { "title": "t", "version": "1" }, "paths": { "/api/ordinary/42": get_operation() } });
    for (case, port, line) in [("oastok", collaborator_server().await, "registered"), ("oastfail", dead_port(), "register failed")] {
        let args = ["--oast-server".to_string(), format!("http://127.0.0.1:{port}")];
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let (_, stderr) = scan_with_args(case, false, spec.clone(), &["json"], &args, None).await.remove(0);
        assert!(plain(&stderr).contains(line), "{case}: the line was not written: {stderr}");
        assert!(!stderr.contains(&port.to_string()), "{case}: stderr holds the server address: {stderr}");
    }
    // an address that does not parse
    let args = ["--oast-server", "not a url with-marker-77"];
    let (_, stderr) = scan_with_args("oastbad", false, spec, &["json"], &args, None).await.remove(0);
    assert!(plain(&stderr).contains("init failed") && !stderr.contains("marker-77"), "stderr: {stderr}");
}

/// The two gRPC-Web log lines (oracle and mutation runtime status) name the endpoint only in the default build.
#[cfg(all(feature = "secretscan", feature = "proto-grpcweb-mutate"))]
#[tokio::test]
async fn the_grpcweb_status_lines_hold_no_endpoint() {
    // not a credential: the surface withholds an endpoint that holds one before the lines are written
    let token = "endpoint-marker-5d2";
    let (port, _server) = serve(false).await;
    let base = format!("http://127.0.0.1:{port}");
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(".scratch/test-tmp");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(format!("grpcwebstatus-{}.surface.json", std::process::id()));
    let crawl = tokio::process::Command::new(env!("CARGO_BIN_EXE_evocrawl")).arg("crawl").arg(&base).arg("-o").arg(&path).output().await.unwrap();
    assert!(crawl.status.success(), "crawl failed");
    let mut surface: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    // the scan recovers its gRPC-Web endpoints from the discovered endpoints of the surface
    let url = format!("{base}/pkg.Svc/Get?k={token}");
    surface["discovered_endpoints"].as_array_mut().unwrap().push(json!({ "url": url, "method": "POST", "source": "test" }));
    std::fs::write(&path, surface.to_string()).unwrap();
    let out = tokio::process::Command::new(env!("CARGO_BIN_EXE_evocrawl")).env_remove("RUST_LOG")
        .args(["--log-level", "info", "scan"]).arg(&path).arg("--allow-destructive").output().await.unwrap();
    let _ = std::fs::remove_file(&path);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let text = plain(&stderr);
    assert!(text.contains("BOLA/IDOR oracle runtime status") && text.contains("mutation runtime status"), "the lines were not written: {stderr}");
    assert!(!stderr.contains(token), "stderr holds the endpoint: {stderr}");
}

// ── coverage notes (detector-v2-1) ─────────────────────────────────────────────

/// Every form of the made-up token that a leak could take: plain, first character percent-encoded,
/// and every byte percent-encoded.
#[cfg(feature = "secretscan")]
fn token_forms() -> Vec<String> {
    let t = token();
    let first = format!("%{:02x}{}", t.as_bytes()[0], &t[1..]);
    let all: String = t.bytes().map(|b| format!("%{b:02x}")).collect();
    vec![t.clone(), first.clone(), first.to_uppercase(), all.clone(), all.to_uppercase()]
}

/// The places in `value` that hold a form of the token, other than the finding that reports it.
#[cfg(feature = "secretscan")]
fn stray_forms(format: &str, value: &Value) -> Vec<String> {
    let value = &if format == "sarif" { without_secret_messages(value) } else { value.clone() };
    let mut out = Vec::new();
    for form in token_forms() {
        out.extend(leaks(value, &form).into_iter().filter(|p| !is_the_report_of_the_secret(p)).map(|p| format!("{p} ({} bytes)", form.len())));
    }
    out
}

#[cfg(feature = "secretscan")]
fn assert_no_form_of_the_token(format: &str, case: &str, value: &Value) {
    let stray = stray_forms(format, value);
    assert!(stray.is_empty(), "{case}: {format} output holds a form of the token at {stray:?}");
}

/// A made-up scan report with a note, in every row type that carries one, that names the token.
#[cfg(all(feature = "discover", feature = "secretscan"))]
fn report_with_notes() -> evocrawl::detect::ScanReport {
    use evocrawl::capability::CapabilityStatus;
    let t = token();
    let mut report: evocrawl::detect::ScanReport = serde_json::from_value(json!({
        "seed": "http://fixture.invalid/", "stopped_reason": "completed",
        "pages": [], "forms": [], "endpoints": [], "discovered_endpoints": [],
        "secret_findings": [{ "provider": "github", "source_kind": "inline_script",
            "url": "http://fixture.invalid/app.js", "value": t }],
        "findings": []
    }))
    .expect("report");
    let leaking = format!("1 operation(s) not sent: PUT https://fixture.invalid/{t}/x");
    let ordinary = "2 of 3 operations answered".to_string();
    report.coverage = vec![
        evocrawl::detect::relation::RelationCoverage {
            class: evocrawl::detect::relation::RelationClass::Owner,
            status: evocrawl::detect::relation::CoverageStatus::Assessed,
            note: leaking.clone(),
        },
        evocrawl::detect::relation::RelationCoverage {
            class: evocrawl::detect::relation::RelationClass::Anonymous,
            status: evocrawl::detect::relation::CoverageStatus::Assessed,
            note: ordinary.clone(),
        },
    ];
    let capability = |note: &str| evocrawl::protocol::AdapterCapability {
        adapter: "openapi".into(),
        capability: "discover".into(),
        status: CapabilityStatus::Degraded,
        note: note.to_string(),
    };
    report.adapter_capabilities = vec![capability(&leaking), capability(&ordinary)];
    report.discovery_coverage = vec![capability(&leaking), capability(&ordinary)];
    #[cfg(feature = "inject")]
    {
        report.family_coverage = vec![
            evocrawl::detect::inject::coverage::FamilyCoverage::new("race-limit-overrun", CapabilityStatus::Unassessed, leaking.clone()),
            evocrawl::detect::inject::coverage::FamilyCoverage::new("sqli", CapabilityStatus::NotObserved, ordinary.clone()),
        ];
    }
    #[cfg(feature = "proto-grpcweb-mutate")]
    {
        // one row of each list (the mutation family, the access test), each with the credential in
        // the address and a note that names it; the second pair of notes are ordinary
        let row = |check: &str, note: String| evocrawl::detect::grpcweb_mutate::GrpcWebMutateStatus {
            endpoint: format!("https://fixture.invalid/{t}/Svc/Method"),
            status: "supported".into(),
            note,
            check: check.into(),
        };
        report.grpcweb_mutate_status = vec![
            row("", format!("1 of 3 mutations not tested (PUT https://fixture.invalid/{t}/x)")),
            row(evocrawl::detect::grpcweb_mutate::BOLA_CHECK, format!("1 of 3 comparisons not tested (GET https://fixture.invalid/{t}/y)")),
            evocrawl::detect::grpcweb_mutate::GrpcWebMutateStatus { endpoint: "*".into(), status: "unassessed".into(), note: "not selected by --scan".into(), check: String::new() },
        ];
    }
    report
}

/// The notes of the rows of every coverage table are redacted in all three formats; a note that
/// holds the credential is replaced whole, its status and its neighbours stay.
#[cfg(all(feature = "discover", feature = "secretscan"))]
#[test]
fn coverage_notes_do_not_carry_the_credential_in_any_format() {
    let mut report = report_with_notes();
    let before = every_format(&report);
    assert!(before.iter().all(|(_, value)| !leaks(value, &token()).is_empty()), "the fixture must leak before redaction");
    report.redact_secret_locations();
    for (format, value) in every_format(&report) {
        assert_no_form_of_the_token(format, "notes", &value);
    }
    let json = serde_json::to_value(&report).unwrap();
    let mut tables = vec!["coverage", "adapter_capabilities", "discovery_coverage"];
    if cfg!(feature = "inject") {
        tables.push("family_coverage");
    }
    for table in tables {
        let rows = json[table].as_array().unwrap_or_else(|| panic!("{table} kept"));
        assert_eq!(rows.len(), 2, "{table}: withheld, not dropped");
        assert!(rows.iter().any(|row| row["note"] == REDACTED), "{table}: the note that named the token is replaced whole");
        assert!(rows.iter().any(|row| row["note"] == "2 of 3 operations answered"), "{table}: the ordinary note is unchanged");
    }
    let statuses: Vec<&Value> = json["adapter_capabilities"].as_array().unwrap().iter().map(|r| &r["status"]).collect();
    assert!(statuses.iter().all(|s| **s == json!("degraded")), "status stays: {statuses:?}");
    #[cfg(feature = "inject")]
    assert!(json["family_coverage"].as_array().unwrap().iter().any(|r| r["family"] == "race-limit-overrun" && r["status"] == "unassessed"));
    #[cfg(feature = "proto-grpcweb-mutate")]
    {
        // both lists: the address and the note that names the credential are replaced whole, the
        // label, the check and the ordinary note stay
        let rows = json["grpcweb_mutate_status"].as_array().unwrap();
        assert_eq!(rows.len(), 3, "withheld, not dropped");
        for (i, check) in [(0, None), (1, Some("grpcweb-bola"))] {
            assert!(rows[i]["endpoint"] == REDACTED && rows[i]["note"] == REDACTED && rows[i]["status"] == "supported", "{}", rows[i]);
            assert_eq!(rows[i].get("check").and_then(Value::as_str), check, "{}", rows[i]);
        }
        assert!(rows[2]["endpoint"] == "*" && rows[2]["note"] == "not selected by --scan", "{}", rows[2]);
    }
    assert!(json["secret_findings"][0]["value"] == token().as_str(), "the finding keeps its value");
}

/// The six addresses of the review (detector-v2-1) in a mass-assignment note, in the three formats.
/// The server closes every write without an answer, so the note names the operation.
#[cfg(all(feature = "secretscan", feature = "authvuln"))]
#[tokio::test]
async fn a_mass_assignment_note_does_not_carry_the_credential() {
    let t = token();
    let encoded_first = format!("%{:02x}{}", t.as_bytes()[0], &t[1..]);
    let put = |path: String| {
        json!({ path: { "put": {
            "requestBody": { "content": { "application/json": { "schema": { "type": "object" } } } },
            "responses": { "200": { "description": "ok" } } } } })
    };
    let unfilled = json!({ "v": { "default": "" } });
    // (case, server URL or null for the server's own, path)
    let cases: Vec<(&str, Value, String)> = vec![
        ("path", Value::Null, format!("/api/{t}/x")),
        ("path-encoded", Value::Null, format!("/api/{encoded_first}/x")),
        ("userinfo", json!([{ "url": format!("http://{t}@{{host}}") }]), "/api/x".to_string()),
        ("path-unfilled", json!([{ "url": "{base}/{v}", "variables": unfilled }]), format!("/api/{t}/x")),
        ("userinfo-unfilled", json!([{ "url": format!("http://{t}@{{host}}/{{v}}"), "variables": unfilled }]), "/api/x".to_string()),
        ("query", json!([{ "url": format!("{{base}}?k={t}") }]), "/api/x".to_string()),
    ];
    let mut failures = Vec::new();
    for (case, servers, path) in cases {
        let mut spec = json!({ "openapi": "3.1.0", "info": { "title": "t", "version": "1" }, "paths": put(path) });
        if !servers.is_null() {
            spec["servers"] = servers;
        }
        let outputs = scan_with_args(
            case, true, spec, &["json", "ndjson", "sarif"],
            &["--scan", "mass-assignment", "--allow-destructive"], None,
        )
        .await;
        for (_, stderr) in &outputs {
            assert!(!stderr.contains(&t), "{case}: stderr holds the token");
        }
        let json: Value = serde_json::from_str(&outputs[0].0).unwrap();
        let ndjson: Vec<Value> = outputs[1].0.lines().map(|line| serde_json::from_str(line).unwrap()).collect();
        let sarif: Value = serde_json::from_str(&outputs[2].0).unwrap();
        for (format, stray) in [
            ("json", stray_forms("json", &json)),
            ("ndjson", ndjson.iter().flat_map(|record| stray_forms("ndjson", record)).collect()),
            ("sarif", stray_forms("sarif", &sarif)),
        ] {
            if !stray.is_empty() {
                failures.push(format!("{case}/{format}: {stray:?}"));
            }
        }
        let row = json["family_coverage"].as_array().and_then(|rows| rows.iter().find(|r| r["family"] == "mass-assignment"));
        assert!(row.is_some_and(|r| r["status"] == "unassessed"), "{case}: the row and its status stay: {row:?}");
    }
    assert!(failures.is_empty(), "a form of the token is in the output: {failures:#?}");
}
