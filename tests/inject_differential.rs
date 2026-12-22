//! v7.0 Phase 43 — SQLi + NoSQLi differential-oracle integration tests (SQLI-01, NOSQLI-01).
//!
//! Gated on `inject` (a default `cargo test` sees zero tests here → default build untouched).
//! Net-free: every probe rides the in-process `FixtureServer` through the gated `Harness::inject` /
//! `Harness::inject_json` doors. Fixtures URL-decode the injected value (the harness percent-encodes
//! query values AND keys) and emulate a DBMS-erroring / boolean-controllable / operator-parsing app to
//! exercise each oracle and its firing negative controls (C2 non-deterministic baseline, H2
//! baseline-already-has-error).

#![cfg(feature = "inject")]

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use url::Url;

use evocrawl::capability::CapabilityStatus;
use evocrawl::detect::candidate::{Candidate, Locus};
use evocrawl::detect::harness::{Harness, Identity, ScanConfig};
use evocrawl::detect::nosqli::NosqliDetector;
use evocrawl::detect::sqli::SqliDetector;
use evocrawl::detect::Detector;
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::scope::Scope;

use common::FixtureServer;

/// URL-decode a named query param from a raw query string (the harness percent-encodes values).
fn decoded_param(query: &str, name: &str) -> Option<String> {
    url::form_urlencoded::parse(query.as_bytes())
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.into_owned())
}

/// The effective query field/value under an Express-`qs`/PHP-array parser: a bracket-key `q[$op]`
/// (operator interpreted) else the scalar `q`. Returns `(value, is_operator)`.
fn qs_effective(query: &str, field: &str) -> (String, bool) {
    let mut scalar = None;
    for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
        let k = k.into_owned();
        if k == field {
            scalar = Some(v.into_owned());
        } else if let Some(open) = k.find('[')
            && k.ends_with(']')
            && k[..open] == *field
            && k[open + 1..].starts_with('$')
        {
            return (v.into_owned(), true); // operator object interpreted
        }
    }
    (scalar.unwrap_or_default(), false)
}

fn harness_with(server: &FixtureServer, allow_destructive: bool) -> Harness {
    let seed = Url::parse(&server.base_url()).unwrap();
    let scope = Scope::new(&seed, &[], &[], &[]);
    let budget = 1000usize;
    let config = Arc::new(ScanConfig {
        scope,
        allow_destructive,
        destructive_blocklist: vec![],
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(budget)),
        budget_max: budget,
    });
    let identity = Arc::new(Identity::anonymous().unwrap());
    Harness { config, identity }
}

fn harness_for(server: &FixtureServer) -> Harness {
    harness_with(server, false)
}

fn query_candidate(url: &str, param: &str) -> Candidate {
    Candidate {
        method: "GET".to_string(),
        url: url.to_string(),
        locus: Locus::QueryParam(param.to_string()),
        endpoint_template: url.to_string(),
    }
}

/// A large, distinctive "records" page so a found/not-found differential is far below θ.
fn records_page(tag: &str) -> String {
    format!(
        "<html><body><table id=\"results\">\
         <tr><td>alice</td><td>engineering</td><td>{tag}</td></tr>\
         <tr><td>bob</td><td>finance</td><td>{tag}</td></tr>\
         <tr><td>carol</td><td>operations</td><td>{tag}</td></tr>\
         </table></body></html>"
    )
}

const NO_RESULTS: &str = "<html><body><p id=\"empty\">No results found.</p></body></html>";

// ── SQLi: error fingerprint ─────────────────────────────────────────────────────

/// SC1(a): a `'` breaks the SQL and the app leaks a MySQL error → FIRM (`kind:"sqli"` / CWE-89) with a
/// differential error fingerprint. Baseline (no quote) carries no error.
#[tokio::test]
async fn sqli_error_fingerprint_fires_on_mysql() {
    let server = FixtureServer::new().await;
    server.register(
        "/query",
        Arc::new(|req| {
            let v = decoded_param(&req.query, "id").unwrap_or_default();
            if v.contains('\'') {
                (
                    200,
                    "text/html".to_string(),
                    "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version near ''' at line 1".to_string(),
                )
            } else {
                (200, "text/html".to_string(), format!("<p>row {v}</p>"))
            }
        }),
    );
    let url = format!("{}/query?id=1", server.base_url());
    let harness = harness_for(&server);
    let det = SqliDetector::new();
    let findings = det.run(&query_candidate(&url, "id"), &harness).await.unwrap();
    assert_eq!(findings.len(), 1, "a differential MySQL error must fire");
    let f = &findings[0];
    assert_eq!(f.kind, "sqli");
    assert_eq!(f.cwe, Some(89));
    assert!(f.evidence.contains("error:mysql"), "evidence names the DBMS: {}", f.evidence);
    assert!(f.evidence.contains("differential"), "evidence attests the baseline differential");
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::Supported);
}

/// SC3(b) / H2 negative control: an endpoint whose benign baseline ALREADY contains a DBMS-error-shaped
/// string MUST NOT fire the error oracle (the fingerprint is not attributable to injection).
#[tokio::test]
async fn sqli_error_baseline_already_has_error_does_not_fire() {
    let server = FixtureServer::new().await;
    // Static page that always prints SQL prose (a homepage/WAF page) regardless of input.
    server.register(
        "/hasql",
        Arc::new(|_req| {
            (
                200,
                "text/html".to_string(),
                "<html><body><h1>SQL Tips</h1><p>You have an error in your SQL syntax if you forget a quote.</p></body></html>".to_string(),
            )
        }),
    );
    let url = format!("{}/hasql?id=1", server.base_url());
    let harness = harness_for(&server);
    let det = SqliDetector::new();
    let findings = det.run(&query_candidate(&url, "id"), &harness).await.unwrap();
    assert!(findings.is_empty(), "baseline-already-has-error must not fire (H2)");
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::NotObserved);
}

// ── SQLi: boolean differential ───────────────────────────────────────────────────

/// SC1(b): a boolean-controllable endpoint (row returned iff `AND X=Y` holds) → FIRM via the P40
/// stability-baselined three-way differential.
#[tokio::test]
async fn sqli_boolean_differential_fires() {
    let server = FixtureServer::new().await;
    server.register(
        "/bool",
        Arc::new(|req| {
            let v = decoded_param(&req.query, "id").unwrap_or_default();
            // Emulate `SELECT ... WHERE id=<v>`: an injected `AND X=Y` gates the row on X==Y.
            let matched = if let Some((_, cond)) = v.split_once(" AND ") {
                match cond.split_once('=') {
                    Some((l, r)) => l.trim().trim_matches('\'') == r.trim().trim_matches('\''),
                    None => true,
                }
            } else {
                true
            };
            if matched {
                (200, "text/html".to_string(), records_page("row"))
            } else {
                (200, "text/html".to_string(), NO_RESULTS.to_string())
            }
        }),
    );
    let url = format!("{}/bool?id=1", server.base_url());
    let harness = harness_for(&server);
    let det = SqliDetector::new();
    let findings = det.run(&query_candidate(&url, "id"), &harness).await.unwrap();
    assert_eq!(findings.len(), 1, "a boolean differential must fire");
    let f = &findings[0];
    assert_eq!(f.kind, "sqli");
    assert_eq!(f.cwe, Some(89));
    assert!(f.evidence.contains("boolean"), "evidence names the boolean sub-technique: {}", f.evidence);
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::Supported);
}

/// SC3(a) / C2 negative control: a non-deterministic endpoint (fresh random noise each fetch) fails
/// the stability baseline → NO SQLi finding (the boolean differential is meaningless there).
#[tokio::test]
async fn sqli_nondeterministic_baseline_does_not_fire() {
    let server = FixtureServer::new().await;
    let ctr = Arc::new(AtomicUsize::new(0));
    server.register(
        "/noisy",
        Arc::new(move |_req| {
            // 40 unique tokens per response — not a UUID/epoch/token= shape, so `idor::normalize`
            // cannot strip it; two fetches share ~no tokens → similarity below θ (is_stable false).
            let base = ctr.fetch_add(1, Ordering::Relaxed) * 1000;
            let junk: String = (0..40)
                .map(|i| format!("z{:x}q ", base + i))
                .collect();
            (200, "text/html".to_string(), format!("<html><body>{junk}</body></html>"))
        }),
    );
    let url = format!("{}/noisy?id=1", server.base_url());
    let harness = harness_for(&server);
    let det = SqliDetector::new();
    let findings = det.run(&query_candidate(&url, "id"), &harness).await.unwrap();
    assert!(findings.is_empty(), "a non-deterministic baseline must not fire (C2)");
}

// ── NoSQLi: query-string bracket key ─────────────────────────────────────────────

/// SC2: a server that parses Express-`qs` bracket keys → the `$eq` preserve/break differential fires
/// FIRM (`kind:"nosqli"` / CWE-943).
#[tokio::test]
async fn nosqli_query_string_bracket_key_fires() {
    let server = FixtureServer::new().await;
    server.register(
        "/nosql",
        Arc::new(|req| {
            let (value, _is_op) = qs_effective(&req.query, "q");
            // A record exists for the benign value; the random-nonexistent one does not.
            if value.starts_with("evobenign") {
                (200, "text/html".to_string(), records_page("match"))
            } else {
                (200, "text/html".to_string(), NO_RESULTS.to_string())
            }
        }),
    );
    let url = format!("{}/nosql?q=seed", server.base_url());
    let harness = harness_for(&server);
    let det = NosqliDetector::new();
    let findings = det.run(&query_candidate(&url, "q"), &harness).await.unwrap();
    assert_eq!(findings.len(), 1, "operator injection via bracket key must fire");
    let f = &findings[0];
    assert_eq!(f.kind, "nosqli");
    assert_eq!(f.cwe, Some(943));
    assert!(f.evidence.contains("$eq"), "evidence names the confirmation operator: {}", f.evidence);
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::Supported);
}

/// SC2 negative control (M5): a server that does NOT parse bracket keys (reads only the scalar `q`,
/// which the detector strips for the operator candidate) MUST NOT fire.
#[tokio::test]
async fn nosqli_non_parsing_server_does_not_fire() {
    let server = FixtureServer::new().await;
    server.register(
        "/literal",
        Arc::new(|req| {
            // Only the scalar `q` is read; `q[$eq]` is an unknown param → ignored.
            let value = decoded_param(&req.query, "q").unwrap_or_default();
            if value.starts_with("evobenign") {
                (200, "text/html".to_string(), records_page("match"))
            } else {
                (200, "text/html".to_string(), NO_RESULTS.to_string())
            }
        }),
    );
    let url = format!("{}/literal?q=seed", server.base_url());
    let harness = harness_for(&server);
    let det = NosqliDetector::new();
    let findings = det.run(&query_candidate(&url, "q"), &harness).await.unwrap();
    assert!(findings.is_empty(), "a server that ignores the bracket key must not fire (M5)");
}

/// SC3 / C2 negative control: a non-deterministic endpoint yields NO NoSQLi finding either.
#[tokio::test]
async fn nosqli_nondeterministic_baseline_does_not_fire() {
    let server = FixtureServer::new().await;
    let ctr = Arc::new(AtomicUsize::new(0));
    server.register(
        "/noisy",
        Arc::new(move |_req| {
            let base = ctr.fetch_add(1, Ordering::Relaxed) * 1000;
            let junk: String = (0..40).map(|i| format!("z{:x}q ", base + i)).collect();
            (200, "text/html".to_string(), format!("<html><body>{junk}</body></html>"))
        }),
    );
    let url = format!("{}/noisy?q=seed", server.base_url());
    let harness = harness_for(&server);
    let det = NosqliDetector::new();
    let findings = det.run(&query_candidate(&url, "q"), &harness).await.unwrap();
    assert!(findings.is_empty(), "a non-deterministic baseline must not fire (C2)");
}

// ── NoSQLi: JSON body operator (proto) ───────────────────────────────────────────

/// SC2: the JSON-body plane (`proto`) fires FIRM via `inject_json` — the `$eq` operator object built by
/// a ≥2-key path is interpreted by the app.
#[cfg(feature = "proto")]
#[tokio::test]
async fn nosqli_json_body_operator_fires() {
    let server = FixtureServer::new().await;
    server.register(
        "/api",
        Arc::new(|req| {
            // Read `filter.q`: a string (scalar) or a `{"$eq":..}` object (operator interpreted).
            let value = serde_json::from_str::<serde_json::Value>(&req.body)
                .ok()
                .and_then(|body| {
                    let q = body.get("filter")?.get("q")?.clone();
                    match q {
                        serde_json::Value::String(s) => Some(s),
                        serde_json::Value::Object(m) => {
                            m.get("$eq").and_then(|v| v.as_str().map(str::to_string))
                        }
                        _ => None,
                    }
                })
                .unwrap_or_default();
            if value.starts_with("evobenign") {
                (200, "application/json".to_string(), records_page("json"))
            } else {
                (200, "application/json".to_string(), NO_RESULTS.to_string())
            }
        }),
    );
    let url = format!("{}/api", server.base_url());
    // A JSON-body POST is destructive-gated; the app models a read-only filter, so allow it here.
    let harness = harness_with(&server, true);
    let candidate = Candidate {
        method: "POST".to_string(),
        url: url.clone(),
        locus: Locus::JsonBody {
            base: "{\"filter\":{}}".to_string(),
            path: vec!["filter".to_string(), "q".to_string()],
        },
        endpoint_template: url,
    };
    let det = NosqliDetector::new();
    let findings = det.run(&candidate, &harness).await.unwrap();
    assert_eq!(findings.len(), 1, "JSON-body operator injection must fire");
    let f = &findings[0];
    assert_eq!(f.kind, "nosqli");
    assert_eq!(f.cwe, Some(943));
    assert!(f.evidence.contains("JSON"), "evidence names the JSON-body plane: {}", f.evidence);
    assert_eq!(det.family_coverage()[0].status, CapabilityStatus::Supported);
}
