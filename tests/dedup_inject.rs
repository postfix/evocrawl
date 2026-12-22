//! method-in-dedup-keys, the injection detectors (sqli, nosqli, cmdi, ssti, path-traversal,
//! open-redirect, header-injection): the method is part of what a detector has already reported, and a
//! field it could not test is counted in its coverage row instead of reading as "nothing found".
//!
//! Each case is one fixture route that is vulnerable the same way whether the field comes in the query
//! (GET) or in a form body (POST), run through the public seam: `Detector::run` + `family_coverage`.

#![cfg(feature = "inject")]

mod common;

use std::sync::atomic::AtomicUsize;
use std::sync::Arc;

use url::Url;

use evocrawl::capability::CapabilityStatus;
use evocrawl::detect::candidate::{Candidate, Locus};
use evocrawl::detect::harness::{Harness, Identity, ScanConfig};
use evocrawl::detect::Detector;
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::scope::Scope;
use evocrawl::surface::Input;

use common::{FixtureRequest, FixtureServer};

type Reply = (u16, Vec<(String, String)>, String);

/// The value of `name` in the query or, failing that, in the urlencoded body.
fn value(req: &FixtureRequest, name: &str) -> String {
    for src in [&req.query, &req.body] {
        if let Some((_, v)) = url::form_urlencoded::parse(src.as_bytes()).find(|(k, _)| k == name) {
            return v.into_owned();
        }
    }
    String::new()
}

fn text(body: String) -> Reply {
    (200, vec![("Content-Type".to_string(), "text/html".to_string())], body)
}

/// The first `open a*b close` of `s` replaced by the product: "the engine/shell evaluated it".
fn eval_first_arith(s: &str, open: &str, close: &str) -> Option<String> {
    let start = s.find(open)?;
    let after = start + open.len();
    let end = after + s[after..].find(close)?;
    let (a, b) = s[after..end].split_once('*')?;
    let product = a.trim().parse::<u64>().ok()? * b.trim().parse::<u64>().ok()?;
    Some(format!("{}{}{}", &s[..start], product, &s[end + close.len()..]))
}

/// One detector against one vulnerable route.
struct Case {
    name: &'static str,
    kind: &'static str,
    path: &'static str,
    field: &'static str,
    /// The POST candidate carries its field in the query (nosqli reads only query and JSON loci).
    post_in_query: bool,
    make: fn() -> Box<dyn Detector>,
    reply: fn(&FixtureRequest) -> Reply,
}

/// The detectors under test; `DEDUP_ONLY=<name>` narrows a run to one (to see one detector fail alone).
fn cases() -> Vec<Case> {
    let only = std::env::var("DEDUP_ONLY").ok();
    all_cases().into_iter().filter(|c| only.as_deref().is_none_or(|n| n == c.name)).collect()
}

fn all_cases() -> Vec<Case> {
    use evocrawl::detect::{
        cmdi::CmdiDetector, header_injection::HeaderInjectionDetector, nosqli::NosqliDetector,
        open_redirect::OpenRedirectDetector, path_traversal::PathTraversalDetector,
        sqli::SqliDetector, ssti::SstiDetector,
    };
    vec![
        Case {
            name: "sqli",
            kind: "sqli",
            path: "/db",
            field: "q",
            post_in_query: false,
            make: || Box::new(SqliDetector::new()),
            reply: |r| {
                let v = value(r, "q");
                text(if v.contains('\'') {
                    "You have an error in your SQL syntax; check the manual".to_string()
                } else {
                    "<p>ok</p>".to_string()
                })
            },
        },
        Case {
            name: "nosqli",
            kind: "nosqli",
            path: "/nosql",
            field: "q",
            post_in_query: true,
            make: || Box::new(NosqliDetector::new()),
            reply: |r| {
                // an Express-`qs` style parser: a bracket key `q[$op]` is an operator, else the scalar
                let mut scalar = String::new();
                let mut op = None;
                for src in [&r.query, &r.body] {
                    for (k, v) in url::form_urlencoded::parse(src.as_bytes()) {
                        if k == "q" {
                            scalar = v.into_owned();
                        } else if k.starts_with("q[$") {
                            op = Some(v.into_owned());
                        }
                    }
                }
                let v = op.unwrap_or(scalar);
                text(if v.starts_with("evobenign") {
                    "<table><tr><td>alice</td><td>engineering</td><td>match</td></tr><tr><td>bob</td><td>finance</td><td>match</td></tr><tr><td>carol</td><td>operations</td><td>match</td></tr></table>".to_string()
                } else {
                    "<p>No results found.</p>".to_string()
                })
            },
        },
        Case {
            name: "ssti",
            kind: "ssti",
            path: "/tpl",
            field: "name",
            post_in_query: false,
            make: || Box::new(SstiDetector::new()),
            reply: |r| {
                let raw = value(r, "name");
                text(format!("<p>Hello {}!</p>", eval_first_arith(&raw, "{{", "}}").unwrap_or(raw)))
            },
        },
        Case {
            name: "cmdi",
            kind: "cmdi",
            path: "/ping",
            field: "host",
            post_in_query: false,
            make: || Box::new(CmdiDetector::new()),
            reply: |r| {
                let raw = value(r, "host");
                text(format!("PING output: {}", eval_first_arith(&raw, "$((", "))").unwrap_or(raw)))
            },
        },
        Case {
            name: "open-redirect",
            kind: "open-redirect",
            path: "/go",
            field: "next",
            post_in_query: false,
            make: || Box::new(OpenRedirectDetector::new()),
            reply: |r| (302, vec![("Location".to_string(), value(r, "next"))], String::new()),
        },
        Case {
            name: "path-traversal",
            kind: "path-traversal",
            path: "/download",
            field: "file",
            post_in_query: false,
            make: || Box::new(PathTraversalDetector::new()),
            reply: |r| {
                let file = value(r, "file");
                text(if file.contains("passwd") {
                    "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n".to_string()
                } else {
                    format!("<p>ok: {file}</p>")
                })
            },
        },
        Case {
            name: "header-injection",
            kind: "header-injection",
            path: "/hdr",
            field: "p",
            post_in_query: false,
            make: || Box::new(HeaderInjectionDetector::new()),
            reply: |r| {
                // a weak filter that leaves raw CRLF intact: the body split is the oracle that fires
                let v = value(r, "p").replace("Set-Cookie", "X-Blocked");
                (
                    200,
                    vec![
                        ("X-Reflect".to_string(), v),
                        ("Content-Type".to_string(), "text/html".to_string()),
                    ],
                    "<html><body>trailing</body></html>".to_string(),
                )
            },
        },
    ]
}

fn harness(server: &FixtureServer, allow_destructive: bool, blocklist: &[&str]) -> Harness {
    let seed = Url::parse(&server.base_url()).unwrap();
    let config = Arc::new(ScanConfig {
        scope: Scope::new(&seed, &[], &[], &[]),
        allow_destructive,
        destructive_blocklist: blocklist.iter().map(|s| s.to_string()).collect(),
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(1000)),
        budget_max: 1000,
    });
    Harness { config, identity: Arc::new(Identity::anonymous().unwrap()) }
}

/// The field in the query of a GET page, and the same field in a POST form, of one path.
fn get(base: &str, path: &str, field: &str) -> Candidate {
    Candidate {
        method: "GET".to_string(),
        url: format!("{base}{path}?{field}=x"),
        locus: Locus::QueryParam(field.to_string()),
        endpoint_template: format!("{base}{path}"),
    }
}

fn post(base: &str, path: &str, field: &str, in_query: bool) -> Candidate {
    if in_query {
        return Candidate { method: "POST".to_string(), ..get(base, path, field) };
    }
    let control = Input { name: field.to_string(), kind: "text".to_string(), value: None, placeholder: None };
    Candidate {
        method: "POST".to_string(),
        url: format!("{base}{path}"),
        locus: Locus::FormField { field: field.to_string(), controls: Arc::from(vec![control]) },
        endpoint_template: format!("{base}{path}"),
    }
}

async fn server_for(c: &Case) -> FixtureServer {
    let server = FixtureServer::new().await;
    let reply = c.reply;
    server.register_raw(c.path, Arc::new(reply));
    server
}

/// A GET and a POST of one path and field are two fields: both are tested, and both are reported.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_get_and_a_post_of_one_path_and_field_are_both_reported() {
    for c in cases() {
        let server = server_for(&c).await;
        let base = server.base_url();
        let h = harness(&server, true, &[]);
        let det = (c.make)();
        let from_get = det.run(&get(&base, c.path, c.field), &h).await.unwrap();
        assert_eq!(from_get.len(), 1, "{}: the GET control must fire", c.name);
        let from_post = det.run(&post(&base, c.path, c.field, c.post_in_query), &h).await.unwrap();
        assert_eq!(from_post.len(), 1, "{}: the POST of the same path and field is a field of its own", c.name);
        assert!(from_post.iter().all(|f| f.kind == c.kind && f.request.method == "POST"), "{}", c.name);
    }
}

/// The same method twice is still one report: the key did not become finer than the method.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_same_method_twice_is_reported_once() {
    for c in cases() {
        let server = server_for(&c).await;
        let base = server.base_url();
        let h = harness(&server, true, &[]);
        let det = (c.make)();
        assert_eq!(det.run(&get(&base, c.path, c.field), &h).await.unwrap().len(), 1, "{}", c.name);
        assert_eq!(det.run(&get(&base, c.path, c.field), &h).await.unwrap().len(), 0, "{}", c.name);
    }
}

/// A field that only a POST reaches, without `--allow-destructive`: not tested, and the row says so
/// (it does not read as a clean "nothing observed", nor as a fixed "probed" text).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_post_only_field_without_allow_destructive_is_counted_as_not_tested() {
    for c in cases() {
        let server = server_for(&c).await;
        let base = server.base_url();
        let h = harness(&server, false, &[]);
        let det = (c.make)();
        let found = det.run(&post(&base, c.path, c.field, c.post_in_query), &h).await.unwrap();
        assert!(found.is_empty(), "{}", c.name);
        let row = &det.family_coverage()[0];
        assert!(row.note.contains("1 field not tested"), "{}: {}", c.name, row.note);
        assert!(row.note.contains("method gate"), "{}: {}", c.name, row.note);
        assert_eq!(row.status, CapabilityStatus::PolicyBlocked, "{}: nothing was tested", c.name);
        assert!(
            !row.note.contains("; no ") && !row.note.starts_with("probed"),
            "{}: nothing was sent, so the row must not claim a probe that found nothing: {}",
            c.name,
            row.note
        );
    }
}

/// A blocked word in the address of a GET field: the destructive-URL gate refuses it, and it is counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_blocked_word_in_a_get_field_is_counted() {
    for c in cases() {
        let server = server_for(&c).await;
        let base = server.base_url();
        let h = harness(&server, false, &[c.path.trim_start_matches('/')]);
        let det = (c.make)();
        let found = det.run(&get(&base, c.path, c.field), &h).await.unwrap();
        assert!(found.is_empty(), "{}", c.name);
        let row = &det.family_coverage()[0];
        assert!(row.note.contains("1 field not tested"), "{}: {}", c.name, row.note);
        assert!(row.note.contains("destructive-URL gate"), "{}: {}", c.name, row.note);
        assert_ne!(row.status, CapabilityStatus::NotObserved, "{}", c.name);
    }
}

/// A detector that tested a field and found nothing keeps its quiet row, without a count.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tested_field_with_nothing_found_adds_no_count() {
    let server = FixtureServer::new().await;
    server.register("/safe2", Arc::new(|_| (200, "text/html".to_string(), "<p>static</p>".to_string())));
    let base = server.base_url();
    let h = harness(&server, true, &[]);
    for c in cases() {
        let det = (c.make)();
        let found = det.run(&get(&base, "/safe2", "q"), &h).await.unwrap();
        assert!(found.is_empty(), "{}", c.name);
        let row = &det.family_coverage()[0];
        assert!(!row.note.contains("not tested"), "{}: {}", c.name, row.note);
    }
}
