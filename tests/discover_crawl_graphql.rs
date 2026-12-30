//! `crawl --evo --undoc-discovery` against a GraphQL endpoint: the crawl finds query fields that no
//! description names, sends only queries, and nothing leaves the scope.

#![cfg(feature = "discover")]

mod common;

use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use evocrawl::auth::Auth;
use evocrawl::crawl::{CrawlOptions, EvoRunConfig, crawl};
use evocrawl::destructive::default_blocklist;
use evocrawl::evo::{EngineConfig, EvoEgressConfig};
use evocrawl::report::AttackSurface;

use common::{FixtureRequest, FixtureServer};

fn options() -> CrawlOptions {
    CrawlOptions {
        concurrency: 1,
        max_depth: 3,
        max_pages: 20,
        crawl_timeout: None,
        request_timeout: Duration::from_secs(5),
        max_redirects: 5,
        scope_hosts: Vec::new(),
        includes: Vec::new(),
        excludes: Vec::new(),
        rate_per_sec: 0,
        respect_robots: false,
        destructive_filter: true,
        destructive_blocklist: default_blocklist(),
        user_agent: "evocrawl-test/0.1".to_string(),
        auth: Auth::None,
        cookies_txt: None,
        cookies_json: None,
        headers_file: None,
        relogin_max_attempts: 0,
        relogin_backoff: Duration::from_millis(1),
        relogin_markers: Vec::new(),
        ladder: evocrawl::ladder::LadderConfig::default(),
        evo: Some(EvoRunConfig {
            engine: EngineConfig { seed: 7, generations: 8, ..Default::default() },
            egress: EvoEgressConfig { submit_forms: false, max_requests: 0 },
            sidecar_bin: None,
            undoc_discovery: true,
            // the default cap: the REST candidates alone fill it
            undoc_probe_budget: 0,
        }),
        deployment_id: None,
    }
}

/// A page with a form whose script calls `/graphql` and a GraphQL address on another host. The
/// endpoint knows the query fields `adminUsers` (reflects its argument) and `secrets`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn crawl_discovers_undocumented_graphql_fields_and_arguments() {
    let server = FixtureServer::new().await;
    let other = FixtureServer::new().await;
    let sent_elsewhere = Arc::new(AtomicUsize::new(0));
    let count = sent_elsewhere.clone();
    other.register_fallback(Arc::new(move |_: &FixtureRequest| {
        count.fetch_add(1, Ordering::Relaxed);
        (200, "application/json".to_string(), "{}".to_string())
    }));
    // another host name, so outside the scope of the seed
    let page = format!(
        "<html><body><form method=\"get\" action=\"/search\"><input name=\"q\" type=\"text\"></form>\
         <script>fetch('http://localhost:{}/graphql'); fetch('/graphql');</script></body></html>",
        other.port()
    );
    server.register("/", Arc::new(move |_| (200, "text/html".to_string(), page.clone())));
    let documents = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen = documents.clone();
    server.register(
        "/graphql",
        Arc::new(move |request: &FixtureRequest| {
            let document = serde_json::from_str::<serde_json::Value>(&request.body)
                .ok()
                .and_then(|body| body.get("query")?.as_str().map(str::to_string));
            let Some(document) = document else {
                return (400, "application/json".to_string(), "{}".to_string());
            };
            seen.lock().unwrap().push(document.clone());
            let field = document.split(['{', '(', '}']).nth(1).unwrap_or_default().trim().to_string();
            let argument = document.split_once('(').and_then(|(_, rest)| rest.split_once(':'));
            let body = match field.as_str() {
                // `adminUsers` knows the argument `filter` and returns its value
                "adminUsers" => match argument {
                    Some(("filter", value)) => serde_json::json!({ "data": { "adminUsers": value.split('"').nth(1) } }),
                    Some((name, _)) => serde_json::json!({ "errors": [{ "message": format!("Unknown argument \"{name}\" on field \"Query.adminUsers\".") }] }),
                    None => serde_json::json!({ "data": { "adminUsers": null } }),
                },
                "secrets" => serde_json::json!({ "data": { "secrets": null } }),
                _ => serde_json::json!({ "errors": [{ "message": format!("Cannot query field \"{field}\" on type \"Query\".") }] }),
            };
            (200, "application/json".to_string(), body.to_string())
        }),
    );

    let base = server.base_url();
    let surface = AttackSurface::from_report(crawl(&base, options()).await.unwrap());

    let mut found: Vec<(&str, &str, Vec<&str>)> = surface
        .graphql_operations
        .iter()
        .map(|op| (op.name.as_str(), op.recovery.as_str(), op.args.iter().map(|a| a.name.as_str()).collect()))
        .collect();
    found.sort();
    assert_eq!(
        found,
        [
            ("adminUsers", "guessed+undoc-graphql-field+undoc-graphql-arg", vec!["filter"]),
            ("secrets", "guessed+undoc-graphql-field", vec![]),
        ]
    );
    let endpoint = format!("{base}/graphql");
    assert!(surface.graphql_operations.iter().all(|op| op.endpoint == endpoint && op.op_type == "query" && !op.mutating));
    let documents = documents.lock().unwrap();
    assert!(documents.iter().all(|d| d.starts_with("query ")), "something that is no query was sent: {documents:?}");
    assert_eq!(sent_elsewhere.load(Ordering::Relaxed), 0, "a request left for the out-of-scope host");
}

/// The surface of such a crawl goes into `scan`, whose introspection can name a field the crawl had
/// guessed. The field is listed once, as the schema describes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scan_lists_a_guessed_field_that_introspection_names_once() {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    server.register(
        "/graphql",
        Arc::new(|request: &FixtureRequest| {
            let body = if request.body.contains("__schema") {
                serde_json::json!({ "data": { "__schema": { "queryType": { "name": "Query" }, "mutationType": null,
                    "types": [{ "kind": "OBJECT", "name": "Query", "fields": [
                        { "name": "secrets", "args": [], "type": { "kind": "SCALAR", "name": "String", "ofType": null } }] }] } } })
            } else {
                serde_json::json!({ "data": null })
            };
            (200, "application/json".to_string(), body.to_string())
        }),
    );
    let guessed = |name: &str| evocrawl::surface::GraphQlOperation {
        name: name.to_string(),
        op_type: "query".to_string(),
        endpoint: format!("{base}/graphql"),
        args: Vec::new(),
        return_type: String::new(),
        recovery: "guessed+undoc-graphql-field".to_string(),
        schema_existence: true,
        operation_reachable: true,
        mutating: false,
    };
    let mut surface = common::blank_surface(&base);
    surface.pages.push(evocrawl::report::PageEntry { url: format!("{base}/graphql"), status: 200, auth_state: "anonymous".into() });
    surface.graphql_operations = vec![guessed("secrets"), guessed("adminUsers")];

    let report = scan(&surface).await;

    let mut listed: Vec<(&str, &str)> = report["graphql_operations"]
        .as_array()
        .unwrap_or_else(|| panic!("no operations: {report}"))
        .iter()
        .map(|op| (op["name"].as_str().unwrap(), op["recovery"].as_str().unwrap()))
        .collect();
    listed.sort();
    assert_eq!(listed, [("adminUsers", "guessed+undoc-graphql-field"), ("secrets", "introspection")]);
}

/// `evocrawl scan --scan xss` on `surface`; the JSON report.
async fn scan(surface: &AttackSurface) -> serde_json::Value {
    // the tests of this file run at the same time: each call has its own files
    static CALLS: AtomicUsize = AtomicUsize::new(0);
    let call = CALLS.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir();
    let input = dir.join(format!("guessed_once_{}_{call}.json", std::process::id()));
    let output = dir.join(format!("guessed_once_{}_{call}.out.json", std::process::id()));
    std::fs::write(&input, serde_json::to_string(surface).unwrap()).unwrap();
    let argv = [
        "scan".into(), input.clone().into_os_string(), "--scan".into(), "xss".into(),
        "--format".into(), "json".into(), "-o".into(), output.clone().into_os_string(),
    ] as [std::ffi::OsString; 8];
    let bin = env!("CARGO_BIN_EXE_evocrawl");
    let run = tokio::task::spawn_blocking(move || {
        std::process::Command::new(bin).args(&argv).env("RUST_LOG", "off").output().expect("spawn evocrawl")
    })
    .await
    .unwrap();
    assert!(run.status.success(), "scan failed: {}", String::from_utf8_lossy(&run.stderr));
    let report: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&output).unwrap()).unwrap();
    let _ = [input, output].map(std::fs::remove_file);
    report
}

/// A page with a form whose script is `script`.
fn page_with(script: &str) -> String {
    format!("<html><body><form method=\"get\" action=\"/search\"><input name=\"q\" type=\"text\"></form><script>{script}</script></body></html>")
}

/// A fixture with the pages `(path, script)` that records `(method, path, body)` of every request.
/// `POST` to a path in `graphql` is answered as a GraphQL server with no fields; every other
/// request without a page is 404.
async fn site(pages: &[(&str, &str)], graphql: &[&str]) -> (FixtureServer, Arc<Mutex<Vec<(String, String, String)>>>) {
    let server = FixtureServer::new().await;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let pages: Vec<(String, String)> = pages.iter().map(|(p, s)| (p.to_string(), page_with(s))).collect();
    let graphql: Vec<String> = graphql.iter().map(|p| p.to_string()).collect();
    let record = seen.clone();
    server.register_fallback(Arc::new(move |r: &FixtureRequest| {
        record.lock().unwrap().push((r.method.clone(), r.path.clone(), r.body.clone()));
        if r.method == "POST" && graphql.contains(&r.path) {
            let body = if r.body.contains("__typename") {
                "{\"data\":{\"__typename\":\"Query\"}}"
            } else {
                "{\"errors\":[{\"message\":\"Cannot query field \\\"x\\\" on type \\\"Query\\\".\"}]}"
            };
            return (200, "application/json".to_string(), body.to_string());
        }
        match pages.iter().find(|(path, _)| *path == r.path) {
            Some((_, page)) => (200, "text/html".to_string(), page.clone()),
            None => (404, "text/html".to_string(), "<html></html>".to_string()),
        }
    }));
    (server, seen)
}

/// The bodies of the `POST`s to `path`.
fn posts(seen: &Mutex<Vec<(String, String, String)>>, path: &str) -> Vec<String> {
    seen.lock().unwrap().iter().filter(|(m, p, _)| m == "POST" && p == path).map(|(_, _, b)| b.clone()).collect()
}

async fn run(server: &FixtureServer, submit_forms: bool, undoc: bool) {
    let mut options = options();
    let evo = options.evo.as_mut().unwrap();
    evo.egress.submit_forms = submit_forms;
    evo.undoc_discovery = undoc;
    crawl(&server.base_url(), options).await.unwrap();
}

/// Without `--evo-submit-forms` an address that only holds `/query` can be an ordinary endpoint that
/// writes, so nothing is posted to it; with the flag it is asked whether it speaks GraphQL.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_address_that_only_holds_query_needs_the_submit_flag() {
    let pages = [("/", "fetch('/api/query/save');")];
    let (server, seen) = site(&pages, &["/api/query/save"]).await;
    run(&server, false, true).await;
    assert_eq!(posts(&seen, "/api/query/save"), Vec::<String>::new());

    let (server, seen) = site(&pages, &["/api/query/save"]).await;
    run(&server, true, true).await;
    assert!(posts(&seen, "/api/query/save").iter().any(|b| b.contains("__typename")));
}

/// Neither an address seen only with a writing method nor one with a blocked word is asked, and a
/// run without `--undoc-discovery` posts nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn writing_and_blocked_addresses_are_not_asked() {
    let script = "axios.put('/graphql-put'); axios.delete('/graphql-delete-me'); fetch('/graphql/logout'); fetch('/graphql');";
    let graphql = ["/graphql-put", "/graphql-delete-me", "/graphql/logout", "/graphql"];
    let (server, seen) = site(&[("/", script)], &graphql).await;
    run(&server, false, true).await;
    for path in &graphql[..3] {
        assert_eq!(posts(&seen, path), Vec::<String>::new(), "{path}");
    }
    assert!(!posts(&seen, "/graphql").is_empty());

    let (server, seen) = site(&[("/", script)], &graphql).await;
    run(&server, false, false).await;
    assert!(seen.lock().unwrap().iter().all(|(m, _, _)| m != "POST"), "{:?}", seen.lock().unwrap());
}

/// The candidates of a page are tried in order until one answers as GraphQL, at most 3 of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_first_address_that_answers_as_graphql_is_probed() {
    let script = "fetch('/docs/graphql-guide'); fetch('/v1/graphql');";
    let (server, seen) = site(&[("/", script)], &["/v1/graphql"]).await;
    run(&server, false, true).await;
    assert_eq!(posts(&seen, "/docs/graphql-guide").len(), 1, "asked once whether it is GraphQL");
    assert!(posts(&seen, "/v1/graphql").len() > 1);

    let script = "fetch('/graphql1'); fetch('/graphql2'); fetch('/graphql3'); fetch('/graphql4');";
    let (server, seen) = site(&[("/", script)], &["/graphql4"]).await;
    run(&server, false, true).await;
    for path in ["/graphql1", "/graphql2", "/graphql3"] {
        assert_eq!(posts(&seen, path).len(), 1, "{path}");
    }
    assert_eq!(posts(&seen, "/graphql4").len(), 0, "a fourth address was asked");
}

/// Two pages that name one address are answered from one set of probes. One name check, and at most
/// 3 guesses and 3 controls for each of the 12 fields.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_address_and_field_are_probed_once_for_the_whole_crawl() {
    let one = [("/", "fetch('/graphql');")];
    let (server, seen) = site(&one, &["/graphql"]).await;
    run(&server, false, true).await;
    let alone = posts(&seen, "/graphql").len();

    let two = [("/", "fetch('/graphql');</script><a href=\"/second\">s</a><script>"), ("/second", "fetch('/graphql');")];
    let (server, seen) = site(&two, &["/graphql"]).await;
    let mut options = options();
    options.concurrency = 2;
    crawl(&server.base_url(), options).await.unwrap();
    let sent = posts(&seen, "/graphql");
    assert_eq!(sent.len(), alone, "the second page probed again: {sent:?}");
    assert_eq!(sent.iter().filter(|b| b.contains("__typename")).count(), 1);
    assert!(seen.lock().unwrap().iter().any(|(_, p, _)| p == "/second"));
}

/// With introspection refused, the passive recovery of `scan` reads a query literal of the surface; a
/// field that the crawl had already listed is not listed again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scan_keeps_one_record_of_a_guessed_field_when_introspection_is_refused() {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    server.register("/graphql", Arc::new(|_: &FixtureRequest| (400, "application/json".to_string(), "{}".to_string())));
    let mut surface = common::blank_surface(&base);
    surface.pages.push(evocrawl::report::PageEntry { url: format!("{base}/graphql"), status: 200, auth_state: "anonymous".into() });
    surface.discovered_endpoints.push(evocrawl::surface::DiscoveredEndpoint {
        url: format!("{base}/bundle"),
        method: "GET".into(),
        source: "query { secrets }".into(),
    });
    surface.graphql_operations = vec![evocrawl::surface::GraphQlOperation {
        name: "secrets".to_string(),
        op_type: "query".to_string(),
        endpoint: format!("{base}/graphql"),
        args: Vec::new(),
        return_type: String::new(),
        recovery: "guessed+undoc-graphql-field".to_string(),
        schema_existence: true,
        operation_reachable: true,
        mutating: false,
    }];
    let report = scan(&surface).await;
    let listed: Vec<&str> = report["graphql_operations"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|op| op["name"] == "secrets")
        .map(|op| op["recovery"].as_str().unwrap())
        .collect();
    assert_eq!(listed, ["guessed+undoc-graphql-field"]);
}

/// Four pages that name `/graphql`, where the name check is answered with `status` the first
/// `failures` times. Returns the number of name checks and the listed fields.
async fn name_checks(status: u16, failures: usize) -> (usize, usize) {
    let server = FixtureServer::new().await;
    let checks = Arc::new(AtomicUsize::new(0));
    let count = checks.clone();
    server.register(
        "/graphql",
        Arc::new(move |r: &FixtureRequest| {
            let body = if r.body.contains("__typename") {
                if count.fetch_add(1, Ordering::Relaxed) < failures {
                    return (status, "application/json".to_string(), "{}".to_string());
                }
                "{\"data\":{\"__typename\":\"Query\"}}"
            } else if r.body.contains("secrets") {
                "{\"data\":{\"secrets\":null}}"
            } else {
                "{\"errors\":[{\"message\":\"Cannot query field \\\"x\\\" on type \\\"Query\\\".\"}]}"
            };
            (200, "application/json".to_string(), body.to_string())
        }),
    );
    let links = "</script><a href=\"/b\">b</a><a href=\"/c\">c</a><a href=\"/d\">d</a><script>";
    for (path, extra) in [("/", links), ("/b", ""), ("/c", ""), ("/d", "")] {
        let page = page_with(&format!("fetch('/graphql');{extra}"));
        server.register(path, Arc::new(move |_| (200, "text/html".to_string(), page.clone())));
    }
    let report = crawl(&server.base_url(), options()).await.unwrap();
    (checks.load(Ordering::Relaxed), AttackSurface::from_report(report).graphql_operations.len())
}

/// A throttled or failing name check does not decide the address: another page asks again, 3 times
/// in all. A refusal of access decides it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_name_check_is_asked_again_by_another_page() {
    for status in [429, 503, 408] {
        assert_eq!(name_checks(status, 1).await, (2, 1), "{status}");
        assert_eq!(name_checks(status, 100).await, (3, 0), "{status}");
    }
    for status in [401, 403] {
        assert_eq!(name_checks(status, 100).await, (1, 0), "{status}");
    }
}
