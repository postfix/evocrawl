//! API learning, phase 1: `crawl --evo` of a `discover` build learns requests and answers.
//!
//! Every test runs the built binary against an in-process fixture site and reads what it saved.
#![cfg(feature = "discover")]

mod common;

use std::sync::{Arc, Mutex};

use common::{FixtureRequest, FixtureServer};
use evocrawl::evo::api_model::{ApiModel, Body, FieldType, MAX_ANSWER_BYTES, Media, ObservedCall, Shape, answer_shape, shape_of};
use serde_json::Value;

/// The requests a site received: method, path and body.
type Hits = Arc<Mutex<Vec<(String, String, String)>>>;

/// A site whose start page loads `/app.js`, which is `script`.
async fn site(script: &str) -> (FixtureServer, Hits) {
    let server = FixtureServer::new().await;
    let hits: Hits = Arc::default();
    // every address that no route serves is noted too, so that "no request" means none
    let other = hits.clone();
    server.register_fallback(Arc::new(move |req: &FixtureRequest| {
        note(&other, req);
        (404, "text/plain".to_string(), "Not Found".to_string())
    }));
    page(&server, &hits, "/", "text/html", r#"<html><body><script src="/app.js"></script></body></html>"#);
    page(&server, &hits, "/app.js", "application/javascript", script);
    (server, hits)
}

fn note(hits: &Hits, req: &FixtureRequest) {
    hits.lock().unwrap().push((req.method.clone(), req.path.clone(), req.body.clone()));
}

/// Serve `body` at `path` for every method.
fn page(server: &FixtureServer, hits: &Hits, path: &str, content_type: &str, body: &str) {
    let (hits, content_type, body) = (hits.clone(), content_type.to_string(), body.to_string());
    server.register(
        path,
        Arc::new(move |req: &FixtureRequest| {
            note(&hits, req);
            (200, content_type.clone(), body.clone())
        }),
    );
}

fn json(server: &FixtureServer, hits: &Hits, path: &str, body: &str) {
    page(server, hits, path, "application/json", body);
}

/// A private directory under `TMPDIR` for the files of one test.
fn dir(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("discover_api_model_{}_{name}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

async fn evocrawl(args: Vec<String>) -> (std::process::ExitStatus, String) {
    let bin = env!("CARGO_BIN_EXE_evocrawl").to_string();
    let output = tokio::task::spawn_blocking(move || {
        std::process::Command::new(bin).args(&args).env("TOKIO_WORKER_THREADS", "4").output().unwrap()
    })
    .await
    .unwrap();
    let log = [output.stdout, output.stderr].concat();
    (output.status, String::from_utf8_lossy(&log).into_owned())
}

fn strings(args: &[&str]) -> Vec<String> {
    args.iter().map(|s| s.to_string()).collect()
}

/// Run `evocrawl crawl` of the site with `args`; the saved file and the log.
async fn crawl(server: &FixtureServer, name: &str, args: &[&str]) -> (String, String) {
    let out = dir(name).join("surface.out");
    let mut argv = strings(&["crawl", &server.base_url(), "--no-rate-limit", "-o", out.to_str().unwrap()]);
    argv.extend(strings(args));
    let (status, log) = evocrawl(argv).await;
    assert!(status.success(), "{log}");
    (std::fs::read_to_string(&out).unwrap(), log)
}

/// The surface of `crawl --evo`.
async fn learn(server: &FixtureServer, name: &str) -> Value {
    serde_json::from_str(&crawl(server, name, &["--evo"]).await.0).unwrap()
}

/// The learned operations.
fn operations(surface: &Value) -> Vec<Value> {
    surface["evo"]["api"]["operations"].as_array().cloned().unwrap_or_default()
}

fn operation<'a>(ops: &'a [Value], method: &str, path: &str) -> &'a Value {
    ops.iter()
        .find(|op| op["method"] == method && op["path"] == path)
        .unwrap_or_else(|| panic!("no operation {method} {path} in {ops:#?}"))
}

fn count(hits: &Hits, method: &str, path: &str) -> usize {
    hits.lock().unwrap().iter().filter(|(m, p, _)| m == method && p == path).count()
}

const CREATE: &str = r#"
function create(name) {
  return fetch('/api/users', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({name: name, role: 'user'}),
  });
}
"#;

#[tokio::test]
async fn a_fetch_post_is_learned_and_not_fetched() {
    let (server, hits) = site(CREATE).await;
    let surface = learn(&server, "post").await;
    let ops = operations(&surface);
    let op = operation(&ops, "POST", "/api/users");
    assert_eq!(op["origin"], server.base_url().trim_end_matches('/'), "{op:#}");
    assert_eq!(op["body"]["media"], "json", "{op:#}");
    let fields = &op["body"]["shape"]["fields"];
    assert_eq!(fields["name"]["types"], serde_json::json!(["unknown"]), "{op:#}");
    assert_eq!(fields["role"]["types"], serde_json::json!(["string"]), "{op:#}");
    assert_eq!(count(&hits, "GET", "/api/users") + count(&hits, "POST", "/api/users"), 0);
}

#[tokio::test]
async fn an_array_answer_gives_its_fields() {
    let (server, hits) = site("fetch('/api/items?limit=5'); fetch('/api/hal');").await;
    json(&server, &hits, "/api/items", r#"[{"id":1,"email":"a@b.co"}]"#);
    page(&server, &hits, "/api/hal", "application/hal+json; charset=utf-8", r#"{"total":1.5,"ok":true}"#);
    let surface = learn(&server, "array").await;
    let ops = operations(&surface);
    let items = operation(&ops, "GET", "/api/items");
    assert_eq!(items["answers"], 1, "{items:#}");
    assert_eq!(items["query"], serde_json::json!(["limit"]), "{items:#}");
    assert_eq!(items["response"]["types"], serde_json::json!(["array"]), "{items:#}");
    assert_eq!(items["response"]["fields"]["id"]["types"], serde_json::json!(["integer"]), "{items:#}");
    assert_eq!(items["response"]["fields"]["email"]["types"], serde_json::json!(["email"]), "{items:#}");
    let hal = operation(&ops, "GET", "/api/hal");
    assert_eq!(hal["response"]["fields"]["total"]["types"], serde_json::json!(["number"]), "{hal:#}");
    assert_eq!(hal["response"]["fields"]["ok"]["types"], serde_json::json!(["boolean"]), "{hal:#}");
    assert_eq!(hal["sources"], serde_json::json!(["js-callsite", "observed"]), "{hal:#}");
}

#[tokio::test]
async fn ids_in_a_path_become_a_template() {
    let token = format!("{}9", "kq".repeat(14));
    let uuid = format!("{}-{}-{}-{}-{}", "a1".repeat(4), "b2".repeat(2), "c3".repeat(2), "d4".repeat(2), "e5".repeat(6));
    let script = format!(
        "fetch('/u/7'); fetch('/u/8'); fetch('/u/{uuid}'); fetch('/u/{token}'); fetch('/u/bob@example.com'); \
         function f(id) {{ fetch(`/u/${{id}}`, {{method: 'PUT'}}); return fetch(`/u/${{id}}`); }}"
    );
    let (server, hits) = site(&script).await;
    json(&server, &hits, "/u/7", r#"{"id":7}"#);
    json(&server, &hits, "/u/8", r#"{"id":8}"#);
    let surface = learn(&server, "template").await;
    let ops = operations(&surface);
    let get = operation(&ops, "GET", "/u/{id}");
    assert_eq!(get["answers"], 2, "{get:#}");
    operation(&ops, "PUT", "/u/{id}");
    assert_eq!(ops.iter().filter(|op| op["path"].as_str().unwrap().starts_with("/u/")).count(), 2, "{ops:#?}");
    let model = surface["evo"]["api"].to_string();
    for id in [uuid.as_str(), token.as_str(), "bob@example.com", "bob%40example.com"] {
        assert!(!model.contains(id), "{id} in {model}");
    }
}

#[tokio::test]
async fn a_field_missing_once_is_counted() {
    let (server, hits) = site("fetch('/api/p/1'); fetch('/api/p/2');").await;
    json(&server, &hits, "/api/p/1", r#"{"id":1,"x":true}"#);
    json(&server, &hits, "/api/p/2", r#"{"id":2}"#);
    let surface = learn(&server, "missing").await;
    let ops = operations(&surface);
    let op = operation(&ops, "GET", "/api/p/{id}");
    assert_eq!(op["answers"], 2, "{op:#}");
    assert_eq!(op["response"]["fields"]["id"]["seen"], 2, "{op:#}");
    assert_eq!(op["response"]["fields"]["x"]["seen"], 1, "{op:#}");
}

#[tokio::test]
async fn keys_that_are_data_are_not_kept() {
    let token = format!("{}7", "zk".repeat(13));
    let script = format!(
        "fetch('/api/by-email'); fetch('/api/by-name'); fetch('/api/by-token'); fetch('/api/n/1'); fetch('/api/n/2'); \
         fetch('/api/q?a%40b.co=1&page=2'); \
         fetch('/api/w', {{method: 'POST', body: JSON.stringify({{'{token}': 1, 'kept': 2}})}});"
    );
    let (server, hits) = site(&script).await;
    json(&server, &hits, "/api/by-email", r#"{"a@b.co":{"n":1}}"#);
    json(&server, &hits, "/api/by-name", r#"{"all":{"alice":{"n":1},"bob":{"n":2}}}"#);
    json(&server, &hits, "/api/by-token", &format!(r#"{{"{token}":1,"other":2}}"#));
    // one answer names a field, another shows that the object is a map
    json(&server, &hits, "/api/n/1", r#"{"group":{"carol":{"n":1}}}"#);
    json(&server, &hits, "/api/n/2", r#"{"group":{"dave":{"n":1},"erin":{"n":1}}}"#);
    let surface = learn(&server, "keys").await;
    let ops = operations(&surface);
    let empty = |shape: &Value| {
        assert_eq!(shape["map"], true, "{shape:#}");
        assert!(shape["fields"].is_null(), "{shape:#}");
    };
    empty(&operation(&ops, "GET", "/api/by-email")["response"]);
    empty(&operation(&ops, "GET", "/api/by-name")["response"]["fields"]["all"]);
    empty(&operation(&ops, "GET", "/api/by-token")["response"]);
    empty(&operation(&ops, "GET", "/api/n/{id}")["response"]["fields"]["group"]);
    empty(&operation(&ops, "POST", "/api/w")["body"]["shape"]);
    assert_eq!(operation(&ops, "GET", "/api/q")["query"], serde_json::json!(["page"]));
    let model = surface["evo"]["api"].to_string();
    for key in ["a@b.co", "alice", "bob", "carol", "dave", "erin", token.as_str(), "a%40b.co"] {
        assert!(!model.contains(key), "{key} in {model}");
    }
}

/// An object of `n` fields `<prefix>000`… whose values are `value`.
fn object(prefix: &str, n: usize, value: Value) -> Value {
    Value::Object((0..n).map(|i| (format!("{prefix}{i:03}"), value.clone())).collect())
}

fn call(url: &str, query: Vec<String>, body: Option<Shape>) -> ObservedCall {
    let body = body.map(|shape| Body { media: Media::Json, shape });
    ObservedCall { method: "POST".into(), url: url.into(), query, body, body_unread: false, host_assumed: false }
}

#[test]
fn the_limits_hold() {
    // 128 nodes of one answer are learned, 129 are not
    assert!(shape_of(&object("f", 127, 1.into())).is_some());
    assert!(shape_of(&object("f", 128, 1.into())).is_none());
    // 4 levels of fields, below them only the type
    let deep = shape_of(&serde_json::json!({"a":{"b":{"c":{"d":{"e":1}}}}})).unwrap();
    let d = &deep.fields["a"].fields["b"].fields["c"].fields["d"];
    assert!(d.fields.is_empty() && d.types.len() == 1, "{d:?}");
    // 20 elements of an array
    let mut elements = vec![serde_json::json!({"a": 1}); 20];
    elements.push(serde_json::json!({"late": 1}));
    assert_eq!(shape_of(&Value::Array(elements)).unwrap().fields.keys().collect::<Vec<_>>(), ["a"]);
    // 1 MiB of answer
    let text = |n: usize| format!("\"{}\"", "a".repeat(n - 2));
    assert!(answer_shape("application/json", &text(MAX_ANSWER_BYTES)).is_some());
    assert!(answer_shape("application/json", &text(MAX_ANSWER_BYTES + 1)).is_none());
    assert!(answer_shape("text/plain", "{}").is_none());

    // merged answers of more than 128 nodes: the 128 smallest top-level names, whatever the order
    let parts: Vec<Shape> = ["c", "a", "b"].iter().map(|p| shape_of(&object(p, 50, 1.into())).unwrap()).collect();
    let url = url::Url::parse("http://h.test/x").unwrap();
    let merged = |order: [usize; 3]| {
        let mut model = ApiModel::default();
        order.iter().for_each(|&i| model.add_answer(&url, parts[i].clone()));
        model.finalize();
        model
    };
    let model = merged([0, 1, 2]);
    assert_eq!(model, merged([2, 1, 0]));
    assert_eq!(model, merged([1, 2, 0]));
    let response = model.operations.values().next().unwrap().response.clone().unwrap();
    assert!(response.cut);
    assert_eq!(response.fields.len(), 128);
    assert!(response.fields.values().all(|f| f.fields.is_empty()));
    assert_eq!(response.fields.keys().next().unwrap(), "a000");
    assert_eq!(response.fields.keys().next_back().unwrap(), "c027");

    // 1,000 operations, the smallest keys, whatever the order; 128 query names
    let ops = |paths: Vec<usize>| {
        let mut model = ApiModel::default();
        for i in paths {
            model.add_call(call(&format!("http://h.test/p{}x", 10_000 + i), Vec::new(), None));
        }
        model
    };
    let model = ops((0..1001).collect());
    assert_eq!(model, ops((0..1001).rev().collect()));
    assert_eq!(model.operations.len(), 1000);
    assert!(model.truncated);
    assert_eq!(model.operations.keys().next_back().unwrap().path, "/p10999x");
    let mut many = ApiModel::default();
    many.add_call(call("http://h.test/q", (0..200).map(|i| format!("q{i:03}")).collect(), None));
    let query = &many.operations.values().next().unwrap().query;
    assert_eq!((query.len(), query.iter().next_back().unwrap().as_str()), (128, "q127"));

    // an address longer than 2,048 bytes is not learned
    let mut long = ApiModel::default();
    long.add_call(call(&format!("http://h.test/{}", "a/".repeat(1025)), Vec::new(), None));
    assert!(long.is_empty());
}

/// The names of the fields of the body of an operation.
fn body_fields(op: &Value) -> Vec<String> {
    op["body"]["shape"]["fields"].as_object().map(|f| f.keys().cloned().collect()).unwrap_or_default()
}

#[tokio::test]
async fn a_name_bound_once_is_resolved() {
    let script = r#"
        const API = '/api';
        const user = {name: 'x', age: 3};
        const replace = {method: 'PUT', body: JSON.stringify(user)};
        fetch(API + '/a', {method: 'POST', body: JSON.stringify(user)});
        fetch(`${API}/b`, replace);
        const gone = '/api/c';
        fetch(gone, {method: 'DELETE'});
        const both = '/api/d';
        fetch(both, {method: 'POST'});
        location.href = both;
        function drop(id) { return fetch('/api/users/' + id, {method: 'DELETE'}); }
    "#;
    let (server, hits) = site(script).await;
    let surface = learn(&server, "resolve").await;
    let ops = operations(&surface);
    for (method, path) in [("POST", "/api/a"), ("PUT", "/api/b")] {
        let op = operation(&ops, method, path);
        assert_eq!(body_fields(op), ["age", "name"], "{op:#}");
        assert_eq!(op["body"]["shape"]["fields"]["age"]["types"], serde_json::json!(["integer"]));
        assert!(op["body_unread"].is_null(), "{op:#}");
    }
    operation(&ops, "DELETE", "/api/c");
    operation(&ops, "DELETE", "/api/users/{id}");
    for path in ["/a", "/api/a", "/api/b", "/api/c"] {
        assert_eq!(count(&hits, "GET", path), 0, "{path}");
    }
    // a prefix of a written address is read, as without learning
    assert_eq!(count(&hits, "GET", "/api/users/"), 1);
    // the constant is also a page to go to, so it is still read
    assert_eq!(count(&hits, "GET", "/api/d"), 1);
}

#[tokio::test]
async fn a_name_bound_twice_is_not_resolved() {
    let script = r#"
        function a() { let body = {first: 1}; body = {second: 1}; return fetch('/api/a', {method: 'POST', body: JSON.stringify(body)}); }
        function b() { const inner = {third: 1}; return fetch('/api/f', {method: 'POST', body: JSON.stringify(inner)}); }
        function c(inner) { return inner; }
        const grown = {kept: 1};
        grown.later = 2;
        fetch('/api/b', {method: 'POST', body: JSON.stringify(grown)});
        const options = {};
        options.method = 'POST';
        fetch('/api/c', options);
        let verb = 'POST'; verb = 'PUT';
        fetch('/api/d', {method: verb});
        fetch('/api/e', {method: 'POST', body: JSON.stringify({...grown, 'x': 1, [verb]: 2})});
    "#;
    let (server, _) = site(script).await;
    let surface = learn(&server, "twice").await;
    let ops = operations(&surface);
    let a = operation(&ops, "POST", "/api/a");
    assert_eq!((a["body_unread"].as_bool(), body_fields(a)), (Some(true), vec![]), "{a:#}");
    assert_eq!(body_fields(operation(&ops, "POST", "/api/f")), ["third"]);
    let b = operation(&ops, "POST", "/api/b");
    assert_eq!((b["body_unread"].as_bool(), body_fields(b)), (Some(true), vec!["kept".to_string()]), "{b:#}");
    let e = operation(&ops, "POST", "/api/e");
    assert_eq!((e["body_unread"].as_bool(), body_fields(e)), (Some(true), vec!["x".to_string()]), "{e:#}");
    // options that cannot be read give no call: the address stays the GET it was
    assert!(!ops.iter().any(|op| op["path"] == "/api/c" && op["method"] == "POST"), "{ops:#?}");
    assert!(!ops.iter().any(|op| op["path"] == "/api/d" && op["method"] != "GET"), "{ops:#?}");
}

#[tokio::test]
async fn each_kind_of_script_call_is_learned() {
    let script = r#"
        axios.post('/t/post', {a: 'x'});
        axios.put('/t/put', new URLSearchParams({b: 1}));
        function patch(payload) { return axios.patch('/t/patch', payload); }
        $.post('/t/jq', {c: true});
        jQuery.post('/t/jq2', {c: 1});
        axios({url: '/t/config', method: 'post', data: {d: null}, params: {q: 1}});
        axios.request({url: '/t/request', method: 'DELETE'});
        $.ajax({url: '/t/ajax', type: 'POST', data: {e: 'a@b.co'}});
        $.ajax({url: '/t/ajaxjson', method: 'PUT', data: JSON.stringify({f: 1})});
        jQuery.ajax({url: '/t/search', data: {term: 'x'}});
        fetch('/t/usp', {method: 'POST', body: new URLSearchParams({g: 'y'})});
        axios('/t/two', {method: 'PUT', data: {h: 1}});
    "#;
    let (server, hits) = site(script).await;
    let surface = learn(&server, "calls").await;
    let ops = operations(&surface);
    let cases = [
        ("POST", "/t/post", "json", vec!["a"]),
        ("PUT", "/t/put", "form", vec!["b"]),
        ("POST", "/t/jq", "form", vec!["c"]),
        ("POST", "/t/jq2", "form", vec!["c"]),
        ("POST", "/t/config", "json", vec!["d"]),
        ("POST", "/t/ajax", "form", vec!["e"]),
        ("PUT", "/t/ajaxjson", "json", vec!["f"]),
        ("POST", "/t/usp", "form", vec!["g"]),
        ("PUT", "/t/two", "json", vec!["h"]),
    ];
    for (method, path, media, fields) in cases {
        let op = operation(&ops, method, path);
        assert_eq!(op["body"]["media"], media, "{op:#}");
        assert_eq!(body_fields(op), fields, "{op:#}");
        assert_eq!(count(&hits, "GET", path), 0, "{path}");
    }
    let patched = operation(&ops, "PATCH", "/t/patch");
    assert_eq!((patched["body"]["media"].as_str(), patched["body_unread"].as_bool()), (Some("json"), Some(true)), "{patched:#}");
    assert_eq!(body_fields(patched), Vec::<String>::new());
    operation(&ops, "DELETE", "/t/request");
    assert_eq!(operation(&ops, "POST", "/t/config")["query"], serde_json::json!(["q"]));
    assert_eq!(operation(&ops, "GET", "/t/search")["query"], serde_json::json!(["term"]));
    for path in ["/t/patch", "/t/request"] {
        assert_eq!(count(&hits, "GET", path), 0, "{path}");
    }
}

#[tokio::test]
async fn forms_are_learned_by_the_names_of_their_fields() {
    let secret = format!("v{}", "q9".repeat(10));
    let start = format!(
        r#"<html><body>
        <form action="/f/search"><input name="q"><input name="page" type="number"></form>
        <form action="/f/login?next=1" method="post"><input name="user" value="{secret}"><input type="password" name="pw"></form>
        <form action="/f/up" method="post" enctype="multipart/form-data"><input type="file" name="doc"></form>
        <script>fetch('/f/login', {{method: 'POST', body: JSON.stringify({{email: 'a'}})}});</script>
        </body></html>"#
    );
    let (server, hits) = site("").await;
    page(&server, &hits, "/", "text/html", &start);
    let surface = learn(&server, "forms").await;
    let ops = operations(&surface);
    let search = operation(&ops, "GET", "/f/search");
    assert_eq!(search["sources"], serde_json::json!(["form"]), "{search:#}");
    assert_eq!(search["query"], serde_json::json!(["page", "q"]), "{search:#}");
    let upload = operation(&ops, "POST", "/f/up");
    assert_eq!(upload["body"]["media"], "multipart", "{upload:#}");
    assert_eq!(body_fields(upload), ["doc"]);
    // a JSON call of a script and a form name one operation: the JSON body is kept
    let login = operation(&ops, "POST", "/f/login");
    assert_eq!(login["sources"], serde_json::json!(["form", "js-callsite"]), "{login:#}");
    assert_eq!((login["body"]["media"].as_str(), body_fields(login)), (Some("json"), vec!["email".to_string()]), "{login:#}");
    assert_eq!(login["query"], serde_json::json!(["next"]), "{login:#}");
    assert!(!surface["evo"]["api"].to_string().contains(&secret));
}

/// The script of a small user API: a list, an item and a create call.
const USERS: &str = r#"
    const API = '/api';
    fetch(API + '/users?limit=10').then(r => r.json());
    fetch('/api/users/7');
    function create(name) {
      return fetch('/api/users', {method: 'POST', headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({name: name, role: 'user'})});
    }
"#;

/// The site of [`USERS`]. A create answers 201 with a `Location`, whose read gives back what was
/// posted: the server keeps every field it is sent.
async fn users_site() -> (FixtureServer, Hits) {
    users_site_of(USERS).await
}

/// [`users_site`] with another script.
async fn users_site_of(script: &str) -> (FixtureServer, Hits) {
    let (server, hits) = site(script).await;
    let stored = Arc::new(Mutex::new(String::from("{}")));
    let (log, keep) = (hits.clone(), stored.clone());
    server.register_raw(
        "/api/users",
        Arc::new(move |req: &FixtureRequest| {
            note(&log, req);
            let kind = ("Content-Type".to_string(), "application/json".to_string());
            if req.method == "POST" {
                *keep.lock().unwrap() = req.body.clone();
                return (201, vec![kind, ("Location".to_string(), "/api/users/9".to_string())], "{}".to_string());
            }
            (200, vec![kind], r#"[{"id":7,"name":"n","email":"a@b.co"}]"#.to_string())
        }),
    );
    let log = hits.clone();
    server.register(
        "/api/users/9",
        Arc::new(move |req: &FixtureRequest| {
            note(&log, req);
            (200, "application/json".to_string(), stored.lock().unwrap().clone())
        }),
    );
    json(&server, &hits, "/api/users/7", r#"{"id":7,"name":"n","role":"user"}"#);
    (server, hits)
}

fn rest_operation<'a>(surface: &'a Value, method: &str, path: &str) -> &'a Value {
    surface["rest_operations"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|op| op["method"] == method && op["path"] == path)
        .unwrap_or_else(|| panic!("no REST operation {method} {path} in {:#}", surface["rest_operations"]))
}

#[tokio::test]
async fn a_small_api_is_saved_as_rest_operations() {
    let (server, hits) = users_site().await;
    page(
        &server,
        &hits,
        "/",
        "text/html",
        r#"<html><body><form action="/api/feedback" method="post"><input name="text"></form>
           <script src="/app.js"></script></body></html>"#,
    );
    let surface = learn(&server, "rest").await;
    let origin = server.base_url().trim_end_matches('/').to_string();

    let create = rest_operation(&surface, "POST", "/api/users");
    assert_eq!(create["server"], origin, "{create:#}");
    assert_eq!(create["has_request_body"], true, "{create:#}");
    assert_eq!(create["request_body_media_types"], serde_json::json!(["application/json"]));
    assert_eq!(create["provenance"], serde_json::json!(["js-callsite"]));
    assert_eq!((create["mutating"].as_bool(), create["reachable"].as_bool()), (Some(true), Some(false)));
    let schema = &create["request_body_schema"];
    assert_eq!(schema["field_type"], "object", "{create:#}");
    assert_eq!(schema["properties"]["role"]["field_type"], "string", "{create:#}");
    assert_eq!(schema["properties"]["name"]["field_type"], "", "{create:#}");
    assert_eq!(schema["properties"]["name"]["required"], false, "{create:#}");

    let list = rest_operation(&surface, "GET", "/api/users");
    assert_eq!(list["reachable"], true, "{list:#}");
    assert_eq!(list["provenance"], serde_json::json!(["js-callsite", "observed"]));
    assert_eq!(list["params"], serde_json::json!([{"name": "limit", "location": "query", "required": false}]));
    let item = rest_operation(&surface, "GET", "/api/users/{id}");
    assert_eq!(item["params"], serde_json::json!([{"name": "id", "location": "path", "required": true}]));

    // the saved model says what is inferred; an operation known only from a form is not projected
    let ops = operations(&surface);
    assert_eq!(operation(&ops, "GET", "/api/users")["status"], "Inferred");
    assert_eq!(operation(&ops, "POST", "/api/users")["status"], "Unconfirmed");
    operation(&ops, "POST", "/api/feedback");
    assert!(!surface["rest_operations"].to_string().contains("/api/feedback"));
    assert_eq!(count(&hits, "POST", "/api/users"), 0, "the crawl sends no write");
}

#[cfg(feature = "authvuln")]
#[tokio::test]
async fn scan_tests_a_learned_write() {
    let (server, hits) = users_site().await;
    let (saved, _) = crawl(&server, "scan", &["--evo"]).await;
    let surface = dir("scan").join("saved.json");
    std::fs::write(&surface, saved).unwrap();
    let scan = |permitted: bool| {
        let out = dir("scan").join(format!("report-{permitted}.json"));
        let mut args = strings(&["scan", surface.to_str().unwrap(), "--scan", "mass-assignment", "--no-rate-limit"]);
        args.extend(strings(&["-o", out.to_str().unwrap()]));
        if permitted {
            args.push("--allow-destructive".to_string());
        }
        async move {
            let (status, log) = evocrawl(args).await;
            assert!(status.success(), "{log}");
            serde_json::from_str::<Value>(&std::fs::read_to_string(out).unwrap()).unwrap()
        }
    };
    let writes = |hits: &Hits| hits.lock().unwrap().iter().filter(|(m, ..)| m != "GET").cloned().collect::<Vec<_>>();

    let report = scan(false).await;
    assert_eq!(writes(&hits), [], "nothing is written without --allow-destructive");
    assert!(report.to_string().contains("mass-assignment"), "{report:#}");

    let report = scan(true).await;
    let sent = writes(&hits);
    assert!(sent.iter().all(|(m, p, _)| m == "POST" && p == "/api/users"), "{sent:?}");
    assert!(sent.iter().any(|(_, _, body)| body.contains(r#""role":"e"#) && !body.contains(r#""role":"evo""#)), "{sent:?}");
    let role = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["kind"] == "mass-assignment" && f["param"] == "json:role")
        .unwrap_or_else(|| panic!("no finding for role in {report:#}"));
    // the script itself sends `role`, so this is a defect only if the user must not set it
    assert_eq!(role["confidence"], "tentative", "{role:#}");
    let evidence = role["evidence"].as_str().unwrap();
    assert!(evidence.contains("PERSISTED") && !evidence.contains("description"), "{evidence}");
    assert!(report["findings"].as_array().unwrap().iter().any(|f| f["param"] == "json:isAdmin" && f["confidence"] == "firm"));
}

/// Crawl the user site of `script`, then scan it with a description of `POST /api/users` that lists
/// the fields of `described` (none: no description); the evidence of the finding for `role`.
#[cfg(feature = "authvuln")]
async fn role_evidence(name: &str, script: &str, described: Option<&[&str]>) -> String {
    let (server, hits) = users_site_of(script).await;
    let (saved, _) = crawl(&server, name, &["--evo"]).await;
    let folder = dir(name);
    let (surface, spec, out) = (folder.join("saved.json"), folder.join("spec.json"), folder.join("report.json"));
    std::fs::write(&surface, saved).unwrap();
    let mut args = strings(&["scan", surface.to_str().unwrap(), "--scan", "mass-assignment"]);
    args.extend(strings(&["--allow-destructive", "--no-rate-limit", "-o", out.to_str().unwrap()]));
    if let Some(fields) = described {
        let properties: serde_json::Map<String, Value> =
            fields.iter().map(|f| (f.to_string(), serde_json::json!({"type": "string"}))).collect();
        let text = serde_json::json!({
            "openapi": "3.0.0", "info": {"title": "t", "version": "1"},
            "servers": [{"url": server.base_url().trim_end_matches('/')}],
            "paths": {"/api/users": {"post": {
                "requestBody": {"content": {"application/json": {"schema": {"type": "object", "properties": properties}}}},
                "responses": {"201": {"description": "ok"}},
            }}},
        });
        std::fs::write(&spec, text.to_string()).unwrap();
        args.extend(strings(&["--openapi-spec", spec.to_str().unwrap()]));
    }
    let (status, log) = evocrawl(args).await;
    assert!(status.success(), "{log}");
    assert!(count(&hits, "POST", "/api/users") > 0);
    let report: Value = serde_json::from_str(&std::fs::read_to_string(out).unwrap()).unwrap();
    let role = report["findings"].as_array().unwrap().iter().find(|f| f["param"] == "json:role").unwrap_or_else(|| panic!("{report:#}"));
    role["evidence"].as_str().unwrap().to_string()
}

/// With a description, a field may be named by it or by the scripts: the evidence says both, so it
/// claims neither falsely. A call of the scripts without a body names no field.
#[cfg(feature = "authvuln")]
#[tokio::test]
async fn the_evidence_of_a_described_and_learned_operation_names_both_sources() {
    let evidence = role_evidence("both", USERS, Some(&["name"])).await;
    assert!(evidence.contains("the description of the operation or the scripts of the site"), "{evidence}");
    let called = "function f() { return fetch('/api/users', {method: 'POST'}); }";
    let evidence = role_evidence("called", called, Some(&["name", "role"])).await;
    assert!(evidence.contains("but the description of the operation lists the field"), "{evidence}");
}

#[cfg(feature = "authvuln")]
#[tokio::test]
async fn an_extra_field_of_a_body_that_was_partly_read_is_said_to_be_so() {
    let script = "function f(extra) { return fetch('/api/users', {method: 'POST', body: JSON.stringify({name: 'x', ...extra})}); }";
    let evidence = role_evidence("partly", script, None).await;
    assert!(evidence.contains("only partly read"), "{evidence}");
}

#[cfg(feature = "secretscan")]
#[tokio::test]
async fn a_secret_as_a_field_name_is_removed() {
    // shaped as a field name and as a path word, and found by the credential scan
    let key = format!("AKIA{}", "Q7X2".repeat(4));
    let script = format!(
        "const awsAccessKeyId = '{key}'; fetch('/api/s?{key}=1&page=2'); fetch('/api/t/{key}'); \
         fetch('/api/u', {{method: 'POST', body: JSON.stringify({{'{key}': 1, 'kept': 2}})}});"
    );
    let (server, hits) = site(&script).await;
    json(&server, &hits, "/api/s", &format!(r#"{{"{key}": 1, "ok": {{"{key}": 2}}}}"#));
    let surface = learn(&server, "secret").await;
    assert!(surface["secret_findings"].to_string().contains(&key), "the key is found: {surface:#}");
    for part in ["evo", "rest_operations", "discovered_endpoints", "endpoints"] {
        assert!(!surface[part].to_string().contains(&key), "{part}: {:#}", surface[part]);
    }
    let ops = operations(&surface);
    let answer = operation(&ops, "GET", "/api/s");
    assert_eq!(answer["query"], serde_json::json!(["page"]), "{answer:#}");
    assert_eq!(answer["response"]["map"], true, "{answer:#}");
    assert_eq!(body_fields(operation(&ops, "POST", "/api/u")), ["kept"]);
}

#[tokio::test]
async fn no_value_reaches_an_output() {
    let value = |tag: &str| format!("zz{tag}{}", "w".repeat(8));
    let script = format!(
        "const note = {{title: '{}', count: 918273}}; fetch('/api/v?q={}'); \
         fetch('/api/v', {{method: 'POST', body: JSON.stringify(note)}}); \
         axios.post('/api/w', {{owner: '{}'}});",
        value("body"),
        value("query"),
        value("owner"),
    );
    let (server, hits) = site(&script).await;
    let answer = format!(r#"{{"name":"{}","total":645342,"mail":"{}@b.co"}}"#, value("answer"), value("mail"));
    json(&server, &hits, "/api/v", &answer);
    let (saved, log) = crawl(&server, "values", &["--evo"]).await;
    let (lines, ndjson_log) = crawl(&server, "values-nd", &["--evo", "--format", "ndjson"]).await;
    let surface: Value = serde_json::from_str(&saved).unwrap();
    let records: Vec<Value> = lines.lines().map(|l| serde_json::from_str(l).unwrap()).filter(|r: &Value| r["kind"] == "api_operation").collect();
    assert_eq!(records.len(), operations(&surface).len(), "{lines}");
    assert!(records.iter().any(|r| r["path"] == "/api/w" && r["method"] == "POST"), "{lines}");
    // the inventory of addresses holds the query of an address as before; nothing else holds a value
    let learned = [surface["evo"].to_string(), surface["rest_operations"].to_string()].concat();
    let records = records.iter().map(Value::to_string).collect::<String>();
    for secret in ["zzbody", "zzquery", "zzowner", "zzanswer", "zzmail", "918273", "645342"] {
        for (place, text) in [("model", &learned), ("ndjson", &records), ("log", &log), ("ndjson log", &ndjson_log)] {
            assert!(!text.contains(secret), "{secret} in the {place}: {text}");
        }
    }
}

#[tokio::test]
async fn the_model_is_equal_for_1_and_8_workers() {
    let links: String = (0..50).map(|i| format!(r#"<a href="/p/{i}">p</a>"#)).collect();
    let (server, hits) = site("").await;
    page(&server, &hits, "/", "text/html", &format!("<html><body>{links}</body></html>"));
    for i in 0..50 {
        // different fields, types and addresses, so that the merged operations depend on all of them
        let script = format!("<html><script>fetch('/api/n{0}/{i}'); axios.post('/api/c', {{f{i}: {i}, g{i}: 'x', h{i}: true}});</script></html>", i % 7);
        page(&server, &hits, &format!("/p/{i}"), "text/html", &script);
        let value = if i % 2 == 0 { "1" } else { "\"a\"" };
        json(&server, &hits, &format!("/api/n{}/{i}", i % 7), &format!(r#"{{"a{i}":{value},"b":{value}}}"#));
    }
    let mut models = Vec::new();
    for workers in ["1", "8"] {
        let (saved, _) = crawl(&server, &format!("workers{workers}"), &["--evo", "--concurrency", workers]).await;
        let surface: Value = serde_json::from_str(&saved).unwrap();
        models.push((surface["evo"]["api"].to_string(), surface["rest_operations"].to_string()));
    }
    assert!(models[0].0.contains("\"cut\":true"), "{}", models[0].0);
    assert_eq!(models[0], models[1]);
}

#[tokio::test]
async fn without_evo_nothing_changes() {
    let (server, hits) = users_site().await;
    let (saved, _) = crawl(&server, "plain", &[]).await;
    let surface: Value = serde_json::from_str(&saved).unwrap();
    assert!(surface["evo"].is_null() && surface["rest_operations"].is_null(), "{surface:#}");
    // as before: the address of the create call is read as a GET
    assert_eq!(surface["discovered_endpoints"].as_array().unwrap().iter().filter(|d| d["method"] != "GET").count(), 0);
    assert!(count(&hits, "GET", "/api/users") >= 1);
}

/// A script names as many calls as it likes: 1,000 of them are learned, the rest stay what they
/// were without learning. The script is large enough to be parsed in a child process.
#[tokio::test]
async fn one_script_adds_at_most_1000_calls() {
    let script: String = (0..1001).map(|i| format!("fetch('/p/{}x', {{method: 'POST'}});\n", 10_000 + i)).collect();
    let (server, hits) = site(&script).await;
    let surface = learn(&server, "many").await;
    assert_eq!(operations(&surface).iter().filter(|op| op["method"] == "POST").count(), 1000);
    let posts = surface["discovered_endpoints"].as_array().unwrap().iter().filter(|d| d["method"] == "POST").count();
    assert_eq!(posts, 1000);
    // the last call is beyond the limit: its address is read as before
    let read: Vec<String> = hits.lock().unwrap().iter().filter(|(_, p, _)| p.starts_with("/p/")).map(|(_, p, _)| p.clone()).collect();
    assert_eq!(read, ["/p/11000x"]);
}

#[tokio::test]
async fn a_learned_delete_is_listed_without_a_body() {
    let (server, hits) = site("axios({url: '/api/x', method: 'DELETE', data: {force: true}});").await;
    let surface = learn(&server, "delete").await;
    let op = rest_operation(&surface, "DELETE", "/api/x");
    // a detector writes only to an operation with a listed body
    assert_eq!((op["has_request_body"].as_bool(), op["request_body_schema"].is_null()), (Some(false), true), "{op:#}");
    assert_eq!(body_fields(operation(&operations(&surface), "DELETE", "/api/x")), ["force"]);
    assert_eq!(count(&hits, "DELETE", "/api/x") + count(&hits, "GET", "/api/x"), 0);
}

/// A rule of `--invariants` is matched with an operation that a script names, without a description.
#[cfg(feature = "bizlogic")]
#[tokio::test]
async fn a_declared_rule_tests_a_learned_body() {
    let (server, hits) = site("fetch('/api/orders', {method: 'POST', body: JSON.stringify({amount: 1})});").await;
    json(&server, &hits, "/api/orders", "{}");
    let (saved, _) = crawl(&server, "rule", &["--evo"]).await;
    let surface = dir("rule").join("saved.json");
    std::fs::write(&surface, saved).unwrap();
    let rules = dir("rule").join("rules.json");
    std::fs::write(&rules, r#"{"invariants":[{"method":"POST","path":"/api/orders","field":"amount","kind":"non-negative"}]}"#).unwrap();
    let out = dir("rule").join("report.json");
    let (status, log) = evocrawl(strings(&[
        "scan", surface.to_str().unwrap(), "--invariants", rules.to_str().unwrap(), "--allow-destructive",
        "--no-rate-limit", "-o", out.to_str().unwrap(),
    ]))
    .await;
    assert!(status.success(), "{log}");
    let sent = hits.lock().unwrap().clone();
    assert!(sent.iter().any(|(m, p, b)| m == "POST" && p == "/api/orders" && b.contains(r#""amount":-1"#)), "{sent:?}");
}

/// Only a constant that is an address is put into an address: any other value of a script stays in
/// the script, so it is neither saved nor sent.
#[tokio::test]
async fn a_constant_that_is_no_address_is_not_put_into_one() {
    let value = format!("zz{}", "w".repeat(8));
    let script = format!(
        "const API = '/api'; const KEY = '{value}'; fetch(API + '/d?key=' + KEY); \
         fetch(`${{API}}/k/${{KEY}}`, {{method: 'DELETE'}}); fetch(API + '/p/' + KEY, {{method: 'POST'}});"
    );
    let (server, hits) = site(&script).await;
    let (saved, _) = crawl(&server, "constant", &["--evo"]).await;
    assert!(!saved.contains(&value), "{saved}");
    let sent: Vec<String> = hits.lock().unwrap().iter().map(|(_, p, _)| p.clone()).collect();
    assert!(!sent.iter().any(|p| p.contains(&value)), "{sent:?}");
    let surface: Value = serde_json::from_str(&saved).unwrap();
    let ops = operations(&surface);
    assert_eq!(operation(&ops, "GET", "/api/d")["query"], serde_json::json!(["key"]));
    operation(&ops, "DELETE", "/api/k/{id}");
    operation(&ops, "POST", "/api/p/{id}");
}

// ── Calls as bundled sites make them ──────────────────────────────────────────

/// The learned operations as `METHOD path`, without the pages that only answered.
fn called(surface: &Value) -> Vec<String> {
    operations(surface)
        .iter()
        .filter(|op| op["sources"].as_array().unwrap().iter().any(|s| s == "js-callsite"))
        .map(|op| format!("{} {}", op["method"].as_str().unwrap(), op["path"].as_str().unwrap()))
        .collect()
}

fn sorted(mut names: Vec<String>) -> Vec<String> {
    names.sort();
    names
}

/// The media of the body, its field names, and whether some of it was not read.
fn body_of(surface: &Value, method: &str, path: &str) -> (String, Vec<String>, bool) {
    let ops = operations(surface);
    let op = operation(&ops, method, path);
    (op["body"]["media"].as_str().unwrap_or("").to_string(), body_fields(op), op["body_unread"] == true)
}

fn body(media: &str, fields: &[&str], unread: bool) -> (String, Vec<String>, bool) {
    (media.to_string(), fields.iter().map(|f| f.to_string()).collect(), unread)
}

#[tokio::test]
async fn any_receiver_of_an_address_is_a_call() {
    let script = r#"
        function f(client, t, n, k, jar, buffer, map, cookies) {
          client.post('/r/a', {title: 'x'});
          client.http.put('/r/b', t);
          client.patch('/r/c', new FormData());
          client.post('/r/d', {});
          client.delete('/r/e');
          client.head('/r/f');
          client.put('/r/g', null);
          client.post('/r/h', new URLSearchParams({q: 1}));
          cookies.put('continueCode', t);
          buffer.put(n, 10);
          map.get(k);
          jar.post('name', {a: 1});
        }
    "#;
    let (server, hits) = site(script).await;
    let surface = learn(&server, "receiver").await;
    let expected = ["DELETE /r/e", "HEAD /r/f", "PATCH /r/c", "POST /r/a", "POST /r/d", "POST /r/h", "PUT /r/b", "PUT /r/g"];
    assert_eq!(sorted(called(&surface)), expected);
    assert_eq!(body_of(&surface, "POST", "/r/a"), body("json", &["title"], false));
    assert_eq!(body_of(&surface, "PUT", "/r/b"), body("json", &[], true));
    assert_eq!(body_of(&surface, "PATCH", "/r/c"), body("multipart", &[], true));
    assert_eq!(body_of(&surface, "POST", "/r/h"), body("form", &["q"], false));
    for path in ["/r/d", "/r/g"] {
        let method = if path == "/r/d" { "POST" } else { "PUT" };
        assert_eq!(body_of(&surface, method, path), body("", &[], false));
    }
    for path in ["/r/a", "/r/b", "/r/c", "/r/d", "/r/e", "/r/g", "/r/h"] {
        assert_eq!(count(&hits, "GET", path), 0, "{path}");
    }
}

#[tokio::test]
async fn addresses_from_fields_and_locals_are_resolved() {
    let script = r#"
        import {e as env} from './env.js';
        const fixed = {origin: ''};
        var Things = (() => { class e {
          http = inject(Client);
          origin = env.origin;
          host = this.origin + `/api/Things`;
          constructor() { this.base = fixed.origin + '/api/Base'; }
          add(v) { return this.http.post(this.host + `/`, v); }
          set(t, v) { return this.http.put(`${this.host}/${t}`, v); }
          del(a) { return this.http.delete(`${this.host}/${a}`); }
          root(v) { return this.http.post(this.host, v); }
          out(t) { return this.http.post(`${this.origin}/svc/cart/${t}/checkout`, {coupon: t}); }
          two() { return this.http.post(`${env.origin}/svc/second-step`, {token: 1}); }
          own() { return this.http.put(this.base, {a: 1}); }
          check(t) { let r = this.host + '/verify', n = {wallet: t}; return this.http.post(r, n); }
          other(t) { let r = this.host + '/other', n = {keys: t}; return this.http.post(r, n); }
        } return e; })();
        class Moving { host = '/first'; move() { this.host = '/second'; } go() { return this.http.post(this.host + '/moved', {m: 1}); } }
    "#;
    let (server, _) = site(script).await;
    let surface = learn(&server, "fields").await;
    let expected = [
        "DELETE /api/Things/{id}",
        "POST /api/Things",
        "POST /api/Things/",
        "POST /api/Things/other",
        "POST /api/Things/verify",
        "POST /svc/cart/{id}/checkout",
        "POST /svc/second-step",
        "PUT /api/Base",
        "PUT /api/Things/{id}",
    ];
    assert_eq!(sorted(called(&surface)), expected);
    assert_eq!(body_of(&surface, "POST", "/api/Things/verify"), body("json", &["wallet"], false));
    assert_eq!(body_of(&surface, "POST", "/api/Things/other"), body("json", &["keys"], false));
}

#[tokio::test]
async fn an_axios_instance_gives_its_prefix() {
    let script = r#"
        const api = axios.create({baseURL: '/api/v2'});
        api.post('users', {a: 1});
        api.delete('/sessions');
        api.request({url: '/things', method: 'put', data: {b: 1}});
    "#;
    let (server, hits) = site(script).await;
    let surface = learn(&server, "instance").await;
    assert_eq!(sorted(called(&surface)), ["DELETE /api/v2/sessions", "POST /api/v2/users", "PUT /api/v2/things"]);
    assert_eq!(body_of(&surface, "PUT", "/api/v2/things"), body("json", &["b"], false));
    for path in ["/sessions", "/things", "/users"] {
        assert_eq!(count(&hits, "GET", path), 0, "{path}");
    }
}

#[tokio::test]
async fn callers_in_the_same_class_name_the_fields_of_a_body() {
    let calls: String = (0..21).map(|i| format!("this.many({{m{i:02}: 1}});")).collect();
    let script = format!(
        r#"
        class A {{
          save(e) {{ return this.http.post('/s/save', e); }}
          run(x) {{ this.save({{alpha: 1, beta: x}}); this.save({{gamma: true}}); this.save(x); }}
          many(e) {{ return this.http.post('/s/many', e); }}
          all() {{ {calls} }}
          later(e) {{ return run(this, function* () {{ return this.http.put('/s/later', e); }}); }}
          go() {{ this.later({{delta: 1}}); }}
        }}
        "#
    );
    let (server, _) = site(&script).await;
    let surface = learn(&server, "callers").await;
    assert_eq!(body_of(&surface, "POST", "/s/save"), body("json", &["alpha", "beta", "gamma"], true));
    assert_eq!(body_of(&surface, "PUT", "/s/later"), body("json", &["delta"], true));
    let twenty: Vec<String> = (0..20).map(|i| format!("m{i:02}")).collect();
    assert_eq!(body_of(&surface, "POST", "/s/many"), ("json".to_string(), twenty, true));
}

#[tokio::test]
async fn callers_in_other_classes_are_found_through_the_field_that_holds_the_service() {
    let script = r#"
        var Qm, Other;
        var init = () => {
          Qm = (() => { class e {
            host = '/api/People';
            save(t) { return this.http.post(this.host + '/', t); }
            send(t) { return this.http.post('/k/send', t); }
          } return e; })();
          Other = (() => { class e {
            send(t) { return this.http.post('/o/send', t); }
            only(t) { return this.http.post('/o/only', t); }
            keep(t) { return this.http.post('/o/keep', t); }
          } return e; })();
        };
        class Page {
          people = pick(Qm);
          other = new Other();
          constructor(late) { this.late = late; }
          join() { this.people.save({email: 'a', password: 'b'}); this.people.send({k: 1}); this.other.send({o: 1}); }
          more(x) { x.send({nobody: 1}); this.late.only({lone: 1}); this.people.keep({wrong: 1}); }
        }
    "#;
    let (server, _) = site(script).await;
    let surface = learn(&server, "others").await;
    assert_eq!(body_of(&surface, "POST", "/api/People/"), body("json", &["email", "password"], true));
    assert_eq!(body_of(&surface, "POST", "/k/send"), body("json", &["k"], true));
    assert_eq!(body_of(&surface, "POST", "/o/send"), body("json", &["o"], true));
    // one class alone has the method
    assert_eq!(body_of(&surface, "POST", "/o/only"), body("json", &["lone"], true));
    // the field holds a service that has no such method
    assert_eq!(body_of(&surface, "POST", "/o/keep"), body("json", &[], true));
}

#[tokio::test]
async fn an_address_that_only_writes_use_is_not_read() {
    let script = r#"
        class A {
          only = '/w/only';
          both = '/w/both';
          shown = '/w/shown';
          posted = '/w/posted';
          add(v) { this.http.post(this.posted, v); }
          every() { this.http.get(this.posted + '/all'); }
          save(v) { this.http.post(this.only, v); this.http.put(this.both, v); this.http.patch(this.shown, v); }
          list() { this.http.get(this.both); location.href = this.shown; }
          send() { const gone = '/w/gone'; this.http.delete(gone); }
        }
    "#;
    let (server, hits) = site(script).await;
    let surface = learn(&server, "writes").await;
    assert_eq!(count(&hits, "GET", "/w/only") + count(&hits, "GET", "/w/gone"), 0);
    assert_eq!(count(&hits, "GET", "/w/both"), 1);
    assert_eq!(count(&hits, "GET", "/w/shown"), 1);
    // the reads of this field go to another address, so the one that is written to is not read
    assert_eq!((count(&hits, "GET", "/w/posted"), count(&hits, "GET", "/w/posted/all")), (0, 1));
    assert_eq!(called(&surface).len(), 7, "{:?}", called(&surface));
}

#[tokio::test]
async fn an_xhr_body_is_the_one_sent_on_the_same_binding() {
    let script = r#"
        function a() { var x = new XMLHttpRequest(); x.open('POST', '/x/a'); x.send(JSON.stringify({n: 1})); }
        function b(data) { var x = new XMLHttpRequest(); x.open('PUT', '/x/b'); x.send(data); }
        function c() { var x = new XMLHttpRequest(); x.open('PATCH', '/x/c'); x.send(); }
        function d() { x.send(JSON.stringify({stray: 1})); }
    "#;
    let (server, _) = site(script).await;
    let surface = learn(&server, "xhr").await;
    assert_eq!(body_of(&surface, "POST", "/x/a"), body("json", &["n"], false));
    assert_eq!(body_of(&surface, "PUT", "/x/b"), body("json", &[], true));
    assert_eq!(body_of(&surface, "PATCH", "/x/c"), body("", &[], false));
}

/// Names that stand for members of each other, as hostile or broken code may write them, end the
/// resolving instead of the crawler.
#[tokio::test]
async fn a_name_defined_by_its_own_member_ends() {
    let (server, _) = site("const a = a.b; x.post(a + '/x', {k: 1}); let c = d.e, d = c.f; x.put('/y', c.g); x.post('/z', d);").await;
    let surface = learn(&server, "cycle").await;
    assert_eq!(sorted(called(&surface)), ["POST /z", "PUT /y"]);
}

/// The walk recurses once per level of nesting, on a stack sized for the number of tokens of the
/// script. Each script here is as deep as a script parsed in this process can be.
#[tokio::test]
async fn deeply_nested_scripts_do_not_overflow() {
    // (the opening of one level, its closing, the middle, the tokens of one level)
    let shapes = [
        ("{let q;", "}", "x.post('/d/block',{a:1})", 5),
        ("(", ")", "1", 2),
        ("!", "", "x.post('/d/not',{a:1})", 1),
        ("a=>", "", "x.post('/d/arrow',a)", 3),
        ("function f(a){", "}", "x.post('/d/function',a)", 7),
        ("class a{b(c){", "}}", "this.x.post('/d/class',c)", 10),
        ("x.post('/d/call',", ")", "1", 7),
        ("x={a:", "}", "1", 6),
        ("[", "]", "1", 2),
        ("a=", "", "1", 2),
        ("for(;;){", "}", "1", 7),
        ("new a(", ")", "1", 4),
        ("a(function(){", "})", "1", 8),
        ("try{}catch(e){", "}", "1", 8),
    ];
    let pages: String = (0..shapes.len()).map(|i| format!(r#"<script src="/s{i}.js"></script>"#)).collect();
    let (server, hits) = site("").await;
    page(&server, &hits, "/", "text/html", &format!("<html><body>{pages}</body></html>"));
    for (i, (open, close, middle, tokens)) in shapes.iter().enumerate() {
        let levels = 3900 / tokens;
        let script = format!("{}{middle}{}", open.repeat(levels), close.repeat(levels));
        page(&server, &hits, &format!("/s{i}.js"), "application/javascript", &script);
    }
    let surface = learn(&server, "deep").await;
    for path in ["arrow", "block", "call", "class", "function", "not"] {
        assert!(called(&surface).contains(&format!("POST /d/{path}")), "{path}: {:?}", called(&surface));
    }
}

// ── Bounds against a hostile script ───────────────────────────────────────────

#[tokio::test]
async fn a_name_longer_than_256_bytes_is_not_recorded() {
    let long = "n".repeat(257);
    let fits = "m".repeat(256);
    let script = format!(
        "const {long} = '/h/long'; fetch({long}, {{method: 'POST'}}); \
         const {fits} = '/h/fits'; fetch({fits}, {{method: 'POST'}});"
    );
    let (server, hits) = site(&script).await;
    let surface = learn(&server, "longname").await;
    assert_eq!(called(&surface), ["POST /h/fits"]);
    assert_eq!((count(&hits, "GET", "/h/long"), count(&hits, "GET", "/h/fits")), (1, 0));
}

/// Sums of empty names never grow an address, so only the budget of steps ends the resolving, and
/// the budget grows with the size of the script.
#[tokio::test]
async fn the_budget_of_resolving_grows_with_the_script() {
    let sum = |name: &str| vec![name; 64].join("+");
    let script = format!(
        "const e = ''; const a = {}, b = {}, c = {}; fetch('/h/x' + c, {{method: 'PUT'}}); send({{url: '/h/late', method: 'post'}});",
        sum("e"),
        sum("a"),
        sum("b"),
    );
    let (server, hits) = site(&script).await;
    let surface = learn(&server, "budget-small").await;
    assert!(!called(&surface).contains(&"POST /h/late".to_string()), "{:?}", called(&surface));
    // what was not resolved stays what it was without learning
    assert_eq!(count(&hits, "GET", "/h/late"), 1);
    let (server, _) = site(&format!("/*{}*/{script}", "-".repeat(600_000))).await;
    let surface = learn(&server, "budget-large").await;
    assert!(called(&surface).contains(&"POST /h/late".to_string()), "{:?}", called(&surface));
}

// ── Addresses that are still read ─────────────────────────────────────────────

/// The GET requests that the site received for paths that begin with `prefix`, in order of path.
fn reads(hits: &Hits, prefix: &str) -> Vec<String> {
    sorted(hits.lock().unwrap().iter().filter(|(m, p, _)| m == "GET" && p.starts_with(prefix)).map(|(_, p, _)| p.clone()).collect())
}

#[tokio::test]
async fn a_prefix_of_a_written_address_is_still_read() {
    let script = r#"
        const API = '/p/products';
        axios.post(API + '/add', {a: 1});
        function put(id, d) { return axios.put('/p/users/' + id, d); }
        class A { base = '/p/base'; save(d) { this.http.post(this.base + '/save', d); this.http.put(`${this.base}/x`, d); } }
    "#;
    let (server, hits) = site(script).await;
    learn(&server, "prefix").await;
    assert_eq!(reads(&hits, "/p/"), ["/p/base", "/p/products", "/p/users/"]);
    assert_eq!(count(&hits, "GET", "/add") + count(&hits, "GET", "/save"), 0);
}

#[tokio::test]
async fn an_address_that_something_else_can_read_is_read() {
    let script = r#"
        export const shared = '/o/exported';
        const listed = '/o/listed';
        export {listed};
        axios.post(shared, {a: 1});
        axios.post(listed, {a: 1});
        class A { seen = '/o/object'; save(v) { this.http.post(this.seen, v); } }
        export const view = (ctx) => ctx.seen;
        class B { inherited = '/o/subclass'; save(v) { this.http.post(this.inherited, v); } }
        class C extends B { load() { return this.http.get(this.inherited); } }
        class D { unpacked = '/o/unpacked'; save(v) { this.http.post(this.unpacked, v); }
          show() { const {unpacked} = this; return unpacked; } }
        class E { keyed = '/o/keyed'; save(v) { this.http.post(this.keyed, v); } show() { return this['keyed']; } }
        class F { alone = '/o/alone'; save(v) { this.http.post(this.alone, v); } }
        class G { twice = '/o/twice'; save(v) { this.http.post(this.twice, v); } }
        let twice = '/o/first'; twice = '/o/second'; axios.post(twice, {a: 1});
    "#;
    let (server, hits) = site(script).await;
    learn(&server, "foreign").await;
    let expected = ["/o/exported", "/o/first", "/o/keyed", "/o/listed", "/o/object", "/o/second", "/o/subclass", "/o/unpacked"];
    assert_eq!(reads(&hits, "/o/"), expected);
}

#[tokio::test]
async fn members_of_a_constant_object_are_read_only_when_something_reads_them() {
    let script = r#"
        const E = {login: '/c/login', out: '/c/out', k: '/c/keyed'};
        axios.post(E.login, {a: 1});
        axios.post(E.out, {a: 1});
        axios.post(E.k, {a: 1});
        location.assign(E['k']);
        location.href = E.out;
        const W = {whole: '/c/whole'};
        axios.post(W.whole, {a: 1});
        register(W);
        const D = {dynamic: '/c/dynamic'};
        axios.post(D.dynamic, {a: 1});
        function get(k) { return D[k]; }
        export const X = {exported: '/c/exported'};
        axios.post(X.exported, {a: 1});
    "#;
    let (server, hits) = site(script).await;
    let surface = learn(&server, "members").await;
    assert_eq!(reads(&hits, "/c/"), ["/c/dynamic", "/c/exported", "/c/keyed", "/c/out", "/c/whole"]);
    assert!(called(&surface).contains(&"POST /c/login".to_string()), "{:?}", called(&surface));
}

// ── Bodies, hosts and slots ───────────────────────────────────────────────────

#[tokio::test]
async fn a_body_that_starts_empty_is_unread() {
    let script = r#"
        class R {
          user = {};
          form = {email: ''};
          send(v) { this.user.email = v; this.http.post('/u/register', this.user); }
          other() { this.http.post('/u/form', JSON.stringify(this.form)); }
        }
        const p = {}; Object.assign(p, window.data); axios.post('/u/assigned', p);
        axios.post('/u/literal', {});
        axios.post('/u/null', null);
    "#;
    let (server, _) = site(script).await;
    let surface = learn(&server, "empty").await;
    assert_eq!(body_of(&surface, "POST", "/u/register"), body("json", &[], true));
    assert_eq!(body_of(&surface, "POST", "/u/form"), body("json", &["email"], true));
    assert_eq!(body_of(&surface, "POST", "/u/assigned"), body("json", &[], true));
    assert_eq!(body_of(&surface, "POST", "/u/literal"), body("", &[], false));
    assert_eq!(body_of(&surface, "POST", "/u/null"), body("", &[], false));
}

#[tokio::test]
async fn a_partly_known_host_is_never_the_target() {
    let script = r#"
        function f(region, host, port) {
          fetch(`https://${region}.partner.example/h/orders`, {method: 'POST'});
          fetch(`https://${region}-api.partner.example/h/a`, {method: 'POST'});
          fetch(`//${region}.partner.example/h/b`, {method: 'POST'});
          fetch(`http://partner.example:${port}/h/c`, {method: 'POST'});
          fetch(`https://${host}/h/own`, {method: 'POST'});
          fetch(`http://${host}:3000/h/port`, {method: 'POST'});
          axios.create({baseURL: `https://${region}.partner.example`}).post('/h/based', {a: 1});
        }
    "#;
    let (server, _) = site(script).await;
    let surface = learn(&server, "host").await;
    assert_eq!(sorted(called(&surface)), ["POST /h/own", "POST /h/port"]);
}

#[tokio::test]
async fn a_query_at_the_end_of_a_path_word_is_left_out() {
    let script = r#"
        function f(query, url, d, path) {
          fetch(`/s/users${query}`);
          fetch('/s/orders' + window.suffix, {method: 'DELETE'});
          fetch('/api' + url, {method: 'POST', body: JSON.stringify(d)});
          fetch('/rest/v1' + url, {method: 'PUT'});
          fetch('/backend' + path, {method: 'PATCH'});
          fetch(`/s/item-${d}`, {method: 'PUT'});
          fetch('/s/things/' + d, {method: 'PUT'});
        }
    "#;
    let (server, _) = site(script).await;
    let surface = learn(&server, "slot").await;
    let expected = ["DELETE /s/orders", "GET /s/users", "PUT /s/things/{id}"];
    assert_eq!(sorted(called(&surface)), expected);
}

// ── Shapes that build tools make ──────────────────────────────────────────────

#[tokio::test]
async fn compiled_call_shapes_are_learned() {
    let script = r#"
        var r = load(), API = window.cfg || "/m/api", BASE = window.base ?? "/m/base";
        function __d(o, k, v) {}
        function f(id, e, data) {
          axios.post("".concat(API, "/users/").concat(id), {a: 1});
          request({url: '/m/login', method: 'post', data: {user: 'x'}});
          (0, r.default)({url: '/m/wrapped', method: 'put', data: {b: 1}});
          e.ajax({url: '/m/ajax', type: 'DELETE'});
          e({url: '/m/search', data: {term: 1}});
          e({url: '/m/image', type: 'image'});
          e({name: '/m/name', method: 'post'});
          axios.post(BASE + '/y', {c: 1});
        }
        class S { constructor() { __d(this, "host", "/m/lowered"); } add(v) { return this.http.post(this.host, v); } }
    "#;
    let (server, _) = site(script).await;
    let surface = learn(&server, "compiled").await;
    let expected = [
        "DELETE /m/ajax",
        "GET /m/search",
        "POST /m/api/users/{id}",
        "POST /m/base/y",
        "POST /m/login",
        "POST /m/lowered",
        "PUT /m/wrapped",
    ];
    assert_eq!(sorted(called(&surface)), expected);
    assert_eq!(body_of(&surface, "POST", "/m/login"), body("json", &["user"], false));
    assert_eq!(operation(&operations(&surface), "GET", "/m/search")["query"], serde_json::json!(["term"]));
}

#[tokio::test]
async fn a_default_base_address_is_put_before_the_calls_of_its_name() {
    let script = r#"
        axios.defaults.baseURL = "/m/v3";
        axios.post('/users', {a: 1});
        axios({url: '/things', method: 'put'});
        jar.post('/m/other', {a: 1});
    "#;
    let (server, _) = site(script).await;
    let surface = learn(&server, "defaults").await;
    assert_eq!(sorted(called(&surface)), ["POST /m/other", "POST /m/v3/users", "PUT /m/v3/things"]);
}

// ── Names and scopes ──────────────────────────────────────────────────────────

#[tokio::test]
async fn callers_need_a_receiver_that_can_be_the_service() {
    let script = r#"
        class Api { update(v) { return this.http.put('/n/update', v); } }
        const chart = new Chart(1);
        const toast = {update() {}};
        class P { chart = new Chart(2); go(x) { chart.update({role: 1}); toast.update({level: 1}); this.chart.update({other: 1}); x.update({mine: 1}); } }
    "#;
    let (server, _) = site(script).await;
    let surface = learn(&server, "receivers").await;
    assert_eq!(body_of(&surface, "PUT", "/n/update"), body("json", &["mine"], true));
}

#[tokio::test]
async fn scopes_of_classes_objects_and_functions_are_kept_apart() {
    let script = r#"
        let S = class S { save(v) { return this.http.post('/n/expr', v); } };
        class Page { api = new S(); go() { this.api.save({x: 1}); } }
        class Other { save(v) {} }
        class Outer { base = '/n/outer'; make() { return {base: '/n/inner', send() { return this.http.post(this.base + '/x', {a: 1}); }}; } }
        const svc = {base: '/n/svc', send() { $.post(this.base + '/y', {a: 1}); }};
        const url = '/n/module';
        export default function (url) { fetch(url, {method: 'POST'}); }
        const e = '/n/caught', o = '/n/looped';
        try {} catch (e) { fetch(e, {method: 'POST'}); }
        for (const o of list) { fetch(o, {method: 'POST'}); }
        import {imp} from './x.js';
        function g() { const imp = '/n/local'; }
        fetch(imp, {method: 'POST'});
        axios({url: '/n/own-base', baseURL: '/n/b', method: 'post'});
    "#;
    let (server, _) = site(script).await;
    let surface = learn(&server, "scopes").await;
    assert_eq!(called(&surface), ["POST /n/expr"]);
    assert_eq!(body_of(&surface, "POST", "/n/expr"), body("json", &["x"], true));
}

// ── The limits of the model ───────────────────────────────────────────────────

#[test]
fn reads_do_not_push_writes_out_of_the_model() {
    let mut model = ApiModel::default();
    let get = |url: &str| ObservedCall { method: "GET".into(), ..call(url, Vec::new(), None) };
    model.add_call(call("http://h.test/write", Vec::new(), None));
    for i in 0..1001 {
        model.add_call(get(&format!("http://h.test/a{}x", 10_000 + i)));
    }
    assert_eq!(model.operations.len(), 1001);
    assert!(model.truncated);
    assert!(model.operations.keys().any(|k| k.path == "/write"));
    for i in 0..1000 {
        model.add_call(call(&format!("http://h.test/b{}x", 10_000 + i), Vec::new(), None));
    }
    assert_eq!(model.operations.len(), 2000);
    assert_eq!(model.operations.keys().filter(|k| k.method == "POST").count(), 1000);
    assert!(!model.operations.keys().any(|k| k.path == "/write"), "the largest write key made room");
}

/// Calls of other origins take no place, and what the limit drops is said.
#[tokio::test]
async fn a_cut_model_is_reported_and_foreign_origins_take_no_place() {
    let foreign: String = (0..1000).map(|i| format!("fetch('http://a.invalid/f{}x', {{method: 'POST'}});\n", 10_000 + i)).collect();
    let own = "fetch('/z/users', {method: 'POST'});";
    let (server, hits) = site("").await;
    page(&server, &hits, "/", "text/html", r#"<html><script src="/f.js"></script><script src="/own.js"></script></html>"#);
    page(&server, &hits, "/f.js", "application/javascript", &foreign);
    page(&server, &hits, "/own.js", "application/javascript", own);
    let surface = learn(&server, "foreign-origin").await;
    assert_eq!(called(&surface), ["POST /z/users"]);

    // one page adds at most 1,000 calls, so two pages fill the model past its limit
    let calls = |from: usize| -> String {
        (from..from + 600).map(|i| format!("fetch('/w/{i}x', {{method: 'POST'}});\n")).collect()
    };
    let (server, hits) = site("").await;
    page(&server, &hits, "/", "text/html", r#"<html><a href="/1">1</a><a href="/2">2</a></html>"#);
    page(&server, &hits, "/1", "text/html", r#"<html><script src="/1.js"></script></html>"#);
    page(&server, &hits, "/2", "text/html", r#"<html><script src="/2.js"></script></html>"#);
    page(&server, &hits, "/1.js", "application/javascript", &calls(10_000));
    page(&server, &hits, "/2.js", "application/javascript", &calls(20_000));
    let (saved, log) = crawl(&server, "cut", &["--evo"]).await;
    assert_eq!(log.matches("learned API model is cut").count(), 1, "{log}");
    let (lines, _) = crawl(&server, "cut-nd", &["--evo", "--format", "ndjson"]).await;
    let meta: Value = serde_json::from_str(lines.lines().next().unwrap()).unwrap();
    assert_eq!(meta["api_truncated"], true, "{meta}");
    #[cfg(feature = "authvuln")]
    {
        let surface = dir("cut").join("saved.json");
        std::fs::write(&surface, saved).unwrap();
        let out = dir("cut").join("report.json");
        let (status, log) = evocrawl(strings(&[
            "scan", surface.to_str().unwrap(), "--scan", "mass-assignment", "--no-rate-limit", "-o", out.to_str().unwrap(),
        ]))
        .await;
        assert!(status.success(), "{log}");
        assert!(std::fs::read_to_string(&out).unwrap().contains("learned API model is cut"));
    }
    #[cfg(not(feature = "authvuln"))]
    let _ = saved;
}

#[test]
fn a_loaded_operation_with_an_unknown_method_or_source_is_dropped() {
    let entry = |path: &str, method: &str, source: &str| {
        serde_json::json!({"origin": "http://h.test", "path": path, "method": method, "sources": [source],
            "calls": 1, "answers": 0, "status": "Unconfirmed"})
    };
    let file = serde_json::json!({"operations": [
        entry("/ok", "POST", "form"),
        entry("/method", "SECRET", "form"),
        entry("/source", "GET", "secret"),
    ]});
    let model: ApiModel = serde_json::from_value(file).unwrap();
    assert_eq!(model.operations.keys().map(|k| k.path.as_str()).collect::<Vec<_>>(), ["/ok"]);
}

#[test]
fn generated_keys_and_long_path_words_are_told_apart() {
    let shape = |value: Value| shape_of(&value).unwrap();
    let id = ["k3J9", "xQ2m", "P7aB"].concat();
    let sessions = shape(serde_json::json!({ "sessions": { id.clone(): {"user": 1} } }));
    assert!(sessions.fields["sessions"].map, "{sessions:?}");
    let scalars = shape(serde_json::json!({ id.clone(): "a", "b": "c" }));
    assert!(scalars.map, "{scalars:?}");
    // an ordinary name, and a generated one among members of several types
    assert!(!shape(serde_json::json!({"address2Line": "x", "city": "y"})).map);
    assert!(!shape(serde_json::json!({ id: "a", "count": 1 })).map);

    let mut model = ApiModel::default();
    let word = "oauth2-authorization-server";
    let token = format!("{}9", "kq".repeat(14));
    let dashed = format!("{}-{}", "a1b2".repeat(4), "c3d4".repeat(4));
    for path in [word, "rest/customer-address-update-v2", &token, &dashed] {
        model.add_call(call(&format!("http://h.test/{path}"), Vec::new(), None));
    }
    let paths: Vec<&str> = model.operations.keys().map(|k| k.path.as_str()).collect();
    assert_eq!(paths, [format!("/{word}").as_str(), "/rest/customer-address-update-v2", "/{id}"]);
}

#[test]
fn a_listed_operation_is_not_listed_again() {
    let mut model = ApiModel::default();
    model.add_call(call("http://h.test/x", Vec::new(), None));
    let mut ops = Vec::new();
    model.project(&mut ops);
    model.project(&mut ops);
    assert_eq!(ops.len(), 1);
}

#[test]
fn one_page_keeps_1000_calls_of_a_kind() {
    use evocrawl::ladder::{Discovered, MAX_PAGE_CALLS};
    let mut page = Discovered::default();
    for i in 0..MAX_PAGE_CALLS + 1 {
        page.push_call(call(&format!("http://h.test/{i}"), Vec::new(), None), false);
    }
    assert_eq!(page.calls.len(), MAX_PAGE_CALLS);
}

#[cfg(feature = "secretscan")]
#[test]
fn operations_that_redaction_makes_equal_are_merged() {
    let mut model = ApiModel::default();
    model.add_call(call("http://h.test/a/one", vec!["x".into()], None));
    model.add_call(call("http://h.test/a/two", vec!["y".into()], None));
    model.redact(&|address| *address = address.replace("one", "-").replace("two", "-"), &|_| {});
    let op = model.operations.values().next().unwrap();
    assert_eq!((model.operations.len(), op.calls, op.query.len()), (1, 2, 2));
}

// ── Fusion with a description ─────────────────────────────────────────────────

fn rest(server: &str, path: &str, provenance: &[&str], reachable: bool) -> evocrawl::surface::RestOperation {
    evocrawl::surface::RestOperation {
        method: "GET".into(),
        path: path.into(),
        server: server.into(),
        params: Vec::new(),
        has_request_body: false,
        request_body_media_types: Vec::new(),
        security: Vec::new(),
        provenance: provenance.iter().map(|p| p.to_string()).collect(),
        reachable,
        mutating: false,
        request_body_schema: None,
        answer_fields: Default::default(),
    }
}

/// A body schema whose fields have these names, types and `readOnly` marks.
fn body_schema(fields: &[(&str, &str, bool)]) -> evocrawl::surface::BodyFieldSchema {
    let leaf = |ty: &str, read_only: bool| -> evocrawl::surface::BodyFieldSchema {
        serde_json::from_value(serde_json::json!({
            "field_type": ty, "required": false, "min": null, "max": null, "exclusive_min": null,
            "exclusive_max": null, "multiple_of": null, "pattern": null, "enum_values": [], "items": null,
            "properties": {}, "read_only": read_only,
        }))
        .unwrap()
    };
    let mut schema = leaf("object", false);
    for (name, ty, read_only) in fields {
        schema.properties.insert(name.to_string(), leaf(ty, *read_only));
    }
    schema
}

#[test]
fn a_template_does_not_replace_the_address_that_was_read() {
    use evocrawl::protocol::openapi::OpenApiAdapter;
    let spec = rest("http://h.test", "/items/{id}", &["openapi-spec"], false);
    let page = rest("http://h.test", "/items/7", &["observed"], true);
    let listed = rest("http://h.test", "/items/{id}", &["js-callsite"], false);
    let fused = OpenApiAdapter::fuse(vec![spec], vec![page, listed]);
    let paths: Vec<&str> = fused.iter().map(|op| op.path.as_str()).collect();
    assert_eq!(paths, ["/items/7"]);
}

#[test]
fn a_described_schema_wins_over_a_learned_one() {
    use evocrawl::protocol::openapi::OpenApiAdapter;
    let with = |server: &str, tag: &str, fields: &[(&str, &str, bool)]| {
        let mut op = rest(server, "/users", &[tag], false);
        (op.method, op.has_request_body, op.mutating) = ("POST".into(), true, true);
        op.request_body_schema = Some(body_schema(fields));
        op
    };
    let described = [("name", "string", false), ("role", "string", true)];
    let learned = [("name", "", false), ("nick", "string", false)];
    // the description on the same host, and on another one
    for host in ["http://h.test", "http://production.test"] {
        let fused = OpenApiAdapter::fuse(
            vec![with(host, "openapi-spec", &described)],
            vec![with("http://h.test", "js-callsite", &learned)],
        );
        let own = fused.iter().find(|op| op.server == "http://h.test").unwrap();
        let schema = own.request_body_schema.as_ref().unwrap();
        assert_eq!(schema.properties.keys().collect::<Vec<_>>(), ["name", "nick", "role"], "{host}");
        assert!(schema.properties["role"].read_only, "{host}");
        assert_eq!(schema.properties["name"].field_type, "string", "{host}");
    }
}

// ── Only addresses that are certain ───────────────────────────────────────────

/// An operation is learned only when its host is certain and its path names something.
#[tokio::test]
async fn only_a_certain_host_and_a_path_that_names_something_are_learned() {
    let script = r#"
        const DOMAIN = "tenant.partner.example", cfg = {domain: "x.partner.example"};
        class A { domain = "y.partner.example"; go() { return this.http.post("https://" + this.domain + "/h/field", {a: 1}); } }
        function f(region, host, path, url, p, l, d, id, t, query, opts) {
          const h = `${region}.partner.example`;
          fetch("https://" + DOMAIN + "/h/constant", {method: 'POST'});
          fetch(`https://${DOMAIN}/h/template`, {method: 'POST'});
          fetch("https://" + cfg.domain + "/h/member", {method: 'POST'});
          fetch(`https://${h}/h/built`, {method: 'POST'});
          fetch(DOMAIN + "/h/leading", {method: 'POST'});
          fetch(`https://${host}/h/own`, {method: 'POST'});
          fetch(`/api/${p}`, {method: 'POST'});
          fetch('/api' + url + '?lang=' + l, {method: 'POST'});
          fetch('/' + path, {method: 'POST'});
          fetch(`/item-${id}`, {method: 'PUT'});
          fetch('/api', {method: 'POST'});
          fetch('/api/7', {method: 'PUT'});
          fetch(`/api/users/${id}`, {method: 'PUT'});
          fetch('/o/orders' + query);
          new (class { host = '/o'; put(query, d) { this.http.put(this.host + '/users' + query, d); } })();
          fetch('/o/backend' + opts.url, {method: 'POST'});
          fetch('/o/gateway' + url, {method: 'POST'});
          fetch('/minified' + t, {method: 'POST'});
          fetch('/o/sub/' + path, {method: 'DELETE'});
          axios.create({baseURL: '/api'}).post(url, d);
          axios.create({baseURL: '/api/v2'}).post(path, d);
        }
    "#;
    let (server, _) = site(script).await;
    let surface = learn(&server, "certain").await;
    let expected =
        ["DELETE /o/sub/{id}", "GET /o/orders", "POST /h/own", "PUT /api/users/{id}", "PUT /o/users"];
    assert_eq!(sorted(called(&surface)), expected);
}

/// When the budget ends inside an address, what is left of it is not known: no call.
#[tokio::test]
async fn a_budget_that_ends_inside_an_address_gives_no_call() {
    let sum = |name: &str| vec![name; 64].join("+");
    let script = format!(
        "const e = '', HOST = 'x.partner.example'; const a = {}, b = {}, c = {}; fetch(c + HOST + '/h/v1', {{method: 'PUT'}});",
        sum("e"),
        sum("a"),
        sum("b"),
    );
    let (server, _) = site(&script).await;
    let surface = learn(&server, "cut-address").await;
    assert_eq!(called(&surface), Vec::<String>::new());
    assert_eq!(surface["evo"]["api"]["truncated"], true, "{}", surface["evo"]);
}

/// Declarations and assignments are resolved within the same budget: a script that makes that costly
/// gives no call, and says so.
#[tokio::test]
async fn a_budget_that_ends_before_the_calls_are_resolved_is_said() {
    let open: String = (0..64).map(|i| format!("{{let q{i};")).collect();
    let script = format!("{open}{}fetch('/h/w', {{method: 'PUT'}});{}", "a=1;".repeat(5000), "}".repeat(64));
    let (server, _) = site(&script).await;
    let surface = learn(&server, "cut-settle").await;
    assert_eq!(called(&surface), Vec::<String>::new());
    assert_eq!(surface["evo"]["api"]["truncated"], true, "{}", surface["evo"]);
}

// ── Limits of a script and of a page ──────────────────────────────────────────

#[tokio::test]
async fn reads_and_foreign_calls_do_not_push_writes_out_of_a_script_or_a_page() {
    let foreign: String = (0..1001).map(|i| format!("fetch('https://cdn.invalid/x{i}', {{method: 'POST'}});")).collect();
    let reads: String = (0..1001).map(|i| format!("a.get('/r/{i}x');")).collect();
    let (server, _) = site(&format!("{foreign}{reads}a.post('/w/script', {{k: 1}});")).await;
    let surface = learn(&server, "script-limits").await;
    assert!(called(&surface).contains(&"POST /w/script".to_string()));
    assert_eq!(surface["evo"]["api"]["truncated"], true);

    // two inline scripts of one page hold more than 1,000 reads together
    let half = |from: usize| -> String { (from..from + 600).map(|i| format!("a.get('/r/{i}x');")).collect() };
    let (server, hits) = site("").await;
    let start = format!(
        "<html><script>{}</script><script>{}a.post('/w/page', {{k: 1}});</script></html>",
        half(10_000),
        half(20_000)
    );
    page(&server, &hits, "/", "text/html", &start);
    let surface = learn(&server, "page-limits").await;
    assert!(called(&surface).contains(&"POST /w/page".to_string()));
    assert_eq!(surface["evo"]["api"]["truncated"], true);
}

#[tokio::test]
async fn forms_past_the_limit_of_a_page_are_said() {
    let gets: String = (0..1001).map(|i| format!(r#"<form action="/f/{i}x"><input name="q"></form>"#)).collect();
    let (server, hits) = site("").await;
    page(&server, &hits, "/", "text/html", &format!(r#"<html>{gets}<form action="/f/post" method="post"></form></html>"#));
    let surface = learn(&server, "form-limits").await;
    assert!(operations(&surface).iter().any(|op| op["path"] == "/f/post"));
    assert_eq!(surface["evo"]["api"]["truncated"], true);
}

// ── A class that uses `this` by any key ───────────────────────────────────────

#[tokio::test]
async fn a_class_that_uses_this_by_any_key_claims_no_field() {
    let class = |name: &str, body: &str| format!("class {name} {{ u = '/k/{name}'; save(v) {{ this.http.post(this.u, v); }} {body} }}\n");
    let script = [
        class("indexed", "load(t) { return this.http.get(this[t + 'Url']); }"),
        class("spread", "all() { return {...this}; }"),
        class("looped", "all() { for (const k in this) {} }"),
        class("listed", "all() { return Object.values(this); }"),
        class("unpacked", "all(k) { const {[k]: u} = this; return u; }"),
        class("rest", "all() { const {http, ...others} = this; return others; }"),
        class("passed", "all() { register(this); }"),
        class("built", "all() { new Helper(this); }"),
        class("aliased", "all(k) { const self = this; return self[k]; }"),
        class("closed", "all(k, list) { this.other(list[k]); return this.http; }"),
    ]
    .concat();
    let (server, hits) = site(&script).await;
    learn(&server, "open").await;
    let expected = [
        "/k/aliased", "/k/built", "/k/indexed", "/k/listed", "/k/looped", "/k/passed", "/k/rest", "/k/spread", "/k/unpacked",
    ];
    assert_eq!(reads(&hits, "/k/"), expected);
}

// ── Smaller cases ─────────────────────────────────────────────────────────────

#[tokio::test]
async fn an_object_that_is_changed_later_is_partly_read() {
    let script = r#"
        const p = {a: 1}; Object.assign(p, window.data); axios.post('/g/assigned', p);
        const S = {user: {email: ''}}; S.user.email = window.v; axios.post('/g/deep', S.user);
        const whole = {a: 1}; axios.post('/g/whole', whole);
    "#;
    let (server, _) = site(script).await;
    let surface = learn(&server, "grown").await;
    assert_eq!(body_of(&surface, "POST", "/g/assigned"), body("json", &["a"], true));
    assert_eq!(body_of(&surface, "POST", "/g/deep"), body("json", &["email"], true));
    assert_eq!(body_of(&surface, "POST", "/g/whole"), body("json", &["a"], false));
}

#[tokio::test]
async fn private_fields_and_nested_tables_of_addresses_are_read() {
    let script = r#"
        class A { #base = '/q/private'; go(d) { return this.http.post(this.#base + '/x', d); } add(d) { this.http.put(this.#base, d); } }
        const API = {auth: {login: '/q/login', out: '/q/out'}};
        axios.post(API.auth.login, {a: 1});
        axios.post(API.auth.out, {a: 1});
        location.href = API.auth.out;
    "#;
    let (server, hits) = site(script).await;
    let surface = learn(&server, "private").await;
    let expected = ["POST /q/login", "POST /q/out", "POST /q/private/x", "PUT /q/private"];
    assert_eq!(sorted(called(&surface)), expected);
    assert_eq!(reads(&hits, "/q/"), ["/q/out"]);
}

#[test]
fn learned_fields_of_array_elements_are_added_to_a_described_body() {
    use evocrawl::protocol::openapi::OpenApiAdapter;
    let with = |tag: &str, field: &str| {
        let mut op = rest("http://h.test", "/lists", &[tag], false);
        (op.method, op.has_request_body, op.mutating) = ("POST".into(), true, true);
        let mut schema = body_schema(&[("rows", "array", false)]);
        schema.properties.get_mut("rows").unwrap().items = Some(Box::new(body_schema(&[(field, "string", false)])));
        op.request_body_schema = Some(schema);
        op
    };
    let fused = OpenApiAdapter::fuse(vec![with("openapi-spec", "id")], vec![with("js-callsite", "note")]);
    let rows = &fused[0].request_body_schema.as_ref().unwrap().properties["rows"];
    assert_eq!(rows.items.as_ref().unwrap().properties.keys().collect::<Vec<_>>(), ["id", "note"]);
}

/// The endpoint that the sweep lists for a template (`/items/1`) is not read, so it does not take
/// the place of the address that was.
#[test]
fn an_address_that_was_read_wins_over_a_template_and_its_stand_in() {
    use evocrawl::protocol::openapi::OpenApiAdapter;
    let spec = rest("http://h.test", "/items/{id}", &["openapi-spec"], false);
    let page = rest("http://h.test", "/items/7", &["observed"], true);
    let stand_in = rest("http://h.test", "/items/1", &["js-callsite"], false);
    let listed = rest("http://h.test", "/items/{id}", &["js-callsite"], false);
    for observed in [vec![page.clone(), stand_in.clone(), listed], vec![page, stand_in]] {
        let fused = OpenApiAdapter::fuse(vec![spec.clone()], observed);
        let paths: Vec<&str> = fused.iter().map(|op| op.path.as_str()).collect();
        assert_eq!(paths, ["/items/7"]);
    }
}

/// The scan writes to what is learned, so a script whose hosts and paths are not certain leads to
/// no write at all.
#[cfg(feature = "authvuln")]
#[tokio::test]
async fn a_scan_sends_nothing_for_addresses_that_are_not_certain() {
    let rows = [
        "const API = prod ? 'https://api.partner.example' : 'https://sandbox.partner.example'; axios.post(API + '/o1', {role: 1})",
        "fetch(`https://${prod ? 'a.partner.example' : 'b.partner.example'}/o2`, {method: 'POST', body: JSON.stringify({a: 1})})",
        "const HOSTS = {a: 'https://a.partner.example'}; axios.post(HOSTS[env] + '/o3', {a: 1})",
        "let h = 'https://a.partner.example'; h = other; axios.post(h + '/o4', {a: 1})",
        "axios.create({baseURL: prod ? 'https://a.partner.example' : ''}).post('/o5', {a: 1})",
        "axios.post('/app/gateway' + e, {v: t})",
        "axios.post('/backend' + url + '?lang=' + l, {a: 1})",
        "const DOMAIN = 'partner.example'; fetch('https://' + DOMAIN + '/o8', {method: 'POST'})",
        "window.API = 'https://partner.example'; fetch(window.API + '/o9', {method: 'POST'})",
    ];
    let script: String = rows.iter().enumerate().map(|(i, row)| format!("function r{i}(e, t, l, url) {{ {row} }}\n")).collect();
    let (server, hits) = site(&script).await;
    let (saved, _) = crawl(&server, "uncertain", &["--evo"]).await;
    let folder = dir("uncertain");
    let (surface, out) = (folder.join("saved.json"), folder.join("report.json"));
    std::fs::write(&surface, saved).unwrap();
    let mut args = strings(&["scan", surface.to_str().unwrap(), "--scan", "mass-assignment"]);
    args.extend(strings(&["--allow-destructive", "--no-rate-limit", "-o", out.to_str().unwrap()]));
    let (status, log) = evocrawl(args).await;
    assert!(status.success(), "{log}");
    let writes: Vec<String> = hits.lock().unwrap().iter().filter(|h| h.0 != "GET" && h.0 != "HEAD").map(|h| format!("{} {}", h.0, h.1)).collect();
    assert_eq!(writes, Vec::<String>::new());
}

/// Calls to other hosts are kept when the host is in scope, so leaving some out is said.
#[tokio::test]
async fn too_many_calls_to_other_hosts_are_said() {
    let foreign: String = (0..1001).map(|i| format!("fetch('https://cdn.invalid/x{i}', {{method: 'POST'}});")).collect();
    let (server, _) = site(&format!("{foreign}fetch('/w/own', {{method: 'POST'}});")).await;
    let surface = learn(&server, "foreign-limit").await;
    assert_eq!(called(&surface), ["POST /w/own"]);
    assert_eq!(surface["evo"]["api"]["truncated"], true);
}

// ── A host that the script does not name ──────────────────────────────────────

const ASSUMED: &str = r#"
    function f(extra) { return fetch(env.api + '/api/users', {method: 'POST', body: JSON.stringify({name: 'x'})}); }
    fetch('/h/plain', {method: 'PUT'});
    fetch(env.api + '/h/both', {method: 'PUT'});
    fetch('/h/both', {method: 'PUT'});
"#;

#[tokio::test]
async fn an_operation_whose_calls_name_no_host_says_that_it_is_assumed() {
    let (server, _) = users_site_of(ASSUMED).await;
    let surface = learn(&server, "assumed").await;
    let flags: Vec<(String, bool)> = operations(&surface)
        .iter()
        .filter(|op| op["method"] != "GET")
        .map(|op| (op["path"].as_str().unwrap().to_string(), op["host_assumed"] == true))
        .collect();
    let expected = [("/api/users", true), ("/h/both", false), ("/h/plain", false)];
    assert_eq!(flags, expected.map(|(path, flag)| (path.to_string(), flag)));
    let tagged: Vec<&str> = surface["rest_operations"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|op| op["provenance"].as_array().unwrap().iter().any(|p| p == "host-assumed"))
        .map(|op| op["path"].as_str().unwrap())
        .collect();
    assert_eq!(tagged, ["/api/users"]);
    let (lines, _) = crawl(&server, "assumed-nd", &["--evo", "--format", "ndjson"]).await;
    let records: Vec<Value> = lines.lines().map(|l| serde_json::from_str(l).unwrap()).filter(|r: &Value| r["kind"] == "api_operation").collect();
    let flagged: Vec<&Value> = records.iter().filter(|r| r.get("host_assumed").is_some()).collect();
    assert_eq!(flagged.len(), 1, "{records:#?}");
    assert_eq!(flagged[0]["path"], "/api/users");
}

#[test]
fn a_form_or_an_answer_names_the_host() {
    let url = url::Url::parse("http://h.test/a").unwrap();
    let assumed = || ObservedCall { method: "GET".into(), host_assumed: true, ..call(url.as_str(), Vec::new(), None) };
    let flag = |model: &ApiModel| model.operations.values().next().unwrap().host_assumed;
    let mut model = ApiModel::default();
    model.add_call(assumed());
    assert!(flag(&model));
    model.add_form(ObservedCall { host_assumed: false, ..assumed() });
    assert!(!flag(&model));
    model.add_call(assumed());
    assert!(!flag(&model));
    let mut model = ApiModel::default();
    model.add_call(assumed());
    model.add_answer(&url, Shape::of(FieldType::Object));
    assert!(!flag(&model));
}

#[cfg(feature = "authvuln")]
#[tokio::test]
async fn a_finding_and_the_note_say_that_the_script_does_not_name_the_host() {
    let sentence = "does not name the host";
    let evidence = role_evidence("assumed-finding", ASSUMED, None).await;
    assert!(evidence.contains(sentence), "{evidence}");
    let report = std::fs::read_to_string(dir("assumed-finding").join("report.json")).unwrap();
    let report: Value = serde_json::from_str(&report).unwrap();
    let note = report["family_coverage"].as_array().unwrap().iter().find(|f| f["family"] == "mass-assignment").unwrap();
    assert!(note["note"].as_str().unwrap().contains(sentence), "{note:#}");
    let evidence = role_evidence("named-finding", USERS, None).await;
    assert!(!evidence.contains(sentence), "{evidence}");
}

// ── answer-only fields (part 2, feature A) ───────────────────────────────────────────────────────

#[test]
fn a_write_lists_the_fields_that_answers_about_its_resource_show() {
    let mut model = ApiModel::default();
    let call = |method: &str, url: &str, body: Option<Value>| ObservedCall {
        method: method.into(),
        url: url.into(),
        query: Vec::new(),
        body: body.map(|b| Body { media: Media::Json, shape: shape_of(&b).unwrap() }),
        body_unread: false,
        host_assumed: false,
    };
    for (method, path) in [("POST", "/api/users"), ("PUT", "/api/profile"), ("PATCH", "/api/basket")] {
        model.add_call(call(method, &format!("http://h.test{path}"), Some(serde_json::json!({"name": "a"}))));
    }
    model.add_call(call("POST", "http://h.test/api/logout", None));
    for (path, answer) in [
        // a list: the fields of its elements
        ("/api/users", serde_json::json!([{"role": "a", "contact": "a@b.test"}])),
        // one record, and an envelope: the fields of its `data`
        ("/api/users/7", serde_json::json!({"status": "ok", "data": {"isSuperuser": false}})),
        // a record with an id of its own: `data` is a field of it
        ("/api/profile", serde_json::json!({"id": 1, "data": {"theme": "x"}})),
        // another resource than the profile
        ("/api/profile/7", serde_json::json!({"other": 1})),
        ("/api/logout", serde_json::json!({"done": true})),
    ] {
        model.add_answer(&url::Url::parse(&format!("http://h.test{path}")).unwrap(), shape_of(&answer).unwrap());
    }
    let mut ops = Vec::new();
    model.project(&mut ops);
    let of = |method: &str, path: &str| -> Vec<(String, String)> {
        let op = ops.iter().find(|op| op.method == method && op.path == path).unwrap();
        op.answer_fields.clone().into_iter().collect()
    };
    let named = |fields: &[(&str, &str)]| fields.iter().map(|(n, t)| (n.to_string(), t.to_string())).collect::<Vec<_>>();
    assert_eq!(of("POST", "/api/users"), named(&[("contact", "email"), ("isSuperuser", "boolean"), ("role", "string")]));
    assert_eq!(of("PUT", "/api/profile"), named(&[("data", "object"), ("id", "integer")]));
    assert_eq!(of("PATCH", "/api/basket"), named(&[]));
    // a write without a body, and a read, list none
    assert_eq!(of("POST", "/api/logout"), named(&[]));
    assert_eq!(of("GET", "/api/users"), named(&[]));
}

#[test]
fn fusion_with_a_description_keeps_the_answer_fields() {
    use evocrawl::protocol::openapi::OpenApiAdapter;
    let with = |server: &str, tag: &str| {
        let mut op = rest(server, "/users", &[tag], false);
        (op.method, op.has_request_body, op.mutating) = ("POST".into(), true, true);
        op
    };
    for host in ["http://h.test", "http://production.test"] {
        let mut learned = with("http://h.test", "js-callsite");
        learned.answer_fields.insert("isSuperuser".into(), "boolean".into());
        let fused = OpenApiAdapter::fuse(vec![with(host, "openapi-spec")], vec![learned]);
        let own = fused.iter().find(|op| op.server == "http://h.test").unwrap();
        assert_eq!(own.answer_fields.keys().collect::<Vec<_>>(), ["isSuperuser"], "{host}");
    }
}
