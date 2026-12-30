//! GraphQL injection reaches the argument (own-6, `injection-json`).
//!
//! Gated on `oast` (which brings `inject`) and `proto`. A local GraphQL server in the test really
//! parses the query it is sent (declared variables, which argument is bound to which variable) and
//! only delivers a value to the resolver when the query binds it. Its field
//! `search(term: String!, limit: Int!)` has an SQL error, a template injection and a time delay in
//! `term`. Before the correction the query was `query { search }` with the value in an undeclared
//! variable: the server answered "argument limit is required" every time and no family found anything.

#![cfg(all(feature = "oast", feature = "proto"))]

mod common;

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};
use url::Url;

use common::FixtureServer;
use evocrawl::detect::blind_time::BlindTimeDetector;
use evocrawl::detect::findings::Finding;
use evocrawl::detect::harness::{Harness, Identity, ScanConfig};
use evocrawl::detect::inject::synth::{plan_graphql_injection, synthesize_protocol_candidates};
use evocrawl::detect::sqli::SqliDetector;
use evocrawl::detect::ssti::SstiDetector;
use evocrawl::detect::Detector;
use evocrawl::oast::clock::Clock;
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::report::AttackSurface;
use evocrawl::scope::Scope;
use evocrawl::surface::{GraphQlArg, GraphQlOperation};

// ── a GraphQL server that parses what it is sent ─────────────────────────────────────────────────

/// What the resolver received: `(field, argument, value)`.
type Arrived = Arc<Mutex<Vec<(String, String, Value)>>>;

struct GraphQl {
    server: FixtureServer,
    arrived: Arrived,
    queries: Arc<Mutex<Vec<Value>>>,
    /// Milliseconds of delay the target would have added so far (a virtual clock: no real sleeping).
    delay_ms: Arc<AtomicU64>,
}

/// The pieces of `query($a: T, …) { field(arg: $a, other: 1) { sel } }`.
struct Parsed {
    vars: Vec<(String, String)>,
    field: String,
    args: Vec<(String, String)>,
}

fn parse_query(q: &str) -> Result<Parsed, String> {
    let q = q.trim();
    let q = q.strip_prefix("query").unwrap_or(q).trim_start();
    let (vars, q) = if let Some(rest) = q.strip_prefix('(') {
        let (decl, rest) = rest.split_once(')').ok_or("unclosed variable list")?;
        let vars = decl
            .split(',')
            .filter(|d| !d.trim().is_empty())
            .map(|d| {
                let (n, t) = d.split_once(':').ok_or("bad variable")?;
                Ok((n.trim().trim_start_matches('$').to_string(), t.trim().to_string()))
            })
            .collect::<Result<Vec<_>, &str>>()?;
        (vars, rest.trim_start())
    } else {
        (Vec::new(), q)
    };
    let q = q.strip_prefix('{').ok_or("no selection set")?.trim_start();
    let end = q.find(|c: char| c == '(' || c == '{' || c == '}' || c.is_whitespace()).unwrap_or(q.len());
    let field = q[..end].to_string();
    let mut rest = q[end..].trim_start();
    let mut args = Vec::new();
    if let Some(r) = rest.strip_prefix('(') {
        let (list, r) = r.split_once(')').ok_or("unclosed argument list")?;
        for a in list.split(',').filter(|a| !a.trim().is_empty()) {
            let (n, v) = a.split_once(':').ok_or("bad argument")?;
            args.push((n.trim().to_string(), v.trim().to_string()));
        }
        rest = r.trim_start();
    }
    if !(rest.starts_with('}') || rest.starts_with('{')) {
        return Err(format!("unexpected text after the field: {rest}"));
    }
    Ok(Parsed { vars, field, args })
}

/// A template engine reduced to `{{a*b}}`.
fn render(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(open) = rest.find("{{") {
        out.push_str(&rest[..open]);
        let after = &rest[open + 2..];
        let Some(close) = after.find("}}") else {
            out.push_str(&rest[open..]);
            return out;
        };
        match after[..close].split_once('*').and_then(|(a, b)| Some((a.trim().parse::<u64>().ok()?, b.trim().parse::<u64>().ok()?))) {
            Some((a, b)) => out.push_str(&(a * b).to_string()),
            None => out.push_str(&rest[open..open + 2 + close + 2]),
        }
        rest = &after[close + 2..];
    }
    out.push_str(rest);
    out
}

/// `SLEEP(n)` in the value, unless a false guard (`'1'='2'`) comes first: `n` seconds.
fn sleep_seconds(value: &str) -> u64 {
    let upper = value.to_ascii_uppercase();
    if upper.contains("'1'='2'") {
        return 0;
    }
    upper
        .find("SLEEP(")
        .and_then(|i| upper[i + 6..].split(')').next()?.trim().parse().ok())
        .unwrap_or(0)
}

impl GraphQl {
    async fn start() -> Self {
        let server = FixtureServer::new().await;
        let arrived: Arrived = Arc::default();
        let queries: Arc<Mutex<Vec<Value>>> = Arc::default();
        let delay_ms = Arc::new(AtomicU64::new(0));
        let (a, qs, d) = (arrived.clone(), queries.clone(), delay_ms.clone());
        server.register_raw(
            "/graphql",
            Arc::new(move |req| {
                let json_ct = vec![("Content-Type".to_string(), "application/json".to_string())];
                let err = |m: &str| (200, json_ct.clone(), json!({"data": null, "errors": [{"message": m}]}).to_string());
                let Ok(body) = serde_json::from_str::<Value>(&req.body) else {
                    return (400, json_ct.clone(), r#"{"errors":[{"message":"the body is not JSON"}]}"#.to_string());
                };
                qs.lock().unwrap().push(body.clone());
                let Some(query) = body.get("query").and_then(Value::as_str) else {
                    return err("no query");
                };
                let parsed = match parse_query(query) {
                    Ok(p) => p,
                    Err(e) => return err(&format!("Syntax Error: {e}")),
                };
                let variables = body.get("variables").cloned().unwrap_or(json!({}));
                // a value is delivered only when the query binds the argument to a literal or to a declared variable
                let mut got: Vec<(String, Value)> = Vec::new();
                for (name, value) in &parsed.args {
                    if let Some(var) = value.strip_prefix('$') {
                        if !parsed.vars.iter().any(|(n, _)| n == var) {
                            return err(&format!("Variable \"${var}\" is not defined."));
                        }
                        if let Some(v) = variables.get(var) {
                            got.push((name.clone(), v.clone()));
                        }
                    } else {
                        got.push((name.clone(), serde_json::from_str(value).unwrap_or(Value::String(value.clone()))));
                    }
                }
                for (n, _) in &parsed.vars {
                    if !parsed.args.iter().any(|(_, v)| v.strip_prefix('$') == Some(n.as_str())) {
                        return err(&format!("Variable \"${n}\" is never used."));
                    }
                }
                if parsed.field != "search" && parsed.field != "ping" {
                    return err(&format!("Cannot query field \"{}\" on type \"Query\".", parsed.field));
                }
                for (n, v) in &got {
                    a.lock().unwrap().push((parsed.field.clone(), n.clone(), v.clone()));
                }
                if parsed.field == "ping" {
                    return (200, json_ct, r#"{"data":{"ping":"pong"}}"#.to_string());
                }
                // search(term: String!, limit: Int!)
                let Some(limit) = got.iter().find(|(n, _)| n == "limit") else {
                    return err("Field \"search\" argument \"limit\" of type \"Int!\" is required, but it was not provided.");
                };
                if !limit.1.is_number() {
                    return err("Int cannot represent non-integer value");
                }
                let Some(term) = got.iter().find(|(n, _)| n == "term").and_then(|(_, v)| v.as_str().map(str::to_string)) else {
                    return err("Field \"search\" argument \"term\" of type \"String!\" is required, but it was not provided.");
                };
                d.fetch_add(sleep_seconds(&term) * 1000, Ordering::SeqCst);
                if term.matches('\'').count() % 2 == 1 {
                    return err("You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near ''' at line 1");
                }
                (200, json_ct, json!({"data": {"search": format!("results for {}", render(&term))}}).to_string())
            }),
        );
        Self { server, arrived, queries, delay_ms }
    }

    fn url(&self) -> String {
        format!("{}/graphql", self.server.base_url())
    }

    fn terms(&self) -> Vec<Value> {
        self.arrived.lock().unwrap().iter().filter(|(f, n, _)| f == "search" && n == "term").map(|(_, _, v)| v.clone()).collect()
    }
}

/// The clock of the target's virtual delay: what `SLEEP(n)` would have waited.
struct VirtualClock(Arc<AtomicU64>);
impl Clock for VirtualClock {
    fn now(&self) -> Duration {
        Duration::from_millis(self.0.load(Ordering::SeqCst))
    }
}

fn arg(name: &str, ty: &str) -> GraphQlArg {
    GraphQlArg { name: name.to_string(), type_name: ty.to_string(), required: ty.ends_with('!') }
}

fn op(name: &str, endpoint: &str, args: Vec<GraphQlArg>, ret: &str) -> GraphQlOperation {
    GraphQlOperation {
        name: name.to_string(),
        op_type: "query".to_string(),
        endpoint: endpoint.to_string(),
        args,
        return_type: ret.to_string(),
        recovery: "introspection".to_string(),
        schema_existence: true,
        operation_reachable: true,
        mutating: false,
    }
}

fn surface_of(base: &str, ops: Vec<GraphQlOperation>) -> AttackSurface {
    let mut s = common::blank_surface(base);
    s.graphql_operations = ops;
    s
}

fn search_surface(g: &GraphQl) -> AttackSurface {
    surface_of(
        &g.server.base_url(),
        vec![
            op("search", &g.url(), vec![arg("term", "String!"), arg("limit", "Int!")], "String"),
            op("ping", &g.url(), vec![], "String"),
        ],
    )
}

fn harness_for(base: &str) -> Harness {
    harness_with(base, true)
}

fn harness_with(base: &str, allow_destructive: bool) -> Harness {
    let seed = Url::parse(base).unwrap();
    let config = Arc::new(ScanConfig {
        scope: Scope::new(&seed, &[], &[], &[]),
        allow_destructive,
        destructive_blocklist: vec![],
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(100_000)),
        budget_max: 100_000,
    });
    Harness { config, identity: Arc::new(Identity::anonymous().unwrap()) }
}

async fn run_all(det: &dyn Detector, surface: &AttackSurface, harness: &Harness) -> Vec<Finding> {
    let mut out = Vec::new();
    for c in det.candidates(surface) {
        out.extend(det.run(&c, harness).await.unwrap());
    }
    out
}

// ── step 1: the families reach the argument ──────────────────────────────────────────────────────

#[tokio::test]
async fn sqli_finds_the_sql_error_in_a_graphql_argument() {
    let g = GraphQl::start().await;
    let findings = run_all(&SqliDetector::new(), &search_surface(&g), &harness_for(&g.server.base_url())).await;
    assert!(findings.iter().any(|f| f.kind == "sqli" && f.param == "variables.p6_search_term"), "{findings:?}");
    assert!(g.terms().iter().any(|t| t.as_str().is_some_and(|t| t.contains('\''))), "the payload reached the resolver: {:?}", g.terms());
}

#[tokio::test]
async fn ssti_finds_the_template_injection_in_a_graphql_argument() {
    let g = GraphQl::start().await;
    let findings = run_all(&SstiDetector::new(), &search_surface(&g), &harness_for(&g.server.base_url())).await;
    assert!(findings.iter().any(|f| f.kind == "ssti" && f.param == "variables.p6_search_term"), "{findings:?}");
}

#[tokio::test]
async fn blind_time_finds_the_delay_in_a_graphql_argument() {
    let g = GraphQl::start().await;
    let det = BlindTimeDetector::sqli().with_clock(Arc::new(VirtualClock(g.delay_ms.clone())));
    let findings = run_all(&det, &search_surface(&g), &harness_for(&g.server.base_url())).await;
    assert!(findings.iter().any(|f| f.kind == "sqli-blind-time" && f.param == "variables.p6_search_term"), "{findings:?}");
}

// ── step 2: the request is a declared variable ───────────────────────────────────────────────────

fn query_of(c: &evocrawl::detect::candidate::Candidate) -> (String, Value) {
    let evocrawl::detect::candidate::Locus::JsonBody { base, path } = &c.locus else { panic!("not a JSON body") };
    assert_eq!(path.len(), 2);
    assert_eq!(path[0], "variables");
    let body: Value = serde_json::from_str(base).unwrap();
    (body["query"].as_str().unwrap().to_string(), body["variables"].clone())
}

#[test]
fn one_candidate_for_each_text_argument_with_the_others_filled() {
    let s = surface_of(
        "http://t.example",
        vec![op(
            "find",
            "http://t.example/graphql",
            vec![arg("name", "String"), arg("ids", "[ID!]!"), arg("n", "Int!"), arg("flag", "Boolean!"), arg("x", "Float"), arg("tags", "[[String]]")],
            "Item",
        )],
    );
    let cands = synthesize_protocol_candidates(&s);
    let params: Vec<String> = cands
        .iter()
        .map(|c| match &c.locus {
            evocrawl::detect::candidate::Locus::JsonBody { path, .. } => path[1].clone(),
            _ => panic!(),
        })
        .collect();
    assert_eq!(params, ["p4_find_name", "p4_find_ids", "p4_find_tags"], "String, ID in a list, nested list; not Int, Boolean or Float");
    // `name` injected: `ids`, `n` and `flag` are required and filled; `x` and `tags` are optional and left out
    let (q, vars) = query_of(&cands[0]);
    assert_eq!(q, "query($p4_find_name: String, $f0: [ID!]!, $f1: Int!, $f2: Boolean!) { find(name: $p4_find_name, ids: $f0, n: $f1, flag: $f2) { __typename } }");
    assert_eq!(vars, json!({"f0": ["1"], "f1": 1, "f2": false}));
    // `ids` injected: the variable keeps its list type; the payload goes in as one text (a list of one by input coercion)
    let (q, vars) = query_of(&cands[1]);
    assert_eq!(q, "query($p4_find_ids: [ID!]!, $f0: Int!, $f1: Boolean!) { find(ids: $p4_find_ids, n: $f0, flag: $f1) { __typename } }");
    assert_eq!(vars, json!({"f0": 1, "f1": false}));
}

#[test]
fn the_selection_follows_the_return_type() {
    let ops: Vec<GraphQlOperation> = ["String", "Int!", "[ID!]", "Boolean", "Float", "User", "[User!]!", ""]
        .iter()
        .enumerate()
        .map(|(i, ret)| op(&format!("q{i}"), "http://t.example/graphql", vec![arg("a", "String")], ret))
        .collect();
    let cands = synthesize_protocol_candidates(&surface_of("http://t.example", ops));
    let ends: Vec<bool> = cands.iter().map(|c| query_of(c).0.ends_with("{ __typename } }")).collect();
    assert_eq!(ends, [false, false, false, false, false, true, true, true], "the five built-in scalars get no selection; an object, a list of objects and an unknown type get __typename");
}

/// `crawl` confirms a guessed argument only when a query without a selection returned its value, so the
/// field takes none: a server refuses the whole query when a scalar has a selection.
#[test]
fn a_field_whose_argument_the_crawl_confirmed_gets_no_selection() {
    let mut confirmed = op("adminUsers", "http://t.example/graphql", vec![arg("filter", "String")], "");
    confirmed.recovery = "guessed+undoc-graphql-field+undoc-graphql-arg".into();
    let cands = synthesize_protocol_candidates(&surface_of("http://t.example", vec![confirmed]));
    assert_eq!(cands.len(), 1);
    assert_eq!(query_of(&cands[0]).0, "query($p10_adminUsers_filter: String) { adminUsers(filter: $p10_adminUsers_filter) }");
}

#[test]
fn operations_without_a_text_argument_give_no_candidate_and_are_counted() {
    let s = surface_of(
        "http://t.example",
        vec![
            op("me", "http://t.example/graphql", vec![], "User"),
            op("count", "http://t.example/graphql", vec![arg("n", "Int")], "Int"),
            op("hi", "http://t.example/graphql", vec![arg("q", "String")], "String"),
        ],
    );
    let plan = plan_graphql_injection(&s);
    assert_eq!(plan.candidates.len(), 1);
    assert_eq!(plan.without_text_argument, ["me", "count"]);
    assert!(plan.not_sent.is_empty());
}

#[test]
fn an_operation_with_an_argument_that_cannot_be_filled_is_not_sent_and_is_named() {
    let s = surface_of(
        "http://t.example",
        vec![
            op("filtered", "http://t.example/graphql", vec![arg("q", "String"), arg("filter", "FilterInput!")], "Item"),
            op("ok", "http://t.example/graphql", vec![arg("q", "String")], "Item"),
        ],
    );
    let plan = plan_graphql_injection(&s);
    assert_eq!(plan.candidates.len(), 1, "only `ok`");
    assert_eq!(plan.not_sent.len(), 1);
    let (name, reason) = &plan.not_sent[0];
    assert_eq!(name, "filtered");
    assert!(reason.contains("filter") && reason.contains("FilterInput!"), "{reason}");
}

#[test]
fn an_unknown_type_is_free_text_for_the_injected_argument() {
    let s = surface_of("http://t.example", vec![op("at", "http://t.example/graphql", vec![arg("when", "DateTime")], "Item")]);
    let cands = synthesize_protocol_candidates(&s);
    assert_eq!(cands.len(), 1, "an unknown scalar is sent a text");
    assert!(query_of(&cands[0]).0.starts_with("query($p2_at_when: DateTime)"));
}

#[test]
fn mutations_and_subscriptions_are_never_synthesized() {
    let mut m = op("save", "http://t.example/graphql", vec![arg("q", "String")], "Item");
    m.op_type = "mutation".to_string();
    m.mutating = true;
    let mut sub = op("watch", "http://t.example/graphql", vec![arg("q", "String")], "Item");
    sub.op_type = "subscription".to_string();
    sub.mutating = true;
    let mut sneaky = op("sneaky", "http://t.example/graphql", vec![arg("q", "String")], "Item");
    sneaky.mutating = true; // a query flagged mutating
    let plan = plan_graphql_injection(&surface_of("http://t.example", vec![m, sub, sneaky]));
    assert!(plan.candidates.is_empty() && plan.not_sent.is_empty() && plan.without_text_argument.is_empty());
}

/// Names, types and argument names come from the target. Only a valid GraphQL name or type goes into
/// the query, and the envelope is JSON whatever the text holds.
#[test]
fn text_of_the_target_never_reaches_the_query_unless_it_is_a_name() {
    let hostile = [
        ("x){ __schema { types { name } } } #", "String", "String"),
        ("a\"b", "String", "String"),
        ("fine", "q\"}", "String"),
        ("fine", "String", "String) { evil"),
        ("fine", "String", "[String"),
        ("fine", "String", "__Type"),
        ("fine", "String", ""),
        ("1x", "String", "String"),
        ("__fine", "String", "String"),
    ];
    for (name, arg_name, ty) in hostile {
        let s = surface_of("http://t.example", vec![op(name, "http://t.example/graphql", vec![arg(arg_name, ty)], "Item")]);
        let plan = plan_graphql_injection(&s);
        assert!(plan.candidates.is_empty(), "{name:?} {arg_name:?} {ty:?} gave {:?}", plan.candidates);
        assert_eq!(plan.not_sent.len(), 1, "{name:?} {arg_name:?} {ty:?} is named");
    }
    // a quote in the name of the endpoint or in a value of the envelope stays valid JSON
    let s = surface_of("http://t.example", vec![op("fine", "http://t.example/graphql", vec![arg("q", "String")], "Item")]);
    let cands = synthesize_protocol_candidates(&s);
    let evocrawl::detect::candidate::Locus::JsonBody { base, .. } = &cands[0].locus else { panic!() };
    assert!(serde_json::from_str::<Value>(base).is_ok());
}

/// Cost: one candidate for each free-text argument, so 100 queries of 3 text arguments are 300.
#[test]
fn a_hundred_queries_of_three_text_arguments_are_three_hundred_candidates() {
    let ops: Vec<GraphQlOperation> = (0..100)
        .map(|i| op(&format!("q{i}"), "http://t.example/graphql", vec![arg("a", "String"), arg("b", "ID"), arg("c", "String!")], "Item"))
        .collect();
    assert_eq!(synthesize_protocol_candidates(&surface_of("http://t.example", ops)).len(), 300);
}

/// Two operations at one endpoint get two different parameter names (the detectors report a locus once).
#[test]
fn the_parameter_names_are_different_for_every_operation_and_argument() {
    let ops = vec![
        op("a_b", "http://t.example/graphql", vec![arg("c", "String")], "Item"),
        op("a", "http://t.example/graphql", vec![arg("b_c", "String")], "Item"),
    ];
    let cands = synthesize_protocol_candidates(&surface_of("http://t.example", ops));
    let names: std::collections::HashSet<String> = cands.iter().map(|c| match &c.locus { evocrawl::detect::candidate::Locus::JsonBody { path, .. } => path.join("."), _ => panic!() }).collect();
    assert_eq!(names.len(), 2, "{names:?}");
}

/// What the baseline sent for an operation without an argument carried nothing to inject: the server
/// answers the same to `query { ping }` with or without the stray variable.
#[tokio::test]
async fn an_operation_without_arguments_had_nothing_to_inject_at_the_baseline_either() {
    let g = GraphQl::start().await;
    let h = harness_for(&g.server.base_url());
    let evil = "' OR SLEEP(5)-- -";
    let with = h.inject_json_read(&h.identity, &g.url(), r#"{"query":"query { ping }","variables":{}}"#, &["variables".into(), "injin".into()], evil).await.unwrap();
    let without = h.inject_json_read(&h.identity, &g.url(), r#"{"query":"query { ping }","variables":{}}"#, &["variables".into(), "other".into()], "x").await.unwrap();
    assert_eq!(with.body, without.body);
    assert!(g.arrived.lock().unwrap().is_empty(), "no argument arrived");
    assert!(g.queries.lock().unwrap().len() == 2);
}

// ── the `graphql` row of the plane table ─────────────────────────────────────────────────────────

fn graphql_row(surface: &AttackSurface) -> evocrawl::detect::inject::coverage::FamilyCoverage {
    evocrawl::detect::inject::synth::protocol_plane_coverage_for(surface)
        .into_iter()
        .find(|r| r.family == "graphql")
        .unwrap()
}

#[test]
fn the_graphql_row_counts_what_was_sent_and_what_was_not() {
    use evocrawl::capability::CapabilityStatus;
    // no GraphQL operation: nothing was sent, and the row says so instead of "no probe fired yet"
    let empty = graphql_row(&common::blank_surface("http://t.example"));
    assert_eq!(empty.status, CapabilityStatus::NotObserved);
    assert!(empty.note.contains("no GraphQL query operation"), "{}", empty.note);

    let ep = "http://t.example/graphql";
    let ok = surface_of("http://t.example", vec![op("a", ep, vec![arg("x", "String"), arg("y", "ID")], "T"), op("me", ep, vec![], "T")]);
    let row = graphql_row(&ok);
    assert_eq!(row.status, CapabilityStatus::NotObserved, "{row:?}");
    assert!(row.note.contains("2 GraphQL query operation(s): 2 free-text argument(s) in 1 operation(s)"), "{}", row.note);
    assert!(row.note.contains("1 operation(s) have no free-text argument"), "{}", row.note);
    assert!(!row.note.contains("no probe fired"), "{}", row.note);

    let partly = surface_of("http://t.example", vec![op("a", ep, vec![arg("x", "String")], "T"), op("f", ep, vec![arg("q", "String"), arg("e", "Color!")], "T")]);
    let row = graphql_row(&partly);
    assert_eq!(row.status, CapabilityStatus::Degraded, "{row:?}");
    assert!(row.note.contains("1 operation(s) NOT sent: f (required argument `e` of type `Color!` cannot be filled"), "{}", row.note);
}

/// A field that `crawl` guessed has arguments that are not known; the row says so.
#[test]
fn the_graphql_row_does_not_claim_that_a_guessed_field_has_no_argument() {
    let ep = "http://t.example/graphql";
    let mut guessed = op("secrets", ep, vec![], "");
    guessed.recovery = "guessed+undoc-graphql-field".to_string();
    let row = graphql_row(&surface_of("http://t.example", vec![guessed, op("me", ep, vec![], "T")]));
    assert!(row.note.contains("1 operation(s) have no free-text argument"), "{}", row.note);
    assert!(row.note.contains("1 guessed operation(s) have arguments that are not known"), "{}", row.note);
}

// ── graphql-read-door: a query is a read, so it needs no --allow-destructive ─────────────────────

#[tokio::test]
async fn sqli_finds_the_graphql_defect_without_allow_destructive() {
    let g = GraphQl::start().await;
    let findings = run_all(&SqliDetector::new(), &search_surface(&g), &harness_with(&g.server.base_url(), false)).await;
    assert!(findings.iter().any(|f| f.kind == "sqli" && f.param == "variables.p6_search_term"), "{findings:?}");
}

#[tokio::test]
async fn ssti_finds_the_graphql_defect_without_allow_destructive() {
    let g = GraphQl::start().await;
    let findings = run_all(&SstiDetector::new(), &search_surface(&g), &harness_with(&g.server.base_url(), false)).await;
    assert!(findings.iter().any(|f| f.kind == "ssti"), "{findings:?}");
}

#[tokio::test]
async fn blind_time_finds_the_graphql_defect_without_allow_destructive() {
    let g = GraphQl::start().await;
    let det = BlindTimeDetector::sqli().with_clock(Arc::new(VirtualClock(g.delay_ms.clone())));
    let findings = run_all(&det, &search_surface(&g), &harness_with(&g.server.base_url(), false)).await;
    assert!(findings.iter().any(|f| f.kind == "sqli-blind-time"), "{findings:?}");
}

fn json_candidate(url: &str, method: &str, base: &str) -> evocrawl::detect::candidate::Candidate {
    evocrawl::detect::candidate::Candidate {
        method: method.to_string(),
        url: url.to_string(),
        locus: evocrawl::detect::candidate::Locus::JsonBody { base: base.to_string(), path: vec!["variables".into(), "p".into()] },
        endpoint_template: url.to_string(),
    }
}

/// Only a body that is one GraphQL query document is a read. A mutation, a subscription, a document
/// with a second operation, a plain JSON write (mass assignment) and a body with other keys stay
/// refused without --allow-destructive, and nothing reaches the server.
#[tokio::test]
async fn everything_that_is_not_one_query_stays_refused_without_allow_destructive() {
    use evocrawl::detect::harness::HarnessError;
    let g = GraphQl::start().await;
    let h = harness_with(&g.server.base_url(), false);
    let url = g.url();
    let bodies = [
        r#"{"query":"mutation($p: String) { save(q: $p) }","variables":{}}"#,
        r#"{"query":"subscription($p: String) { watch(q: $p) }","variables":{}}"#,
        r#"{"query":"query($p: String) { search(term: $p) } mutation { save }","variables":{}}"#,
        r#"{"query":"query($p: String) { search(term: $p) }","variables":{},"extra":1}"#,
        r#"{"query":"query($p: String) { search(term: $p) } # mutation","variables":{}}"#,
        r#"{"query":"query { search(term: \"x\") }","variables":{}}"#,
        r#"{"role":"admin"}"#,
        "{}",
        "not json",
    ];
    for body in bodies {
        let err = h.inject(&json_candidate(&url, "POST", body), "x").await.expect_err(body);
        assert!(matches!(err, HarnessError::MethodDenied { .. }), "{body}: {err:?}");
    }
    // a write method is a write whatever the body
    let q = r#"{"query":"query($p: String) { search(term: $p) }","variables":{}}"#;
    for method in ["PUT", "PATCH", "DELETE"] {
        let err = h.inject(&json_candidate(&url, method, q), "x").await.expect_err(method);
        assert!(matches!(err, HarnessError::MethodDenied { .. }), "{method}: {err:?}");
    }
    assert!(g.queries.lock().unwrap().is_empty(), "nothing was sent");
    // the same query with POST goes out
    h.inject(&json_candidate(&url, "POST", q), "x").await.unwrap();
    assert_eq!(g.queries.lock().unwrap().len(), 1);
}

#[test]
fn the_json_body_and_rest_planes_do_not_say_no_probe_fired() {
    for row in evocrawl::detect::inject::synth::protocol_plane_coverage() {
        assert!(!row.note.contains("no probe fired"), "{}: {}", row.family, row.note);
    }
}

/// The report's plane table carries the surface-aware `graphql` row.
#[tokio::test]
async fn the_scan_report_holds_the_graphql_row_of_the_surface() {
    let g = GraphQl::start().await;
    let h = harness_with(&g.server.base_url(), false);
    let report = evocrawl::detect::run_scan(search_surface(&g), evocrawl::detect::DetectorRegistry::new(), h.config.clone(), h.identity.clone()).await.unwrap();
    let row = report.family_coverage.iter().find(|r| r.family == "graphql").expect("graphql row");
    assert!(row.note.contains("2 GraphQL query operation(s): 1 free-text argument(s) in 1 operation(s)"), "{}", row.note);
}
