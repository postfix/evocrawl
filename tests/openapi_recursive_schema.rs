//! OpenAPI request-body schemas that refer to themselves, directly, through another schema, through
//! an array, or as an alias loop; and acyclic graphs that unfold into exponentially many nodes.
//!
//! Each case runs in a CHILD process: the defect is a stack overflow, which aborts the whole test
//! binary, so only a separate process can report it as one failed test. The child is this same test
//! binary re-executed with the environment variable below set; a child never spawns another process
//! (it runs the case body), so the re-execution cannot recurse.
//!   cargo test --features proto-openapi --test openapi_recursive_schema
#![cfg(feature = "proto-openapi")]

mod common;

use evocrawl::protocol::openapi::{OpenApiAdapter, MAX_BODY_SCHEMA_NODES};
use evocrawl::surface::BodyFieldSchema;
use serde_json::{json, Value};

const CHILD_ENV: &str = "EVOCRAWL_OPENAPI_RECURSION_CHILD";

/// Longest a child may run. A case that does not finish is a failure, not a hung test run.
const CHILD_LIMIT: std::time::Duration = std::time::Duration::from_secs(150);

/// Run `body` in a child process (see the module comment). In the child, run it here.
fn guarded(name: &str, body: impl FnOnce()) {
    use std::io::Read;
    if std::env::var_os(CHILD_ENV).is_some() {
        return body();
    }
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", name, "--test-threads=1", "--nocapture"])
        .env(CHILD_ENV, "1")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut readers = Vec::new();
    for mut pipe in [child.stdout.take().map(|p| Box::new(p) as Box<dyn Read + Send>), child.stderr.take().map(|p| Box::new(p) as Box<dyn Read + Send>)]
        .into_iter()
        .flatten()
    {
        readers.push(std::thread::spawn(move || {
            let mut text = String::new();
            let mut bytes = Vec::new();
            let _ = pipe.read_to_end(&mut bytes);
            text.push_str(&String::from_utf8_lossy(&bytes));
            text
        }));
    }
    let started = std::time::Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break Some(status);
        }
        if started.elapsed() > CHILD_LIMIT {
            child.kill().unwrap();
            child.wait().unwrap();
            break None;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    let tail = |text: String| text.lines().rev().take(8).collect::<Vec<_>>().into_iter().rev().collect::<Vec<_>>().join("\n");
    let output: Vec<String> = readers.into_iter().map(|r| tail(r.join().unwrap())).collect();
    assert!(
        status.is_some_and(|s| s.success()),
        "child `{name}` failed or ran longer than {CHILD_LIMIT:?}: {status:?}\n--- output\n{}",
        output.join("\n--- next\n")
    );
}

/// CPU time the calling thread has used (Linux: first field of `/proc/thread-self/schedstat`, in
/// nanoseconds). The growth tests compare CPU time, not wall-clock time: another process using the
/// machine slows the wall clock of both runs by a factor that changes between them, but not the CPU
/// time that this thread needs. Where the file is not readable the wall clock is used.
fn cpu_now() -> std::time::Duration {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    // A fresh thread has used no CPU time yet, so a zero is a reading there. It is no reading when a
    // thread that has just done work still shows zero (a file that holds only zeros): that is decided
    // once, and then the wall clock is used for every reading, so the two never mix in one difference.
    static USABLE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    let read = || std::fs::read_to_string("/proc/thread-self/schedstat").ok().and_then(|text| schedstat_cpu(&text));
    let usable = *USABLE.get_or_init(|| {
        let mut x = 0u64;
        for i in 0..5_000_000u64 {
            x = std::hint::black_box(x.wrapping_add(i).rotate_left(3));
        }
        std::hint::black_box(x);
        read().is_some_and(|cpu| !cpu.is_zero())
    });
    usable.then(read).flatten().unwrap_or_else(|| START.get_or_init(std::time::Instant::now).elapsed())
}

/// The CPU time in the text of a `schedstat` file, or `None` when it holds no reading.
fn schedstat_cpu(text: &str) -> Option<std::time::Duration> {
    text.split_whitespace().next()?.parse::<u64>().ok().map(std::time::Duration::from_nanos)
}

/// Run `f` on a thread with a 2 MiB stack, the size of a worker's.
fn on_worker_stack<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    std::thread::Builder::new().stack_size(2 << 20).spawn(f).unwrap().join().unwrap()
}

/// A spec with one POST whose JSON body is `#/components/schemas/<body>`.
fn spec(schemas: Value, body: &str) -> String {
    json!({
        "openapi": "3.1.0",
        "info": { "title": "t", "version": "1" },
        "servers": [{ "url": "https://api.example.com" }],
        "paths": { "/x": { "post": {
            "requestBody": { "content": { "application/json": {
                "schema": { "$ref": format!("#/components/schemas/{body}") } } } },
            "responses": { "200": { "description": "ok" } }
        } } },
        "components": { "schemas": schemas }
    })
    .to_string()
}

/// Declare a test whose body runs in a child process.
macro_rules! guarded_test {
    ($name:ident, $body:block) => {
        #[test]
        fn $name() {
            guarded(stringify!($name), || $body)
        }
    };
}

fn body_schema(spec: &str) -> Option<BodyFieldSchema> {
    let mut ops = OpenApiAdapter::import_spec(spec).expect("spec parses");
    assert_eq!(ops.len(), 1);
    ops.remove(0).request_body_schema
}

fn count(schema: &BodyFieldSchema) -> usize {
    1 + schema.properties.values().map(count).sum::<usize>() + schema.items.as_deref().map_or(0, count)
}

fn node() -> Value {
    json!({ "type": "object", "properties": {
        "name": { "type": "string" },
        "next": { "$ref": "#/components/schemas/Node" } } })
}

guarded_test!(a_schema_that_refers_to_itself_keeps_the_field_and_drops_its_children, {
    let root = body_schema(&spec(json!({ "Node": node() }), "Node")).expect("body schema");
    assert_eq!(root.properties["name"].field_type, "string");
    let next = &root.properties["next"];
    assert_eq!(next.field_type, "object", "the field keeps its type");
    assert!(next.properties.is_empty(), "a reference already on the path is not expanded again");
});

guarded_test!(a_two_schema_cycle_is_expanded_once_around, {
    let schemas = json!({
        "A": { "type": "object", "properties": {
            "id": { "type": "integer", "minimum": 1 }, "b": { "$ref": "#/components/schemas/B" } } },
        "B": { "type": "object", "properties": {
            "tag": { "type": "string" }, "a": { "$ref": "#/components/schemas/A" } } }
    });
    let root = body_schema(&spec(schemas, "A")).expect("body schema");
    let b = &root.properties["b"];
    assert_eq!(b.properties["tag"].field_type, "string", "B is expanded");
    let a = &b.properties["a"];
    assert_eq!(a.field_type, "object");
    assert!(a.properties.is_empty(), "A is already on the path");
});

guarded_test!(a_cycle_through_an_array_keeps_the_element_and_drops_its_children, {
    let schemas = json!({ "Node": { "type": "object", "properties": {
        "kids": { "type": "array", "items": { "$ref": "#/components/schemas/Node" } } } } });
    let root = body_schema(&spec(schemas, "Node")).expect("body schema");
    let kids = &root.properties["kids"];
    assert_eq!(kids.field_type, "array");
    let element = kids.items.as_ref().expect("the element stays");
    assert_eq!(element.field_type, "object");
    assert!(element.properties.is_empty() && element.items.is_none());
});

guarded_test!(a_schema_used_twice_without_a_cycle_is_expanded_both_times, {
    let schemas = json!({
        "Req": { "type": "object", "properties": {
            "home": { "$ref": "#/components/schemas/Addr" },
            "work": { "$ref": "#/components/schemas/Addr" } } },
        "Addr": { "type": "object", "properties": { "street": { "type": "string" } } }
    });
    let root = body_schema(&spec(schemas, "Req")).expect("body schema");
    for field in ["home", "work"] {
        assert_eq!(root.properties[field].properties["street"].field_type, "string", "{field}");
    }
});

guarded_test!(forty_levels_that_each_refer_twice_to_the_next_stay_bounded, {
    let mut schemas = serde_json::Map::new();
    for level in 0..40 {
        let next = json!({ "$ref": format!("#/components/schemas/L{}", level + 1) });
        schemas.insert(
            format!("L{level}"),
            json!({ "type": "object", "properties": { "a": next.clone(), "b": next } }),
        );
    }
    schemas.insert("L40".into(), json!({ "type": "object", "properties": { "x": { "type": "string" } } }));
    let root = body_schema(&spec(Value::Object(schemas), "L0")).expect("body schema");
    assert_eq!(count(&root), MAX_BODY_SCHEMA_NODES, "the tree is cut at the bound, no sooner");
});

guarded_test!(an_ordinary_nested_schema_is_unchanged, {
    let schemas = json!({
        "Order": { "type": "object", "required": ["id"], "properties": {
            "id": { "type": "integer", "minimum": 1 },
            "lines": { "type": "array", "items": { "$ref": "#/components/schemas/Line" } },
            "note": { "type": "string", "enum": ["a", "b"] } } },
        "Line": { "type": "object", "required": ["sku"], "properties": {
            "sku": { "type": "string", "pattern": "^[a-z]+$" }, "qty": { "type": "integer" } } }
    });
    let root = body_schema(&spec(schemas, "Order")).expect("body schema");
    assert_eq!(count(&root), 7);
    assert!(root.properties["id"].required && !root.properties["note"].required);
    assert_eq!(root.properties["id"].min.as_deref(), Some("1"));
    assert_eq!(root.properties["note"].enum_values, ["a", "b"]);
    let line = root.properties["lines"].items.as_ref().expect("element");
    assert!(line.properties["sku"].required);
    assert_eq!(line.properties["sku"].pattern.as_deref(), Some("^[a-z]+$"));
    assert_eq!(line.properties["qty"].field_type, "integer");
});

guarded_test!(a_reference_that_points_to_itself_has_no_recoverable_body, {
    let schemas = json!({ "Loop": { "$ref": "#/components/schemas/Loop" } });
    assert!(body_schema(&spec(schemas, "Loop")).is_none());
});

guarded_test!(references_that_loop_through_each_other_have_no_recoverable_body, {
    let schemas = json!({
        "A": { "$ref": "#/components/schemas/B" }, "B": { "$ref": "#/components/schemas/A" } });
    assert!(body_schema(&spec(schemas, "A")).is_none());
});

guarded_test!(a_property_that_loops_through_pure_references_is_left_out, {
    let schemas = json!({
        "A": { "$ref": "#/components/schemas/B" }, "B": { "$ref": "#/components/schemas/A" },
        "Holder": { "type": "object", "properties": {
            "ok": { "type": "string" }, "bad": { "$ref": "#/components/schemas/A" } } } });
    let root = body_schema(&spec(schemas, "Holder")).expect("body schema");
    assert_eq!(root.properties["ok"].field_type, "string");
    assert!(!root.properties.contains_key("bad"));
});

guarded_test!(invariant_import_survives_pure_reference_loops, {
    let schemas = json!({
        "A": { "$ref": "#/components/schemas/B" }, "B": { "$ref": "#/components/schemas/A" },
        "Holder": { "type": "object", "properties": {
            "ok": { "type": "integer", "minimum": 0 }, "bad": { "$ref": "#/components/schemas/A" } } } });
    let invariants = OpenApiAdapter::import_invariants(&spec(schemas, "Holder")).expect("parses");
    assert!(invariants.iter().any(|i| i.field == "body.ok"), "the ordinary property is still read");
});

guarded_test!(cycles_through_all_of_one_of_any_of_and_additional_properties_do_not_crash, {
    let schemas = json!({ "Node": { "type": "object",
        "allOf": [{ "$ref": "#/components/schemas/Node" }],
        "oneOf": [{ "$ref": "#/components/schemas/Node" }],
        "anyOf": [{ "$ref": "#/components/schemas/Node" }],
        "additionalProperties": { "$ref": "#/components/schemas/Node" },
        "properties": { "id": { "type": "integer" } } } });
    let s = spec(schemas, "Node");
    let root = body_schema(&s).expect("body schema");
    assert_eq!(root.properties["id"].field_type, "integer");
    assert!(OpenApiAdapter::import_invariants(&s).is_ok());
});

/// A spec whose operation refers to a parameter, or to a request body, that loops through pure
/// references (`which` is `"parameters"` or `"requestBodies"`).
fn loop_spec(which: &str) -> String {
    let operation = if which == "parameters" {
        json!({ "parameters": [{ "$ref": "#/components/parameters/P" }] })
    } else {
        json!({ "requestBody": { "$ref": "#/components/requestBodies/P" } })
    };
    let mut operation = operation;
    operation["responses"] = json!({ "200": { "description": "ok" } });
    json!({
        "openapi": "3.1.0",
        "info": { "title": "t", "version": "1" },
        "paths": { "/x": { "post": operation } },
        "components": { which: {
            "P": { "$ref": format!("#/components/{which}/Q") },
            "Q": { "$ref": format!("#/components/{which}/P") } } }
    })
    .to_string()
}

// A loop in a parameter or request body has no recoverable content; it must not crash the import.
guarded_test!(a_parameter_reference_loop_does_not_crash_the_import, {
    let ops = OpenApiAdapter::import_spec(&loop_spec("parameters")).expect("parses");
    assert_eq!(ops.len(), 1);
});

guarded_test!(a_request_body_reference_loop_does_not_crash_the_import, {
    let ops = OpenApiAdapter::import_spec(&loop_spec("requestBodies")).expect("parses");
    assert_eq!(ops.len(), 1);
});

guarded_test!(invariant_import_survives_a_parameter_reference_loop, {
    let _ = OpenApiAdapter::import_invariants(&loop_spec("parameters"));
});

guarded_test!(invariant_import_survives_a_request_body_reference_loop, {
    let _ = OpenApiAdapter::import_invariants(&loop_spec("requestBodies"));
});

/// A body schema nested `depth` levels deep, as JSON text. Built as text: a `serde_json::Value` that
/// deep would overflow the stack in the test itself, when it is serialized or dropped.
fn nested_json(depth: usize) -> String {
    format!(
        r#"{{"openapi":"3.1.0","info":{{"title":"t","version":"1"}},"paths":{{"/x":{{"post":{{"responses":{{"200":{{"description":"ok"}}}},"requestBody":{{"content":{{"application/json":{{"schema":{}{}{}}}}}}}}}}}}}}}"#,
        r#"{"type":"object","properties":{"c":"#.repeat(depth),
        r#"{"type":"string"}"#,
        "}}".repeat(depth),
    )
}

/// The same, as block YAML (one indentation step per level).
fn nested_yaml(depth: usize) -> String {
    let mut text = String::from(
        "openapi: \"3.1.0\"\ninfo: {title: t, version: \"1\"}\npaths:\n /x:\n  post:\n   responses: {\"200\": {description: ok}}\n   requestBody:\n    content:\n     application/json:\n      schema:\n",
    );
    for level in 0..depth {
        let pad = " ".repeat(7 + level * 3);
        text.push_str(&format!("{pad}type: object\n{pad}properties:\n{pad} c:\n"));
    }
    text.push_str(&format!("{}type: string\n", " ".repeat(7 + depth * 3)));
    text
}

guarded_test!(thirty_inline_levels_are_recovered_and_forty_are_cut_at_the_depth_bound, {
    let whole = body_schema(&nested_json(30)).expect("body schema");
    assert_eq!(count(&whole), 31);
    let cut = body_schema(&nested_json(40)).expect("body schema");
    assert_eq!(count(&cut), evocrawl::protocol::openapi::MAX_BODY_SCHEMA_DEPTH + 1);
});

// For the deep documents the parser may refuse the text or the walk may stop; neither may crash.
guarded_test!(json_nested_200_levels_ends_without_a_crash, {
    let _ = OpenApiAdapter::import_spec(&nested_json(200));
});

guarded_test!(json_nested_5000_levels_ends_without_a_crash, {
    let _ = OpenApiAdapter::import_spec(&nested_json(5000));
});

guarded_test!(yaml_nested_200_levels_ends_without_a_crash, {
    let _ = OpenApiAdapter::import_spec(&nested_yaml(200));
    let _ = OpenApiAdapter::import_invariants(&nested_yaml(200));
});

guarded_test!(yaml_nested_5000_levels_ends_without_a_crash, {
    let _ = OpenApiAdapter::import_spec(&nested_yaml(5000));
    let _ = OpenApiAdapter::import_invariants(&nested_yaml(5000));
});

// ── bounds on depth, chain length, and fields kept ────────────────────────────────────────────

fn reference(kind: &str, n: usize) -> Value {
    json!({ "$ref": format!("#/components/{kind}/N{n}") })
}

/// A spec with one POST: `root` is its body schema, `components` the components, `params` the
/// operation's parameters.
fn spec_with(root: Value, components: Value, params: Value) -> String {
    json!({
        "openapi": "3.1.0", "info": { "title": "t", "version": "1" }, "components": components,
        "paths": { "/a": { "post": {
            "parameters": params,
            "requestBody": { "content": { "application/json": { "schema": root } } },
            "responses": { "200": { "description": "ok" } } } } }
    })
    .to_string()
}

/// Import on a worker-sized stack; returns the operations and the CPU time it took (see [`cpu_now`]).
fn import(spec: String) -> (Vec<evocrawl::surface::RestOperation>, std::time::Duration) {
    on_worker_stack(move || {
        let started = cpu_now();
        let ops = OpenApiAdapter::import_spec(&spec).expect("spec parses");
        // the report is serialized and dropped on the same kind of stack
        if let Some(schema) = ops[0].request_body_schema.as_ref() {
            serde_json::to_string(schema).unwrap();
        }
        (ops, cpu_now() - started)
    })
}

fn depth(schema: &BodyFieldSchema) -> usize {
    schema.properties.values().map(depth).chain(schema.items.as_deref().map(depth)).max().map_or(0, |d| d + 1)
}

fn chain_of_objects(len: usize) -> String {
    let mut schemas = serde_json::Map::new();
    for i in 0..len {
        schemas.insert(format!("N{i}"), json!({ "type": "object", "properties": { "c": reference("schemas", i + 1) } }));
    }
    schemas.insert(format!("N{len}"), json!({ "type": "string" }));
    spec_with(reference("schemas", 0), json!({ "schemas": schemas }), json!([]))
}

guarded_test!(a_thousand_nested_components_stay_within_the_depth_bound, {
    let (ops, _) = import(chain_of_objects(1000));
    let root = ops[0].request_body_schema.as_ref().expect("body schema");
    assert_eq!(depth(root), evocrawl::protocol::openapi::MAX_BODY_SCHEMA_DEPTH);
});

guarded_test!(three_hundred_nested_components_keep_their_top_levels, {
    let (ops, _) = import(chain_of_objects(300));
    let root = ops[0].request_body_schema.as_ref().expect("body schema");
    assert!(root.properties["c"].properties["c"].properties.contains_key("c"));
});

/// `len` components of one kind that each refer to the next; the last is a real value.
fn chain_of(kind: &str, len: usize, last: Value, root: Value, params: Value) -> String {
    let mut map = serde_json::Map::new();
    for i in 0..len {
        map.insert(format!("N{i}"), reference(kind, i + 1));
    }
    map.insert(format!("N{len}"), last);
    spec_with(root, json!({ kind: map }), params)
}

fn parameter_chain(len: usize) -> String {
    chain_of(
        "parameters",
        len,
        json!({ "name": "q", "in": "query", "schema": { "type": "string" } }),
        json!({ "type": "string" }),
        json!([reference("parameters", 0)]),
    )
}

fn assert_parameter_q(ops: &[evocrawl::surface::RestOperation]) {
    assert_eq!(ops[0].params.len(), 1);
    assert_eq!((ops[0].params[0].name.as_str(), ops[0].params[0].location.as_str()), ("q", "query"));
}

guarded_test!(a_short_valid_parameter_chain_keeps_its_parameter, {
    assert_parameter_q(&import(parameter_chain(3)).0);
});

guarded_test!(a_chain_of_5000_parameters_keeps_its_parameter, {
    assert_parameter_q(&import(parameter_chain(5000)).0);
});

guarded_test!(a_chain_of_50000_parameters_is_linear_work, {
    assert_linear_growth("a chain of parameters", 6_250, 50_000, |n| {
        let (ops, took) = import(parameter_chain(n));
        assert_parameter_q(&ops);
        took
    });
});

guarded_test!(a_chain_of_5000_request_bodies_keeps_the_body, {
    let spec = json!({
        "openapi": "3.1.0", "info": { "title": "t", "version": "1" },
        "components": { "requestBodies": (0..5000).map(|i| (format!("N{i}"), reference("requestBodies", i + 1)))
            .chain([("N5000".to_string(), json!({ "content": { "application/json": { "schema": { "type": "string" } } } }))])
            .collect::<serde_json::Map<_, _>>() },
        "paths": { "/a": { "post": { "requestBody": reference("requestBodies", 0), "responses": { "200": { "description": "ok" } } } } }
    })
    .to_string();
    let (ops, _) = import(spec);
    assert!(ops[0].has_request_body);
    assert_eq!(ops[0].request_body_media_types, ["application/json"]);
    assert_eq!(ops[0].request_body_schema.as_ref().map(|s| s.field_type.as_str()), Some("string"));
});

guarded_test!(a_chain_of_50000_schema_references_is_linear_work, {
    assert_linear_growth("a chain of schemas", 6_250, 50_000, |n| {
        let spec = chain_of("schemas", n, json!({ "type": "string" }), reference("schemas", 0), json!([]));
        let (ops, took) = import(spec);
        assert_eq!(ops[0].request_body_schema.as_ref().map(|s| s.field_type.as_str()), Some("string"));
        took
    });
});

guarded_test!(a_first_field_with_two_thousand_fields_does_not_crowd_out_the_others, {
    let big: serde_json::Map<String, Value> = (0..2000).map(|i| (format!("f{i}"), json!({ "type": "string" }))).collect();
    let mut top = serde_json::Map::new();
    top.insert("aaa".into(), reference("schemas", 0));
    (0..20).for_each(|i| {
        top.insert(format!("z{i}"), json!({ "type": "string" }));
    });
    let spec = spec_with(
        json!({ "type": "object", "properties": top }),
        json!({ "schemas": { "N0": { "type": "object", "properties": big } } }),
        json!([]),
    );
    let (ops, _) = import(spec);
    let root = ops[0].request_body_schema.as_ref().unwrap();
    assert_eq!(root.properties.len(), 21);
    assert_eq!(root.properties["aaa"].properties.len(), 2000);
});

/// A schema `N{n}` with `fields` string properties.
fn wide(fields: usize) -> Value {
    json!({ "type": "object", "properties": (0..fields).map(|i| (format!("f{i}"), json!({ "type": "string" }))).collect::<serde_json::Map<_, _>>() })
}

guarded_test!(a_body_over_the_bound_keeps_every_top_level_field, {
    // three top-level fields that each expand to 6,000: 18,003 nodes in all
    let top: serde_json::Map<String, Value> = (0..3).map(|i| (format!("t{i}"), reference("schemas", 0))).collect();
    let spec = spec_with(
        json!({ "type": "object", "properties": top }),
        json!({ "schemas": { "N0": wide(6000) } }),
        json!([]),
    );
    let (ops, _) = import(spec);
    let root = ops[0].request_body_schema.as_ref().unwrap();
    assert_eq!(root.properties.len(), 3, "every top-level field stays");
    assert_eq!(count(root), MAX_BODY_SCHEMA_NODES);
    assert_eq!(root.properties["t0"].properties.len(), 6000, "the level is filled in order");
});

guarded_test!(five_thousand_top_level_fields_all_stay_when_their_children_do_not_fit, {
    let nested = json!({ "type": "object", "properties": (0..5).map(|i| (format!("c{i}"), json!({ "type": "string" }))).collect::<serde_json::Map<_, _>>() });
    let top: serde_json::Map<String, Value> = (0..5000).map(|i| (format!("t{i}"), reference("schemas", 0))).collect();
    let spec = spec_with(json!({ "type": "object", "properties": top }), json!({ "schemas": { "N0": nested } }), json!([]));
    let (ops, _) = import(spec);
    let root = ops[0].request_body_schema.as_ref().unwrap();
    assert_eq!(root.properties.len(), 5000);
    assert_eq!(count(root), MAX_BODY_SCHEMA_NODES);
});

/// A spec with `n` POST operations (`/p00000`, ...), each with the JSON body `body`.
fn many_operations(n: usize, components: Value, body: Value) -> String {
    let paths: serde_json::Map<String, Value> = (0..n)
        .map(|i| {
            (
                format!("/p{i:05}"),
                json!({ "post": { "requestBody": { "content": { "application/json": { "schema": body.clone() } } },
                    "responses": { "200": { "description": "ok" } } } }),
            )
        })
        .collect();
    json!({ "openapi": "3.1.0", "info": { "title": "t", "version": "1" }, "components": components, "paths": paths }).to_string()
}

/// Nodes below the root of every body: the root of a body is the one node a later body always keeps.
fn fields_below_roots(ops: &[evocrawl::surface::RestOperation]) -> usize {
    ops.iter().filter_map(|op| op.request_body_schema.as_ref()).map(|b| count(b) - 1).sum()
}

guarded_test!(the_whole_description_is_bounded_but_each_body_keeps_its_top_fields, {
    use evocrawl::protocol::openapi::{DESCRIPTION_RESERVE_SCHEMA_NODES, MAX_DESCRIPTION_SCHEMA_NODES};
    let operations = MAX_DESCRIPTION_SCHEMA_NODES / 9000 + 5;
    let spec = many_operations(operations, json!({ "schemas": { "N0": wide(9000) } }), reference("schemas", 0));
    let ops = on_worker_stack(move || OpenApiAdapter::import_spec(&spec).unwrap());
    // the fixed bound does not depend on the number of operations
    let below = fields_below_roots(&ops);
    assert!(below <= MAX_DESCRIPTION_SCHEMA_NODES + DESCRIPTION_RESERVE_SCHEMA_NODES, "total {below}");
    let last = ops.last().unwrap().request_body_schema.as_ref().unwrap();
    assert!(last.properties.len() >= 255 && last.properties.len() < 9000, "the last body keeps its top fields: {}", last.properties.len());
    assert_eq!(ops[0].request_body_schema.as_ref().unwrap().properties.len(), 9000, "early bodies are whole");
});

guarded_test!(once_both_allowances_are_spent_a_later_body_keeps_only_its_root, {
    use evocrawl::protocol::openapi::{DESCRIPTION_RESERVE_SCHEMA_NODES, MAX_DESCRIPTION_SCHEMA_NODES};
    // 301 nodes a body: the main allowance feeds about 330 of them, the reserve 1,024 floors of 256
    let operations = (MAX_DESCRIPTION_SCHEMA_NODES + DESCRIPTION_RESERVE_SCHEMA_NODES) / 301 + 700;
    let spec = many_operations(operations, json!({ "schemas": { "N0": wide(300) } }), reference("schemas", 0));
    let ops = on_worker_stack(move || OpenApiAdapter::import_spec(&spec).unwrap());
    assert_eq!(ops.len(), operations);
    assert!(fields_below_roots(&ops) <= MAX_DESCRIPTION_SCHEMA_NODES + DESCRIPTION_RESERVE_SCHEMA_NODES, "total {}", fields_below_roots(&ops));
    let body = |i: usize| ops[i].request_body_schema.as_ref().expect("every body keeps at least its root");
    assert_eq!(body(0).properties.len(), 300, "early bodies are whole");
    assert!(body(500).properties.len() >= 255, "while the reserve lasts a later body keeps its top fields");
    assert!(body(operations - 1).properties.is_empty(), "when it is spent a later body keeps only its root");
    assert_eq!(body(operations - 1).field_type, "object", "the root keeps its facets");
});

/// `n` string values, as an `enum` list.
fn enum_of(n: usize) -> Value {
    Value::Array((0..n).map(|i| json!(format!("value-{i}"))).collect())
}

/// What the `tracing` subscriber wrote while `f` ran.
fn logged(f: impl FnOnce()) -> String {
    let sink = Sink::default();
    let subscriber = tracing_subscriber::fmt().with_writer(sink.clone()).with_ansi(false).finish();
    common::init_tracing();
    tracing::subscriber::with_default(subscriber, f);
    let bytes = sink.0.lock().unwrap().clone();
    String::from_utf8(bytes).unwrap()
}

guarded_test!(a_shared_enum_counts_by_its_values_and_a_list_that_does_not_fit_is_dropped_whole, {
    let top: serde_json::Map<String, Value> = (0..1500).map(|i| (format!("e{i:04}"), reference("schemas", 0))).collect();
    let spec = spec_with(
        json!({ "type": "object", "properties": top }),
        json!({ "schemas": { "N0": { "type": "string", "enum": enum_of(2000) } } }),
        json!([]),
    );
    let mut root = None;
    let log = logged(|| root = Some(OpenApiAdapter::import_spec(&spec).unwrap().remove(0).request_body_schema.unwrap()));
    let root = root.unwrap();
    assert_eq!(root.properties.len(), 1500, "every field stays");
    let lengths: Vec<usize> = root.properties.values().map(|f| f.enum_values.len()).collect();
    assert!(lengths.iter().all(|&n| n == 0 || n == 2000), "a list is whole or absent, never partial");
    let kept = lengths.iter().filter(|&&n| n == 2000).count();
    assert!((1..1500).contains(&kept), "some lists fit, the rest are dropped: {kept}");
    assert!(count(&root) + kept * 2000 <= MAX_BODY_SCHEMA_NODES, "every value counts like a node");
    assert!(log.contains("request body schema cut"), "dropping a list is a cut: {log}");
});

guarded_test!(long_patterns_are_counted_by_their_size, {
    let top: serde_json::Map<String, Value> = (0..200).map(|i| (format!("e{i:04}"), reference("schemas", 0))).collect();
    let spec = spec_with(
        json!({ "type": "object", "properties": top }),
        json!({ "schemas": { "N0": { "type": "string", "pattern": "x".repeat(100_000) } } }),
        json!([]),
    );
    let root = import(spec).0.remove(0).request_body_schema.unwrap();
    assert_eq!(root.properties.len(), 200, "every field stays");
    let bytes: usize = root.properties.values().map(|f| f.pattern.as_ref().map_or(0, String::len)).sum();
    assert!(bytes > 0, "a pattern that fits is kept");
    assert!(bytes <= MAX_BODY_SCHEMA_NODES * 256, "{bytes} bytes of pattern");
});

guarded_test!(a_child_that_is_skipped_still_counts_against_the_budget, {
    let mut props: serde_json::Map<String, Value> = (0..20_000).map(|i| (format!("a{i:05}"), json!(true))).collect();
    props.insert("zlast".into(), json!({ "type": "string" }));
    let spec = spec_with(json!({ "type": "object", "properties": props }), json!({}), json!([]));
    let mut root = None;
    let log = logged(|| root = Some(OpenApiAdapter::import_spec(&spec).unwrap().remove(0).request_body_schema.unwrap()));
    assert!(!root.unwrap().properties.contains_key("zlast"), "20,000 looked-at children spend the bound");
    assert!(log.contains("request body schema cut"), "log: {log}");
    // below the bound a skipped child costs nothing visible
    let small: serde_json::Map<String, Value> = [("a".to_string(), json!(true)), ("z".to_string(), json!({ "type": "string" }))].into_iter().collect();
    let root = import(spec_with(json!({ "type": "object", "properties": small }), json!({}), json!([]))).0.remove(0).request_body_schema.unwrap();
    assert_eq!(root.properties.keys().collect::<Vec<_>>(), ["z"]);
});

/// `n` operations whose JSON body is the component `Big`, an object with `props` properties `{ "minimum": 0 }`.
fn invariant_spec(n: usize, props: usize) -> String {
    let fields: serde_json::Map<String, Value> = (0..props).map(|i| (format!("p{i:04}"), json!({ "minimum": 0 }))).collect();
    many_operations(n, json!({ "schemas": { "Big": { "type": "object", "properties": fields } } }), reference_to("Big"))
}

fn reference_to(name: &str) -> Value {
    json!({ "$ref": format!("#/components/schemas/{name}") })
}

guarded_test!(invariants_are_bounded_for_the_whole_description_and_every_operation_keeps_some, {
    use evocrawl::protocol::openapi::{INVARIANT_RESERVE_UNITS, MAX_DESCRIPTION_INVARIANT_UNITS};
    // 5,000 properties of two invariants each, shared by 60 operations: 600,000 without a bound
    let spec = invariant_spec(60, 5000);
    let invariants = on_worker_stack(move || OpenApiAdapter::import_invariants(&spec).unwrap());
    assert!(invariants.len() <= MAX_DESCRIPTION_INVARIANT_UNITS + INVARIANT_RESERVE_UNITS, "{} invariants", invariants.len());
    let paths: std::collections::BTreeSet<&str> = invariants.iter().map(|i| i.path.as_str()).collect();
    assert_eq!(paths.len(), 60, "no operation is starved while the reserve lasts");
});

guarded_test!(when_the_reserve_is_spent_later_operations_get_no_invariants_and_one_warning_says_so, {
    use evocrawl::protocol::openapi::{INVARIANT_RESERVE_UNITS, MAX_DESCRIPTION_INVARIANT_UNITS};
    let spec = invariant_spec(4000, 40);
    let mut invariants = Vec::new();
    let log = logged(|| invariants = OpenApiAdapter::import_invariants(&spec).unwrap());
    assert!(invariants.len() <= MAX_DESCRIPTION_INVARIANT_UNITS + INVARIANT_RESERVE_UNITS, "{} invariants", invariants.len());
    assert!(invariants.iter().any(|i| i.path == "/p00000"), "early operations are read");
    assert!(!invariants.iter().any(|i| i.path == "/p03999"), "the import stops when the reserve is spent");
    assert_eq!(log.matches("invariant import cut").count(), 1, "log: {log}");
    if cfg!(feature = "secretscan") {
        assert!(!log.contains("/p0"), "no target text is logged: {log}");
    }
});

guarded_test!(an_ordinary_description_is_read_whole_and_logs_nothing, {
    let spec = invariant_spec(20, 50);
    let mut invariants = Vec::new();
    let log = logged(|| invariants = OpenApiAdapter::import_invariants(&spec).unwrap());
    assert_eq!(invariants.len(), 20 * 50 * 2);
    assert!(log.is_empty(), "log: {log}");
});

guarded_test!(an_enum_invariant_that_does_not_fit_is_dropped_whole_never_cut_short, {
    use evocrawl::protocol::openapi::{INVARIANT_RESERVE_UNITS, MAX_DESCRIPTION_INVARIANT_UNITS};
    let fields: serde_json::Map<String, Value> = (0..300).map(|i| (format!("p{i:04}"), reference_to("E"))).collect();
    let spec = many_operations(
        1,
        json!({ "schemas": { "E": { "type": "string", "enum": enum_of(2000) }, "Big": { "type": "object", "properties": fields } } }),
        reference_to("Big"),
    );
    let mut invariants = Vec::new();
    let log = logged(|| invariants = OpenApiAdapter::import_invariants(&spec).unwrap());
    let allowed: Vec<usize> = invariants.iter().filter_map(|i| i.constraint.get("allowed")?.as_array().map(Vec::len)).collect();
    assert!(allowed.iter().all(|&n| n == 2000), "a list is whole or absent: {allowed:?}");
    assert!(!allowed.is_empty() && allowed.len() * 2000 <= MAX_DESCRIPTION_INVARIANT_UNITS + INVARIANT_RESERVE_UNITS, "{} lists", allowed.len());
    assert!(allowed.len() < 300, "lists that do not fit are dropped");
    assert_eq!(log.matches("invariant import cut").count(), 1, "log: {log}");
});

guarded_test!(a_long_server_url_is_not_copied_into_every_operation_without_a_bound, {
    use evocrawl::protocol::openapi::MAX_COPIED_TEXT_BYTES;
    let paths: serde_json::Map<String, Value> =
        (0..100).map(|i| (format!("/p{i:03}"), json!({ "get": { "responses": { "200": { "description": "ok" } } } }))).collect();
    let spec = json!({ "openapi": "3.1.0", "info": { "title": "t", "version": "1" },
        "servers": [{ "url": format!("https://h.example/{}", "a".repeat(1_000_000)) }], "paths": paths })
    .to_string();
    let ops = import_ops(spec);
    assert_eq!(ops.len(), 100, "every operation stays");
    let copied: usize = ops.iter().map(|op| op.server.len()).sum();
    assert!(copied > 0 && copied <= MAX_COPIED_TEXT_BYTES, "{copied} bytes of server");
});

guarded_test!(a_long_shared_parameter_name_is_not_copied_into_every_operation_without_a_bound, {
    use evocrawl::protocol::openapi::MAX_COPIED_TEXT_BYTES;
    let paths: serde_json::Map<String, Value> = (0..500)
        .map(|i| (format!("/p{i:03}"), json!({ "get": { "parameters": [{ "$ref": "#/components/parameters/Long" }], "responses": { "200": { "description": "ok" } } } })))
        .collect();
    let spec = json!({ "openapi": "3.1.0", "info": { "title": "t", "version": "1" }, "paths": paths,
        "components": { "parameters": { "Long": { "name": "n".repeat(100_000), "in": "query", "schema": { "type": "string" } } } } })
    .to_string();
    let ops = import_ops(spec);
    assert_eq!(ops.len(), 500, "every operation stays");
    let copied: usize = ops.iter().flat_map(|op| op.params.iter()).map(|p| p.name.len()).sum();
    assert!(copied > 0 && copied <= MAX_COPIED_TEXT_BYTES, "{copied} bytes of parameter name");
});

fn import_ops(spec: String) -> Vec<evocrawl::surface::RestOperation> {
    on_worker_stack(move || OpenApiAdapter::import_spec(&spec).unwrap())
}

/// Captures what the `tracing` subscriber of the current thread writes.
#[derive(Clone, Default)]
struct Sink(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Sink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Sink {
    type Writer = Sink;
    fn make_writer(&'a self) -> Sink {
        self.clone()
    }
}

guarded_test!(a_cut_is_logged_and_a_complete_body_is_not, {
    let sink = Sink::default();
    let subscriber = tracing_subscriber::fmt().with_writer(sink.clone()).with_ansi(false).finish();
    let whole = spec_with(json!({ "type": "object" }), json!({}), json!([]));
    let cut = spec_with(
        json!({ "type": "object", "properties": (0..3).map(|i| (format!("t{i}"), reference("schemas", 0))).collect::<serde_json::Map<_, _>>() }),
        json!({ "schemas": { "N0": wide(6000) } }),
        json!([]),
    );
    common::init_tracing();
    tracing::subscriber::with_default(subscriber, || {
        OpenApiAdapter::import_spec(&whole).unwrap();
        assert!(sink.0.lock().unwrap().is_empty(), "nothing is logged for a complete body");
        OpenApiAdapter::import_spec(&cut).unwrap();
    });
    let log = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
    assert!(log.contains("request body schema cut"), "log: {log}");
    // fields are space separated, so `path=/a ` cannot match other text of the line
    assert!(log.contains(" method=POST "), "log: {log}");
    assert!(log.split(" nodes=").nth(1).is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit())), "log: {log}");
    if cfg!(feature = "secretscan") {
        // `path` is logged with `?`, so the text is quoted and escaped (openapi-v2-8)
        assert!(log.contains(" path=\"[withheld]\" "), "log: {log}");
        assert!(!log.contains("/a"), "the path is target text: {log}");
    } else {
        assert!(log.contains(" path=\"/a\" "), "log: {log}");
    }
});

// ── work and memory of an import grow with the file, not with uses times component size ──────

/// Counts the bytes this test binary allocates in all, and the most it holds at once, so a test can
/// state how much memory an import may use without a clock or a cgroup. Each case runs alone in its
/// own child process, so nothing else allocates while one is measured.
struct Counting;

static ALLOCATED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static LIVE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static PEAK: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn grew(by: usize) {
    use std::sync::atomic::Ordering::Relaxed;
    ALLOCATED.fetch_add(by, Relaxed);
    let live = LIVE.fetch_add(by, Relaxed) + by;
    PEAK.fetch_max(live, Relaxed);
}

// SAFETY: every call is forwarded unchanged to the system allocator; only counters are touched.
unsafe impl std::alloc::GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: std::alloc::Layout) -> *mut u8 {
        grew(layout.size());
        unsafe { std::alloc::System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: std::alloc::Layout) {
        LIVE.fetch_sub(layout.size(), std::sync::atomic::Ordering::Relaxed);
        unsafe { std::alloc::System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: std::alloc::Layout, new_size: usize) -> *mut u8 {
        use std::sync::atomic::Ordering::Relaxed;
        LIVE.fetch_sub(layout.size(), Relaxed);
        grew(new_size);
        unsafe { std::alloc::System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

/// Bytes allocated in all, and the most held above the start, while `import_spec` ran on `spec`.
fn import_cost(spec: String) -> (usize, usize) {
    use std::sync::atomic::Ordering::Relaxed;
    on_worker_stack(move || {
        let before = ALLOCATED.load(Relaxed);
        let live = LIVE.load(Relaxed);
        PEAK.store(live, Relaxed);
        let ops = OpenApiAdapter::import_spec(&spec).expect("spec parses");
        let cost = (ALLOCATED.load(Relaxed) - before, PEAK.load(Relaxed).saturating_sub(live));
        drop(ops);
        cost
    })
}

/// Like [`import_cost`], for the operations and then the invariants of `spec`, both of which must
/// leave the text read (an error is a refusal, not a failure).
fn import_cost_both(spec: String) -> (usize, usize) {
    use std::sync::atomic::Ordering::Relaxed;
    on_worker_stack(move || {
        let before = ALLOCATED.load(Relaxed);
        let live = LIVE.load(Relaxed);
        PEAK.store(live, Relaxed);
        drop(OpenApiAdapter::import_spec(&spec));
        drop(OpenApiAdapter::import_invariants(&spec));
        (ALLOCATED.load(Relaxed) - before, PEAK.load(Relaxed).saturating_sub(live))
    })
}

const MB: usize = 1 << 20;

/// The work for `large` items takes about as many times as long as for `small` items, not that many
/// times squared. Compares two sizes in the same run; `run` returns CPU time ([`cpu_now`]), which does
/// not change when the machine is busy (a wall-clock ratio of correct code was seen between 4 and 27
/// on a loaded machine, with a limit of 24). At 8 times the size, linear work takes 8 times as long
/// (less when a fixed cost dominates), quadratic work 64 times; the limit is 24 times, three times
/// the linear ratio. The best of three runs of each size is used, and the small one counts as at
/// least 10 ms.
fn assert_linear_growth(what: &str, small: usize, large: usize, run: impl Fn(usize) -> std::time::Duration) {
    let best = |n: usize| (0..3).map(|_| run(n)).min().unwrap();
    let (t_small, t_large) = (best(small).max(std::time::Duration::from_millis(10)), best(large));
    let allowed = t_small * (3 * (large / small) as u32);
    assert!(t_large <= allowed, "{what}: {t_small:?} for {small}, {t_large:?} for {large} (allowed {allowed:?})");
}

/// robustness2-4: `n` references to one parameter component with a description of `bytes` bytes.
fn parameter_uses(n: usize, bytes: usize) -> String {
    spec_with(
        json!({ "type": "object" }),
        json!({ "parameters": { "P": { "name": "id", "in": "query", "description": "d".repeat(bytes), "schema": { "type": "string" } } } }),
        Value::Array((0..n).map(|_| json!({ "$ref": "#/components/parameters/P" })).collect()),
    )
}

guarded_test!(many_references_to_one_large_parameter_do_not_copy_it, {
    // 600 uses of a 100 KB component: a copy for each use is 60 MB held at once
    let (_, peak) = import_cost(parameter_uses(600, 100_000));
    assert!(peak < 15 * MB, "peak {peak} bytes for a 0.1 MB file");
    // the parameters are still recovered, one for each use
    let ops = import_ops(parameter_uses(600, 100));
    assert_eq!(ops[0].params.len(), 600);
    assert!(ops[0].params.iter().all(|p| p.name == "id" && p.location == "query" && !p.required));
});

/// `n` operations that all use the request body component `B`, whose description is `bytes` long.
fn shared_body_uses(n: usize, bytes: usize) -> String {
    let paths: serde_json::Map<String, Value> = (0..n)
        .map(|i| {
            (
                format!("/p{i:05}"),
                json!({ "post": { "requestBody": { "$ref": "#/components/requestBodies/B" }, "responses": { "200": { "description": "ok" } } } }),
            )
        })
        .collect();
    json!({
        "openapi": "3.1.0", "info": { "title": "t", "version": "1" }, "paths": paths,
        "components": { "requestBodies": { "B": {
            "description": "d".repeat(bytes),
            "content": { "application/json": { "schema": { "type": "object", "properties": { "a": { "type": "string" } } } } } } } }
    })
    .to_string()
}

guarded_test!(a_request_body_shared_by_many_operations_is_not_copied_for_each, {
    // 300 uses of a 200 KB component: a copy for each use allocates 60 MB in all, while the rest of an
    // operation costs about 27 KB (measured), so 64 KB for each use is the bound
    let (allocated, _) = import_cost(shared_body_uses(300, 200_000));
    assert!(allocated < 300 * 64 * 1024, "{allocated} bytes allocated for a 0.2 MB file");
    // the body is still found through the reference
    let ops = import_ops(shared_body_uses(3, 10));
    assert!(ops.iter().all(|op| op.has_request_body && op.request_body_media_types == ["application/json"]));
    assert!(ops.iter().all(|op| op.request_body_schema.as_ref().is_some_and(|s| s.properties.contains_key("a"))));
});

guarded_test!(a_component_with_many_required_names_is_read_once_not_at_every_use, {
    // 100 uses of a component with 20,000 `required` names: a set for each use is 50 MB in all
    let names: Vec<String> = (0..20_000).map(|i| format!("field{i}")).collect();
    let big = json!({ "type": "object", "properties": { "a": { "type": "string" } }, "required": names });
    let uses: serde_json::Map<String, Value> = (0..100).map(|i| (format!("u{i}"), reference("schemas", 1))).collect();
    let spec = spec_with(
        json!({ "type": "object", "properties": uses, "required": ["u3"] }),
        json!({ "schemas": { "N1": big } }),
        json!([]),
    );
    let (allocated, _) = import_cost(spec.clone());
    assert!(allocated < 10 * MB, "{allocated} bytes allocated for a {} byte file", spec.len());
    // `required` is still taken from the parent that lists it
    let body = body_schema_of(&spec);
    assert!(body.properties["u3"].required && !body.properties["u4"].required);
});

fn body_schema_of(spec: &str) -> BodyFieldSchema {
    import_ops(spec.to_string()).remove(0).request_body_schema.expect("a body schema")
}

/// Twelve operations spend the whole-description allowance, so the operation `/q` has a body budget of
/// the floor (256 units); its body has `uses` properties for the schemas `N1` (an enum of one array of
/// 10,000 numbers, 90 KB as text, fewer entries than the room has units) and `N2` (an enum of one 100 KB string), neither of which fits.
fn enum_uses(uses: usize) -> String {
    let mut paths = serde_json::Map::new();
    for i in 0..12 {
        paths.insert(
            format!("/p{i:02}"),
            json!({ "post": { "requestBody": { "content": { "application/json": { "schema": reference("schemas", 0) } } }, "responses": { "200": { "description": "ok" } } } }),
        );
    }
    let properties: serde_json::Map<String, Value> =
        (0..uses).map(|i| (format!("e{i}"), reference("schemas", 1 + i % 2))).collect();
    paths.insert(
        "/q".into(),
        json!({ "post": { "requestBody": { "content": { "application/json": { "schema": { "type": "object", "properties": properties } } } }, "responses": { "200": { "description": "ok" } } } }),
    );
    json!({
        "openapi": "3.1.0", "info": { "title": "t", "version": "1" }, "paths": paths,
        "components": { "schemas": {
            "N0": wide(9000),
            "N1": { "type": "string", "enum": [Value::Array(vec![json!(12_345_678); 10_000])] },
            "N2": { "type": "string", "enum": ["s".repeat(100_000)] } } }
    })
    .to_string()
}

guarded_test!(an_enum_value_that_cannot_fit_is_not_written_out_at_every_use, {
    // 196 more uses: text written (and thrown away) for each is about 5 MB; the rest of a use is a few KB
    let (few, _) = import_cost(enum_uses(4));
    let (many, _) = import_cost(enum_uses(200));
    assert!(many < few + 2 * MB, "{few} bytes allocated for 4 uses, {many} for 200");
    // the list is dropped whole, as before: no field states a partial constraint
    let ops = import_ops(enum_uses(200));
    let q = ops.iter().find(|op| op.path == "/q").unwrap().request_body_schema.as_ref().unwrap();
    assert!(!q.properties.is_empty() && q.properties.values().all(|f| f.enum_values.is_empty()));
    // a list that fits is kept, numbers and arrays as text
    let small = spec_with(
        json!({ "type": "object", "properties": { "e": reference("schemas", 1) } }),
        json!({ "schemas": { "N1": { "type": "string", "enum": ["a", 7, [1, 2]] } } }),
        json!([]),
    );
    assert_eq!(body_schema_of(&small).properties["e"].enum_values, ["a", "7", "[1,2]"]);
});

// ── second round: work that no allowance paid for ─────────────────────────────────────────────

/// openapi-v1-3: an enum list of many short values that does not fit is not written out at each use.
/// `values` strings of 260 bytes (two units each, so fewer values than the room of a body but more units
/// than it: the list never fits), used `uses` times.
fn long_enum_uses(uses: usize, values: usize) -> String {
    let properties: serde_json::Map<String, Value> = (0..uses).map(|i| (format!("e{i}"), reference("schemas", 1))).collect();
    spec_with(
        json!({ "type": "object", "properties": properties }),
        json!({ "schemas": { "N1": { "type": "string", "enum": (0..values).map(|i| json!(format!("{i:0>260}"))).collect::<Vec<_>>() } } }),
        json!([]),
    )
}

guarded_test!(an_enum_list_of_many_values_that_does_not_fit_is_not_written_at_every_use, {
    // 96 more uses of a list of 6,000 values: writing each out is about 130 MB; the rest of a use is a few KB
    let (few, _) = import_cost(long_enum_uses(4, 6_000));
    let (many, _) = import_cost(long_enum_uses(100, 6_000));
    assert!(many < few + 2 * MB, "{few} bytes allocated for 4 uses, {many} for 100");
    let q = body_schema_of(&long_enum_uses(100, 6_000));
    assert!(!q.properties.is_empty() && q.properties.values().all(|f| f.enum_values.is_empty()));
});

/// openapi-v1-2: `n` operations share the body `N0`, which has 3 fields; one of them refers to `N1`,
/// a schema with `names` `required` names.
fn required_across_operations(n: usize, names: usize) -> String {
    let required: Vec<String> = (0..names).map(|i| format!("field{i}")).collect();
    many_operations(
        n,
        json!({ "schemas": {
            "N0": { "type": "object", "properties": { "a": { "type": "string" }, "b": reference("schemas", 1) } },
            "N1": { "type": "object", "properties": { "x": { "type": "string" } }, "required": required } } }),
        reference("schemas", 0),
    )
}

guarded_test!(required_names_are_read_once_for_the_whole_import_not_for_each_operation, {
    // 180 more operations, each reading 20,000 names again: about 60 MB in all
    let (few, _) = import_cost(required_across_operations(20, 20_000));
    let (many, _) = import_cost(required_across_operations(200, 20_000));
    assert!(many < few + 6 * MB, "{few} bytes allocated for 20 operations, {many} for 200");
});

// A property name that no budget pays for is not copied: operations after the allowance is spent keep
// only their root, and must not copy or hash a huge property name.
guarded_test!(a_body_with_no_budget_left_copies_no_property_name, {
    use evocrawl::protocol::openapi::{DESCRIPTION_RESERVE_SCHEMA_NODES, MAX_DESCRIPTION_SCHEMA_NODES};
    let operations = (MAX_DESCRIPTION_SCHEMA_NODES + DESCRIPTION_RESERVE_SCHEMA_NODES) / 301 + 900;
    let spec_with_name = |name_len: usize| {
        let mut wide_body = wide(300);
        wide_body["properties"]["n".repeat(name_len)] = json!({ "type": "string" });
        many_operations(operations, json!({ "schemas": { "N0": wide_body } }), reference("schemas", 0))
    };
    let (plain, _) = import_cost(spec_with_name(1));
    let (long, _) = import_cost(spec_with_name(3 * MB));
    // the parser holds the name a few times; copying it at each of the thousands of operations is gigabytes
    assert!(long < plain + 40 * MB, "{plain} bytes allocated with a short name, {long} with a 3 MB name");
});

// ── openapi-v1-4: a reference text above a fixed length is not parsed, copied or followed ──────────

/// `uses` operations share the body `N0`, whose field `x` refers to a schema with a name of
/// `name_len` bytes, which exists.
fn long_name_uses(uses: usize, name_len: usize) -> String {
    let long = "n".repeat(name_len);
    many_operations(
        uses,
        json!({ "schemas": {
            "N0": { "type": "object", "properties": { "x": reference_to(&long), "y": { "type": "string" } } },
            long.clone(): { "type": "string" } } }),
        reference("schemas", 0),
    )
}

guarded_test!(a_long_reference_is_not_copied_at_every_use, {
    let (few, _) = import_cost(long_name_uses(10, MB));
    let (many, _) = import_cost(long_name_uses(300, MB));
    assert!(many < few + 20 * MB, "{few} bytes allocated for 10 uses, {many} for 300");
    // the reference is unresolvable: the field is gone, the rest of the body stays
    let q = body_schema_of(&long_name_uses(3, MB));
    assert!(q.properties.contains_key("y") && !q.properties.contains_key("x"));
});

guarded_test!(a_reference_at_the_length_bound_resolves_and_one_above_it_does_not, {
    // "#/components/schemas/" is 21 bytes: a 4,096 byte reference text holds a name of 4,075
    let at = body_schema_of(&long_name_uses(1, 4_096 - 21));
    assert!(at.properties.contains_key("x"), "a reference text of exactly 4,096 bytes resolves");
    let above = body_schema_of(&long_name_uses(1, 4_096 - 21 + 1));
    assert!(!above.properties.contains_key("x"), "a reference text above 4,096 bytes does not");
});

guarded_test!(components_that_lead_to_a_long_reference_are_not_copied_per_component, {
    let chain = |components: usize| {
        let long = "n".repeat(MB);
        let mut schemas = serde_json::Map::new();
        schemas.insert("N0".into(), json!({ "type": "object", "properties": { "y": { "type": "string" } } }));
        schemas.insert("Mid".into(), reference_to(&long));
        schemas.insert(long, json!({ "type": "string" }));
        for i in 0..components {
            schemas.insert(format!("C{i}"), reference_to("Mid"));
        }
        spec_with(reference("schemas", 0), json!({ "schemas": schemas }), json!([]))
    };
    let (few, _) = import_cost(chain(10));
    let (many, _) = import_cost(chain(1_000));
    assert!(many < few + 4 * MB, "{few} bytes allocated for 10 components, {many} for 1,000");
});

// ── openapi-v1-6: operations with one key are collected, then deduplicated once ───────────────────

fn operation_with(path: &str, params: usize, offset: usize) -> evocrawl::surface::RestOperation {
    evocrawl::surface::RestOperation {
        method: "POST".into(),
        path: path.into(),
        server: String::new(),
        params: (offset..offset + params)
            .map(|i| evocrawl::surface::RestParam { name: format!("p{i}"), location: "query".into(), required: false })
            .collect(),
        has_request_body: false,
        request_body_media_types: Vec::new(),
        security: Vec::new(),
        provenance: vec!["openapi-spec".into()],
        reachable: false,
        mutating: true,
        request_body_schema: None,
        answer_fields: Default::default(),
    }
}

guarded_test!(merging_operations_with_one_key_does_not_compare_every_parameter_with_every_other, {
    // `/{a}` and `/{b}` have one key. Comparing each parameter of the second with the list of the
    // first, and sorting after each merge, took 7.5 s for 40,000 parameters each in a release build. The sizes are large so that the small run is far above the noise of the clock; the times are CPU times.
    assert_linear_growth("two operations of one key", 40_000, 320_000, |n| {
        let (a, b) = (operation_with("/{a}", n, 0), operation_with("/{b}", n, n / 2));
        let start = cpu_now();
        let fused = OpenApiAdapter::fuse(vec![a], vec![b]);
        let took = cpu_now() - start;
        assert_eq!(fused.len(), 1);
        assert_eq!(fused[0].params.len(), n + n / 2, "the union of the two lists, once each");
        assert!(fused[0].params.windows(2).all(|w| (&w[0].location, &w[0].name) <= (&w[1].location, &w[1].name)), "sorted");
        took
    });
    // many small operations of one key merge into one list in one pass
    assert_linear_growth("many operations of one key", 20_000, 160_000, |n| {
        let many: Vec<_> = (0..n).map(|i| operation_with(&format!("/{{k{i}}}"), 2, i)).collect();
        let start = cpu_now();
        let fused = OpenApiAdapter::fuse(many, Vec::new());
        let took = cpu_now() - start;
        assert_eq!(fused.len(), 1);
        assert_eq!(fused[0].params.len(), n + 1);
        took
    });
});

// ── openapi-v1-5: a description that the parser cannot hold in memory is refused up front ─────────

/// A schema nested `levels` deep through `items`, with `numbers` numbers as the innermost `default`.
fn nested_with_default(levels: usize, numbers: usize) -> String {
    let list = (0..numbers).map(|i| (i % 10).to_string()).collect::<Vec<_>>().join(",");
    let mut schema = format!("{{\"type\":\"array\",\"default\":[{list}]}}");
    for _ in 0..levels {
        schema = format!("{{\"type\":\"array\",\"items\":{schema}}}");
    }
    format!(
        "{{\"openapi\":\"3.1.0\",\"info\":{{\"title\":\"t\",\"version\":\"1\"}},\"paths\":{{\"/a\":{{\"post\":{{\"requestBody\":{{\"content\":{{\"application/json\":{{\"schema\":{schema}}}}}}},\"responses\":{{\"200\":{{\"description\":\"ok\"}}}}}}}}}}}}"
    )
}

guarded_test!(a_description_nested_deeply_with_a_large_value_is_refused_before_the_parser_runs, {
    // 100 levels with 500,000 numbers: 1.0 MB of text, 3.1 GB in the parser
    let spec = nested_with_default(100, 500_000);
    let imported = OpenApiAdapter::import_spec(&spec);
    let invariants = OpenApiAdapter::import_invariants(&spec);
    assert!(imported.as_ref().is_err_and(|e| e.contains("refused")), "{imported:?}");
    assert!(invariants.as_ref().is_err_and(|e| e.contains("refused")));
    // the same value at 5 levels is an ordinary description and imports
    let (allocated, _) = import_cost(nested_with_default(5, 500_000));
    assert!(allocated < 1000 * MB, "{allocated} bytes allocated");
});

guarded_test!(a_description_with_millions_of_objects_is_refused_before_the_parser_runs, {
    // 1.2 million empty schemas in one `allOf`: 3.6 MB of text, over a gigabyte of structs
    let all_of = vec!["{}"; 1_200_000].join(",");
    let spec = format!(
        "{{\"openapi\":\"3.1.0\",\"info\":{{\"title\":\"t\",\"version\":\"1\"}},\"paths\":{{}},\"components\":{{\"schemas\":{{\"A\":{{\"allOf\":[{all_of}]}}}}}}}}"
    );
    assert!(OpenApiAdapter::import_spec(&spec).is_err_and(|e| e.contains("refused")));
    assert!(OpenApiAdapter::import_invariants(&spec).is_err_and(|e| e.contains("refused")));
});

// ── found by the 10 MB generator: removing components one at a time shifts the whole table ───────

guarded_test!(removing_many_unresolvable_components_takes_one_pass_over_the_table, {
    // schemas that each refer to nothing: a `shift_remove` for each is quadratic
    assert_linear_growth("unresolvable components", 18_750, 150_000, |n| {
        let schemas: serde_json::Map<String, Value> =
            (0..n).map(|i| (format!("C{i}"), reference_to("Missing"))).collect();
        let spec = spec_with(json!({ "type": "object" }), json!({ "schemas": schemas }), json!([]));
        let (ops, took) = import(spec);
        assert_eq!(ops.len(), 1);
        took
    });
});

// ── openapi-v1-1: an enum list never costs more than the room, so no allowance wraps ───────────────

// One operation spends all but 2,000 units of the allowance on bounded fields (3 units each: the
// field looked at, `NumericBounds`, `NonNegative`), and its last field has an enum of one string and
// then a number. The field and the invariant take one unit each before the list is checked, so 1,998
// units are left when the list is reached: the string takes exactly those (1 unit for the value, 1,997
// for its text) and the number makes the cost 1,999 + 1: the room wrapped and the file gave 4,000,002
// invariants and then ended the process. (With 1,999 units of text the string alone did not fit and
// was dropped before the number was reached, so the test passed on the defective code: openapi-v2-7.)
guarded_test!(an_enum_that_fills_the_room_and_then_adds_a_number_cannot_switch_the_limit_off, {
    use evocrawl::protocol::openapi::{INVARIANT_RESERVE_UNITS, MAX_DESCRIPTION_INVARIANT_UNITS};
    let fields = (MAX_DESCRIPTION_INVARIANT_UNITS - 2_000) / 3;
    let mut body = serde_json::Map::new();
    for i in 0..fields {
        body.insert(format!("f{i:06}"), json!({ "type": "integer", "minimum": 0, "maximum": 10 }));
    }
    // 1 unit for the value and 1,997 for the text: the 1,998 that are left after the field's own units
    body.insert("zz".into(), json!({ "type": "string", "enum": ["s".repeat(1_997 * 256 + 3), 1] }));
    let spec = many_operations(
        5_000,
        json!({ "schemas": { "N0": { "type": "object", "properties": body } } }),
        reference("schemas", 0),
    );
    let invariants = OpenApiAdapter::import_invariants(&spec).expect("spec parses");
    // the allowance and its reserve, at most one invariant for each 1-unit cost
    assert!(
        invariants.len() <= MAX_DESCRIPTION_INVARIANT_UNITS + INVARIANT_RESERVE_UNITS,
        "{} invariants",
        invariants.len()
    );
    assert!(invariants.len() <= 300_000);
});

// ── openapi-v1-5, YAML: an alias is replayed in full at each use, which the pre-pass counts ───────

/// A YAML description whose `default` of `uses` schemas is the alias of one list of `numbers` numbers.
fn yaml_alias_bomb(uses: usize, numbers: usize) -> String {
    let list = vec!["0"; numbers].join(",");
    let mut text = format!("openapi: 3.0.0\ninfo: {{title: t, version: \"1\"}}\npaths: {{}}\nx-list: &a [{list}]\ncomponents:\n  schemas:\n");
    for i in 0..uses {
        text.push_str(&format!("    S{i}: {{type: array, default: *a}}\n"));
    }
    text
}

guarded_test!(a_yaml_description_with_replayed_aliases_is_refused_before_the_parser_runs, {
    // 0.2 MB of text that `oas3` expands to 2.1 GB: 200 aliases of 100,000 numbers
    let spec = yaml_alias_bomb(200, 100_000);
    let start = std::time::Instant::now();
    assert!(OpenApiAdapter::import_spec(&spec).is_err_and(|e| e.contains("refused")));
    assert!(OpenApiAdapter::import_invariants(&spec).is_err_and(|e| e.contains("refused")));
    // 2,000 aliases of 1,000,000 numbers: replaying them is stopped at the bound, not run to the end
    let spec = yaml_alias_bomb(2_000, 1_000_000);
    assert!(OpenApiAdapter::import_spec(&spec).is_err_and(|e| e.contains("refused")));
    assert!(start.elapsed() < std::time::Duration::from_secs(60), "{:?}", start.elapsed());
    // a modest use of the same anchor is an ordinary description
    let ordinary = yaml_alias_bomb(20, 1_000);
    assert!(OpenApiAdapter::import_spec(&ordinary).is_ok());
});

// The pre-pass must read a text as `oas3` does: a document that `oas3::from_yaml` accepts is never
// refused for a different reading of it, and one it rejects stays the parser's error.
guarded_test!(the_yaml_pre_pass_reads_documents_as_oas3_does, {
    let head = "openapi: 3.0.0\ninfo: {title: t, version: \"1\"}\n";
    let documents = [
        // duplicate keys
        format!("{head}paths: {{}}\npaths: {{}}\n"),
        // several documents in one file
        format!("{head}paths: {{}}\n---\n{head}paths: {{}}\n"),
        // merge keys
        format!("{head}paths: {{}}\nx-base: &b {{type: string}}\ncomponents:\n  schemas:\n    S: {{<<: *b, minimum: 1}}\n"),
        // an anchor that is defined twice
        format!("{head}paths: {{}}\nx-a: &a [1, 2]\nx-b: &a [3, 4, 5]\ncomponents:\n  schemas:\n    S: {{type: array, default: *a}}\n"),
        // an alias inside a key
        format!("{head}paths: {{}}\nx-k: &k name\ncomponents:\n  schemas:\n    *k : {{type: string}}\n"),
        // a complex key and a tag
        format!("{head}paths: {{}}\nx-c: {{? [a, b] : 1, ! t: 2}}\n"),
        // an ordinary description
        format!("{head}paths:\n  /a:\n    get:\n      responses:\n        '200': {{description: ok}}\n"),
        // not a description at all
        "- 1\n- 2\n".to_string(),
        "{unclosed".to_string(),
    ];
    for (i, text) in documents.iter().enumerate() {
        let accepted = oas3::from_yaml(text).is_ok();
        let imported = OpenApiAdapter::import_spec(text);
        let refused = imported.as_ref().is_err_and(|e| e.contains("refused"));
        assert!(!refused, "document {i} was refused: {imported:?}");
        assert_eq!(accepted, imported.is_ok(), "document {i}: oas3 accepts {accepted}, import gives {imported:?}");
    }
});

// ── the log names the broken parameter references, a fixed number of them, each cut ───────────────

#[cfg(not(feature = "secretscan"))]
#[test]
fn unresolvable_parameter_references_are_named_up_to_a_fixed_number_and_length() {
    let params: Vec<Value> = (0..40)
        .map(|i| json!({ "$ref": format!("/other/{i:02}-{}.json#/p", "x".repeat(400)) }))
        .collect();
    let spec = spec_with(json!({ "type": "object" }), json!({}), json!(params));
    let log = logged(|| {
        OpenApiAdapter::import_spec(&spec).unwrap();
    });
    assert_eq!(log.matches("parameter reference not followed").count(), 16, "{log}");
    assert!(log.contains("/other/00-") && log.contains("/other/15-") && !log.contains("/other/16-"), "{log}");
    assert!(!log.contains(&"x".repeat(200)), "a reference text was not cut");
    assert_eq!(log.matches("could not be resolved").count(), 1);
    assert!(log.contains("count=40"), "{log}");
}

// ── openapi-v2-1: a YAML tag must not switch the memory check off ─────────────────────────────────

/// `text` with its title read as tagged YAML (`!x t`): not JSON any more, so the YAML reader gets it.
fn tagged_title(text: &str) -> String {
    let tagged = text.replacen("\"title\":\"t\"", "\"title\": !x t", 1).replacen("title: t,", "title: !x t,", 1);
    assert_ne!(tagged, text, "no title to tag");
    tagged
}

guarded_test!(a_yaml_tag_does_not_switch_the_memory_check_off, {
    // nested `items` around a large list: weight 1.0e9, over the bound (1.6 GB when accepted)
    let nested = tagged_title(&nested_with_default(100, 250_000));
    // the same list as the alias of one anchor, used 200 times (2.1 GB when accepted)
    let aliases = tagged_title(&yaml_alias_bomb(200, 100_000));
    // a tag on the list itself
    let list = (0..250_000).map(|i| (i % 10).to_string()).collect::<Vec<_>>().join(",");
    let mut schema = format!("{{type: array, default: !x [{list}]}}");
    for _ in 0..100 {
        schema = format!("{{type: array, items: {schema}}}");
    }
    let tagged_value = format!(
        "openapi: 3.1.0\ninfo: {{title: t, version: \"1\"}}\npaths: {{\"/a\": {{post: {{requestBody: {{content: {{\"application/json\": {{schema: {schema}}}}}}}, responses: {{\"200\": {{description: ok}}}}}}}}}}\n"
    );
    // a large stack, so that a description that is wrongly accepted is a failed assertion here, not
    // a stack overflow of the parser
    std::thread::Builder::new()
        .stack_size(256 << 20)
        .spawn(move || {
            for (label, text) in [("nested", nested), ("aliases", aliases), ("tagged list", tagged_value)] {
                assert_refused(label, &text);
            }
        })
        .unwrap()
        .join()
        .unwrap();
});

guarded_test!(a_small_description_with_tags_still_imports_and_reads_like_the_untagged_one, {
    let plain = spec_with(json!({ "type": "object", "properties": { "n": { "type": "integer" } } }), json!({}), json!([]));
    let tagged = tagged_title(&plain);
    assert_ne!(tagged, plain);
    let (a, b) = (OpenApiAdapter::import_spec(&plain).unwrap(), OpenApiAdapter::import_spec(&tagged).unwrap());
    assert_eq!(a.len(), 1);
    assert_eq!(format!("{a:?}"), format!("{b:?}"));
});

// ── openapi-v2-2: an empty path item is a large struct; a callback is a larger one ────────────────

/// A JSON description with `paths` holding `n` empty path items.
fn empty_path_items(n: usize) -> String {
    let items = (0..n).map(|i| format!("\"/p{i}\":{{}}")).collect::<Vec<_>>().join(",");
    format!("{{\"openapi\":\"3.1.0\",\"info\":{{\"title\":\"t\",\"version\":\"1\"}},\"paths\":{{{items}}}}}")
}

/// One operation whose callback holds `n` empty path items.
fn callback_with_items(n: usize) -> String {
    let items = (0..n).map(|i| format!("\"e{i}\":{{}}")).collect::<Vec<_>>().join(",");
    format!(
        "{{\"openapi\":\"3.1.0\",\"info\":{{\"title\":\"t\",\"version\":\"1\"}},\"paths\":{{\"/a\":{{\"post\":{{\"callbacks\":{{\"cb\":{{{items}}}}},\"responses\":{{\"200\":{{\"description\":\"ok\"}}}}}}}}}}}}"
    )
}

/// `components.callbacks` holding `n` callbacks of one empty path item each.
fn component_callbacks(n: usize) -> String {
    let items = (0..n).map(|i| format!("\"c{i}\":{{\"u\":{{}}}}")).collect::<Vec<_>>().join(",");
    format!("{{\"openapi\":\"3.1.0\",\"info\":{{\"title\":\"t\",\"version\":\"1\"}},\"paths\":{{}},\"components\":{{\"callbacks\":{{{items}}}}}}}")
}

/// YAML: one anchor of `items` empty path items, used as `uses` callbacks.
fn aliased_callbacks(items: usize, uses: usize) -> String {
    let list = (0..items).map(|i| format!("\"e{i}\": {{}}")).collect::<Vec<_>>().join(", ");
    let mut text = format!("openapi: 3.1.0\ninfo: {{title: t, version: \"1\"}}\npaths: {{}}\nx-items: &a {{{list}}}\ncomponents:\n  callbacks:\n");
    for i in 0..uses {
        text.push_str(&format!("    C{i}: *a\n"));
    }
    text
}

fn assert_refused(label: &str, text: &str) {
    let imported = OpenApiAdapter::import_spec(text);
    let invariants = OpenApiAdapter::import_invariants(text);
    assert!(imported.as_ref().is_err_and(|e| e.contains("refused")), "{label}: {:?}", imported.map(|o| o.len()));
    assert!(invariants.as_ref().is_err_and(|e| e.contains("refused")), "{label}: {:?}", invariants.map(|o| o.len()));
}

// Each of these needs 1.6 to 2.8 GB in the parser when accepted; with 540,000 of them the old count
// refused the file by one (the `paths` map itself), at 3 GB.
guarded_test!(three_hundred_thousand_empty_path_items_are_refused, {
    assert_refused("paths", &empty_path_items(300_000));
});
guarded_test!(three_hundred_thousand_empty_path_items_in_one_callback_are_refused, {
    assert_refused("callback", &callback_with_items(300_000));
});
guarded_test!(hundred_and_ninety_thousand_callbacks_are_refused, {
    assert_refused("components.callbacks", &component_callbacks(190_000));
});
guarded_test!(aliased_callbacks_of_a_thousand_path_items_each_are_refused, {
    assert_refused("aliases", &aliased_callbacks(1_000, 400));
});

// The accepted side: the most that still imports needs less than the 1.7 GB of triage-4.
guarded_test!(the_most_path_items_and_callbacks_that_are_accepted_stay_below_1_7_gb, {
    let (_, peak) = import_cost(empty_path_items(179_000));
    assert!(peak < 1700 * MB, "179,000 path items: {peak} bytes");
    let (_, peak) = import_cost(component_callbacks(76_000));
    assert!(peak < 1700 * MB, "76,000 callbacks: {peak} bytes");
    // an ordinary description with callbacks and many path items is not refused
    assert!(OpenApiAdapter::import_spec(&empty_path_items(20_000)).is_ok());
    assert!(OpenApiAdapter::import_spec(&callback_with_items(5_000)).is_ok());
});

// ── openapi-v2-3: filling a server text is linear in the text and in the enum ─────────────────────

fn server_spec(url: &str, variables: Value) -> String {
    json!({
        "openapi": "3.1.0", "info": { "title": "t", "version": "1" },
        "servers": [{ "url": url, "variables": variables }],
        "paths": { "/a": { "get": { "responses": { "200": { "description": "ok" } } } } }
    })
    .to_string()
}

/// CPU time of `import_spec` on `spec`.
fn cpu_import(spec: String) -> std::time::Duration {
    on_worker_stack(move || {
        let start = cpu_now();
        OpenApiAdapter::import_spec(&spec).expect("spec parses");
        cpu_now() - start
    })
}

guarded_test!(a_server_text_of_opening_braces_and_one_closing_brace_is_filled_in_linear_time, {
    // a search for `}` from each `{` reads the rest of the text each time: 19.6 s for 0.8 MB
    assert_linear_growth("braces, then one closing brace", 100_000, 800_000, |n| {
        cpu_import(server_spec(&format!("{}}}", "{".repeat(n)), json!({})))
    });
});

guarded_test!(a_server_text_of_opening_braces_without_a_closing_brace_is_filled_in_linear_time, {
    assert_linear_growth("braces only", 100_000, 800_000, |n| cpu_import(server_spec(&"{".repeat(n), json!({}))));
});

guarded_test!(placeholders_with_a_long_enum_are_filled_in_linear_time, {
    // the default is the last value of the enum: a search of the whole list at each placeholder
    assert_linear_growth("placeholders and enum values", 12_500, 100_000, |n| {
        let values: Vec<String> = (0..n).map(|i| format!("v{i}")).chain(["z".to_string()]).collect();
        cpu_import(server_spec(&"{a}".repeat(n), json!({ "a": { "default": "z", "enum": values } })))
    });
});

guarded_test!(filling_a_server_text_still_gives_the_same_text_for_ordinary_servers, {
    let ops = |url: &str, variables: Value| OpenApiAdapter::import_spec(&server_spec(url, variables)).unwrap()[0].server.clone();
    assert_eq!(ops("https://{h}.x.com/{v}/{v}", json!({ "h": { "default": "api", "enum": ["api", "eu"] }, "v": { "default": "v2" } })), "https://api.x.com/v2/v2");
    // an opening brace inside a name is text; the placeholder after it is still filled
    assert_eq!(ops("/{{a}", json!({ "a": { "default": "z" } })), "/{z");
    assert_eq!(ops("/{a{b}}", json!({ "b": { "default": "z" } })), "/{az}");
    assert_eq!(ops("/{a}/{c}", json!({ "a": { "default": "z", "enum": ["y"] } })), "/{a}/{c}");
});

// ── openapi-v2-8: text of the file is shown with control characters escaped ───────────────────────

#[cfg(not(feature = "secretscan"))]
guarded_test!(a_reference_with_control_characters_is_logged_on_one_line_without_them, {
    let params = vec![json!({ "$ref": "/other/\u{1b}[31mred\u{7}\nFAKE: a line of its own#/p" })];
    let spec = spec_with(json!({ "type": "object" }), json!({}), json!(params));
    let log = logged(|| {
        OpenApiAdapter::import_spec(&spec).unwrap();
    });
    assert!(!log.contains('\u{1b}') && !log.contains('\u{7}'), "{log:?}");
    assert!(!log.lines().any(|l| l.starts_with("FAKE")), "a line of the file starts a log line: {log:?}");
    assert!(log.contains("/other/") && log.contains("red"), "the text is still shown: {log:?}");
    // a path with a newline in the line about a cut body (three uses of a wide schema, as above)
    let cut = spec_with(
        json!({ "type": "object", "properties": (0..3).map(|i| (format!("t{i}"), reference("schemas", 0))).collect::<serde_json::Map<_, _>>() }),
        json!({ "schemas": { "N0": wide(6000) } }),
        json!([]),
    )
    .replacen("\"/a\"", "\"/a\\nFAKE: line\"", 1);
    assert!(cut.contains("FAKE"));
    let log = logged(|| {
        OpenApiAdapter::import_spec(&cut).unwrap();
    });
    assert!(log.contains("request body schema cut"), "{log:?}");
    assert!(!log.lines().any(|l| l.starts_with("FAKE")), "{log:?}");
});

// ── openapi-v3-8: a schedstat of zeros is no reading ─────────────────────────────────────────────

#[test]
fn the_cpu_time_of_a_fresh_thread_never_goes_backwards_and_zeros_are_no_clock() {
    // a fresh thread has used no CPU time: its first reading is zero and the next one must not be
    // smaller (a difference of two readings from two clocks panicked)
    let (first, second) = std::thread::spawn(|| {
        let first = cpu_now();
        let mut x = 0u64;
        for i in 0..20_000_000u64 {
            x = std::hint::black_box(x.wrapping_add(i).rotate_left(5));
        }
        std::hint::black_box(x);
        (first, cpu_now())
    })
    .join()
    .unwrap();
    assert!(second >= first, "{first:?} then {second:?}");
    // a file that holds only zeros is read as zero; whether that is a clock is decided by `cpu_now`
    // from a thread that has worked, once
    assert_eq!(schedstat_cpu("0 0 0\n"), Some(std::time::Duration::ZERO));
    assert_eq!(schedstat_cpu(""), None);
    assert_eq!(schedstat_cpu("12345 6 7\n"), Some(std::time::Duration::from_nanos(12345)));
}

// ── openapi-v3-1: a core YAML tag must not switch the memory check off ───────────────────────────

/// `text` with its title read as a YAML scalar of kind `tag` whose value does not fit the kind.
fn core_tagged_title(tag: &str, text: &str) -> String {
    let tagged = text.replacen("\"title\":\"t\"", &format!("\"title\": {tag} foo"), 1).replacen("title: t,", &format!("title: {tag} foo,"), 1);
    assert_ne!(tagged, text, "no title to tag");
    tagged
}

guarded_test!(a_core_yaml_tag_does_not_switch_the_memory_check_off, {
    // `title: !!int foo`: the YAML reader refuses `foo` as an integer before it reports any value,
    // while `oas3` asks for a string there and reads it. The walk then ended as "not measured" and
    // the parser took the file: nested `items` around 250,000 numbers (weight 1.0e9, 1.6 GB).
    let nested = nested_with_default(100, 250_000);
    // a large stack, so that a description that is wrongly accepted is a failed assertion here, not
    // a stack overflow of the parser
    std::thread::Builder::new()
        .stack_size(256 << 20)
        .spawn(move || {
            for tag in ["!!int", "!!bool", "!!float", "!!null", "!<tag:yaml.org,2002:int>"] {
                let text = core_tagged_title(tag, &nested);
                let imported = OpenApiAdapter::import_spec(&text);
                assert!(imported.as_ref().is_err_and(|e| e.contains("refused")), "{tag}: {:?}", imported.map(|o| o.len()));
            }
            // many empty path items behind the same title: 300,000 of them need 1.7 GB
            assert_refused("path items", &core_tagged_title("!!int", &yaml_empty_path_items(300_000)));
            // one list used 200 times through its alias
            assert_refused("aliases", &core_tagged_title("!!int", &yaml_alias_bomb(200, 100_000)));
        })
        .unwrap()
        .join()
        .unwrap();
});

guarded_test!(a_small_description_with_core_tags_still_imports, {
    let plain = spec_with(json!({ "type": "object", "properties": { "n": { "type": "integer" } } }), json!({}), json!([]));
    let plain_yaml = "openapi: 3.1.0\ninfo: {title: t, version: \"1\"}\npaths:\n  /a:\n    get:\n      responses:\n        '200': {description: ok}\n";
    for tag in ["!!int", "!!bool", "!!float", "!!null", "!<tag:yaml.org,2002:int>"] {
        let tagged = core_tagged_title(tag, &plain);
        let imported = OpenApiAdapter::import_spec(&tagged);
        assert!(imported.as_ref().is_ok_and(|ops| ops.len() == 1), "{tag}: {imported:?}");
        let in_version = plain_yaml.replacen("openapi: 3.1.0", &format!("openapi: {tag} 3.1.0"), 1);
        assert_eq!(OpenApiAdapter::import_spec(&in_version).is_ok(), oas3::from_yaml(&in_version).is_ok(), "{tag} in the version: {in_version}");
    }
    assert!(OpenApiAdapter::import_spec(&plain_yaml.replacen("openapi: 3.1.0", "openapi: !!float 3.1.0", 1)).is_ok());
});

/// A YAML description with `paths` holding `n` empty path items.
fn yaml_empty_path_items(n: usize) -> String {
    let items = (0..n).map(|i| format!("\"/p{i}\": {{}}")).collect::<Vec<_>>().join(", ");
    format!("openapi: 3.1.0\ninfo: {{title: t, version: \"1\"}}\npaths: {{{items}}}\n")
}

// ── openapi-v3-2: a tag on a key, a map or an item must not hide path items and callbacks ────────

guarded_test!(a_local_yaml_tag_does_not_hide_path_items_and_callbacks_from_the_count, {
    // each file is refused without a tag; 200,000 path items and 80,000 callbacks are over the
    // bound of 540,000 objects when counted at 3 and 7, and under it when a tag makes each count 1
    let items = (0..200_000).map(|i| format!("\"/p{i}\": {{}}")).collect::<Vec<_>>().join(", ");
    let tagged_items = (0..200_000).map(|i| format!("\"/p{i}\": !x {{}}")).collect::<Vec<_>>().join(", ");
    let callbacks = (0..80_000).map(|i| format!("c{i}: {{u: {{}}}}")).collect::<Vec<_>>().join(", ");
    let head = "openapi: 3.1.0\ninfo: {title: t, version: \"1\"}\n";
    let texts = [
        ("plain paths", format!("{head}paths: {{{items}}}\n")),
        ("tag on the key", format!("{head}!x paths: {{{items}}}\n")),
        ("tag on the map", format!("{head}paths: !x {{{items}}}\n")),
        ("tag on each item", format!("{head}paths: {{{tagged_items}}}\n")),
        ("tag on webhooks", format!("{head}paths: {{}}\nwebhooks: !x {{{items}}}\n")),
        ("tag on component path items", format!("{head}paths: {{}}\ncomponents: {{pathItems: !x {{{items}}}}}\n")),
        ("plain callbacks", format!("{head}paths: {{}}\ncomponents:\n  callbacks: {{{callbacks}}}\n")),
        ("tag on callbacks", format!("{head}paths: {{}}\ncomponents:\n  callbacks: !x {{{callbacks}}}\n")),
        ("tag on the callbacks key", format!("{head}paths: {{}}\ncomponents:\n  !x callbacks: {{{callbacks}}}\n")),
    ];
    std::thread::Builder::new()
        .stack_size(256 << 20)
        .spawn(move || {
            for (label, text) in &texts {
                assert_refused(label, text);
            }
        })
        .unwrap()
        .join()
        .unwrap();
    // a small description with the same tags imports as before
    let small = format!("{head}!x paths: !x {{\"/a\": !x {{get: {{responses: {{'200': {{description: ok}}}}}}}}}}\n");
    assert_eq!(OpenApiAdapter::import_spec(&small).unwrap().len(), 1);
});

// ── openapi-v3-3: weight and number of objects together ───────────────────────────────────────────

guarded_test!(a_description_that_uses_both_limits_in_large_part_is_refused, {
    // 432,000 empty schemas (0.80 of the object bound) and 6,000,000 numbers (0.88 of the weight
    // bound): each alone is accepted, and one file that holds both needed 2.3 GB
    let numbers = vec!["1"; 6_000_000].join(",");
    let all_of = vec!["{}"; 432_000].join(",");
    let both = format!(
        "{{\"openapi\":\"3.1.0\",\"info\":{{\"title\":\"t\",\"version\":\"1\"}},\"paths\":{{}},\"components\":{{\"schemas\":{{\"A\":{{\"allOf\":[{all_of}]}}}}}},\"x-a\":[{numbers}]}}"
    );
    let objects_only = both.replacen(&numbers, "1", 1);
    let weight_only = both.replacen(&all_of, "", 1);
    assert!(OpenApiAdapter::import_spec(&objects_only).is_ok(), "the objects alone are accepted");
    assert!(OpenApiAdapter::import_spec(&weight_only).is_ok(), "the weight alone is accepted");
    assert_refused("both", &both);
});

// ── openapi-v3-4: the server text is not copied for each operation before the allowance is asked ──

guarded_test!(a_long_document_server_is_not_copied_for_each_operation_before_the_allowance, {
    use evocrawl::protocol::openapi::MAX_COPIED_TEXT_BYTES;
    // 300 operations and a server of 1 MB: copying it twice for each operation allocates 600 MB, the
    // allowance of 32 MB asked first allocates that once
    let paths: serde_json::Map<String, Value> =
        (0..300).map(|i| (format!("/p{i:03}"), json!({ "get": { "responses": { "200": { "description": "ok" } } } }))).collect();
    let spec = json!({ "openapi": "3.1.0", "info": { "title": "t", "version": "1" },
        "servers": [{ "url": format!("https://h.example/{}", "a".repeat(1_000_000)) }], "paths": paths })
    .to_string();
    let (allocated, _) = import_cost(spec);
    assert!(allocated < MAX_COPIED_TEXT_BYTES + 100 * MB, "{allocated} bytes allocated");
});

guarded_test!(the_server_of_a_path_is_filled_once_for_all_its_operations, {
    // 100 path items share one server of 30,000 placeholders (90 KB) through a YAML alias, with 8
    // operations each: filling it at each operation allocates 800 times that, once for each path 100
    let ops = "get: {}, put: {}, post: {}, delete: {}, options: {}, head: {}, patch: {}, trace: {}";
    let mut text = format!(
        "openapi: 3.1.0\ninfo: {{title: t, version: \"1\"}}\nx-s: &s [{{url: \"{}\", variables: {{a: {{default: z}}}}}}]\npaths:\n",
        "{a}".repeat(30_000)
    );
    for i in 0..100 {
        text.push_str(&format!("  /p{i}: {{servers: *s, {ops}}}\n"));
    }
    let (allocated, _) = import_cost(text);
    // the YAML reader and `oas3` themselves allocate 45 MB for this text (measured); the old filling
    // 110 MB
    assert!(allocated < 80 * MB, "{allocated} bytes allocated");
});

// openapi-v4-2: the memory of a YAML text, whatever kind its values are, stays within the cost the
// bound assumes (`yaml_event_cost`: 300 bytes for each value, 3 for each byte of text). The text of
// each kind has one value kind in a list under `x-a`, at 1/16 of the bound (the model is linear in
// both terms, so the limit scales; `terminal.md` has the peaks at the bound itself).
guarded_test!(each_kind_of_yaml_value_stays_within_the_cost_the_bound_assumes, {
    use evocrawl::protocol::openapi::{yaml_event_cost, MAX_YAML_EVENT_COST};
    const HEAD: &str = "openapi: 3.1.0\ninfo: {title: t, version: \"1\"}\npaths: {}\n";
    let long = "a".repeat(100);
    let long_tag = format!("!<{}> a", "t".repeat(100));
    let list = |value: &str, n: usize| format!("{HEAD}x-a: [{}]\n", vec![value; n].join(","));
    type Kind<'a> = (&'static str, Box<dyn Fn(usize) -> String + 'a>);
    let kinds: Vec<Kind<'_>> = vec![
        ("number", Box::new(|n| list("1", n))),
        ("short string", Box::new(|n| list("\"a\"", n))),
        ("long string", Box::new(|n| list(&format!("\"{long}\""), n))),
        ("null", Box::new(|n| list("~", n))),
        ("empty list", Box::new(|n| list("[]", n))),
        ("short tag", Box::new(|n| list("!!str a", n))),
        ("long tag", Box::new(|n| list(&long_tag, n))),
        ("anchor", Box::new(|n| list("&abcdefghijklmnopqrstuvwxyz0123456789 a", n))),
        ("alias", Box::new(|n| format!("{HEAD}x-a: [&a 1,{}]\n", vec!["*a"; n].join(",")))),
        ("block list", Box::new(|n| format!("{HEAD}x-a:\n{}", "- a\n".repeat(n)))),
        ("keys and values", Box::new(|n| format!("{HEAD}x-a: {{{}}}\n", (0..n).map(|i| format!("k{i}: 1")).collect::<Vec<_>>().join(",")))),
        ("tagged keys", Box::new(|n| format!("{HEAD}x-a: {{{}}}\n", (0..n).map(|i| format!("!!str k{i}: a")).collect::<Vec<_>>().join(",")))),
        ("plain words", Box::new(|n| list("a b c d e f g", n))),
    ];
    let target = MAX_YAML_EVENT_COST / 16;
    for (name, make) in kinds {
        // the number of values that costs about `target`, from the cost of 1000 of them
        let per = (yaml_event_cost(&make(1000)) - yaml_event_cost(&make(0))) as f64 / 1000.0;
        let text = make((target as f64 / per) as usize);
        let modelled = yaml_event_cost(&text);
        let (_, peak) = import_cost_both(text);
        assert!(peak as u64 <= modelled, "{name}: the import held {peak} bytes, the model allows {modelled}");
    }
});

guarded_test!(a_yaml_text_over_the_bound_is_refused_without_reading_it, {
    use evocrawl::protocol::openapi::{yaml_event_cost, MAX_YAML_EVENT_COST};
    let text = format!("openapi: 3.1.0\npaths: {{}}\nx-a: [{}]\n", "\"a\",".repeat((MAX_YAML_EVENT_COST / 312) as usize + 1000));
    assert!(yaml_event_cost(&text) > MAX_YAML_EVENT_COST);
    let size = text.len();
    let (_, peak) = import_cost_both(text);
    // the text itself is held by the caller; the refusal allocates next to nothing
    assert!(peak < 8 * MB + size / 100, "{peak} bytes held to refuse a text of {size}");
});

// ── openapi-v4-3: paths that refer to one component of path items share one allowance ───────────

/// A description with `paths` paths that all refer to the component `c`, which is `item`.
fn refer_to_one_component(paths: usize, item: Value, components: Value, servers: Value) -> String {
    let refs: serde_json::Map<String, Value> = (0..paths).map(|i| (format!("/p{i}"), json!({ "$ref": "#/components/pathItems/c" }))).collect();
    let mut all = components.as_object().cloned().unwrap_or_default();
    all.insert("pathItems".into(), json!({ "c": item }));
    json!({ "openapi": "3.1.0", "info": { "title": "t", "version": "1" }, "servers": servers, "paths": refs, "components": all }).to_string()
}

guarded_test!(forty_nine_thousand_paths_that_refer_to_a_component_of_eight_operations_all_import, {
    let ops: serde_json::Map<String, Value> =
        ["get", "put", "post", "delete", "options", "head", "patch", "trace"].iter().map(|m| (m.to_string(), json!({ "deprecated": false }))).collect();
    let spec = refer_to_one_component(49_000, Value::Object(ops), json!({}), json!([{ "url": "http://127.0.0.1:1" }]));
    let imported = on_worker_stack(move || OpenApiAdapter::import_spec(&spec).expect("spec parses").len());
    assert_eq!(imported, 392_000);
});

guarded_test!(paths_that_refer_to_a_component_with_twenty_thousand_parameters_end_in_seconds, {
    let used = json!({ "$ref": "#/components/parameters/p" });
    let item = json!({ "get": { "parameters": vec![used; 20_000] } });
    let spec = refer_to_one_component(2_000, item, json!({ "parameters": { "p": { "name": "a", "in": "query" } } }), json!([{ "url": "/" }]));
    let (ops, cpu) = on_worker_stack(move || {
        let started = cpu_now();
        let ops = OpenApiAdapter::import_spec(&spec).expect("spec parses").len();
        let invariants = OpenApiAdapter::import_invariants(&spec).expect("spec parses").len();
        ((ops, invariants), cpu_now() - started)
    });
    // each use costs 20,001 units of 400,000: 19 fit
    assert!((1..=40).contains(&ops.0), "{} operations", ops.0);
    assert!(cpu < std::time::Duration::from_secs(20), "{cpu:?}");
});

guarded_test!(a_server_of_four_million_bytes_of_a_component_is_filled_once_for_all_its_paths, {
    let with_server = |url: String| {
        let item = json!({ "get": { "deprecated": false }, "servers": [{ "url": url }] });
        refer_to_one_component(100_000, item, json!({}), json!([{ "url": "http://127.0.0.1:1" }]))
    };
    let started = cpu_now();
    // the same file with a short server: what the parse of 100,000 path items needs on its own
    let (plain, _) = import_cost(with_server("http://127.0.0.1:1/s".to_string()));
    let (allocated, _) = import_cost(with_server(format!("http://127.0.0.1:1/{}", "s".repeat(4_000_000))));
    let cpu = cpu_now() - started;
    // each use costs 15,627 units of 400,000, so 25 fit: the server text is copied for them at most
    // as far as the allowance of copied text pays, and filled once; filled for each path it would
    // allocate 400 GB
    assert!(allocated < plain + 200 * MB, "{allocated} bytes allocated, {plain} for a short server");
    assert!(cpu < std::time::Duration::from_secs(60), "{cpu:?}");
});

// openapi-v4-3 (the same family): a path is copied into each of its operations, and again by fusion
// (the key, the path it came from), so the text of the paths of all operations is limited.
guarded_test!(long_paths_are_copied_into_their_operations_only_as_far_as_the_path_allowance_pays, {
    use evocrawl::protocol::openapi::MAX_OPERATION_PATH_BYTES;
    // ten paths of 4 MB, eight operations each: 320 MB of path text in the operations
    let path_bytes = 4_000_000;
    let all: serde_json::Map<String, Value> = ["get", "put", "post", "delete", "options", "head", "patch", "trace"]
        .iter()
        .map(|m| (m.to_string(), json!({})))
        .collect();
    let paths: serde_json::Map<String, Value> = (0..10).map(|i| (format!("/{i}{}", "p".repeat(path_bytes)), Value::Object(all.clone()))).collect();
    let spec = json!({ "openapi": "3.1.0", "info": { "title": "t", "version": "1" }, "paths": paths }).to_string();
    let (ops, allocated) = {
        let text = spec.clone();
        let (allocated, _) = import_cost(text);
        (on_worker_stack(move || OpenApiAdapter::import_spec(&spec).expect("spec parses")), allocated)
    };
    let path_text: usize = ops.iter().map(|o| o.path.len()).sum();
    const { assert!(MAX_OPERATION_PATH_BYTES <= 128 << 20) };
    assert!(!ops.is_empty(), "the first paths that fit are imported");
    assert!(path_text <= MAX_OPERATION_PATH_BYTES, "{path_text} bytes of path text in the operations");
    // reading 40 MB of text twice, and the operations that fit
    assert!(allocated < 600 * MB, "{allocated} bytes allocated");
});
