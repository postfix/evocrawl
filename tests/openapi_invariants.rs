//! v11.0 P66 BIZLOGIC-02 — OpenAPI spec-derived invariant threading tests (net-free parse).
//!
//! Asserts that `OpenApiAdapter::import_invariants` threads the `oas3` Rust-named facets
//! (`minimum`/`maximum`/`exclusive_minimum`/`exclusive_maximum`/`multiple_of`/`enum_values`) into
//! `DeclaredInvariant`s with `source: SpecDerived`, AND that `import_spec` populates the additive
//! `RestOperation.request_body_schema` carrier (unblocks P68 cross-field). Net-free parse tests.
//!
//!   cargo test --features bizlogic --test openapi_invariants
#![cfg(feature = "bizlogic")]

use evocrawl::protocol::openapi::OpenApiAdapter;
use evocrawl::surface::{InvariantKind, InvariantSource};

/// A spec whose `/orders` POST body has a `quantity` integer field with min=0, max=100,
/// multipleOf=5 + a `status` enum field; AND a `?since` query param with min=0.
const SPEC_WITH_FACETS: &str = r#"{
  "openapi": "3.1.0",
  "info": { "title": "facets", "version": "1.0.0" },
  "paths": {
    "/orders": {
      "post": {
        "parameters": [
          { "name": "since", "in": "query", "schema": { "type": "integer", "minimum": 0 } }
        ],
        "requestBody": {
          "content": {
            "application/json": {
              "schema": {
                "type": "object",
                "required": ["quantity"],
                "properties": {
                  "quantity": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": 100,
                    "multipleOf": 5
                  },
                  "status": {
                    "type": "string",
                    "enum": ["pending","shipped","cancelled"]
                  }
                }
              }
            }
          }
        },
        "responses": { "201": { "description": "created" } }
      }
    }
  }
}"#;

#[test]
fn threads_spec_derived_numeric_bounds_from_body_field() {
    let invs = OpenApiAdapter::import_invariants(SPEC_WITH_FACETS).unwrap();
    let nb = invs
        .iter()
        .find(|i| i.field == "body.quantity" && i.kind == InvariantKind::NumericBounds)
        .expect("body.quantity NumericBounds invariant");
    assert_eq!(nb.source, InvariantSource::SpecDerived);
    assert_eq!(nb.method, "POST");
    assert_eq!(nb.path, "/orders");
    let c = nb.constraint.as_object().unwrap();
    assert_eq!(c.get("min").and_then(|v| v.as_str()), Some("0"));
    assert_eq!(c.get("max").and_then(|v| v.as_str()), Some("100"));
    assert_eq!(c.get("multipleOf").and_then(|v| v.as_str()), Some("5"));
}

#[test]
fn threads_spec_derived_non_negative_from_minimum_zero() {
    let invs = OpenApiAdapter::import_invariants(SPEC_WITH_FACETS).unwrap();
    let nn = invs
        .iter()
        .find(|i| i.field == "body.quantity" && i.kind == InvariantKind::NonNegative)
        .expect("body.quantity NonNegative invariant (min=0 ⇒ non-negative)");
    assert_eq!(nn.source, InvariantSource::SpecDerived);
}

#[test]
fn threads_spec_derived_enum_allowlist_from_enum_values() {
    let invs = OpenApiAdapter::import_invariants(SPEC_WITH_FACETS).unwrap();
    let en = invs
        .iter()
        .find(|i| i.field == "body.status" && i.kind == InvariantKind::EnumOrRole)
        .expect("body.status EnumOrRole invariant");
    let allowed = en.constraint.get("allowed").unwrap().as_array().unwrap();
    let strs: Vec<&str> = allowed.iter().filter_map(|v| v.as_str()).collect();
    assert!(strs.contains(&"pending"));
    assert!(strs.contains(&"shipped"));
    assert!(strs.contains(&"cancelled"));
}

#[test]
fn threads_spec_derived_numeric_bounds_from_query_param() {
    let invs = OpenApiAdapter::import_invariants(SPEC_WITH_FACETS).unwrap();
    let q = invs
        .iter()
        .find(|i| i.field == "since" && i.kind == InvariantKind::NumericBounds)
        .expect("`since` query param NumericBounds invariant");
    assert_eq!(q.constraint.get("min").and_then(|v| v.as_str()), Some("0"));
}

#[test]
fn no_facets_yields_no_invariants_unavailable_path() {
    // A spec with no min/max/enum facets ⇒ zero spec-derived invariants (BIZLOGIC-08 Unavailable
    // path proof — the family stays Unavailable when no source supplies constraints).
    let bare = r#"{
        "openapi":"3.1.0",
        "info":{"title":"bare","version":"1.0.0"},
        "paths":{"/x":{"get":{"responses":{"200":{"description":"ok"}}}}}
    }"#;
    let invs = OpenApiAdapter::import_invariants(bare).unwrap();
    assert!(invs.is_empty(), "no facets ⇒ no invariants; got {invs:?}");
}

#[test]
fn import_spec_threads_body_schema_carrier_for_p68() {
    // The body ObjectSchema threads onto RestOperation.request_body_schema (additive carrier for
    // P68 cross-field). Skipped-when-None ⇒ byte-stable for non-body ops.
    let ops = OpenApiAdapter::import_spec(SPEC_WITH_FACETS).unwrap();
    let post = ops
        .iter()
        .find(|o| o.method == "POST" && o.path == "/orders")
        .expect("POST /orders");
    let body = post
        .request_body_schema
        .as_ref()
        .expect("request_body_schema populated for the body op");
    assert_eq!(body.field_type, "object");
    let qty = body
        .properties
        .get("quantity")
        .expect("quantity property threaded");
    assert_eq!(qty.field_type, "integer");
    assert_eq!(qty.min.as_deref(), Some("0"));
    assert_eq!(qty.max.as_deref(), Some("100"));
    assert_eq!(qty.multiple_of.as_deref(), Some("5"));
    assert!(qty.required, "quantity is in the parent's `required` list");
    let status = body.properties.get("status").expect("status threaded");
    assert_eq!(status.field_type, "string");
    assert_eq!(status.enum_values.len(), 3);
}

#[test]
fn import_spec_body_schema_none_when_no_body_unblocks_unavailable_for_p68() {
    // A GET op has no body ⇒ request_body_schema is None (P68 cross-field stays Unavailable).
    let bare = r#"{
        "openapi":"3.1.0",
        "info":{"title":"bare","version":"1.0.0"},
        "paths":{"/x":{"get":{"responses":{"200":{"description":"ok"}}}}}
    }"#;
    let ops = OpenApiAdapter::import_spec(bare).unwrap();
    let get = ops.iter().find(|o| o.method == "GET").unwrap();
    assert!(get.request_body_schema.is_none());
}

#[test]
fn output_is_deterministic_across_runs() {
    let a = OpenApiAdapter::import_invariants(SPEC_WITH_FACETS).unwrap();
    let b = OpenApiAdapter::import_invariants(SPEC_WITH_FACETS).unwrap();
    assert_eq!(a, b, "spec-derived output must be deterministic (sorted)");
}
