//! v11.0 P66 BIZLOGIC-01 — user-declaration JSON parser tests (net-free parse).
//!
//! Covers all 5 invariant kinds + the rejection paths (invalid declarations NEVER silently drop).
//!
//!   cargo test --features bizlogic --test bizlogic_declarations
#![cfg(feature = "bizlogic")]

use evocrawl::detect::bizlogic::parse_declarations;
use evocrawl::surface::{InvariantKind, InvariantSource};

fn body() -> &'static str {
    // 5 invariants, one per kind.
    r#"{
        "invariants": [
            {"method":"post","path":"/orders","field":"quantity","kind":"numeric-bounds",
             "min":0,"max":100,"exclusiveMax":100,"multipleOf":5},
            {"method":"POST","path":"/orders","field":"amount","kind":"non-negative"},
            {"method":"POST","path":"/users","field":"role","kind":"enum-allowlist",
             "allowed":["admin","user","guest"]},
            {"method":"POST","path":"/admin","field":"actor","kind":"role-gated","roles":["admin"]},
            {"method":"POST","path":"/orders","field":"totalPrice","kind":"cross-field",
             "relation":"quantity * unitPrice == totalPrice"}
        ]
    }"#
}

#[test]
fn parses_all_five_kinds() {
    let invs = parse_declarations(body()).unwrap();
    assert_eq!(invs.len(), 5);
    // method uppercased.
    assert!(invs.iter().all(|i| i.method == "POST"));
    // Deterministic sort: same (method, path, field) groups; cross-field ranks after numeric.
    let kinds: Vec<InvariantKind> = invs.iter().map(|i| i.kind.clone()).collect();
    use InvariantKind::*;
    assert!(kinds.contains(&NumericBounds));
    assert!(kinds.contains(&NonNegative));
    assert!(kinds.contains(&EnumOrRole));
    assert!(kinds.contains(&CrossField));
}

#[test]
fn numeric_bounds_carries_facet_payload_as_strings() {
    let invs = parse_declarations(body()).unwrap();
    let nb = invs.iter().find(|i| i.kind == InvariantKind::NumericBounds).unwrap();
    assert_eq!(nb.field, "quantity");
    let c = nb.constraint.as_object().unwrap();
    assert_eq!(c.get("min").and_then(|v| v.as_str()), Some("0"));
    assert_eq!(c.get("max").and_then(|v| v.as_str()), Some("100"));
    assert_eq!(c.get("exclusiveMax").and_then(|v| v.as_str()), Some("100"));
    assert_eq!(c.get("multipleOf").and_then(|v| v.as_str()), Some("5"));
    // Authoring text preserved exactly (RT:dec-precision-bridge — declared invariants are exact).
    assert_eq!(c.get("exclusiveMin"), None);
}

#[test]
fn numeric_bounds_accepts_numeric_string_form_too() {
    // A user may write `"min": "0"` (string) — preserved as authoring text. Surface authoring errors
    // (non-numeric strings) with a clear rejection (see rejection tests below).
    let json = r#"{"invariants":[
        {"method":"POST","path":"/x","field":"f","kind":"numeric-bounds","min":"12.5"}
    ]}"#;
    let invs = parse_declarations(json).unwrap();
    assert_eq!(invs[0].constraint.get("min").and_then(|v| v.as_str()), Some("12.5"));
}

#[test]
fn non_negative_has_empty_constraint() {
    let invs = parse_declarations(body()).unwrap();
    let nn = invs.iter().find(|i| i.kind == InvariantKind::NonNegative).unwrap();
    assert_eq!(nn.field, "amount");
    assert!(nn.constraint.as_object().unwrap().is_empty());
}

#[test]
fn enum_allowlist_carries_allowed_array() {
    let invs = parse_declarations(body()).unwrap();
    // Both enum-allowlist and role-gated map to EnumOrRole; disambiguate by constraint key.
    let allowed_inv = invs
        .iter()
        .find(|i| i.kind == InvariantKind::EnumOrRole && i.constraint.get("allowed").is_some())
        .unwrap();
    let arr = allowed_inv.constraint.get("allowed").unwrap().as_array().unwrap();
    let strs: Vec<&str> = arr.iter().filter_map(|v| v.as_str()).collect();
    assert_eq!(strs, vec!["admin", "user", "guest"]);
}

#[test]
fn role_gated_carries_roles_array() {
    let invs = parse_declarations(body()).unwrap();
    let roles_inv = invs
        .iter()
        .find(|i| i.kind == InvariantKind::EnumOrRole && i.constraint.get("roles").is_some())
        .unwrap();
    let arr = roles_inv.constraint.get("roles").unwrap().as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0].as_str(), Some("admin"));
}

#[test]
fn cross_field_carries_relation_string() {
    let invs = parse_declarations(body()).unwrap();
    let cf = invs.iter().find(|i| i.kind == InvariantKind::CrossField).unwrap();
    assert_eq!(
        cf.constraint.get("relation").and_then(|v| v.as_str()),
        Some("quantity * unitPrice == totalPrice")
    );
}

#[test]
fn source_is_always_declared_regardless_of_user_input() {
    // Provenance honesty: the user cannot forge `source`. The parser STAMPS `Declared` and ignores
    // any user-supplied `source` field. (BIZLOGIC-08 spine.)
    let json = r#"{"invariants":[
        {"method":"POST","path":"/x","field":"f","kind":"non-negative","source":"SpecDerived"},
        {"method":"POST","path":"/x","field":"g","kind":"non-negative","source":"Inferred"}
    ]}"#;
    let invs = parse_declarations(json).unwrap();
    for inv in &invs {
        assert_eq!(inv.source, InvariantSource::Declared);
    }
}

#[test]
fn output_is_deterministic_sorted() {
    let a = parse_declarations(body()).unwrap();
    let b = parse_declarations(body()).unwrap();
    assert_eq!(a, b);
    // Order: by (method, path, field, kind_rank).
    assert_eq!(a[0].path, "/admin"); // admin < orders < users alphabetically
}

// ── rejection paths (BIZLOGIC-01: invalid declarations NEVER silently drop) ──────────────────

#[test]
fn rejects_unknown_kind() {
    let json = r#"{"invariants":[
        {"method":"POST","path":"/x","field":"f","kind":"bogus"}
    ]}"#;
    let err = parse_declarations(json).unwrap_err();
    assert!(err.0.contains("unknown `kind`"), "got: {}", err.0);
}

#[test]
fn rejects_cross_field_without_relation() {
    let json = r#"{"invariants":[
        {"method":"POST","path":"/x","field":"f","kind":"cross-field"}
    ]}"#;
    let err = parse_declarations(json).unwrap_err();
    assert!(err.0.contains("relation"), "got: {}", err.0);
}

#[test]
fn rejects_numeric_bounds_with_no_facets() {
    let json = r#"{"invariants":[
        {"method":"POST","path":"/x","field":"f","kind":"numeric-bounds"}
    ]}"#;
    let err = parse_declarations(json).unwrap_err();
    assert!(err.0.contains("numeric-bounds"), "got: {}", err.0);
}

#[test]
fn rejects_enum_allowlist_with_empty_or_missing_allowed() {
    let missing = r#"{"invariants":[
        {"method":"POST","path":"/x","field":"f","kind":"enum-allowlist"}
    ]}"#;
    let err = parse_declarations(missing).unwrap_err();
    assert!(err.0.contains("`allowed`"), "got: {}", err.0);

    let empty = r#"{"invariants":[
        {"method":"POST","path":"/x","field":"f","kind":"enum-allowlist","allowed":[]}
    ]}"#;
    let err = parse_declarations(empty).unwrap_err();
    assert!(err.0.contains("NON-empty"), "got: {}", err.0);
}

#[test]
fn rejects_role_gated_with_empty_or_missing_roles() {
    let missing = r#"{"invariants":[
        {"method":"POST","path":"/x","field":"f","kind":"role-gated"}
    ]}"#;
    let err = parse_declarations(missing).unwrap_err();
    assert!(err.0.contains("`roles`"), "got: {}", err.0);
}

#[test]
fn rejects_missing_method_path_or_field() {
    let missing_method = r#"{"invariants":[{"path":"/x","field":"f","kind":"non-negative"}]}"#;
    let err = parse_declarations(missing_method).unwrap_err();
    assert!(err.0.contains("`method`"), "got: {}", err.0);

    let missing_path = r#"{"invariants":[{"method":"POST","field":"f","kind":"non-negative"}]}"#;
    let err = parse_declarations(missing_path).unwrap_err();
    assert!(err.0.contains("`path`"), "got: {}", err.0);

    let missing_field = r#"{"invariants":[{"method":"POST","path":"/x","kind":"non-negative"}]}"#;
    let err = parse_declarations(missing_field).unwrap_err();
    assert!(err.0.contains("`field`"), "got: {}", err.0);
}

#[test]
fn rejects_malformed_json() {
    let err = parse_declarations("{not json").unwrap_err();
    assert!(err.0.contains("invalid JSON"), "got: {}", err.0);
}

#[test]
fn rejects_missing_top_level_invariants_key() {
    let err = parse_declarations(r#"{"foo":[]}"#).unwrap_err();
    assert!(err.0.contains("missing top-level `invariants`"), "got: {}", err.0);
}

#[test]
fn rejects_invariants_not_an_array() {
    let err = parse_declarations(r#"{"invariants":"not an array"}"#).unwrap_err();
    assert!(err.0.contains("must be an array"), "got: {}", err.0);
}

#[test]
fn rejects_non_numeric_min_value() {
    let json = r#"{"invariants":[
        {"method":"POST","path":"/x","field":"f","kind":"numeric-bounds","min":"abc"}
    ]}"#;
    let err = parse_declarations(json).unwrap_err();
    assert!(err.0.contains("not numeric"), "got: {}", err.0);
}
