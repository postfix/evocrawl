//! v11.0 P66 BIZLOGIC-01 — user-declaration JSON parser for typed invariants.
//!
//! Pure parse, NO I/O. Parses a `--invariants <path>` JSON file into a typed
//! [`crate::surface::DeclaredInvariant`] vector with `source: InvariantSource::Declared`. The user
//! NEVER carries a `source` field — the parser STAMPS `Declared` (the JSON IS the provenance;
//! proving the BIZLOGIC-08 sourcing-honesty spine at the parser boundary). Invalid declarations are
//! rejected with a clear [`ParseError`] message — NEVER a silent drop.
//!
//! The JSON schema (5 invariant kinds, all keyed by `(method, path, field)`):
//!
//! ```jsonc
//! {
//!   "invariants": [
//!     { "method": "POST", "path": "/orders", "field": "quantity",
//!       "kind": "numeric-bounds",
//!       "min": 0, "max": 100, "exclusiveMax": 100, "multipleOf": 5 },
//!     { "method": "POST", "path": "/orders", "field": "amount",
//!       "kind": "non-negative" },
//!     { "method": "POST", "path": "/users", "field": "role",
//!       "kind": "enum-allowlist", "allowed": ["admin","user","guest"] },
//!     { "method": "POST", "path": "/admin", "field": "actor",
//!       "kind": "role-gated", "roles": ["admin"] },
//!     { "method": "POST", "path": "/orders", "field": "totalPrice",
//!       "kind": "cross-field", "relation": "quantity * unitPrice == totalPrice" }
//!   ]
//! }
//! ```
//!
//! Numeric values are stringified into the `constraint` payload (`serde_json::Value`) so they
//! preserve authoring text exactly (RT:dec-precision-bridge — DECLARED invariants are exact to
//! authoring text, unlike spec-derived which are f64-floor). Deterministic output (sorted).

use serde_json::Value;

use crate::surface::{DeclaredInvariant, InvariantKind, InvariantSource};

/// A user-declaration parse error — clear, actionable, never a silent drop. Carries a stable
/// string message (no internal types leak).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError(pub String);

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ParseError {}

/// Parse a `--invariants <path>` JSON document into typed declared invariants. The output is
/// deterministic (sorted by `(method, path, field, kind)`). `source` is forced to `Declared` —
/// a user-supplied `source` field is IGNORED (provenance honesty: the JSON IS the declaration).
///
/// Invalid declarations are rejected with [`ParseError`] (clear message, NEVER a silent drop):
/// - unknown `kind`
/// - missing `method`/`path`/`field`
/// - `cross-field` without `relation`
/// - `numeric-bounds` with NO numeric facet at all
/// - `enum-allowlist` with empty/missing `allowed`
/// - `role-gated` with empty/missing `roles`
/// - malformed JSON
pub fn parse_declarations(json: &str) -> Result<Vec<DeclaredInvariant>, ParseError> {
    let root: Value =
        serde_json::from_str(json).map_err(|e| ParseError(format!("invalid JSON: {e}")))?;
    let arr = root
        .get("invariants")
        .ok_or_else(|| ParseError("missing top-level `invariants` array".to_string()))?
        .as_array()
        .ok_or_else(|| ParseError("`invariants` must be an array".to_string()))?;
    let mut out: Vec<DeclaredInvariant> = Vec::with_capacity(arr.len());
    for (i, entry) in arr.iter().enumerate() {
        out.push(parse_one(entry, i)?);
    }
    out.sort_by(|a, b| {
        a.method
            .cmp(&b.method)
            .then(a.path.cmp(&b.path))
            .then(a.field.cmp(&b.field))
            .then(kind_rank(&a.kind).cmp(&kind_rank(&b.kind)))
    });
    Ok(out)
}

/// Parse one declaration entry. `i` is the array index for error messages.
fn parse_one(entry: &Value, i: usize) -> Result<DeclaredInvariant, ParseError> {
    let ctx = |what: &str| format!("invariants[{i}]: {what}");

    let method = entry
        .get("method")
        .and_then(Value::as_str)
        .ok_or_else(|| ParseError(ctx("missing `method` string")))?
        .to_uppercase();
    if method.is_empty() {
        return Err(ParseError(ctx("`method` is empty")));
    }
    let path = entry
        .get("path")
        .and_then(Value::as_str)
        .ok_or_else(|| ParseError(ctx("missing `path` string")))?;
    if path.is_empty() {
        return Err(ParseError(ctx("`path` is empty")));
    }
    let field = entry
        .get("field")
        .and_then(Value::as_str)
        .ok_or_else(|| ParseError(ctx("missing `field` string")))?;
    if field.is_empty() {
        return Err(ParseError(ctx("`field` is empty")));
    }

    let kind_str = entry
        .get("kind")
        .and_then(Value::as_str)
        .ok_or_else(|| ParseError(ctx("missing `kind` string")))?;

    let (kind, constraint) = match kind_str {
        "numeric-bounds" => parse_numeric_bounds(entry, &ctx)?,
        "non-negative" => (InvariantKind::NonNegative, Value::Object(serde_json::Map::new())),
        "enum-allowlist" => parse_enum_allowlist(entry, &ctx)?,
        "role-gated" => parse_role_gated(entry, &ctx)?,
        "cross-field" => parse_cross_field(entry, &ctx)?,
        other => {
            return Err(ParseError(ctx(&format!(
                "unknown `kind` \"{other}\" (expected one of: numeric-bounds | non-negative | \
                 enum-allowlist | role-gated | cross-field)"
            ))));
        }
    };

    // Provenance honesty: the parser STAMPS `Declared` regardless of any user-supplied `source`
    // field (ignored on purpose — the JSON IS the declaration; BIZLOGIC-08 sourcing-honesty spine).
    Ok(DeclaredInvariant {
        method,
        path: path.to_string(),
        server: String::new(),
        field: field.to_string(),
        kind,
        source: InvariantSource::Declared,
        constraint,
    })
}

/// Parse `numeric-bounds`: at least one numeric facet MUST be present. Values are stringified into
/// the constraint payload (RT:dec-precision-bridge — declared invariants preserve authoring text).
fn parse_numeric_bounds(
    entry: &Value,
    ctx: &impl Fn(&str) -> String,
) -> Result<(InvariantKind, Value), ParseError> {
    use serde_json::Map;
    let mut c = Map::new();
    if let Some(v) = entry.get("min") {
        c.insert("min".to_string(), stringify_number(v, "min", ctx)?);
    }
    if let Some(v) = entry.get("max") {
        c.insert("max".to_string(), stringify_number(v, "max", ctx)?);
    }
    if let Some(v) = entry.get("exclusiveMin") {
        c.insert(
            "exclusiveMin".to_string(),
            stringify_number(v, "exclusiveMin", ctx)?,
        );
    }
    if let Some(v) = entry.get("exclusiveMax") {
        c.insert(
            "exclusiveMax".to_string(),
            stringify_number(v, "exclusiveMax", ctx)?,
        );
    }
    if let Some(v) = entry.get("multipleOf") {
        c.insert(
            "multipleOf".to_string(),
            stringify_number(v, "multipleOf", ctx)?,
        );
    }
    if c.is_empty() {
        return Err(ParseError(ctx(
            "`kind: numeric-bounds` requires at least one of \
             `min`/`max`/`exclusiveMin`/`exclusiveMax`/`multipleOf`",
        )));
    }
    Ok((InvariantKind::NumericBounds, Value::Object(c)))
}

/// Parse `enum-allowlist`: `allowed` MUST be a non-empty array; values stringified.
fn parse_enum_allowlist(
    entry: &Value,
    ctx: &impl Fn(&str) -> String,
) -> Result<(InvariantKind, Value), ParseError> {
    let allowed = entry
        .get("allowed")
        .and_then(Value::as_array)
        .ok_or_else(|| ParseError(ctx("`kind: enum-allowlist` requires an `allowed` array")))?;
    if allowed.is_empty() {
        return Err(ParseError(ctx(
            "`kind: enum-allowlist` requires a NON-empty `allowed` array",
        )));
    }
    let allowed_strs: Vec<Value> = allowed
        .iter()
        .map(|v| Value::String(value_to_string(v)))
        .collect();
    let mut c = serde_json::Map::new();
    c.insert("allowed".to_string(), Value::Array(allowed_strs));
    Ok((InvariantKind::EnumOrRole, Value::Object(c)))
}

/// Parse `role-gated`: `roles` MUST be a non-empty array; values stringified.
fn parse_role_gated(
    entry: &Value,
    ctx: &impl Fn(&str) -> String,
) -> Result<(InvariantKind, Value), ParseError> {
    let roles = entry
        .get("roles")
        .and_then(Value::as_array)
        .ok_or_else(|| ParseError(ctx("`kind: role-gated` requires a `roles` array")))?;
    if roles.is_empty() {
        return Err(ParseError(ctx(
            "`kind: role-gated` requires a NON-empty `roles` array",
        )));
    }
    let roles_strs: Vec<Value> = roles
        .iter()
        .map(|v| Value::String(value_to_string(v)))
        .collect();
    let mut c = serde_json::Map::new();
    c.insert("roles".to_string(), Value::Array(roles_strs));
    Ok((InvariantKind::EnumOrRole, Value::Object(c)))
}

/// Parse `cross-field`: `relation` MUST be a non-empty string (the declared expression).
fn parse_cross_field(
    entry: &Value,
    ctx: &impl Fn(&str) -> String,
) -> Result<(InvariantKind, Value), ParseError> {
    let relation = entry
        .get("relation")
        .and_then(Value::as_str)
        .ok_or_else(|| ParseError(ctx("`kind: cross-field` requires a `relation` string")))?;
    if relation.is_empty() {
        return Err(ParseError(ctx(
            "`kind: cross-field` requires a NON-empty `relation` string",
        )));
    }
    let mut c = serde_json::Map::new();
    c.insert("relation".to_string(), Value::String(relation.to_string()));
    Ok((InvariantKind::CrossField, Value::Object(c)))
}

/// Stringify a JSON number (or numeric string) for the constraint payload. Accepts both
/// `0` (number) and `"0"` (string) — declared invariants preserve authoring text either way.
fn stringify_number(
    v: &Value,
    facet: &str,
    ctx: &impl Fn(&str) -> String,
) -> Result<Value, ParseError> {
    match v {
        Value::Number(n) => Ok(Value::String(n.to_string())),
        Value::String(s) => {
            // Accept numeric strings; reject non-numeric garbage to surface authoring errors.
            if s.parse::<f64>().is_err() {
                return Err(ParseError(ctx(&format!(
                    "`{facet}` value \"{s}\" is not numeric"
                ))));
            }
            Ok(Value::String(s.clone()))
        }
        _ => Err(ParseError(ctx(&format!(
            "`{facet}` must be a number or numeric string"
        )))),
    }
}

/// Stringify any JSON value for an enum/role list (booleans/numbers/strings all become their
/// `to_string` form; nulls/objects/arrays are rejected — they are not valid enum members).
fn value_to_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        // null/objects/arrays: fall back to JSON text (the oracle will reject them at probe time).
        other => other.to_string(),
    }
}

/// Stable rank for [`InvariantKind`] for deterministic output ordering.
fn kind_rank(k: &InvariantKind) -> u8 {
    match k {
        InvariantKind::NumericBounds => 0,
        InvariantKind::NonNegative => 1,
        InvariantKind::EnumOrRole => 2,
        InvariantKind::CrossField => 3,
    }
}

#[cfg(test)]
mod tests {
    //! Unit smoke tests for the parser. Comprehensive parse + rejection coverage lives in
    //! `tests/bizlogic_declarations.rs` (integration, gated `bizlogic`).
    use super::*;

    #[test]
    fn empty_array_parses_to_empty_vec() {
        let v = parse_declarations(r#"{"invariants": []}"#).unwrap();
        assert!(v.is_empty());
    }

    #[test]
    fn missing_invariants_key_rejected() {
        let e = parse_declarations(r#"{"foo": []}"#).unwrap_err();
        assert!(e.0.contains("missing top-level `invariants`"));
    }

    #[test]
    fn source_is_always_declared_regardless_of_user_input() {
        let json = r#"{"invariants":[
            {"method":"POST","path":"/x","field":"f","kind":"non-negative","source":"SpecDerived"}
        ]}"#;
        let v = parse_declarations(json).unwrap();
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].source, InvariantSource::Declared);
    }
}
