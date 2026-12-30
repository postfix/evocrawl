//! Protocol-plane candidate synthesis + honest plane coverage (INJ-05, [RT:M5], v7.0).
//!
//! The v6-recovered protocol surface (JSON bodies, GraphQL operations, WebSocket endpoints) is all
//! `proto`-gated. So the injection families reach it only when `proto` is ALSO compiled. This module
//! makes that honest, not hidden:
//!
//! - **`all(inject, proto)`** — [`synthesize_protocol_candidates`] turns recovered GraphQL `query`
//!   operations into [`Locus::JsonBody`] candidates (executed later via the read-classified JSON door
//!   [`crate::detect::harness::Harness::inject_json_read`]); WebSocket exercise is reported
//!   `PolicyBlocked` by default (a WS frame is write-ish egress needing `allow_destructive`, via
//!   [`crate::detect::harness::Harness::ws_send`]). OpenAPI-recovered GETs already fold into
//!   `surface.pages` (`openapi.rs`), so they are reached for FREE by any family's `candidates()` over
//!   pages — no synthesis needed; [`openapi_pages_reachable`] evidences it.
//! - **`inject` without `proto`** — [`protocol_plane_coverage`] reports the JSON-body / REST /
//!   GraphQL / WS planes as `Unavailable` (feature absent) — never `NotObserved`, never omitted
//!   (OUT-10). The inject-only build compiles with NO missing symbol (this fn is `inject`-gated; the
//!   synthesis fn is `all(inject,proto)`-gated and simply absent).

use super::coverage::FamilyCoverage;
use crate::capability::CapabilityStatus;

/// The four protocol injection planes reported in the coverage table (INJ-05 / OUT-10), fixed order.
pub const PROTOCOL_PLANES: &[&str] = &["json_body", "rest_openapi", "graphql", "websocket"];

/// Honest per-plane coverage for the protocol injection surface (INJ-05, [RT:M5]).
///
/// Under `proto` the planes are reachable (JSON body + GraphQL via the JSON door; REST via
/// surface.pages; WS `PolicyBlocked` by default). Without `proto` every plane is `Unavailable`
/// (feature absent) — present in the table, never `NotObserved`, never omitted (OUT-10).
pub fn protocol_plane_coverage() -> Vec<FamilyCoverage> {
    #[cfg(feature = "proto")]
    {
        vec![
            FamilyCoverage::new(
                "json_body",
                CapabilityStatus::NotObserved,
                "JSON-body injection reachable via the read-classified JSON door (proto on); the rows of the injection families say what was sent",
            ),
            FamilyCoverage::new(
                "rest_openapi",
                CapabilityStatus::NotObserved,
                "OpenAPI-recovered GETs fold into surface.pages and are reached by family candidates() (proto on); the rows of the injection families say what was sent",
            ),
            FamilyCoverage::new(
                "graphql",
                CapabilityStatus::NotObserved,
                "GraphQL query operations with a free-text argument are synthesized into JSON-body candidates, the argument bound to a declared variable (proto on); the rows of the injection families say what was sent",
            ),
            FamilyCoverage::new(
                "websocket",
                CapabilityStatus::PolicyBlocked,
                "WS injection exercise requires allow_destructive (a WS frame is write-ish egress); blocked by default",
            ),
        ]
    }
    #[cfg(not(feature = "proto"))]
    {
        PROTOCOL_PLANES
            .iter()
            .map(|&plane| {
                FamilyCoverage::new(
                    plane,
                    CapabilityStatus::Unavailable,
                    "proto feature not enabled in this build — protocol injection plane unavailable",
                )
            })
            .collect()
    }
}

/// What became of the recovered GraphQL query operations: the candidates, the operations that could
/// not be sent (named, with the reason), and the operations that have no argument to inject into.
#[cfg(feature = "proto")]
#[derive(Debug, Default)]
pub struct GraphqlPlan {
    pub candidates: Vec<crate::detect::candidate::Candidate>,
    /// `(operation, reason)`: an operation with a free-text argument that was not sent.
    pub not_sent: Vec<(String, String)>,
    /// Query operations with no free-text argument (none at all, or only `Int`, `Float`, `Boolean`).
    pub without_text_argument: Vec<String>,
    /// How many query operations gave at least one candidate.
    pub operations_sent: usize,
}

/// A GraphQL name: `[_A-Za-z][_0-9A-Za-z]*`, and not one of the reserved `__` names. The names of
/// operations, arguments and types come from the target; only a valid name goes into a query.
#[cfg(feature = "proto")]
fn is_name(text: &str) -> bool {
    let mut chars = text.chars();
    chars.next().is_some_and(|c| c == '_' || c.is_ascii_alphabetic())
        && chars.all(|c| c == '_' || c.is_ascii_alphanumeric())
        && !text.starts_with("__")
}

/// A GraphQL type reference `Name`, `[T]`, `T!` as the adapter renders it, parsed into the name at
/// its centre and whether the outermost layer is non-null / a list. `None` for anything else.
#[cfg(feature = "proto")]
struct TypeRef<'a> {
    base: &'a str,
    /// The type of the list's items, when the outer layer is a list.
    inner: Option<Box<TypeRef<'a>>>,
    non_null: bool,
}

#[cfg(feature = "proto")]
fn parse_type(text: &str, depth: usize) -> Option<TypeRef<'_>> {
    if depth > 8 {
        return None;
    }
    let (body, non_null) = match text.strip_suffix('!') {
        Some(b) => (b, true),
        None => (text, false),
    };
    if let Some(inner) = body.strip_prefix('[').and_then(|b| b.strip_suffix(']')) {
        let inner = parse_type(inner, depth + 1)?;
        return Some(TypeRef { base: inner.base, inner: Some(Box::new(inner)), non_null });
    }
    is_name(body).then_some(TypeRef { base: body, inner: None, non_null })
}

/// Names of the five built-in scalars: a selection on them is refused by a server.
#[cfg(feature = "proto")]
const BUILTIN_SCALARS: &[&str] = &["String", "Int", "Float", "Boolean", "ID"];

/// A harmless valid value for a required argument of type `ty`, or why none is known. The five
/// built-in scalars have one; a list holds one such value. Any other type name may be an enum or an
/// input object whose values are not recovered, so it cannot be filled.
#[cfg(feature = "proto")]
fn filler(ty: &TypeRef<'_>) -> Result<serde_json::Value, ()> {
    use serde_json::json;
    if let Some(inner) = &ty.inner {
        return Ok(json!([filler(inner)?]));
    }
    match ty.base {
        "Int" => Ok(json!(1)),
        "Float" => Ok(json!(1.0)),
        "Boolean" => Ok(json!(false)),
        "String" | "ID" => Ok(json!("1")),
        _ => Err(()),
    }
}

/// Plan the injection into the recovered GraphQL **query** operations (INJ-05, own-6).
///
/// For each non-mutating query operation and each argument that takes free text (`String`, `ID`, any
/// other type name taken for a custom scalar; also inside a list or non-null), one
/// [`Locus::JsonBody`] candidate: the argument is bound to a declared variable,
/// `query($p: TYPE, …) { NAME(arg: $p, …) SELECTION }`, and the payload goes in `variables.p`. The
/// other required arguments are bound to variables holding a harmless valid value (`1`, `"1"`,
/// `false`, a list of one); optional ones are left out. An operation with a required argument that
/// cannot be filled (a type that is not a built-in scalar: an enum or input object whose values are
/// not recovered, or a required custom scalar: a name alone does not tell them apart) is not sent and is named in `not_sent`. Operations with no free-text argument have
/// nothing to inject and are listed in `without_text_argument`; a field that `crawl` guessed is listed
/// there too when no argument of it was confirmed, although its arguments are not known.
///
/// Selection: none when the return type is one of the five built-in scalars, or when `crawl` confirmed
/// the argument with a query that had none, otherwise
/// `{ __typename }`, valid on an object, interface or union. A return type that is an enum or a
/// custom scalar takes no selection and the server refuses the query before it runs: the type name
/// does not tell them apart from an object, so such an operation is reached only when its server
/// answers the validation error (no finding, no false finding).
///
/// Mutations and subscriptions are never planned. Names and types from the target go into the query
/// only when they are valid GraphQL names or type references; the envelope is built as JSON.
#[cfg(feature = "proto")]
pub fn plan_graphql_injection(surface: &crate::report::AttackSurface) -> GraphqlPlan {
    use crate::detect::candidate::{Candidate, Locus};
    use serde_json::{json, Map, Value};
    use std::collections::HashSet;

    let mut plan = GraphqlPlan::default();
    for op in &surface.graphql_operations {
        // Read-safe only: never synthesize a mutating operation (§9.5 read-only default).
        if op.mutating || op.op_type != "query" {
            continue;
        }
        let refuse = |plan: &mut GraphqlPlan, why: String| plan.not_sent.push((op.name.clone(), why));
        // which arguments take free text? (a type text that is no valid type is not parsed here)
        let parsed: Vec<(&crate::surface::GraphQlArg, Option<TypeRef<'_>>)> =
            op.args.iter().map(|a| (a, parse_type(&a.type_name, 0))).collect();
        let is_text = |t: &TypeRef<'_>| !matches!(t.base, "Int" | "Float" | "Boolean");
        if !parsed.iter().any(|(_, t)| t.as_ref().is_some_and(is_text)) && parsed.iter().all(|(_, t)| t.is_some()) {
            plan.without_text_argument.push(op.name.clone());
            continue;
        }
        if !is_name(&op.name) {
            refuse(&mut plan, format!("the operation name `{}` is not a valid GraphQL name", op.name));
            continue;
        }
        if let Some((a, _)) = parsed.iter().find(|(a, t)| !is_name(&a.name) || t.is_none()) {
            refuse(&mut plan, format!("argument `{}` of type `{}` is not a valid GraphQL name and type", a.name, a.type_name));
            continue;
        }
        let selection = match parse_type(&op.return_type, 0) {
            Some(r) if BUILTIN_SCALARS.contains(&r.base) => "",
            Some(_) => " { __typename }",
            None if op.recovery.split('+').any(|tag| tag == crate::surface::GRAPHQL_ARG_CONFIRMED) => "",
            None if op.return_type.is_empty() => " { __typename }",
            None => {
                refuse(&mut plan, format!("the return type `{}` is not a valid GraphQL type", op.return_type));
                continue;
            }
        };
        let mut seen = HashSet::new();
        if let Some((a, _)) = parsed.iter().find(|(a, _)| !seen.insert(a.name.as_str())) {
            refuse(&mut plan, format!("argument `{}` is listed twice", a.name));
            continue;
        }
        // the required arguments that will be filled, and the first that cannot be
        let mut unfillable = None;
        for (a, t) in &parsed {
            let t = t.as_ref().expect("checked above");
            if t.non_null && filler(t).is_err() && unfillable.is_none() {
                unfillable = Some(format!(
                    "required argument `{}` of type `{}` cannot be filled (an enum or input object whose values are not known)",
                    a.name, a.type_name
                ));
            }
        }
        if let Some(why) = unfillable {
            refuse(&mut plan, why);
            continue;
        }
        let before = plan.candidates.len();
        for (target, target_type) in &parsed {
            let target_type = target_type.as_ref().expect("checked above");
            if !is_text(target_type) {
                continue;
            }
            // the injected argument and the required ones; `f{i}` holds the filled values
            let var = format!("p{}_{}_{}", op.name.len(), op.name, target.name);
            let mut decls = Vec::new();
            let mut binds = Vec::new();
            let mut variables = Map::new();
            let mut filled = 0;
            for (a, t) in &parsed {
                let t = t.as_ref().expect("checked above");
                if a.name == target.name {
                    decls.push(format!("${var}: {}", a.type_name));
                    binds.push(format!("{}: ${var}", a.name));
                } else if t.non_null {
                    let name = format!("f{filled}");
                    filled += 1;
                    decls.push(format!("${name}: {}", a.type_name));
                    binds.push(format!("{}: ${name}", a.name));
                    variables.insert(name, filler(t).expect("checked above"));
                }
            }
            let query = format!("query({}) {{ {}({}){selection} }}", decls.join(", "), op.name, binds.join(", "));
            let base: Value = json!({ "query": query, "variables": variables });
            plan.candidates.push(Candidate {
                method: "POST".to_string(),
                url: op.endpoint.clone(),
                locus: Locus::JsonBody { base: base.to_string(), path: vec!["variables".to_string(), var] },
                endpoint_template: op.endpoint.clone(),
            });
        }
        plan.operations_sent += usize::from(plan.candidates.len() > before);
    }
    plan
}

/// [`protocol_plane_coverage`] with the `graphql` row told what the surface holds: how many
/// query operations carry a free-text argument that the injection families are sent, how many have
/// none, and which were not sent (named). `Degraded` when one was not sent, otherwise `NotObserved`
/// (what each family found is in its own row).
#[cfg(feature = "proto")]
pub fn protocol_plane_coverage_for(surface: &crate::report::AttackSurface) -> Vec<FamilyCoverage> {
    let mut rows = protocol_plane_coverage();
    let plan = plan_graphql_injection(surface);
    let Some(row) = rows.iter_mut().find(|r| r.family == "graphql") else { return rows };
    let sent = plan.candidates.len();
    let operations_sent = plan.operations_sent;
    let queries = operations_sent + plan.without_text_argument.len() + plan.not_sent.len();
    if queries == 0 {
        row.note = "no GraphQL query operation was recovered, so nothing was sent to the injection families (proto on)".to_string();
        return rows;
    }
    let unknown = surface
        .graphql_operations
        .iter()
        .filter(|op| op.op_type == "query" && !op.mutating && op.args.is_empty() && op.recovery.starts_with("guessed"))
        .count();
    let mut note = format!(
        "{queries} GraphQL query operation(s): {sent} free-text argument(s) in {operations_sent} operation(s) are sent to the injection families as declared variables; {} operation(s) have no free-text argument, so nothing to inject; the rows of the families say what was found",
        plan.without_text_argument.len().saturating_sub(unknown)
    );
    if unknown > 0 {
        note.push_str(&format!("; {unknown} guessed operation(s) have arguments that are not known, so nothing was injected"));
    }
    if !plan.not_sent.is_empty() {
        let mut named: Vec<String> = plan.not_sent.iter().map(|(n, why)| format!("{n} ({why})")).collect();
        let more = named.len().saturating_sub(3);
        named.truncate(3);
        note.push_str(&format!("; {} operation(s) NOT sent: {}", plan.not_sent.len(), named.join("; ")));
        if more > 0 {
            note.push_str(&format!("; and {more} more"));
        }
        row.status = CapabilityStatus::Degraded;
    }
    row.note = note;
    rows
}

/// Synthesize protocol-plane injection candidates from the recovered surface (INJ-05): the
/// candidates of [`plan_graphql_injection`]. Only compiled under `all(inject, proto)`. WebSocket
/// endpoints do not map to a `Candidate` (there is no WS `Locus`); they are exercised via `ws_send`
/// under `allow_destructive` and reported `PolicyBlocked` by [`protocol_plane_coverage`].
#[cfg(feature = "proto")]
pub fn synthesize_protocol_candidates(
    surface: &crate::report::AttackSurface,
) -> Vec<crate::detect::candidate::Candidate> {
    plan_graphql_injection(surface).candidates
}

/// Evidence that OpenAPI-recovered GETs are reachable as candidates for FREE: they fold into
/// `surface.pages`, so this returns the count of `GET` pages a family's `candidates()` would see. Used
/// by the fixture test to prove REST reachability without a dedicated synthesis path.
#[cfg(feature = "proto")]
pub fn openapi_pages_reachable(surface: &crate::report::AttackSurface) -> usize {
    surface
        .pages
        .iter()
        .filter(|p| p.url.contains('?') || p.url.contains("/api/"))
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Inject-only (no proto): every protocol plane is `Unavailable` — present, never omitted (OUT-10).
    #[cfg(not(feature = "proto"))]
    #[test]
    fn planes_are_unavailable_without_proto() {
        let cov = protocol_plane_coverage();
        assert_eq!(cov.len(), PROTOCOL_PLANES.len());
        for row in &cov {
            assert_eq!(row.status, CapabilityStatus::Unavailable);
            assert!(row.note.contains("proto feature not enabled"));
        }
    }

    /// Proto on: planes are present with honest statuses (WS `PolicyBlocked`, others `NotObserved`).
    #[cfg(feature = "proto")]
    #[test]
    fn planes_present_with_honest_status_under_proto() {
        let cov = protocol_plane_coverage();
        let ws = cov.iter().find(|r| r.family == "websocket").unwrap();
        assert_eq!(ws.status, CapabilityStatus::PolicyBlocked);
        for plane in ["json_body", "rest_openapi", "graphql"] {
            let r = cov.iter().find(|r| r.family == plane).unwrap();
            assert_eq!(r.status, CapabilityStatus::NotObserved);
        }
    }
}
