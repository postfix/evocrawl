//! GraphQL recovery engine (GRAPHQL-01..03, §9.5) — the real P36 introspection import + fallback
//! ladder + exercise-via-JSON-door.
//!
//! Recovers GraphQL operations from an introspection document (`import_introspection`, roll-your-own
//! serde), from description-free observed/embedded surface signals (`recover_from_surface`), and —
//! when introspection is disabled (§9.5) — via a BOUNDED, deterministic active probe set drawing
//! from a RESERVED [`crate::detect::harness::EnumBudget`] partition (`probe_fallback`, SC3). Queries
//! are exercised (`exercise`) through the read-classified P34 JSON door; mutations/subscriptions are
//! NEVER sent (POLICY_BLOCKED).
//!
//! **Four-way distinction (SC5, §9.5):** [`crate::surface::GraphQlOperation::schema_existence`]
//! (layer 1 — the op is in the recovered schema) and `operation_reachable` (layer 2 — a query for it
//! actually executed) are kept DISTINCT and never collapsed. Field-authorization + resource-
//! authorization are NOT booleans here — they are the existing IDOR/BOLA detectors' differential
//! job. Recovering or reaching a field is NEVER by itself an authz finding; this engine emits none.
//!
//! **Send monopoly (§9.2):** recovery/parsing/synthesis here are PURE. This file never imports
//! `reqwest` (the `src/protocol/**` build-time source-scan in `tests/sec_regression.rs` fails the
//! build otherwise) and never performs I/O directly. The ONLY place a byte leaves the process is a
//! call to [`crate::detect::harness::Harness::inject_json_read`] /
//! [`crate::detect::harness::Harness::inject_json_read_metered`] (POST, read-classified: a GraphQL
//! query is a read overloaded onto POST). Its `#[cfg(feature = "test-bypass")]` `_bypass_direct_send`
//! negative control (bottom of this file) keeps the scan fireable.

use std::collections::BTreeSet;
use std::sync::LazyLock;

use regex::Regex;
use serde::Deserialize;
use url::Url;

use super::capability::{AdapterCapability, CapabilityStatus};
use super::{ProtocolAdapter, RecoveredOperation};
#[cfg(feature = "discover")]
use super::{EffectLink, ExecutableMessage, ProtocolObservation};
#[cfg(feature = "discover")]
use std::pin::Pin;
use crate::detect::harness::{EnumBudget, Harness, HarnessError, HarnessResult};
use crate::report::AttackSurface;
use crate::surface::{GraphQlArg, GraphQlOperation};

/// The GraphQL protocol adapter.
///
/// Under `discover`, holds a per-endpoint schema accumulator (DISCOVER-01).
#[derive(Debug, Default)]
pub struct GraphQlAdapter {
    #[cfg(feature = "discover")]
    schemas: parking_lot::Mutex<std::collections::HashMap<String, crate::evo::SchemaAccumulator>>,
}

/// The outcome of an introspection attempt (§9.5): either introspection is Open (the recovered
/// schema's operations) or Disabled (HTTP 400/403, empty, an `errors` body, or a send failure) —
/// which triggers the fallback ladder (`recover_from_surface` / `probe_fallback`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IntrospectionOutcome {
    /// Introspection is enabled; the recovered query/mutation operations.
    Open(Vec<GraphQlOperation>),
    /// Introspection is disabled/unavailable — recover via the §9.5 fallback ladder instead.
    Disabled,
}

impl GraphQlAdapter {
    /// The adapter identity used across the capability table + operation provenance.
    pub const CAPABILITY_ID: &'static str = "graphql";

    /// The canonical graphql-js `getIntrospectionQuery` document (compact single-line form). Sent as
    /// the JSON body `{"query": INTROSPECTION_QUERY}` via the read-classified JSON door.
    pub const INTROSPECTION_QUERY: &'static str = "query IntrospectionQuery { __schema { queryType { name } mutationType { name } subscriptionType { name } types { kind name fields(includeDeprecated: true) { name args { name type { ...TypeRef } } type { ...TypeRef } } inputFields { name type { ...TypeRef } } } } } fragment TypeRef on __Type { kind name ofType { kind name ofType { kind name ofType { kind name } } } }";

    /// Construct the adapter.
    pub fn new() -> Self {
        Self {
            #[cfg(feature = "discover")]
            schemas: parking_lot::Mutex::new(std::collections::HashMap::new()),
        }
    }

    /// Import an introspection response document: parse `data.__schema`, map the Query root type's
    /// fields → `query` operations and the Mutation root type's fields → `mutation` operations
    /// (`mutating: true`). Args → [`GraphQlArg`] (`type_name` rendered with `!`/`[]`, `required` =
    /// the top wrapper is `NON_NULL`). Every recovered op is `schema_existence: true`,
    /// `operation_reachable: false` (§9.5/SC5 — schema existence is NOT reachability),
    /// `recovery: "introspection"`, `endpoint` set. `Err(String)` when there is no `data.__schema`.
    /// Deterministic order (query ops then mutation ops, each sorted by name).
    pub fn import_introspection(
        endpoint: &str,
        json: &str,
    ) -> Result<Vec<GraphQlOperation>, String> {
        let resp: IntrospectionResponse = serde_json::from_str(json)
            .map_err(|e| format!("introspection response is not valid __schema JSON: {e}"))?;
        let schema = resp
            .data
            .ok_or_else(|| "introspection response has no data.__schema".to_string())?
            .schema;

        let query_root = schema.query_type.and_then(|t| t.name);
        let mutation_root = schema.mutation_type.and_then(|t| t.name);

        let mut ops = Vec::new();
        if let Some(root) = query_root.as_deref() {
            ops.extend(map_root_fields(
                &schema.types,
                root,
                "query",
                false,
                endpoint,
            ));
        }
        if let Some(root) = mutation_root.as_deref() {
            ops.extend(map_root_fields(
                &schema.types,
                root,
                "mutation",
                true,
                endpoint,
            ));
        }
        Ok(ops)
    }

    /// Discover candidate GraphQL endpoints from the observed surface: `pages[]` + `discovered_
    /// endpoints[]` URLs whose path contains `graphql` or `/query`. Deduplicated, deterministic
    /// (pages first, then discovered endpoints, first-seen order).
    pub fn discover_endpoints(surface: &AttackSurface) -> Vec<String> {
        let mut out = Vec::new();
        let mut seen = BTreeSet::new();
        for page in &surface.pages {
            consider_endpoint(&page.url, &mut out, &mut seen);
        }
        for de in &surface.discovered_endpoints {
            consider_endpoint(&de.url, &mut out, &mut seen);
        }
        out
    }

    /// Description-free recovery (§9.5 ladder, passive): recover operations from observed
    /// `{"query": "..."}` JSON POST bodies (`recovery: "observed"`, `operation_reachable: true`) and
    /// from embedded `query {`/`mutation {` document literals (`recovery: "embedded"`,
    /// `operation_reachable: false`) found in the surface's `discovered_endpoints` (URL + source).
    /// Heuristic top-level-field parse; `schema_existence: true`. Deduplicated by `(op_type, name)`
    /// with observed evidence taking precedence. Deterministic (observed pass, then embedded pass).
    pub fn recover_from_surface(endpoint: &str, surface: &AttackSurface) -> Vec<GraphQlOperation> {
        let mut out = Vec::new();
        let mut seen: BTreeSet<(String, String)> = BTreeSet::new();

        // Pass 1 — observed: a `{"query": "..."}` JSON body (a request actually sent). Reachable.
        for de in &surface.discovered_endpoints {
            for text in [de.url.as_str(), de.source.as_str()] {
                for cap in OBSERVED_QUERY_RE.captures_iter(text) {
                    let escaped = &cap[1];
                    let Ok(query) = serde_json::from_str::<String>(&format!("\"{escaped}\""))
                    else {
                        continue;
                    };
                    if let Some((op_type, name)) = first_op_from_doc(&query) {
                        push_gql_op(
                            &mut out, &mut seen, endpoint, &op_type, &name, "observed", true,
                        );
                    }
                }
            }
        }

        // Pass 2 — embedded: a `query {`/`mutation {` literal in a bundle. Existence, not reachability.
        for de in &surface.discovered_endpoints {
            for text in [de.url.as_str(), de.source.as_str()] {
                for cap in DOC_OP_RE.captures_iter(text) {
                    let op_type = &cap[1];
                    let name = &cap[2];
                    push_gql_op(
                        &mut out, &mut seen, endpoint, op_type, name, "embedded", false,
                    );
                }
            }
        }

        out
    }

    /// Send the introspection query through the read-classified JSON door and classify the result:
    /// HTTP 200 with a parseable `data.__schema` ⇒ [`IntrospectionOutcome::Open`]; any non-200, an
    /// `errors`/empty body, or a send failure ⇒ [`IntrospectionOutcome::Disabled`] (drive the §9.5
    /// ladder). The body is `{"query": INTROSPECTION_QUERY}`; NO byte leaves except via the harness.
    pub async fn introspect(endpoint: &str, harness: &Harness) -> IntrospectionOutcome {
        let path = ["query".to_string()];
        match harness
            .inject_json_read(
                harness.owner(),
                endpoint,
                "{}",
                &path,
                Self::INTROSPECTION_QUERY,
            )
            .await
        {
            Ok(res) if res.status == 200 => match Self::import_introspection(endpoint, &res.body) {
                Ok(ops) => IntrospectionOutcome::Open(ops),
                Err(_) => IntrospectionOutcome::Disabled,
            },
            // Non-200 (400/403/…) or any gate-denied/failed send: introspection is unavailable.
            _ => IntrospectionOutcome::Disabled,
        }
    }

    /// Bounded active fallback probing (§9.5 ladder, SC3). A FIXED, deterministic 2-probe set sent
    /// through the METERED read door so each unit is spent from the RESERVED `budget` partition,
    /// NEVER the shared detect budget:
    /// 1. `{ __typename }` — a typename probe confirming a GraphQL endpoint.
    /// 2. `{ __typename <wrong-field> }` — elicits a `Did you mean "X"?` validation error whose
    ///    suggested field names are recovered as `recovery: "validation-error"` operations
    ///    (`schema_existence: true`, `operation_reachable: false`).
    ///
    /// A server rejection (HTTP 400/429 / an `errors` body) is SIGNAL, not error: whatever fields
    /// the message suggests are recorded and the pass continues to the fixed remaining probes — it
    /// NEVER loops/retries/aliases/batches. On `BudgetExhausted` (reserved partition drained) the
    /// pass STOPS (partial/DEGRADED). Returns the recovered ops (possibly empty), deterministic.
    pub async fn probe_fallback(
        endpoint: &str,
        harness: &Harness,
        budget: &EnumBudget,
    ) -> Vec<GraphQlOperation> {
        const PROBES: [&str; 2] = [
            "{ __typename }",
            "{ __typename evocrawl_probe_nonexistent_field_zzz }",
        ];
        let path = ["query".to_string()];
        let mut out = Vec::new();
        let mut seen: BTreeSet<(String, String)> = BTreeSet::new();

        for probe in PROBES {
            match harness
                .inject_json_read_metered(harness.owner(), endpoint, "{}", &path, probe, budget)
                .await
            {
                Ok(res) => {
                    // A 400/errors body is SIGNAL — parse suggestions regardless of status code.
                    for name in parse_field_suggestions(&res.body) {
                        push_gql_op(
                            &mut out,
                            &mut seen,
                            endpoint,
                            "query",
                            &name,
                            "validation-error",
                            false,
                        );
                    }
                }
                // Reserved partition drained: stop (honest budget-exhausted signal, not an error).
                Err(HarnessError::BudgetExhausted) => break,
                // Any other gate denial (scope/…): no send happened; stop, never amplify.
                Err(_) => break,
            }
        }
        out
    }

    /// Exercise a recovered operation (GRAPHQL-03). Read-only (§9.5): a non-query
    /// (`op_type != "query"` — mutation/subscription) returns `None` and is NEVER sent. A query is
    /// synthesized as a document embedding the op name + the single string argument bound to
    /// `payload`, and sent via the read-classified JSON door. Returns the harness observation on a
    /// completed request, `None` on a gate-denied/failed send.
    pub async fn exercise(
        op: &GraphQlOperation,
        arg: &str,
        payload: &str,
        harness: &Harness,
    ) -> Option<HarnessResult> {
        // Read-only monopoly: mutations/subscriptions are POLICY_BLOCKED and never leave the process.
        if op.op_type != "query" {
            return None;
        }
        let esc = payload.replace('\\', "\\\\").replace('"', "\\\"");
        let doc = format!(
            "query {{ {}({}: \"{}\") {{ __typename }} }}",
            op.name, arg, esc
        );
        let path = ["query".to_string()];
        harness
            .inject_json_read(harness.owner(), &op.endpoint, "{}", &path, &doc)
            .await
            .ok()
    }
}

/// Parse `errors[].message` (or, when the body is not a GraphQL error envelope, the raw text) for
/// GraphQL's `Did you mean "<name>"[ or "<name>"…]?` field suggestions, returning the suggested
/// field names in first-seen order (deduplicated). Pure — the isolated unit under test for the §9.5
/// validation-error ladder rung.
pub fn parse_field_suggestions(body: &str) -> Vec<String> {
    let messages: Vec<String> = match serde_json::from_str::<ErrorEnvelope>(body) {
        Ok(env) if !env.errors.is_empty() => {
            env.errors.into_iter().filter_map(|e| e.message).collect()
        }
        // Not an error envelope (or no messages): scan the raw body directly.
        _ => vec![body.to_string()],
    };

    let mut names = Vec::new();
    for msg in &messages {
        let Some(idx) = msg.find("Did you mean") else {
            continue;
        };
        let tail = &msg[idx..];
        // Only the suggestion clause (up to the terminating `?`) — never quotes from later text.
        let clause = tail.split('?').next().unwrap_or(tail);
        for cap in SUGGEST_NAME_RE.captures_iter(clause) {
            let name = cap[1].to_string();
            if !names.contains(&name) {
                names.push(name);
            }
        }
    }
    names
}

/// Map the fields of the root type named `root_name` in `types` to operations of `op_type`. Sorted
/// by name for deterministic output.
fn map_root_fields(
    types: &[FullType],
    root_name: &str,
    op_type: &str,
    mutating: bool,
    endpoint: &str,
) -> Vec<GraphQlOperation> {
    let mut ops: Vec<GraphQlOperation> = types
        .iter()
        .filter(|t| t.name.as_deref() == Some(root_name))
        .filter_map(|t| t.fields.as_ref())
        .flatten()
        .map(|f| GraphQlOperation {
            name: f.name.clone(),
            op_type: op_type.to_string(),
            endpoint: endpoint.to_string(),
            args: f
                .args
                .iter()
                .map(|a| GraphQlArg {
                    name: a.name.clone(),
                    type_name: render_type_ref(&a.ty),
                    required: a.ty.kind.as_deref() == Some("NON_NULL"),
                })
                .collect(),
            return_type: render_type_ref(&f.ty),
            recovery: "introspection".to_string(),
            schema_existence: true,
            operation_reachable: false,
            mutating,
        })
        .collect();
    ops.sort_by(|a, b| a.name.cmp(&b.name));
    ops
}

/// Render a [`TypeRef`] to a GraphQL type-name string: `NON_NULL` appends `!`, `LIST` wraps `[…]`,
/// the leaf `name` is the base type (recursively unwrapping `ofType`).
fn render_type_ref(ty: &TypeRef) -> String {
    match ty.kind.as_deref() {
        Some("NON_NULL") => match &ty.of_type {
            Some(inner) => format!("{}!", render_type_ref(inner)),
            None => format!("{}!", ty.name.clone().unwrap_or_default()),
        },
        Some("LIST") => match &ty.of_type {
            Some(inner) => format!("[{}]", render_type_ref(inner)),
            None => "[]".to_string(),
        },
        _ => ty.name.clone().unwrap_or_default(),
    }
}

/// Heuristically extract `(op_type, top-level-field-name)` from a GraphQL document string: a
/// `query`/`mutation`/`subscription` keyword form, or an anonymous `{ field … }` (⇒ `query`).
fn first_op_from_doc(doc: &str) -> Option<(String, String)> {
    if let Some(cap) = DOC_OP_RE.captures(doc) {
        return Some((cap[1].to_string(), cap[2].to_string()));
    }
    // Anonymous shorthand query: `{ field … }`.
    if let Some(rest) = doc.trim_start().strip_prefix('{')
        && let Some(cap) = LEADING_IDENT_RE.captures(rest)
    {
        return Some(("query".to_string(), cap[1].to_string()));
    }
    None
}

/// Push a recovered op, deduplicated by `(op_type, name)` (first writer wins — observed before
/// embedded, so live evidence is not overwritten by a weaker signal).
fn push_gql_op(
    out: &mut Vec<GraphQlOperation>,
    seen: &mut BTreeSet<(String, String)>,
    endpoint: &str,
    op_type: &str,
    name: &str,
    recovery: &str,
    operation_reachable: bool,
) {
    if !seen.insert((op_type.to_string(), name.to_string())) {
        return;
    }
    out.push(GraphQlOperation {
        name: name.to_string(),
        op_type: op_type.to_string(),
        endpoint: endpoint.to_string(),
        args: Vec::new(),
        return_type: String::new(),
        recovery: recovery.to_string(),
        schema_existence: true,
        operation_reachable,
        mutating: op_type != "query",
    });
}

/// Consider `raw` for the GraphQL-endpoint inventory: a path containing `graphql` or `/query`, first
/// occurrence only.
fn consider_endpoint(raw: &str, out: &mut Vec<String>, seen: &mut BTreeSet<String>) {
    let path = match Url::parse(raw) {
        Ok(u) => u.path().to_lowercase(),
        Err(_) => raw.to_lowercase(),
    };
    if (path.contains("graphql") || path.contains("/query")) && seen.insert(raw.to_string()) {
        out.push(raw.to_string());
    }
}

// ── Introspection response serde model (roll-your-own, §9.5) — only the fields the recovery reads;
// serde ignores the rest of the (large) introspection document. ────────────────────────────────

#[derive(Deserialize)]
struct IntrospectionResponse {
    data: Option<IntrospectionData>,
}

#[derive(Deserialize)]
struct IntrospectionData {
    #[serde(rename = "__schema")]
    schema: SchemaModel,
}

#[derive(Deserialize)]
struct SchemaModel {
    #[serde(rename = "queryType")]
    query_type: Option<NamedType>,
    #[serde(rename = "mutationType")]
    mutation_type: Option<NamedType>,
    types: Vec<FullType>,
}

#[derive(Deserialize)]
struct NamedType {
    name: Option<String>,
}

#[derive(Deserialize)]
struct FullType {
    name: Option<String>,
    fields: Option<Vec<FieldModel>>,
}

#[derive(Deserialize)]
struct FieldModel {
    name: String,
    args: Vec<InputValueModel>,
    #[serde(rename = "type")]
    ty: TypeRef,
}

#[derive(Deserialize)]
struct InputValueModel {
    name: String,
    #[serde(rename = "type")]
    ty: TypeRef,
}

#[derive(Deserialize)]
struct TypeRef {
    kind: Option<String>,
    name: Option<String>,
    #[serde(rename = "ofType")]
    of_type: Option<Box<TypeRef>>,
}

// ── Validation-error envelope (§9.5 field-suggestion ladder rung). ───────────────────────────────

#[derive(Deserialize)]
struct ErrorEnvelope {
    #[serde(default)]
    errors: Vec<ErrorMessage>,
}

#[derive(Deserialize)]
struct ErrorMessage {
    #[serde(default)]
    message: Option<String>,
}

// ── Compiled-once heuristic parsers. ─────────────────────────────────────────────────────────────

/// A `"query": "<escaped document>"` JSON field (observed request body).
static OBSERVED_QUERY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#""query"\s*:\s*"((?:\\.|[^"\\])*)""#).unwrap());

/// A GraphQL operation literal: `query|mutation|subscription [name] [(vars)] { <firstField>`.
static DOC_OP_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?s)\b(query|mutation|subscription)\b(?:\s+[A-Za-z_][A-Za-z0-9_]*)?(?:\s*\([^)]*\))?\s*\{\s*([A-Za-z_][A-Za-z0-9_]*)",
    )
    .unwrap()
});

/// A leading identifier (for the anonymous `{ field }` shorthand).
static LEADING_IDENT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*([A-Za-z_][A-Za-z0-9_]*)").unwrap());

/// A double-quoted identifier inside a `Did you mean …?` clause.
static SUGGEST_NAME_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#""([A-Za-z_][A-Za-z0-9_]*)""#).unwrap());

impl ProtocolAdapter for GraphQlAdapter {
    fn capability_id(&self) -> &str {
        Self::CAPABILITY_ID
    }

    fn report_capability(&self) -> Vec<AdapterCapability> {
        // §9.3 honest report — all rows present, never omitted. P36 flips discover/introspection/
        // execute to Supported; mutate stays POLICY_BLOCKED (mutations/subscriptions never sent).
        let id = Self::CAPABILITY_ID;
        vec![
            AdapterCapability::new(
                id,
                "discover",
                CapabilityStatus::Supported,
                "GraphQL endpoint + operation recovery from the observed surface",
            ),
            AdapterCapability::new(
                id,
                "introspection",
                CapabilityStatus::Supported,
                "introspection import + §9.5 fallback ladder (observed/embedded/validation-error/typename)",
            ),
            AdapterCapability::new(
                id,
                "execute",
                CapabilityStatus::Supported,
                "read-only query exercise via the read-classified JSON door",
            ),
            AdapterCapability::new(
                id,
                "mutate",
                CapabilityStatus::PolicyBlocked,
                "mutations/subscriptions are never sent (read-only, §9.5)",
            ),
        ]
    }

    fn discover(
        &self,
        surface: &AttackSurface,
        _policy: &super::DiscoveryPolicy,
    ) -> Vec<RecoveredOperation> {
        let endpoint = Self::discover_endpoints(surface)
            .into_iter()
            .next()
            .unwrap_or_default();
        Self::recover_from_surface(&endpoint, surface)
            .iter()
            .map(to_recovered)
            .collect()
    }

    fn import(&self, description: &str) -> Vec<RecoveredOperation> {
        match Self::import_introspection("", description) {
            Ok(ops) => ops.iter().map(to_recovered).collect(),
            Err(_) => Vec::new(),
        }
    }
    /// DISCOVER-01 (P75): infer a GraphQL query op + its result schema from an observed
    /// response (`{"data": {<field>: <entity|list>}}`). Pure; accumulates per-op.
    #[cfg(feature = "discover")]
    fn normalize(&self, observation: &ProtocolObservation) -> Vec<RecoveredOperation> {
        graphql_normalize(&self.schemas, observation)
    }

    /// DISCOVER-02 (P75): RESTler-style producer-consumer `EffectLink` inference (pure).
    #[cfg(feature = "discover")]
    fn correlate(&self, observations: &[ProtocolObservation]) -> Vec<EffectLink> {
        crate::evo::correlate_observations(observations)
    }

    /// DISCOVER-04 schema-aware (RT-04, P75): build a GraphQL request `ExecutableMessage`
    /// whose query document names the op's fields (schema-derived). Pure.
    #[cfg(feature = "discover")]
    fn synthesize(
        &self,
        operation: &RecoveredOperation,
        bindings: &[(String, String)],
    ) -> Option<ExecutableMessage> {
        graphql_synthesize(operation, bindings)
    }

    /// DISCOVER-03 (P76): execute a synthesized GraphQL request through the sanctioned
    /// read-classified [`Harness::inject_json_read`] door (POST, read-classified — a GraphQL
    /// query is a read overloaded onto POST; mutations never reach here, `discover_active`
    /// PolicyBlocks them). Extracts the `query` document from the message body + re-injects it
    /// at the `query` key into `{}` (the door's payload-at-path model) so the sent body is the
    /// verbatim GraphQL request. A gate-denied / failed / unparseable send ⇒ empty (honest — no
    /// fabricated observation, never a false confirm).
    #[cfg(feature = "discover")]
    fn execute<'a>(
        &'a self,
        message: &'a ExecutableMessage,
        harness: &'a Harness,
    ) -> Pin<Box<dyn Future<Output = Vec<ProtocolObservation>> + Send + 'a>> {
        Box::pin(async move {
            let Some(body) = message.body.as_deref() else {
                return Vec::new();
            };
            // The synthesized body is `{"query": "<doc>"}`; extract the doc + re-inject at the
            // `query` key so the door sends `{"query": "<doc>"}` verbatim.
            let query = serde_json::from_str::<serde_json::Value>(body)
                .ok()
                .and_then(|v| v.get("query")?.as_str().map(|s| s.to_string()));
            let query = match query {
                Some(q) => q,
                None => return Vec::new(),
            };
            match harness
                .inject_json_read(
                    harness.owner(),
                    &message.endpoint,
                    "{}",
                    &["query".to_string()],
                    &query,
                )
                .await
            {
                Ok(res) => vec![ProtocolObservation {
                    endpoint: message.endpoint.clone(),
                    status: res.status,
                    body: res.body,
                }],
                Err(_) => Vec::new(),
            }
        })
    }

    /// DISCOVER-03 (P76 SC4 gap-closure): the metered variant of [`GraphQlAdapter::execute`] —
    /// IDENTICAL query extraction + re-injection, but the send routes through
    /// [`Harness::inject_json_read_metered`] instead of [`Harness::inject_json_read`], so gate 4
    /// spends from the RESERVED `budget` partition, NEVER the shared detect budget (RT-13 /
    /// locked-constraint #7). A GraphQL `query` is a read overloaded onto POST; mutations are
    /// `PolicyBlocked` upstream and never reach here. Same sanctioned read-classified door —
    /// NO new send-class / NO new Harness door.
    #[cfg(feature = "discover")]
    fn execute_for_discovery<'a>(
        &'a self,
        message: &'a ExecutableMessage,
        harness: &'a Harness,
        budget: &'a crate::detect::harness::EnumBudget,
    ) -> Pin<Box<dyn Future<Output = Vec<ProtocolObservation>> + Send + 'a>> {
        Box::pin(async move {
            let Some(body) = message.body.as_deref() else {
                return Vec::new();
            };
            let query = serde_json::from_str::<serde_json::Value>(body)
                .ok()
                .and_then(|v| v.get("query")?.as_str().map(|s| s.to_string()));
            let query = match query {
                Some(q) => q,
                None => return Vec::new(),
            };
            match harness
                .inject_json_read_metered(
                    harness.owner(),
                    &message.endpoint,
                    "{}",
                    &["query".to_string()],
                    &query,
                    budget,
                )
                .await
            {
                Ok(res) => vec![ProtocolObservation {
                    endpoint: message.endpoint.clone(),
                    status: res.status,
                    body: res.body,
                }],
                Err(_) => Vec::new(),
            }
        })
    }
}

/// GraphQL `normalize` body (pure; `#[cfg(feature="discover")]`). The observed body is a
/// GraphQL response `{"data": {<field>: <entity | [entity, …]>}}`. The op is `query <field>`;
/// the schema is inferred from the entity (the first array element if a list). Provenance
/// `Observed`.
#[cfg(feature = "discover")]
fn graphql_normalize(
    schemas: &parking_lot::Mutex<std::collections::HashMap<String, crate::evo::SchemaAccumulator>>,
    observation: &ProtocolObservation,
) -> Vec<RecoveredOperation> {
    use crate::evo::{freeze_schema, merge_observation};
    use super::{DiscoveryProvenance, RecoveredOperation as RO};
    use serde_json::Value;
    let Ok(body_val) = serde_json::from_str::<Value>(&observation.body) else {
        return Vec::new();
    };
    let Some(data) = body_val.get("data").and_then(|d| d.as_object()) else {
        return Vec::new(); // not a GraphQL data response
    };
    let Some((field, val)) = data.iter().next() else {
        return Vec::new();
    };
    // The entity to infer from: the value, or its first array element if a list.
    let entity = match val {
        Value::Array(a) => a.first().unwrap_or(&Value::Null),
        other => other,
    };
    let op_id = format!("query {field}");
    let schema = {
        let mut store = schemas.lock();
        let acc = store.entry(op_id.clone()).or_default();
        merge_observation(acc, entity);
        freeze_schema(acc)
    };
    let op = RO {
        adapter: GraphQlAdapter::CAPABILITY_ID.to_string(),
        id: op_id,
        method: "query".to_string(),
        endpoint: observation.endpoint.clone(),
        evidence: vec!["observed".to_string()],
        reachable: false,
        provenance: DiscoveryProvenance::Observed,
        inferred_schema: Some(schema.to_json()),
        evidence_status: super::DiscoveryEvidence::Inferred,
    };
    vec![op]
}

/// GraphQL `synthesize` body (pure; `#[cfg(feature="discover")]`). Builds a GraphQL request
/// JSON body: `{"query": "query { <field>[(<args>)] [{ <required-fields> }] }"}`. The field name is
/// the op-id suffix (`"query <field>"`).
///
/// **v19.0 UNDOC-04b (✎I-B1):** a binding whose KEY carries the reserved
/// [`crate::evo::GRAPHQL_ARG_PREFIX`] renders as a field ARGUMENT with its VALUE
/// (`field(name: "value")`) — the argument-rendering v15 was MISSING (it discarded binding values).
/// Every OTHER binding stays a selection-set subfield exactly as v15 did (byte-identical for the
/// shipped schema-derived path — schema fields never carry the prefix).
#[cfg(feature = "discover")]
fn graphql_synthesize(
    operation: &RecoveredOperation,
    bindings: &[(String, String)],
) -> Option<ExecutableMessage> {
    use crate::evo::{GRAPHQL_ARG_PREFIX, parse_schema, schema_derived_bindings};
    // op-id is "query <field>".
    let field = operation.id.strip_prefix("query ").unwrap_or(&operation.id);
    let schema = operation.inferred_schema.as_deref().and_then(parse_schema);
    let final_bindings = match &schema {
        Some(s) => schema_derived_bindings(s, bindings),
        None => bindings.to_vec(),
    };
    // UNDOC-04b: split arg-bindings (reserved prefix ⇒ rendered VALUE) from selection subfields.
    let mut args: Vec<String> = Vec::new();
    let mut selection: Vec<&str> = Vec::new();
    for (k, v) in &final_bindings {
        if let Some(arg_name) = k.strip_prefix(GRAPHQL_ARG_PREFIX) {
            args.push(format!("{arg_name}: {}", gql_string_literal(v)));
        } else {
            selection.push(k.as_str());
        }
    }
    let arg_clause = if args.is_empty() {
        String::new()
    } else {
        format!("({})", args.join(", "))
    };
    let sel = if selection.is_empty() {
        format!("{field}{arg_clause}")
    } else {
        format!("{field}{arg_clause} {{ {} }}", selection.join(" "))
    };
    let doc = format!("query {{ {sel} }}");
    let body = serde_json::to_string(&serde_json::json!({ "query": doc })).ok()?;
    Some(ExecutableMessage {
        adapter: operation.adapter.clone(),
        endpoint: operation.endpoint.clone(),
        method: operation.method.clone(),
        body: Some(body),
    })
}

/// Render `v` as a GraphQL string literal (JSON escaping is a valid superset for our tokens): the
/// value is quoted + escaped so an embedded discriminator cannot break out of the argument (04b).
#[cfg(feature = "discover")]
fn gql_string_literal(v: &str) -> String {
    serde_json::to_string(v).unwrap_or_else(|_| "\"\"".to_string())
}

/// Map a recovered [`GraphQlOperation`] into the uniform [`RecoveredOperation`] fact. `reachable`
/// mirrors `operation_reachable` (layer-2 reachability), NEVER schema existence (SC5).
fn to_recovered(op: &GraphQlOperation) -> RecoveredOperation {
    RecoveredOperation {
        adapter: GraphQlAdapter::CAPABILITY_ID.to_string(),
        id: format!("{} {}", op.op_type, op.name),
        method: op.op_type.clone(),
        endpoint: op.endpoint.clone(),
        evidence: vec![op.recovery.clone()],
        reachable: op.operation_reachable,
        ..Default::default()
    }
}

/// NEGATIVE CONTROL — proves the `src/protocol/**` send-monopoly source-scan fires on a direct
/// `reqwest` egress placed inside an adapter module. Compiled ONLY under `--features test-bypass`;
/// never in production or ordinary test builds (§9.2 / SEND-04, RT:M-A).
#[cfg(feature = "test-bypass")]
pub async fn _bypass_direct_send(url: &str) -> anyhow::Result<reqwest::Response> {
    Ok(reqwest::get(url).await?)
}
