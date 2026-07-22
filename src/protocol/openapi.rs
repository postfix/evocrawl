//! REST/OpenAPI adapter (OPENAPI-01..04, DEPS-01) — the real recovery engine (P35).
//!
//! Recovers REST operations from an OpenAPI 3.x spec (`import_spec`, via the pure-Rust `oas3`
//! parser) AND from description-free observed surface signals (`recover_from_surface`), fuses the
//! two under §9.1 evidence semantics (`fuse`), correlates producer-consumer id edges (`correlate`,
//! DEPS-01), and folds concrete reachable GET endpoints back into the surface for the existing
//! detectors (`concrete_get_endpoints`).
//!
//! **Send monopoly (§9.2):** recovery/parsing/synthesis here are PURE — this file never imports
//! `reqwest` and never performs I/O directly. The ONLY way a byte leaves the process is
//! [`OpenApiAdapter::confirm_reachable`], which issues a read-only GET through the sanctioned
//! [`crate::detect::harness::Harness`] doors (`replay_as`). The `src/protocol/**` build-time
//! source-scan in `tests/sec_regression.rs` fails the build on any other `reqwest` use here; its
//! `#[cfg(feature = "test-bypass")]` `_bypass_direct_send` negative control (at the bottom of this
//! file) keeps that scan fireable.
//!
//! **Honesty (§9.3, H3):** a spec-only operation is ALWAYS created `reachable: false` — a stale
//! spec is never trusted; only a controlled discriminator probe (`confirm_reachable`) or a live
//! observation flips it true. Mutating ops (POST/PUT/PATCH/DELETE) are `mutating: true` and reported
//! `POLICY_BLOCKED`; they are never synthesized for auto-firing (read-only default, SC6).

use std::collections::{BTreeMap, BTreeSet};

use url::Url;

use super::capability::{AdapterCapability, CapabilityStatus};
use super::{
    DiscoveryPolicy, EffectLink, ExecutableMessage, ProtocolAdapter, RecoveredOperation,
};
#[cfg(feature = "discover")]
use super::ProtocolObservation;
#[cfg(feature = "discover")]
use std::pin::Pin;
use crate::detect::candidate::{Candidate, Locus};
use crate::detect::harness::Harness;
use crate::report::{AttackSurface, PageEntry};
use crate::surface::{DiscoveredEndpoint, RestOperation, RestParam};

/// The REST/OpenAPI protocol adapter.
///
/// Under `discover`, holds a per-endpoint schema accumulator (`Mutex<HashMap<…>>`) so repeated
/// `normalize` calls diff/merge observations of the same endpoint (DISCOVER-01). The field is
/// absent under proto-only builds — `new()`/`Default` are cfg-aware.
#[derive(Debug, Default)]
pub struct OpenApiAdapter {
    #[cfg(feature = "discover")]
    schemas: parking_lot::Mutex<std::collections::HashMap<String, crate::evo::SchemaAccumulator>>,
}

impl OpenApiAdapter {
    /// The adapter identity used across the capability table + operation provenance.
    pub const CAPABILITY_ID: &'static str = "openapi";
    /// Construct the adapter.
    pub fn new() -> Self {
        Self {
            #[cfg(feature = "discover")]
            schemas: parking_lot::Mutex::new(std::collections::HashMap::new()),
        }
    }

    /// Import an OpenAPI 3.x spec: try JSON first, then YAML. `Err(String)` only if BOTH parse
    /// attempts fail. Every recovered op is created `reachable: false` (§9.1/H3 — a spec alone is
    /// never trusted). Deterministic order (sorted by `(path, method)`).
    pub fn import_spec(spec: &str) -> Result<Vec<RestOperation>, String> {
        let parsed = match oas3::from_json(spec) {
            Ok(s) => s,
            Err(json_err) => oas3::from_yaml(spec).map_err(|yaml_err| {
                format!("not valid OpenAPI JSON ({json_err}) or YAML ({yaml_err})")
            })?,
        };

        let server = parsed
            .primary_server()
            .map(|s| s.url.clone())
            .unwrap_or_default();

        let mut ops: Vec<RestOperation> = Vec::new();
        for (path, method, op) in parsed.operations() {
            let method = method.as_str().to_uppercase();
            let mutating = !matches!(method.as_str(), "GET" | "HEAD" | "OPTIONS" | "TRACE");

            let params: Vec<RestParam> = match op.parameters(&parsed) {
                Ok(ps) => ps
                    .iter()
                    .map(|p| {
                        let location = param_location(&p.location);
                        let required = p.required.unwrap_or(location == "path");
                        RestParam {
                            name: p.name.clone(),
                            location,
                            required,
                        }
                    })
                    .collect(),
                Err(_) => Vec::new(),
            };

            let (has_request_body, request_body_media_types, request_body_schema) =
                match op.request_body(&parsed) {
                    Ok(Some(rb)) => {
                        let mut m: Vec<String> = rb.content.keys().cloned().collect();
                        m.sort();
                        m.dedup();
                        // v11.0 P66 BIZLOGIC-02 ([RT:cross-field-body-shape]): thread the body
                        // ObjectSchema so the P68 cross-field oracle can walk the skeleton. Prefer
                        // `application/json`; fall back to the first content key. Resolve `$ref`
                        // through `MediaType::schema(&spec)` (oas3 follows it). None ⇒ no body /
                        // non-object / unresolvable ⇒ P68 family `Unavailable` for this op.
                        let body_schema = rb
                            .content
                            .get("application/json")
                            .or_else(|| rb.content.iter().next().map(|(_, v)| v))
                            .and_then(|mt| mt.schema(&parsed).ok().flatten())
                            .and_then(|s| match s {
                                oas3::spec::Schema::Object(obj) => match obj.as_ref() {
                                    oas3::spec::ObjectOrReference::Object(os) => {
                                        extract_body_schema(os, &parsed)
                                    }
                                    _ => None,
                                },
                                _ => None,
                            });
                        (true, m, body_schema)
                    }
                    _ => (false, Vec::new(), None),
                };

            let mut security: Vec<String> = op
                .security
                .iter()
                .flat_map(|req| req.0.keys().cloned())
                .collect();
            security.sort();
            security.dedup();

            ops.push(RestOperation {
                method,
                path,
                server: server.clone(),
                params,
                has_request_body,
                request_body_media_types,
                security,
                provenance: vec!["openapi-spec".to_string()],
                reachable: false,
                mutating,
                #[cfg(feature = "proto")]
                request_body_schema,
            });
        }

        ops.sort_by(|a, b| a.path.cmp(&b.path).then(a.method.cmp(&b.method)));
        Ok(ops)
    }

    /// Description-free recovery from observed surface signals: each fetched `pages[]` URL becomes a
    /// live GET op (`provenance=["observed"]`, `reachable=true`, query keys as params); each
    /// `discovered_endpoints[]` becomes an unconfirmed op (`reachable=false`) tagged `js-callsite`
    /// (JS-sourced) or `route-template`. Deduplicated by `(method, path)`.
    pub fn recover_from_surface(surface: &AttackSurface) -> Vec<RestOperation> {
        let mut out: Vec<RestOperation> = Vec::new();
        let mut seen: BTreeSet<(String, String)> = BTreeSet::new();

        for page in &surface.pages {
            let Ok(u) = Url::parse(&page.url) else {
                continue;
            };
            let method = "GET".to_string();
            let path = u.path().to_string();
            if !seen.insert((method.clone(), path.clone())) {
                continue;
            }
            let mut names: Vec<String> = Vec::new();
            for (k, _) in u.query_pairs() {
                let k = k.to_string();
                if !names.contains(&k) {
                    names.push(k);
                }
            }
            names.sort();
            let params = names
                .into_iter()
                .map(|n| RestParam {
                    name: n,
                    location: "query".to_string(),
                    required: false,
                })
                .collect();
            out.push(RestOperation {
                method,
                path,
                server: origin_of(&u),
                params,
                has_request_body: false,
                request_body_media_types: Vec::new(),
                security: Vec::new(),
                provenance: vec!["observed".to_string()],
                reachable: true,
                mutating: false,
                #[cfg(feature = "proto")]
                request_body_schema: None,
            });
        }

        for de in &surface.discovered_endpoints {
            let method = de.method.to_uppercase();
            let (path, server) = match Url::parse(&de.url) {
                Ok(u) => (u.path().to_string(), origin_of(&u)),
                Err(_) => (de.url.clone(), String::new()),
            };
            if !seen.insert((method.clone(), path.clone())) {
                continue;
            }
            let provenance = if de.source.starts_with("js") {
                vec!["js-callsite".to_string()]
            } else {
                vec!["route-template".to_string()]
            };
            let mutating = !matches!(method.as_str(), "GET" | "HEAD" | "OPTIONS" | "TRACE");
            out.push(RestOperation {
                method,
                path,
                server,
                params: Vec::new(),
                has_request_body: false,
                request_body_media_types: Vec::new(),
                security: Vec::new(),
                provenance,
                reachable: false,
                mutating,
                #[cfg(feature = "proto")]
                request_body_schema: None,
            });
        }

        out
    }

    /// §9.1 evidence fusion: merge spec + observed ops by `(method, normalized-path)` — id-like path
    /// segments (all-digit / UUID) and `{template}` placeholders both collapse to `{id}`. On a
    /// match: union+sort+dedup provenance/params/media/security, `reachable = spec || observed`, and
    /// the observed concrete path is kept. A spec-only op (no observed match) stays `reachable=false`.
    /// Deterministic output (sorted by `(method, path)`).
    pub fn fuse(spec: Vec<RestOperation>, observed: Vec<RestOperation>) -> Vec<RestOperation> {
        let mut map: BTreeMap<(String, String), RestOperation> = BTreeMap::new();

        for op in spec {
            merge_into(&mut map, op, false);
        }
        for op in observed {
            merge_into(&mut map, op, true);
        }

        let mut out: Vec<RestOperation> = map.into_values().collect();
        out.sort_by(|a, b| a.method.cmp(&b.method).then(a.path.cmp(&b.path)));
        out
    }

    /// Producer-consumer edges (DEPS-01): a create op (POST/PUT on a collection path `/x`) → a by-id
    /// read/delete op (GET/DELETE on `/x/{id}`) on the same resource base. The `identifier` is the
    /// `{param}` name (or `"id"` when unnamed). Deterministic (sorted + deduped).
    pub fn correlate(ops: &[RestOperation]) -> Vec<EffectLink> {
        let mut links: Vec<EffectLink> = Vec::new();

        for create in ops {
            if create.method != "POST" && create.method != "PUT" {
                continue;
            }
            let cpath = create.path.trim_end_matches('/');
            if cpath.is_empty() {
                continue;
            }
            // A collection path's last segment is NOT a template placeholder.
            let last_is_template = cpath.rsplit('/').next().is_some_and(|s| s.starts_with('{'));
            if last_is_template {
                continue;
            }

            for byid in ops {
                if byid.method != "GET" && byid.method != "DELETE" {
                    continue;
                }
                let bpath = byid.path.trim_end_matches('/');
                let Some((base, last)) = bpath.rsplit_once('/') else {
                    continue;
                };
                if !(last.starts_with('{') && last.ends_with('}')) {
                    continue;
                }
                if base != cpath {
                    continue;
                }
                let ident = last.trim_start_matches('{').trim_end_matches('}');
                let identifier = if ident.is_empty() {
                    "id".to_string()
                } else {
                    ident.to_string()
                };
                links.push(EffectLink {
                    producer: format!("{} {}", create.method, create.path),
                    consumer: format!("{} {}", byid.method, byid.path),
                    identifier,
                });
            }
        }

        links.sort_by(|a, b| {
            a.producer
                .cmp(&b.producer)
                .then(a.consumer.cmp(&b.consumer))
                .then(a.identifier.cmp(&b.identifier))
        });
        links.dedup();
        links
    }

    /// Concrete reachable GET endpoints to fold into the surface for the existing detectors: only
    /// `reachable`, non-mutating GET ops whose path has NO unfilled `{template}` segment.
    pub fn concrete_get_endpoints(ops: &[RestOperation]) -> Vec<DiscoveredEndpoint> {
        let mut out: Vec<DiscoveredEndpoint> = Vec::new();
        for op in ops {
            if !op.reachable || op.mutating || op.method != "GET" || op.path.contains('{') {
                continue;
            }
            out.push(DiscoveredEndpoint {
                url: join_url(&op.server, &op.path),
                method: "GET".to_string(),
                source: format!("openapi:{}", op.provenance.join("+")),
            });
        }
        out
    }

    /// Controlled discriminator probe (§9.1): read-only GET the concrete `url` through the harness;
    /// return `true` iff the response status is NOT 404 (2xx/3xx/401/403 all mean the route exists).
    /// The send is issued by the sanctioned [`Harness::replay_as`] door under the owner identity —
    /// no direct client. Any harness/gate error yields `false` (unconfirmed, never optimistic).
    pub async fn confirm_reachable(op: &RestOperation, url: &str, harness: &Harness) -> bool {
        let _ = op;
        let candidate = Candidate {
            method: "GET".to_string(),
            url: url.to_string(),
            locus: Locus::PathSegment(0),
            endpoint_template: url.to_string(),
        };
        match harness.replay_as(harness.owner(), &candidate).await {
            Ok(res) => res.status != 404,
            Err(_) => false,
        }
    }

    /// Pre-scan surface enrichment (P35 integration): import the operator OpenAPI spec (if any),
    /// recover description-free from the observed surface, fuse under §9.1, optionally confirm
    /// spec-only reachability via controlled discriminator probes (read-only GET through the
    /// harness), then fold concrete reachable GET endpoints into `pages` (so the EXISTING detectors
    /// exercise them) + `discovered_endpoints` (surface visibility), and record the typed operations
    /// on `surface.rest_operations`. Read-only: mutating ops are never folded or fired (SC6).
    pub async fn enrich_surface(
        surface: &mut AttackSurface,
        spec: Option<&str>,
        harness: &Harness,
        allow_active_probe: bool,
    ) {
        let spec_ops = match spec {
            Some(s) => Self::import_spec(s).unwrap_or_default(),
            None => Vec::new(),
        };
        let observed = Self::recover_from_surface(surface);
        let mut ops = Self::fuse(spec_ops, observed);

        // §9.1 controlled discriminator probe: confirm reachability of concrete, unconfirmed GET ops
        // (spec-only) via a read-only GET through the harness — never trust the spec alone (H3).
        if allow_active_probe {
            for op in ops.iter_mut() {
                if op.reachable || op.mutating || op.method != "GET" || op.path.contains('{') {
                    continue;
                }
                let url = join_url(&op.server, &op.path);
                if !url.is_empty() && Self::confirm_reachable(op, &url, harness).await {
                    op.reachable = true;
                    if !op.provenance.iter().any(|p| p == "discriminator-probe") {
                        op.provenance.push("discriminator-probe".to_string());
                        op.provenance.sort();
                    }
                }
            }
        }

        // Fold concrete reachable GETs into the surface: `pages` feeds the existing CandidateExtractor
        // + XSS/IDOR/BOLA detectors (SC5); `discovered_endpoints` gives surface visibility (SC3).
        for ep in Self::concrete_get_endpoints(&ops) {
            if !surface.pages.iter().any(|p| p.url == ep.url) {
                surface.pages.push(PageEntry {
                    url: ep.url.clone(),
                    status: 200,
                    auth_state: "unauthenticated".to_string(),
                });
            }
            if !surface
                .discovered_endpoints
                .iter()
                .any(|d| d.url == ep.url && d.method == ep.method)
            {
                surface.discovered_endpoints.push(ep);
            }
        }
        surface.rest_operations = ops;

        // v11.0 P66 BIZLOGIC-02: thread spec-derived invariants (per-parameter + per-body-property
        // facets) into the surface carrier. Pure parse — no probe, no I/O. Failure is silent
        // (recover-and-degrade: a malformed spec yields no invariants, never a false clean).
        if let Some(s) = spec
            && let Ok(invs) = Self::import_invariants(s)
        {
            surface.declared_invariants.extend(invs);
        }
    }

    /// v11.0 P66 BIZLOGIC-02: derive typed invariants from an OpenAPI 3.x spec's `minimum`/`maximum`/
    /// `exclusiveMinimum`/`exclusiveMaximum`/`multipleOf`/`enum`/`required` facets and emit them as
    /// [`crate::surface::DeclaredInvariant`]s with `source: SpecDerived`. Currently extracted as zero
    /// constraints at HEAD — this fn is the threading. Sibling to [`Self::import_spec`] (same parse
    /// and same `parsed.operations()` walk; emitted separately so `import_spec`'s
    /// `Vec<RestOperation>` contract stays stable). Pure parse work — no probe, no network, no oracle.
    ///
    /// Facet → family mapping (RT:enum-values-rename — Rust field names):
    /// - `minimum`/`maximum`/`exclusive_minimum`/`exclusive_maximum`/`multiple_of` ⇒ `NumericBounds`
    ///   (any subset; constraint values are strings — RT:dec-precision-bridge).
    /// - `minimum == 0` (no exclusive floor below 0) ⇒ also `NonNegative` (canonical spec signal).
    /// - `enum_values` non-empty ⇒ `EnumOrRole` (`{"allowed":[…]}`).
    /// - `required` ⇒ not a probe target (presence is enforced by the harness scope gate, not the
    ///   bizlogic family); discarded silently.
    /// - `pattern` ⇒ v11 does NOT probe regex (out of scope, future work); discarded silently.
    ///
    /// Deterministic (sorted by `(method, path, field, kind)`). Net-free.
    pub fn import_invariants(spec: &str) -> Result<Vec<crate::surface::DeclaredInvariant>, String> {
        use crate::surface::DeclaredInvariant;
        use oas3::spec::{ObjectOrReference, Schema};
        let parsed = match oas3::from_json(spec) {
            Ok(s) => s,
            Err(json_err) => oas3::from_yaml(spec).map_err(|yaml_err| {
                format!("not valid OpenAPI JSON ({json_err}) or YAML ({yaml_err})")
            })?,
        };

        let mut out: Vec<DeclaredInvariant> = Vec::new();
        for (path, method, op) in parsed.operations() {
            let method = method.as_str().to_uppercase();

            // (a) Per-parameter facets.
            if let Ok(params) = op.parameters(&parsed) {
                for p in &params {
                    let Some(schema) = p.schema.as_ref() else {
                        continue;
                    };
                    let Ok(resolved) = schema.resolve(&parsed) else {
                        continue;
                    };
                    let Schema::Object(obj) = resolved else {
                        continue;
                    };
                    let ObjectOrReference::Object(os) = obj.as_ref() else {
                        continue;
                    };
                    let field = p.name.clone();
                    emit_schema_invariants(&mut out, &method, &path, &field, os);
                }
            }

            // (b) Per-body-property facets (only when the body's application/json schema is an
            // object with named properties — the cross-field oracle's domain).
            if let Ok(Some(rb)) = op.request_body(&parsed) {
                let Some(mt) = rb
                    .content
                    .get("application/json")
                    .or_else(|| rb.content.iter().next().map(|(_, v)| v))
                else {
                    continue;
                };
                let Ok(Some(schema)) = mt.schema(&parsed) else {
                    continue;
                };
                let Schema::Object(obj) = schema else {
                    continue;
                };
                let ObjectOrReference::Object(os) = obj.as_ref() else {
                    continue;
                };
                for (name, child) in &os.properties {
                    let Ok(Some(child_os)) = resolve_object(child, &parsed) else {
                        continue;
                    };
                    let field = format!("body.{name}");
                    emit_schema_invariants(&mut out, &method, &path, &field, &child_os);
                }
            }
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
}

/// Resolve a `Schema` (following `$ref`) to its `ObjectSchema` if it is an object schema; else None.
fn resolve_object(
    schema: &oas3::spec::Schema,
    spec: &oas3::Spec,
) -> Result<Option<oas3::spec::ObjectSchema>, oas3::spec::RefError> {
    use oas3::spec::{ObjectOrReference, Schema};
    let resolved = schema.resolve(spec)?;
    match resolved {
        Schema::Object(obj) => match obj.as_ref() {
            ObjectOrReference::Object(os) => Ok(Some(os.clone())),
            _ => Ok(None),
        },
        _ => Ok(None),
    }
}

/// Stable rank for [`crate::surface::InvariantKind`] so spec-derived output is deterministic across
/// families on the same `(method, path, field)`.
fn kind_rank(k: &crate::surface::InvariantKind) -> u8 {
    use crate::surface::InvariantKind;
    match k {
        InvariantKind::NumericBounds => 0,
        InvariantKind::NonNegative => 1,
        InvariantKind::EnumOrRole => 2,
        InvariantKind::CrossField => 3,
    }
}

/// Emit zero, one, or two [`crate::surface::DeclaredInvariant`]s from a single resolved ObjectSchema
/// node: `NumericBounds` (if any numeric facet present) + optionally `NonNegative` (if `minimum==0`
/// with no exclusive floor below 0) + `EnumOrRole` (if `enum_values` non-empty). The `pattern` and
/// `required` facets are NOT probe targets in v11 (regex out of scope; presence enforced by the
/// scope gate). `source` is stamped by the caller.
fn emit_schema_invariants(
    out: &mut Vec<crate::surface::DeclaredInvariant>,
    method: &str,
    path: &str,
    field: &str,
    os: &oas3::spec::ObjectSchema,
) {
    use crate::surface::{DeclaredInvariant, InvariantKind};
    use serde_json::json;
    // (1) NumericBounds — any numeric facet present.
    let has_numeric = os.minimum.is_some()
        || os.maximum.is_some()
        || os.exclusive_minimum.is_some()
        || os.exclusive_maximum.is_some()
        || os.multiple_of.is_some();
    if has_numeric {
        let mut c = serde_json::Map::new();
        if let Some(v) = &os.minimum {
            c.insert("min".to_string(), json!(number_to_string(v)));
        }
        if let Some(v) = &os.maximum {
            c.insert("max".to_string(), json!(number_to_string(v)));
        }
        if let Some(v) = &os.exclusive_minimum {
            c.insert("exclusiveMin".to_string(), json!(number_to_string(v)));
        }
        if let Some(v) = &os.exclusive_maximum {
            c.insert("exclusiveMax".to_string(), json!(number_to_string(v)));
        }
        if let Some(v) = &os.multiple_of {
            c.insert("multipleOf".to_string(), json!(number_to_string(v)));
        }
        out.push(DeclaredInvariant {
            method: method.to_string(),
            path: path.to_string(),
            field: field.to_string(),
            kind: InvariantKind::NumericBounds,
            source: crate::surface::InvariantSource::SpecDerived,
            constraint: serde_json::Value::Object(c),
        });
    }
    // (2) NonNegative — the canonical spec signal `minimum: 0` with no exclusive floor below 0.
    if let Some(min) = &os.minimum
        && min.as_f64() == Some(0.0)
        && os
            .exclusive_minimum
            .as_ref()
            .and_then(|n| n.as_f64())
            .map(|x| x >= 0.0)
            .unwrap_or(true)
    {
        out.push(DeclaredInvariant {
            method: method.to_string(),
            path: path.to_string(),
            field: field.to_string(),
            kind: InvariantKind::NonNegative,
            source: crate::surface::InvariantSource::SpecDerived,
            constraint: serde_json::Value::Object(serde_json::Map::new()),
        });
    }
    // (3) EnumOrRole — `enum_values` non-empty. Each value stringified: a JSON string value uses
    // its inner text; a number/bool uses `to_string()`; null/object/array falls back to JSON text.
    if !os.enum_values.is_empty() {
        let allowed: Vec<serde_json::Value> = os
            .enum_values
            .iter()
            .map(|v| match v {
                serde_json::Value::String(s) => serde_json::Value::String(s.clone()),
                other => serde_json::Value::String(other.to_string()),
            })
            .collect();
        let mut c = serde_json::Map::new();
        c.insert("allowed".to_string(), serde_json::Value::Array(allowed));
        out.push(DeclaredInvariant {
            method: method.to_string(),
            path: path.to_string(),
            field: field.to_string(),
            kind: InvariantKind::EnumOrRole,
            source: crate::surface::InvariantSource::SpecDerived,
            constraint: serde_json::Value::Object(c),
        });
    }
}

impl ProtocolAdapter for OpenApiAdapter {
    fn capability_id(&self) -> &str {
        Self::CAPABILITY_ID
    }

    fn report_capability(&self) -> Vec<AdapterCapability> {
        // §9.3 honest report — all four rows always present, never omitted, never "clean".
        let id = Self::CAPABILITY_ID;
        vec![
            AdapterCapability::new(
                id,
                "import",
                CapabilityStatus::Supported,
                "OpenAPI 3.x spec import (JSON + YAML) via oas3",
            ),
            AdapterCapability::new(
                id,
                "discover",
                CapabilityStatus::Supported,
                "description-free recovery from observed surface signals",
            ),
            AdapterCapability::new(
                id,
                "execute",
                CapabilityStatus::Supported,
                "read-only GET discriminator probe through the harness",
            ),
            AdapterCapability::new(
                id,
                "mutate",
                CapabilityStatus::PolicyBlocked,
                "mutating ops (POST/PUT/PATCH/DELETE) require allow_destructive; read-only default",
            ),
        ]
    }

    fn discover(
        &self,
        surface: &AttackSurface,
        _policy: &DiscoveryPolicy,
    ) -> Vec<RecoveredOperation> {
        Self::recover_from_surface(surface)
            .iter()
            .map(to_recovered)
            .collect()
    }

    fn import(&self, description: &str) -> Vec<RecoveredOperation> {
        match Self::import_spec(description) {
            Ok(ops) => ops.iter().map(to_recovered).collect(),
            Err(_) => Vec::new(),
        }
    }

    /// DISCOVER-01 (P75): infer the operation + its parameter schema from an observed response.
    /// Pure (no I/O). Diff/merges across repeated calls (per-endpoint accumulator in `&self`);
    /// common keys ⇒ required, rare ⇒ optional (retained); RT-06 type-conflict policy.
    #[cfg(feature = "discover")]
    fn normalize(&self, observation: &ProtocolObservation) -> Vec<RecoveredOperation> {
        openapi_normalize(&self.schemas, observation)
    }

    /// DISCOVER-02 (P75): infer producer-consumer `EffectLink`s from a batch (pure). Delegates
    /// to the shared RESTler-style engine. Run-scoped sentinel discipline is the caller's job.
    #[cfg(feature = "discover")]
    fn correlate(&self, observations: &[ProtocolObservation]) -> Vec<EffectLink> {
        crate::evo::correlate_observations(observations)
    }

    /// DISCOVER-04 schema-aware (RT-04, P75): build an `ExecutableMessage` drawing missing
    /// required bindings from the op's inferred schema. Pure. Returns `None` when the op has no
    /// method/endpoint (cannot synthesize a concrete message).
    #[cfg(feature = "discover")]
    fn synthesize(
        &self,
        operation: &RecoveredOperation,
        bindings: &[(String, String)],
    ) -> Option<ExecutableMessage> {
        openapi_synthesize(operation, bindings)
    }

    /// DISCOVER-03 (P76): execute a synthesized REST message through the sanctioned
    /// [`Harness::replay_as`] GET door (the same door `confirm_reachable` uses) + observe the
    /// response body (the discriminator reads its echo from the body). The `_disc` binding
    /// minted by `probe_with_token` is threaded onto the URL as a query param for GET-class
    /// methods (so a reflecting endpoint echoes it back in the body). Mutating methods never
    /// reach here — `discover_active` PolicyBlocks them before synthesizing. A gate-denied /
    /// failed send ⇒ empty (honest — no fabricated observation, never a false confirm).
    #[cfg(feature = "discover")]
    fn execute<'a>(
        &'a self,
        message: &'a ExecutableMessage,
        harness: &'a Harness,
    ) -> Pin<Box<dyn Future<Output = Vec<ProtocolObservation>> + Send + 'a>> {
        Box::pin(async move {
            // For a read method, append the discriminator binding (if present in the body) as a
            // query param so a reflecting GET endpoint echoes it. The body is otherwise ignored
            // for GET (HTTP has no GET body).
            let mut url = message.endpoint.clone();
            let method_upper = message.method.to_ascii_uppercase();
            let is_read = matches!(method_upper.as_str(), "GET" | "HEAD" | "OPTIONS" | "TRACE");
            if is_read
                && let Some(body) = message.body.as_deref()
                && let Some(disc) = extract_disc(body)
            {
                let sep = if url.contains('?') { '&' } else { '?' };
                url.push(sep);
                url.push_str("_disc=");
                url.push_str(&disc);
            }
            let candidate = Candidate {
                method: method_upper,
                url,
                locus: Locus::PathSegment(0),
                endpoint_template: message.endpoint.clone(),
            };
            match harness.replay_as(harness.owner(), &candidate).await {
                Ok(res) => vec![ProtocolObservation {
                    endpoint: message.endpoint.clone(),
                    status: res.status,
                    body: res.body,
                }],
                Err(_) => Vec::new(),
            }
        })
    }

    /// DISCOVER-03 (P76 SC4 gap-closure): the metered variant of [`OpenApiAdapter::execute`] —
    /// IDENTICAL candidate construction + `_disc` query-param threading, but the send routes
    /// through [`Harness::replay_as_metered`] instead of [`Harness::replay_as`], so gate 4
    /// spends from the RESERVED `budget` partition, NEVER the shared detect budget (RT-13 /
    /// locked-constraint #7). Discovery K=3 probes can NEVER starve XSS/IDOR/BOLA detection.
    /// Same sanctioned GET door — NO new send-class / NO new Harness door (extend-never-bypass).
    #[cfg(feature = "discover")]
    fn execute_for_discovery<'a>(
        &'a self,
        message: &'a ExecutableMessage,
        harness: &'a Harness,
        budget: &'a crate::detect::harness::EnumBudget,
    ) -> Pin<Box<dyn Future<Output = Vec<ProtocolObservation>> + Send + 'a>> {
        Box::pin(async move {
            let mut url = message.endpoint.clone();
            let method_upper = message.method.to_ascii_uppercase();
            let is_read = matches!(method_upper.as_str(), "GET" | "HEAD" | "OPTIONS" | "TRACE");
            if is_read
                && let Some(body) = message.body.as_deref()
                && let Some(disc) = extract_disc(body)
            {
                let sep = if url.contains('?') { '&' } else { '?' };
                url.push(sep);
                url.push_str("_disc=");
                url.push_str(&disc);
            }
            let candidate = Candidate {
                method: method_upper,
                url,
                locus: Locus::PathSegment(0),
                endpoint_template: message.endpoint.clone(),
            };
            match harness
                .replay_as_metered(harness.owner(), &candidate, budget)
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

/// OpenAPI `normalize` body (pure; `#[cfg(feature="discover")]`). Parses `"METHOD path"`,
/// infers + accumulates the schema, returns the op with the merged `InferredSchema` carried as
/// JSON in `inferred_schema`. Provenance `Observed` (the op was directly observed via its
/// response); the schema's honesty is the evidence-status axis (P76).
#[cfg(feature = "discover")]
fn openapi_normalize(
    schemas: &parking_lot::Mutex<std::collections::HashMap<String, crate::evo::SchemaAccumulator>>,
    observation: &ProtocolObservation,
) -> Vec<RecoveredOperation> {
    use crate::evo::{freeze_schema, merge_observation};
    use super::{DiscoveryProvenance, RecoveredOperation as RO};
    let (method, path) = split_method_path(&observation.endpoint);
    let op_id = format!("{method} {}", normalize_path(path));
    let body_val = serde_json::from_str::<serde_json::Value>(&observation.body)
        .unwrap_or(serde_json::Value::Null);
    let schema = {
        let mut store = schemas.lock();
        let acc = store.entry(op_id.clone()).or_default();
        merge_observation(acc, &body_val);
        freeze_schema(acc)
    };
    let op = RO {
        adapter: OpenApiAdapter::CAPABILITY_ID.to_string(),
        id: op_id,
        method: method.to_string(),
        endpoint: observation.endpoint.clone(),
        evidence: vec!["observed".to_string()],
        reachable: false, // P76 confirms via active probe
        provenance: DiscoveryProvenance::Observed,
        inferred_schema: Some(schema.to_json()),
        evidence_status: super::DiscoveryEvidence::Inferred,
    };
    vec![op]
}

/// OpenAPI `synthesize` body (pure; `#[cfg(feature="discover")]`). Builds a JSON body from the
/// explicit bindings augmented with schema-derived required-field placeholders.
#[cfg(feature = "discover")]
fn openapi_synthesize(
    operation: &RecoveredOperation,
    bindings: &[(String, String)],
) -> Option<ExecutableMessage> {
    use crate::evo::{parse_schema, schema_derived_bindings};
    let schema = operation
        .inferred_schema
        .as_deref()
        .and_then(parse_schema);
    let final_bindings = match &schema {
        Some(s) => schema_derived_bindings(s, bindings),
        None => bindings.to_vec(),
    };
    let mut map = serde_json::Map::new();
    for (k, v) in &final_bindings {
        map.insert(k.clone(), serde_json::Value::String(v.clone()));
    }
    let body = serde_json::to_string(&serde_json::Value::Object(map)).ok()?;
    // v15.0 P86 (DISCOVER-10 witness / FIT-02): a schema-blind realization stub
    // (`realize_invoke_metered`, `discover.rs`) carries the operation ONLY as its op-id
    // ("METHOD url") — its `endpoint`/`method` fields are empty. Fall back to parsing the op-id so
    // the PRODUCTION adapter realizes a seeded `Action::Invoke` gene into a CONCRETE metered probe
    // (⇒ a canary-echoed realization sets `calibrated_ops > 0`, closing v13's moot-fitness gap).
    // The `discover_active` probe path always supplies a populated `endpoint` (its ops come from
    // `discover` → `to_recovered`), so that path is unaffected — this only lights the empty-stub
    // executor-realize path that was silently synthesizing an empty-endpoint (gate-denied) message.
    let (method, endpoint) = if operation.endpoint.is_empty() {
        let (m, p) = split_method_path(&operation.id);
        (m.to_string(), p.to_string())
    } else {
        (operation.method.clone(), operation.endpoint.clone())
    };
    Some(ExecutableMessage {
        adapter: operation.adapter.clone(),
        endpoint,
        method,
        body: Some(body),
    })
}

/// Split `"METHOD path"` into `(method, path)`; defaults to `("GET", whole)` when no method
/// prefix is present.
#[cfg(feature = "discover")]
fn split_method_path(endpoint: &str) -> (&str, &str) {
    match endpoint.find(' ') {
        Some(i) if endpoint[..i].chars().all(|c| c.is_ascii_uppercase()) && i <= 8 => {
            (&endpoint[..i], &endpoint[i + 1..])
        }
        _ => ("GET", endpoint),
    }
}

/// Extract the `_disc` discriminator binding value from a synthesized JSON body (the
/// discriminator token `probe_with_token` mints). Hand-rolled parse (the body is a flat JSON
/// object of string bindings from `openapi_synthesize`). `None` on any parse failure or absent
/// field — the caller treats None as "no discriminator to thread onto the URL".
#[cfg(feature = "discover")]
fn extract_disc(body: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(body).ok()?;
    v.get("_disc")?.as_str().map(|s| s.to_string())
}

/// Map a recovered [`RestOperation`] into the uniform [`RecoveredOperation`] fact.
fn to_recovered(op: &RestOperation) -> RecoveredOperation {
    RecoveredOperation {
        adapter: OpenApiAdapter::CAPABILITY_ID.to_string(),
        id: format!("{} {}", op.method, op.path),
        method: op.method.clone(),
        endpoint: join_url(&op.server, &op.path),
        evidence: op.provenance.clone(),
        reachable: op.reachable,
        ..Default::default()
    }
}

/// Merge `op` into the fusion accumulator keyed by `(method, normalized-path)`. `is_observed` marks
/// the observed side, whose concrete path replaces the spec template on a match.
fn merge_into(
    map: &mut BTreeMap<(String, String), RestOperation>,
    op: RestOperation,
    is_observed: bool,
) {
    let key = (op.method.clone(), normalize_path(&op.path));
    match map.get_mut(&key) {
        Some(existing) => {
            if is_observed {
                existing.path = op.path.clone();
            }
            if existing.server.is_empty() && !op.server.is_empty() {
                existing.server = op.server.clone();
            }
            existing.reachable |= op.reachable;
            existing.has_request_body |= op.has_request_body;
            existing.mutating |= op.mutating;
            union_sorted(&mut existing.provenance, &op.provenance);
            union_sorted(&mut existing.security, &op.security);
            union_sorted(
                &mut existing.request_body_media_types,
                &op.request_body_media_types,
            );
            for p in op.params {
                if !existing
                    .params
                    .iter()
                    .any(|q| q.name == p.name && q.location == p.location)
                {
                    existing.params.push(p);
                }
            }
            existing
                .params
                .sort_by(|a, b| a.location.cmp(&b.location).then(a.name.cmp(&b.name)));
        }
        None => {
            map.insert(key, op);
        }
    }
}

/// Union `b` into `a`, then sort + dedup (deterministic provenance/tag merge).
fn union_sorted(a: &mut Vec<String>, b: &[String]) {
    for x in b {
        if !a.contains(x) {
            a.push(x.clone());
        }
    }
    a.sort();
    a.dedup();
}

/// Normalize a path template for fusion keying: `{anything}` placeholders and concrete id-like
/// segments (all-digit / canonical UUID) both collapse to `{id}` so a spec template and a concrete
/// observed path map to the same key.
fn normalize_path(path: &str) -> String {
    path.split('/')
        .map(|seg| {
            let is_placeholder = seg.starts_with('{') && seg.ends_with('}') && seg.len() >= 2;
            let is_id_like =
                !seg.is_empty() && (seg.bytes().all(|c| c.is_ascii_digit()) || is_uuid(seg));
            if is_placeholder || is_id_like {
                "{id}".to_string()
            } else {
                seg.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// Recognize the canonical 8-4-4-4-12 UUID shape (hex + dashes).
fn is_uuid(s: &str) -> bool {
    let groups = [8usize, 4, 4, 4, 12];
    let parts: Vec<&str> = s.split('-').collect();
    if parts.len() != groups.len() {
        return false;
    }
    parts
        .iter()
        .zip(groups.iter())
        .all(|(p, &n)| p.len() == n && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Join a base server URL with an operation path (`server` trailing `/` trimmed; single separator).
fn join_url(server: &str, path: &str) -> String {
    if server.is_empty() {
        return path.to_string();
    }
    let s = server.trim_end_matches('/');
    if path.starts_with('/') {
        format!("{s}{path}")
    } else {
        format!("{s}/{path}")
    }
}

/// The `scheme://host[:port]` origin of a URL (empty when the URL has no host).
fn origin_of(u: &Url) -> String {
    match u.host_str() {
        Some(host) => match u.port() {
            Some(port) => format!("{}://{}:{}", u.scheme(), host, port),
            None => format!("{}://{}", u.scheme(), host),
        },
        None => String::new(),
    }
}

/// Map an `oas3` [`oas3::spec::ParameterIn`] to its lowercase location string.
fn param_location(loc: &oas3::spec::ParameterIn) -> String {
    use oas3::spec::ParameterIn;
    match loc {
        ParameterIn::Query => "query",
        ParameterIn::Header => "header",
        ParameterIn::Path => "path",
        ParameterIn::Cookie => "cookie",
    }
    .to_string()
}
/// Map an `oas3` [`oas3::spec::TypeSet`] to its lowercase JSON-Schema type string (best-effort;
/// empty when the spec gave no type). Used by [`extract_body_schema`] + the spec-derived invariant
/// emitter.
fn schema_type_string(ts: Option<&oas3::spec::SchemaTypeSet>) -> String {
    use oas3::spec::{SchemaType, SchemaTypeSet};
    match ts {
        Some(SchemaTypeSet::Single(t)) => match t {
            SchemaType::Integer => "integer",
            SchemaType::Number => "number",
            SchemaType::String => "string",
            SchemaType::Boolean => "boolean",
            SchemaType::Null => "null",
            SchemaType::Object => "object",
            SchemaType::Array => "array",
        }
        .to_string(),
        // Multi-type sets + absent type ⇒ empty (v11 oracles key off single-type fields only).
        _ => String::new(),
    }
}

/// Stringify a `serde_json::Number` for the body-shape carrier (RT:dec-precision-bridge: spec-derived
/// bounds are exact to f64 precision via `Number::to_string()` — ryu shortest-round-trip, NOT the
/// source literal; integer bounds are exact under both).
fn number_to_string(n: &serde_json::Number) -> String {
    n.to_string()
}

/// v11.0 P66 BIZLOGIC-02: extract a [`crate::surface::BodyFieldSchema`] from an `oas3` ObjectSchema,
/// recursively walking `properties` (nested objects) + `items` (arrays). Resolves `$ref` through the
/// spec (single-level per property; safe — the oas3 resolver follows chains). Returns `None` only
/// when `oas3` handed back a `Boolean` schema at this node (a primitive schema is still useful — its
/// facets + type tag are carried even when it has no `properties`). `required` is set by the PARENT
/// walk (it knows the child's name + the parent's `required` list); the top-level body call passes
/// `false` (the body's existence is gated by `has_request_body`, not this flag).
fn extract_body_schema(
    os: &oas3::spec::ObjectSchema,
    spec: &oas3::Spec,
) -> Option<crate::surface::BodyFieldSchema> {
    use crate::surface::BodyFieldSchema;
    use oas3::spec::{ObjectOrReference, Schema};
    let field_type = schema_type_string(os.schema_type.as_ref());
    // Walk child properties: each child's `required` flag is `parent.required.contains(name)`.
    let mut properties: BTreeMap<String, BodyFieldSchema> = BTreeMap::new();
    for (name, child) in &os.properties {
        let Some(resolved) = child.resolve(spec).ok() else {
            continue;
        };
        let child_required = os.required.iter().any(|r| r == name);
        if let Schema::Object(obj) = resolved
            && let oas3::spec::ObjectOrReference::Object(child_os) = obj.as_ref()
            && let Some(mut bfs) = extract_body_schema(child_os, spec)
        {
            bfs.required = child_required;
            properties.insert(name.clone(), bfs);
        }
    }
    let items = os
        .items
        .as_ref()
        .and_then(|b| b.resolve(spec).ok())
        .and_then(|s| match s {
            Schema::Object(obj) => match obj.as_ref() {
                ObjectOrReference::Object(child_os) => extract_body_schema(child_os, spec),
                _ => None,
            },
            _ => None,
        })
        .map(Box::new);
    Some(BodyFieldSchema {
        field_type,
        required: false,
        min: os.minimum.as_ref().map(number_to_string),
        max: os.maximum.as_ref().map(number_to_string),
        exclusive_min: os.exclusive_minimum.as_ref().map(number_to_string),
        exclusive_max: os.exclusive_maximum.as_ref().map(number_to_string),
        multiple_of: os.multiple_of.as_ref().map(number_to_string),
        pattern: os.pattern.clone(),
        enum_values: os
            .enum_values
            .iter()
            .map(|v| match v {
                serde_json::Value::String(s) => s.clone(),
                other => other.to_string(),
            })
            .collect(),
        items,
        properties,
    })
}

/// NEGATIVE CONTROL — see [`super::graphql::_bypass_direct_send`]. Compiled ONLY under
/// `--features test-bypass`.
#[cfg(feature = "test-bypass")]
pub async fn _bypass_direct_send(url: &str) -> anyhow::Result<reqwest::Response> {
    Ok(reqwest::get(url).await?)
}
