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
use super::{DiscoveryPolicy, EffectLink, ProtocolAdapter, RecoveredOperation};
use crate::detect::candidate::{Candidate, Locus};
use crate::detect::harness::Harness;
use crate::report::{AttackSurface, PageEntry};
use crate::surface::{DiscoveredEndpoint, RestOperation, RestParam};

/// The REST/OpenAPI protocol adapter.
#[derive(Debug, Default)]
pub struct OpenApiAdapter;

impl OpenApiAdapter {
    /// The adapter identity used across the capability table + operation provenance.
    pub const CAPABILITY_ID: &'static str = "openapi";

    /// Construct the adapter.
    pub fn new() -> Self {
        Self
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

            let (has_request_body, request_body_media_types) = match op.request_body(&parsed) {
                Ok(Some(rb)) => {
                    let mut m: Vec<String> = rb.content.keys().cloned().collect();
                    m.sort();
                    m.dedup();
                    (true, m)
                }
                _ => (false, Vec::new()),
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

/// NEGATIVE CONTROL — see [`super::graphql::_bypass_direct_send`]. Compiled ONLY under
/// `--features test-bypass`.
#[cfg(feature = "test-bypass")]
pub async fn _bypass_direct_send(url: &str) -> anyhow::Result<reqwest::Response> {
    Ok(reqwest::get(url).await?)
}
