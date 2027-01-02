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
#[cfg(feature = "discover")]
use super::ExecutableMessage;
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
        let parsed = parse_spec(spec)?;
        let (ops, refused) = Self::operations_of(&parsed.spec);
        warn_refused_references(parsed.refused + refused);
        Ok(ops)
    }

    /// The operations of a parsed description, and the number of references that were not followed
    /// for their length (the caller names them, once for the whole import).
    fn operations_of(parsed: &oas3::Spec) -> (Vec<RestOperation>, usize) {
        // the server of the document; an operation or its path item may name its own (openapi-v2-5)
        let document_server = parsed
            .primary_server()
            .map(|s| fill_server_variables(&s.url, &s.variables))
            .unwrap_or_default();

        let mut ops: Vec<RestOperation> = Vec::new();
        // Whole-description allowances (see the constants): the main one for bodies, the reserve that
        // pays each later body its floor, and the text copied into operations.
        let mut description_nodes_left = MAX_DESCRIPTION_SCHEMA_NODES;
        let mut reserve_nodes_left = DESCRIPTION_RESERVE_SCHEMA_NODES;
        let mut text = Room::new(MAX_COPIED_TEXT_BYTES);
        let mut caches = ImportCaches::default();
        let mut cut_bodies = 0usize;
        let mut unresolved = Unresolved::default();
        // (address of the server object, its filled text) for the last path item that has a server of its
        // own: paths that refer to one component share the object, so it is filled once for all of them
        let mut path_server: Option<(usize, String)> = None;
        let PathItemOperations { operations, not_followed } = path_item_operations(parsed);
        for Described { path, method, op, servers: path_servers, inherited } in operations {
            let method = method.as_str().to_uppercase();
            let mutating = !matches!(method.as_str(), "GET" | "HEAD" | "OPTIONS" | "TRACE");

            let mut params: Vec<RestParam> = Vec::new();
            {
                let ps = operation_parameters(op, &inherited, parsed, &mut caches.refused, Some(&mut unresolved));
                for p in ps {
                    let location = param_location(&p.location);
                    if !text.take(p.name.len() + location.len() + COPIED_ITEM_BYTES) {
                        break;
                    }
                    let required = p.required.unwrap_or(location == "path");
                    params.push(RestParam {
                        name: p.name.clone(),
                        location,
                        required,
                    });
                }
            }

            let (has_request_body, request_body_media_types, request_body_schema) =
                match operation_request_body(op, parsed, &mut caches.refused) {
                    Some(rb) => {
                        let mut m: Vec<String> = Vec::new();
                        for media_type in rb.content.keys() {
                            if !text.take(media_type.len() + COPIED_ITEM_BYTES) {
                                break;
                            }
                            m.push(media_type.clone());
                        }
                        m.sort();
                        m.dedup();
                        // v11.0 P66 BIZLOGIC-02 ([RT:cross-field-body-shape]): thread the body
                        // ObjectSchema so the P68 cross-field oracle can walk the skeleton. Prefer
                        // `application/json`; fall back to the first content key. Resolve `$ref`
                        // through `MediaType::schema(&spec)` (oas3 follows it). None ⇒ no body /
                        // non-object / unresolvable ⇒ P68 family `Unavailable` for this op.
                        let media = rb
                            .content
                            .get("application/json")
                            .or_else(|| rb.content.iter().next().map(|(_, v)| v));
                        let body_schema = media
                            .and_then(|mt| mt.schema.as_ref())
                            .and_then(|s| deref_schema(s, parsed, &mut caches.refused))
                            .map(|(name, os)| {
                                // A body draws on the main allowance while that holds a floor; after
                                // that on the reserve, one floor at a time, and when the reserve is
                                // spent it keeps its root node only (budget 1).
                                let from_main = description_nodes_left >= MIN_BODY_SCHEMA_NODES;
                                let budget = if from_main {
                                    MAX_BODY_SCHEMA_NODES.min(description_nodes_left)
                                } else {
                                    MIN_BODY_SCHEMA_NODES.min(reserve_nodes_left).max(1)
                                };
                                let (schema, used, cut) = extract_body_schema(name, os, parsed, budget, &mut caches);
                                if from_main {
                                    description_nodes_left -= used.min(description_nodes_left);
                                } else {
                                    reserve_nodes_left = reserve_nodes_left.saturating_sub(used);
                                }
                                if cut {
                                    cut_bodies += 1;
                                }
                                if cut && cut_bodies <= MAX_LOGGED_BODY_CUTS {
                                    // the path is target text: not logged when secretscan is on
                                    #[cfg(feature = "secretscan")]
                                    let path = "[withheld]";
                                    tracing::warn!(
                                        method = %method, path = ?path, nodes = used, body_bound = MAX_BODY_SCHEMA_NODES,
                                        depth_bound = MAX_BODY_SCHEMA_DEPTH, description_nodes_left, reserve_nodes_left,
                                        "request body schema cut: the node, depth or whole-description bound was reached"
                                    );
                                }
                                schema
                            })
                            .map(|mut schema| {
                                if let Some(examples) = media.and_then(|mt| mt.examples.as_ref()) {
                                    apply_body_example(&mut schema, examples);
                                }
                                schema
                            });
                        (true, m, body_schema)
                    }
                    None => (false, Vec::new(), None),
                };

            let mut security: Vec<String> = Vec::new();
            for name in op.security.iter().flat_map(|req| req.0.keys()) {
                if !text.take(name.len() + COPIED_ITEM_BYTES) {
                    break;
                }
                security.push(name.clone());
            }
            security.sort();
            security.dedup();

            let mut provenance = vec!["openapi-spec".to_string()];
            // OpenAPI 3.x: the servers of an operation replace those of its path item, which replace
            // those of the document; the first is the default. Each is filled like the document's,
            // and `enrich_surface` resolves and scope-checks it in the same way. The text is
            // borrowed, and copied only when the allowance of copied text pays for it: the operations
            // of one path follow each other, so the filled server of a path is kept for them.
            let operation_server = op.servers.first().map(|s| fill_server_variables(&s.url, &s.variables));
            if operation_server.is_none()
                && let Some(own) = path_servers.first()
                && path_server.as_ref().is_none_or(|(of, _)| *of != std::ptr::from_ref(own) as usize)
            {
                path_server = Some((std::ptr::from_ref(own) as usize, fill_server_variables(&own.url, &own.variables)));
            }
            let server_text: &str = match (&operation_server, &path_server) {
                (Some(own), _) => own,
                (None, Some((_, filled))) if !path_servers.is_empty() => filled,
                _ => &document_server,
            };
            let server = if text.take(server_text.len() + COPIED_ITEM_BYTES) {
                server_text.to_string()
            } else {
                // the description named a host that this operation no longer holds: `enrich_surface`
                // must not take it for an absent server and guess the seed host
                if !server_text.is_empty() {
                    provenance.push(SERVER_DROPPED.to_string());
                }
                String::new()
            };
            ops.push(RestOperation {
                method,
                path,
                server,
                params,
                has_request_body,
                request_body_media_types,
                security,
                provenance,
                reachable: false,
                mutating,
                #[cfg(feature = "proto")]
                request_body_schema,
                #[cfg(feature = "proto")]
                answer_fields: Default::default(),
            });
        }
        // each unresolvable reference is named by `Unresolved` (not with secretscan on), the count here
        if unresolved.count > 0 {
            tracing::warn!(count = unresolved.count, "OpenAPI parameters could not be resolved and were dropped");
        }
        // a path item that is a reference to another file or to nothing: counted, never named
        if not_followed > 0 {
            tracing::warn!(count = not_followed, "OpenAPI path items were left out (a reference to elsewhere, or past an allowance for followed references or for the text of paths), their operations are not imported");
        }
        // one line for the limits of the whole description; it holds no target text
        if cut_bodies > MAX_LOGGED_BODY_CUTS {
            tracing::warn!(cut_bodies, logged = MAX_LOGGED_BODY_CUTS, "request body schemas cut: the further cuts are not logged one by one");
        }
        if text.cut {
            tracing::warn!(
                limit = MAX_COPIED_TEXT_BYTES,
                "operation text cut: the allowance for server, parameter, security and media type text was spent, so later operations keep less of it"
            );
        }

        ops.sort_by(|a, b| a.path.cmp(&b.path).then(a.method.cmp(&b.method)));
        (ops, caches.refused)
    }

    /// Description-free recovery from observed surface signals: each fetched `pages[]` URL becomes a
    /// live GET op (`provenance=["observed"]`, `reachable=true`, query keys as params); each
    /// `discovered_endpoints[]` becomes an unconfirmed op (`reachable=false`) tagged `js-callsite`
    /// (JS-sourced) or `route-template`. Deduplicated by `(method, origin, path)`.
    pub fn recover_from_surface(surface: &AttackSurface) -> Vec<RestOperation> {
        let mut out: Vec<RestOperation> = Vec::new();
        // (method, origin, path): the same path on another host is another operation
        let mut seen: BTreeSet<(String, String, String)> = BTreeSet::new();

        for page in &surface.pages {
            let Ok(u) = Url::parse(&page.url) else {
                continue;
            };
            let method = "GET".to_string();
            let path = u.path().to_string();
            if !seen.insert((method.clone(), origin_of(&u), path.clone())) {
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
                #[cfg(feature = "proto")]
                answer_fields: Default::default(),
            });
        }

        for de in &surface.discovered_endpoints {
            let method = de.method.to_uppercase();
            let (path, server) = match Url::parse(&de.url) {
                Ok(u) => (u.path().to_string(), origin_of(&u)),
                Err(_) => (de.url.clone(), String::new()),
            };
            if !seen.insert((method.clone(), server.clone(), path.clone())) {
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
                #[cfg(feature = "proto")]
                answer_fields: Default::default(),
            });
        }

        out
    }

    /// §9.1 evidence fusion: merge spec + observed ops by address, the method and the full address
    /// (the origin of the server, and its base path joined with the path) with id-like path segments
    /// (all-digit / UUID) and `{template}` placeholders both collapsed to `{id}`. On a match:
    /// union+sort+dedup provenance/params/media/security, `reachable = spec || observed`, and the
    /// observed server and concrete path are kept. A spec-only op (no observed match) stays
    /// `reachable=false`.
    ///
    /// Two operations with different addresses stay two operations, each tested at its own address
    /// when the scope allows it. An observed operation that no described operation matches at its
    /// own address takes over the parameters, body, media types and security of the described
    /// operation with the same method and the same path (base path included) on another host,
    /// which stays in the result as it was described: a description that names the production host
    /// still helps on a test host, and its operation is not marked as observed. One described
    /// operation is handed to at most [`MAX_HOSTS_PER_DESCRIPTION`] observed operations: those of the
    /// seed's origin first (known to `enrich_surface` only), then fetched ones.
    ///
    /// Deterministic output (sorted by `(method, path)`, an observed operation before a described one
    /// of the same method and path, then by server).
    pub fn fuse(spec: Vec<RestOperation>, observed: Vec<RestOperation>) -> Vec<RestOperation> {
        fuse_tracked(spec, observed, None).0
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
    ///
    /// Returns where fusion moved the described operations, for bounds that are declared later by
    /// method and path (see [`OperationMoves::follow`]).
    pub async fn enrich_surface(
        surface: &mut AttackSurface,
        spec: Option<&str>,
        harness: &Harness,
        allow_active_probe: bool,
    ) -> OperationMoves {
        // The description is read once for the operations and the invariants, and a failure is named
        // once: a refused description has named itself, any other is named here.
        let (mut spec_ops, mut invariants) = match spec.map(parse_spec) {
            Some(Ok(parsed)) => {
                let (ops, op_refused) = Self::operations_of(&parsed.spec);
                let (invariants, invariant_refused) = Self::invariants_of(&parsed.spec);
                // both walks follow the same parameters and bodies (the invariants also some schemas the
                // operations do not read), so the larger count is the number of references
                warn_refused_references(parsed.refused + op_refused.max(invariant_refused));
                (ops, invariants)
            }
            Some(Err(error)) => {
                if !error.starts_with(REFUSED) {
                    warn_unreadable(&error);
                }
                (Vec::new(), Vec::new())
            }
            None => (Vec::new(), Vec::new()),
        };
        // The address of a described operation is settled before it is merged with an observed one:
        // merging is by address.
        for op in spec_ops.iter_mut() {
            resolve_server(op, &surface.seed);
        }
        // Each invariant takes the address of its operation: operations of one method and path can
        // differ in their servers, and the detectors test the invariant at its own (openapi-v4-4).
        // A method and a path name one described operation. The text is copied against the same
        // allowance as the text of the operations; an invariant that gets none has no address.
        {
            let servers: std::collections::HashMap<(&str, &str), &str> =
                spec_ops.iter().map(|op| ((op.method.as_str(), op.path.as_str()), op.server.as_str())).collect();
            let mut text = Room::new(MAX_COPIED_TEXT_BYTES);
            for invariant in invariants.iter_mut() {
                if let Some(server) = servers.get(&(invariant.method.as_str(), invariant.path.as_str())).filter(|s| !s.is_empty())
                    && text.take(server.len() + COPIED_ITEM_BYTES)
                {
                    invariant.server = server.to_string();
                }
            }
        }
        let mut observed = Self::recover_from_surface(surface);
        // what the crawl listed itself (`--undoc-discovery`) is evidence too: it keeps its tag, and an
        // operation that no page names stays in the list
        let mut listed = std::mem::take(&mut surface.rest_operations);
        listed.retain(|op| !is_withheld(op));
        // fusion makes one operation of two addresses that differ in an id: both stay pages to test
        let listed_reads = Self::concrete_get_endpoints(&listed);
        observed.append(&mut listed);
        let seed_origin = Url::parse(&surface.seed).ok().map(|seed| origin_of(&seed));
        let (mut ops, moves) = fuse_tracked(spec_ops, observed, seed_origin.as_deref());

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
        for ep in Self::concrete_get_endpoints(&ops).into_iter().chain(listed_reads) {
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
        // what was declared before this call (a caller's own bounds) follows the operations too
        let moves = OperationMoves(moves);
        surface.declared_invariants = moves.follow(std::mem::take(&mut surface.declared_invariants));
        surface.declared_invariants.extend(moves.follow(invariants));
        moves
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
    /// Bounded: the work and output of one import stay below [`MAX_DESCRIPTION_INVARIANT_UNITS`] plus
    /// [`INVARIANT_RESERVE_UNITS`] units however many operations share a schema (see
    /// [`emit_schema_invariants`] for what a unit pays). Each operation draws on the main allowance
    /// while it holds a floor, then on the reserve; when that is spent the import stops. One warning
    /// without target text says so. An `enum` list that does not fit yields no `EnumOrRole` invariant:
    /// it is never cut short.
    ///
    /// Deterministic (sorted by `(method, path, field, kind)`). Net-free.
    pub fn import_invariants(spec: &str) -> Result<Vec<crate::surface::DeclaredInvariant>, String> {
        let parsed = parse_spec(spec)?;
        let (invariants, refused) = Self::invariants_of(&parsed.spec);
        warn_refused_references(parsed.refused + refused);
        Ok(invariants)
    }

    /// The invariants of a parsed description, and the number of references that were not followed
    /// for their length.
    fn invariants_of(parsed: &oas3::Spec) -> (Vec<crate::surface::DeclaredInvariant>, usize) {
        use crate::surface::DeclaredInvariant;

        let mut out: Vec<DeclaredInvariant> = Vec::new();
        let mut main = MAX_DESCRIPTION_INVARIANT_UNITS;
        let mut reserve = INVARIANT_RESERVE_UNITS;
        let mut caches = ImportCaches::default();
        let mut cut = false;
        for Described { path, method, op, inherited, .. } in path_item_operations(parsed).operations {
            let method = method.as_str().to_uppercase();

            // An operation draws on the main allowance while that holds a floor, then gets one floor
            // from the reserve; when the reserve is spent the import stops.
            let from_main = main >= MIN_OPERATION_INVARIANT_UNITS;
            let granted = if from_main { main } else { reserve.min(MIN_OPERATION_INVARIANT_UNITS) };
            if granted == 0 {
                cut = true;
                break;
            }
            let mut room = Room::new(granted);
            'operation: {
                // (a) Per-parameter facets.
                for p in operation_parameters(op, &inherited, parsed, &mut caches.refused, None) {
                    if !room.take(1 + text_units(p.name.len())) {
                        break 'operation;
                    }
                    let Some(schema) = p.schema.as_ref() else {
                        continue;
                    };
                    let Some((_, os)) = deref_schema(schema, parsed, &mut caches.refused) else {
                        continue;
                    };
                    if !emit_schema_invariants(&mut out, &method, &path, &p.name, os, &mut room, &mut caches) {
                        break 'operation;
                    }
                }

                // (b) Per-body-property facets (only when the body's application/json schema is an
                // object with named properties — the cross-field oracle's domain).
                if let Some(rb) = operation_request_body(op, parsed, &mut caches.refused) {
                    let Some(mt) = rb
                        .content
                        .get("application/json")
                        .or_else(|| rb.content.iter().next().map(|(_, v)| v))
                    else {
                        break 'operation;
                    };
                    let Some((_, os)) = mt.schema.as_ref().and_then(|schema| deref_schema(schema, parsed, &mut caches.refused)) else {
                        break 'operation;
                    };
                    for (name, child) in &os.properties {
                        // every property looked at is paid for, also one that is skipped
                        if !room.take(1 + text_units(name.len())) {
                            break 'operation;
                        }
                        let Some((_, child_os)) = deref_schema(child, parsed, &mut caches.refused) else {
                            continue;
                        };
                        let field = format!("body.{name}");
                        if !emit_schema_invariants(&mut out, &method, &path, &field, child_os, &mut room, &mut caches) {
                            break 'operation;
                        }
                    }
                }
            }
            let used = granted.saturating_sub(room.left);
            if from_main {
                main = main.saturating_sub(used);
            } else {
                reserve = reserve.saturating_sub(used);
            }
            cut |= room.cut;
        }
        if cut {
            // one line for the whole description; it holds no target text
            tracing::warn!(
                invariants = out.len(),
                bound_units = MAX_DESCRIPTION_INVARIANT_UNITS + INVARIANT_RESERVE_UNITS,
                "invariant import cut: a bound was reached, so some operations, fields or enum lists have no declared invariants"
            );
        }

        out.sort_by(|a, b| {
            a.method
                .cmp(&b.method)
                .then(a.path.cmp(&b.path))
                .then(a.field.cmp(&b.field))
                .then(kind_rank(&a.kind).cmp(&kind_rank(&b.kind)))
        });
        (out, caches.refused)
    }
}

/// Largest [`Tally::weight`] a description may have. The `oas3` model reads a schema through untagged
/// enums, so each nesting level of a value holds a copy of everything below it: the memory of the
/// parse is about the weight (depth times size, in bytes), and a 1.0 MB file nested 100 levels takes
/// 3 GB. In YAML an alias is replayed in full each time it is used, which the weight counts too.
/// Measured (release build, import of operations and invariants, peak resident memory): Kubernetes
/// core v1 2.2e7 (20 MB), Stripe 1.2e8 (68 MB), GitHub 2.1e8 (108 MB), Microsoft Graph 6.1e8 (669 MB).
/// The bound is 1.5 times Graph, the largest description known. The worst description this admits
/// with the weight alone (7.66 million numbers in one `x-` list, 0.76 GiB in JSON, 1.69 GiB in YAML)
/// is measured the same way; with the objects bound too, see [`MAX_PARSE_SUM_TENTHS`].
pub const MAX_PARSE_WEIGHT: u64 = 920_000_000;

/// Most objects (JSON objects, YAML mappings, aliases replayed) a description may hold. A parsed
/// object is a struct of 1 to 3 KB whatever its text, so a file of `{}` entries needs gigabytes
/// without any nesting (3.3 million empty schemas in 9.9 MB took 3.3 GB). Measured: Kubernetes core
/// v1 11,000, Stripe 46,000, GitHub 86,000, Microsoft Graph 355,000. The bound is 1.5 times Graph.
/// A path item and a callback are larger structs than the rest and count more, see
/// [`PATH_ITEM_OBJECTS`] and [`CALLBACK_OBJECTS`]. Measured with this bound alone (release build,
/// peak resident memory): 134,375 paths of `{"get":{}}` need 0.81 GiB in JSON and 0.89 GiB in YAML,
/// 530,000 empty schemas 0.54 GiB in JSON and 0.73 GiB in YAML. Callbacks are calculated, not
/// measured: 77,000 callbacks of one path item need about 1.1 GB (from the 14.4 KB measured for each).
pub const MAX_PARSE_OBJECTS: u64 = 540_000;

/// Objects an empty path item counts for, in `paths`, `webhooks`, `components.pathItems` and the
/// entries of a callback: one holds the eight operation slots inline and takes 5.5 KB when empty
/// (measured: 540,000 of them in 6.9 MB needed 2.95 GB). Microsoft Graph has 18,243 operations, so
/// at most that many path items: this adds at most 36,486 to its 355,000 objects (calculated; the
/// description was not imported).
pub const PATH_ITEM_OBJECTS: u64 = 3;

/// Objects a callback counts for, besides the path items it holds: a callback `{"u":{}}` took 14.8 KB
/// in all (270,000 of them: 4.0 GB), which is 4 plus the 3 of its path item at 3.1 KB for each.
pub const CALLBACK_OBJECTS: u64 = 4;

/// What each scalar and each container adds besides its text, in bytes: about the size of a
/// `serde_json::Value`.
const NODE_WEIGHT: u64 = 32;

/// Refuse a description whose [`Tally`] is above [`MAX_PARSE_WEIGHT`] or [`MAX_PARSE_OBJECTS`] (or
/// their sum, see [`Tally::over`]), before the parser that would need the memory runs. The refusal is
/// a warning without target text, and an `Err` that `import_spec` and `import_invariants` pass on, so
/// the scan goes on without the description.
///
/// A text that cannot be measured is never given to the parser: one walk measures the text and a
/// second parser reads it, and where the two disagree the limit would not hold. When neither the JSON
/// nor the YAML walk ends, the error says why (it is the reader's own, so it names the position and
/// not the text) and `enrich_surface` names it in its one warning, the same warning as for a text
/// that is not a description at all.
fn refuse_heavy_description(spec: &str) -> Result<(), String> {
    // the same order as `parse_spec`: JSON first, then YAML
    let tally = match json_tally(spec) {
        Ok(tally) => tally,
        Err(json_error) => {
            refuse_yaml_before_the_walk(spec)?;
            yaml_tally(spec).map_err(|yaml_error| unreadable(spec, &json_error, &yaml_error))?
        }
    };
    if tally.over() {
        tracing::warn!(
            weight_bound = MAX_PARSE_WEIGHT,
            object_bound = MAX_PARSE_OBJECTS,
            "OpenAPI description refused: parsing it would need more memory than the bound allows (deep nesting, or too many objects)"
        );
        return Err(format!("{REFUSED}: too large to parse within the memory bound"));
    }
    Ok(())
}

/// Most memory, in bytes, that the events of a YAML text may need (see [`yaml_event_cost`]).
/// `yaml_serde` reads a whole text into a list of events before it reports one, so a text that is
/// refused after the walk has already needed that memory: the bound must hold before the walk.
///
/// Cost model, measured on the release build as the peak resident memory of the whole import (the
/// operations and the invariants, one after the other) of a text of `n` values of one kind:
/// every YAML value needs about 300 bytes ([`YAML_VALUE_COST`]): 230 for a number, `~` or an alias,
/// 270 to 300 for a short string, a tagged value or an anchored one, and a key and its value twice
/// that. Every byte of text needs about 3 ([`YAML_BYTE_COST`]): the text, one copy of it in the
/// events, and what the parse keeps. Every value of a text is set apart from the next by one of
/// `,` `:` `[` `{` `-` or a newline, so those characters count the values (one more than they are).
/// Measured peaks at the bound (default build; kinds from `tests/openapi_recursive_schema.rs`):
/// see `terminal.md` of openapi-import-5. Microsoft Graph v1 costs 1.0e9, GitHub 0.3e9.
pub const MAX_YAML_EVENT_COST: u64 = 1_850_000_000;
const YAML_VALUE_COST: u64 = 300;
const YAML_BYTE_COST: u64 = 3;

/// What the events of a YAML text need, in bytes: [`YAML_VALUE_COST`] for each `,` `:` `[` `{` `-`
/// and newline (inside strings too: an over-count only refuses a text sooner), and
/// [`YAML_BYTE_COST`] for each byte of text.
pub fn yaml_event_cost(spec: &str) -> u64 {
    let structure = spec.bytes().filter(|b| matches!(b, b',' | b':' | b'[' | b'{' | b'-' | b'\n')).count() as u64;
    structure.saturating_mul(YAML_VALUE_COST).saturating_add((spec.len() as u64).saturating_mul(YAML_BYTE_COST))
}

/// The checks of a YAML text that run before it is read at all: a `%TAG` directive, and
/// [`MAX_YAML_EVENT_COST`]. Each refusal is a warning without target text and an `Err`.
fn refuse_yaml_before_the_walk(spec: &str) -> Result<(), String> {
    // OpenAPI allows only the tags of the JSON schema rule (`!!str` and so on), so no valid
    // description has a directive, and a handle can give every tag a long text that no count sees
    if spec.lines().any(|line| line.starts_with("%TAG")) {
        tracing::warn!("OpenAPI description refused: it has a YAML %TAG directive");
        return Err(format!("{REFUSED}: a YAML %TAG directive"));
    }
    if yaml_event_cost(spec) > MAX_YAML_EVENT_COST {
        tracing::warn!(bound = MAX_YAML_EVENT_COST, "OpenAPI description refused: too many YAML values to read within the memory bound");
        return Err(format!("{REFUSED}: too many YAML values to read within the memory bound"));
    }
    Ok(())
}

/// The error of a text that neither the JSON nor the YAML reader takes. The reader that fits the
/// first character comes first, because the warning shows only the start of it.
fn unreadable(spec: &str, json_error: &dyn std::fmt::Display, yaml_error: &dyn std::fmt::Display) -> String {
    if spec.trim_start().starts_with(['{', '[']) {
        format!("not valid OpenAPI JSON ({json_error}) or YAML ({yaml_error})")
    } else {
        format!("not valid OpenAPI YAML ({yaml_error}) or JSON ({json_error})")
    }
}

/// Start of the error of a description that was refused for its size (it logs its own warning).
const REFUSED: &str = "OpenAPI description refused";

/// What a read of a description has added up so far.
#[derive(Default)]
struct Tally {
    /// the sum, over every value, of its nesting depth times its size in bytes
    weight: std::cell::Cell<u64>,
    /// the number of objects
    objects: std::cell::Cell<u64>,
}

impl Tally {
    /// A bound is passed: the weight, the objects, or the two together. The memory of the parse adds
    /// up when one file uses both limits, so the shares of each limit used are also limited in sum,
    /// `weight / MAX_PARSE_WEIGHT + objects / MAX_PARSE_OBJECTS <= MAX_PARSE_SUM_TENTHS / 10`.
    fn over(&self) -> bool {
        let (weight, objects) = (self.weight.get(), self.objects.get());
        let (max_weight, max_objects) = (u128::from(MAX_PARSE_WEIGHT), u128::from(MAX_PARSE_OBJECTS));
        weight > MAX_PARSE_WEIGHT
            || objects > MAX_PARSE_OBJECTS
            || (u128::from(weight) * max_objects + u128::from(objects) * max_weight) * 10 > MAX_PARSE_SUM_TENTHS * max_weight * max_objects
    }
}

/// Ten times the most that the two shares may add up to, see [`Tally::over`]. The memory of a parse
/// adds up when one file uses both bounds, so each alone could allow twice the memory of one.
/// 1.4 is the least that keeps Microsoft Graph (0.66 of each bound, a sum of 1.32) and the most
/// that keeps the measured worst below 2 GiB. Measured with the limits met together (release build,
/// peak resident memory, one at a time, YAML being the larger): empty schemas and numbers 1.87 GiB
/// (216,000 schemas, 7.3 million numbers), 1.62 GiB (324,000, 5.6 million), 1.37 GiB (432,000, 3.9
/// million); paths of `{"get":{}}` and numbers 1.95 GiB (60,000 paths, 7.1 million numbers), 1.76 GiB
/// (90,000, 5.3 million). The largest is 1.95 GiB, so the bound is 2 GiB (2.1e9 bytes); at a sum
/// of 1.6 the same kind of file needed 2.02 GiB.
pub const MAX_PARSE_SUM_TENTHS: u128 = 14;

/// The [`Tally`] of a JSON text. Reads the text once with a visitor that keeps nothing, and stops as
/// soon as a sum passes its bound. `Err` with the reader's message when the text is not valid JSON.
fn json_tally(spec: &str) -> Result<Tally, String> {
    use serde::de::DeserializeSeed;
    let tally = Tally::default();
    let mut deserializer = serde_json::Deserializer::from_str(spec);
    let walked = Weigh::root(&tally, None).deserialize(&mut deserializer);
    if tally.over() {
        return Ok(tally);
    }
    walked.map_err(|e| e.to_string())?;
    deserializer.end().map_err(|e| e.to_string())?;
    Ok(tally)
}

/// The [`Tally`] of a YAML text, read with the crate and the call `oas3::from_yaml` uses
/// (`yaml_serde::from_str`, one document), so the two read a text alike. An alias is replayed into
/// the visitor each time it is used, as it is into the parser, and the walk stops as soon as a sum
/// passes its bound, so replaying cannot run on. `Err` with the reader's message when the text
/// cannot be walked to its end.
fn yaml_tally(spec: &str) -> Result<Tally, String> {
    use serde::de::DeserializeSeed;
    let tally = Tally::default();
    let walked = Weigh::root(&tally, Some(spec.len() as u64)).deserialize(yaml_serde::Deserializer::from_str(spec));
    if tally.over() {
        return Ok(tally);
    }
    walked.map_err(|e| e.to_string())?;
    Ok(tally)
}

/// A value being weighed at `depth`; see [`json_tally`].
#[derive(Clone, Copy)]
struct Weigh<'s> {
    depth: u64,
    tally: &'s Tally,
    /// what this value counts for when it is an object
    objects: u64,
    /// what the entries of this value are, when it is an object
    entries: Entries,
    /// where a string that is read as an object key leaves what the entries below it are
    key: Option<&'s std::cell::Cell<Entries>>,
    /// In YAML, the size of the whole text, which a scalar that the reader refuses counts for (see
    /// [`MAX_UNREAD_SCALAR_DEPTH`]); `None` in JSON, where no scalar is refused.
    whole: Option<u64>,
}

/// Deepest nesting at which a scalar that the YAML reader refuses is counted and the walk goes on. A
/// core tag (`!!int foo`) on a value that does not fit it makes the reader return an error before it
/// reports any value, while `oas3` asks for a string there and reads it, so the walk must not stop.
/// Only such a scalar fails at that point. Near the reader's own limit of 128 levels a failure can
/// also be a container that was never entered, which would hide what is in it: there the error ends
/// the walk, and the text is not given to the parser.
const MAX_UNREAD_SCALAR_DEPTH: u64 = 96;

/// What the entries of an object are, by the key it sits under: they cost more than other objects.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Entries {
    Other,
    /// `paths`, `webhooks`, `pathItems`: each entry is a path item
    PathItems,
    /// `callbacks`: each entry is a callback, whose entries are path items
    Callbacks,
}

impl<'s> Weigh<'s> {
    fn root(tally: &'s Tally, whole: Option<u64>) -> Self {
        Weigh { depth: 1, tally, objects: 1, entries: Entries::Other, key: None, whole }
    }

    fn below(&self) -> Self {
        Weigh { depth: self.depth + 1, tally: self.tally, objects: 1, entries: Entries::Other, key: None, whole: self.whole }
    }

    /// Add one node of `bytes` of text; fails (to stop the walk) once a sum is above its bound.
    fn add<E: serde::de::Error>(&self, bytes: usize) -> Result<(), E> {
        let weight = self
            .tally
            .weight
            .get()
            .saturating_add(self.depth.saturating_mul(NODE_WEIGHT.saturating_add(bytes as u64)));
        self.tally.weight.set(weight);
        if self.tally.over() { Err(E::custom("too heavy")) } else { Ok(()) }
    }
}

impl<'de> serde::de::DeserializeSeed<'de> for Weigh<'_> {
    type Value = ();
    fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        let before = self.tally.weight.get();
        match deserializer.deserialize_any(self) {
            // the reader refused a scalar before it reported anything (a document that does not
            // parse fails at the root, which is not counted): count it as the whole text, an
            // over-count that only makes a file with many such values more likely to be refused
            Err(_) if self.tally.weight.get() == before && (2..=MAX_UNREAD_SCALAR_DEPTH).contains(&self.depth) && self.whole.is_some() => {
                // a refused key is read by `oas3` as the string it holds, which may be `paths`: its
                // entries count as the most expensive kind (openapi-v4-1)
                if let Some(key) = self.key {
                    key.set(Entries::Callbacks);
                }
                self.add(self.whole.unwrap_or(0) as usize)
            }
            walked => walked,
        }
    }
}

impl<'de> serde::de::Visitor<'de> for Weigh<'_> {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("any value")
    }
    fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<(), E> {
        self.add(0)
    }
    fn visit_i128<E: serde::de::Error>(self, _: i128) -> Result<(), E> {
        self.add(16)
    }
    fn visit_u128<E: serde::de::Error>(self, _: u128) -> Result<(), E> {
        self.add(16)
    }
    fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<(), E> {
        self.add(v.len())
    }
    fn visit_newtype_struct<D: serde::Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        serde::de::DeserializeSeed::deserialize(self, d)
    }
    /// A tagged YAML value (`!x t`): the tag and the value it holds, one level below. The parser reads
    /// a tagged scalar as the scalar where it expects one, so the value counts as it would untagged.
    fn visit_enum<A: serde::de::EnumAccess<'de>>(self, data: A) -> Result<(), A::Error> {
        use serde::de::VariantAccess;
        self.add(0)?;
        let (_, variant) = data.variant::<serde::de::IgnoredAny>()?;
        // the value keeps what it counts for: a tag on a map or a key does not change that
        variant.newtype_variant_seed(Weigh { depth: self.depth + 1, ..self })
    }
    fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<(), E> {
        self.add(8)
    }
    fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<(), E> {
        self.add(8)
    }
    fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<(), E> {
        self.add(8)
    }
    fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<(), E> {
        if let Some(key) = self.key {
            key.set(match v {
                "paths" | "webhooks" | "pathItems" => Entries::PathItems,
                "callbacks" => Entries::Callbacks,
                _ => Entries::Other,
            });
        }
        self.add(v.len())
    }
    fn visit_unit<E: serde::de::Error>(self) -> Result<(), E> {
        self.add(0)
    }
    fn visit_none<E: serde::de::Error>(self) -> Result<(), E> {
        self.add(0)
    }
    fn visit_some<D: serde::Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        serde::de::DeserializeSeed::deserialize(self, d)
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        self.add(0)?;
        while seq.next_element_seed(self.below())?.is_some() {}
        Ok(())
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        self.tally.objects.set(self.tally.objects.get().saturating_add(self.objects));
        self.add(0)?;
        let key = std::cell::Cell::new(Entries::Other);
        // a key is a string one level below its map
        while let Some(()) = map.next_key_seed(Weigh { key: Some(&key), ..self.below() })? {
            let value = match self.entries {
                Entries::PathItems => Weigh { objects: PATH_ITEM_OBJECTS, ..self.below() },
                Entries::Callbacks => Weigh { objects: CALLBACK_OBJECTS, entries: Entries::PathItems, ..self.below() },
                Entries::Other => Weigh { entries: key.replace(Entries::Other), ..self.below() },
            };
            map.next_value_seed(value)?;
        }
        Ok(())
    }
}

/// A parsed description, and the number of references longer than [`MAX_REFERENCE_BYTES`] found
/// while it was made safe to resolve.
struct Parsed {
    spec: oas3::Spec,
    refused: usize,
}

/// Parse an OpenAPI document (JSON first, then YAML) and make it safe to resolve: see
/// [`flatten_references`].
fn parse_spec(spec: &str) -> Result<Parsed, String> {
    refuse_heavy_description(spec)?;
    let mut parsed = match oas3::from_json(spec) {
        Ok(s) => s,
        Err(json_err) => oas3::from_yaml(spec).map_err(|yaml_err| unreadable(spec, &json_err, &yaml_err))?,
    };
    let refused = std::cell::Cell::new(0usize);
    if let Some(components) = parsed.components.as_mut() {
        use oas3::spec::RefType;
        flatten_references(&mut components.parameters, "parameters", |entry| plain_link(entry, RefType::Parameter, &refused));
        flatten_references(&mut components.request_bodies, "requestBodies", |entry| plain_link(entry, RefType::RequestBody, &refused));
        flatten_references(
            &mut components.schemas,
            "schemas",
            |entry| match entry {
                oas3::spec::Schema::Object(object) => plain_link(object.as_ref(), RefType::Schema, &refused),
                oas3::spec::Schema::Boolean(_) => Link::Value,
            },
        );
    }
    Ok(Parsed { spec: parsed, refused: refused.get() })
}

/// The parameters written at a path item, as `(next to the reference, in the component)`: they apply
/// to every operation below it, and the first of them beats the second (see [`operation_parameters`]).
type PathItemParameters<'a> = [&'a [oas3::spec::ObjectOrReference<oas3::spec::Parameter>]; 2];

/// An operation of a description, with the path it is described at, the servers of its path item and
/// the parameters written at its path item.
struct Described<'a> {
    path: String,
    method: http::Method,
    op: &'a oas3::spec::Operation,
    servers: &'a [oas3::spec::Server],
    inherited: PathItemParameters<'a>,
}

/// What [`path_item_operations`] found.
struct PathItemOperations<'a> {
    operations: Vec<Described<'a>>,
    /// path items that were left out: a `$ref` that is not followed (another file, a URL, a loop, a
    /// missing component), and a followed one that no longer fits [`MAX_FOLLOWED_REFERENCE_UNITS`]
    not_followed: usize,
}

/// Most `$ref` hops from one path item to the component that holds its operations.
const MAX_PATH_ITEM_HOPS: usize = 16;

/// What the paths that refer to a component of path items may use in all, in units (see
/// [`component_units`]). Every use of a component gives each of its operations a copy of the
/// operation's own parameters, the parameters of the component, its security entries and its server
/// text, so a few hundred thousand paths that refer to one large component multiply it by that many;
/// the allowance is spent by the size of the component at each use, in the order of the text. A path
/// item that no longer fits is left out whole (counted with the references that are not followed).
/// Ordinary paths are not charged: their text is in the file, and the limits of the parse hold it.
/// 400,000 is 392,000 operations of 49,000 paths that refer to one component of 8 empty operations
/// (reviewer's test) and a little more; a path that refers to a component with 20,000 parameters
/// costs 20,000, so 20 of them fit. Measured: see `terminal.md` of openapi-import-5.
pub const MAX_FOLLOWED_REFERENCE_UNITS: usize = 400_000;

/// What the paths of all operations may add up to, in bytes. A path is copied into each of its
/// operations (up to eight), and fusion copies it again for the key and for the path it came from, so
/// a file of paths of 40 KB with eight operations each took 3.6 GB. A path item whose operations do
/// not fit in what is left is left out whole, and counted with the path items that are not followed.
/// Real descriptions use a few hundred thousand bytes (Microsoft Graph v1: 18,243 operations of
/// about 80 bytes, 1.5 MB), so this is more than 40 times that.
pub const MAX_OPERATION_PATH_BYTES: usize = 64 << 20;

/// The size of the operations that a use of `component` copies, in units: 1 for each operation, 1
/// for each parameter (its own and those of the component), 1 for each security entry, and one for
/// each [`TEXT_UNIT`] of the server text it takes (its own, or the component's). Computed once for a
/// component, at its first use.
fn component_units(component: &oas3::spec::PathItem) -> usize {
    let at_the_item = component.parameters.len();
    component
        .methods()
        .into_iter()
        .map(|(_, op)| {
            let security: usize = op.security.iter().map(|requirement| requirement.0.len()).sum();
            let server = op.servers.first().or(component.servers.first()).map_or(0, |s| 1 + text_units(s.url.len()));
            1usize.saturating_add(op.parameters.len()).saturating_add(at_the_item).saturating_add(security).saturating_add(server)
        })
        .fold(0usize, usize::saturating_add)
}

/// The operations of all path items. A path item that is a `$ref` to `#/components/pathItems/<name>`
/// contributes the operations of that component (through further local references, with a check for
/// loops); fields next to the `$ref` stay valid: an operation written there beats the one of the
/// component for its method, and the servers written there beat the component's. Every other `$ref`
/// is counted and not followed: it points to a file or an address this import does not read.
///
/// A component that is itself a `$ref` and has operations of its own keeps only the reference:
/// `oas3` drops the rest while it reads the description, so an operation written next to the `$ref`
/// of a component is lost, and nothing here can tell it was there.
///
/// The paths that refer to components are charged by [`MAX_FOLLOWED_REFERENCE_UNITS`].
fn path_item_operations(parsed: &oas3::Spec) -> PathItemOperations<'_> {
    use oas3::spec::ObjectOrReference;
    let mut operations = Vec::new();
    let mut not_followed = 0usize;
    let mut units_left = MAX_FOLLOWED_REFERENCE_UNITS;
    let mut paths_left = MAX_OPERATION_PATH_BYTES;
    // the size of each component, by its address
    let mut sizes: std::collections::HashMap<usize, usize> = std::collections::HashMap::new();
    for (path, item) in parsed.paths.iter().flatten() {
        let mut target: Option<&oas3::spec::PathItem> = None;
        let mut use_units = 0usize;
        if let Some(reference) = item.reference.as_deref() {
            // the name is the rest of a local reference, followed through components that are references
            let mut name = (reference.len() <= MAX_REFERENCE_BYTES).then(|| reference.strip_prefix("#/components/pathItems/")).flatten();
            let mut hops = 0usize;
            while let Some(current) = name {
                hops += 1;
                name = match parsed.components.as_ref().and_then(|components| components.path_items.get(current)) {
                    Some(ObjectOrReference::Object(found)) => {
                        target = Some(found);
                        None
                    }
                    Some(ObjectOrReference::Ref { ref_path, .. }) if hops < MAX_PATH_ITEM_HOPS && ref_path.len() <= MAX_REFERENCE_BYTES => {
                        ref_path.strip_prefix("#/components/pathItems/")
                    }
                    _ => None,
                };
            }
            match target {
                None => not_followed += 1,
                Some(found) => {
                    let units = *sizes.entry(std::ptr::from_ref(found) as usize).or_insert_with(|| component_units(found));
                    if units > units_left {
                        // spent on the paths before it; a smaller one after it may still fit
                        not_followed += 1;
                        continue;
                    }
                    use_units = units;
                }
            }
        }
        let servers: &[oas3::spec::Server] = match target {
            Some(found) if item.servers.is_empty() => &found.servers,
            _ => &item.servers,
        };
        let inherited: PathItemParameters = [&item.parameters, target.map_or(&[], |found| &found.parameters)];
        let own = item.methods().into_iter().collect::<Vec<_>>();
        let referenced = target.map(|found| found.methods().into_iter().collect::<Vec<_>>()).unwrap_or_default();
        let methods: Vec<_> = own.iter().chain(referenced.iter().filter(|(method, _)| !own.iter().any(|(m, _)| m == method))).collect();
        let path_bytes = path.len().saturating_mul(methods.len());
        if path_bytes > paths_left {
            not_followed += 1;
            continue;
        }
        paths_left -= path_bytes;
        units_left -= use_units;
        for (method, op) in methods {
            operations.push(Described { path: path.clone(), method: method.clone(), op, servers, inherited });
        }
    }
    PathItemOperations { operations, not_followed }
}

/// Longest `$ref` text that is followed, in bytes. A reference is parsed, and its name copied, at
/// every use, and a name can be as long as the file, so a longer text is not parsed: it counts as a
/// reference to nothing. Real names are a few dozen bytes.
pub const MAX_REFERENCE_BYTES: usize = 4096;

/// `ref_path` as a reference, or `None` when it is longer than [`MAX_REFERENCE_BYTES`] (counted in
/// `refused`, and not parsed) or is not a reference.
fn parse_reference(ref_path: &str, refused: &mut usize) -> Option<oas3::spec::Ref> {
    if ref_path.len() > MAX_REFERENCE_BYTES {
        *refused += 1;
        return None;
    }
    ref_path.parse().ok()
}

/// One line for the references that were not followed for their length; it holds no target text.
fn warn_refused_references(count: usize) {
    if count > 0 {
        tracing::warn!(
            count,
            limit = MAX_REFERENCE_BYTES,
            "references longer than the limit were treated as unresolvable"
        );
    }
}

/// What a component of one kind is: a value, a pure `$ref` to a component of the same kind, or a
/// reference that no component of that kind can satisfy (another kind, or a path outside the file).
enum Link {
    Value,
    To(String),
    Dangling,
}

fn plain_link<T>(
    entry: &oas3::spec::ObjectOrReference<T>,
    kind: oas3::spec::RefType,
    refused: &std::cell::Cell<usize>,
) -> Link {
    match entry {
        oas3::spec::ObjectOrReference::Object(_) => Link::Value,
        oas3::spec::ObjectOrReference::Ref { ref_path, .. } => {
            let mut too_long = 0;
            let parsed = parse_reference(ref_path, &mut too_long);
            refused.set(refused.get() + too_long);
            match parsed {
                Some(reference) if reference.kind == kind => Link::To(reference.name),
                _ => Link::Dangling,
            }
        }
    }
}

/// Make every chain of pure `$ref`s among the components of one kind one hop long, in time linear in
/// the number of components. The `oas3` resolver follows a chain recursively with no cycle check and
/// no depth bound, so a loop, or merely a long chain (5,000 parameters that each refer to the next),
/// overflows the stack. After this pass a `$ref` entry names the value it finally denotes, and an
/// entry whose chain loops or ends nowhere is removed: its references are then unresolvable, which
/// every caller already handles. `link` classifies an entry; `kind` is the path segment of
/// `#/components/<kind>/<name>`. Only parameters and request bodies are resolved by `oas3` calls this
/// file makes (`Operation::parameters`, `Operation::request_body`); schemas are followed by
/// [`deref_schema`]. No other component kind is resolved here.
fn flatten_references<V: FlattenTarget>(
    components: &mut oas3::Map<String, V>,
    kind: &str,
    link: impl Fn(&V) -> Link,
) {
    use std::collections::{HashMap, HashSet};
    // the value each component finally denotes; `None` for a loop or a dead end
    let mut finals: HashMap<String, Option<String>> = HashMap::with_capacity(components.len());
    let keys: Vec<String> = components.keys().cloned().collect();
    for key in &keys {
        let mut trail: Vec<String> = Vec::new();
        let mut on_trail: HashSet<String> = HashSet::new();
        let mut current = key.clone();
        let result = loop {
            if let Some(known) = finals.get(&current) {
                break known.clone();
            }
            if on_trail.contains(&current) {
                break None;
            }
            let Some(entry) = components.get(&current) else {
                break None;
            };
            let step = link(entry);
            trail.push(current.clone());
            on_trail.insert(current.clone());
            match step {
                Link::Value => break Some(current),
                Link::Dangling => break None,
                Link::To(next) => current = next,
            }
        };
        for visited in trail {
            finals.insert(visited, result.clone());
        }
    }
    // One pass that rebuilds the table: removing entries one at a time (`Map::remove` keeps the order
    // by shifting everything after the entry) is quadratic when many components are unresolvable.
    let mut kept = oas3::Map::with_capacity(components.len());
    for (key, mut entry) in std::mem::take(components) {
        if let Some(target) = finals.remove(&key).flatten() {
            if matches!(link(&entry), Link::To(_)) {
                entry.retarget(format!("#/components/{kind}/{target}"));
            }
            kept.insert(key, entry);
        }
    }
    *components = kept;
}

/// A component entry whose `$ref` can be rewritten to point somewhere else.
trait FlattenTarget {
    fn retarget(&mut self, path: String);
}

impl<T> FlattenTarget for oas3::spec::ObjectOrReference<T> {
    fn retarget(&mut self, path: String) {
        if let Self::Ref { ref_path, .. } = self {
            *ref_path = path;
        }
    }
}

impl FlattenTarget for oas3::spec::Schema {
    fn retarget(&mut self, path: String) {
        if let Self::Object(object) = self {
            object.retarget(path);
        }
    }
}

/// The component value an entry denotes, borrowed: the entry itself when it is written inline, else
/// the component its `$ref` names. The `oas3` resolver clones every value it returns, so an operation
/// with many references to one large component copied it at each use before any allowance applied.
/// `None` for a reference of another kind or to nothing. [`parse_spec`] has already made chains one
/// hop long; the hop limit is the guard for a spec that did not come through it.
fn resolve_entry<'a, T>(
    entry: &'a oas3::spec::ObjectOrReference<T>,
    kind: oas3::spec::RefType,
    table: impl Fn(&'a oas3::spec::Components) -> &'a oas3::Map<String, oas3::spec::ObjectOrReference<T>>,
    spec: &'a oas3::Spec,
    refused: &mut usize,
) -> Option<&'a T> {
    use oas3::spec::{ObjectOrReference, Ref};
    let mut current = entry;
    for _ in 0..4 {
        match current {
            ObjectOrReference::Object(value) => return Some(value),
            ObjectOrReference::Ref { ref_path, .. } => {
                let reference: Ref = parse_reference(ref_path, refused)?;
                if reference.kind != kind {
                    return None;
                }
                current = table(spec.components.as_ref()?).get(&reference.name)?;
            }
        }
    }
    None
}

/// The parameters of an operation that resolve, borrowed; the references that do not are left out
/// (the caller counts them from the difference). The operation's own come first, then the ones
/// written at its path item (`inherited`, the ones next to the `$ref` before those of the
/// component) that the operation does not name again: a parameter is named by its name and its
/// location, and the operation's own wins.
fn operation_parameters<'a>(
    op: &'a oas3::spec::Operation,
    inherited: &PathItemParameters<'a>,
    spec: &'a oas3::Spec,
    refused: &mut usize,
    mut unresolved: Option<&mut Unresolved>,
) -> Vec<&'a oas3::spec::Parameter> {
    let mut resolve = |entry: &'a oas3::spec::ObjectOrReference<oas3::spec::Parameter>| {
        let found = resolve_entry(entry, oas3::spec::RefType::Parameter, |c| &c.parameters, spec, refused);
        if found.is_none()
            && let Some(unresolved) = unresolved.as_deref_mut()
        {
            unresolved.note(entry);
        }
        found
    };
    let mut found: Vec<&oas3::spec::Parameter> = op.parameters.iter().filter_map(&mut resolve).collect();
    if inherited.iter().all(|entries| entries.is_empty()) {
        return found;
    }
    let mut named: std::collections::HashSet<(&str, &str)> =
        found.iter().map(|p| (p.name.as_str(), param_location_str(&p.location))).collect();
    for entry in inherited.iter().flat_map(|entries| entries.iter()) {
        if let Some(p) = resolve(entry)
            && named.insert((p.name.as_str(), param_location_str(&p.location)))
        {
            found.push(p);
        }
    }
    found
}

/// Most unresolvable parameter references named in the log of one import.
const MAX_LOGGED_REFERENCES: usize = 16;

/// Longest reference text, in characters, that the log shows.
const LOGGED_REFERENCE_CHARS: usize = 120;

/// The parameter references of one import that did not resolve. The count goes in one line (always);
/// in a build without `secretscan` the first [`MAX_LOGGED_REFERENCES`] are also named, each cut to
/// [`LOGGED_REFERENCE_CHARS`], so the operator learns which reference is broken. `oas3` used to log
/// each of them in full and now is not asked to. With `secretscan` on, a reference is target text and
/// is never logged.
#[derive(Default)]
struct Unresolved {
    count: usize,
    named: usize,
}

impl Unresolved {
    fn note(&mut self, entry: &oas3::spec::ObjectOrReference<oas3::spec::Parameter>) {
        self.count += 1;
        #[cfg(not(feature = "secretscan"))]
        if self.named < MAX_LOGGED_REFERENCES
            && let oas3::spec::ObjectOrReference::Ref { ref_path, .. } = entry
        {
            self.named += 1;
            let shown: String = ref_path.chars().take(LOGGED_REFERENCE_CHARS).collect();
            tracing::warn!(reference = ?shown, "OpenAPI parameter reference not followed");
        }
        #[cfg(feature = "secretscan")]
        let _ = (entry, MAX_LOGGED_REFERENCES, LOGGED_REFERENCE_CHARS, self.named);
    }
}

/// The request body of an operation, borrowed; `None` when it has none or the reference fails.
fn operation_request_body<'a>(
    op: &'a oas3::spec::Operation,
    spec: &'a oas3::Spec,
    refused: &mut usize,
) -> Option<&'a oas3::spec::RequestBody> {
    resolve_entry(op.request_body.as_ref()?, oas3::spec::RefType::RequestBody, |c| &c.request_bodies, spec, refused)
}

/// Follow `schema` through its `$ref`s to the object schema it denotes, with the name of the
/// component that holds that schema (`None` when it is written inline). Borrows from `schema` and
/// `spec`: nothing is copied. `None` for a boolean schema, a reference that does not resolve, and a
/// chain of pure references that loops. [`parse_spec`] has already made chains one hop long; the
/// seen-list is the guard for a spec that did not come through it.
fn deref_schema<'a>(
    schema: &'a oas3::spec::Schema,
    spec: &'a oas3::Spec,
    refused: &mut usize,
) -> Option<(Option<String>, &'a oas3::spec::ObjectSchema)> {
    use oas3::spec::{ObjectOrReference, Ref, RefType, Schema};
    let mut current = schema;
    let mut seen: Vec<String> = Vec::new();
    loop {
        let Schema::Object(object) = current else {
            return None;
        };
        match object.as_ref() {
            ObjectOrReference::Object(os) => return Some((seen.pop(), os)),
            ObjectOrReference::Ref { ref_path, .. } => {
                let reference: Ref = parse_reference(ref_path, refused)?;
                if reference.kind != RefType::Schema || seen.contains(&reference.name) {
                    return None;
                }
                current = spec.components.as_ref()?.schemas.get(&reference.name)?;
                seen.push(reference.name);
            }
        }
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
///
/// Each invariant is paid for from `room`: one unit, plus one for each 256 bytes of its method, path
/// and field text, plus its enum values. An enum list that does not fit is dropped whole (no
/// invariant: a partial allowlist would state a false constraint) and marks `room` cut. Returns
/// `false` when `room` is spent and the caller should stop.
fn emit_schema_invariants(
    out: &mut Vec<crate::surface::DeclaredInvariant>,
    method: &str,
    path: &str,
    field: &str,
    os: &oas3::spec::ObjectSchema,
    room: &mut Room,
    caches: &mut ImportCaches,
) -> bool {
    use crate::surface::{DeclaredInvariant, InvariantKind};
    use serde_json::json;
    // (1) NumericBounds — any numeric facet present.
    let has_numeric = os.minimum.is_some()
        || os.maximum.is_some()
        || os.exclusive_minimum.is_some()
        || os.exclusive_maximum.is_some()
        || os.multiple_of.is_some();
    let each = 1 + text_units(method.len() + path.len() + field.len());
    if has_numeric {
        if !room.take(each) {
            return false;
        }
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
            server: String::new(),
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
        if !room.take(each) {
            return false;
        }
        out.push(DeclaredInvariant {
            method: method.to_string(),
            path: path.to_string(),
            server: String::new(),
            field: field.to_string(),
            kind: InvariantKind::NonNegative,
            source: crate::surface::InvariantSource::SpecDerived,
            constraint: serde_json::Value::Object(serde_json::Map::new()),
        });
    }
    // (3) EnumOrRole — `enum_values` non-empty. Each value stringified: a JSON string value uses
    // its inner text; a number/bool uses `to_string()`; null/object/array falls back to JSON text.
    if !os.enum_values.is_empty() {
        if !room.take(each) {
            return false;
        }
        match enum_strings(&os.enum_values, room.left, caches) {
            Some((values, cost)) => {
                room.left = room.left.saturating_sub(cost);
                let allowed: Vec<serde_json::Value> = values.into_iter().map(serde_json::Value::String).collect();
                let mut c = serde_json::Map::new();
                c.insert("allowed".to_string(), serde_json::Value::Array(allowed));
                out.push(DeclaredInvariant {
                    method: method.to_string(),
                    path: path.to_string(),
                    server: String::new(),
                    field: field.to_string(),
                    kind: InvariantKind::EnumOrRole,
                    source: crate::surface::InvariantSource::SpecDerived,
                    constraint: serde_json::Value::Object(c),
                });
            }
            None => room.cut = true,
        }
    }
    true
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
// `..Default::default()` fills the fields that only exist with `discover`
#[cfg_attr(not(feature = "discover"), allow(clippy::needless_update))]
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

/// The key of fusion: the method, the origin of the server, and the full path (the base path of the
/// server and the operation path) with its placeholders and ids collapsed. A server that is not an
/// absolute URL (empty, relative, with an unfilled variable) stands for itself.
type AddressKey = (String, String, String);

/// Where a described operation was written: its path and its (resolved) server.
type Address = (String, String);

fn address_key(op: &RestOperation) -> AddressKey {
    let (origin, base) = match Url::parse(&op.server) {
        Ok(url) if url.has_host() => (origin_of(&url), url.path().trim_end_matches('/').to_string()),
        _ => (op.server.clone(), String::new()),
    };
    let path = if base.is_empty() { op.path.clone() } else { join_url(&base, &op.path) };
    (op.method.clone(), origin, normalize_path(&path))
}

/// The operations of one fusion key while they are collected: the first one, and the lists of the
/// later ones, which are deduplicated and sorted once in [`Merging::finish`]. Doing that at each merge
/// compares every later parameter with every earlier one and sorts the list again each time.
struct Merging {
    op: RestOperation,
    params: Vec<RestParam>,
    provenance: Vec<String>,
    security: Vec<String>,
    media_types: Vec<String>,
    merged: bool,
    /// a described operation is part of it, with these (path, server)
    described: Vec<Address>,
    /// an observed operation is part of it
    observed: bool,
}

impl Merging {
    fn finish(self) -> (RestOperation, Vec<Address>, bool) {
        let Merging { mut op, params, provenance, security, media_types, merged, described, observed } = self;
        if merged {
            // a parameter keeps its first occurrence; the list is then sorted
            let mut seen: std::collections::HashSet<(String, String)> =
                op.params.iter().map(|p| (p.location.clone(), p.name.clone())).collect();
            for p in params {
                if seen.insert((p.location.clone(), p.name.clone())) {
                    op.params.push(p);
                }
            }
            op.params.sort_by(|a, b| a.location.cmp(&b.location).then(a.name.cmp(&b.name)));
            union_sorted(&mut op.provenance, provenance);
            union_sorted(&mut op.security, security);
            union_sorted(&mut op.request_body_media_types, media_types);
        }
        (op, described, observed)
    }
}

/// Merge `op` into the fusion accumulator keyed by its address. `is_observed` marks the observed
/// side, whose server and concrete path replace the described ones on a match.
fn merge_into(map: &mut BTreeMap<AddressKey, Merging>, op: RestOperation, is_observed: bool) {
    let key = address_key(&op);
    let described = if is_observed { Vec::new() } else { vec![(op.path.clone(), op.server.clone())] };
    match map.get_mut(&key) {
        Some(existing) => {
            // an address that was read stays: nothing that was not read, such as a template or the
            // address that stands in for one, says better where the resource is
            let keeps = existing.observed && existing.op.reachable && !existing.op.mutating
                && !existing.op.path.contains('{') && !op.reachable;
            if is_observed && !keeps {
                existing.op.path = op.path.clone();
                existing.op.server = op.server.clone();
            }
            existing.op.reachable |= op.reachable;
            existing.op.has_request_body |= op.has_request_body;
            existing.op.mutating |= op.mutating;
            #[cfg(feature = "proto")]
            match (&mut existing.op.request_body_schema, op.request_body_schema) {
                (None, own) => existing.op.request_body_schema = own,
                // the described schema stays; what only the scripts show is added to it
                (Some(described), Some(own)) if op.provenance.iter().any(|p| p == "js-callsite") => {
                    add_learned(described, own);
                }
                _ => {}
            }
            #[cfg(feature = "proto")]
            existing.op.answer_fields.extend(op.answer_fields);
            existing.merged = true;
            existing.observed |= is_observed;
            existing.described.extend(described);
            existing.provenance.extend(op.provenance);
            existing.security.extend(op.security);
            existing.media_types.extend(op.request_body_media_types);
            existing.params.extend(op.params);
        }
        None => {
            map.insert(
                key,
                Merging {
                    op,
                    params: Vec::new(),
                    provenance: Vec::new(),
                    security: Vec::new(),
                    media_types: Vec::new(),
                    merged: false,
                    described,
                    observed: is_observed,
                },
            );
        }
    }
}

/// Where the address of a described operation went in fusion (the merged operation takes the path
/// and the server that were observed), so that what is declared for it follows.
#[derive(Debug, Clone)]
struct Move {
    method: String,
    from: String,
    from_server: String,
    to: String,
    to_server: String,
    /// the described operation stays too (another host), so its declarations are copied
    copy: bool,
}

/// The provenance tag of an observed operation that took over what a description says of the same
/// method and path on another host.
const SPEC_FROM_OTHER_HOST: &str = "openapi-spec-other-host";

/// What the secret scan writes in place of a withheld address. A build without `secretscan` can read a
/// surface that holds it.
const WITHHELD_ADDRESS: &str = "https://redacted.invalid/";
#[cfg(feature = "secretscan")]
const _: () = {
    let (a, b) = (WITHHELD_ADDRESS.as_bytes(), crate::secretscan::REDACTED_LOCATION.as_bytes());
    assert!(a.len() == b.len());
    let mut i = 0;
    while i < a.len() {
        assert!(a[i] == b[i]);
        i += 1;
    }
};

/// Did the secret scan withhold a part of the address of `op`? Then it names no address of the target.
fn is_withheld(op: &RestOperation) -> bool {
    [&op.server, &op.path].iter().any(|part| part.contains(WITHHELD_ADDRESS))
}

/// How many observed operations of other hosts one described operation is copied to. The target
/// chooses the hosts its pages and scripts name, and each copy holds the parameters, the body schema
/// and (through the moves) the bounds of the description.
const MAX_HOSTS_PER_DESCRIPTION: usize = 8;

/// [`OpenApiAdapter::fuse`] and the paths that described operations moved to.
fn fuse_tracked(
    spec: Vec<RestOperation>,
    observed: Vec<RestOperation>,
    seed_origin: Option<&str>,
) -> (Vec<RestOperation>, Vec<Move>) {
    let mut map: BTreeMap<AddressKey, Merging> = BTreeMap::new();
    for op in spec {
        merge_into(&mut map, op, false);
    }
    for op in observed {
        merge_into(&mut map, op, true);
    }

    let mut moves: Vec<Move> = Vec::new();
    // (method, path of the address) -> the first entry, in address order, that holds a description
    let mut described_at: std::collections::HashMap<(String, String), usize> = std::collections::HashMap::new();
    let mut entries: Vec<(AddressKey, RestOperation, Vec<Address>, bool)> = Vec::with_capacity(map.len());
    for (key, merging) in map {
        let (op, described, observed) = merging.finish();
        if !described.is_empty() {
            described_at.entry((key.0.clone(), key.2.clone())).or_insert(entries.len());
        }
        entries.push((key, op, described, observed));
    }
    // who gets a description first: the operations of the seed's origin, then those that were
    // fetched, then the hosts that a script only names (the sort is stable)
    let mut order: Vec<usize> = (0..entries.len()).collect();
    order.sort_by_key(|&index| (seed_origin != Some(entries[index].0.1.as_str()), !entries[index].1.reachable));
    let mut takers: std::collections::HashMap<usize, usize> = std::collections::HashMap::new();
    let mut left_out = 0usize;
    for index in order {
        let (key, op, described, observed) = &entries[index];
        // descriptions at one address were merged (with an observed operation, which gives the merged
        // one its path and server, or with each other, when two paths and servers make one address):
        // what is declared for each follows the merged operation
        if !described.is_empty() {
            moves.extend(described.iter().filter(|(path, server)| *path != op.path || *server != op.server).map(|(path, server)| Move {
                method: op.method.clone(),
                from: path.clone(),
                from_server: server.clone(),
                to: op.path.clone(),
                to_server: op.server.clone(),
                copy: false,
            }));
            continue;
        }
        if !*observed {
            continue;
        }
        // an observed operation with no description at its address: the description of another host
        let Some(&source) = described_at.get(&(key.0.clone(), key.2.clone())).filter(|source| **source != index) else {
            continue;
        };
        let taken_so_far = takers.entry(source).or_insert(0);
        if *taken_so_far == MAX_HOSTS_PER_DESCRIPTION {
            left_out += 1;
            continue;
        }
        *taken_so_far += 1;
        let (_, from_op, from_paths, _) = &entries[source];
        let (taken, paths) = (from_op.clone(), from_paths.clone());
        moves.extend(paths.iter().filter(|(path, server)| *path != op.path || *server != op.server).map(|(path, server)| Move {
            method: op.method.clone(),
            from: path.clone(),
            from_server: server.clone(),
            to: op.path.clone(),
            to_server: op.server.clone(),
            copy: true,
        }));
        let (_, own, _, _) = &mut entries[index];
        take_over(own, taken);
    }

    if left_out > 0 {
        tracing::warn!(left_out, limit = MAX_HOSTS_PER_DESCRIPTION, "a described operation was seen on more hosts than its description is copied to; the others are tested without it");
    }

    let mut out: Vec<RestOperation> = entries.into_iter().map(|(_, op, _, _)| op).collect();
    // an operation that was seen (or guessed from the code) comes before one that was only described,
    // so that a lookup by method and path finds it first
    let only_described = |op: &RestOperation| op.provenance.iter().all(|p| p == "openapi-spec");
    out.sort_by(|a, b| {
        a.method
            .cmp(&b.method)
            .then(a.path.cmp(&b.path))
            .then(only_described(a).cmp(&only_described(b)))
            .then(a.server.cmp(&b.server))
    });
    (out, moves)
}

/// `own` (an observed operation) takes the parameters, body, media types and security of `described`
/// (the same method and path on another host); its address and its other evidence stay.
fn take_over(own: &mut RestOperation, described: RestOperation) {
    let mut seen: std::collections::HashSet<(String, String)> =
        own.params.iter().map(|p| (p.location.clone(), p.name.clone())).collect();
    own.params.extend(described.params.into_iter().filter(|p| seen.insert((p.location.clone(), p.name.clone()))));
    own.params.sort_by(|a, b| a.location.cmp(&b.location).then(a.name.cmp(&b.name)));
    own.has_request_body |= described.has_request_body;
    own.mutating |= described.mutating;
    union_sorted(&mut own.request_body_media_types, described.request_body_media_types);
    union_sorted(&mut own.security, described.security);
    #[cfg(feature = "proto")]
    if own.request_body_schema.is_none() {
        own.request_body_schema = described.request_body_schema;
    } else if own.provenance.iter().any(|p| p == "js-callsite")
        && !own.provenance.iter().any(|p| p == "openapi-spec")
        && let Some(mut schema) = described.request_body_schema
    {
        // a schema that was learned from a script gives way to the described one
        if let Some(learned) = own.request_body_schema.take() {
            add_learned(&mut schema, learned);
        }
        own.request_body_schema = Some(schema);
    }
    if !own.provenance.iter().any(|p| p == SPEC_FROM_OTHER_HOST) {
        own.provenance.push(SPEC_FROM_OTHER_HOST.to_string());
        own.provenance.sort();
    }
}

/// Add to `described` the fields that only `learned` has, at every level of nested objects.
#[cfg(feature = "proto")]
fn add_learned(described: &mut crate::surface::BodyFieldSchema, learned: crate::surface::BodyFieldSchema) {
    if let Some(elements) = learned.items {
        match &mut described.items {
            Some(known) => add_learned(known, *elements),
            None if described.field_type == "array" => described.items = Some(elements),
            None => {}
        }
    }
    for (name, field) in learned.properties {
        match described.properties.entry(name) {
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(field);
            }
            std::collections::btree_map::Entry::Occupied(mut entry) => add_learned(entry.get_mut(), field),
        }
    }
}

/// Where fusion put the operations of a description: what `enrich_surface` returns, so that a bound
/// that is declared for an operation by its path (a user's `--invariants`) can follow it too.
#[derive(Debug, Default, Clone)]
pub struct OperationMoves(Vec<Move>);

impl OperationMoves {
    /// `invariants`, moved to the path that fusion gave their operation (see [`follow_operations`]).
    /// A bound for a path that no description operation was moved from is returned as it is.
    pub fn follow(&self, invariants: Vec<crate::surface::DeclaredInvariant>) -> Vec<crate::surface::DeclaredInvariant> {
        follow_operations(invariants, &self.0)
    }
}

/// The invariants of a description, moved to the address that fusion gave their operation, or copied
/// to the observed operation that took the description over. An invariant is moved by its method,
/// its path and its server; one without a server (a user's) by its method and path alone, and it
/// keeps no server: it finds its operation by path, like before.
fn follow_operations(
    mut invariants: Vec<crate::surface::DeclaredInvariant>,
    moves: &[Move],
) -> Vec<crate::surface::DeclaredInvariant> {
    if moves.is_empty() {
        return invariants;
    }
    let mut by_key: std::collections::HashMap<(&str, &str), Vec<usize>> = std::collections::HashMap::new();
    for (index, invariant) in invariants.iter().enumerate() {
        by_key.entry((invariant.method.as_str(), invariant.path.as_str())).or_default().push(index);
    }
    // (invariant, path, server) of a move of the invariant itself, and the copies to add
    let mut renamed: std::collections::HashMap<usize, (String, String)> = std::collections::HashMap::new();
    // (invariant, path, server) of the copies, in the order of the moves
    let mut copies: Vec<(usize, String, String)> = Vec::new();
    let moved_to = |invariant: &crate::surface::DeclaredInvariant, mv: &Move| {
        (mv.to.clone(), if invariant.server.is_empty() { String::new() } else { mv.to_server.clone() })
    };
    for mv in moves {
        for &index in by_key.get(&(mv.method.as_str(), mv.from.as_str())).into_iter().flatten() {
            let invariant = &invariants[index];
            if !invariant.server.is_empty() && invariant.server != mv.from_server {
                continue;
            }
            let (path, server) = moved_to(invariant, mv);
            // the first move renames the invariant; another move of a bound without a server (it
            // names no address, so it applies to each) is a copy
            if mv.copy || renamed.get(&index).is_some_and(|taken| *taken != (path.clone(), server.clone())) {
                copies.push((index, path, server));
            } else {
                renamed.insert(index, (path, server));
            }
        }
    }
    for (index, (path, server)) in renamed {
        (invariants[index].path, invariants[index].server) = (path, server);
    }
    // a copy that would test what the invariant or an earlier copy of it tests is left out: a bound
    // without a server has one form for all hosts that have the operation at that path
    let mut held: std::collections::HashSet<(usize, String, String)> = std::collections::HashSet::new();
    for (index, path, server) in copies {
        let own = &invariants[index];
        if (own.path == path && own.server == server) || !held.insert((index, path.clone(), server.clone())) {
            continue;
        }
        let mut copy = own.clone();
        (copy.path, copy.server) = (path, server);
        invariants.push(copy);
    }
    invariants
}

/// Union `b` into `a`, then sort + dedup (deterministic provenance/tag merge).
fn union_sorted(a: &mut Vec<String>, b: Vec<String>) {
    a.extend(b);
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

/// Provenance tag of an operation whose server text was left out because the copied-text allowance
/// was spent (see [`MAX_COPIED_TEXT_BYTES`]). It tells that case from a description with no server.
const SERVER_DROPPED: &str = "server-text-dropped";

/// One warning for a description that does not parse: nothing is imported from it. The error text
/// quotes the file, so it is left out when `secretscan` is on (target text is not logged), and cut
/// and escaped otherwise.
fn warn_unreadable(error: &str) {
    #[cfg(feature = "secretscan")]
    {
        let _ = error;
        tracing::warn!("OpenAPI description could not be read; no operation was imported");
    }
    #[cfg(not(feature = "secretscan"))]
    {
        let shown: String = error.chars().take(LOGGED_REFERENCE_CHARS).collect();
        tracing::warn!(error = ?shown, "OpenAPI description could not be read; no operation was imported");
    }
}

/// Longest server text, in bytes, that variable substitution may produce. A default is copied at
/// every place its variable appears, so the result is bounded: a server above it stays as written,
/// with its `{`, and its operations are not sent.
const MAX_FILLED_SERVER_BYTES: usize = 64 << 10;

/// Replace each `{name}` of a server URL by the `default` of the variable `name`. A placeholder with
/// no variable, an empty default, or a default that is not among a non-empty `enum` stays as written:
/// the URL then holds a `{`, which the detectors read as "not testable", so no request is sent to a
/// guessed address. A default is not searched for placeholders again. One pass over the text: the
/// next `{` or `}` is found once, a `{` that is followed by another `{` is text, and whether a
/// variable's default is among its `enum` is decided once per variable, not at each placeholder.
fn fill_server_variables(url: &str, variables: &oas3::Map<String, oas3::spec::ServerVariable>) -> String {
    if !url.contains('{') {
        return url.to_string();
    }
    // name -> its default when it is usable
    let mut usable: std::collections::HashMap<&str, Option<&str>> = std::collections::HashMap::new();
    let mut out = String::with_capacity(url.len());
    let mut rest = url;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let after = &rest[open + 1..];
        let filled = match after.find(['{', '}']) {
            Some(close) if after.as_bytes()[close] == b'}' => {
                let name = &after[..close];
                usable
                    .entry(name)
                    .or_insert_with(|| {
                        let variable = variables.get(name)?;
                        let ok = !variable.default.is_empty()
                            && (variable.substitutions_enum.is_empty() || variable.substitutions_enum.contains(&variable.default));
                        ok.then_some(variable.default.as_str())
                    })
                    .map(|default| (close, default))
            }
            _ => None,
        };
        match filled {
            Some((close, default)) => {
                out.push_str(default);
                rest = &after[close + 1..];
            }
            None => {
                out.push('{');
                rest = after;
            }
        }
        if out.len() > MAX_FILLED_SERVER_BYTES.max(url.len()) {
            return url.to_string();
        }
    }
    out.push_str(rest);
    out
}

/// Make the server of an operation of a description absolute. An absent or relative server
/// (`/api/v3`) says nothing about the host, so it is joined with the origin of the crawl seed, the
/// document's own location; this is also what makes the Kubernetes description, which has no server,
/// testable. A host and port without a scheme (`127.0.0.1:8080/api`) take the seed's scheme. The
/// text is read as a URL (a `://` inside a path or query does not make it absolute), and a query or
/// fragment is dropped, because the operation path is appended to the server path. Every request
/// still passes the scope check. Left alone: an operation that was only observed (its server is the
/// origin it was seen at), one whose server text was dropped for size (its host is known to the
/// description, and the seed may be another service), and one with an unfilled `{variable}`.
fn resolve_server(op: &mut RestOperation, seed: &str) {
    if !op.provenance.iter().any(|p| p == "openapi-spec")
        || op.provenance.iter().any(|p| p == SERVER_DROPPED)
        || op.server.contains('{')
    {
        return;
    }
    let Ok(seed) = Url::parse(seed) else { return };
    let text = if looks_like_host_and_port(&op.server) {
        format!("{}://{}", seed.scheme(), op.server)
    } else {
        op.server.clone()
    };
    let resolved = match Url::parse(&text) {
        Ok(url) if url.has_host() => url,
        _ => {
            let origin = origin_of(&seed);
            let Some(joined) = Url::parse(&format!("{origin}/")).ok().and_then(|root| root.join(&text).ok()) else {
                return;
            };
            joined
        }
    };
    let mut resolved = resolved;
    resolved.set_query(None);
    resolved.set_fragment(None);
    op.server = resolved.as_str().trim_end_matches('/').to_string();
}

/// `host:port` or `host:port/path` with no scheme, where `host` is a name or an IPv4 address.
fn looks_like_host_and_port(text: &str) -> bool {
    let head = text.split(['/', '?', '#']).next().unwrap_or("");
    match head.split_once(':') {
        Some((host, port)) => {
            !host.is_empty()
                && host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
                && !port.is_empty()
                && port.bytes().all(|b| b.is_ascii_digit())
        }
        None => false,
    }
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
    param_location_str(loc).to_string()
}

fn param_location_str(loc: &oas3::spec::ParameterIn) -> &'static str {
    use oas3::spec::ParameterIn;
    match loc {
        ParameterIn::Query => "query",
        ParameterIn::Header => "header",
        ParameterIn::Path => "path",
        ParameterIn::Cookie => "cookie",
    }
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

/// Most nodes one request-body schema may expand to. A reference graph without cycles can still
/// unfold into an exponential tree (40 levels that each refer twice to the next make 2^40 nodes), and
/// the schema is serialized into the report for every operation. Large public descriptions (the
/// Kubernetes API, for one) expand a single body to thousands of fields, so the bound sits above
/// that. Measured in a debug build: a body of 10,000 nodes imports in about 80 ms and serializes to
/// about 1.9 MB (190 bytes a node).
pub const MAX_BODY_SCHEMA_NODES: usize = 10_000;

/// Most nodes all request-body schemas of one description may expand to together: ten bodies at the
/// per-body bound. Measured in a debug build: 250,000 nodes import in 0.3 s but make a 48 MB report,
/// so 100,000 (about 19 MB, 0.12 s) is the cost this accepts for one description. Bodies after the
/// allowance is spent keep [`MIN_BODY_SCHEMA_NODES`] each, paid from [`DESCRIPTION_RESERVE_SCHEMA_NODES`].
pub const MAX_DESCRIPTION_SCHEMA_NODES: usize = 100_000;

/// What a body may still use once the whole-description allowance is spent: its top fields.
const MIN_BODY_SCHEMA_NODES: usize = 256;

/// A second, fixed allowance, drawn on only after [`MAX_DESCRIPTION_SCHEMA_NODES`] is spent: it pays
/// the floor of [`MIN_BODY_SCHEMA_NODES`] for each later body, so 1,024 later bodies keep their top
/// fields. When it is spent too, a later body keeps its root node only. Together the two bound the
/// nodes below the roots of all bodies of one description, whatever the number of operations; in a
/// debug build 362,144 nodes make a report of about 69 MB (190 bytes a node), the cost of this bound.
pub const DESCRIPTION_RESERVE_SCHEMA_NODES: usize = 262_144;

/// Bytes of text that pay for one more unit of budget. A node, an invariant, an enum value and a looked
/// at child cost one unit each; long text in a name, a pattern, a value or a path costs one unit more
/// for each full 256 bytes, so copying one large text at every use is bounded like copying nodes.
const TEXT_UNIT: usize = 256;

fn text_units(bytes: usize) -> usize {
    bytes / TEXT_UNIT
}

/// Units of work and output `import_invariants` spends on a whole description: one for each parameter
/// or body property looked at, one for each invariant (more for long text), one for each enum value.
/// Operations draw on it in order; ordinary descriptions use a fraction (1,000 operations with 60
/// constrained fields each use about 100,000 units). In a debug build 300,000 units are at most about
/// 150 MB of invariants.
pub const MAX_DESCRIPTION_INVARIANT_UNITS: usize = 200_000;

/// Drawn on after [`MAX_DESCRIPTION_INVARIANT_UNITS`] is spent: each later operation gets
/// [`MIN_OPERATION_INVARIANT_UNITS`] from it, and the import stops when it is spent.
pub const INVARIANT_RESERVE_UNITS: usize = 100_000;

/// What an operation may still use once the whole-description allowance is spent.
const MIN_OPERATION_INVARIANT_UNITS: usize = 64;

/// Bytes of text (a server URL, parameter and security names, media types, each plus
/// [`COPIED_ITEM_BYTES`]) `import_spec` copies into the operations of one description. A server URL
/// or a shared parameter is copied into every operation that uses it, so without a bound the memory
/// is their size times the number of uses. An operation that finds the allowance spent keeps no more
/// of this text. Ordinary descriptions use a few percent of it (1,000 operations with five
/// parameters: about 1 MB).
pub const MAX_COPIED_TEXT_BYTES: usize = 32 << 20;

/// Counted for each copied item, so a million empty names are bounded too.
const COPIED_ITEM_BYTES: usize = 32;

/// Cuts logged one by one; the rest of an import is counted in one closing line.
const MAX_LOGGED_BODY_CUTS: usize = 16;

/// What is left of an allowance. `take` fails, and spends everything that is left, when a cost does
/// not fit, so one cut ends all further use; `cut` remembers that it happened.
struct Room {
    left: usize,
    cut: bool,
}

impl Room {
    fn new(left: usize) -> Self {
        Self { left, cut: false }
    }

    fn take(&mut self, cost: usize) -> bool {
        if cost <= self.left {
            self.left -= cost;
            true
        } else {
            self.left = 0;
            self.cut = true;
            false
        }
    }
}

/// The values of an `enum` list as text, with their cost: one unit for each value plus one for each
/// full [`TEXT_UNIT`] bytes of it. `None` when the whole list does not fit in `room`: a partial list
/// would state a constraint the description does not make, so the list is dropped, never cut short.
/// The cost of the whole list is measured once, by the list's address (see [`ImportCaches`]), and
/// compared with `room` before any text is written, so the work for a use is at most `room` values
/// and `room * TEXT_UNIT` bytes, a list that never fits costs nothing at its later uses, and the
/// returned cost never exceeds `room`.
fn enum_strings(values: &[serde_json::Value], room: usize, caches: &mut ImportCaches) -> Option<(Vec<String>, usize)> {
    if values.len() > room {
        return None;
    }
    if values.is_empty() {
        return Some((Vec::new(), 0));
    }
    if caches.list_cost(values) > room {
        return None;
    }
    let mut cost = 0usize;
    let mut out = Vec::with_capacity(values.len());
    for v in values {
        let text = match v {
            serde_json::Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        cost = cost.saturating_add(1 + text_units(text.len()));
        out.push(text);
    }
    Some((out, cost))
}

/// Work done once for the whole import and shared by every use of a component. All keys are addresses
/// inside the parsed description, which is neither changed nor dropped while the caches live, so an
/// address names one value for the whole import.
/// - the cost of each `enum` list (the sum of the costs of its values as text), so a list that does
///   not fit is not written out at each use;
/// - the `required` names of each object schema as a set, so they are read once, not once per use.
#[derive(Default)]
struct ImportCaches<'a> {
    lists: std::collections::HashMap<*const serde_json::Value, usize>,
    required: std::collections::HashMap<*const oas3::spec::ObjectSchema, std::collections::HashSet<&'a str>>,
    /// references not followed for their length (see [`MAX_REFERENCE_BYTES`])
    refused: usize,
}

impl<'a> ImportCaches<'a> {
    /// What [`enum_strings`] would charge for the whole list; saturating.
    fn list_cost(&mut self, values: &[serde_json::Value]) -> usize {
        *self.lists.entry(values.as_ptr()).or_insert_with(|| {
            values.iter().fold(0usize, |cost, v| {
                let len = match v {
                    serde_json::Value::String(s) => s.len(),
                    other => {
                        let mut counter = Counter(0);
                        // writing to a counter cannot fail
                        let _ = serde_json::to_writer(&mut counter, other);
                        counter.0
                    }
                };
                cost.saturating_add(1 + text_units(len))
            })
        })
    }

    /// The `required` names of `os`, read once.
    fn required_of(&mut self, os: &'a oas3::spec::ObjectSchema) -> &std::collections::HashSet<&'a str> {
        self.required
            .entry(os as *const oas3::spec::ObjectSchema)
            .or_insert_with(|| os.required.iter().map(String::as_str).collect())
    }
}

/// A writer that only counts the bytes it is given.
struct Counter(usize);

impl std::io::Write for Counter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 += buf.len();
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Deepest level of a body schema that is expanded. A deep tree is walked, cloned, dropped and
/// serialized recursively by derived code, and `serde_json` refuses to read back a document nested
/// beyond 128 levels (a schema level is two JSON levels), so the depth is bounded to what a 2 MiB
/// stack and the reader both hold. Real bodies are a few levels deep.
pub const MAX_BODY_SCHEMA_DEPTH: usize = 32;

/// The facets of one schema node, with no children. The pattern and the `enum` list are kept only
/// when `room` units pay for them (see [`TEXT_UNIT`], [`enum_strings`]); otherwise they are left
/// out, which states no constraint. Returns the node, the units its text cost, and whether text was
/// left out.
fn schema_facets(
    os: &oas3::spec::ObjectSchema,
    room: usize,
    caches: &mut ImportCaches,
) -> (crate::surface::BodyFieldSchema, usize, bool) {
    let mut left = room;
    let mut dropped = false;
    let pattern = os.pattern.as_ref().and_then(|p| {
        let cost = text_units(p.len());
        if cost <= left {
            left -= cost;
            Some(p.clone())
        } else {
            dropped = true;
            None
        }
    });
    let enum_values = match enum_strings(&os.enum_values, left, caches) {
        Some((values, cost)) => {
            left -= cost;
            values
        }
        None => {
            dropped = true;
            Vec::new()
        }
    };
    // an example costs a unit, so the examples of a description are bounded like its nodes; `examples`
    // is read again at every use of a shared component (security-2-6), so only a few entries are read
    let example = os.example.iter().chain(os.examples.iter().take(MAX_EXAMPLES_READ)).find_map(plain_example).filter(|_| left > 0);
    left -= usize::from(example.is_some());
    let facets = crate::surface::BodyFieldSchema {
        field_type: schema_type_string(os.schema_type.as_ref()),
        required: false,
        min: os.minimum.as_ref().map(number_to_string),
        max: os.maximum.as_ref().map(number_to_string),
        exclusive_min: os.exclusive_minimum.as_ref().map(number_to_string),
        exclusive_max: os.exclusive_maximum.as_ref().map(number_to_string),
        multiple_of: os.multiple_of.as_ref().map(number_to_string),
        pattern,
        enum_values,
        items: None,
        properties: BTreeMap::new(),
        read_only: false,
        example,
        // a name, never the text of the description: it is copied at each use of a shared component.
        // "other" tells the body skeleton to send a described example of this node as it stands
        format: os
            .format
            .as_deref()
            .map(|f| match f {
                "uuid" | "email" | "ipv4" => f,
                _ => "other",
            })
            .or((os.pattern.is_some() && dropped).then_some("other"))
            .map(str::to_string),
        min_length: os.min_length,
        max_length: os.max_length,
    };
    (facets, room - left, dropped)
}

/// Longest `example` that is kept. A kept one is copied at each use of its component, so it is short
/// enough for the node of the field to pay for it.
const MAX_EXAMPLE_BYTES: usize = 256;

/// Named examples of a media type that are looked at.
const MAX_EXAMPLES_READ: usize = 8;

/// `value` as a kept example: a text, number or boolean of at most [`MAX_EXAMPLE_BYTES`].
fn plain_example(value: &serde_json::Value) -> Option<serde_json::Value> {
    let short = match value {
        serde_json::Value::String(text) => text.len() <= MAX_EXAMPLE_BYTES,
        serde_json::Value::Number(_) | serde_json::Value::Bool(_) => true,
        _ => false,
    };
    short.then(|| value.clone())
}

/// Give each top-level property of `schema` the value that the example of the whole body has for it.
/// An example of the media type wins over one of the property (OpenAPI).
fn apply_body_example(schema: &mut crate::surface::BodyFieldSchema, examples: &oas3::spec::MediaTypeExamples) {
    use oas3::spec::{MediaTypeExamples, ObjectOrReference};
    let body = match examples {
        MediaTypeExamples::Example { example } => Some(example),
        // a few entries only: the map is read again at each use of a shared request body
        MediaTypeExamples::Examples { examples } => examples.values().take(MAX_EXAMPLES_READ).find_map(|example| match example {
            ObjectOrReference::Object(example) => example.value.as_ref(),
            ObjectOrReference::Ref { .. } => None,
        }),
    };
    let Some(serde_json::Value::Object(body)) = body else { return };
    for (name, field) in &mut schema.properties {
        if let Some(value) = body.get(name).and_then(plain_example) {
            field.example = Some(value);
        }
    }
}

/// Most `allOf` members looked at to find a `readOnly` mark on one field.
const MAX_READ_ONLY_MEMBERS: usize = 16;

/// Deepest `allOf` nesting looked at for a `readOnly` mark.
const MAX_READ_ONLY_DEPTH: usize = 4;

/// The schema is `readOnly: true`, itself or in an `allOf` member (a member may be a reference).
/// Bounded: at most [`MAX_READ_ONLY_MEMBERS`] members are looked at, [`MAX_READ_ONLY_DEPTH`] deep.
fn is_read_only(os: &oas3::spec::ObjectSchema, spec: &oas3::Spec, refused: &mut usize) -> bool {
    fn walk(os: &oas3::spec::ObjectSchema, spec: &oas3::Spec, refused: &mut usize, left: &mut usize, depth: usize) -> bool {
        if os.read_only == Some(true) {
            return true;
        }
        if depth == 0 {
            return false;
        }
        for member in &os.all_of {
            if *left == 0 {
                break;
            }
            *left -= 1;
            if let Some((_, member)) = deref_schema(member, spec, refused)
                && walk(member, spec, refused, left, depth - 1)
            {
                return true;
            }
        }
        false
    }
    walk(os, spec, refused, &mut { MAX_READ_ONLY_MEMBERS }, MAX_READ_ONLY_DEPTH)
}

/// How a node hangs from its parent.
enum Slot {
    Root,
    Property(String),
    Items,
}

/// One node of the tree being built.
struct BodyNode {
    schema: Option<crate::surface::BodyFieldSchema>,
    parent: usize,
    slot: Slot,
    /// The component the node came from, interned; `None` when it is written inline.
    component: Option<u32>,
    depth: usize,
}

/// v11.0 P66 BIZLOGIC-02: extract a [`crate::surface::BodyFieldSchema`] from an `oas3` ObjectSchema,
/// walking `properties` (nested objects) + `items` (arrays) level by level, so the nodes near the
/// top win when a bound is reached. `root` is the component that holds `os`, if it came from one.
/// The references form a graph that may have cycles: a node whose component is already among its
/// ancestors keeps its type and facets and loses its children, while a shared schema that is not an
/// ancestor is expanded at every use. At most `budget` units are spent and nothing deeper than
/// [`MAX_BODY_SCHEMA_DEPTH`] is expanded. A unit pays for a node, for an `enum` value, for a child
/// that is looked at and then skipped (a boolean or unresolvable schema), and for each 256 bytes of
/// text in a name or pattern; an `enum` list or pattern that does not fit is left out. The walk is iterative (a queue and an arena), so no input
/// can overflow the stack. Returns the schema, the units spent, and whether a bound cut it.
/// `required` is set from the parent's `required` list; the root passes `false` (the body's
/// existence is gated by `has_request_body`, not this flag).
fn extract_body_schema<'a>(
    root: Option<String>,
    os: &'a oas3::spec::ObjectSchema,
    spec: &'a oas3::Spec,
    budget: usize,
    caches: &mut ImportCaches<'a>,
) -> (crate::surface::BodyFieldSchema, usize, bool) {
    use std::collections::{HashMap, VecDeque};
    let mut ids: HashMap<String, u32> = HashMap::new();
    let mut intern = |name: String| {
        let next = ids.len() as u32;
        *ids.entry(name).or_insert(next)
    };
    // units spent: the root, its text, and every child looked at
    let (root_facets, root_text, root_dropped) = schema_facets(os, budget.saturating_sub(1), caches);
    let mut root_facets = root_facets;
    root_facets.read_only = is_read_only(os, spec, &mut caches.refused);
    let mut spent = 1 + root_text;
    let mut nodes = vec![BodyNode {
        schema: Some(root_facets),
        parent: 0,
        slot: Slot::Root,
        component: root.map(&mut intern),
        depth: 0,
    }];
    let mut queue: VecDeque<(usize, &'a oas3::spec::ObjectSchema, bool)> = VecDeque::from([(0, os, true)]);
    let mut cut = root_dropped;
    'levels: while let Some((index, os, expand)) = queue.pop_front() {
        if !expand || (os.properties.is_empty() && os.items.is_none()) {
            continue;
        }
        if nodes[index].depth >= MAX_BODY_SCHEMA_DEPTH {
            cut = true;
            continue;
        }
        // A body whose budget is spent reads nothing more: no set, no name, no hash.
        if spent >= budget {
            cut = true;
            break 'levels;
        }
        let children = os
            .properties
            .iter()
            .map(|(name, schema)| (Some(name), schema))
            .chain(os.items.as_deref().map(|schema| (None, schema)));
        for (property, schema) in children {
            if spent >= budget {
                cut = true;
                break 'levels;
            }
            spent += 1;
            let Some((name, child_os)) = deref_schema(schema, spec, &mut caches.refused) else {
                continue;
            };
            let name_cost = property.map_or(0, |name| text_units(name.len()));
            if name_cost > budget - spent {
                cut = true;
                break 'levels;
            }
            spent += name_cost;
            let (mut node, text, dropped) = schema_facets(child_os, budget - spent, caches);
            spent += text;
            cut |= dropped;
            let component = name.map(&mut intern);
            // is the component already one of this node's ancestors (or the node itself)?
            let mut on_path = false;
            let mut ancestor = index;
            while component.is_some() {
                if nodes[ancestor].component == component {
                    on_path = true;
                    break;
                }
                if ancestor == 0 {
                    break;
                }
                ancestor = nodes[ancestor].parent;
            }
            // the name is copied, and hashed for the `required` test, only once it is paid for
            let (slot, is_required) = match property {
                Some(name) => (Slot::Property(name.clone()), caches.required_of(os).contains(name.as_str())),
                None => (Slot::Items, false),
            };
            node.required = is_required;
            node.read_only = is_read_only(child_os, spec, &mut caches.refused);
            nodes.push(BodyNode {
                schema: Some(node),
                parent: index,
                slot,
                component,
                depth: nodes[index].depth + 1,
            });
            queue.push_back((nodes.len() - 1, child_os, !on_path));
        }
    }
    // Attach every node to its parent. A child always has a larger index than its parent, so going
    // backwards finishes each node before it is attached.
    for index in (1..nodes.len()).rev() {
        let Some(node) = nodes[index].schema.take() else {
            continue;
        };
        let slot = std::mem::replace(&mut nodes[index].slot, Slot::Root);
        let parent_index = nodes[index].parent;
        if let Some(parent) = nodes[parent_index].schema.as_mut() {
            match slot {
                Slot::Property(name) => {
                    parent.properties.insert(name, node);
                }
                Slot::Items => parent.items = Some(Box::new(node)),
                Slot::Root => {}
            }
        }
    }
    (nodes.swap_remove(0).schema.expect("the root node is never taken"), spent, cut)
}

/// NEGATIVE CONTROL — see [`super::graphql::_bypass_direct_send`]. Compiled ONLY under
/// `--features test-bypass`.
#[cfg(feature = "test-bypass")]
pub async fn _bypass_direct_send(url: &str) -> anyhow::Result<reqwest::Response> {
    Ok(reqwest::get(url).await?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// The body schema fields of a PUT whose properties are `properties`.
    fn imported_fields(properties: serde_json::Value) -> BTreeMap<String, crate::surface::BodyFieldSchema> {
        let spec = json!({"openapi": "3.1.0", "info": {"title": "t", "version": "1"}, "paths": {"/a": {"put": {
            "requestBody": {"content": {"application/json": {"schema": {"type": "object", "properties": properties}}}},
            "responses": {"200": {"description": "ok"}}}}}})
        .to_string();
        OpenApiAdapter::import_spec(&spec).unwrap().remove(0).request_body_schema.unwrap().properties
    }

    #[test]
    fn a_format_is_copied_only_as_a_known_name_and_another_one_is_marked() {
        let fields = imported_fields(json!({
            "id": {"type": "string", "format": "uuid"},
            "day": {"type": "string", "format": "date"},
            "long": {"type": "string", "format": "x".repeat(10_000)},
            "none": {"type": "string"},
        }));
        let format = |name: &str| fields[name].format.clone();
        assert_eq!(
            [format("id"), format("day"), format("long"), format("none")],
            [Some("uuid".into()), Some("other".into()), Some("other".into()), None]
        );
    }

    #[test]
    fn only_the_first_examples_of_a_schema_are_read() {
        let many = |at: usize| json!({"type": "string", "examples": (0..12).map(|n| if n == at { json!("here") } else { json!([n]) }).collect::<Vec<_>>()});
        let fields = imported_fields(json!({"early": many(MAX_EXAMPLES_READ - 1), "late": many(MAX_EXAMPLES_READ)}));
        assert_eq!((fields["early"].example.clone(), fields["late"].example.clone()), (Some(json!("here")), None));
    }

    /// openapi-v1-1: no list may cost more than the room it was given, whatever its values are.
    #[test]
    fn an_enum_list_never_costs_more_than_its_room() {
        // the string takes exactly the room (62 units of text + 1 for the value = 63), then a number
        let room = 63;
        let exact = "s".repeat(62 * TEXT_UNIT + 5);
        let list = vec![json!(exact), json!(1)];
        match enum_strings(&list, room, &mut ImportCaches::default()) {
            None => {}
            Some((_, cost)) => assert!(cost <= room, "cost {cost} for room {room}"),
        }
        // the same list with the number first
        let list = vec![json!(1), json!("s".repeat(62 * TEXT_UNIT + 5))];
        match enum_strings(&list, room, &mut ImportCaches::default()) {
            None => {}
            Some((_, cost)) => assert!(cost <= room, "cost {cost} for room {room}"),
        }
        // a list that fits is kept, with its exact cost
        let list = vec![json!("a"), json!(7), json!(null), json!(true), json!([1, 2])];
        let (values, cost) = enum_strings(&list, 10, &mut ImportCaches::default()).expect("fits");
        assert_eq!(values, ["a", "7", "null", "true", "[1,2]"]);
        assert_eq!(cost, 5);
        // and one that is exactly as large as the room
        assert!(enum_strings(&list, 5, &mut ImportCaches::default()).is_some());
        assert!(enum_strings(&list, 4, &mut ImportCaches::default()).is_none());
    }

    /// openapi-v2-1: a text that is valid JSON or YAML is always measured. A kind of value the visitor
    /// cannot take ended the walk with "not valid", which meant "not measured, go on": one tag
    /// (`!x t`) on a scalar switched the memory check off.
    #[test]
    fn a_text_that_is_valid_yaml_or_json_is_always_measured() {
        let yaml = [
            "!x t",
            "!x [1, 2]",
            "!x {a: 1}",
            "!x",
            "{title: !x t, v: [!y 1, !z {k: !w v}]}",
            "!!binary aGVsbG8=",
            "!!str 12",
            "!<tag:yaml.org,2002:int> 5",
            "340282366920938463463374607431768211455",
            "-170141183460469231731687303715884105728",
            "[1, 18446744073709551616, .inf, -.inf, .nan, ~, null, true]",
            "? [a, b]\n: !t 1",
            "a: &x !t [1]\nb: *x",
            "!!set {a, b}",
            "!!omap [a: 1, b: 2]",
            "---\n!x t\n",
            "",
        ];
        for text in yaml {
            let valid = yaml_serde::from_str::<yaml_serde::Value>(text).is_ok();
            assert!(!valid || yaml_tally(text).is_ok(), "valid YAML not measured: {text:?}");
        }
        assert!(yaml.iter().filter(|t| yaml_serde::from_str::<yaml_serde::Value>(t).is_ok()).count() >= 12);
        for text in ["1", "-1", "1.5", "1e300", "123456789012345678901234567890", "\"s\"", "null", "true", "[]", "{}", "[1,[2,{\"a\":{}}]]"] {
            assert!(json_tally(text).is_ok(), "valid JSON not measured: {text:?}");
        }
        // a tag adds the weight of what it holds: one list of numbers under a tag counts
        let list = format!("!x [{}]", vec!["1"; 1000].join(","));
        let plain = format!("[{}]", vec!["1"; 1000].join(","));
        let (tagged, bare) = (yaml_tally(&list).unwrap(), yaml_tally(&plain).unwrap());
        assert!(tagged.weight.get() >= bare.weight.get(), "{} < {}", tagged.weight.get(), bare.weight.get());
    }

    /// openapi-v3-1: a core tag on a value that does not fit it (`!!int foo`) is refused by the YAML
    /// reader before it reports any value, but a typed read of the text (as `oas3` makes for a
    /// title) takes it as the string `foo`. Such a text is valid for the parser, so it is measured.
    #[test]
    fn a_core_tag_that_does_not_fit_its_value_is_still_measured() {
        #[derive(serde::Deserialize)]
        #[allow(dead_code)]
        struct Typed {
            title: String,
        }
        let texts = [
            "{title: !!int foo, version: \"1\"}",
            "{title: !!bool foo}",
            "{title: !!float foo}",
            "{title: !!null foo}",
            "{title: !<tag:yaml.org,2002:int> foo}",
            "title: !!int foo\n",
        ];
        for text in texts {
            assert!(yaml_serde::from_str::<Typed>(text).is_ok(), "the parser reads {text:?}");
            assert!(yaml_tally(text).is_ok(), "valid for the parser, not measured: {text:?}");
        }
    }

    /// openapi-v4-1: a key that the YAML reader refuses (`!!int paths`) still tells what its entries
    /// are, and counts as the most expensive kind, so tagging the key does not make the entries cheap.
    #[test]
    fn a_refused_core_tag_on_a_key_counts_its_entries_as_the_most_expensive() {
        let objects = |text: &str| yaml_tally(text).unwrap().objects.get();
        let dearest = objects("{callbacks: {a: {}, b: {}, c: {}}}");
        for key in ["paths", "webhooks", "pathItems", "callbacks"] {
            for tag in ["!!int", "!!null", "!!bool", "!!float", "!<tag:yaml.org,2002:int>"] {
                let text = format!("{{{tag} {key}: {{a: {{}}, b: {{}}, c: {{}}}}}}");
                assert_eq!(objects(&text), dearest, "{text}");
            }
        }
    }

    /// openapi-v4-2a: a YAML text with a `%TAG` directive is refused with its own reason: OpenAPI
    /// allows only the tags of the JSON schema rule, so no valid description has one, and a handle
    /// can make every tag a long text.
    #[test]
    fn a_yaml_tag_directive_is_refused_with_its_own_reason() {
        let text = "%TAG !e! tag:example.com,2000:\n---\nopenapi: 3.1.0\ninfo: {title: t, version: \"1\"}\npaths: {}\n";
        let refused = refuse_heavy_description(text).unwrap_err();
        assert_eq!(refused, format!("{REFUSED}: a YAML %TAG directive"));
        // a line that only contains the word, or a JSON text, is not a directive
        assert!(refuse_heavy_description("openapi: 3.1.0\ninfo: {title: \"%TAG x\", version: \"1\"}\npaths: {}\n").is_ok());
        assert!(refuse_heavy_description("{\"openapi\":\"3.1.0\",\"x-a\":\"\\n%TAG\"}").is_ok());
    }

    /// openapi-v4-2b: `yaml_serde` builds every event of a text before it reports the first, so what
    /// the events need is counted before the walk, and a text over the bound is not walked.
    #[test]
    fn a_yaml_text_that_needs_too_much_for_its_events_is_refused_before_the_walk() {
        // 7 structure characters and 16 bytes
        assert_eq!(yaml_event_cost("a: [1, 2]\n- x-y\n"), 7 * YAML_VALUE_COST + 16 * YAML_BYTE_COST);
        // many values: the commas alone
        let values = format!("x-a: [{}]\n", ",".repeat((MAX_YAML_EVENT_COST / YAML_VALUE_COST) as usize));
        // bytes count too: a text of one long string has one structure character and its length
        assert_eq!(yaml_event_cost(&format!("x: {}", "a".repeat(1000))), YAML_VALUE_COST + 1003 * YAML_BYTE_COST);
        // below the bound by one value: not a valid list, so a walk would fail with the reader's error
        let below = format!("x-a: [{}]\n", ",".repeat((MAX_YAML_EVENT_COST / YAML_VALUE_COST) as usize - 100_000));
        {
            let refused = refuse_heavy_description(&values).unwrap_err();
            assert!(refused.starts_with(REFUSED), "{refused}");
        }
        let walked = refuse_heavy_description(&below).unwrap_err();
        assert!(!walked.starts_with(REFUSED), "walked, not refused: {walked}");
    }

    /// openapi-v3-1: a text that cannot be measured is never given to the parser.
    #[test]
    fn a_text_that_cannot_be_measured_is_an_error_not_a_pass() {
        // a core tag below the depth the reader can still be trusted at: the failed value could be a
        // container, so it is not counted as a scalar and the walk ends with the reader's error
        let deep = format!("{}!!int foo{}", "[".repeat(110), "]".repeat(110));
        let outcome = refuse_heavy_description(&deep);
        assert!(outcome.as_ref().is_err_and(|e| !e.starts_with(REFUSED)), "{outcome:?}");
        // a text that is not valid JSON or YAML is the same error
        assert!(refuse_heavy_description("{unclosed").is_err());
        // an ordinary text is measured
        assert!(refuse_heavy_description("{\"openapi\": \"3.1.0\"}").is_ok());
    }

    /// openapi-v3-3: the memory of a file that holds both kinds of load adds up.
    #[test]
    fn the_two_limits_are_one_limit_on_their_sum() {
        let tally = |weight: f64, objects: f64| {
            let t = Tally::default();
            t.weight.set((MAX_PARSE_WEIGHT as f64 * weight) as u64);
            t.objects.set((MAX_PARSE_OBJECTS as f64 * objects) as u64);
            t
        };
        assert!(!tally(0.99, 0.0).over() && !tally(0.0, 0.99).over());
        assert!(tally(1.01, 0.0).over() && tally(0.0, 1.01).over());
        assert!(!tally(0.7, 0.66).over(), "a sum of 1.36 is accepted");
        assert!(tally(0.8, 0.7).over(), "a sum of 1.5 is refused");
    }

    fn op(server: &str, provenance: &[&str]) -> RestOperation {
        RestOperation {
            method: "PUT".into(),
            path: "/acc".into(),
            server: server.into(),
            params: Vec::new(),
            has_request_body: true,
            request_body_media_types: Vec::new(),
            security: Vec::new(),
            provenance: provenance.iter().map(|p| p.to_string()).collect(),
            reachable: false,
            mutating: true,
            #[cfg(feature = "proto")]
            request_body_schema: None,
            #[cfg(feature = "proto")]
            answer_fields: Default::default(),
        }
    }

    fn resolved(server: &str, provenance: &[&str]) -> String {
        let mut op = op(server, provenance);
        resolve_server(&mut op, "http://127.0.0.1:9000/docs/index.html?x=1#top");
        op.server
    }

    /// openapi-v1-11: how a description's server text is read, and which operations it is read for.
    #[test]
    fn a_servers_text_is_read_as_a_url_not_searched_for_text() {
        let spec = ["openapi-spec"];
        // a `://` inside the path or query does not make the server absolute
        assert_eq!(resolved("/r?u=http://x/y", &spec), "http://127.0.0.1:9000/r");
        // a query or fragment is not kept: the operation path is appended to the path
        assert_eq!(resolved("/r?u=1", &spec), "http://127.0.0.1:9000/r");
        assert_eq!(resolved("/r#frag", &spec), "http://127.0.0.1:9000/r");
        assert_eq!(resolved("https://api.example.com/v1?k=1#f", &spec), "https://api.example.com/v1");
        // a host and port without a scheme take the scheme of the seed
        assert_eq!(resolved("127.0.0.1:8080/api", &spec), "http://127.0.0.1:8080/api");
        // the ordinary cases are as before
        assert_eq!(resolved("", &spec), "http://127.0.0.1:9000");
        assert_eq!(resolved("/api/v3/", &spec), "http://127.0.0.1:9000/api/v3");
        assert_eq!(resolved("https://api.example.com/v1/", &spec), "https://api.example.com/v1");
        // an unfilled variable stays as it is: the detector skips the URL, and no request goes out
        assert_eq!(resolved("/{base}", &spec), "/{base}");
        assert_eq!(resolved("https://{h}.example.com", &spec), "https://{h}.example.com");
        // a server that is not part of a description is left as it was observed
        assert_eq!(resolved("//other.example/x", &["observed"]), "//other.example/x");
        assert_eq!(resolved("http://bad host/x", &["observed"]), "http://bad host/x");
    }
}
