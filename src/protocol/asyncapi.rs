//! AsyncAPI adapter (ASYNCAPI-01, ASYNCAPI-02) — v10.0 P63.
//!
//! AsyncAPI is doc-recoverable (JSON via `serde_json`, YAML via `serde_norway` — never
//! `serde_yaml`/`serde_yml`, [RT:asyncapi-yaml]) but half its transports are out of a black-box
//! HTTP/WS crawler's reach. This adapter parses a 2.6 **and** 3.0 document (`import`), recovers
//! ws/wss and http channels plus `asyncapi.json/.yaml` from the surface (`discover`), fetches the
//! doc through the gated `Harness::observe` read door (`enrich_surface`), exercises a `ws`/`wss`
//! channel via the REUSED `Harness::ws_send` door (an `http` channel via `inject_json`), and reports
//! **honest per-binding coverage**: kafka/mqtt/amqp/nats are first-class `Unavailable` (no broker
//! transport in a black-box crawler — never a faked reach); HTTP-streaming/SSE is `Degraded`.
//!
//! **Send monopoly (§9.2):** parsing/recovery/correlation are PURE; the ONLY egress is
//! `Harness::observe` (fetch the doc), `Harness::ws_send` (ws channel), or `Harness::inject_json`
//! (http channel) — no client here. The `#[cfg(feature = "test-bypass")]` [`_bypass_direct_send`]
//! control makes the source-scan FIRE on a deliberate bypass. All parsing is bounded by the harness
//! body cap and panic-free.

use std::collections::{BTreeMap, BTreeSet};

use super::capability::{AdapterCapability, CapabilityStatus};
use super::{DiscoveryPolicy, EffectLink, ProtocolAdapter, ProtocolObservation, RecoveredOperation};
use crate::detect::harness::Harness;
use crate::report::AttackSurface;
use crate::surface::{AsyncApiChannel, WsEndpoint};

/// Broker protocols with no transport in a black-box HTTP/WS crawler ⇒ first-class `Unavailable`.
const BROKER_PROTOCOLS: &[&str] = &[
    "kafka",
    "kafka-secure",
    "mqtt",
    "mqtt5",
    "amqp",
    "amqp1",
    "nats",
    "jms",
    "sns",
    "sqs",
    "stomp",
    "redis",
    "googlepubsub",
    "pulsar",
    "ibmmq",
    "solace",
];

/// The AsyncAPI protocol adapter.
#[derive(Debug, Default)]
pub struct AsyncApiAdapter;

impl AsyncApiAdapter {
    /// The adapter identity used across the capability table + operation provenance.
    pub const CAPABILITY_ID: &'static str = "asyncapi";

    /// Construct the adapter.
    pub fn new() -> Self {
        Self
    }

    /// Parse an AsyncAPI 2.6 or 3.0 document (JSON or YAML) into recovered channels (ASYNCAPI-01).
    /// JSON is parsed with `serde_json`; YAML falls back to `serde_norway` ([RT:asyncapi-yaml] — never
    /// `serde_yaml`/`serde_yml`). Handles the 3.0 restructure (`operations` with `action`, channel
    /// `address`, server `host`/`protocol`) and the 2.x shape (`publish`/`subscribe` on the channel).
    /// Every channel `reachable:false` (recovery ≠ reachability, H3). Deterministic (sorted by name).
    /// Panic-free: a doc that fails BOTH parsers yields an empty vec.
    pub fn import(doc: &str) -> Vec<AsyncApiChannel> {
        let value: serde_json::Value = match serde_json::from_str(doc) {
            Ok(v) => v,
            Err(_) => match serde_norway::from_str(doc) {
                Ok(v) => v,
                Err(_) => return Vec::new(),
            },
        };
        let obj = match value.as_object() {
            Some(o) => o,
            None => return Vec::new(),
        };

        // server name → protocol (lowercased).
        let mut server_proto: BTreeMap<String, String> = BTreeMap::new();
        if let Some(servers) = obj.get("servers").and_then(|v| v.as_object()) {
            for (name, s) in servers {
                if let Some(proto) = s.get("protocol").and_then(|p| p.as_str()) {
                    server_proto.insert(name.clone(), proto.to_ascii_lowercase());
                }
            }
        }
        // The set of all server protocols (fallback when a channel binds no server).
        let all_protos: BTreeSet<String> = server_proto.values().cloned().collect();

        // 3.0: operations{ op: { action, channel: {$ref -> #/channels/<key>} } } → channel → actions.
        let mut channel_actions: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        if let Some(ops) = obj.get("operations").and_then(|v| v.as_object()) {
            for op in ops.values() {
                let action = op.get("action").and_then(|a| a.as_str()).unwrap_or("");
                if let Some(ch_ref) = op
                    .get("channel")
                    .and_then(|c| c.get("$ref"))
                    .and_then(|r| r.as_str())
                {
                    let key = ref_leaf(ch_ref);
                    if !action.is_empty() {
                        channel_actions.entry(key).or_default().insert(action.to_string());
                    }
                }
            }
        }

        let mut out: Vec<AsyncApiChannel> = Vec::new();
        if let Some(channels) = obj.get("channels").and_then(|v| v.as_object()) {
            for (key, ch) in channels {
                // 3.0 `address`, else the 2.x channel key is the address.
                let address = ch
                    .get("address")
                    .and_then(|a| a.as_str())
                    .unwrap_or(key)
                    .to_string();

                // Actions: 3.0 from operations map; 2.x from publish/subscribe keys on the channel.
                let mut actions: BTreeSet<String> = channel_actions.get(key).cloned().unwrap_or_default();
                if ch.get("publish").is_some() {
                    actions.insert("publish".to_string());
                }
                if ch.get("subscribe").is_some() {
                    actions.insert("subscribe".to_string());
                }

                // Bound servers: 3.0 `servers` = [{$ref}], 2.x `servers` = ["name"]. Empty ⇒ all.
                let bound: Vec<String> = ch
                    .get("servers")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|s| {
                                s.get("$ref")
                                    .and_then(|r| r.as_str())
                                    .map(ref_leaf)
                                    .or_else(|| s.as_str().map(|x| x.to_string()))
                            })
                            .collect()
                    })
                    .unwrap_or_default();

                let protocol = resolve_protocol(&bound, &server_proto, &all_protos, &address);
                let binding_coverage = coverage_for(&protocol).as_str().to_string();

                out.push(AsyncApiChannel {
                    name: key.clone(),
                    address,
                    protocol,
                    action: actions.into_iter().collect::<Vec<_>>().join(","),
                    binding_coverage,
                    reachable: false,
                });
            }
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    /// Description-free discovery from the surface (ASYNCAPI-01): `asyncapi.json`/`.yaml` doc URLs +
    /// `ws://`/`wss://` channel endpoints. Returns `(doc_urls, ws_endpoints)`. Deterministic.
    pub fn discover_from_surface(surface: &AttackSurface) -> (Vec<String>, Vec<String>) {
        let mut docs: Vec<String> = Vec::new();
        let mut ws: Vec<String> = Vec::new();
        let mut seen_doc: BTreeSet<String> = BTreeSet::new();
        let mut seen_ws: BTreeSet<String> = BTreeSet::new();
        for url in surface
            .pages
            .iter()
            .map(|p| p.url.as_str())
            .chain(surface.discovered_endpoints.iter().map(|d| d.url.as_str()))
        {
            let l = url.to_ascii_lowercase();
            if (l.contains("asyncapi.json") || l.contains("asyncapi.yaml") || l.contains("asyncapi.yml"))
                && seen_doc.insert(url.to_string())
            {
                docs.push(url.to_string());
            }
            if (l.starts_with("ws://") || l.starts_with("wss://")) && seen_ws.insert(url.to_string()) {
                ws.push(url.to_string());
            }
        }
        (docs, ws)
    }

    /// Exercise a recovered channel (ASYNCAPI-02): a `ws`/`wss` channel via the REUSED
    /// `Harness::ws_send` door; an `http`/`https` channel via `Harness::inject_json` (destructive-gated
    /// JSON POST). Broker/unreachable protocols return EMPTY (honest — never a faked send). A
    /// gate-denied/failed send ⇒ EMPTY (neutral, never a panic). NO byte leaves here.
    pub async fn exercise(
        channel: &AsyncApiChannel,
        message: &str,
        harness: &Harness,
    ) -> Vec<ProtocolObservation> {
        let proto = channel.protocol.as_str();
        if proto == "ws" || proto == "wss" {
            match harness.ws_send(harness.owner(), &channel.address, message).await {
                Ok(frames) => frames
                    .iter()
                    .map(|f| ProtocolObservation {
                        endpoint: channel.address.clone(),
                        status: 0,
                        body: f.clone(),
                    })
                    .collect(),
                Err(_) => Vec::new(),
            }
        } else if proto == "http" || proto == "https" {
            match harness
                .inject_json(harness.owner(), &channel.address, "POST", "{}", &[], message)
                .await
            {
                Ok(res) => vec![ProtocolObservation {
                    endpoint: channel.address.clone(),
                    status: res.status,
                    body: res.body,
                }],
                Err(_) => Vec::new(),
            }
        } else {
            // Broker or unknown transport: no black-box reach (Unavailable) — never a faked send.
            Vec::new()
        }
    }

    /// Producer-consumer edges (DEPS-01): a channel exercised in BOTH directions (a `send`/`publish`
    /// producer + a `receive`/`subscribe` consumer) is a producer→consumer edge by construction. Pure.
    pub fn correlate(channels: &[AsyncApiChannel]) -> Vec<EffectLink> {
        let mut links: Vec<EffectLink> = Vec::new();
        for ch in channels {
            let has_producer = ch.action.contains("send") || ch.action.contains("publish");
            let has_consumer = ch.action.contains("receive") || ch.action.contains("subscribe");
            if has_producer && has_consumer {
                links.push(EffectLink {
                    producer: format!("asyncapi send {}", ch.name),
                    consumer: format!("asyncapi receive {}", ch.name),
                    identifier: ch.name.clone(),
                });
            }
        }
        links
    }

    /// Pre-scan surface enrichment (ASYNCAPI-01/02 integration, [RT:wsdl-fetch] pattern): fetch the
    /// operator AsyncAPI doc (if any) + observed `asyncapi.*` docs through the gated `Harness::observe`
    /// read door, parse them, fold recovered `ws`/`wss` channels into `surface.ws_endpoints` (deduped
    /// against the shipped WS adapter) + http channels into `discovered_endpoints`, and record the
    /// channels on `surface.asyncapi_channels`. Recovery only.
    pub async fn enrich_surface(
        surface: &mut AttackSurface,
        doc_url: Option<&str>,
        harness: &Harness,
        allow_active_probe: bool,
    ) {
        let mut channels: Vec<AsyncApiChannel> = Vec::new();
        let (surface_docs, _ws) = Self::discover_from_surface(surface);

        let mut fetch: Vec<String> = Vec::new();
        if let Some(u) = doc_url {
            fetch.push(u.to_string());
        }
        if allow_active_probe {
            for d in surface_docs {
                if !fetch.contains(&d) {
                    fetch.push(d);
                }
            }
        }
        for url in &fetch {
            let parsed = match harness.observe(url).await {
                Ok(res) if looks_like_asyncapi(&res.body) => {
                    channels.extend(Self::import(&res.body));
                    true
                }
                _ => false,
            };
            // Operator-facing honesty (v10 close, Info-2): an EXPLICIT `--asyncapi-doc` that fails
            // to fetch/parse gets a warning — otherwise indistinguishable from "doc had no channels".
            if !parsed && doc_url == Some(url.as_str()) {
                tracing::warn!(
                    "--asyncapi-doc {url}: not recovered (off-scope, fetch failed, or not an AsyncAPI doc)"
                );
            }
        }

        // Fold ws/wss channels into ws_endpoints (deduped) so the shipped WS surface covers them; http
        // channels into discovered_endpoints for visibility. Only ABSOLUTE URLs fold (v10 close,
        // Info-1): a relative channel address (e.g. "user/signedup") stays honest on
        // `asyncapi_channels` but is never folded as a non-URL surface row.
        for ch in &channels {
            match ch.protocol.as_str() {
                "ws" | "wss"
                    if is_absolute_url(&ch.address, &["ws", "wss"])
                        && !surface.ws_endpoints.iter().any(|w| w.url == ch.address) =>
                {
                    surface.ws_endpoints.push(WsEndpoint {
                        url: ch.address.clone(),
                        discovery: "asyncapi".to_string(),
                        subprotocol: String::new(),
                        messages: Vec::new(),
                    });
                }
                "http" | "https"
                    if is_absolute_url(&ch.address, &["http", "https"])
                        && !surface
                            .discovered_endpoints
                            .iter()
                            .any(|d| d.url == ch.address && d.method == "POST") =>
                {
                    surface.discovered_endpoints.push(crate::surface::DiscoveredEndpoint {
                        url: ch.address.clone(),
                        method: "POST".to_string(),
                        source: "asyncapi".to_string(),
                    });
                }
                _ => {} // broker: Unavailable — never folded (no black-box reach).
            }
        }

        channels.sort_by(|a, b| a.name.cmp(&b.name));
        surface.asyncapi_channels = channels;
    }
}

impl ProtocolAdapter for AsyncApiAdapter {
    fn capability_id(&self) -> &str {
        Self::CAPABILITY_ID
    }

    fn report_capability(&self) -> Vec<AdapterCapability> {
        // §9.3 honest report — per-binding coverage is on each channel; these rows declare adapter
        // capability. Broker transports are reported per-channel `Unavailable`, never here as Supported.
        let id = Self::CAPABILITY_ID;
        vec![
            AdapterCapability::new(
                id,
                "import",
                CapabilityStatus::Supported,
                "AsyncAPI 2.6/3.0 doc import (channels/operations/servers) via serde_json + serde_norway (YAML)",
            ),
            AdapterCapability::new(
                id,
                "discover",
                CapabilityStatus::Supported,
                "asyncapi.json/.yaml + ws://|wss:// channel recovery from the observed surface",
            ),
            AdapterCapability::new(
                id,
                "execute",
                CapabilityStatus::Supported,
                "ws/wss channel via reused Harness::ws_send; http via inject_json; broker bindings Unavailable",
            ),
            AdapterCapability::new(
                id,
                "mutate",
                CapabilityStatus::PolicyBlocked,
                "message-payload fuzzing is a destructive future family (never sent)",
            ),
        ]
    }

    fn discover(
        &self,
        surface: &AttackSurface,
        _policy: &DiscoveryPolicy,
    ) -> Vec<RecoveredOperation> {
        let (_docs, ws) = Self::discover_from_surface(surface);
        ws.into_iter()
            .map(|url| RecoveredOperation {
                adapter: Self::CAPABILITY_ID.to_string(),
                id: format!("asyncapi ws {url}"),
                method: "ws".to_string(),
                endpoint: url,
                evidence: vec!["observed".to_string()],
                reachable: false,
                ..Default::default()
            })
            .collect()
    }

    fn import(&self, description: &str) -> Vec<RecoveredOperation> {
        Self::import(description)
            .iter()
            .map(|c| RecoveredOperation {
                adapter: Self::CAPABILITY_ID.to_string(),
                id: format!("asyncapi {} {}", c.action, c.name),
                method: c.protocol.clone(),
                endpoint: c.address.clone(),
                evidence: vec!["asyncapi-doc".to_string()],
                reachable: c.reachable,
                ..Default::default()
            })
            .collect()
    }

    fn correlate(&self, _observations: &[ProtocolObservation]) -> Vec<EffectLink> {
        Vec::new()
    }
}

/// The leaf of a `$ref` (`#/servers/mqtt` → `mqtt`, `#/channels/userSignedup` → `userSignedup`).
/// True when `addr` parses as an absolute URL with one of `schemes`. Relative AsyncAPI channel
/// addresses (the common case — the doc's server host is not joined here) stay on
/// `asyncapi_channels` but never fold into URL-typed surface rows (v10 close, Info-1).
fn is_absolute_url(addr: &str, schemes: &[&str]) -> bool {
    url::Url::parse(addr)
        .map(|u| schemes.contains(&u.scheme()))
        .unwrap_or(false)
}

fn ref_leaf(r: &str) -> String {
    r.rsplit('/').next().unwrap_or(r).to_string()
}

/// Resolve a channel's binding protocol from its bound servers (or all servers), lowercased. Empty
/// when indeterminate. Deterministic (first by sorted server name).
fn resolve_protocol(
    bound: &[String],
    server_proto: &BTreeMap<String, String>,
    all_protos: &BTreeSet<String>,
    address: &str,
) -> String {
    // A ws:// / wss:// address is self-describing regardless of server metadata.
    let addr_l = address.to_ascii_lowercase();
    if addr_l.starts_with("wss://") {
        return "wss".to_string();
    }
    if addr_l.starts_with("ws://") {
        return "ws".to_string();
    }
    if !bound.is_empty() {
        let mut protos: Vec<String> = bound
            .iter()
            .filter_map(|s| server_proto.get(s).cloned())
            .collect();
        protos.sort();
        if let Some(p) = protos.first() {
            return p.clone();
        }
    }
    // No explicit binding: unambiguous only when the doc has exactly one server protocol.
    if all_protos.len() == 1 {
        return all_protos.iter().next().cloned().unwrap_or_default();
    }
    String::new()
}

/// Honest per-binding coverage for a protocol (ASYNCAPI-02).
fn coverage_for(protocol: &str) -> CapabilityStatus {
    match protocol {
        "ws" | "wss" | "http" | "https" => CapabilityStatus::DiscoveryOnly,
        p if BROKER_PROTOCOLS.contains(&p) => CapabilityStatus::Unavailable,
        "sse" | "http-streaming" => CapabilityStatus::Degraded,
        _ => CapabilityStatus::Degraded, // unknown/indeterminate transport
    }
}

/// Does a fetched body look like an AsyncAPI document?
fn looks_like_asyncapi(body: &str) -> bool {
    body.contains("asyncapi") && body.contains("channels")
}

/// NEGATIVE CONTROL — proves the `src/protocol/**` send-monopoly source-scan FIRES on a DIRECT HTTP
/// egress placed inside this adapter (bypassing the gated Harness/WS door). Compiled ONLY under
/// `--features test-bypass`; never in production or ordinary test builds (§9.2 / SEC-12).
#[cfg(feature = "test-bypass")]
pub async fn _bypass_direct_send(url: &str) -> anyhow::Result<reqwest::Response> {
    Ok(reqwest::get(url).await?)
}
