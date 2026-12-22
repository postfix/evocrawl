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
#[cfg(feature = "discover")]
use super::ExecutableMessage;
#[cfg(feature = "discover")]
use crate::detect::harness::EnumBudget;
#[cfg(feature = "discover")]
use std::future::Future;
#[cfg(feature = "discover")]
use std::pin::Pin;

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
            let mut cut = false;
            let parsed = match harness.observe(url).await {
                // a cut body is empty: it is no document, and the warning says it was cut
                Ok(res) if res.end != crate::detect::harness::BodyEnd::Complete => {
                    cut = true;
                    false
                }
                Ok(res) if looks_like_asyncapi(&res.body) => {
                    channels.extend(Self::import(&res.body));
                    true
                }
                _ => false,
            };
            // Operator-facing honesty (v10 close, Info-2): an EXPLICIT `--asyncapi-doc` that fails
            // to fetch/parse gets a warning — otherwise indistinguishable from "doc had no channels".
            if !parsed && doc_url == Some(url.as_str()) {
                // the operator's URL is target text: not logged when secretscan is on
                #[cfg(feature = "secretscan")]
                let url = "[withheld]";
                if cut {
                    tracing::warn!(
                        "--asyncapi-doc {url}: not recovered (the document was cut: over the size limit, broken off or timed out)"
                    );
                } else {
                    tracing::warn!(
                        "--asyncapi-doc {url}: not recovered (off-scope, fetch failed, or not an AsyncAPI doc)"
                    );
                }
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
        let mut ops: Vec<RecoveredOperation> = ws
            .into_iter()
            .map(|url| RecoveredOperation {
                adapter: Self::CAPABILITY_ID.to_string(),
                id: format!("asyncapi ws {url}"),
                method: "ws".to_string(),
                endpoint: url,
                evidence: vec!["observed".to_string()],
                reachable: false,
                ..Default::default()
            })
            .collect();
        // v15.0 P88 (ASYNCAPI-04, http/https leg): recovered `http`/`https` channels are
        // echo-observable request/response endpoints ⇒ probeable candidates. Emit an op per absolute
        // http(s) channel address on the recovered surface (`enrich_surface` folds parsed doc
        // channels here). Broker-bound channels yield NO op (Unavailable — never faked, ASYNCAPI-03).
        for ch in &surface.asyncapi_channels {
            let proto = ch.protocol.as_str();
            if (proto == "http" || proto == "https")
                && is_absolute_url(&ch.address, &["http", "https"])
                && !ops.iter().any(|o| o.endpoint == ch.address && o.method == proto)
            {
                ops.push(RecoveredOperation {
                    adapter: Self::CAPABILITY_ID.to_string(),
                    id: format!("asyncapi {proto} {}", ch.address),
                    method: proto.to_string(),
                    endpoint: ch.address.clone(),
                    evidence: vec!["asyncapi-doc".to_string()],
                    reachable: false,
                    ..Default::default()
                });
            }
        }
        ops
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

    /// ASYNCAPI-03 (v15.0 P88): fold an observed ws/http channel message into op facts. A `ws`/`wss`
    /// or `http`/`https` endpoint with a non-empty observed body ⇒ ONE `Observed` op (provenance
    /// `Observed`, evidence-status `Unconfirmed` — a single observation never confirms; reachability
    /// needs the ≥2-of-3 probe). A broker-scheme endpoint (kafka/mqtt/amqp/nats) OR an empty body ⇒
    /// the empty vec (Unavailable — never a faked op, ASYNCAPI-03). Pure. TRAIT override — the op-loop
    /// calls THIS, not the inherent `exercise@190` (interrogator F3).
    #[cfg(feature = "discover")]
    fn normalize(&self, observation: &ProtocolObservation) -> Vec<RecoveredOperation> {
        asyncapi_normalize(observation)
    }

    /// ASYNCAPI-03 (v15.0 P88): the REAL producer-consumer `correlate` — REPLACES the empty stub.
    /// Lifts the static [`AsyncApiAdapter::correlate`]`(&[AsyncApiChannel])@228` (a bidirectional
    /// channel is a producer→consumer edge) to OBSERVATIONS: a scalar id value carried in an EARLIER
    /// observed message that reappears in a LATER one (deterministic by vector order) yields one
    /// `EffectLink { producer, consumer, identifier }`. Deduped, pure. TRAIT override (F3).
    #[cfg(feature = "discover")]
    fn correlate(&self, observations: &[ProtocolObservation]) -> Vec<EffectLink> {
        asyncapi_correlate(observations)
    }

    /// The non-discover build keeps the empty-stub `correlate` (no observation-based inference
    /// without the discovery substrate).
    #[cfg(not(feature = "discover"))]
    fn correlate(&self, _observations: &[ProtocolObservation]) -> Vec<EffectLink> {
        Vec::new()
    }

    /// ASYNCAPI-04 (v15.0 P88): build a concrete channel message from a recovered op + bindings.
    /// A `ws`/`wss` or `http`/`https` op ⇒ an `ExecutableMessage` whose body is the JSON of the
    /// bindings (incl. the `_disc` discriminator threaded by `probe_with_token`). A broker-scheme or
    /// empty-endpoint op ⇒ `None` (nothing to send — Unavailable). Pure. TRAIT override (F3).
    #[cfg(feature = "discover")]
    fn synthesize(
        &self,
        operation: &RecoveredOperation,
        bindings: &[(String, String)],
    ) -> Option<ExecutableMessage> {
        asyncapi_synthesize(operation, bindings)
    }

    /// ASYNCAPI-02 execute (TRAIT, library parity, UNMETERED): a `ws`/`wss` op sends through the
    /// sanctioned [`Harness::ws_send`] door; an `http`/`https` op through [`Harness::inject_json`].
    /// The runtime realize path uses the METERED [`Self::execute_for_discovery`]. A gate-denied /
    /// failed send ⇒ empty (honest — no fabricated observation).
    #[cfg(feature = "discover")]
    fn execute<'a>(
        &'a self,
        message: &'a ExecutableMessage,
        harness: &'a Harness,
    ) -> Pin<Box<dyn Future<Output = Vec<ProtocolObservation>> + Send + 'a>> {
        Box::pin(async move {
            let body = message.body.as_deref().unwrap_or("");
            match message.method.to_ascii_lowercase().as_str() {
                "ws" | "wss" => match harness
                    .ws_send(harness.owner(), &message.endpoint, body)
                    .await
                {
                    Ok(frames) => frames
                        .into_iter()
                        .map(|f| ProtocolObservation {
                            endpoint: message.endpoint.clone(),
                            status: 0,
                            body: f,
                        })
                        .collect(),
                    Err(_) => Vec::new(),
                },
                "http" | "https" => match harness
                    .inject_json(harness.owner(), &message.endpoint, "POST", "{}", &[], body)
                    .await
                {
                    Ok(res) => vec![ProtocolObservation {
                        endpoint: message.endpoint.clone(),
                        status: res.status,
                        body: res.body,
                    }],
                    Err(_) => Vec::new(),
                },
                _ => Vec::new(), // broker / unknown transport: Unavailable — never a faked send.
            }
        })
    }

    /// ASYNCAPI-04 (v15.0 P88, FORK 3): the METERED variant of [`Self::execute`] — the reserved
    /// `budget` partition, NEVER the shared detect budget (RT-13 / locked-constraint #7). Split by leg:
    /// - **`ws`/`wss` (fire-and-forget publish):** routes through NEW [`Harness::ws_send_metered`]. A
    ///   WS frame is write-ish ⇒ gate 2 denies without `allow_destructive`; and even under it, the
    ///   publish returns NO same-socket token echo ⇒ `reachability_verdict` = `Unconfirmed` ⇒ NEVER
    ///   `Confirmed` (BLOCKER F2 — the structural negative control). `classify_probe` WS ⇒ `Mutating`
    ///   ⇒ `discover_active` PolicyBlocks it before this is even reached.
    /// - **`http`/`https` (echo-observable request/response):** threads the `_disc` discriminator onto
    ///   the URL query so a reflecting channel echoes it, then sends via the destructive-gated
    ///   [`Harness::inject_proto_metered`] (content-type `application/json`) ⇒ ≥2-of-3 `Confirmed`
    ///   under `--allow-destructive`, `PolicyBlocked` (gate 2 denied) without it.
    /// - **broker/unknown:** empty (Unavailable — never faked). NO new send-class / NO new Harness door.
    #[cfg(feature = "discover")]
    fn execute_for_discovery<'a>(
        &'a self,
        message: &'a ExecutableMessage,
        harness: &'a Harness,
        budget: &'a EnumBudget,
    ) -> Pin<Box<dyn Future<Output = Vec<ProtocolObservation>> + Send + 'a>> {
        Box::pin(async move {
            let body = message.body.as_deref().unwrap_or("");
            match message.method.to_ascii_lowercase().as_str() {
                "ws" | "wss" => match harness
                    .ws_send_metered(harness.owner(), &message.endpoint, body, budget)
                    .await
                {
                    Ok(frames) => frames
                        .into_iter()
                        .map(|f| ProtocolObservation {
                            endpoint: message.endpoint.clone(),
                            status: 0,
                            body: f,
                        })
                        .collect(),
                    Err(_) => Vec::new(),
                },
                "http" | "https" => {
                    // Thread the `_disc` discriminator onto the URL query so a reflecting channel
                    // echoes it back in the response body (mirrors openapi's read-echo threading).
                    let mut url = message.endpoint.clone();
                    if let Some(disc) = extract_disc(body) {
                        let sep = if url.contains('?') { '&' } else { '?' };
                        url.push(sep);
                        url.push_str("_disc=");
                        url.push_str(&disc);
                    }
                    match harness
                        .inject_proto_metered(
                            harness.owner(),
                            &url,
                            "application/json",
                            &[],
                            body,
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
                }
                _ => Vec::new(), // broker / unknown transport: Unavailable — never a faked send.
            }
        })
    }
}

/// ASYNCAPI-03 `normalize` body (pure; `#[cfg(feature="discover")]`). An observed message on a
/// black-box-reachable transport (`ws`/`wss`/`http`/`https`) with a non-empty body ⇒ ONE `Observed`
/// op (`DiscoveryProvenance::Observed` + `DiscoveryEvidence::Unconfirmed` — a single observation
/// never confirms; reachability needs the ≥2-of-3 probe). A broker-scheme endpoint OR an empty body
/// ⇒ the empty vec (Unavailable — never a faked op).
#[cfg(feature = "discover")]
fn asyncapi_normalize(observation: &ProtocolObservation) -> Vec<RecoveredOperation> {
    use super::{DiscoveryEvidence, DiscoveryProvenance};
    if observation.body.trim().is_empty() {
        return Vec::new(); // no message observed ⇒ nothing to fold (never a faked op)
    }
    let scheme = observation
        .endpoint
        .split_once("://")
        .map(|(s, _)| s.to_ascii_lowercase())
        .unwrap_or_default();
    // Only the black-box-reachable transports fold into an op; a broker-bound channel
    // (kafka/mqtt/amqp/nats) has no transport here ⇒ NO op (Unavailable, not faked — ASYNCAPI-03).
    if !matches!(scheme.as_str(), "ws" | "wss" | "http" | "https") {
        return Vec::new();
    }
    vec![RecoveredOperation {
        adapter: AsyncApiAdapter::CAPABILITY_ID.to_string(),
        id: format!("asyncapi {scheme} {}", observation.endpoint),
        method: scheme,
        endpoint: observation.endpoint.clone(),
        evidence: vec!["observed".to_string()],
        reachable: false,
        provenance: DiscoveryProvenance::Observed,
        inferred_schema: None,
        evidence_status: DiscoveryEvidence::Unconfirmed,
    }]
}

/// ASYNCAPI-03 `correlate` body (pure; `#[cfg(feature="discover")]`) — the real producer-consumer
/// inference that REPLACES the empty stub. Lifts the static bidirectional-channel edge to observed
/// messages: a scalar id value carried at a top-level field of an EARLIER observed message that
/// reappears in a LATER one (downstream = later in the observation vector — deterministic) yields one
/// `EffectLink { producer, consumer, identifier }`. Deduped (first-seen wins; order-preserving).
#[cfg(feature = "discover")]
fn asyncapi_correlate(observations: &[ProtocolObservation]) -> Vec<EffectLink> {
    let leaves: Vec<Vec<(String, String)>> =
        observations.iter().map(|o| json_scalar_leaves(&o.body)).collect();
    let mut links: Vec<EffectLink> = Vec::new();
    for (pi, prod) in observations.iter().enumerate() {
        for (field, value) in &leaves[pi] {
            if value.is_empty() {
                continue;
            }
            for (ci, cons) in observations.iter().enumerate().skip(pi + 1) {
                if leaves[ci].iter().any(|(_, v)| v == value) {
                    let edge = EffectLink {
                        producer: format!("asyncapi {}", prod.endpoint),
                        consumer: format!("asyncapi {}", cons.endpoint),
                        identifier: field.clone(),
                    };
                    if !links.iter().any(|l| {
                        l.producer == edge.producer
                            && l.consumer == edge.consumer
                            && l.identifier == edge.identifier
                    }) {
                        links.push(edge);
                    }
                }
            }
        }
    }
    links
}

/// Top-level `(field, scalar-value-as-string)` pairs of a JSON-object message body. Non-object
/// bodies / non-scalar values are skipped. Pure.
#[cfg(feature = "discover")]
fn json_scalar_leaves(body: &str) -> Vec<(String, String)> {
    let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(body) else {
        return Vec::new();
    };
    let mut out: Vec<(String, String)> = Vec::new();
    for (k, v) in map.iter() {
        match v {
            serde_json::Value::String(s) if !s.is_empty() => out.push((k.clone(), s.clone())),
            serde_json::Value::Number(n) => out.push((k.clone(), n.to_string())),
            _ => {}
        }
    }
    out
}

/// ASYNCAPI-04 `synthesize` body (pure; `#[cfg(feature="discover")]`). Builds an `ExecutableMessage`
/// (JSON body from the bindings, incl. the `_disc` discriminator) for a black-box-reachable
/// (`ws`/`wss`/`http`/`https`) op. A broker-scheme or empty-endpoint op ⇒ `None` (Unavailable).
#[cfg(feature = "discover")]
fn asyncapi_synthesize(
    operation: &RecoveredOperation,
    bindings: &[(String, String)],
) -> Option<ExecutableMessage> {
    // A `discover`-recovered op carries a populated endpoint/method; the schema-blind realize stub
    // (`realize_invoke_metered`) carries the op only as its op-id (`"asyncapi <scheme> <endpoint>"`,
    // endpoint empty), so parse it back — mirrors soap_op_parts.
    let (endpoint, scheme) = asyncapi_op_parts(operation)?;
    let mut map = serde_json::Map::new();
    for (k, v) in bindings {
        map.insert(k.clone(), serde_json::Value::String(v.clone()));
    }
    let body = serde_json::to_string(&serde_json::Value::Object(map)).ok()?;
    Some(ExecutableMessage {
        adapter: operation.adapter.clone(),
        endpoint,
        method: scheme,
        body: Some(body),
    })
}

/// Recover `(endpoint, scheme)` from a [`RecoveredOperation`] for AsyncAPI synthesis. A populated
/// `endpoint` is used directly (scheme from its URL); else the schema-blind realize-stub op-id
/// (`"asyncapi <scheme> <endpoint>"`, endpoint the LAST whitespace token — a URL has no space) is
/// parsed. `None` on a broker-scheme / no black-box transport (Unavailable — never synthesized).
#[cfg(feature = "discover")]
fn asyncapi_op_parts(op: &RecoveredOperation) -> Option<(String, String)> {
    let endpoint = if !op.endpoint.is_empty() {
        op.endpoint.clone()
    } else {
        // op-id shape: "asyncapi <scheme> <endpoint>" — endpoint is the last whitespace token.
        op.id.rsplit(' ').next().filter(|s| s.contains("://"))?.to_string()
    };
    let scheme = endpoint
        .split_once("://")
        .map(|(s, _)| s.to_ascii_lowercase())
        .unwrap_or_default();
    if !matches!(scheme.as_str(), "ws" | "wss" | "http" | "https") {
        return None; // broker / no transport ⇒ nothing to synthesize (Unavailable)
    }
    Some((endpoint, scheme))
}

/// Extract the `_disc` discriminator value from a synthesized JSON body (the token
/// `probe_with_token` mints), threaded onto the http-leg URL query so a reflecting channel echoes
/// it. `None` on any parse failure / absent field. Mirrors the openapi helper.
#[cfg(feature = "discover")]
fn extract_disc(body: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(body).ok()?;
    v.get("_disc")?.as_str().map(|s| s.to_string())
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
