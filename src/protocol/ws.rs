//! WebSocket adapter (WS-01, WS-02, SEND-03) — the real P37 discover + normalize + gated one-shot
//! execute engine.
//!
//! Discovery happens during the crawl: the always-on jstier2 static pass recovers `new WebSocket(…)`
//! callsites + bare `ws://`/`wss://` literals, and (under `jstier4_qjs`) the qjs recorder captures
//! dynamic `new WebSocket(…)` — both into [`crate::report::AttackSurface::ws_endpoints`]. This
//! adapter recovers those endpoints ([`WsAdapter::discover_from_surface`]), normalizes observed
//! frames ([`WsAdapter::normalize`]), and exercises an endpoint through the SOLE gated WS egress
//! [`crate::detect::harness::Harness::ws_send`] ([`WsAdapter::exercise`]).
//!
//! **Send monopoly (§9.2):** recovery + normalization are PURE (no I/O); the ONLY place a byte leaves
//! the process is a call to `Harness::ws_send`. This file never opens a socket, never imports a WS
//! client, never reaches reqwest. Enforced by the `src/protocol/**` source-scan in
//! `tests/sec_regression.rs` (WS-client tokens `.upgrade(` / `into_websocket` / `tungstenite` / …);
//! the `#[cfg(feature = "test-bypass")]` `_bypass_direct_send` control (bottom) does a DIRECT WS
//! connect so that scan FIRES on a bypass.

use std::collections::BTreeSet;

use super::capability::{AdapterCapability, CapabilityStatus};
#[cfg(feature = "discover")]
use super::{EffectLink, ExecutableMessage, ProtocolObservation};
#[cfg(feature = "discover")]
use std::pin::Pin;
use super::{DiscoveryPolicy, ProtocolAdapter, RecoveredOperation};
use crate::detect::harness::Harness;
use crate::report::AttackSurface;
use crate::surface::{WsEndpoint, WsMessage};

/// The WebSocket protocol adapter.
///
/// Under `discover`, holds a per-endpoint schema accumulator (DISCOVER-01).
#[derive(Debug, Default)]
pub struct WsAdapter {
    #[cfg(feature = "discover")]
    schemas: parking_lot::Mutex<std::collections::HashMap<String, crate::evo::SchemaAccumulator>>,
}

impl WsAdapter {
    /// The adapter identity used across the capability table + operation provenance.
    pub const CAPABILITY_ID: &'static str = "websocket";

    /// Construct the adapter.
    pub fn new() -> Self {
        Self {
            #[cfg(feature = "discover")]
            schemas: parking_lot::Mutex::new(std::collections::HashMap::new()),
        }
    }

    /// Recover WebSocket endpoints from the observed surface (WS-01). The primary source is the
    /// typed `surface.ws_endpoints` channel (jstier2 `new WebSocket(…)`/`ws://` literals + the qjs
    /// recorder, populated during the crawl); as a defensive fallback any `ws://`/`wss://` URL that
    /// reached `discovered_endpoints` or `pages` is also recovered (`observed` provenance).
    /// Deduplicated by URL (first-seen wins), deterministic (ws_endpoints, then discovered_endpoints,
    /// then pages).
    pub fn discover_from_surface(surface: &AttackSurface) -> Vec<WsEndpoint> {
        let mut out: Vec<WsEndpoint> = Vec::new();
        let mut seen: BTreeSet<String> = BTreeSet::new();
        for we in &surface.ws_endpoints {
            if seen.insert(we.url.clone()) {
                out.push(we.clone());
            }
        }
        for de in &surface.discovered_endpoints {
            consider(&de.url, "observed", &mut out, &mut seen);
        }
        for pg in &surface.pages {
            consider(&pg.url, "observed", &mut out, &mut seen);
        }
        out
    }

    /// Normalize one observed frame into a [`WsMessage`] (WS-01): classify the envelope shape
    /// (`json`/`stomp`/`socketio`/`raw`) and extract a correlation id where the envelope carries one.
    /// `direction` is `"send"` (client→server) or `"recv"` (server→client). Pure.
    pub fn normalize(direction: &str, frame: &str) -> WsMessage {
        let (envelope, correlation_id) = classify_envelope(frame);
        WsMessage {
            direction: direction.to_string(),
            frame_type: "text".to_string(),
            envelope,
            correlation_id,
        }
    }

    /// Exercise a WS endpoint (SEND-03): send `message` through the SOLE gated egress
    /// [`Harness::ws_send`] (owner identity, origin-scoped) and normalize the received frames as
    /// `recv` messages. A gate-denied / failed send yields an EMPTY vec — neutral, no fabricated
    /// observation, never a panic. The whole gate chain (scope → destructive → budget → rate) + the
    /// concrete send live in the harness; NO byte leaves here.
    pub async fn exercise(
        endpoint: &WsEndpoint,
        message: &str,
        harness: &Harness,
    ) -> Vec<WsMessage> {
        match harness
            .ws_send(harness.owner(), &endpoint.url, message)
            .await
        {
            Ok(frames) => frames.iter().map(|f| Self::normalize("recv", f)).collect(),
            Err(_) => Vec::new(),
        }
    }
}

impl ProtocolAdapter for WsAdapter {
    fn capability_id(&self) -> &str {
        Self::CAPABILITY_ID
    }

    fn report_capability(&self) -> Vec<AdapterCapability> {
        // §9.3 honest report — all rows present, never omitted. P37 makes discover/normalize real
        // (SUPPORTED); execute is the gated one-shot send (SUPPORTED — implemented + reachable, but a
        // WS frame is write-ish egress so it is destructive-gated per call); message-mutation
        // campaigns / subscription fuzzing are anti-features (POLICY_BLOCKED, → v7).
        let id = Self::CAPABILITY_ID;
        vec![
            AdapterCapability::new(
                id,
                "discover",
                CapabilityStatus::Supported,
                "ws://|wss:// endpoint recovery from the observed surface (jstier2 new WebSocket()/literals + qjs recorder)",
            ),
            AdapterCapability::new(
                id,
                "normalize",
                CapabilityStatus::Supported,
                "observed-frame normalization (direction/frame-type/envelope=json|stomp|socketio|raw/correlation-id)",
            ),
            AdapterCapability::new(
                id,
                "execute",
                CapabilityStatus::Supported,
                "gated one-shot WS send via Harness::ws_send (destructive-gated: requires allow_destructive; scope/budget/rate as every send)",
            ),
            AdapterCapability::new(
                id,
                "mutate",
                CapabilityStatus::PolicyBlocked,
                "message-mutation campaigns / subscription fuzzing are anti-features (never sent; → v7)",
            ),
        ]
    }

    fn discover(
        &self,
        surface: &AttackSurface,
        _policy: &DiscoveryPolicy,
    ) -> Vec<RecoveredOperation> {
        Self::discover_from_surface(surface)
            .iter()
            .map(to_recovered)
            .collect()
    }

    /// DISCOVER-01 (P75): infer the WS op + its message schema from an observed frame. Pure.
    #[cfg(feature = "discover")]
    fn normalize(&self, observation: &ProtocolObservation) -> Vec<RecoveredOperation> {
        ws_normalize(&self.schemas, observation)
    }

    /// DISCOVER-02 (P75): producer-consumer `EffectLink` inference (pure).
    #[cfg(feature = "discover")]
    fn correlate(&self, observations: &[ProtocolObservation]) -> Vec<EffectLink> {
        crate::evo::correlate_observations(observations)
    }

    /// DISCOVER-04 schema-aware (RT-04, P75): build a WS-frame `ExecutableMessage`. Pure.
    #[cfg(feature = "discover")]
    fn synthesize(
        &self,
        operation: &RecoveredOperation,
        bindings: &[(String, String)],
    ) -> Option<ExecutableMessage> {
        ws_synthesize(operation, bindings)
    }

    /// DISCOVER-03 (P76): execute a synthesized WS frame through the sanctioned
    /// [`Harness::ws_send`] door (the SOLE gated WS egress — the same door `exercise` uses) +
    /// observe the received frames. A WS send is write-ish egress, so `discover_active`
    /// classifies WS ops as `Mutating` ⇒ `PolicyBlocked` by default; this override exists for
    /// completeness (an operator-declared-idempotent WS echo endpoint could opt in). A gate-
    /// denied / failed send ⇒ empty (honest — no fabricated observation, never a false confirm).
    #[cfg(feature = "discover")]
    fn execute<'a>(
        &'a self,
        message: &'a ExecutableMessage,
        harness: &'a Harness,
    ) -> Pin<Box<dyn Future<Output = Vec<ProtocolObservation>> + Send + 'a>> {
        Box::pin(async move {
            let body = message.body.as_deref().unwrap_or("");
            match harness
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
            }
        })
    }
}

/// WS `normalize` body (pure; `#[cfg(feature="discover")]`). Infers a schema from the observed
/// frame body (a JSON object). op-id `"ws <endpoint>"`. Provenance `Observed`.
#[cfg(feature = "discover")]
fn ws_normalize(
    schemas: &parking_lot::Mutex<std::collections::HashMap<String, crate::evo::SchemaAccumulator>>,
    observation: &ProtocolObservation,
) -> Vec<RecoveredOperation> {
    use crate::evo::{freeze_schema, merge_observation};
    use super::{DiscoveryProvenance, RecoveredOperation as RO};
    let body_val = serde_json::from_str::<serde_json::Value>(&observation.body)
        .unwrap_or(serde_json::Value::Null);
    let op_id = format!("ws {}", observation.endpoint);
    let schema = {
        let mut store = schemas.lock();
        let acc = store.entry(op_id.clone()).or_default();
        merge_observation(acc, &body_val);
        freeze_schema(acc)
    };
    let op = RO {
        adapter: WsAdapter::CAPABILITY_ID.to_string(),
        id: op_id,
        method: "WS".to_string(),
        endpoint: observation.endpoint.clone(),
        evidence: vec!["observed".to_string()],
        reachable: false,
        provenance: DiscoveryProvenance::Observed,
        inferred_schema: Some(schema.to_json()),
        evidence_status: super::DiscoveryEvidence::Inferred,
    };
    vec![op]
}

/// WS `synthesize` body (pure; `#[cfg(feature="discover")]`). Builds a JSON frame body from the
/// bindings (+ schema-derived required defaults).
#[cfg(feature = "discover")]
fn ws_synthesize(
    operation: &RecoveredOperation,
    bindings: &[(String, String)],
) -> Option<ExecutableMessage> {
    use crate::evo::{parse_schema, schema_derived_bindings};
    let schema = operation.inferred_schema.as_deref().and_then(parse_schema);
    let final_bindings = match &schema {
        Some(s) => schema_derived_bindings(s, bindings),
        None => bindings.to_vec(),
    };
    let mut map = serde_json::Map::new();
    for (k, v) in &final_bindings {
        map.insert(k.clone(), serde_json::Value::String(v.clone()));
    }
    let body = serde_json::to_string(&serde_json::Value::Object(map)).ok()?;
    Some(ExecutableMessage {
        adapter: operation.adapter.clone(),
        endpoint: operation.endpoint.clone(),
        method: operation.method.clone(),
        body: Some(body),
    })
}

/// Consider `raw` for the WS-endpoint inventory: a `ws://`/`wss://` URL, first occurrence only.
fn consider(raw: &str, discovery: &str, out: &mut Vec<WsEndpoint>, seen: &mut BTreeSet<String>) {
    let u = raw.trim();
    if (u.starts_with("ws://") || u.starts_with("wss://")) && seen.insert(u.to_string()) {
        out.push(WsEndpoint {
            url: u.to_string(),
            discovery: discovery.to_string(),
            subprotocol: String::new(),
            messages: Vec::new(),
        });
    }
}

/// Map a recovered [`WsEndpoint`] into the uniform [`RecoveredOperation`] fact. `reachable` is
/// `false`: discovery is not reachability (an endpoint is confirmed reachable only by a live
/// [`WsAdapter::exercise`], never from a static/observed signal).
fn to_recovered(we: &WsEndpoint) -> RecoveredOperation {
    RecoveredOperation {
        adapter: WsAdapter::CAPABILITY_ID.to_string(),
        id: format!("ws {}", we.url),
        method: "WS".to_string(),
        endpoint: we.url.clone(),
        evidence: vec![we.discovery.clone()],
        reachable: false,
        ..Default::default()
    }
}

/// Classify a WS text frame's envelope + correlation id (best-effort, pure). Recognizes:
/// - socket.io / engine.io text frames (`<digits>[…]` / `<digits>{…}`) → `socketio`,
/// - JSON object/array → `json` (a top-level / array-member `id`/`correlationId` → correlation id),
/// - STOMP command frames (`SEND`/`MESSAGE`/… on the first line) → `stomp`,
/// - anything else → `raw` (no correlation id).
fn classify_envelope(frame: &str) -> (String, String) {
    let t = frame.trim_start();
    if let Some(rest) = strip_socketio_prefix(t) {
        return ("socketio".to_string(), json_correlation(rest));
    }
    if t.starts_with('{') || t.starts_with('[') {
        return ("json".to_string(), json_correlation(t));
    }
    if is_stomp(t) {
        return ("stomp".to_string(), String::new());
    }
    ("raw".to_string(), String::new())
}

/// A socket.io / engine.io text frame is one or more leading ASCII digits (the packet-type prefix)
/// followed by a JSON array/object payload. Returns the JSON payload slice, or `None`.
fn strip_socketio_prefix(s: &str) -> Option<&str> {
    let end = s.find(|c: char| !c.is_ascii_digit())?;
    if end == 0 {
        return None; // no leading digit ⇒ not a socket.io framed message
    }
    let rest = &s[end..];
    if rest.starts_with('[') || rest.starts_with('{') {
        Some(rest)
    } else {
        None
    }
}

/// Extract a correlation id (`id`/`correlationId`/`correlation_id`) from a JSON envelope: a top-level
/// object field, or the first such field on any array member (socket.io payloads are arrays). Returns
/// the scalar as a string, or empty when absent / unparseable.
fn json_correlation(s: &str) -> String {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(s) else {
        return String::new();
    };
    correlation_in(&v)
}

fn correlation_in(v: &serde_json::Value) -> String {
    use serde_json::Value;
    match v {
        Value::Object(map) => {
            for k in ["id", "correlationId", "correlation_id"] {
                if let Some(val) = map.get(k) {
                    return scalar_to_string(val);
                }
            }
            String::new()
        }
        Value::Array(items) => {
            for it in items {
                let c = correlation_in(it);
                if !c.is_empty() {
                    return c;
                }
            }
            String::new()
        }
        _ => String::new(),
    }
}

fn scalar_to_string(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Number(n) => n.to_string(),
        _ => String::new(),
    }
}

/// Does the first line name a STOMP command? (frame-header recognition, no body parse.)
fn is_stomp(s: &str) -> bool {
    const CMDS: [&str; 11] = [
        "CONNECT",
        "CONNECTED",
        "SEND",
        "SUBSCRIBE",
        "UNSUBSCRIBE",
        "MESSAGE",
        "RECEIPT",
        "ERROR",
        "DISCONNECT",
        "ACK",
        "NACK",
    ];
    let first = s.lines().next().unwrap_or("").trim();
    CMDS.contains(&first)
}

/// NEGATIVE CONTROL — proves the `src/protocol/**` send-monopoly source-scan FIRES on a DIRECT WS
/// egress placed inside an adapter module (bypassing `Harness::ws_send`). Compiled ONLY under
/// `--features test-bypass`; never in production or ordinary test builds (§9.2 / SEND-04, RT:M-A).
/// It opens a WebSocket directly via the reqwest client's `.upgrade()` → `.into_websocket()`, so the
/// WS-client scan tokens are present on live code lines and the scan MUST flag them.
#[cfg(feature = "test-bypass")]
pub async fn _bypass_direct_send(client: &reqwest::Client, url: &str) -> anyhow::Result<()> {
    use reqwest_websocket::Upgrade;
    let response = client.get(url).upgrade().send().await?;
    let _ws = response.into_websocket().await?;
    Ok(())
}
