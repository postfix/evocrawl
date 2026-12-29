//! Phase 63 (ASYNCAPI-01, ASYNCAPI-02) — AsyncAPI 2.6/3.0 recovery, honest broker coverage, ws-door reuse.
//!
//! Gated on `proto-asyncapi` (which pulls `proto-ws`). Deterministic + net-free (in-process
//! tokio-tungstenite echo server for the ws round-trip).
//!   cargo test --features proto-asyncapi --test asyncapi_integration
#![cfg(feature = "proto-asyncapi")]

mod common;

use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use futures::{SinkExt, StreamExt};
use tokio::net::TcpListener;
use tokio_tungstenite::accept_async;
use tokio_tungstenite::tungstenite::Message;
use url::Url;

use evocrawl::capability::CapabilityStatus;
use evocrawl::crawl::StopReason;
use evocrawl::detect::harness::{Harness, Identity, ScanConfig};
use evocrawl::protocol::asyncapi::AsyncApiAdapter;
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::report::{AttackSurface, PageEntry};
use evocrawl::scope::Scope;
use evocrawl::surface::AsyncApiChannel;

/// Spawn a `ws://127.0.0.1:<port>` echo server that echoes text frames verbatim.
async fn spawn_ws_echo() -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let Ok(mut ws) = accept_async(stream).await else {
                    return;
                };
                while let Some(Ok(msg)) = ws.next().await {
                    match msg {
                        Message::Text(t) => {
                            let _ = ws.send(Message::Text(t)).await;
                        }
                        Message::Close(_) => break,
                        _ => {}
                    }
                }
            });
        }
    });
    addr
}

fn harness_for(allow_destructive: bool) -> Harness {
    let seed = Url::parse("http://127.0.0.1/").unwrap();
    let scope = Scope::new(&seed, &["127.0.0.1".to_string()], &[], &[]);
    let config = Arc::new(ScanConfig {
        scope,
        allow_destructive,
        destructive_blocklist: vec![],
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(1000)),
        budget_max: 1000,
    });
    Harness {
        config,
        identity: Arc::new(Identity::anonymous().unwrap()),
    }
}

fn empty_surface(seed: &str) -> AttackSurface {
    AttackSurface {
        seed: seed.to_string(),
        target_revision: Default::default(),
        rest_operations: Vec::new(),
        graphql_operations: Vec::new(),
        ws_endpoints: Vec::new(),
        soap_operations: Vec::new(),
        grpcweb_endpoints: Vec::new(),
        asyncapi_channels: Vec::new(),
        stopped_reason: StopReason::Completed,
        pages: vec![],
        forms: vec![],
        endpoints: vec![],
        discovered_endpoints: vec![],
        evo: Default::default(),
        evo_fidelity: None,
        #[cfg(feature = "proto")]
        declared_invariants: Vec::new(),
        #[cfg(feature = "multistep")]
        declared_flows: Vec::new(),
        #[cfg(feature = "secretscan")]
        secret_findings: Vec::new(),
        #[cfg(feature = "secretscan")]
        secret_coverage: Default::default(),
        #[cfg(feature = "secretscan")]
        secret_scanned_bodies: 0,
        #[cfg(feature = "secretscan")]
        secret_literal_scripts: 0,
        #[cfg(feature = "secretscan")]
        secret_literal_incomplete: false,
    }
}

// ── ASYNCAPI-01: 3.0 / 2.6 / YAML import + honest per-binding coverage ─────────

/// ASYNCAPI-01: a 3.0 doc recovers channels with actions from `operations`; a ws channel is
/// DiscoveryOnly, a kafka channel is first-class Unavailable (never a faked broker reach).
#[test]
fn import_3_0_ws_and_kafka_coverage() {
    let doc = r##"{
      "asyncapi": "3.0.0",
      "servers": {
        "live":   { "host": "127.0.0.1:9", "protocol": "ws" },
        "events": { "host": "broker:9092", "protocol": "kafka" }
      },
      "channels": {
        "chat":   { "address": "ws://127.0.0.1:9/chat", "servers": [{"$ref":"#/servers/live"}] },
        "orders": { "address": "orders.topic",          "servers": [{"$ref":"#/servers/events"}] }
      },
      "operations": {
        "sendChat": { "action": "send",    "channel": {"$ref":"#/channels/chat"} },
        "recvChat": { "action": "receive", "channel": {"$ref":"#/channels/chat"} }
      }
    }"##;
    let chans = AsyncApiAdapter::import(doc);
    assert_eq!(chans.len(), 2);
    let chat = chans.iter().find(|c| c.name == "chat").unwrap();
    assert_eq!(chat.protocol, "ws");
    assert_eq!(chat.binding_coverage, "discovery_only");
    assert!(chat.action.contains("send") && chat.action.contains("receive"));
    let orders = chans.iter().find(|c| c.name == "orders").unwrap();
    assert_eq!(orders.protocol, "kafka");
    assert_eq!(
        orders.binding_coverage, "unavailable",
        "kafka is a first-class Unavailable broker binding (never faked)"
    );
}

/// ASYNCAPI-01: a 2.x doc recovers `publish`/`subscribe` actions and resolves the bound ws server.
#[test]
fn import_2_6_publish_subscribe() {
    let doc = r#"{
      "asyncapi": "2.6.0",
      "servers": { "ws": { "url": "ws://h/", "protocol": "ws" } },
      "channels": { "telemetry": { "publish": {}, "subscribe": {}, "servers": ["ws"] } }
    }"#;
    let chans = AsyncApiAdapter::import(doc);
    assert_eq!(chans.len(), 1);
    assert_eq!(chans[0].name, "telemetry");
    assert_eq!(chans[0].protocol, "ws");
    assert!(chans[0].action.contains("publish") && chans[0].action.contains("subscribe"));
}

/// ASYNCAPI-01 ([RT:asyncapi-yaml]): a YAML doc parses via `serde_norway` (never serde_yaml/yml).
#[test]
fn import_yaml_via_serde_norway() {
    let doc = "asyncapi: \"3.0.0\"\nservers:\n  live:\n    host: h\n    protocol: ws\nchannels:\n  chat:\n    address: \"ws://h/chat\"\n";
    let chans = AsyncApiAdapter::import(doc);
    assert_eq!(chans.len(), 1);
    assert_eq!(chans[0].name, "chat");
    assert_eq!(chans[0].protocol, "ws");
}

// ── ASYNCAPI-02: correlate + discover + exercise (ws round-trip + broker negative control) ────────

/// ASYNCAPI-02 (DEPS-01): a channel exercised in both directions is a producer→consumer edge.
#[test]
fn correlate_emits_pubsub_edge() {
    let chans = vec![
        AsyncApiChannel {
            name: "chat".into(),
            address: "ws://h/chat".into(),
            protocol: "ws".into(),
            action: "send,receive".into(),
            binding_coverage: "discovery_only".into(),
            reachable: false,
        },
        AsyncApiChannel {
            name: "oneway".into(),
            address: "ws://h/o".into(),
            protocol: "ws".into(),
            action: "send".into(),
            binding_coverage: "discovery_only".into(),
            reachable: false,
        },
    ];
    let links = AsyncApiAdapter::correlate(&chans);
    assert_eq!(links.len(), 1, "only the bidirectional channel is an edge");
    assert_eq!(links[0].identifier, "chat");
}

/// ASYNCAPI-01: discover ws:// endpoints + asyncapi.json docs from the surface.
#[test]
fn discover_from_surface_finds_ws_and_docs() {
    let mut surface = empty_surface("http://t.example");
    for u in [
        "ws://t.example/live",
        "http://t.example/asyncapi.json",
        "http://t.example/normal",
    ] {
        surface.pages.push(PageEntry {
            url: u.to_string(),
            status: 200,
            auth_state: "unauthenticated".to_string(),
        });
    }
    let (docs, ws) = AsyncApiAdapter::discover_from_surface(&surface);
    assert_eq!(ws, vec!["ws://t.example/live".to_string()]);
    assert_eq!(docs, vec!["http://t.example/asyncapi.json".to_string()]);
}

/// ASYNCAPI-02: a ws channel is exercised through the REUSED `Harness::ws_send` door (echoed back).
#[tokio::test]
async fn exercise_ws_channel_via_ws_send() {
    let addr = spawn_ws_echo().await;
    let channel = AsyncApiChannel {
        name: "chat".into(),
        address: format!("ws://{addr}/chat"),
        protocol: "ws".into(),
        action: "send".into(),
        binding_coverage: "discovery_only".into(),
        reachable: false,
    };
    let harness = harness_for(true);
    let obs = AsyncApiAdapter::exercise(&channel, "hello-async", &harness).await;
    assert!(
        obs.iter().any(|o| o.body == "hello-async"),
        "the reused ws_send door round-trips the message (got {obs:?})"
    );
}

/// v10-close Info-1: a RELATIVE channel address is recovered honestly on `asyncapi_channels` but
/// NEVER folded into `ws_endpoints` as a non-URL row (unreachable-row surface pollution).
#[tokio::test]
async fn relative_channel_address_not_folded_as_url() {
    let server = common::FixtureServer::new().await;
    let doc = r##"{
      "asyncapi": "3.0.0",
      "servers": { "live": { "host": "127.0.0.1:9", "protocol": "ws" } },
      "channels": { "chat": { "address": "user/signedup", "servers": [{"$ref":"#/servers/live"}] } },
      "operations": { "sendChat": { "action": "send", "channel": {"$ref":"#/channels/chat"} } }
    }"##;
    let doc_url = format!("{}/asyncapi.json", server.base_url());
    let body = doc.to_string();
    server.register(
        "/asyncapi.json",
        Arc::new(move |_| (200, "application/json".to_string(), body.clone())),
    );

    let mut surface = empty_surface(&server.base_url());
    let harness = harness_for(true);
    AsyncApiAdapter::enrich_surface(&mut surface, Some(&doc_url), &harness, true).await;

    assert_eq!(
        surface.asyncapi_channels.len(),
        1,
        "the relative channel is still recovered honestly"
    );
    assert_eq!(surface.asyncapi_channels[0].address, "user/signedup");
    assert!(
        surface.ws_endpoints.is_empty(),
        "a relative address never folds as a non-URL ws_endpoints row (got {:?})",
        surface.ws_endpoints
    );
}

/// ASYNCAPI-02 (firing negative control): a broker (kafka) channel is NEVER sent — no black-box
/// reach, honest Unavailable, empty observations (never a faked send).
#[tokio::test]
async fn exercise_broker_channel_is_never_sent() {
    let channel = AsyncApiChannel {
        name: "orders".into(),
        address: "orders.topic".into(),
        protocol: "kafka".into(),
        action: "send".into(),
        binding_coverage: "unavailable".into(),
        reachable: false,
    };
    let harness = harness_for(true);
    let obs = AsyncApiAdapter::exercise(&channel, "payload", &harness).await;
    assert!(obs.is_empty(), "a kafka channel is never sent (no broker transport)");
}

/// §9.3: honest capability rows.
#[test]
fn report_capability_is_honest() {
    use evocrawl::protocol::ProtocolAdapter;
    let caps = AsyncApiAdapter::new().report_capability();
    assert!(
        caps.iter().any(|c| c.capability == "import" && c.status == CapabilityStatus::Supported)
    );
    let mutate = caps.iter().find(|c| c.capability == "mutate").unwrap();
    assert_eq!(mutate.status, CapabilityStatus::PolicyBlocked);
}
