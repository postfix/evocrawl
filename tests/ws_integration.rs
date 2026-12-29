//! Phase 37 (WS-01/WS-02, SEND-03, §9.2) — end-to-end WebSocket adapter integration.
//!
//! Gated on `proto-ws`; deterministic + in-process (an in-memory `tokio-tungstenite` echo server on
//! plain `ws://` localhost — no TLS ⇒ no second crypto stack in the dev graph, net-free).
//!   cargo test --features proto-ws --test ws_integration
#![cfg(feature = "proto-ws")]

use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use futures::{SinkExt, StreamExt};
use parking_lot::Mutex;
use tokio::net::TcpListener;
use tokio_tungstenite::accept_hdr_async;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
use url::Url;

use evocrawl::auth::{Auth, AuthScope};
use evocrawl::crawl::StopReason;
use evocrawl::detect::harness::{Harness, HarnessError, Identity, ScanConfig};
use evocrawl::jsanalyze::StaticJsTier;
use evocrawl::ladder::{Discovered, ResponseCtx, Tier};
use evocrawl::protocol::ws::WsAdapter;
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::report::AttackSurface;
use evocrawl::scope::Scope;
use evocrawl::surface::{DiscoveredEndpoint, WsEndpoint};

// ── Fixture: an in-process WS echo server that also records whether the upgrade request carried an
// `Authorization` header (SC3 origin-scoping evidence). Echoes text frames verbatim. ──────────────

/// Spawn a `ws://127.0.0.1:<port>` echo server; returns its address + a cell set to whether the LAST
/// upgrade request carried an `Authorization` header.
#[allow(clippy::result_large_err)] // tungstenite's handshake callback Err type (ErrorResponse) is large
async fn spawn_ws_echo() -> (std::net::SocketAddr, Arc<Mutex<Option<bool>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let auth_seen: Arc<Mutex<Option<bool>>> = Arc::new(Mutex::new(None));
    let cell = auth_seen.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let cell = cell.clone();
            tokio::spawn(async move {
                let cb = |req: &Request, resp: Response| {
                    *cell.lock() = Some(req.headers().contains_key("authorization"));
                    Ok(resp)
                };
                let Ok(mut ws) = accept_hdr_async(stream, cb).await else {
                    return;
                };
                while let Some(Ok(msg)) = ws.next().await {
                    match msg {
                        Message::Text(t) => {
                            let _ = ws.send(Message::Text(t)).await; // echo verbatim
                        }
                        Message::Close(_) => break,
                        _ => {}
                    }
                }
            });
        }
    });
    (addr, auth_seen)
}

/// A harness whose crawl scope admits any port on `127.0.0.1` (so a cross-origin WS on a second port
/// still passes the scope gate) and whose owner is authenticated to `auth_origin` with a Bearer token
/// (or anonymous when `auth_origin` is `None`).
fn harness_for(auth_origin: Option<&str>, allow_destructive: bool) -> Harness {
    // Seed is only used to build the (host-only) crawl scope; the auth origin is set separately.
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
    let identity = match auth_origin {
        Some(origin) => {
            let auth_scope = AuthScope::new(&Url::parse(origin).unwrap());
            Arc::new(
                Identity::authenticated(
                    "owner",
                    Auth::Bearer("SECRET-TOKEN".to_string()),
                    auth_scope,
                    reqwest::header::HeaderMap::new(),
                    None,
                )
                .unwrap(),
            )
        }
        None => Arc::new(Identity::anonymous().unwrap()),
    };
    Harness { config, identity }
}

// ── SC1 — discover + normalize ─────────────────────────────────────────────────────────────────

/// SC1a: the adapter recovers `ws://`/`wss://` endpoints from the surface — the typed `ws_endpoints`
/// channel (jstier2/qjs) plus any WS URL that reached `discovered_endpoints` — deduped, first-seen
/// provenance winning; http(s) endpoints are never mistaken for WS.
#[test]
fn sc1a_discover_from_surface_dedups_and_ignores_http() {
    let surface = AttackSurface {
        seed: "http://ex.com/".into(),
        stopped_reason: StopReason::Completed,
        pages: vec![],
        forms: vec![],
        endpoints: vec![],
        discovered_endpoints: vec![
            // Same URL as the typed channel below → must dedup (typed provenance wins).
            DiscoveredEndpoint {
                url: "ws://ex.com/live".into(),
                method: "WS".into(),
                source: "observed".into(),
            },
            // A genuinely new WS endpoint only seen in discovered_endpoints.
            DiscoveredEndpoint {
                url: "ws://ex.com/notify".into(),
                method: "WS".into(),
                source: "observed".into(),
            },
            // An http endpoint — MUST NOT be recovered as a WS endpoint.
            DiscoveredEndpoint {
                url: "http://ex.com/api/x".into(),
                method: "GET".into(),
                source: "jstier2:fetch".into(),
            },
        ],
        evo: Default::default(),
        evo_fidelity: None,
        target_revision: Default::default(),
        rest_operations: vec![],
        graphql_operations: vec![],
        ws_endpoints: vec![WsEndpoint {
            url: "ws://ex.com/live".into(),
            discovery: "jstier2:new-websocket".into(),
            subprotocol: String::new(),
            messages: vec![],
        }],
        soap_operations: vec![],
        grpcweb_endpoints: vec![],
        asyncapi_channels: vec![],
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
    };

    let recovered = WsAdapter::discover_from_surface(&surface);
    let urls: Vec<&str> = recovered.iter().map(|e| e.url.as_str()).collect();
    assert_eq!(
        urls,
        vec!["ws://ex.com/live", "ws://ex.com/notify"],
        "deduped, ordered, http ignored"
    );
    // First-seen provenance wins: the typed jstier2 tag is preserved over the discovered_endpoints dup.
    assert_eq!(recovered[0].discovery, "jstier2:new-websocket");
    assert_eq!(recovered[1].discovery, "observed");
    assert!(
        !urls.iter().any(|u| u.starts_with("http")),
        "no http endpoint mistaken for WS"
    );
}

/// SC1: `normalize` classifies frame envelopes (json/socketio/stomp/raw) and extracts a correlation
/// id where the envelope carries one — pure, deterministic.
#[test]
fn sc1_normalize_classifies_envelope_and_correlation() {
    let json = WsAdapter::normalize("recv", r#"{"id":"abc123","event":"tick"}"#);
    assert_eq!(json.envelope, "json");
    assert_eq!(json.correlation_id, "abc123");
    assert_eq!(json.direction, "recv");

    // socket.io text frame: packet-type digits then a JSON array; correlation id from an array member.
    let sio = WsAdapter::normalize("recv", r#"42["message",{"correlationId":42}]"#);
    assert_eq!(sio.envelope, "socketio");
    assert_eq!(sio.correlation_id, "42");

    let stomp = WsAdapter::normalize("send", "SEND\ndestination:/q/orders\n\nbody\0");
    assert_eq!(stomp.envelope, "stomp");
    assert!(stomp.correlation_id.is_empty());

    let raw = WsAdapter::normalize("recv", "just some text");
    assert_eq!(raw.envelope, "raw");
    assert!(raw.correlation_id.is_empty());
}

/// SC1: the always-on jstier2 static pass recovers WS endpoints from `new WebSocket(...)` callsites
/// and bare `ws://`/`wss://` literals into the typed `ws` channel — WITHOUT polluting the http(s)
/// `endpoints`/frontier (which the http-only `normalize` would drop `ws://` from anyway).
#[test]
fn sc1_jstier2_recovers_ws_endpoints_from_js() {
    let mut acc = Discovered::default();
    let rctx = ResponseCtx {
        url: Url::parse("http://ex.com/app.js").unwrap(),
        status: 200,
        content_type: "application/javascript".to_string(),
        body: r#"const s = new WebSocket("ws://ex.com/live");
                 const feedUrl = "wss://ex.com/feed";
                 fetch("/api/data");"#
            .to_string(),
    };
    StaticJsTier.analyze(&rctx, &mut acc);

    assert!(
        acc.ws
            .iter()
            .any(|w| w.url == "ws://ex.com/live" && w.discovery == "jstier2:new-websocket"),
        "new WebSocket(...) callsite recovered: {:?}",
        acc.ws
    );
    assert!(
        acc.ws
            .iter()
            .any(|w| w.url == "wss://ex.com/feed" && w.discovery == "jstier2:literal"),
        "bare wss:// literal recovered: {:?}",
        acc.ws
    );
    // The http endpoint is still recovered on the normal channel; no WS URL leaked into it.
    assert!(acc.endpoints.iter().any(|e| e.url.ends_with("/api/data")));
    assert!(
        !acc.endpoints
            .iter()
            .any(|e| e.url.contains("ws://") || e.url.contains("wss://")),
        "ws:// must never pollute the http(s) endpoint/frontier channel"
    );
}

// ── SC2 — gated one-shot WS send ─────────────────────────────────────────────────────────────────

/// SC2: with `allow_destructive`, a WS send is exercised against the fixture and the echoed frame
/// round-trips through the sole gated egress; `exercise` normalizes it as a `recv` message. Without
/// `allow_destructive`, the send is gate-denied NEUTRALLY (no frame leaves; empty observation).
#[tokio::test]
async fn sc2_gated_ws_send_echo_and_neutral_denial() {
    let (addr, _seen) = spawn_ws_echo().await;
    let ws_url = format!("ws://{addr}/live");
    let ep = WsEndpoint {
        url: ws_url.clone(),
        discovery: "test".into(),
        subprotocol: String::new(),
        messages: vec![],
    };
    let payload = r#"{"id":"c1","op":"ping"}"#;

    // Enabled: the frame leaves and the verbatim echo comes back.
    let harness = harness_for(None, true);
    let frames = harness
        .ws_send(harness.owner(), &ws_url, payload)
        .await
        .expect("gated WS send should succeed with allow_destructive");
    assert_eq!(
        frames,
        vec![payload.to_string()],
        "server echoed the frame verbatim"
    );

    // The adapter's exercise() normalizes the received frame as a recv json message.
    let msgs = WsAdapter::exercise(&ep, payload, &harness).await;
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0].direction, "recv");
    assert_eq!(msgs[0].envelope, "json");
    assert_eq!(msgs[0].correlation_id, "c1");

    // Disabled: the destructive gate denies the send NEUTRALLY — no frame, empty observation.
    let denied = harness_for(None, false);
    match denied.ws_send(denied.owner(), &ws_url, payload).await {
        Err(HarnessError::MethodDenied { method }) => assert_eq!(method, "WS"),
        other => panic!("expected neutral MethodDenied, got {other:?}"),
    }
    assert!(
        WsAdapter::exercise(&ep, payload, &denied).await.is_empty(),
        "a gate-denied exercise yields no fabricated observation"
    );
}

// ── SC3 — origin-scoped credentials (SEC-07) ─────────────────────────────────────────────────────

/// SC3: WS credentials are origin-scoped. A same-origin upgrade carries the Bearer credential (the
/// FIRING control — proving the check can observe a credential); a cross-origin WS upgrade (a
/// different port ⇒ a different origin) carries NONE. Both go through the identical gated egress.
#[tokio::test]
async fn sc3_ws_credentials_are_origin_scoped() {
    let (addr_a, seen_a) = spawn_ws_echo().await; // authenticated origin
    let (addr_b, seen_b) = spawn_ws_echo().await; // cross-origin (different port)

    // The owner is authenticated to origin A only.
    let auth_origin = format!("http://{addr_a}/");
    let harness = harness_for(Some(&auth_origin), true);

    // Same-origin upgrade → the Bearer credential is attached (FIRING control).
    harness
        .ws_send(harness.owner(), &format!("ws://{addr_a}/live"), "ping")
        .await
        .expect("same-origin WS send");
    assert_eq!(
        *seen_a.lock(),
        Some(true),
        "same-origin WS upgrade MUST carry the credential"
    );

    // Cross-origin upgrade → no credential leaks past the authenticated origin (SEC-07).
    harness
        .ws_send(harness.owner(), &format!("ws://{addr_b}/live"), "ping")
        .await
        .expect("cross-origin WS send is in crawl scope");
    assert_eq!(
        *seen_b.lock(),
        Some(false),
        "cross-origin WS upgrade MUST carry NO credential"
    );
}
