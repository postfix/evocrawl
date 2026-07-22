//! v15.0 Phase 88 — AsyncAPI discovery parity on the now-real active-discovery loop, with the
//! STRUCTURALLY-FORCED honesty leg split (interrogator BLOCKER F2).
//!
//! Proves AsyncAPI reaches HONEST parity on the loop P84-P87 made real:
//!   - ASYNCAPI-03: TRAIT `normalize` folds an observed ws/http message into op facts (`Observed`;
//!     a broker-scheme endpoint / empty body yields NO op — Unavailable, not faked) + TRAIT
//!     `correlate` (real producer-consumer `EffectLink`, REPLACING the empty stub). Tested on the
//!     TRAIT methods (NOT the inherent `exercise@190`/`correlate(&[AsyncApiChannel])@228` — F3).
//!   - ASYNCAPI-04 (THE LEG SPLIT):
//!     * the **http/https leg** (echo-observable request/response) reaches ≥2-of-3 `Confirmed` under
//!       `--allow-destructive` via `discover_active` + the destructive-gated metered door; denied
//!       (PolicyBlocked) without the flag. Non-starvation: realized discovery spends ONLY the
//!       reserved partition.
//!     * the **ws-publish leg** NEVER renders `Confirmed`/`Supported` even under `--allow-destructive`
//!       — fire-and-forget, no same-socket echo (BLOCKER F2, the discriminating negative control).
//!       classify_probe WS ⇒ Mutating ⇒ PolicyBlocked; and even if probed, no token echo ⇒ Unconfirmed.
//!   - OUT-18 / SC3: the AsyncAPI `discovery_coverage_table` rows render (http leg + ws-publish +
//!     broker Unavailable).
//!   - BUILD-30 / SC3: a firing negative control (positive fires on a discoverable AsyncAPI fixture,
//!     the control does not).
//!
//! Net-free: a loopback raw-tokio server reflects the request target so a `_disc` threaded onto the
//! http-leg URL is echoed back; no live server.

#![cfg(feature = "discover")]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use evocrawl::capability::CapabilityStatus;
use evocrawl::detect::harness::{Harness, Identity, ScanConfig};
use evocrawl::evo::{
    Action, DefaultExecutor, DiscoveryBudget, ElementRef, Executor, Gene, Sequence,
};
use evocrawl::evo::discover::{
    ProbeClass, classify_probe, discover_active, discovery_coverage_table, mint_discriminator_token,
    reachability_verdict, ReachabilityVerdict,
};
use evocrawl::protocol::{
    DiscoveryEvidence, DiscoveryPolicy, DiscoveryProvenance, ProtocolAdapter, ProtocolObservation,
    RecoveredOperation,
};
use evocrawl::protocol::asyncapi::AsyncApiAdapter;
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::report::AttackSurface;
use evocrawl::crawl::StopReason;
use evocrawl::scope::Scope;
use evocrawl::surface::AsyncApiChannel;

// ── net-free loopback echo fixture ──────────────────────────────────────────────

/// Spawn a loopback HTTP/1.1 server that echoes the request target (path+query) into the response
/// body — so a `_disc=<token>` threaded onto the http-leg URL is reflected back. Net-free.
async fn spawn_echo_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let target = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/")
                    .to_string();
                let body = format!("echo target={target}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.flush().await;
            });
        }
    });
    port
}

/// A Harness scoped to `base_url` with an observable `detect_budget` and a chosen destructive policy.
fn harness_for(base_url: &str, detect_budget: usize, allow_destructive: bool) -> Harness {
    let seed = url::Url::parse(base_url).unwrap();
    let scope = Scope::new(&seed, &[], &[], &[]);
    let config = Arc::new(ScanConfig {
        scope,
        allow_destructive,
        destructive_blocklist: vec![],
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(detect_budget)),
        budget_max: detect_budget,
    });
    let identity = Arc::new(Identity::anonymous().unwrap());
    Harness { config, identity }
}

fn obs(endpoint: &str, status: u16, body: &str) -> ProtocolObservation {
    ProtocolObservation {
        endpoint: endpoint.to_string(),
        status,
        body: body.to_string(),
    }
}

fn channel(name: &str, address: &str, protocol: &str, action: &str) -> AsyncApiChannel {
    AsyncApiChannel {
        name: name.to_string(),
        address: address.to_string(),
        protocol: protocol.to_string(),
        action: action.to_string(),
        binding_coverage: String::new(),
        reachable: false,
    }
}

/// A surface carrying the given AsyncAPI channels + discovered endpoints (all other fields empty).
/// `discover_from_surface` scans `discovered_endpoints` for `ws://` URLs ⇒ the ws-leg op source.
fn surface_with_channels(
    seed: &str,
    channels: Vec<AsyncApiChannel>,
    discovered: Vec<evocrawl::surface::DiscoveredEndpoint>,
) -> AttackSurface {
    AttackSurface {
        seed: seed.to_string(),
        target_revision: Default::default(),
        rest_operations: Vec::new(),
        graphql_operations: Vec::new(),
        ws_endpoints: Vec::new(),
        soap_operations: Vec::new(),
        grpcweb_endpoints: Vec::new(),
        asyncapi_channels: channels,
        stopped_reason: StopReason::Completed,
        pages: vec![],
        forms: vec![],
        endpoints: vec![],
        discovered_endpoints: discovered,
        evo: Default::default(),
        evo_fidelity: None,
        declared_invariants: Vec::new(),
    }
}

fn policy(active: bool) -> DiscoveryPolicy {
    DiscoveryPolicy {
        allow_active_probe: active,
        enum_budget: 100,
    }
}

/// Build a producer `op:asyncapi:asyncapi <scheme> <endpoint>` Invoke gene carrying a `_disc` canary.
fn asyncapi_invoke_gene(scheme: &str, endpoint: &str, disc: &str) -> Gene {
    Gene::new(
        ElementRef::new(format!("op:asyncapi:asyncapi {scheme} {endpoint}")),
        Action::Invoke,
        Some(format!("{{\"_disc\":\"{disc}\"}}")),
    )
}

// ══ ASYNCAPI-03: TRAIT normalize ═════════════════════════════════════════════════

#[test]
fn asyncapi_normalize_http_observation_is_observed() {
    let a = AsyncApiAdapter::new();
    let ops = a.normalize(&obs("http://svc.test/pub", 200, "{\"ok\":true}"));
    assert_eq!(ops.len(), 1, "an observed http channel message folds into exactly one op");
    let op = &ops[0];
    assert_eq!(op.adapter, "asyncapi");
    assert_eq!(op.method, "http");
    assert_eq!(op.endpoint, "http://svc.test/pub");
    assert_eq!(op.provenance, DiscoveryProvenance::Observed);
    assert_eq!(
        op.evidence_status,
        DiscoveryEvidence::Unconfirmed,
        "a single observation never confirms (reachability needs the >=2-of-3 probe)"
    );
    assert!(!op.reachable, "recovery is never reachability");
    // A ws frame observation also folds into an op (ws leg is recoverable, just not confirmable).
    assert_eq!(a.normalize(&obs("ws://svc.test/live", 0, "{\"id\":1}")).len(), 1);
}

#[test]
fn asyncapi_normalize_broker_endpoint_yields_no_op() {
    let a = AsyncApiAdapter::new();
    // A broker-scheme channel has NO black-box transport ⇒ NO op (Unavailable, not faked).
    assert!(
        a.normalize(&obs("kafka://broker:9092/user.signedup", 0, "{\"x\":1}")).is_empty(),
        "a broker-bound channel yields no op (Unavailable — ASYNCAPI-03)"
    );
    assert!(
        a.normalize(&obs("mqtt://broker/topic", 0, "{\"x\":1}")).is_empty(),
        "mqtt broker channel yields no op"
    );
    // An empty body is not an observed message ⇒ no op.
    assert!(
        a.normalize(&obs("http://svc.test/pub", 200, "")).is_empty(),
        "an empty body yields no op"
    );
}

// ══ ASYNCAPI-03: TRAIT correlate (real, replacing the empty stub) ════════════════

#[test]
fn asyncapi_correlate_bidirectional_id_yields_effectlink() {
    let a = AsyncApiAdapter::new();
    let producer = obs("ws://svc.test/orders.out", 0, "{\"orderId\":\"SENTINEL-abc-123\"}");
    let consumer = obs(
        "ws://svc.test/orders.in",
        0,
        "{\"orderId\":\"SENTINEL-abc-123\",\"status\":\"shipped\"}",
    );
    let links = a.correlate(&[producer, consumer]);
    assert_eq!(links.len(), 1, "a shared id across observed messages yields exactly one EffectLink");
    let l = &links[0];
    assert_eq!(l.producer, "asyncapi ws://svc.test/orders.out");
    assert_eq!(l.consumer, "asyncapi ws://svc.test/orders.in");
    assert_eq!(l.identifier, "orderId");
    // The empty stub is gone: a real link is produced.
    assert!(!a.correlate(&[obs("ws://x", 0, "{\"a\":\"Q\"}"), obs("ws://y", 0, "{\"a\":\"Q\"}")]).is_empty());
}

// ══ ASYNCAPI-04: TRAIT synthesize ════════════════════════════════════════════════

#[test]
fn asyncapi_synthesize_builds_message_from_recovered_op() {
    let a = AsyncApiAdapter::new();
    // A discover-recovered http op (populated endpoint).
    let op = RecoveredOperation {
        adapter: "asyncapi".to_string(),
        id: "asyncapi http http://svc.test/pub".to_string(),
        method: "http".to_string(),
        endpoint: "http://svc.test/pub".to_string(),
        ..Default::default()
    };
    let msg = a
        .synthesize(&op, &[("_disc".to_string(), "TOKEN9".to_string())])
        .expect("trait synthesize builds an ExecutableMessage");
    assert_eq!(msg.method, "http");
    assert_eq!(msg.endpoint, "http://svc.test/pub");
    assert!(msg.body.as_deref().unwrap().contains("TOKEN9"), "the _disc binding is in the body");

    // A schema-blind realize stub (empty endpoint, op carried only as its op-id) still synthesizes.
    let stub = RecoveredOperation {
        adapter: "asyncapi".to_string(),
        id: "asyncapi ws ws://svc.test/live".to_string(),
        ..Default::default()
    };
    let stub_msg = a.synthesize(&stub, &[]).expect("synthesize recovers endpoint from the op-id stub");
    assert_eq!(stub_msg.endpoint, "ws://svc.test/live");
    assert_eq!(stub_msg.method, "ws");

    // A broker-scheme op ⇒ None (Unavailable — nothing to send).
    let broker = RecoveredOperation {
        adapter: "asyncapi".to_string(),
        id: "asyncapi kafka kafka://broker/topic".to_string(),
        method: "kafka".to_string(),
        endpoint: "kafka://broker/topic".to_string(),
        ..Default::default()
    };
    assert!(a.synthesize(&broker, &[]).is_none(), "a broker channel synthesizes nothing");
}

// ══ ASYNCAPI-04: classify_probe leg split ════════════════════════════════════════

#[test]
fn asyncapi_http_op_classify_probe_is_idempotent() {
    let op = RecoveredOperation {
        adapter: "asyncapi".to_string(),
        id: "asyncapi http http://svc.test/pub".to_string(),
        method: "http".to_string(),
        endpoint: "http://svc.test/pub".to_string(),
        ..Default::default()
    };
    assert_eq!(
        classify_probe(&op),
        ProbeClass::Idempotent,
        "the http leg is echo-observable ⇒ eligible for the >=2-of-3 discriminator (ASYNCAPI-04)"
    );
}

#[test]
fn asyncapi_ws_op_classify_probe_is_mutating() {
    let op = RecoveredOperation {
        adapter: "asyncapi".to_string(),
        id: "asyncapi ws ws://svc.test/live".to_string(),
        method: "ws".to_string(),
        endpoint: "ws://svc.test/live".to_string(),
        ..Default::default()
    };
    assert_eq!(
        classify_probe(&op),
        ProbeClass::Mutating,
        "the ws-publish leg is fire-and-forget write-ish ⇒ Mutating ⇒ PolicyBlocked, never probed (F2)"
    );
}

// ══ ASYNCAPI-04: http leg reaches Confirmed under --allow-destructive ═════════════

#[tokio::test]
async fn asyncapi_http_leg_reaches_confirmed_under_destructive() {
    // Production AsyncApiAdapter + production discover_active + the real metered door
    // (execute_for_discovery → inject_proto_metered) + the loopback fixture reflecting `_disc`.
    let port = spawn_echo_server().await;
    let base = format!("http://127.0.0.1:{port}/");
    let harness = harness_for(&base, 1000, /* allow_destructive */ true);
    let detect_before = harness.config.budget.load(Ordering::Acquire);
    let reserved = DiscoveryBudget::new(100);

    let endpoint = format!("http://127.0.0.1:{port}/pub");
    let surface = surface_with_channels(&base, vec![channel("pub", &endpoint, "http", "send")], vec![]);
    let adapter = AsyncApiAdapter::new();
    let ops = discover_active(&adapter, &surface, &policy(true), &reserved, &harness, 7).await;

    let op = ops
        .iter()
        .find(|o| o.endpoint == endpoint)
        .expect("the http channel op was recovered + probed");
    assert!(op.reachable, "≥2-of-3 token echoes ⇒ reachable=true (Confirmed)");
    assert_eq!(
        op.evidence_status,
        DiscoveryEvidence::Confirmed,
        "the http leg reaches Confirmed under --allow-destructive (ASYNCAPI-04)"
    );
    assert_eq!(
        op.provenance,
        DiscoveryProvenance::Probed,
        "the SOURCING axis flips to Probed on confirmation"
    );
    // Non-starvation held at the REAL metered door.
    assert!(reserved.remaining() < 100, "the K=3 probes spent the RESERVED partition");
    assert_eq!(
        harness.config.budget.load(Ordering::Acquire),
        detect_before,
        "the shared detect budget is UNTOUCHED by discovery probing (RT-13)"
    );
}

// ══ ASYNCAPI-04 / BLOCKER F2: ws-publish NEVER Confirmed even under --allow-destructive ══

#[tokio::test]
async fn asyncapi_ws_publish_never_confirmed_even_under_destructive() {
    // THE DISCRIMINATING NEGATIVE CONTROL (F2). Under a harness with `allow_destructive = true` AND
    // `allow_active_probe = true` — the MOST permissive posture — a ws-publish op can STILL never
    // render Confirmed/reachable. Structural guarantee #1: classify_probe WS ⇒ Mutating ⇒
    // discover_active PolicyBlocks it before any send. The op is retained (ghost), never faked.
    let port = spawn_echo_server().await;
    let base = format!("http://127.0.0.1:{port}/");
    let harness = harness_for(&base, 1000, /* allow_destructive */ true);
    let reserved = DiscoveryBudget::new(100);
    let ws_url = format!("ws://127.0.0.1:{port}/publish");
    let ws_de = evocrawl::surface::DiscoveredEndpoint {
        url: ws_url.clone(),
        method: "ws".to_string(),
        source: "asyncapi".to_string(),
    };
    let surface = surface_with_channels(&base, vec![], vec![ws_de]);
    let adapter = AsyncApiAdapter::new();
    let ops = discover_active(&adapter, &surface, &policy(true), &reserved, &harness, 7).await;

    let op = ops
        .iter()
        .find(|o| o.endpoint == ws_url)
        .expect("the ws-publish op was recovered");
    assert!(!op.reachable, "a ws-publish op is NEVER reachable (fire-and-forget, no echo — F2)");
    assert_ne!(
        op.evidence_status,
        DiscoveryEvidence::Confirmed,
        "the ws-publish leg NEVER renders Confirmed, even under --allow-destructive (BLOCKER F2)"
    );
    assert_eq!(
        op.evidence_status,
        DiscoveryEvidence::PolicyBlocked,
        "classify_probe WS ⇒ Mutating ⇒ PolicyBlocked (never probed)"
    );

    // Structural guarantee #2 (the semantic layer): EVEN IF a ws-publish were probed, a fire-and-
    // forget send returns no same-socket token echo ⇒ reachability_verdict = Unconfirmed, NEVER
    // Confirmed. The token is present in the SENT frame but never in a RECEIVED echo.
    let token = mint_discriminator_token(7, 0);
    let no_echo: Vec<Option<String>> = vec![None, None, None]; // fire-and-forget: nothing echoed back
    assert_eq!(
        reachability_verdict(&token, &no_echo),
        ReachabilityVerdict::Unconfirmed,
        "a ws-publish's fire-and-forget non-echo can never reach ≥2-of-3 (F2)"
    );
}

// ══ ASYNCAPI-04: http leg PolicyBlocked / denied without the flag + non-starvation ═══

#[tokio::test]
async fn asyncapi_http_active_leg_denied_without_destructive() {
    // WITHOUT --allow-destructive: the http-leg publish is a POST ⇒ gate 2 (inject_proto_metered →
    // inject_as_gated) denies ⇒ empty observations ⇒ a NEUTRAL realization (no false clean). Neither
    // budget is spent (gate 2 precedes gate 4).
    let port = spawn_echo_server().await;
    let base = format!("http://127.0.0.1:{port}/");
    let harness = Arc::new(harness_for(&base, 1000, /* allow_destructive */ false));
    let detect_handle = Arc::clone(&harness.config.budget);
    let reserved = DiscoveryBudget::new(10);

    let mut exec = DefaultExecutor::new(Arc::clone(&harness), vec![]);
    exec.register_adapter(Arc::new(AsyncApiAdapter::new()));
    exec.set_discovery_budget(reserved.clone());

    let detect_before = detect_handle.load(Ordering::Acquire);
    let reserved_before = reserved.remaining();

    let endpoint = format!("http://127.0.0.1:{port}/pub");
    let seq = Sequence::new(vec![asyncapi_invoke_gene("http", &endpoint, "esm7")]);
    let out = exec.evaluate(&seq).await;

    assert_eq!(out.recovered_ops, 0, "a destructive-gated (PolicyBlocked) http leg recovers nothing");
    assert_eq!(out.calibrated_ops, 0, "no calibration without an executed send");
    assert_eq!(
        detect_handle.load(Ordering::Acquire),
        detect_before,
        "detect budget untouched on a method-denied http realization"
    );
    assert_eq!(
        reserved.remaining(),
        reserved_before,
        "reserved budget untouched — gate 2 (destructive-method) denies before gate 4 (budget)"
    );
}

#[tokio::test]
async fn asyncapi_http_realization_spends_only_reserved_partition() {
    // Under --allow-destructive the http leg fires through inject_proto_metered, spending ONLY the
    // RESERVED partition; the shared detect budget is UNTOUCHED (RT-13 / locked-constraint #7).
    let port = spawn_echo_server().await;
    let base = format!("http://127.0.0.1:{port}/");
    let harness = Arc::new(harness_for(&base, 1000, /* allow_destructive */ true));
    let detect_handle = Arc::clone(&harness.config.budget);
    let reserved = DiscoveryBudget::new(10);

    let mut exec = DefaultExecutor::new(Arc::clone(&harness), vec![]);
    exec.register_adapter(Arc::new(AsyncApiAdapter::new()));
    exec.set_discovery_budget(reserved.clone());

    let detect_before = detect_handle.load(Ordering::Acquire);
    let reserved_before = reserved.remaining();

    let endpoint = format!("http://127.0.0.1:{port}/pub");
    let seq = Sequence::new(vec![asyncapi_invoke_gene("http", &endpoint, "esm7")]);
    let out = exec.evaluate(&seq).await;

    assert_eq!(
        detect_handle.load(Ordering::Acquire),
        detect_before,
        "shared detect budget MUST be untouched — the http realization spent the RESERVED partition \
         via inject_proto_metered's gate 4, NOT the shared detect budget (FORK 3 / RT-13)"
    );
    assert_eq!(
        reserved_before - reserved.remaining(),
        1,
        "the single realized http Invoke spent exactly 1 reserved unit via the metered door"
    );
    assert!(
        out.recovered_ops >= 1,
        "the http echo response was normalized into a recovered op: {}",
        out.recovered_ops
    );
}

// ══ SC3 / OUT-18: AsyncAPI leg-split coverage rows ═══════════════════════════════

#[test]
fn asyncapi_discovery_coverage_rows_render() {
    let table = discovery_coverage_table();
    let aa: Vec<_> = table.iter().filter(|c| c.adapter == "asyncapi").collect();
    let status_of = |cap: &str| {
        aa.iter()
            .find(|c| c.capability == cap)
            .map(|c| c.status)
            .unwrap_or_else(|| panic!("asyncapi × {cap} row must be present"))
    };
    // Static capability.
    assert_eq!(status_of("normalize"), CapabilityStatus::Supported);
    assert_eq!(status_of("correlate"), CapabilityStatus::Supported);
    assert_eq!(status_of("discover"), CapabilityStatus::DiscoveryOnly);
    // http leg: destructive-gated active probe.
    assert_eq!(
        status_of("active-probe-http"),
        CapabilityStatus::PolicyBlocked,
        "the http leg reaches ≥2-of-3 only under --allow-destructive"
    );
    // ws-publish leg: STRUCTURALLY unconfirmable ⇒ Unavailable, NEVER Confirmed/Supported (F2).
    assert_eq!(
        status_of("ws-publish"),
        CapabilityStatus::Unavailable,
        "the fire-and-forget ws-publish leg is structurally unconfirmable (F2)"
    );
    // broker binding: no black-box transport.
    assert_eq!(status_of("broker-binding"), CapabilityStatus::Unavailable);
    // THE F2 NEGATIVE CONTROL: NO asyncapi row EVER renders Supported for ws-publish.
    assert!(
        !aa.iter().any(|c| c.capability == "ws-publish" && c.status == CapabilityStatus::Supported),
        "AsyncAPI ws-publish must NEVER render Supported (BLOCKER F2)"
    );
}

// ══ SC3 / BUILD-30: firing negative control ══════════════════════════════════════

#[test]
fn asyncapi_firing_control_positive_fires_negative_does_not() {
    let a = AsyncApiAdapter::new();

    // POSITIVE — fires on a discoverable AsyncAPI fixture.
    assert_eq!(
        a.normalize(&obs("http://svc.test/pub", 200, "{\"ok\":1}")).len(),
        1,
        "positive: an http observation is normalized into an op"
    );
    let prod = obs("ws://svc/out", 0, "{\"orderId\":\"Z-9\"}");
    let cons = obs("ws://svc/in", 0, "{\"orderId\":\"Z-9\"}");
    assert_eq!(
        a.correlate(&[prod, cons]).len(),
        1,
        "positive: a shared id yields one EffectLink"
    );
    let op = RecoveredOperation {
        adapter: "asyncapi".to_string(),
        id: "asyncapi http http://svc.test/pub".to_string(),
        method: "http".to_string(),
        endpoint: "http://svc.test/pub".to_string(),
        ..Default::default()
    };
    assert!(a.synthesize(&op, &[]).is_some(), "positive: a recovered http op synthesizes a message");

    // NEGATIVE CONTROL — does NOT fire on structurally-undiscoverable input.
    assert!(
        a.normalize(&obs("kafka://broker/topic", 0, "{\"x\":1}")).is_empty(),
        "control: a broker channel is NOT a discovered op (Unavailable)"
    );
    assert!(
        a.correlate(&[obs("ws://a", 0, "{\"x\":\"ONE\"}"), obs("ws://b", 0, "{\"y\":\"TWO\"}")]).is_empty(),
        "control: no shared id ⇒ no EffectLink"
    );
    let broker = RecoveredOperation {
        adapter: "asyncapi".to_string(),
        id: "asyncapi kafka kafka://broker/topic".to_string(),
        method: "kafka".to_string(),
        endpoint: "kafka://broker/topic".to_string(),
        ..Default::default()
    };
    assert!(
        a.synthesize(&broker, &[]).is_none(),
        "control: a broker op synthesizes nothing"
    );
}
