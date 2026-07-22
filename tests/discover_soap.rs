//! v15.0 Phase 87 — SOAP discovery parity on the now-real active-discovery loop.
//!
//! Proves SOAP reaches parity on the loop P84 (executor realize) / P85 (coordinator dispatch) /
//! P86 (end-to-end trio witness) made real:
//!   - SOAP-03: TRAIT `normalize` folds an observed SOAP response into op facts (`Observed` on a
//!     success, NOT on a fault) + TRAIT `correlate` yields producer-consumer `EffectLink`s. Tested
//!     on the TRAIT methods (NOT the inherent `synthesize@211`, wrong signature — F3).
//!   - SOAP-04: TRAIT `synthesize` bridges to the inherent envelope builder; `execute_for_discovery`
//!     routes through NEW `Harness::inject_proto_metered` (reserved budget). SOAP POST is `Mutating`
//!     ⇒ active only under `--allow-destructive`, `PolicyBlocked` (a NEUTRAL gate-denied realization)
//!     without it. Real-path non-starvation: realized SOAP discovery spends ONLY the reserved partition.
//!   - OUT-18 / SC3: the SOAP `discovery_coverage_table` row renders its two-axis status.
//!   - BUILD-30 / SC3: a firing negative control (positive fires on a discoverable SOAP fixture, the
//!     control does not).
//!
//! Net-free: a loopback raw-tokio SOAP fixture responds 200 with a SOAP envelope; no live server.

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
use evocrawl::evo::discover::{ProbeClass, classify_probe, discovery_coverage_table};
use evocrawl::protocol::{
    DiscoveryProvenance, ProtocolAdapter, ProtocolObservation, RecoveredOperation,
};
use evocrawl::protocol::soap::SoapAdapter;
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::scope::Scope;

// ── net-free loopback SOAP fixture ──────────────────────────────────────────────

/// SOAP 1.1 SUCCESS response envelope for the `Ping` operation.
const SOAP_SUCCESS: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
<soap:Envelope xmlns:soap=\"http://schemas.xmlsoap.org/soap/envelope/\">\
<soap:Body><PingResponse><result>pong</result></PingResponse></soap:Body></soap:Envelope>";

/// SOAP 1.1 FAULT response envelope.
const SOAP_FAULT: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
<soap:Envelope xmlns:soap=\"http://schemas.xmlsoap.org/soap/envelope/\">\
<soap:Body><soap:Fault><faultcode>soap:Server</faultcode>\
<faultstring>boom</faultstring></soap:Fault></soap:Body></soap:Envelope>";

/// Spawn a loopback HTTP/1.1 server that answers every request (a POSTed SOAP envelope) with a
/// 200 carrying `SOAP_SUCCESS`. Returns the bound port. Net-free.
async fn spawn_soap_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let _ = sock.read(&mut buf).await.unwrap_or(0);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/xml; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    SOAP_SUCCESS.len(),
                    SOAP_SUCCESS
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

/// Build a producer `op:soap:soap <name> <endpoint>` Invoke gene (empty bindings — the executor's
/// `realize_invoke_metered` synthesizes the SOAP envelope from the op-id).
fn soap_invoke_gene(name: &str, endpoint: &str) -> Gene {
    Gene::new(
        ElementRef::new(format!("op:soap:soap {name} {endpoint}")),
        Action::Invoke,
        Some("{}".to_string()),
    )
}

fn obs(endpoint: &str, status: u16, body: &str) -> ProtocolObservation {
    ProtocolObservation {
        endpoint: endpoint.to_string(),
        status,
        body: body.to_string(),
    }
}

// ══ SOAP-03: TRAIT normalize ════════════════════════════════════════════════════

#[test]
fn soap_normalize_success_response_is_observed() {
    let a = SoapAdapter::new();
    let ops = a.normalize(&obs("http://svc.test/soap", 200, SOAP_SUCCESS));
    assert_eq!(ops.len(), 1, "a successful SOAP response folds into exactly one op");
    let op = &ops[0];
    assert_eq!(op.adapter, "soap");
    assert_eq!(op.method, "POST");
    assert_eq!(op.endpoint, "http://svc.test/soap");
    assert!(op.id.contains("Ping"), "op-id carries the operation name (Ping): {}", op.id);
    assert_eq!(
        op.provenance,
        DiscoveryProvenance::Observed,
        "a directly-observed SOAP response is Observed (SOAP-03)"
    );
    assert!(!op.reachable, "recovery is never reachability — a SOAP POST needs a destructive probe");
}

#[test]
fn soap_normalize_fault_response_yields_no_op() {
    let a = SoapAdapter::new();
    // A 500 fault ⇒ NOT Observed.
    assert!(
        a.normalize(&obs("http://svc.test/soap", 500, SOAP_FAULT)).is_empty(),
        "a SOAP fault is NOT a discovered op (SOAP-03)"
    );
    // A 200 whose Body's first child is a Fault ⇒ still no op (fault-guard in op-name extraction).
    assert!(
        a.normalize(&obs("http://svc.test/soap", 200, SOAP_FAULT)).is_empty(),
        "a Fault body yields no op even on a 2xx status"
    );
}

// ══ SOAP-03: TRAIT correlate ════════════════════════════════════════════════════

#[test]
fn soap_correlate_returned_id_yields_one_effectlink() {
    let a = SoapAdapter::new();
    let ep = "http://svc.test/soap";
    let producer = "<soap:Envelope xmlns:soap=\"http://schemas.xmlsoap.org/soap/envelope/\">\
<soap:Body><CreateOrderResponse><orderId>SENTINEL-abc-123</orderId></CreateOrderResponse>\
</soap:Body></soap:Envelope>";
    let consumer = "<soap:Envelope xmlns:soap=\"http://schemas.xmlsoap.org/soap/envelope/\">\
<soap:Body><GetOrderResponse><orderId>SENTINEL-abc-123</orderId><status>shipped</status>\
</GetOrderResponse></soap:Body></soap:Envelope>";
    let links = a.correlate(&[obs(ep, 200, producer), obs(ep, 200, consumer)]);
    assert_eq!(links.len(), 1, "a returned id → downstream-param yields exactly one EffectLink");
    let l = &links[0];
    assert_eq!(l.producer, format!("soap CreateOrder {ep}"));
    assert_eq!(l.consumer, format!("soap GetOrder {ep}"));
    assert_eq!(l.identifier, "orderId");
}

// ══ SOAP-04: TRAIT synthesize (NOT the inherent method) ═════════════════════════

#[test]
fn soap_synthesize_builds_envelope_from_recovered_op() {
    let a = SoapAdapter::new();
    // A discover-recovered op (populated endpoint + id).
    let op = RecoveredOperation {
        adapter: "soap".to_string(),
        id: "soap Ping http://svc.test/soap".to_string(),
        method: "POST".to_string(),
        endpoint: "http://svc.test/soap".to_string(),
        evidence: vec!["observed".to_string()],
        ..Default::default()
    };
    let msg = a.synthesize(&op, &[]).expect("trait synthesize builds an ExecutableMessage");
    assert_eq!(msg.method, "POST");
    assert_eq!(msg.endpoint, "http://svc.test/soap");
    let body = msg.body.expect("SOAP envelope body");
    assert!(body.contains("soap:Envelope"), "an envelope was built: {body}");
    assert!(body.contains("<Ping/>"), "the operation element is present: {body}");

    // A schema-blind realize stub (empty endpoint, op carried only as the op-id) still synthesizes.
    let stub = RecoveredOperation {
        adapter: "soap".to_string(),
        id: "soap Ping http://svc.test/soap".to_string(),
        ..Default::default()
    };
    let stub_msg = a.synthesize(&stub, &[]).expect("synthesize recovers endpoint from the op-id stub");
    assert_eq!(stub_msg.endpoint, "http://svc.test/soap");

    // A bare-endpoint op (no operation name) has no element to build ⇒ None.
    let nameless = RecoveredOperation {
        adapter: "soap".to_string(),
        id: "soap http://svc.test/soap".to_string(),
        endpoint: "http://svc.test/soap".to_string(),
        ..Default::default()
    };
    assert!(a.synthesize(&nameless, &[]).is_none(), "no operation name ⇒ no envelope");
}

// ══ SC2: SOAP POST is Mutating (destructive-gated) ══════════════════════════════

#[test]
fn soap_op_classify_probe_is_mutating() {
    let op = RecoveredOperation {
        adapter: "soap".to_string(),
        id: "soap Ping http://svc.test/soap".to_string(),
        method: "POST".to_string(),
        endpoint: "http://svc.test/soap".to_string(),
        ..Default::default()
    };
    assert_eq!(
        classify_probe(&op),
        ProbeClass::Mutating,
        "a SOAP POST is Mutating ⇒ destructive-gated (SOAP-04/DISCOVER-07)"
    );
}

// ══ SOAP-04: real-path non-starvation + destructive gate (net-free) ═════════════

#[tokio::test]
async fn soap_realization_spends_only_reserved_partition() {
    // Under --allow-destructive the SOAP active leg fires through inject_proto_metered, spending ONLY
    // the RESERVED partition; the shared detect budget is UNTOUCHED (RT-13 / locked-constraint #7).
    let port = spawn_soap_server().await;
    let base = format!("http://127.0.0.1:{port}/");
    let harness = Arc::new(harness_for(&base, 1000, /* allow_destructive */ true));
    let detect_handle = Arc::clone(&harness.config.budget);
    let reserved = DiscoveryBudget::new(10);

    let mut exec = DefaultExecutor::new(Arc::clone(&harness), vec![]);
    exec.register_adapter(Arc::new(SoapAdapter::new()));
    exec.set_discovery_budget(reserved.clone());

    let detect_before = detect_handle.load(Ordering::Acquire);
    let reserved_before = reserved.remaining();

    let endpoint = format!("http://127.0.0.1:{port}/svc");
    let seq = Sequence::new(vec![soap_invoke_gene("Ping", &endpoint)]);
    let out = exec.evaluate(&seq).await;

    assert_eq!(
        detect_handle.load(Ordering::Acquire),
        detect_before,
        "shared detect budget MUST be untouched — SOAP realization spent the RESERVED partition via \
         inject_proto_metered's gate 4, NOT the shared detect budget (FORK 3 / RT-13)"
    );
    assert_eq!(
        reserved_before - reserved.remaining(),
        1,
        "the single realized SOAP Invoke spent exactly 1 reserved unit via the metered door"
    );
    assert!(
        out.recovered_ops >= 1,
        "the SOAP success response was normalized into a recovered op: {}",
        out.recovered_ops
    );
}

#[tokio::test]
async fn soap_active_leg_policyblocked_without_destructive() {
    // WITHOUT --allow-destructive: a SOAP POST is destructive ⇒ gate 2 (inject_as_gated) denies ⇒
    // empty observations ⇒ a NEUTRAL realization (no false clean). Neither budget is spent (gate 2
    // precedes gate 4).
    let port = spawn_soap_server().await;
    let base = format!("http://127.0.0.1:{port}/");
    let harness = Arc::new(harness_for(&base, 1000, /* allow_destructive */ false));
    let detect_handle = Arc::clone(&harness.config.budget);
    let reserved = DiscoveryBudget::new(10);

    let mut exec = DefaultExecutor::new(Arc::clone(&harness), vec![]);
    exec.register_adapter(Arc::new(SoapAdapter::new()));
    exec.set_discovery_budget(reserved.clone());

    let detect_before = detect_handle.load(Ordering::Acquire);
    let reserved_before = reserved.remaining();

    let endpoint = format!("http://127.0.0.1:{port}/svc");
    let seq = Sequence::new(vec![soap_invoke_gene("Ping", &endpoint)]);
    let out = exec.evaluate(&seq).await;

    assert_eq!(out.recovered_ops, 0, "a destructive-gated (PolicyBlocked) SOAP leg recovers nothing");
    assert_eq!(out.calibrated_ops, 0, "no calibration without an executed send");
    assert_eq!(
        detect_handle.load(Ordering::Acquire),
        detect_before,
        "detect budget untouched on a method-denied SOAP realization"
    );
    assert_eq!(
        reserved.remaining(),
        reserved_before,
        "reserved budget untouched — gate 2 (destructive-method) denies before gate 4 (budget)"
    );
}

// ══ SC3 / OUT-18: SOAP two-axis coverage row ════════════════════════════════════

#[test]
fn soap_discovery_coverage_row_renders_two_axis() {
    let table = discovery_coverage_table();
    let soap: Vec<_> = table.iter().filter(|c| c.adapter == "soap").collect();
    let status_of = |cap: &str| {
        soap.iter()
            .find(|c| c.capability == cap)
            .map(|c| c.status)
            .unwrap_or_else(|| panic!("soap × {cap} row must be present"))
    };
    // Static-capability axis.
    assert_eq!(status_of("normalize"), CapabilityStatus::Supported);
    assert_eq!(status_of("correlate"), CapabilityStatus::Supported);
    assert_eq!(status_of("discover"), CapabilityStatus::DiscoveryOnly);
    // Runtime-reachability gate axis (destructive-gated active leg).
    assert_eq!(
        status_of("active-probe"),
        CapabilityStatus::PolicyBlocked,
        "the SOAP active leg is destructive-gated ⇒ PolicyBlocked by default (two-axis honesty)"
    );
    // The soap row is no longer the trio-hardcoded `Unavailable` stub.
    assert!(
        !soap.iter().any(|c| c.status == CapabilityStatus::Unavailable),
        "SOAP is no longer Unavailable — it reaches discovery parity"
    );
}

// ══ SC3 / BUILD-30: firing negative control ═════════════════════════════════════

#[test]
fn soap_firing_control_positive_fires_negative_does_not() {
    let a = SoapAdapter::new();
    let ep = "http://svc.test/soap";

    // POSITIVE — fires on a discoverable SOAP fixture.
    assert_eq!(
        a.normalize(&obs(ep, 200, SOAP_SUCCESS)).len(),
        1,
        "positive: a success response is normalized into an op"
    );
    let producer = "<soap:Envelope xmlns:soap=\"http://schemas.xmlsoap.org/soap/envelope/\">\
<soap:Body><CreateOrderResponse><orderId>Z-9</orderId></CreateOrderResponse></soap:Body></soap:Envelope>";
    let consumer = "<soap:Envelope xmlns:soap=\"http://schemas.xmlsoap.org/soap/envelope/\">\
<soap:Body><GetOrderResponse><orderId>Z-9</orderId></GetOrderResponse></soap:Body></soap:Envelope>";
    assert_eq!(
        a.correlate(&[obs(ep, 200, producer), obs(ep, 200, consumer)]).len(),
        1,
        "positive: a returned id yields one EffectLink"
    );
    let op = RecoveredOperation {
        adapter: "soap".to_string(),
        id: format!("soap Ping {ep}"),
        method: "POST".to_string(),
        endpoint: ep.to_string(),
        ..Default::default()
    };
    assert!(a.synthesize(&op, &[]).is_some(), "positive: a recovered op synthesizes an envelope");

    // NEGATIVE CONTROL — does NOT fire on structurally-undiscoverable input.
    assert!(
        a.normalize(&obs(ep, 500, SOAP_FAULT)).is_empty(),
        "control: a fault is NOT a discovered op"
    );
    let unlinked_a = "<soap:Envelope xmlns:soap=\"http://schemas.xmlsoap.org/soap/envelope/\">\
<soap:Body><AResponse><x>ONE</x></AResponse></soap:Body></soap:Envelope>";
    let unlinked_b = "<soap:Envelope xmlns:soap=\"http://schemas.xmlsoap.org/soap/envelope/\">\
<soap:Body><BResponse><y>TWO</y></BResponse></soap:Body></soap:Envelope>";
    assert!(
        a.correlate(&[obs(ep, 200, unlinked_a), obs(ep, 200, unlinked_b)]).is_empty(),
        "control: no shared id ⇒ no EffectLink"
    );
    let no_endpoint = RecoveredOperation {
        adapter: "soap".to_string(),
        id: "soap".to_string(),
        ..Default::default()
    };
    assert!(
        a.synthesize(&no_endpoint, &[]).is_none(),
        "control: an op with no endpoint/name synthesizes nothing"
    );
}
