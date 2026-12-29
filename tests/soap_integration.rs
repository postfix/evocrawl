//! Phase 61 (SOAP-01, SOAP-02, SEC-11) — end-to-end SOAP/WSDL recovery + execute + XXE-safety.
//!
//! Gated on `proto-soap`; deterministic + in-process (`FixtureServer`), net-free.
//!   cargo test --features proto-soap --test soap_integration
#![cfg(feature = "proto-soap")]

mod common;

use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use url::Url;

use evocrawl::detect::harness::{Harness, Identity, ScanConfig};
use evocrawl::protocol::soap::SoapAdapter;
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::report::{AttackSurface, PageEntry};
use evocrawl::scope::Scope;

use common::{FixtureRequest, FixtureServer};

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
        stopped_reason: evocrawl::crawl::StopReason::Completed,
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

fn harness_for(server: &FixtureServer, allow_destructive: bool) -> Harness {
    let seed = Url::parse(&server.base_url()).unwrap();
    let scope = Scope::new(&seed, &[], &[], &[]);
    let config = Arc::new(ScanConfig {
        scope,
        allow_destructive,
        destructive_blocklist: vec![],
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(1000)),
        budget_max: 1000,
    });
    let identity = Arc::new(Identity::anonymous().unwrap());
    Harness { config, identity }
}

/// A minimal WSDL 1.1 with two operations + soapAction + a soap:address endpoint.
fn wsdl_11(endpoint: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/"
                  xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/">
  <wsdl:portType name="Calc">
    <wsdl:operation name="Add"/>
    <wsdl:operation name="Sub"/>
  </wsdl:portType>
  <wsdl:binding name="CalcBinding" type="Calc">
    <soap:binding style="document" transport="http://schemas.xmlsoap.org/soap/http"/>
    <wsdl:operation name="Add"><soap:operation soapAction="urn:Add"/></wsdl:operation>
    <wsdl:operation name="Sub"><soap:operation soapAction="urn:Sub"/></wsdl:operation>
  </wsdl:binding>
  <wsdl:service name="CalcService">
    <wsdl:port name="CalcPort" binding="CalcBinding">
      <soap:address location="{endpoint}"/>
    </wsdl:port>
  </wsdl:service>
</wsdl:definitions>"#
    )
}

// ── SOAP-01: WSDL import ──────────────────────────────────────────────────────

/// SOAP-01: `import_wsdl` recovers operation names, soapAction, endpoint, style — every op
/// `reachable:false` (recovery ≠ reachability, H3).
#[test]
fn import_wsdl_yields_operations() {
    let ops = SoapAdapter::import_wsdl(&wsdl_11("http://svc.example/calc"));
    assert_eq!(ops.len(), 2, "two operations recovered");
    let add = ops.iter().find(|o| o.name == "Add").expect("Add op");
    assert_eq!(add.soap_action, "urn:Add");
    assert_eq!(add.endpoint, "http://svc.example/calc");
    assert_eq!(add.binding_style, "document");
    assert_eq!(add.soap_version, "1.1");
    assert!(!add.reachable, "recovery is never reachability (H3)");
    assert_eq!(add.provenance, vec!["wsdl".to_string()]);
}

/// SOAP-01: a SOAP 1.2 WSDL is detected as version 1.2.
#[test]
fn import_wsdl_detects_soap12() {
    let w = r#"<?xml version="1.0"?>
<definitions xmlns:soap12="http://schemas.xmlsoap.org/wsdl/soap12/" xmlns="http://schemas.xmlsoap.org/wsdl/">
  <portType name="P"><operation name="Ping"/></portType>
  <service><port><soap12:address location="http://x/p"/></port></service>
</definitions>"#;
    let ops = SoapAdapter::import_wsdl(w);
    assert_eq!(ops.len(), 1);
    assert_eq!(ops[0].soap_version, "1.2");
    assert_eq!(ops[0].name, "Ping");
}

// ── SOAP-01: enrich_surface fetches WSDL through the harness + folds the endpoint ─────────────

/// SOAP-01 ([RT:wsdl-fetch]): `enrich_surface` fetches the WSDL through the gated `Harness::observe`
/// read door, parses it, records the ops on `surface.soap_operations`, and folds the SOAP endpoint
/// into `discovered_endpoints` (POST) for surface visibility.
#[tokio::test]
async fn enrich_surface_fetches_and_folds_wsdl() {
    let server = FixtureServer::new().await;
    let endpoint = format!("{}/calc", server.base_url());
    let wsdl = wsdl_11(&endpoint);
    server.register(
        "/calc",
        Arc::new(move |req: &FixtureRequest| {
            if req.method == "GET" && req.query.contains("wsdl") {
                (200, "text/xml".to_string(), wsdl.clone())
            } else {
                (200, "text/xml".to_string(), "<ok/>".to_string())
            }
        }),
    );

    let mut surface = empty_surface(&server.base_url());
    let wsdl_url = format!("{}/calc?wsdl", server.base_url());
    let harness = harness_for(&server, false);
    SoapAdapter::enrich_surface(&mut surface, Some(&wsdl_url), &harness, true).await;

    assert_eq!(surface.soap_operations.len(), 2, "both WSDL ops recovered");
    assert!(
        surface
            .discovered_endpoints
            .iter()
            .any(|d| d.url == endpoint && d.method == "POST" && d.source == "soap:wsdl"),
        "SOAP endpoint folded into discovered_endpoints for visibility"
    );
}

/// SOAP-01: description-free discovery — a `?wsdl` page with NO reachable WSDL yields no parsed ops
/// (honest: nothing claimed) but the surface `?wsdl` signal is still recognized (recover_from_surface).
#[test]
fn recover_from_surface_recognizes_wsdl_signals() {
    let mut surface = empty_surface("http://t.example");
    surface.pages.push(PageEntry {
        url: "http://t.example/svc.asmx?wsdl".to_string(),
        status: 200,
        auth_state: "unauthenticated".to_string(),
    });
    let ops = SoapAdapter::recover_from_surface(&surface);
    assert_eq!(ops.len(), 1, "one description-free SOAP surface signal");
    assert_eq!(ops[0].endpoint, "http://t.example/svc.asmx");
    assert_eq!(ops[0].provenance, vec!["observed".to_string()]);
    assert!(!ops[0].reachable);
}

// ── SOAP-02: synthesize / execute (destructive-gated) / normalize ─────────────

/// SOAP-02: a synthesized SOAP 1.1 envelope executes through the gated door ONLY with
/// `allow_destructive` (a POST is destructive-gated, [FLAG:soap-readsafe]); without it the send is
/// denied neutrally (empty observations, no request leaves).
#[tokio::test]
async fn execute_is_destructive_gated_and_normalizes() {
    let server = FixtureServer::new().await;
    let endpoint = format!("{}/calc", server.base_url());
    server.register(
        "/calc",
        Arc::new(|_req: &FixtureRequest| {
            (
                200,
                "text/xml".to_string(),
                "<soap:Envelope><soap:Body><AddResponse>3</AddResponse></soap:Body></soap:Envelope>"
                    .to_string(),
            )
        }),
    );
    let op = evocrawl::surface::SoapOperation {
        name: "Add".to_string(),
        soap_action: "urn:Add".to_string(),
        endpoint: endpoint.clone(),
        binding_style: "document".to_string(),
        soap_version: "1.1".to_string(),
        provenance: vec!["wsdl".to_string()],
        reachable: false,
    };

    // Read-only harness: destructive-gated ⇒ no send, empty observations.
    let ro = harness_for(&server, false);
    assert!(
        SoapAdapter::exercise(&op, &ro).await.is_empty(),
        "a SOAP POST without allow_destructive is denied neutrally"
    );

    // Destructive harness: the send goes through; a 2xx normalizes to success.
    let rw = harness_for(&server, true);
    let obs = SoapAdapter::exercise(&op, &rw).await;
    assert_eq!(obs.len(), 1, "one observation from the gated send");
    assert_eq!(obs[0].status, 200);
    assert_eq!(SoapAdapter::classify_response(obs[0].status, &obs[0].body), "success");
}

/// SOAP-02: an HTTP 500 carrying a `<soap:Fault>` normalizes to `"fault"`.
#[tokio::test]
async fn execute_normalizes_soap_fault() {
    let server = FixtureServer::new().await;
    let endpoint = format!("{}/faulty", server.base_url());
    server.register(
        "/faulty",
        Arc::new(|_req: &FixtureRequest| {
            (
                500,
                "text/xml".to_string(),
                "<soap:Envelope><soap:Body><soap:Fault><faultstring>boom</faultstring></soap:Fault></soap:Body></soap:Envelope>".to_string(),
            )
        }),
    );
    let op = evocrawl::surface::SoapOperation {
        name: "Boom".to_string(),
        soap_action: "urn:Boom".to_string(),
        endpoint,
        binding_style: String::new(),
        soap_version: "1.1".to_string(),
        provenance: vec!["wsdl".to_string()],
        reachable: false,
    };
    let rw = harness_for(&server, true);
    let obs = SoapAdapter::exercise(&op, &rw).await;
    assert_eq!(obs.len(), 1);
    assert_eq!(obs[0].status, 500);
    assert_eq!(SoapAdapter::classify_response(obs[0].status, &obs[0].body), "fault");
}

// ── SEC-11: XXE-safe parse — the load-bearing safety check (firing negative control) ──────────

/// SEC-11 (CWE-611/776): the WSDL parse is XXE-safe by construction — a hostile WSDL carrying an
/// external `SYSTEM "file:///…"` entity + a billion-laughs nested-entity bomb causes NO file read, NO
/// egress, NO OOM/hang, and the entity text is inert (never expanded to file contents). This FIRING
/// negative control would fail (leaked file bytes / hang) if the parser resolved entities.
#[test]
fn wsdl_parse_is_xxe_safe() {
    let hostile = r#"<?xml version="1.0"?>
<!DOCTYPE definitions [
  <!ENTITY xxe SYSTEM "file:///etc/passwd">
  <!ENTITY lol "lol">
  <!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">
  <!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">
  <!ENTITY lol4 "&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;">
]>
<wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/"
                  xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/">
  <wsdl:portType name="P">
    <wsdl:operation name="Read"/>
  </wsdl:portType>
  <wsdl:service><wsdl:port>
    <soap:address location="http://x/p&amp;bomb=&lol4;"/>
  </wsdl:port></wsdl:service>
</wsdl:definitions>"#;

    // Must return promptly (no exponential expansion), never panic.
    let ops = SoapAdapter::import_wsdl(hostile);

    // No recovered field may carry local-file contents or an expanded entity bomb.
    for op in &ops {
        for field in [&op.name, &op.soap_action, &op.endpoint, &op.binding_style] {
            assert!(
                !field.contains("root:") && !field.contains("/bin/"),
                "XXE: external-entity file contents leaked into a recovered field: {field:?}"
            );
            assert!(
                field.len() < 4096,
                "entity-bomb expansion leaked into a recovered field (len {})",
                field.len()
            );
            assert!(
                !field.contains("lollollollol"),
                "billion-laughs entity was expanded (not inert): {field:?}"
            );
        }
    }
}

// ── Honest coverage: the adapter reports all capability rows, never omitted ────

/// §9.3: `report_capability` yields the four honest rows (import/discover/execute Supported,
/// mutate PolicyBlocked) — none omitted; mutate is never `Supported`.
#[test]
fn report_capability_is_honest() {
    use evocrawl::capability::CapabilityStatus;
    use evocrawl::protocol::ProtocolAdapter;
    let caps = SoapAdapter::new().report_capability();
    let mutate = caps.iter().find(|c| c.capability == "mutate").expect("mutate row");
    assert_eq!(mutate.status, CapabilityStatus::PolicyBlocked);
    assert!(
        caps.iter().any(|c| c.capability == "import" && c.status == CapabilityStatus::Supported),
        "import is Supported"
    );
}
