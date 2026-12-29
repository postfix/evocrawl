//! v8.0 SSRF — net-free integration (P50, SSRF-01, CWE-918).
//!
//! Gated on `oast`. Runs:  cargo test --features oast --test ssrf
//!
//! Confidence is set AT CORRELATION time ([RT:m3]): HTTP ⇒ Firm, DNS-only ⇒ Tentative. Only
//! forgery-prone params are probed; a param that never fetches yields NotObserved (negative control).

#![cfg(feature = "oast")]

mod common;

use std::sync::atomic::AtomicUsize;
use std::sync::Arc;
use std::time::Duration;

use url::Url;

use evocrawl::capability::CapabilityStatus;
use evocrawl::detect::blind_oob::OobDetector;
use evocrawl::detect::findings::Confidence;
use evocrawl::detect::harness::{Identity, ScanConfig};
use evocrawl::detect::{run_scan, DetectorRegistry, ScanReport};
use evocrawl::oast::pending::PendingRegistry;
use evocrawl::oast::{drain_and_correlate, Collaborator, Interaction, InteractionProtocol, MockCollaborator, PollConfig};
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::report::{AttackSurface, PageEntry};
use evocrawl::scope::Scope;

const ZERO_POLL: PollConfig = PollConfig { rounds: 3, interval: Duration::ZERO };

fn surface(base: &str, param: &str) -> AttackSurface {
    use evocrawl::crawl::StopReason;
    AttackSurface {
        seed: base.to_string(),
        target_revision: Default::default(),
        #[cfg(feature = "proto")]
        rest_operations: Vec::new(),
        #[cfg(feature = "proto")]
        graphql_operations: Vec::new(),
        #[cfg(feature = "proto")]
        ws_endpoints: Vec::new(),
        #[cfg(feature = "proto")]
        soap_operations: Vec::new(),
        #[cfg(feature = "proto")]
        grpcweb_endpoints: Vec::new(),
        #[cfg(feature = "proto")]
        asyncapi_channels: Vec::new(),
        stopped_reason: StopReason::MaxPages,
        pages: vec![PageEntry {
            url: format!("{base}/echo?{param}=x"),
            status: 200,
            auth_state: "unauthenticated".to_string(),
        }],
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

async fn scan(base: &str, param: &str, pending: Arc<PendingRegistry>, collab: Option<Arc<dyn Collaborator>>) -> ScanReport {
    let seed = Url::parse(base).unwrap();
    let config = Arc::new(ScanConfig {
        scope: Scope::new(&seed, &[], &[], &[]),
        allow_destructive: false,
        destructive_blocklist: vec![],
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(usize::MAX)),
        budget_max: 0,
    });
    let identity = Arc::new(Identity::anonymous().unwrap());
    let mut registry = DetectorRegistry::new();
    registry.register(Box::new(OobDetector::ssrf(pending, collab)));
    run_scan(surface(base, param), registry, config, identity).await.unwrap()
}

fn status(report: &ScanReport) -> CapabilityStatus {
    report.family_coverage.iter().find(|r| r.family == "ssrf").unwrap().status
}

async fn ssrf_with_protocol(proto: InteractionProtocol) -> (ScanReport, Confidence) {
    let server = common::FixtureServer::new().await;
    let collab = Arc::new(MockCollaborator::new("oast.example", 55));
    let pending = Arc::new(PendingRegistry::new());
    let mut report = scan(&server.base_url(), "url", pending.clone(), Some(collab.clone())).await;
    let token = pending.pending_tokens().pop().expect("ssrf planted a probe on a forgery-prone param");
    collab.push_interaction(Interaction { token, protocol: proto, source: None, raw: "cb".into() });
    drain_and_correlate(&mut report, &pending, Some(collab.as_ref()), &ZERO_POLL).await.unwrap();
    let conf = report.findings[0].confidence;
    (report, conf)
}

/// [RT:m3] an HTTP callback ⇒ Firm.
#[tokio::test]
async fn ssrf_http_interaction_is_firm() {
    let (report, conf) = ssrf_with_protocol(InteractionProtocol::Http).await;
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].kind, "ssrf");
    assert_eq!(report.findings[0].cwe, Some(918));
    assert_eq!(conf, Confidence::Firm, "HTTP ⇒ Firm");
    assert_eq!(status(&report), CapabilityStatus::Supported);
}

/// [RT:m3] a DNS-only callback ⇒ Tentative (never upgraded).
#[tokio::test]
async fn ssrf_dns_only_interaction_is_tentative() {
    let (report, conf) = ssrf_with_protocol(InteractionProtocol::Dns).await;
    assert_eq!(report.findings.len(), 1);
    assert_eq!(conf, Confidence::Tentative, "DNS-only ⇒ Tentative");
}

/// SSRF probes ONLY forgery-prone params: a plain `id` param is never planted.
#[tokio::test]
async fn ssrf_ignores_non_forgery_param() {
    let server = common::FixtureServer::new().await;
    let collab = Arc::new(MockCollaborator::new("oast.example", 66));
    let pending = Arc::new(PendingRegistry::new());
    let mut report = scan(&server.base_url(), "id", pending.clone(), Some(collab.clone())).await;
    assert_eq!(pending.pending_len(), 0, "non-forgery param not probed");
    drain_and_correlate(&mut report, &pending, Some(collab.as_ref()), &ZERO_POLL).await.unwrap();
    assert_eq!(report.findings.len(), 0);
    assert_eq!(status(&report), CapabilityStatus::NotObserved, "registered but no loci ⇒ NotObserved");
}

/// Firing negative control: a forgery-prone param that never fetches ⇒ no finding + NotObserved.
#[tokio::test]
async fn ssrf_negative_control_no_fetch() {
    let server = common::FixtureServer::new().await;
    let collab = Arc::new(MockCollaborator::new("oast.example", 77)); // empty inbox
    let pending = Arc::new(PendingRegistry::new());
    let mut report = scan(&server.base_url(), "callback", pending.clone(), Some(collab.clone())).await;
    assert!(pending.pending_len() >= 1, "planted on a forgery-prone param");
    drain_and_correlate(&mut report, &pending, Some(collab.as_ref()), &ZERO_POLL).await.unwrap();
    assert_eq!(report.findings.len(), 0);
    assert_eq!(status(&report), CapabilityStatus::NotObserved);
}
