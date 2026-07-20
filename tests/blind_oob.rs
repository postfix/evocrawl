//! v8.0 OOB blind SQLi + cmdi — net-free integration (P49, SQLI-03, CMDI-03, BUILD-16).
//!
//! Gated on `oast`. Runs:  cargo test --features oast --test blind_oob
//!
//! Drives the real `OobDetector` through `run_scan` + `drain_and_correlate` against a net-free
//! `MockCollaborator`: mint→plant-through-harness→record→correlate. Positive (scripted hit ⇒ Firm
//! finding + Supported), negative (empty inbox ⇒ NotObserved), and no-collaborator (⇒ Unavailable).

#![cfg(feature = "oast")]

mod common;

use std::sync::atomic::AtomicUsize;
use std::sync::Arc;
use std::time::Duration;

use url::Url;

use evocrawl::capability::CapabilityStatus;
use evocrawl::detect::blind_oob::OobDetector;
use evocrawl::detect::harness::{Identity, ScanConfig};
use evocrawl::detect::{run_scan, Detector, DetectorRegistry, ScanReport};
use evocrawl::oast::pending::PendingRegistry;
use evocrawl::oast::{drain_and_correlate, Collaborator, Interaction, InteractionProtocol, MockCollaborator, PollConfig};
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::report::{AttackSurface, PageEntry};
use evocrawl::scope::Scope;

fn surface(base: &str) -> AttackSurface {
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
            url: format!("{base}/echo?id=1"),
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
    }
}

async fn scan(detector: Box<dyn Detector>, base: &str) -> ScanReport {
    let seed = Url::parse(base).unwrap();
    let scope = Scope::new(&seed, &[], &[], &[]);
    let config = Arc::new(ScanConfig {
        scope,
        allow_destructive: false,
        destructive_blocklist: vec![],
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(usize::MAX)),
        budget_max: 0,
    });
    let identity = Arc::new(Identity::anonymous().unwrap());
    let mut registry = DetectorRegistry::new();
    registry.register(detector);
    run_scan(surface(base), registry, config, identity).await.unwrap()
}

fn status(report: &ScanReport, family: &str) -> CapabilityStatus {
    report.family_coverage.iter().find(|r| r.family == family).unwrap().status
}

const ZERO_POLL: PollConfig = PollConfig { rounds: 3, interval: Duration::ZERO };

/// OOB SQLi: a scripted collaborator hit correlates into a Firm `sqli-blind-oob` finding + Supported.
#[tokio::test]
async fn sqli_oob_fires_on_collaborator_hit() {
    let server = common::FixtureServer::new().await;
    let collab = Arc::new(MockCollaborator::new("oast.example", 11));
    let pending = Arc::new(PendingRegistry::new());
    let detector = OobDetector::sqli_oob(pending.clone(), Some(collab.clone()));

    let mut report = scan(Box::new(detector), &server.base_url()).await;
    assert_eq!(report.findings.len(), 0, "no synchronous OOB finding");
    assert!(pending.pending_len() >= 1, "OOB probes planted");

    // Script a DNS callback for one planted token (Firm regardless of protocol for sqli-oob).
    let token = pending.pending_tokens().pop().unwrap();
    collab.push_interaction(Interaction {
        token,
        protocol: InteractionProtocol::Dns,
        source: None,
        raw: "dns".to_string(),
    });
    drain_and_correlate(&mut report, &pending, Some(collab.as_ref()), &ZERO_POLL).await.unwrap();

    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].kind, "sqli-blind-oob");
    assert_eq!(report.findings[0].cwe, Some(89));
    assert_eq!(report.findings[0].confidence, evocrawl::detect::findings::Confidence::Firm);
    assert_eq!(status(&report, "sqli-blind-oob"), CapabilityStatus::Supported);
}

/// OOB cmdi: same lifecycle, `cmdi-blind-oob` CWE-78.
#[tokio::test]
async fn cmdi_oob_fires_on_collaborator_hit() {
    let server = common::FixtureServer::new().await;
    let collab = Arc::new(MockCollaborator::new("oast.example", 22));
    let pending = Arc::new(PendingRegistry::new());
    let detector = OobDetector::cmdi_oob(pending.clone(), Some(collab.clone()));

    let mut report = scan(Box::new(detector), &server.base_url()).await;
    let token = pending.pending_tokens().pop().unwrap();
    collab.push_interaction(Interaction {
        token,
        protocol: InteractionProtocol::Http,
        source: None,
        raw: "http".to_string(),
    });
    drain_and_correlate(&mut report, &pending, Some(collab.as_ref()), &ZERO_POLL).await.unwrap();
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].kind, "cmdi-blind-oob");
    assert_eq!(report.findings[0].cwe, Some(78));
    assert_eq!(status(&report, "cmdi-blind-oob"), CapabilityStatus::Supported);
}

/// Firing negative control: fired but no interaction ⇒ no finding + honest NotObserved (never clean).
#[tokio::test]
async fn no_interaction_is_not_observed() {
    let server = common::FixtureServer::new().await;
    let collab = Arc::new(MockCollaborator::new("oast.example", 33)); // empty inbox
    let pending = Arc::new(PendingRegistry::new());
    let detector = OobDetector::sqli_oob(pending.clone(), Some(collab.clone()));
    let mut report = scan(Box::new(detector), &server.base_url()).await;
    drain_and_correlate(&mut report, &pending, Some(collab.as_ref()), &ZERO_POLL).await.unwrap();
    assert_eq!(report.findings.len(), 0);
    assert_eq!(status(&report, "sqli-blind-oob"), CapabilityStatus::NotObserved);
}

/// No collaborator ⇒ nothing planted ⇒ Unavailable (never PolicyBlocked / clean).
#[tokio::test]
async fn no_collaborator_is_unavailable() {
    let server = common::FixtureServer::new().await;
    let pending = Arc::new(PendingRegistry::new());
    let detector = OobDetector::sqli_oob(pending.clone(), None);
    let mut report = scan(Box::new(detector), &server.base_url()).await;
    assert_eq!(pending.pending_len(), 0, "no collaborator ⇒ nothing planted");
    drain_and_correlate(&mut report, &pending, None, &ZERO_POLL).await.unwrap();
    assert_eq!(status(&report, "sqli-blind-oob"), CapabilityStatus::Unavailable);
}
