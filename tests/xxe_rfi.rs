//! v8.0 OOB XXE + RFI — net-free integration (P51, XXE-01, RFI-01, BUILD-16).
//!
//! Gated on `oast`. Runs:  cargo test --features oast --test xxe_rfi
//!
//! Drives the real `OobDetector::{xxe,rfi}` through `run_scan` + `drain_and_correlate` against a
//! net-free `MockCollaborator`: mint→plant-through-harness→record→correlate. XXE plants a raw
//! `Locus::XmlBody` external-entity payload; RFI plants a minted remote-include URL into an
//! include-prone parameter. Positive (scripted hit ⇒ Firm finding + Supported), negative (empty
//! inbox ⇒ NotObserved), no-collaborator (⇒ Unavailable), and RFI param-scoping control.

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
use evocrawl::detect::{run_scan, Detector, DetectorRegistry, ScanReport};
use evocrawl::oast::pending::PendingRegistry;
use evocrawl::oast::{
    drain_and_correlate, Interaction, InteractionProtocol, MockCollaborator, PollConfig,
};
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::report::{AttackSurface, PageEntry};
use evocrawl::scope::Scope;

const ZERO_POLL: PollConfig = PollConfig {
    rounds: 3,
    interval: Duration::ZERO,
};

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

async fn scan(
    detector: Box<dyn Detector>,
    base: &str,
    param: &str,
    allow_destructive: bool,
) -> ScanReport {
    let seed = Url::parse(base).unwrap();
    let config = Arc::new(ScanConfig {
        scope: Scope::new(&seed, &[], &[], &[]),
        allow_destructive,
        destructive_blocklist: vec![],
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(usize::MAX)),
        budget_max: 0,
    });
    let identity = Arc::new(Identity::anonymous().unwrap());
    let mut registry = DetectorRegistry::new();
    registry.register(detector);
    run_scan(surface(base, param), registry, config, identity)
        .await
        .unwrap()
}

fn status(report: &ScanReport, family: &str) -> CapabilityStatus {
    report
        .family_coverage
        .iter()
        .find(|r| r.family == family)
        .unwrap()
        .status
}

/// XXE: a scripted collaborator hit on a planted `Locus::XmlBody` probe ⇒ Firm `xxe-oob` + Supported.
#[tokio::test]
async fn xxe_fires_on_collaborator_hit() {
    let server = common::FixtureServer::new().await;
    let collab = Arc::new(MockCollaborator::new("oast.example", 111));
    let pending = Arc::new(PendingRegistry::new());
    let detector = OobDetector::xxe(pending.clone(), Some(collab.clone()));

    let mut report = scan(Box::new(detector), &server.base_url(), "id", true).await;
    assert_eq!(report.findings.len(), 0, "no synchronous OOB finding");
    assert!(pending.pending_len() >= 1, "XML-body probe planted");

    let token = pending.pending_tokens().pop().unwrap();
    collab.push_interaction(Interaction {
        token,
        protocol: InteractionProtocol::Http,
        source: None,
        raw: "http".to_string(),
    });
    drain_and_correlate(&mut report, &pending, Some(collab.as_ref()), &ZERO_POLL)
        .await
        .unwrap();

    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].kind, "xxe-oob");
    assert_eq!(report.findings[0].cwe, Some(611));
    assert_eq!(report.findings[0].confidence, Confidence::Firm, "HTTP ⇒ Firm");
    assert_eq!(status(&report, "xxe-oob"), CapabilityStatus::Supported);
}

/// RFI: a minted remote-include on an include-prone param, correlated ⇒ Firm `rfi` CWE-98 + Supported.
#[tokio::test]
async fn rfi_fires_on_collaborator_hit() {
    let server = common::FixtureServer::new().await;
    let collab = Arc::new(MockCollaborator::new("oast.example", 222));
    let pending = Arc::new(PendingRegistry::new());
    let detector = OobDetector::rfi(pending.clone(), Some(collab.clone()));

    let mut report = scan(Box::new(detector), &server.base_url(), "page", false).await;
    assert!(
        pending.pending_len() >= 1,
        "RFI probe planted on an include-prone param"
    );
    let token = pending.pending_tokens().pop().unwrap();
    collab.push_interaction(Interaction {
        token,
        protocol: InteractionProtocol::Http,
        source: None,
        raw: "http".to_string(),
    });
    drain_and_correlate(&mut report, &pending, Some(collab.as_ref()), &ZERO_POLL)
        .await
        .unwrap();

    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].kind, "rfi");
    assert_eq!(report.findings[0].cwe, Some(98));
    assert_eq!(report.findings[0].confidence, Confidence::Firm);
    assert_eq!(status(&report, "rfi"), CapabilityStatus::Supported);
}

/// Firing negative control: XXE fired but no interaction ⇒ no finding + honest NotObserved.
#[tokio::test]
async fn xxe_no_interaction_is_not_observed() {
    let server = common::FixtureServer::new().await;
    let collab = Arc::new(MockCollaborator::new("oast.example", 333)); // empty inbox
    let pending = Arc::new(PendingRegistry::new());
    let detector = OobDetector::xxe(pending.clone(), Some(collab.clone()));
    let mut report = scan(Box::new(detector), &server.base_url(), "id", true).await;
    assert!(pending.pending_len() >= 1, "XML-body probe planted");
    drain_and_correlate(&mut report, &pending, Some(collab.as_ref()), &ZERO_POLL)
        .await
        .unwrap();
    assert_eq!(report.findings.len(), 0);
    assert_eq!(status(&report, "xxe-oob"), CapabilityStatus::NotObserved);
}

/// No collaborator ⇒ nothing planted ⇒ Unavailable (never PolicyBlocked / clean).
#[tokio::test]
async fn xxe_no_collaborator_is_unavailable() {
    let server = common::FixtureServer::new().await;
    let pending = Arc::new(PendingRegistry::new());
    let detector = OobDetector::xxe(pending.clone(), None);
    let mut report = scan(Box::new(detector), &server.base_url(), "id", true).await;
    assert_eq!(pending.pending_len(), 0, "no collaborator ⇒ nothing planted");
    drain_and_correlate(&mut report, &pending, None, &ZERO_POLL)
        .await
        .unwrap();
    assert_eq!(status(&report, "xxe-oob"), CapabilityStatus::Unavailable);
}

/// RFI probes ONLY include-/template-prone params: a plain `id` param is never planted ⇒ NotObserved.
#[tokio::test]
async fn rfi_ignores_non_include_param() {
    let server = common::FixtureServer::new().await;
    let collab = Arc::new(MockCollaborator::new("oast.example", 444));
    let pending = Arc::new(PendingRegistry::new());
    let detector = OobDetector::rfi(pending.clone(), Some(collab.clone()));
    let mut report = scan(Box::new(detector), &server.base_url(), "id", false).await;
    assert_eq!(pending.pending_len(), 0, "non-include param not probed");
    drain_and_correlate(&mut report, &pending, Some(collab.as_ref()), &ZERO_POLL)
        .await
        .unwrap();
    assert_eq!(report.findings.len(), 0);
    assert_eq!(status(&report, "rfi"), CapabilityStatus::NotObserved);
}

/// Locked v8 safety constraint (research/v8/PITFALLS.md, HIGH): an XML-body probe is a POST, and a
/// POST is method-gated. Without `allow_destructive`, NO read-classified bypass exists — the gate
/// denies every XXE send neutrally, so nothing is planted and nothing fires. XXE is opt-in behind
/// `--allow-destructive` by design; the one chokepoint is extended, never bypassed.
#[tokio::test]
async fn xxe_method_gated_without_allow_destructive() {
    let server = common::FixtureServer::new().await;
    let collab = Arc::new(MockCollaborator::new("oast.example", 555));
    let pending = Arc::new(PendingRegistry::new());
    let detector = OobDetector::xxe(pending.clone(), Some(collab.clone()));
    let mut report = scan(Box::new(detector), &server.base_url(), "id", false).await;
    assert_eq!(
        pending.pending_len(),
        0,
        "POST XML body denied by the method gate without allow_destructive ⇒ nothing planted"
    );
    drain_and_correlate(&mut report, &pending, Some(collab.as_ref()), &ZERO_POLL)
        .await
        .unwrap();
    assert_eq!(report.findings.len(), 0, "no XXE finding without allow_destructive");
    assert_eq!(
        status(&report, "xxe-oob"),
        CapabilityStatus::PolicyBlocked,
        "method-gated XXE reports the honest PolicyBlocked ([RT:M5]), never Supported/clean nor a misleading NotObserved"
    );
}
