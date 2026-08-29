//! v8.0 OAST foundation — net-free integration scaffold (P46, OAST-01/04/05, BUILD-15/16).
//!
//! Gated on `oast` (a default `cargo test` sees zero tests here → default build untouched). Runs:
//!   cargo test --features oast --test oast_scaffold
//!
//! Proves the P46 foundation end-to-end WITHOUT any family oracle or crypto: a `MockOobDetector`
//! fixture holding a shared `Arc<PendingRegistry>` drives the full **register-always → plant (through
//! the harness) → `Ok(vec![])` → drain → correlate/reconcile** lifecycle ([RT:M7]) against a
//! net-free `MockCollaborator`, exercising every canonical coverage mapping ([RT:M5]),
//! stale-token + dedup ([RT:H1]), the run_scan-byte-identical post-scan-attach contract, and the
//! oast-gated budget partition (no cross-family starvation).

#![cfg(feature = "oast")]

mod common;

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::AtomicUsize;
use std::sync::Arc;
use std::time::Duration;

use url::Url;

use evocrawl::capability::CapabilityStatus;
use evocrawl::detect::candidate::{Candidate, Locus};
use evocrawl::detect::findings::{Confidence, Finding, Severity};
use evocrawl::detect::harness::{Harness, HarnessError, Identity, ScanConfig};
use evocrawl::detect::inject::coverage::FamilyCoverage;
use evocrawl::detect::{run_scan, Detector, DetectorRegistry};
use evocrawl::oast::pending::{ConfidenceRule, PendingProbe, PendingRegistry};
use evocrawl::oast::{
    drain_and_correlate, Collaborator, Interaction, InteractionProtocol, MockCollaborator,
    PollConfig,
};
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::report::AttackSurface;
use evocrawl::scope::Scope;

/// A minimal OOB family detector fixture — the exact shape families 47–51 take. Registers its family
/// (register-always), plants a token-carrying probe THROUGH the harness in `run()`, records a pending
/// probe, and returns `Ok(vec![])` (no synchronous finding). The drain confirms it out of band.
struct MockOobDetector {
    pending: Arc<PendingRegistry>,
    collaborator: Arc<dyn Collaborator>,
    url: String,
}

impl MockOobDetector {
    fn new(pending: Arc<PendingRegistry>, collaborator: Arc<dyn Collaborator>, url: String) -> Self {
        pending.register_family("ssrf"); // register-always
        Self {
            pending,
            collaborator,
            url,
        }
    }
}

impl Detector for MockOobDetector {
    fn name(&self) -> &str {
        "ssrf"
    }

    fn candidates(&self, _surface: &AttackSurface) -> Vec<Candidate> {
        vec![Candidate {
            method: "GET".to_string(),
            url: self.url.clone(),
            locus: Locus::QueryParam("url".to_string()),
            endpoint_template: self.url.clone(),
        }]
    }

    fn run<'a>(
        &'a self,
        candidate: &'a Candidate,
        harness: &'a Harness,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<Vec<Finding>>> + Send + 'a>> {
        Box::pin(async move {
            // Mint a run-scoped token (sync, no net) and embed its callback host in the payload.
            let minted = self.collaborator.mint();
            let result = match harness.inject(candidate, &minted.host).await {
                Ok(r) => r,
                Err(
                    HarnessError::OutOfScope(_)
                    | HarnessError::MethodDenied { .. }
                    | HarnessError::DestructiveUrl(_)
                    | HarnessError::BudgetExhausted,
                ) => return Ok(Vec::new()),
                Err(HarnessError::Request(e)) => return Err(e),
            };
            // Record the pending probe keyed by the minted token; NO synchronous finding.
            self.pending.record(PendingProbe {
                token: minted.token,
                family: "ssrf".to_string(),
                kind: "ssrf".to_string(),
                severity: Severity::High,
                cwe: 918,
                // [RT:m3]: confidence decided at correlation time — HTTP Firm, DNS Tentative.
                confidence: ConfidenceRule::ByProtocol {
                    http: Confidence::Firm,
                    dns: Confidence::Tentative,
                },
                endpoint: candidate.endpoint_template.clone(),
                param: "url".to_string(),
                payload: minted.host,
                request: result.request,
                note: "ssrf: collaborator URL injected into forgery-prone parameter".to_string(),
            });
            Ok(Vec::new())
        })
    }

    fn family_coverage(&self) -> Vec<FamilyCoverage> {
        // Provisional row (the drain overwrites it by exact family match).
        vec![FamilyCoverage::new(
            "ssrf",
            CapabilityStatus::NotObserved,
            "provisional — awaiting out-of-band correlation".to_string(),
        )]
    }
}

fn scan_config(scope: Scope) -> Arc<ScanConfig> {
    Arc::new(ScanConfig {
        scope,
        allow_destructive: false,
        destructive_blocklist: vec![],
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(100)),
        budget_max: 100,
    })
}

/// Build the surface + registry + run the synchronous scan with a `MockOobDetector`, returning the
/// report + the shared pending registry (post-scan, pre-drain).
async fn scan_with_oob(
    collaborator: Arc<dyn Collaborator>,
    server_base: &str,
) -> (evocrawl::detect::ScanReport, Arc<PendingRegistry>) {
    let url = format!("{server_base}/echo?url=x");
    let seed = Url::parse(server_base).unwrap();
    let scope = Scope::new(&seed, &[], &[], &[]);
    let config = scan_config(scope);
    let identity = Arc::new(Identity::anonymous().unwrap());

    let pending = Arc::new(PendingRegistry::new());
    let mut registry = DetectorRegistry::new();
    registry.register(Box::new(MockOobDetector::new(
        pending.clone(),
        collaborator,
        url,
    )));

    let surface = minimal_surface(server_base);
    let report = run_scan(surface, registry, config, identity).await.unwrap();
    (report, pending)
}


/// A minimal in-scope AttackSurface (no forms/endpoints); the MockOobDetector supplies its own
/// candidate, so only `seed` matters for scope + report.
fn minimal_surface(seed: &str) -> AttackSurface {
    use evocrawl::crawl::StopReason;
    AttackSurface {
        seed: seed.to_string(),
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
    }
}
const ZERO_POLL: PollConfig = PollConfig {
    rounds: 3,
    interval: Duration::ZERO,
};

fn family_status(report: &evocrawl::detect::ScanReport, family: &str) -> CapabilityStatus {
    report
        .family_coverage
        .iter()
        .find(|r| r.family == family)
        .unwrap_or_else(|| panic!("family {family} present in coverage table"))
        .status
}

/// [RT:M7] leg 1 — a correlated out-of-band interaction ⇒ a Firm `Finding` + `Supported` coverage.
/// Also proves run_scan is byte-identical (the finding comes ONLY from the drain, not run_scan).
#[tokio::test]
async fn lifecycle_hit_yields_finding_and_supported() {
    let server = common::FixtureServer::new().await;
    let collab = Arc::new(MockCollaborator::new("oast.example", 42));
    let (mut report, pending) = scan_with_oob(collab.clone(), &server.base_url()).await;

    // run_scan produced NO finding (OOB is confirmed out of band) but planted one pending probe.
    assert_eq!(report.findings.len(), 0, "run_scan emits no synchronous OOB finding");
    assert_eq!(pending.pending_len(), 1, "one probe planted through the harness");
    assert_eq!(
        family_status(&report, "ssrf"),
        CapabilityStatus::NotObserved,
        "provisional coverage before the drain"
    );

    // Script the collaborator to have observed an HTTP callback for the planted token.
    let token = pending.pending_tokens().pop().unwrap();
    collab.push_interaction(Interaction {
        token: token.clone(),
        protocol: InteractionProtocol::Http,
        source: Some("203.0.113.7".to_string()),
        raw: format!("GET /{token}"),
    });

    drain_and_correlate(&mut report, &pending, Some(collab.as_ref()), &ZERO_POLL)
        .await
        .unwrap();

    assert_eq!(report.findings.len(), 1, "the drain correlated one finding");
    let f = &report.findings[0];
    assert_eq!(f.kind, "ssrf");
    assert_eq!(f.cwe, Some(918));
    assert_eq!(f.confidence, Confidence::Firm, "HTTP interaction ⇒ Firm ([RT:m3])");
    assert!(f.evidence.contains("out-of-band http interaction"));
    assert_eq!(family_status(&report, "ssrf"), CapabilityStatus::Supported);
    assert_eq!(pending.pending_len(), 0, "correlated probe removed (dedup)");
}

/// [RT:m3] a DNS-only interaction ⇒ Tentative (confidence set at correlation time, never upgraded).
#[tokio::test]
async fn dns_only_interaction_is_tentative() {
    let server = common::FixtureServer::new().await;
    let collab = Arc::new(MockCollaborator::new("oast.example", 7));
    let (mut report, pending) = scan_with_oob(collab.clone(), &server.base_url()).await;
    let token = pending.pending_tokens().pop().unwrap();
    collab.push_interaction(Interaction {
        token,
        protocol: InteractionProtocol::Dns,
        source: None,
        raw: "DNS A".to_string(),
    });
    drain_and_correlate(&mut report, &pending, Some(collab.as_ref()), &ZERO_POLL)
        .await
        .unwrap();
    assert_eq!(report.findings[0].confidence, Confidence::Tentative);
    assert_eq!(family_status(&report, "ssrf"), CapabilityStatus::Supported);
}

/// [RT:M7] leg 2 — fired but no interaction ⇒ NO finding + honest `NotObserved` (never clean).
#[tokio::test]
async fn lifecycle_no_interaction_is_not_observed() {
    let server = common::FixtureServer::new().await;
    let collab = Arc::new(MockCollaborator::new("oast.example", 1)); // empty inbox
    let (mut report, pending) = scan_with_oob(collab.clone(), &server.base_url()).await;
    drain_and_correlate(&mut report, &pending, Some(collab.as_ref()), &ZERO_POLL)
        .await
        .unwrap();
    assert_eq!(report.findings.len(), 0, "no interaction ⇒ no finding");
    assert_eq!(
        family_status(&report, "ssrf"),
        CapabilityStatus::NotObserved,
        "planted-no-hit ⇒ NotObserved, never a silent clean"
    );
}

/// [RT:M5] leg 3 — no collaborator ⇒ `Unavailable` (NEVER `PolicyBlocked`, never omitted, never clean).
#[tokio::test]
async fn lifecycle_no_collaborator_is_unavailable() {
    let server = common::FixtureServer::new().await;
    let collab = Arc::new(MockCollaborator::new("oast.example", 2));
    let (mut report, pending) = scan_with_oob(collab, &server.base_url()).await;
    // None collaborator (the P46 CLI default: no client yet).
    drain_and_correlate(&mut report, &pending, None, &ZERO_POLL)
        .await
        .unwrap();
    let status = family_status(&report, "ssrf");
    assert_eq!(status, CapabilityStatus::Unavailable);
    assert_ne!(status, CapabilityStatus::PolicyBlocked, "[RT:M5] never PolicyBlocked");
}

/// An `Unavailable`-status collaborator maps the same as no collaborator ([RT:M5]).
#[tokio::test]
async fn unavailable_collaborator_is_unavailable() {
    let server = common::FixtureServer::new().await;
    let collab = Arc::new(MockCollaborator::new("oast.example", 3).unavailable());
    let (mut report, pending) = scan_with_oob(collab.clone(), &server.base_url()).await;
    drain_and_correlate(&mut report, &pending, Some(collab.as_ref()), &ZERO_POLL)
        .await
        .unwrap();
    assert_eq!(family_status(&report, "ssrf"), CapabilityStatus::Unavailable);
}

/// [RT:H1] a stale (wrong-run) interaction never correlates; a duplicate interaction reports once.
#[tokio::test]
async fn stale_token_ignored_and_duplicate_deduped() {
    let server = common::FixtureServer::new().await;
    let collab = Arc::new(MockCollaborator::new("oast.example", 9));
    let (mut report, pending) = scan_with_oob(collab.clone(), &server.base_url()).await;
    let token = pending.pending_tokens().pop().unwrap();
    // A stale token from another run + TWO copies of the real token.
    collab.push_interaction(Interaction {
        token: "stale-prior-run-token".to_string(),
        protocol: InteractionProtocol::Http,
        source: None,
        raw: "stale".to_string(),
    });
    collab.push_interaction(Interaction {
        token: token.clone(),
        protocol: InteractionProtocol::Http,
        source: None,
        raw: "hit-1".to_string(),
    });
    collab.push_interaction(Interaction {
        token,
        protocol: InteractionProtocol::Http,
        source: None,
        raw: "hit-2 duplicate".to_string(),
    });
    drain_and_correlate(&mut report, &pending, Some(collab.as_ref()), &ZERO_POLL)
        .await
        .unwrap();
    assert_eq!(
        report.findings.len(),
        1,
        "stale token ignored; duplicate deduped ⇒ exactly one finding"
    );
}

/// SC5 — the oast-gated budget partition: exhausting a v8 family leaves the v7 families intact
/// (no cross-family starvation); the v8 family names exist as reserved partitions.
#[test]
fn oast_budget_partitions_do_not_starve_v7_families() {
    use evocrawl::detect::inject::budget::{FamilyBudgets, OAST_FAMILIES};
    let budgets = FamilyBudgets::new(4);
    // Every v8 family has a reserved partition.
    for fam in OAST_FAMILIES {
        assert!(
            budgets.for_family(fam).is_some(),
            "v8 family {fam} has a reserved partition under oast"
        );
    }
    // Exhaust the `ssrf` partition.
    let ssrf = budgets.for_family("ssrf").unwrap();
    for _ in 0..4 {
        assert!(ssrf.try_spend_one().is_ok());
    }
    assert!(ssrf.try_spend_one().is_err(), "ssrf partition exhausted");
    // The v7 `sqli` and the v8 `sqli-blind-time` partitions are untouched.
    assert_eq!(budgets.for_family("sqli").unwrap().remaining(), 4);
    assert_eq!(budgets.for_family("sqli-blind-time").unwrap().remaining(), 4);
}
