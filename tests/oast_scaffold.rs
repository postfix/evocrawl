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
use evocrawl::oast::pending::{ConfidenceRule, PendingProbe, PendingRegistry, Unprobed};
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
            // like the real detector: a probe is recorded whenever its request may have left, also when
            // the answer never came (a slow or loaded target), and an input left out is recorded as such
            let (result, sent) = harness.inject_recorded(candidate, &minted.host).await;
            let (request, failed) = match result {
                Ok(r) => (r.request, None),
                Err(HarnessError::OutOfScope(_)) => {
                    self.pending.note_unprobed("ssrf", &candidate.endpoint_template, Unprobed::OutOfScope);
                    return Ok(Vec::new());
                }
                Err(HarnessError::BudgetExhausted) => {
                    self.pending.note_unprobed("ssrf", &candidate.endpoint_template, Unprobed::RequestBudget);
                    return Ok(Vec::new());
                }
                Err(HarnessError::MethodDenied { .. } | HarnessError::DestructiveUrl(_)) => return Ok(Vec::new()),
                Err(HarnessError::Request(e)) => match sent {
                    Some(request) => (request, Some(e)),
                    None => {
                        self.pending.note_unprobed("ssrf", &candidate.endpoint_template, Unprobed::NotBuilt);
                        return Err(e);
                    }
                },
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
                request,
                note: "ssrf: collaborator URL injected into forgery-prone parameter".to_string(),
            });
            match failed {
                Some(e) => Err(e),
                None => Ok(Vec::new()),
            }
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

// ── a failed poll does not end the scan ────────────────────────────────────────────────────────

/// A collaborator whose polls follow a script: `Some(interactions)` succeeds, `None` fails with an
/// error text that names a URL with a secret (as the HTTP client's error does).
struct Scripted {
    inner: MockCollaborator,
    script: std::sync::Mutex<std::collections::VecDeque<Option<Vec<Interaction>>>>,
    polls: AtomicUsize,
    /// What `undecodable` reports: cumulative, like the real client's count (entries it could not read).
    skipped: AtomicUsize,
    /// Entries each poll adds to `skipped`.
    skip_per_poll: AtomicUsize,
    /// Entries the next poll adds to `skipped`, once (a server hands each entry out once).
    skip_once: AtomicUsize,
}

impl Scripted {
    fn new(seed: u64) -> Self {
        Self { inner: MockCollaborator::new("oast.example", seed), script: Default::default(), polls: AtomicUsize::new(0), skipped: AtomicUsize::new(0), skip_per_poll: AtomicUsize::new(0), skip_once: AtomicUsize::new(0) }
    }
    fn script(&self, rounds: Vec<Option<Vec<Interaction>>>) {
        *self.script.lock().unwrap() = rounds.into();
    }
}

impl Collaborator for Scripted {
    fn domain(&self) -> &str {
        self.inner.domain()
    }
    fn mint(&self) -> evocrawl::oast::MintedToken {
        self.inner.mint()
    }
    fn register<'a>(&'a self) -> Pin<Box<dyn Future<Output = anyhow::Result<()>> + Send + 'a>> {
        self.inner.register()
    }
    fn poll<'a>(&'a self) -> Pin<Box<dyn Future<Output = anyhow::Result<Vec<Interaction>>> + Send + 'a>> {
        Box::pin(async move {
            self.polls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.skipped.fetch_add(self.skip_per_poll.load(std::sync::atomic::Ordering::SeqCst), std::sync::atomic::Ordering::SeqCst);
            self.skipped.fetch_add(self.skip_once.swap(0, std::sync::atomic::Ordering::SeqCst), std::sync::atomic::Ordering::SeqCst);
            match self.script.lock().unwrap().pop_front().flatten() {
                Some(found) => Ok(found),
                None => Err(anyhow::anyhow!("error sending request for url (https://collab.example/poll?id=x&secret=s3cret)")),
            }
        })
    }
    fn deregister<'a>(&'a self) -> Pin<Box<dyn Future<Output = anyhow::Result<()>> + Send + 'a>> {
        self.inner.deregister()
    }
    fn undecodable(&self) -> usize {
        self.skipped.load(std::sync::atomic::Ordering::SeqCst)
    }
    fn status(&self) -> CapabilityStatus {
        self.inner.status()
    }
}

fn earlier_finding() -> Finding {
    Finding {
        kind: "earlier".to_string(),
        severity: Severity::High,
        confidence: Confidence::Firm,
        cwe: Some(79),
        endpoint: "http://fixture.invalid/e".to_string(),
        param: "q".to_string(),
        payload: "p".to_string(),
        evidence: "e".to_string(),
        request: evocrawl::detect::findings::ReproducibleRequest {
            method: "GET".to_string(),
            url: "http://fixture.invalid/e".to_string(),
            headers: Vec::new(),
            curl: "curl http://fixture.invalid/e".to_string(),
            body: None,
        },
    }
}

fn http_hit(token: &str) -> Interaction {
    Interaction { token: token.to_string(), protocol: InteractionProtocol::Http, source: None, raw: "hit".to_string() }
}

fn dns_hit(token: &str) -> Interaction {
    Interaction { token: token.to_string(), protocol: InteractionProtocol::Dns, source: None, raw: "lookup".to_string() }
}

fn note_of(report: &evocrawl::detect::ScanReport, family: &str) -> String {
    report.family_coverage.iter().find(|r| r.family == family).unwrap().note.clone()
}

/// Every poll fails: the drain still returns, the findings of the scan stay, and the coverage says
/// that the result is unknown, never that nothing was observed.
#[tokio::test]
async fn polls_that_all_fail_keep_the_report_and_say_the_result_is_unknown() {
    let server = common::FixtureServer::new().await;
    let collab = Arc::new(Scripted::new(21));
    let (mut report, pending) = scan_with_oob(collab.clone(), &server.base_url()).await;
    report.findings.push(earlier_finding());
    collab.script(vec![None, None, None]);
    drain_and_correlate(&mut report, &pending, Some(collab.as_ref()), &ZERO_POLL).await.expect("a failed poll is not an error of the scan");
    assert_eq!(collab.polls.load(std::sync::atomic::Ordering::SeqCst), 3, "every round polled");
    assert_eq!(report.findings.len(), 1, "the earlier finding is kept");
    assert_eq!(family_status(&report, "ssrf"), CapabilityStatus::Unavailable);
    let note = note_of(&report, "ssrf");
    assert!(note.contains("unknown") && note.contains("failed"), "the note: {note}");
}

/// One failed poll between two good ones loses no hit; the note says that a poll failed.
#[tokio::test]
async fn one_failed_poll_between_two_good_ones_loses_no_hit() {
    let server = common::FixtureServer::new().await;
    let collab = Arc::new(Scripted::new(22));
    let (mut report, pending) = scan_with_oob(collab.clone(), &server.base_url()).await;
    let token = pending.pending_tokens().pop().unwrap();
    collab.script(vec![Some(Vec::new()), None, Some(vec![http_hit(&token)])]);
    drain_and_correlate(&mut report, &pending, Some(collab.as_ref()), &ZERO_POLL).await.unwrap();
    assert_eq!(report.findings.len(), 1, "the hit after the failed poll is kept");
    assert_eq!(family_status(&report, "ssrf"), CapabilityStatus::Supported);
}

/// Some polls failed and none saw a hit: the result is `NotObserved`, and the note says that a poll failed.
#[tokio::test]
async fn a_failed_poll_among_good_ones_is_named_in_the_note() {
    let server = common::FixtureServer::new().await;
    let collab = Arc::new(Scripted::new(23));
    let (mut report, pending) = scan_with_oob(collab.clone(), &server.base_url()).await;
    collab.script(vec![Some(Vec::new()), None, Some(Vec::new())]);
    drain_and_correlate(&mut report, &pending, Some(collab.as_ref()), &ZERO_POLL).await.unwrap();
    assert_eq!(family_status(&report, "ssrf"), CapabilityStatus::NotObserved);
    assert!(note_of(&report, "ssrf").contains("1 of 3 polls failed"), "the note: {}", note_of(&report, "ssrf"));
}

/// No round was polled at all (a window of zero rounds) with a probe still pending: unknown as well.
#[tokio::test]
async fn a_window_with_no_poll_does_not_report_nothing_observed() {
    let server = common::FixtureServer::new().await;
    let collab = Arc::new(MockCollaborator::new("oast.example", 24));
    let (mut report, pending) = scan_with_oob(collab.clone(), &server.base_url()).await;
    let none = PollConfig { rounds: 0, interval: Duration::ZERO };
    drain_and_correlate(&mut report, &pending, Some(collab.as_ref()), &none).await.unwrap();
    assert_eq!(family_status(&report, "ssrf"), CapabilityStatus::Unavailable);
}

// ── a hostile or broken interactsh collaborator never loses the report ─────────────────────────

#[cfg(feature = "oast-interactsh")]
mod hostile {
    use super::*;
    use evocrawl::oast::InteractshClient;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// What the fake collaborator does with every request.
    #[derive(Clone, Copy)]
    pub enum Behaviour {
        /// Accepts the request and never answers.
        Silent,
        /// Sends the headers and a part of the body, then stalls.
        StallInBody,
        /// Sends the body one byte at a time.
        Trickle,
        /// Answers 302 to somewhere else.
        Redirect,
        /// Promises 1000 bytes, sends a few and closes.
        CloseInBody,
        /// Promises 5 bytes and sends more (the client reads 5).
        ShortLength,
        /// A well-formed 200 with this JSON body.
        Answer(&'static str),
    }

    pub async fn collaborator(behaviour: Behaviour) -> u16 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let _ = stream.read(&mut buf).await;
                    let head = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n";
                    match behaviour {
                        Behaviour::Silent => std::future::pending::<()>().await,
                        Behaviour::StallInBody => {
                            let _ = stream.write_all(format!("{head}Content-Length: 1000\r\n\r\n{{\"da").as_bytes()).await;
                            std::future::pending::<()>().await
                        }
                        Behaviour::Trickle => {
                            let _ = stream.write_all(format!("{head}Content-Length: 1000\r\n\r\n").as_bytes()).await;
                            loop {
                                if stream.write_all(b" ").await.is_err() {
                                    return;
                                }
                                tokio::time::sleep(Duration::from_millis(50)).await;
                            }
                        }
                        Behaviour::Redirect => {
                            let _ = stream.write_all(b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                        }
                        Behaviour::CloseInBody => {
                            let _ = stream.write_all(format!("{head}Content-Length: 1000\r\n\r\n{{\"da").as_bytes()).await;
                        }
                        Behaviour::ShortLength => {
                            let _ = stream.write_all(format!("{head}Content-Length: 5\r\n\r\n{{\"data\":[]}}").as_bytes()).await;
                        }
                        Behaviour::Answer(body) => {
                            let _ = stream.write_all(format!("{head}Content-Length: {}\r\n\r\n{body}", body.len()).as_bytes()).await;
                        }
                    }
                    let _ = stream.shutdown().await;
                });
            }
        });
        port
    }

    /// A client whose limit is long enough for a loaded machine: for the servers that do answer.
    pub fn client(port: u16, seed: u64) -> Arc<InteractshClient> {
        client_with_limit(port, seed, Duration::from_secs(20))
    }

    /// A client with a short total limit, for the servers that never finish an answer. The limit only has
    /// to fire, and a loaded machine fires it later at worst, so the tests wait for it, not race it.
    pub fn client_with_limit(port: u16, seed: u64, limit: Duration) -> Arc<InteractshClient> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        Arc::new(InteractshClient::with_limits(&format!("http://127.0.0.1:{port}"), None, seed, limit, limit).unwrap())
    }
}

#[cfg(feature = "oast-interactsh")]
const TWO_POLLS: PollConfig = PollConfig { rounds: 2, interval: Duration::ZERO };

/// Whatever the collaborator does, the drain returns in bounded time, the earlier findings stay and the
/// coverage says that the result is unknown (never "nothing observed").
#[cfg(feature = "oast-interactsh")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hostile_collaborator_gives_a_report_and_unknown_coverage() {
    use hostile::Behaviour::*;
    let cases: [(&str, hostile::Behaviour); 9] = [
        ("silent", Silent),
        ("stall in body", StallInBody),
        ("one byte at a time", Trickle),
        ("redirect", Redirect),
        ("closes in the body", CloseInBody),
        ("wrong content length", ShortLength),
        ("empty object", Answer("{}")),
        ("error object", Answer(r#"{"error":"x"}"#)),
        ("entries that cannot be read", Answer(r#"{"data":["AAAA"],"aes_key":"AAAA"}"#)),
    ];
    let server = common::FixtureServer::new().await;
    // one task per case: each client generates its own RSA key, which is slow in a debug build
    let mut tasks = tokio::task::JoinSet::new();
    for (n, (name, behaviour)) in cases.into_iter().enumerate() {
        let base = server.base_url();
        tasks.spawn(async move {
            let port = hostile::collaborator(behaviour).await;
            // the RSA key of each client is generated off the runtime: nine generations in a row would
            // otherwise hold every worker, the fixture server with them, and the request of the scan
            // would time out under load
            let seed = 40 + n as u64;
            let collab = tokio::task::spawn_blocking(move || hostile::client_with_limit(port, seed, Duration::from_secs(1))).await.unwrap();
            let (mut report, pending) = scan_with_oob(collab.clone(), &base).await;
            report.findings.push(earlier_finding());
            let drained = tokio::time::timeout(Duration::from_secs(60), drain_and_correlate(&mut report, &pending, Some(collab.as_ref()), &TWO_POLLS)).await;
            assert!(drained.is_ok(), "{name}: the drain did not end");
            drained.unwrap().unwrap();
            assert_eq!(report.findings.len(), 1, "{name}: the earlier finding is kept");
            assert_eq!(family_status(&report, "ssrf"), CapabilityStatus::Unavailable, "{name}: {}", note_of(&report, "ssrf"));
        });
    }
    while let Some(done) = tasks.join_next().await {
        done.unwrap();
    }
}

/// What a real interactsh server answers when nothing was observed stays `NotObserved`.
#[cfg(feature = "oast-interactsh")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_quiet_collaborator_leaves_the_family_not_observed() {
    use hostile::Behaviour::Answer;
    let server = common::FixtureServer::new().await;
    let mut tasks = tokio::task::JoinSet::new();
    for (n, body) in [r#"{"data":[],"extra":[],"aes_key":"AAAA"}"#, r#"{"data":null,"extra":null,"aes_key":""}"#, r#"{"data":[]}"#, r#"{"aes_key":"AAAA"}"#].into_iter().enumerate() {
        let base = server.base_url();
        tasks.spawn(async move {
            let collab = hostile::client(hostile::collaborator(Answer(body)).await, 60 + n as u64);
            let (mut report, pending) = scan_with_oob(collab.clone(), &base).await;
            drain_and_correlate(&mut report, &pending, Some(collab.as_ref()), &ZERO_POLL).await.unwrap();
            assert_eq!(family_status(&report, "ssrf"), CapabilityStatus::NotObserved, "{body}: {}", note_of(&report, "ssrf"));
        });
    }
    while let Some(done) = tasks.join_next().await {
        done.unwrap();
    }
}

/// Entries that could not be read are named in the note, and with no hit the family is unknown: a
/// callback may have been among them, so it is never "nothing observed".
#[tokio::test]
async fn entries_that_could_not_be_read_make_the_family_unknown_and_are_named() {
    let server = common::FixtureServer::new().await;
    let collab = Arc::new(Scripted::new(26));
    let (mut report, pending) = scan_with_oob(collab.clone(), &server.base_url()).await;
    collab.script(vec![Some(Vec::new()), Some(Vec::new()), Some(Vec::new())]);
    collab.skip_per_poll.store(1, std::sync::atomic::Ordering::SeqCst);
    drain_and_correlate(&mut report, &pending, Some(collab.as_ref()), &ZERO_POLL).await.unwrap();
    assert_eq!(family_status(&report, "ssrf"), CapabilityStatus::Unavailable);
    let note = note_of(&report, "ssrf");
    assert!(note.contains("3 entries") && !note.contains("no out-of-band interaction observed"), "the note: {note}");
}

/// One answer with unreadable entries, then only empty answers (the server hands each entry out once):
/// the family is still unknown, although every later poll succeeded.
#[tokio::test]
async fn one_unreadable_answer_then_empty_answers_is_still_unknown() {
    let server = common::FixtureServer::new().await;
    let collab = Arc::new(Scripted::new(29));
    let (mut report, pending) = scan_with_oob(collab.clone(), &server.base_url()).await;
    collab.script(vec![Some(Vec::new()), Some(Vec::new()), Some(Vec::new())]);
    collab.skip_once.store(2, std::sync::atomic::Ordering::SeqCst);
    drain_and_correlate(&mut report, &pending, Some(collab.as_ref()), &ZERO_POLL).await.unwrap();
    assert_eq!(family_status(&report, "ssrf"), CapabilityStatus::Unavailable);
    assert!(!note_of(&report, "ssrf").contains("no out-of-band interaction observed"), "the note: {}", note_of(&report, "ssrf"));
}

/// The count of the collaborator is cumulative; a drain names only what its own polls skipped, so a
/// second drain in the same process does not name the entries of the first.
#[tokio::test]
async fn a_drain_does_not_name_entries_skipped_before_it() {
    let server = common::FixtureServer::new().await;
    let collab = Arc::new(Scripted::new(27));
    let (mut report, pending) = scan_with_oob(collab.clone(), &server.base_url()).await;
    collab.script(vec![Some(Vec::new()), Some(Vec::new()), Some(Vec::new())]);
    collab.skipped.store(5, std::sync::atomic::Ordering::SeqCst); // skipped by an earlier drain
    drain_and_correlate(&mut report, &pending, Some(collab.as_ref()), &ZERO_POLL).await.unwrap();
    assert!(!note_of(&report, "ssrf").contains("entries"), "the note: {}", note_of(&report, "ssrf"));
}

/// The count of the collaborator is cumulative over its life; two drains on one collaborator each name
/// only the entries their own polls skipped.
#[tokio::test]
async fn two_drains_on_one_collaborator_name_their_own_skipped_entries() {
    let server = common::FixtureServer::new().await;
    let collab = Arc::new(Scripted::new(28));
    collab.skip_per_poll.store(1, std::sync::atomic::Ordering::SeqCst);
    for _ in 0..2 {
        let (mut report, pending) = scan_with_oob(collab.clone(), &server.base_url()).await;
        collab.script(vec![Some(Vec::new()), Some(Vec::new()), Some(Vec::new())]);
        drain_and_correlate(&mut report, &pending, Some(collab.as_ref()), &ZERO_POLL).await.unwrap();
        let note = note_of(&report, "ssrf");
        assert!(note.contains("3 entries") && !note.contains("6 entries"), "the note: {note}");
    }
    assert_eq!(collab.undecodable(), 6, "the count itself stays cumulative");
}

#[cfg(feature = "oast-interactsh")]
mod older_server {
    use super::*;
    use aes::cipher::{generic_array::GenericArray, BlockEncrypt, KeyInit};
    use base64::Engine as _;
    use rsa::pkcs8::DecodePublicKey;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// `base64(IV || AES-256-CFB128(json))`, the format of interactsh servers up to v1.2.4.
    fn cfb_entry(key: &[u8; 32], iv: &[u8; 16], json: &str) -> String {
        let cipher = aes::Aes256::new(key.into());
        let (mut prev, mut out) = (*iv, iv.to_vec());
        for chunk in json.as_bytes().chunks(16) {
            let mut block = GenericArray::clone_from_slice(&prev);
            cipher.encrypt_block(&mut block);
            let enc: Vec<u8> = chunk.iter().zip(block.iter()).map(|(p, k)| p ^ k).collect();
            prev = [0u8; 16];
            prev[..enc.len()].copy_from_slice(&enc);
            out.extend_from_slice(&enc);
        }
        base64::engine::general_purpose::STANDARD.encode(&out)
    }

    /// A collaborator of the older kind: it keeps the public key sent at registration and answers a poll
    /// with one callback entry encrypted in AES-CFB.
    pub async fn collaborator(once: bool) -> u16 {
        let public_key: Arc<std::sync::Mutex<Option<String>>> = Arc::default();
        let answered: Arc<std::sync::atomic::AtomicBool> = Arc::default();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let public_key = public_key.clone();
                let answered = answered.clone();
                tokio::spawn(async move {
                    let mut request = Vec::new();
                    let mut buf = vec![0u8; 16384];
                    while !String::from_utf8_lossy(&request).contains("\r\n\r\n") {
                        let n = stream.read(&mut buf).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        request.extend_from_slice(&buf[..n]);
                    }
                    let text = String::from_utf8_lossy(&request).into_owned();
                    let (head, mut body) = text.split_once("\r\n\r\n").map(|(h, b)| (h.to_string(), b.to_string())).unwrap();
                    let wanted: usize = head.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse().unwrap())).unwrap_or(0);
                    while body.len() < wanted {
                        let n = stream.read(&mut buf).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        body.push_str(&String::from_utf8_lossy(&buf[..n]));
                    }
                    let answer = if head.starts_with("POST /register") {
                        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
                        *public_key.lock().unwrap() = v["public-key"].as_str().map(str::to_owned);
                        r#"{"message":"registration successful"}"#.to_string()
                    } else if head.starts_with("GET /poll") && once && answered.swap(true, std::sync::atomic::Ordering::SeqCst) {
                        // the entry was handed out with the first answer; a server hands each out once
                        r#"{"data":[],"extra":[],"aes_key":"AAAA"}"#.to_string()
                    } else if head.starts_with("GET /poll") {
                        let pem = base64::engine::general_purpose::STANDARD.decode(public_key.lock().unwrap().clone().unwrap()).unwrap();
                        let pub_key = rsa::RsaPublicKey::from_public_key_pem(std::str::from_utf8(&pem).unwrap()).unwrap();
                        let (key, iv) = ([0x42u8; 32], [0x07u8; 16]);
                        let json = r#"{"protocol":"http","unique-id":"abc123label","remote-address":"203.0.113.9","raw-request":"GET / HTTP/1.1"}"#;
                        let wrapped = pub_key.encrypt(&mut rsa::rand_core::OsRng, rsa::Oaep::new::<sha2::Sha256>(), &key).unwrap();
                        serde_json::json!({
                            "data": [cfb_entry(&key, &iv, json)],
                            "aes_key": base64::engine::general_purpose::STANDARD.encode(&wrapped),
                        })
                        .to_string()
                    } else {
                        "{}".to_string()
                    };
                    let reply = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}", answer.len());
                    let _ = stream.write_all(reply.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        port
    }
}

/// A callback that arrives encrypted in the older AES-CFB format cannot be read. That is a failed poll:
/// the earlier findings stay, the coverage is not "nothing observed", and its note names the likely cause.
#[cfg(feature = "oast-interactsh")]
#[tokio::test]
async fn an_older_servers_cfb_entries_give_unknown_coverage_and_a_hint() {
    use evocrawl::oast::Collaborator as _;
    let server = common::FixtureServer::new().await;
    let collab = hostile::client(older_server::collaborator(false).await, 70);
    collab.register().await.unwrap();
    let (mut report, pending) = scan_with_oob(collab.clone(), &server.base_url()).await;
    report.findings.push(earlier_finding());
    drain_and_correlate(&mut report, &pending, Some(collab.as_ref()), &ZERO_POLL).await.unwrap();
    assert_eq!(report.findings.len(), 1, "the earlier finding is kept");
    assert_eq!(family_status(&report, "ssrf"), CapabilityStatus::Unavailable);
    let note = note_of(&report, "ssrf");
    assert!(note.contains("older interactsh server"), "the note: {note}");
}

/// The same older server, but it hands the entry out with the first answer only and answers `[]` after:
/// the later polls succeed, and the family is still unknown, not "nothing observed".
#[cfg(feature = "oast-interactsh")]
#[tokio::test]
async fn an_older_server_that_hands_the_entry_out_once_still_gives_unknown_coverage() {
    use evocrawl::oast::Collaborator as _;
    let server = common::FixtureServer::new().await;
    let collab = hostile::client(older_server::collaborator(true).await, 71);
    collab.register().await.unwrap();
    let (mut report, pending) = scan_with_oob(collab.clone(), &server.base_url()).await;
    drain_and_correlate(&mut report, &pending, Some(collab.as_ref()), &ZERO_POLL).await.unwrap();
    assert_eq!(family_status(&report, "ssrf"), CapabilityStatus::Unavailable);
    let note = note_of(&report, "ssrf");
    assert!(note.contains("older interactsh server") && !note.contains("no out-of-band interaction observed"), "the note: {note}");
}

// ── a DNS lookup comes before the HTTP request it belongs to ──────────────────────────────────

/// A client that fetches `http://<token>.<domain>/` resolves the name first. The HTTP request of a
/// later poll raises the one finding to Firm, as `pending.rs` promises for an HTTP callback.
#[tokio::test]
async fn a_dns_lookup_then_the_http_request_gives_one_firm_finding() {
    let server = common::FixtureServer::new().await;
    let collab = Arc::new(Scripted::new(61));
    let (mut report, pending) = scan_with_oob(collab.clone(), &server.base_url()).await;
    let token = pending.pending_tokens().pop().unwrap();
    collab.script(vec![Some(vec![dns_hit(&token)]), Some(vec![http_hit(&token)]), Some(Vec::new())]);
    drain_and_correlate(&mut report, &pending, Some(collab.as_ref()), &ZERO_POLL).await.unwrap();
    assert_eq!(report.findings.len(), 1, "still one finding");
    assert_eq!(report.findings[0].confidence, Confidence::Firm);
    assert_eq!(family_status(&report, "ssrf"), CapabilityStatus::Supported);
}

/// A DNS lookup alone stays Tentative, and the drain keeps polling for the HTTP request that may
/// follow (all rounds are used).
#[tokio::test]
async fn a_dns_hit_alone_stays_tentative_and_polling_goes_on() {
    let server = common::FixtureServer::new().await;
    let collab = Arc::new(Scripted::new(62));
    let (mut report, pending) = scan_with_oob(collab.clone(), &server.base_url()).await;
    let token = pending.pending_tokens().pop().unwrap();
    collab.script(vec![Some(vec![dns_hit(&token)]), Some(Vec::new()), Some(Vec::new())]);
    drain_and_correlate(&mut report, &pending, Some(collab.as_ref()), &ZERO_POLL).await.unwrap();
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].confidence, Confidence::Tentative);
    assert_eq!(collab.polls.load(std::sync::atomic::Ordering::SeqCst), 3, "polling went on after the DNS-only hit");
}


// ── why a_hostile_collaborator_gives_a_report_and_unknown_coverage failed once under load ──
//
// The cause, found by reading: the fixture detector returned at the first request error without
// recording its probe, while the real detector records a probe whenever the request may have left. Under
// load (nine RSA key generations blocking the four workers that also run the fixture server) the request
// to the fixture timed out, no probe was planted, and the drain read "no injectable loci observed". The
// keys are now generated off the runtime, and this test makes the cause deterministic: the fixture
// detector plants its probe whenever its request fails (here a refused connection). Whether the real
// detector does depends on whether the request may have left: see `tests/blind_oob.rs`.

#[tokio::test]
async fn the_fixture_detector_plants_its_probe_when_its_request_is_refused() {
    let collab = Arc::new(MockCollaborator::new("oast.example", 70));
    let (_report, pending) = scan_with_oob(collab, "http://127.0.0.1:1").await;
    assert_eq!(pending.pending_len(), 1, "the probe of the failed request is recorded");
}

/// A collaborator that answers the DNS lookup of the token at the first poll and its HTTP request only
/// once `pause` has passed since then.
struct AfterPause {
    inner: MockCollaborator,
    token: std::sync::Mutex<String>,
    first_poll: std::sync::Mutex<Option<std::time::Instant>>,
    pause: Duration,
    polls: AtomicUsize,
    http_given: std::sync::atomic::AtomicBool,
}

impl Collaborator for AfterPause {
    fn domain(&self) -> &str {
        self.inner.domain()
    }
    fn mint(&self) -> evocrawl::oast::MintedToken {
        self.inner.mint()
    }
    fn register<'a>(&'a self) -> Pin<Box<dyn Future<Output = anyhow::Result<()>> + Send + 'a>> {
        self.inner.register()
    }
    fn poll<'a>(&'a self) -> Pin<Box<dyn Future<Output = anyhow::Result<Vec<Interaction>>> + Send + 'a>> {
        Box::pin(async move {
            let token = self.token.lock().unwrap().clone();
            let first = *self.first_poll.lock().unwrap().get_or_insert_with(std::time::Instant::now);
            let protocol = if self.polls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                InteractionProtocol::Dns
            } else if first.elapsed() >= self.pause && !self.http_given.swap(true, std::sync::atomic::Ordering::SeqCst) {
                InteractionProtocol::Http
            } else {
                return Ok(Vec::new());
            };
            Ok(vec![Interaction { token, protocol, source: None, raw: String::new() }])
        })
    }
    fn deregister<'a>(&'a self) -> Pin<Box<dyn Future<Output = anyhow::Result<()>> + Send + 'a>> {
        self.inner.deregister()
    }
    fn status(&self) -> CapabilityStatus {
        CapabilityStatus::Supported
    }
}

/// A hit by DNS alone keeps the drain waiting: the pause between polls is kept, so the HTTP request that
/// follows the lookup after a while still raises the finding to Firm (with no pause every round is spent
/// at once and the finding stays Tentative).
#[tokio::test]
async fn the_pause_between_polls_after_a_dns_only_hit_lets_the_http_request_arrive() {
    let server = common::FixtureServer::new().await;
    let collab = Arc::new(AfterPause {
        inner: MockCollaborator::new("oast.example", 71),
        token: Default::default(),
        first_poll: Default::default(),
        pause: Duration::from_millis(200),
        polls: AtomicUsize::new(0),
        http_given: Default::default(),
    });
    let (mut report, pending) = scan_with_oob(collab.clone(), &server.base_url()).await;
    *collab.token.lock().unwrap() = pending.pending_tokens().pop().unwrap();
    let poll = PollConfig { rounds: 3, interval: Duration::from_millis(300) };
    drain_and_correlate(&mut report, &pending, Some(collab.as_ref()), &poll).await.unwrap();
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].confidence, Confidence::Firm, "the HTTP request after the pause counts");
}
