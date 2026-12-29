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
use evocrawl::oast::{drain_and_correlate, Interaction, InteractionProtocol, MockCollaborator, PollConfig};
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

// ── security-v6-7: a probe is recorded whenever the request may have left ────────────────────

use evocrawl::detect::candidate::{Candidate, Locus};
use evocrawl::detect::harness::Harness;

/// A target that takes the request and closes without an answer (what a target that hangs on the
/// callback comes to once the limit is reached). Counts the connections it took.
async fn hanging_target() -> (String, Arc<AtomicUsize>) {
    use std::sync::atomic::Ordering;
    use tokio::io::AsyncReadExt;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else { break };
            h.fetch_add(1, Ordering::Relaxed);
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                let _ = s.read(&mut buf).await; // closed without an answer
            });
        }
    });
    (base, hits)
}

fn harness_for(base: &str, allow_destructive: bool) -> Harness {
    let seed = Url::parse(base).unwrap();
    Harness {
        config: Arc::new(ScanConfig {
            scope: Scope::new(&seed, &[], &[], &[]),
            allow_destructive,
            destructive_blocklist: vec![],
            rate_limiter: HostRateLimiter::new(0),
            budget: Arc::new(AtomicUsize::new(1000)),
            budget_max: 1000,
        }),
        identity: Arc::new(Identity::anonymous().unwrap()),
    }
}

fn query_candidate(url: &str) -> Candidate {
    Candidate {
        method: "GET".into(),
        url: url.into(),
        locus: Locus::QueryParam("id".into()),
        endpoint_template: url.into(),
    }
}

/// The request fails after it left: every primitive is still sent, every probe is recorded, the
/// error stays visible, and a callback that arrives gives the finding.
#[tokio::test]
async fn a_probe_whose_request_failed_is_recorded_and_correlates() {
    let (base, hits) = hanging_target().await;
    let collab = Arc::new(MockCollaborator::new("oast.example", 11));
    let pending = Arc::new(PendingRegistry::new());
    let detector = OobDetector::sqli_oob(pending.clone(), Some(collab.clone()));
    let cand = query_candidate(&format!("{base}/echo?id=1"));

    let res = detector.run(&cand, &harness_for(&base, false)).await;
    assert!(res.is_err(), "the error stays visible");
    assert!(hits.load(std::sync::atomic::Ordering::Relaxed) >= 4, "every primitive was sent");
    assert!(pending.pending_len() >= 4, "every probe recorded: {}", pending.pending_len());

    let mut report = scan(Box::new(OobDetector::cmdi_oob(Arc::new(PendingRegistry::new()), None)), &base).await;
    let token = pending.pending_tokens().pop().unwrap();
    collab.push_interaction(Interaction {
        token,
        protocol: InteractionProtocol::Dns,
        source: None,
        raw: "dns".to_string(),
    });
    drain_and_correlate(&mut report, &pending, Some(collab.as_ref()), &ZERO_POLL).await.unwrap();
    assert_eq!(report.findings.len(), 1, "the callback is not ignored: {:?}", report.findings);
    assert_eq!(report.findings[0].kind, "sqli-blind-oob");
    assert!(report.findings[0].request.url.contains("echo"), "{:?}", report.findings[0].request);
}

/// A probe that a gate refused is not recorded: out of scope, and a POST without the permission.
#[tokio::test]
async fn a_probe_a_gate_refused_is_not_recorded() {
    let (base, hits) = hanging_target().await;
    let collab = Arc::new(MockCollaborator::new("oast.example", 12));
    let pending = Arc::new(PendingRegistry::new());
    let detector = OobDetector::sqli_oob(pending.clone(), Some(collab));
    let h = harness_for(&base, false);

    let outside = query_candidate("http://192.0.2.1:9/echo?id=1");
    assert!(detector.run(&outside, &h).await.is_ok());
    let mut post = query_candidate(&format!("{base}/other?id=1"));
    post.method = "POST".into();
    assert!(detector.run(&post, &h).await.is_ok());

    assert_eq!(pending.pending_len(), 0, "nothing recorded for a refused probe");
    assert_eq!(hits.load(std::sync::atomic::Ordering::Relaxed), 0, "nothing was sent");
}

// ── inputs that were not probed are never "no injectable loci observed" (own-2) ──────────────────

/// A harness with `budget` requests left (the shared detect budget) against `base`.
fn harness_with_budget(base: &str, budget: usize) -> Harness {
    let seed = Url::parse(base).unwrap();
    Harness {
        config: Arc::new(ScanConfig {
            scope: Scope::new(&seed, &[], &[], &[]),
            allow_destructive: false,
            destructive_blocklist: vec![],
            rate_limiter: HostRateLimiter::new(0),
            budget: Arc::new(AtomicUsize::new(budget)),
            budget_max: 1000,
        }),
        identity: Arc::new(Identity::anonymous().unwrap()),
    }
}

/// The row of `family` after a drain with an empty collaborator (no interaction ever arrives).
async fn drained(pending: &Arc<PendingRegistry>, collab: &Arc<MockCollaborator>, base: &str) -> evocrawl::detect::inject::coverage::FamilyCoverage {
    let mut report = scan(Box::new(OobDetector::cmdi_oob(Arc::new(PendingRegistry::new()), None)), base).await;
    drain_and_correlate(&mut report, pending, Some(collab.as_ref()), &ZERO_POLL).await.unwrap();
    report.family_coverage.iter().find(|r| r.family == "sqli-blind-oob").unwrap().clone()
}

/// Nothing was sent because the scan's request budget was used up: the family is not "no injectable
/// loci observed", it names the number of inputs and the reason.
#[tokio::test]
async fn inputs_left_out_by_a_used_up_request_budget_are_never_not_observed() {
    let server = common::FixtureServer::new().await;
    let base = server.base_url();
    let collab = Arc::new(MockCollaborator::new("oast.example", 51));
    let pending = Arc::new(PendingRegistry::new());
    let detector = OobDetector::sqli_oob(pending.clone(), Some(collab.clone()));
    let h = harness_with_budget(&base, 0);
    assert!(detector.run(&query_candidate(&format!("{base}/echo?id=1")), &h).await.is_ok());
    assert_eq!(pending.pending_len(), 0, "nothing was sent");
    let row = drained(&pending, &collab, &base).await;
    assert_ne!(row.status, CapabilityStatus::NotObserved, "{}", row.note);
    assert_eq!(row.status, CapabilityStatus::Unassessed, "{}", row.note);
    assert!(!row.note.contains("no injectable loci") && row.note.contains("1 input") && row.note.contains("request budget"), "{}", row.note);
}

/// An input whose address is out of scope is named in the note and does not change the status.
#[tokio::test]
async fn an_out_of_scope_input_is_named_also_when_other_inputs_were_probed() {
    let server = common::FixtureServer::new().await;
    let base = server.base_url();
    let collab = Arc::new(MockCollaborator::new("oast.example", 52));
    let pending = Arc::new(PendingRegistry::new());
    let detector = OobDetector::sqli_oob(pending.clone(), Some(collab.clone()));
    let h = harness_with_budget(&base, 1000);
    assert!(detector.run(&query_candidate(&format!("{base}/echo?id=1")), &h).await.is_ok());
    assert!(detector.run(&query_candidate("http://192.0.2.1:9/echo?id=1"), &h).await.is_ok());
    assert!(pending.pending_len() >= 4, "the in-scope input was probed");
    let row = drained(&pending, &collab, &base).await;
    assert_eq!(row.status, CapabilityStatus::NotObserved, "an input out of scope only appears in the note: {}", row.note);
    assert!(row.note.contains("1 input") && row.note.contains("out of scope"), "{}", row.note);
}

/// Some inputs probed and the request budget ran out for another: `Degraded`, with the number.
#[tokio::test]
async fn some_inputs_probed_and_some_left_out_by_the_budget_is_degraded() {
    let server = common::FixtureServer::new().await;
    let base = server.base_url();
    let collab = Arc::new(MockCollaborator::new("oast.example", 56));
    let pending = Arc::new(PendingRegistry::new());
    let detector = OobDetector::sqli_oob(pending.clone(), Some(collab.clone()));
    let h = harness_with_budget(&base, 4); // the four probes of the first input
    assert!(detector.run(&query_candidate(&format!("{base}/echo?id=1")), &h).await.is_ok());
    assert!(detector.run(&query_candidate(&format!("{base}/echo?id=2")), &h).await.is_ok());
    let row = drained(&pending, &collab, &base).await;
    assert_eq!(row.status, CapabilityStatus::Degraded, "{}", row.note);
    assert!(row.note.contains("1 input") && row.note.contains("request budget"), "{}", row.note);
}

/// A request that could not even be built plants nothing and is named.
#[tokio::test]
async fn an_input_whose_request_could_not_be_built_is_named() {
    let server = common::FixtureServer::new().await;
    let base = server.base_url();
    let collab = Arc::new(MockCollaborator::new("oast.example", 53));
    let pending = Arc::new(PendingRegistry::new());
    let detector = OobDetector::sqli_oob(pending.clone(), Some(collab.clone()));
    let h = harness_with_budget(&base, 1000);
    let _ = detector.run(&query_candidate("not a url"), &h).await;
    assert_eq!(pending.pending_len(), 0);
    let row = drained(&pending, &collab, &base).await;
    assert_eq!(row.status, CapabilityStatus::Unassessed, "{}", row.note);
    assert!(row.note.contains("1 input") && row.note.contains("could not be built"), "{}", row.note);
}

/// The family's own probe budget (16 inputs of 4 probes) is used up: the 17th input is named.
#[tokio::test]
async fn inputs_left_out_by_the_family_probe_budget_are_named() {
    let server = common::FixtureServer::new().await;
    let base = server.base_url();
    let collab = Arc::new(MockCollaborator::new("oast.example", 54));
    let pending = Arc::new(PendingRegistry::new());
    let detector = OobDetector::sqli_oob(pending.clone(), Some(collab.clone()));
    let h = harness_with_budget(&base, 1000);
    for i in 0..17 {
        assert!(detector.run(&query_candidate(&format!("{base}/echo?id={i}")), &h).await.is_ok());
    }
    let row = drained(&pending, &collab, &base).await;
    assert_eq!(row.status, CapabilityStatus::Degraded, "{}", row.note);
    assert!(row.note.contains("1 input") && row.note.contains("probe budget"), "{}", row.note);
}

/// With a hit the family stays supported, and the inputs that were left out are named.
#[tokio::test]
async fn a_hit_keeps_the_family_supported_and_names_the_inputs_left_out() {
    let server = common::FixtureServer::new().await;
    let base = server.base_url();
    let collab = Arc::new(MockCollaborator::new("oast.example", 55));
    let pending = Arc::new(PendingRegistry::new());
    let detector = OobDetector::sqli_oob(pending.clone(), Some(collab.clone()));
    let h = harness_with_budget(&base, 1000);
    assert!(detector.run(&query_candidate(&format!("{base}/echo?id=1")), &h).await.is_ok());
    assert!(detector.run(&query_candidate("http://192.0.2.1:9/echo?id=1"), &h).await.is_ok());
    collab.push_interaction(Interaction {
        token: pending.pending_tokens().pop().unwrap(),
        protocol: InteractionProtocol::Dns,
        source: None,
        raw: "dns".to_string(),
    });
    let row = drained(&pending, &collab, &base).await;
    assert_eq!(row.status, CapabilityStatus::Supported, "{}", row.note);
    assert!(row.note.contains("1 input") && row.note.contains("out of scope"), "{}", row.note);
}

// ── refused inputs are counted like the others (triage-12 table) ──────────────────────────────

fn post_candidate(url: &str) -> Candidate {
    let mut c = query_candidate(url);
    c.method = "POST".into();
    c
}

/// A GET input probed and a POST input refused by the method rule: `Degraded`, with the number and the
/// hint to `--allow-destructive` (a scan without it, on a site with POST forms, is the usual case).
#[tokio::test]
async fn a_probed_get_input_and_a_refused_post_input_is_degraded_and_names_the_permission() {
    let server = common::FixtureServer::new().await;
    let base = server.base_url();
    let collab = Arc::new(MockCollaborator::new("oast.example", 57));
    let pending = Arc::new(PendingRegistry::new());
    let detector = OobDetector::sqli_oob(pending.clone(), Some(collab.clone()));
    let h = harness_with_budget(&base, 1000);
    assert!(detector.run(&query_candidate(&format!("{base}/echo?id=1")), &h).await.is_ok());
    assert!(detector.run(&post_candidate(&format!("{base}/other?id=1")), &h).await.is_ok());
    let row = drained(&pending, &collab, &base).await;
    assert_eq!(row.status, CapabilityStatus::Degraded, "{}", row.note);
    assert!(row.note.contains("1 input") && row.note.contains("--allow-destructive"), "{}", row.note);
}

/// Only refused inputs: `PolicyBlocked`, now with the number.
#[tokio::test]
async fn only_refused_inputs_are_policy_blocked_with_their_number() {
    let server = common::FixtureServer::new().await;
    let base = server.base_url();
    let collab = Arc::new(MockCollaborator::new("oast.example", 58));
    let pending = Arc::new(PendingRegistry::new());
    let detector = OobDetector::sqli_oob(pending.clone(), Some(collab.clone()));
    let h = harness_with_budget(&base, 1000);
    for i in 0..2 {
        assert!(detector.run(&post_candidate(&format!("{base}/other?id={i}")), &h).await.is_ok());
    }
    let row = drained(&pending, &collab, &base).await;
    assert_eq!(row.status, CapabilityStatus::PolicyBlocked, "{}", row.note);
    assert!(row.note.contains("2 inputs") && row.note.contains("--allow-destructive"), "{}", row.note);
}

/// Refused and left out by the budget together, none probed: `Unassessed` with both numbers, and the
/// hint to the permission is not lost.
#[tokio::test]
async fn refused_and_budget_inputs_together_are_unassessed_with_both_reasons() {
    let server = common::FixtureServer::new().await;
    let base = server.base_url();
    let collab = Arc::new(MockCollaborator::new("oast.example", 59));
    let pending = Arc::new(PendingRegistry::new());
    let detector = OobDetector::sqli_oob(pending.clone(), Some(collab.clone()));
    let h = harness_with_budget(&base, 0);
    assert!(detector.run(&post_candidate(&format!("{base}/other?id=1")), &h).await.is_ok());
    assert!(detector.run(&query_candidate(&format!("{base}/echo?id=1")), &h).await.is_ok());
    let row = drained(&pending, &collab, &base).await;
    assert_eq!(row.status, CapabilityStatus::Unassessed, "{}", row.note);
    assert!(row.note.contains("2 inputs") && row.note.contains("--allow-destructive") && row.note.contains("request budget"), "{}", row.note);
}

/// The same input twice (a repeated candidate) is one input, whichever reason left it out.
#[tokio::test]
async fn a_repeated_candidate_is_counted_once() {
    let server = common::FixtureServer::new().await;
    let base = server.base_url();
    let collab = Arc::new(MockCollaborator::new("oast.example", 60));
    let pending = Arc::new(PendingRegistry::new());
    let detector = OobDetector::sqli_oob(pending.clone(), Some(collab.clone()));
    let h = harness_with_budget(&base, 1000);
    for _ in 0..2 {
        assert!(detector.run(&post_candidate(&format!("{base}/other?id=1")), &h).await.is_ok());
    }
    let row = drained(&pending, &collab, &base).await;
    assert_eq!(row.status, CapabilityStatus::PolicyBlocked, "{}", row.note);
    assert!(row.note.contains("1 input was") && !row.note.contains("2 input"), "{}", row.note);
    let h0 = harness_with_budget(&base, 0);
    let budgeted = OobDetector::cmdi_oob(pending.clone(), Some(collab.clone()));
    for _ in 0..3 {
        assert!(budgeted.run(&query_candidate(&format!("{base}/echo?id=9")), &h0).await.is_ok());
    }
    let mut report = scan(Box::new(OobDetector::sqli_oob(Arc::new(PendingRegistry::new()), None)), &base).await;
    drain_and_correlate(&mut report, &pending, Some(collab.as_ref()), &ZERO_POLL).await.unwrap();
    let row = report.family_coverage.iter().find(|r| r.family == "cmdi-blind-oob").unwrap();
    assert!(row.note.contains("1 input was"), "{}", row.note);
}

// ── a request that never connected sent nothing (code-review-v6-19) ───────────────────────────────

/// A local address with nothing listening behind it.
async fn closed_port_base() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    drop(listener);
    base
}

/// The target cannot be reached: nothing left, so no probe is recorded and the input counts with its
/// reason. The family is `Unassessed`, never "probes planted, nothing observed".
#[tokio::test]
async fn a_target_that_cannot_be_reached_plants_nothing_and_is_unassessed() {
    let base = closed_port_base().await;
    let collab = Arc::new(MockCollaborator::new("oast.example", 80));
    let pending = Arc::new(PendingRegistry::new());
    let detector = OobDetector::sqli_oob(pending.clone(), Some(collab.clone()));
    let res = detector.run(&query_candidate(&format!("{base}/echo?id=1")), &harness_with_budget(&base, 1000)).await;
    assert!(res.is_err(), "the error stays visible");
    assert_eq!(pending.pending_len(), 0, "nothing left, so nothing is recorded");
    let row = drained(&pending, &collab, &base).await;
    assert_eq!(row.status, CapabilityStatus::Unassessed, "{}", row.note);
    assert!(row.note.contains("1 input") && row.note.contains("no connection to the target"), "{}", row.note);
    assert!(row.note.contains("nothing was sent for this family"), "{}", row.note);
}

/// A server that accepts the connection and then closes: the request may have left, so every probe is
/// recorded (the closing test of `a_probe_whose_request_failed_is_recorded_and_correlates` for the
/// status: probes planted, nothing observed).
#[tokio::test]
async fn a_server_that_accepts_and_closes_still_plants_its_probes() {
    let (base, _hits) = hanging_target().await;
    let collab = Arc::new(MockCollaborator::new("oast.example", 81));
    let pending = Arc::new(PendingRegistry::new());
    let detector = OobDetector::sqli_oob(pending.clone(), Some(collab.clone()));
    assert!(detector.run(&query_candidate(&format!("{base}/echo?id=1")), &harness_with_budget(&base, 1000)).await.is_err());
    assert!(pending.pending_len() >= 4, "{}", pending.pending_len());
    let row = drained(&pending, &collab, &base).await;
    assert_eq!(row.status, CapabilityStatus::NotObserved, "{}", row.note);
}

// ── the texts of the notes (code-review-v6-20, -22) ───────────────────────────────────────────────

/// An input refused by the address rule alone is `PolicyBlocked` (the family does not read "no
/// injectable loci"), and the note does not advise `--allow-destructive`: that option does not help.
#[tokio::test]
async fn an_address_refusal_alone_is_policy_blocked_and_does_not_advise_the_method_option() {
    let server = common::FixtureServer::new().await;
    let base = server.base_url();
    let collab = Arc::new(MockCollaborator::new("oast.example", 82));
    let pending = Arc::new(PendingRegistry::new());
    let detector = OobDetector::sqli_oob(pending.clone(), Some(collab.clone()));
    let mut h = harness_with_budget(&base, 1000);
    Arc::get_mut(&mut h.config).unwrap().destructive_blocklist = vec!["logout".to_string()];
    assert!(detector.run(&query_candidate(&format!("{base}/logout?id=1")), &h).await.is_ok());
    assert_eq!(pending.pending_len(), 0);
    let row = drained(&pending, &collab, &base).await;
    assert_eq!(row.status, CapabilityStatus::PolicyBlocked, "{}", row.note);
    assert!(row.note.contains("1 input") && row.note.contains("address rule"), "{}", row.note);
    assert!(!row.note.contains("--allow-destructive"), "{}", row.note);
}

/// Some of an input's probes were sent and the request budget ran out: the note says "not probed in
/// full", not "not probed".
#[tokio::test]
async fn an_input_probed_in_part_is_not_probed_in_full() {
    let server = common::FixtureServer::new().await;
    let base = server.base_url();
    let collab = Arc::new(MockCollaborator::new("oast.example", 83));
    let pending = Arc::new(PendingRegistry::new());
    let detector = OobDetector::sqli_oob(pending.clone(), Some(collab.clone()));
    assert!(detector.run(&query_candidate(&format!("{base}/echo?id=1")), &harness_with_budget(&base, 1)).await.is_ok());
    assert_eq!(pending.pending_len(), 1);
    let row = drained(&pending, &collab, &base).await;
    assert!(row.note.contains("not probed in full"), "{}", row.note);
}

/// Only an out-of-scope input: nothing was sent for the family, and the note starts with that.
#[tokio::test]
async fn a_family_with_only_an_out_of_scope_input_says_that_nothing_was_sent() {
    let server = common::FixtureServer::new().await;
    let base = server.base_url();
    let collab = Arc::new(MockCollaborator::new("oast.example", 84));
    let pending = Arc::new(PendingRegistry::new());
    let detector = OobDetector::sqli_oob(pending.clone(), Some(collab.clone()));
    assert!(detector.run(&query_candidate("http://192.0.2.1:9/echo?id=1"), &harness_with_budget(&base, 1000)).await.is_ok());
    let row = drained(&pending, &collab, &base).await;
    assert!(row.note.starts_with("nothing was sent for this family"), "{}", row.note);
    assert!(row.note.contains("1 input") && row.note.contains("out of scope"), "{}", row.note);
    assert!(!row.note.contains("no injectable loci"), "{}", row.note);
}
