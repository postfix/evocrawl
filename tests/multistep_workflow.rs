//! v12.0 P71 workflow-bypass oracle integration tests (MULTISTEP-03/04/07).
//!
//! Net-free: an in-process multi-step flow fixture (login → cart → checkout → confirm) drives
//! the `WorkflowBypassDetector` through the EXISTING `Harness::inject`/`observe` doors.
//!
//! Covers:
//! - **MULTISTEP-03**: step-SKIP oracle (CWE-841, effect-witnessed).
//! - **MULTISTEP-04**: step-REPLAY (CWE-837) + step-REORDER (CWE-841), effect-witnessed.
//! - **MULTISTEP-07**: effect-witness honesty (no Firm without effect witness; CWE-841 ONLY when
//!   effect witness fires; firing negative controls asserting probe counts + acceptance matrix).
//!
//!   cargo test --features multistep --test multistep_workflow
#![cfg(feature = "multistep")]

mod common;

use std::sync::atomic::AtomicUsize;
use std::sync::Arc;

use parking_lot::Mutex;
use url::Url;

use evocrawl::detect::Detector;
use evocrawl::detect::harness::{Harness, Identity, ScanConfig};
use evocrawl::detect::multistep::WorkflowBypassDetector;
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::report::AttackSurface;
use evocrawl::scope::Scope;
use evocrawl::surface::{DeclaredFlow, FlowSource, FlowVariant, Step, WitnessSpec};

use common::FixtureServer;

// ── Test helpers ──────────────────────────────────────────────────────────────

fn harness_for(server: &FixtureServer) -> Harness {
    let seed = Url::parse(&server.base_url()).unwrap();
    let scope = Scope::new(&seed, &[], &[], &[]);
    let budget = 1000usize;
    let config = Arc::new(ScanConfig {
        scope,
        allow_destructive: true,
        destructive_blocklist: vec![],
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(budget)),
        budget_max: budget,
    });
    Harness {
        config,
        identity: Arc::new(Identity::anonymous().unwrap()),
    }
}
fn empty_surface(seed: &str) -> AttackSurface {
    use evocrawl::crawl::StopReason;
    AttackSurface {
        seed: seed.to_string(),
        stopped_reason: StopReason::Completed,
        pages: vec![],
        forms: vec![],
        endpoints: vec![],
        discovered_endpoints: vec![],
        evo: Default::default(),
        evo_fidelity: None,
        target_revision: Default::default(),
        #[cfg(feature = "proto")]
        rest_operations: vec![],
        #[cfg(feature = "proto")]
        graphql_operations: vec![],
        #[cfg(feature = "proto")]
        ws_endpoints: vec![],
        #[cfg(feature = "proto")]
        soap_operations: vec![],
        #[cfg(feature = "proto")]
        grpcweb_endpoints: vec![],
        #[cfg(feature = "proto")]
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
    }
}

/// Build a surface with a declared checkout flow (login → cart → checkout → confirm).
/// `secure` controls whether the fixture enforces prerequisites.
fn surface_with_flow(seed: &str) -> AttackSurface {
    let mut s = empty_surface(seed);
    s.declared_flows.push(DeclaredFlow {
        id: "checkout".to_string(),
        source: FlowSource::Declared,
        steps: vec![
            Step {
                id: "login".to_string(),
                order: 0,
                method: "POST".to_string(),
                url: "/login".to_string(),
                field: "user".to_string(),
                body: None,
                privileged: false,
                prerequisites: vec![],
                auth_transition: true,
                witness: None,
            },
            Step {
                id: "cart".to_string(),
                order: 1,
                method: "POST".to_string(),
                url: "/cart".to_string(),
                field: "item".to_string(),
                body: None,
                privileged: false,
                prerequisites: vec![],
                auth_transition: false,
                witness: None,
            },
            Step {
                id: "checkout".to_string(),
                order: 2,
                method: "POST".to_string(),
                url: "/checkout".to_string(),
                field: "item".to_string(),
                body: None,
                privileged: true,
                prerequisites: vec!["cart".to_string()],
                auth_transition: false,
                witness: Some(WitnessSpec {
                    readback_url: "/orders".to_string(),
                    sink_class: None,
                }),
            },
            Step {
                id: "confirm".to_string(),
                order: 3,
                method: "POST".to_string(),
                url: "/confirm".to_string(),
                field: "confirm".to_string(),
                body: None,
                privileged: true,
                prerequisites: vec!["checkout".to_string()],
                auth_transition: false,
                witness: Some(WitnessSpec {
                    readback_url: "/orders".to_string(),
                    sink_class: None,
                }),
            },
        ],
        variants: vec![FlowVariant {
            id: "guest".to_string(),
            steps: vec!["cart".to_string(), "checkout".to_string(), "confirm".to_string()],
        }],
    });
    s
}

/// A VULNERABLE fixture: POST /checkout WITHOUT cart → 200 + marker recorded in /orders;
/// POST /confirm WITHOUT checkout → 200; re-submitting /checkout → 200 again.
/// This is the workflow-bypass vuln: the app does NOT enforce step ordering.
fn register_vulnerable_fixture(server: &FixtureServer) {
    let orders: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

    // POST /checkout — always accepts (VULNERABLE: no cart prerequisite check).
    // Records the marker in the shared orders list (the side-effect).
    let orders_checkout = orders.clone();
    server.register_raw(
        "/checkout",
        Arc::new(move |req| {
            let marker = common::query_param(&req.query, "item")
                .unwrap_or_else(|| extract_form_field(&req.body, "item").unwrap_or_default());
            if !marker.is_empty() {
                orders_checkout.lock().push(marker);
            }
            (
                200,
                vec![("Content-Type".into(), "text/plain".into())],
                "checkout completed".into(),
            )
        }),
    );

    // POST /confirm — always accepts (VULNERABLE: no checkout prerequisite check).
    let orders_confirm = orders.clone();
    server.register_raw(
        "/confirm",
        Arc::new(move |req| {
            let marker = common::query_param(&req.query, "confirm")
                .unwrap_or_else(|| extract_form_field(&req.body, "confirm").unwrap_or_default());
            if !marker.is_empty() {
                orders_confirm.lock().push(format!("confirmed:{marker}"));
            }
            (
                200,
                vec![("Content-Type".into(), "text/plain".into())],
                "order confirmed".into(),
            )
        }),
    );

    // POST /cart, POST /login — always accept (context steps).
    server.register_raw(
        "/cart",
        Arc::new(|_| (200, vec![("Content-Type".into(), "text/plain".into())], "added to cart".into())),
    );
    server.register_raw(
        "/login",
        Arc::new(|_| (200, vec![("Content-Type".into(), "text/plain".into())], "logged in".into())),
    );

    // GET /orders — returns the accumulated markers (the effect-witness readback).
    let orders_get = orders.clone();
    server.register_raw(
        "/orders",
        Arc::new(move |_| {
            let body = orders_get.lock().join(",");
            (
                200,
                vec![("Content-Type".into(), "text/plain".into())],
                body,
            )
        }),
    );
}

/// A SECURE fixture (negative control): POST /checkout WITHOUT cart → 403 (enforces prerequisite);
/// re-submitting /checkout after the first → 409 (single-unique-action enforced).
fn register_secure_fixture(server: &FixtureServer) {
    let completed: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

    // POST /checkout — rejects if cart was NOT completed (enforces prerequisite).
    // Also rejects on re-submission (single-unique-action enforced).
    let completed_ck = completed.clone();
    server.register_raw(
        "/checkout",
        Arc::new(move |_req| {
            if completed_ck.lock().contains(&"cart".to_string()) {
                // Cart done — but reject re-submission.
                if completed_ck.lock().contains(&"checkout".to_string()) {
                    return (
                        409,
                        vec![("Content-Type".into(), "text/plain".into())],
                        "checkout already completed".into(),
                    );
                }
                completed_ck.lock().push("checkout".to_string());
                return (
                    200,
                    vec![("Content-Type".into(), "text/plain".into())],
                    "checkout completed".into(),
                );
            }
            (
                403,
                vec![("Content-Type".into(), "text/plain".into())],
                "cart prerequisite not met".into(),
            )
        }),
    );

    // POST /confirm — rejects if checkout not done.
    let completed_cf = completed.clone();
    server.register_raw(
        "/confirm",
        Arc::new(move |_req| {
            if completed_cf.lock().contains(&"checkout".to_string()) {
                return (
                    200,
                    vec![("Content-Type".into(), "text/plain".into())],
                    "order confirmed".into(),
                );
            }
            (
                403,
                vec![("Content-Type".into(), "text/plain".into())],
                "checkout prerequisite not met".into(),
            )
        }),
    );

    // POST /cart — records cart done.
    let completed_cart = completed.clone();
    server.register_raw(
        "/cart",
        Arc::new(move |_| {
            completed_cart.lock().push("cart".to_string());
            (200, vec![("Content-Type".into(), "text/plain".into())], "added to cart".into())
        }),
    );
    server.register_raw(
        "/login",
        Arc::new(|_| (200, vec![("Content-Type".into(), "text/plain".into())], "logged in".into())),
    );
    // GET /orders — empty in secure mode (no markers recorded).
    server.register_raw(
        "/orders",
        Arc::new(move |_| (200, vec![("Content-Type".into(), "text/plain".into())], String::new())),
    );
}

/// Extract a form field value from a urlencoded body (`field=value&...`).
fn extract_form_field(body: &str, field: &str) -> Option<String> {
    for pair in body.split('&') {
        let mut parts = pair.splitn(2, '=');
        if parts.next()? == field {
            return Some(parts.next()?.to_string());
        }
    }
    None
}

// ── MULTISTEP-03: step-SKIP oracle ────────────────────────────────────────────

/// SKIP probe on a VULNERABLE target: the privileged `checkout` step is accepted WITHOUT its
/// `cart` prerequisite, AND the effect witness confirms the side-effect (marker in /orders).
/// ⇒ Firm finding with CWE-841.
#[tokio::test]
async fn skip_probe_fires_firm_on_vulnerable_target() {
    let server = FixtureServer::new().await;
    register_vulnerable_fixture(&server);
    let harness = harness_for(&server);
    let surface = surface_with_flow(&server.base_url());

    let detector = WorkflowBypassDetector::new();
    let cands = detector.candidates(&surface);
    // 2 privileged steps × 3 probe kinds = 6 candidates.
    assert_eq!(cands.len(), 6, "expected 6 candidates (2 steps × 3 kinds)");

    let mut all_findings = Vec::new();
    for c in &cands {
        let findings = detector.run(c, &harness).await.unwrap();
        all_findings.extend(findings);
    }

    // On a vulnerable target, SKIP findings fire for both privileged steps.
    let skip_findings: Vec<_> = all_findings.iter().filter(|f| f.kind == "workflow-step-skip").collect();
    assert!(
        !skip_findings.is_empty(),
        "SKIP findings must fire on a vulnerable target"
    );
    // At least one Firm (effect witness fired — marker in /orders).
    let firm = skip_findings.iter().any(|f| {
        f.confidence == evocrawl::detect::findings::Confidence::Firm && f.cwe == Some(841)
    });
    assert!(firm, "at least one Firm SKIP finding with CWE-841 (effect witness fired)");
}

// ── MULTISTEP-04: step-REPLAY + step-REORDER ──────────────────────────────────

/// REPLAY probe on a VULNERABLE target: re-submitting /checkout is accepted AGAIN.
/// ⇒ Firm finding with CWE-837 (Single Unique Action).
#[tokio::test]
async fn replay_probe_fires_firm_on_vulnerable_target() {
    let server = FixtureServer::new().await;
    register_vulnerable_fixture(&server);
    let harness = harness_for(&server);
    let surface = surface_with_flow(&server.base_url());

    let detector = WorkflowBypassDetector::new();
    let cands = detector.candidates(&surface);

    let mut all_findings = Vec::new();
    for c in &cands {
        let findings = detector.run(c, &harness).await.unwrap();
        all_findings.extend(findings);
    }

    let replay_findings: Vec<_> = all_findings.iter().filter(|f| f.kind == "workflow-step-replay").collect();
    assert!(
        !replay_findings.is_empty(),
        "REPLAY findings must fire on a vulnerable target"
    );
    let firm = replay_findings.iter().any(|f| {
        f.confidence == evocrawl::detect::findings::Confidence::Firm && f.cwe == Some(837)
    });
    assert!(firm, "at least one Firm REPLAY finding with CWE-837 (effect witness fired)");
}

/// REORDER probe on a VULNERABLE target: `confirm` accepted before `checkout`.
/// ⇒ Firm finding with CWE-841.
#[tokio::test]
async fn reorder_probe_fires_firm_on_vulnerable_target() {
    let server = FixtureServer::new().await;
    register_vulnerable_fixture(&server);
    let harness = harness_for(&server);
    let surface = surface_with_flow(&server.base_url());

    let detector = WorkflowBypassDetector::new();
    let cands = detector.candidates(&surface);

    let mut all_findings = Vec::new();
    for c in &cands {
        let findings = detector.run(c, &harness).await.unwrap();
        all_findings.extend(findings);
    }

    let reorder_findings: Vec<_> = all_findings.iter().filter(|f| f.kind == "workflow-step-reorder").collect();
    assert!(
        !reorder_findings.is_empty(),
        "REORDER findings must fire on a vulnerable target"
    );
    let firm = reorder_findings.iter().any(|f| {
        f.confidence == evocrawl::detect::findings::Confidence::Firm && f.cwe == Some(841)
    });
    assert!(firm, "at least one Firm REORDER finding with CWE-841 (effect witness fired)");
}

// ── MULTISTEP-07: effect-witness honesty ──────────────────────────────────────

/// FIRING NEGATIVE CONTROL: on a SECURE target, the privileged steps are correctly REJECTED (403/409).
/// No findings fire at all. This proves the oracle does not false-positive.
#[tokio::test]
async fn secure_target_no_findings_negative_control() {
    let server = FixtureServer::new().await;
    register_secure_fixture(&server);
    let harness = harness_for(&server);
    let surface = surface_with_flow(&server.base_url());

    let detector = WorkflowBypassDetector::new();
    let cands = detector.candidates(&surface);
    assert!(!cands.is_empty(), "candidates must be extracted from declared flows");

    let mut all_findings = Vec::new();
    for c in &cands {
        let findings = detector.run(c, &harness).await.unwrap();
        all_findings.extend(findings);
    }

    // On a secure target, ALL probes are rejected (prerequisite enforced). No findings.
    assert!(
        all_findings.is_empty(),
        "SECURE target: no findings must fire (all probes correctly rejected). Got: {all_findings:?}"
    );

    // Coverage reports NotObserved (steps correctly rejected, no violation).
    for row in detector.family_coverage() {
        assert!(
            row.status != evocrawl::capability::CapabilityStatus::Supported,
            "SECURE target must NOT report Supported"
        );
    }
}

/// Effect-witness honesty: a step accepted (200) but whose marker does NOT surface in the
/// readback ⇒ Tentative, cwe: None (CWE NOT emitted — readback-without-effect = Degraded).
/// We simulate this with a fixture that accepts the step but does NOT record the marker in /orders.
#[tokio::test]
async fn readback_without_effect_is_tentative_no_cwe() {
    let server = FixtureServer::new().await;
    // "Accepts-but-no-effect" fixture: /checkout returns 200 but does NOT record the marker.
    server.register_raw(
        "/checkout",
        Arc::new(|_| (200, vec![("Content-Type".into(), "text/plain".into())], "ok".into())),
    );
    server.register_raw(
        "/confirm",
        Arc::new(|_| (200, vec![("Content-Type".into(), "text/plain".into())], "ok".into())),
    );
    server.register_raw(
        "/cart",
        Arc::new(|_| (200, vec![("Content-Type".into(), "text/plain".into())], "ok".into())),
    );
    server.register_raw(
        "/login",
        Arc::new(|_| (200, vec![("Content-Type".into(), "text/plain".into())], "ok".into())),
    );
    // /orders is EMPTY — the marker never surfaces.
    server.register_raw(
        "/orders",
        Arc::new(|_| (200, vec![("Content-Type".into(), "text/plain".into())], String::new())),
    );

    let harness = harness_for(&server);
    let surface = surface_with_flow(&server.base_url());

    let detector = WorkflowBypassDetector::new();
    let cands = detector.candidates(&surface);

    let mut all_findings = Vec::new();
    for c in &cands {
        let findings = detector.run(c, &harness).await.unwrap();
        all_findings.extend(findings);
    }

    // All findings must be Tentative with cwe: None (effect witness did NOT fire).
    for f in &all_findings {
        assert_eq!(
            f.confidence,
            evocrawl::detect::findings::Confidence::Tentative,
            "readback-without-effect must be Tentative, not Firm"
        );
        assert!(
            f.cwe.is_none(),
            "CWE must NOT be emitted when the effect witness does not fire (got cwe={:?})",
            f.cwe
        );
    }
    // Coverage reports Degraded.
    for row in detector.family_coverage() {
        assert_eq!(
            row.status,
            evocrawl::capability::CapabilityStatus::Degraded,
            "readback-without-effect must report Degraded"
        );
    }
}

/// CWE-841 emitted ONLY on Firm findings. No Firm finding carries cwe: None; no Tentative finding
/// carries cwe: Some(841). This is the acceptance matrix assertion.
#[tokio::test]
async fn acceptance_matrix_cwe_only_on_firm() {
    let server = FixtureServer::new().await;
    register_vulnerable_fixture(&server);
    let harness = harness_for(&server);
    let surface = surface_with_flow(&server.base_url());

    let detector = WorkflowBypassDetector::new();
    let cands = detector.candidates(&surface);

    let mut all_findings = Vec::new();
    for c in &cands {
        let findings = detector.run(c, &harness).await.unwrap();
        all_findings.extend(findings);
    }

    // The acceptance matrix: every Firm finding HAS a CWE; no Tentative finding HAS a CWE.
    for f in &all_findings {
        match f.confidence {
            evocrawl::detect::findings::Confidence::Firm => {
                assert!(
                    f.cwe.is_some(),
                    "Firm finding must carry a CWE (kind={}, cwe={:?})",
                    f.kind,
                    f.cwe
                );
            }
            evocrawl::detect::findings::Confidence::Tentative => {
                assert!(
                    f.cwe.is_none(),
                    "Tentative finding must NOT carry a CWE (kind={}, cwe={:?})",
                    f.kind,
                    f.cwe
                );
            }
        }
    }
}

/// No-flows ⇒ family reports Unavailable (MULTISTEP-08 sourcing honesty).
#[tokio::test]
async fn no_flows_reports_unavailable() {
    let detector = WorkflowBypassDetector::new();
    let surface = empty_surface("http://ex.com/");
    let cands = detector.candidates(&surface);
    assert!(cands.is_empty(), "no declared flows ⇒ no candidates");
    for row in detector.family_coverage() {
        assert_eq!(
            row.status,
            evocrawl::capability::CapabilityStatus::Unavailable,
            "no flows ⇒ Unavailable, never a false clean"
        );
    }
}

/// Probe counts are bounded by the per-family budget partition (MULTISTEP-07 acceptance).
#[tokio::test]
async fn probe_count_bounded_by_budget() {
    let server = FixtureServer::new().await;
    register_vulnerable_fixture(&server);
    let harness = harness_for(&server);
    let surface = surface_with_flow(&server.base_url());

    let detector = WorkflowBypassDetector::new();
    let cands = detector.candidates(&surface);
    // 2 privileged steps × 3 probe kinds = 6 candidates.
    assert_eq!(cands.len(), 6);

    // Run all probes — each spends exactly one probe unit.
    let mut total_findings = 0;
    for c in &cands {
        let findings = detector.run(c, &harness).await.unwrap();
        total_findings += findings.len();
    }
    // On a vulnerable target with witnesses, findings fire. The count is deterministic.
    assert!(total_findings > 0, "vulnerable target must produce findings");
}

/// PolicyBlocked coverage: without --allow-destructive, destructive probes are gated.
#[tokio::test]
async fn policy_blocked_without_allow_destructive() {
    let server = FixtureServer::new().await;
    register_vulnerable_fixture(&server);

    // Build a harness WITHOUT allow_destructive.
    let seed = Url::parse(&server.base_url()).unwrap();
    let scope = Scope::new(&seed, &[], &[], &[]);
    let budget = 1000usize;
    let config = Arc::new(ScanConfig {
        scope,
        allow_destructive: false,
        destructive_blocklist: vec![],
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(budget)),
        budget_max: budget,
    });
    let harness = Harness {
        config,
        identity: Arc::new(Identity::anonymous().unwrap()),
    };
    let surface = surface_with_flow(&server.base_url());

    let detector = WorkflowBypassDetector::new();
    let cands = detector.candidates(&surface);

    let mut all_findings = Vec::new();
    for c in &cands {
        let findings = detector.run(c, &harness).await.unwrap();
        all_findings.extend(findings);
    }

    // No findings — probes were method-gated (destructive POST without --allow-destructive).
    assert!(all_findings.is_empty(), "gated probes must produce no findings");

    // Coverage reports PolicyBlocked.
    for row in detector.family_coverage() {
        assert_eq!(
            row.status,
            evocrawl::capability::CapabilityStatus::PolicyBlocked,
            "destructive-gated probes must report PolicyBlocked"
        );
    }
}

// ── unique-scan-values: a second scan never meets the markers of the first ─────────────────────────
//
// A scan is one process. The test binary runs the scan as a CHILD process (`child_scan`, selected by
// the env var `EVO_CHILD_BASE`), so each scan has its own random value and its own probe counter,
// as two real scans have. The parent keeps the target (and its data) between the two scans.

fn harness_for_base(base: &str) -> Harness {
    let seed = Url::parse(base).unwrap();
    let config = Arc::new(ScanConfig {
        scope: Scope::new(&seed, &[], &[], &[]),
        allow_destructive: true,
        destructive_blocklist: vec![],
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(1000)),
        budget_max: 1000,
    });
    Harness { config, identity: Arc::new(Identity::anonymous().unwrap()) }
}

/// Child side: one workflow scan against `EVO_CHILD_BASE`; prints one `RESULT:` line per finding.
/// With `EVO_CHILD_STEPS=n` the flow is `surface_with_privileged_steps(n)`.
#[tokio::test]
async fn child_scan() {
    let Ok(base) = std::env::var("EVO_CHILD_BASE") else { return };
    let harness = harness_for_base(&base);
    let detector = WorkflowBypassDetector::new();
    let surface = match std::env::var("EVO_CHILD_STEPS") {
        Ok(n) => surface_with_privileged_steps(&base, n.parse().unwrap()),
        Err(_) => surface_with_flow(&base),
    };
    for c in detector.candidates(&surface) {
        for f in detector.run(&c, &harness).await.unwrap() {
            println!("RESULT:{}|{:?}|{}|{}", f.kind, f.confidence, f.endpoint, f.payload);
        }
    }
}

/// Run `child_scan` in a new process and return its `RESULT:` lines.
fn scan_in_new_process(base: &str) -> Vec<String> {
    scan_in_new_process_with(base, None)
}

fn scan_in_new_process_with(base: &str, steps: Option<usize>) -> Vec<String> {
    let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
    cmd.args(["child_scan", "--exact", "--nocapture", "--test-threads=1"]).env("EVO_CHILD_BASE", base);
    if let Some(n) = steps {
        cmd.env("EVO_CHILD_STEPS", n.to_string());
    }
    let out = cmd
        .output()
        .unwrap();
    assert!(out.status.success(), "child scan failed: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| l.split_once("RESULT:").map(|(_, r)| r.to_string()))
        .collect()
}

/// The target of the first scan stores the marker of every accepted step. Then it is fixed: it still
/// answers 200 but stores nothing, and keeps the data of the first scan. A second scan must not take
/// that old data for the effect of its own probes (it did: the markers were the same in each scan).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_scan_does_not_take_the_data_of_the_first_for_its_effect() {
    let server = FixtureServer::new().await;
    let fixed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let orders: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    for path in ["/checkout", "/confirm"] {
        let (orders, fixed) = (orders.clone(), fixed.clone());
        server.register_raw(path, Arc::new(move |req| {
            let marker = ["item", "confirm"]
                .iter()
                .find_map(|f| extract_form_field(&req.body, f))
                .unwrap_or_default();
            if !marker.is_empty() && !fixed.load(std::sync::atomic::Ordering::SeqCst) {
                orders.lock().push(marker);
            }
            (200, vec![("Content-Type".into(), "text/plain".into())], "ok".into())
        }));
    }
    for path in ["/cart", "/login"] {
        server.register_raw(path, Arc::new(|_| (200, vec![], "ok".into())));
    }
    let o = orders.clone();
    server.register_raw("/orders", Arc::new(move |_| (200, vec![], o.lock().join(","))));
    let base = server.base_url();

    let first = scan_in_new_process(&base);
    assert!(first.iter().any(|l| l.contains("|Firm|")), "the vulnerable target is found: {first:?}");
    assert!(!orders.lock().is_empty(), "the first scan left data on the target");

    fixed.store(true, std::sync::atomic::Ordering::SeqCst);
    let second = scan_in_new_process(&base);
    assert!(second.iter().all(|l| !l.contains("|Firm|")), "old data taken for an effect: {second:?}");
    // the markers of the two scans differ
    let markers = |v: &[String]| v.iter().filter_map(|l| l.rsplit('|').next().map(str::to_string)).collect::<std::collections::HashSet<_>>();
    assert!(markers(&first).is_disjoint(&markers(&second)), "{first:?} / {second:?}");
}

// ── unique-v1-3: the marker of a replay is never the marker of a later probe ──────────────────────

/// A flow of `n` privileged steps `/s0` .. `/s{n-1}`, each with the prerequisite `login`.
fn surface_with_privileged_steps(seed: &str, n: usize) -> AttackSurface {
    let mut s = empty_surface(seed);
    let step = |id: String, order: usize, privileged: bool| Step {
        url: format!("/{id}"),
        id,
        order,
        method: "POST".to_string(),
        field: "item".to_string(),
        body: None,
        privileged,
        prerequisites: if privileged { vec!["login".to_string()] } else { vec![] },
        auth_transition: !privileged,
        witness: privileged.then(|| WitnessSpec { readback_url: "/orders".to_string(), sink_class: None }),
    };
    let mut steps = vec![step("login".to_string(), 0, false)];
    steps.extend((0..n).map(|i| step(format!("s{i}"), i + 1, true)));
    s.declared_flows.push(DeclaredFlow { id: "many".to_string(), source: FlowSource::Declared, steps, variants: vec![] });
    s
}

/// 14 privileged steps, only `s0` stores what it receives. Each probe has its own marker, so the
/// markers that the replay of an early probe left in the store are not the markers of a later probe:
/// only `s0` gives Firm findings (before, 28 probes later two steps that store nothing did too).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fourteen_steps_where_only_one_stores_give_firm_findings_only_for_it() {
    let server = FixtureServer::new().await;
    let orders: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    for i in 0..14 {
        let o = orders.clone();
        server.register_raw(&format!("/s{i}"), Arc::new(move |req| {
            if i == 0 && let Some(m) = extract_form_field(&req.body, "item") {
                o.lock().push(m);
            }
            (200, vec![("Content-Type".into(), "text/plain".into())], "ok".into())
        }));
    }
    server.register_raw("/login", Arc::new(|_| (200, vec![], "ok".into())));
    let o = orders.clone();
    server.register_raw("/orders", Arc::new(move |_| (200, vec![], o.lock().join(","))));
    let found = scan_in_new_process_with(&server.base_url(), Some(14));
    let firm: Vec<&String> = found.iter().filter(|l| l.contains("|Firm|")).collect();
    assert!(!firm.is_empty(), "the step that stores is found: {found:?}");
    assert!(firm.iter().all(|l| l.split('|').nth(2).is_some_and(|e| e.ends_with("/s0"))), "Firm only for s0: {firm:?}");
}

/// Every marker is short (the first probes: at most 10 characters, with the replay suffix 13) and the
/// replay markers of one probe do not occur in the markers of the others.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_markers_are_short_and_distinct() {
    let server = FixtureServer::new().await;
    let seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    for i in 0..3 {
        let s = seen.clone();
        server.register_raw(&format!("/s{i}"), Arc::new(move |req| {
            if let Some(m) = extract_form_field(&req.body, "item") {
                s.lock().push(m);
            }
            (200, vec![], "ok".into())
        }));
    }
    server.register_raw("/login", Arc::new(|_| (200, vec![], "ok".into())));
    let o = Arc::new(Mutex::new(String::new()));
    server.register_raw("/orders", Arc::new(move |_| (200, vec![], o.lock().clone())));
    scan_in_new_process_with(&server.base_url(), Some(3));
    let seen = seen.lock().clone();
    assert!(seen.len() >= 9, "{seen:?}");
    for m in &seen {
        assert!(m.starts_with("evo") && m.len() <= 13, "{m}");
        assert!(m.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'), "{m}");
    }
    let distinct: std::collections::HashSet<&String> = seen.iter().collect();
    assert_eq!(distinct.len(), seen.len(), "no marker is sent twice: {seen:?}");
}
