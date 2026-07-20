//! v12.0 multi-step foundation integration tests (BUILD-23, MULTISTEP-02, MULTISTEP-08, P70).
//!
//! Gated on `multistep` (a default `cargo test` sees zero tests here → default build untouched).
//! Net-free: an in-process login fixture drives `Harness::replay_flow` through the gate chain.
//! Covers the replay_flow orchestrator, reserved detectors, FamilyBudgets partitions, the
//! TaintChainRegistry, drain_and_correlate_chains, and the anti-inference type-level guard.

#![cfg(feature = "multistep")]

mod common;

use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use url::Url;

use evocrawl::capability::CapabilityStatus;
use evocrawl::crawl::StopReason;
use evocrawl::detect::Detector;
use evocrawl::detect::harness::{EnumBudget, Harness, Identity, ScanConfig};
use evocrawl::detect::multistep::reserved::{
    drain_and_correlate_chains, ChainCorrelation, ChainToken, PendingChain,
    ReservedMultistepDetector, TaintChainRegistry, RESERVED_FAMILY_CWES,
};
use evocrawl::detect::multistep::budget::{FamilyBudgets, MULTISTEP_FAMILIES};
use evocrawl::login::FormLogin;
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::report::AttackSurface;
use evocrawl::scope::Scope;
use evocrawl::surface::FlowSource;

use common::FixtureServer;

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
    }
}

fn register_login_fixture(server: &FixtureServer) {
    server.register_raw(
        "/login",
        Arc::new(move |_req| {
            (
                200,
                vec![("Content-Type".into(), "text/html".into())],
                "<html><body><form method=post action=\"/dashboard\">\
                 <input name=\"user\"><input name=\"pass\" type=\"password\">\
                 </form></body></html>"
                    .into(),
            )
        }),
    );
    server.register_raw(
        "/dashboard",
        Arc::new(move |_req| {
            (
                200,
                vec![("Content-Type".into(), "text/html".into())],
                "<html><body>welcome to your dashboard</body></html>".into(),
            )
        }),
    );
}

fn form_login(base: &str) -> FormLogin {
    FormLogin {
        login_url: format!("{base}/login"),
        user_field: "user".into(),
        pass_field: "pass".into(),
        username: "alice".into(),
        password: "s3cret".into(),
    }
}

// ── MULTISTEP-02: replay_flow orchestrator ─────────────────────────────────────

/// replay_flow routes TWO existing-door calls through inject_as_gated: the GET-login-page fetches
/// the form, parse_form extracts the fields, the POST-creds submits credentials. Both steps pass the
/// full gate chain (scope→method→destructive→budget→rate). The POST lands on /dashboard (NOT a login
/// page) at 2xx ⇒ authenticated=true.
#[tokio::test]
async fn replay_flow_routes_through_gate_chain() {
    let server = FixtureServer::new().await;
    register_login_fixture(&server);
    let harness = harness_for(&server);
    let login = form_login(&server.base_url());
    let witness = EnumBudget::new(64);

    let result = harness
        .replay_flow(&harness.identity, &login, &witness)
        .await
        .expect("replay_flow must not hard-error");

    // Step 1 — GET succeeded.
    let get_resp = result.get_login_page.expect("GET step must succeed");
    assert!(get_resp.body.contains("<form"), "GET must return the login form HTML");

    // Step 2 — POST succeeded.
    let post_resp = result
        .post_credentials
        .expect("POST step must be attempted")
        .expect("POST step must succeed");
    assert_eq!(post_resp.status, 200, "POST must land on /dashboard at 200");

    // Authenticated — /dashboard is NOT a login page + 2xx.
    assert!(result.authenticated, "login must appear to succeed");
}

/// Without --allow-destructive, the POST step is gate-denied (MethodDenied). The GET step passes
/// (GET is not destructive). replay_flow records BOTH outcomes honestly.
#[tokio::test]
async fn replay_flow_post_denied_without_allow_destructive() {
    let server = FixtureServer::new().await;
    register_login_fixture(&server);
    let seed = Url::parse(&server.base_url()).unwrap();
    let scope = Scope::new(&seed, &[], &[], &[]);
    let budget = 1000usize;
    let config = Arc::new(ScanConfig {
        scope,
        allow_destructive: false, // ← POST denied
        destructive_blocklist: vec![],
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(budget)),
        budget_max: budget,
    });
    let harness = Harness {
        config,
        identity: Arc::new(Identity::anonymous().unwrap()),
    };
    let login = form_login(&server.base_url());
    let witness = EnumBudget::new(64);

    let result = harness
        .replay_flow(&harness.identity, &login, &witness)
        .await
        .expect("replay_flow must not hard-error");

    // GET step — passes (GET is not destructive).
    assert!(result.get_login_page.is_ok(), "GET step must pass all gates");

    // POST step — MethodDenied (destructive gate fires without --allow-destructive).
    let post_err = result
        .post_credentials
        .expect("POST step must be attempted (GET succeeded)")
        .expect_err("POST must be MethodDenied");
    assert!(
        matches!(post_err, evocrawl::detect::harness::HarnessError::MethodDenied { .. }),
        "POST must be MethodDenied without --allow-destructive, got {post_err:?}"
    );
    assert!(!result.authenticated, "not authenticated when POST is denied");
}

/// replay_flow draws from the witness_budget partition (gate 4 spends the reserved EnumBudget, NOT
/// the shared detect budget). After a replay, the witness partition is decremented but the shared
/// budget is untouched.
#[tokio::test]
async fn replay_flow_spends_witness_budget_not_shared() {
    let server = FixtureServer::new().await;
    register_login_fixture(&server);
    let harness = harness_for(&server);
    let login = form_login(&server.base_url());
    let shared_before = harness.config.budget.load(std::sync::atomic::Ordering::Acquire);
    let witness = EnumBudget::new(64);
    let witness_before = witness.remaining();

    harness
        .replay_flow(&harness.identity, &login, &witness)
        .await
        .unwrap();

    // Shared budget untouched — replay_flow spent the witness partition.
    let shared_after = harness.config.budget.load(std::sync::atomic::Ordering::Acquire);
    assert_eq!(shared_before, shared_after, "shared budget must be untouched");
    // Witness partition spent 2 (GET + POST).
    assert_eq!(
        witness.remaining(),
        witness_before - 2,
        "witness budget must be decremented by 2 (GET + POST)"
    );
}

// ── Reserved detectors + FamilyBudgets ────────────────────────────────────────

#[test]
fn five_chain_reserved_detectors_all_unavailable() {
    // P71 shipped the real workflow-bypass oracle; only 5 chain-* reserved remain.
    let dets = evocrawl::detect::multistep::reserved_detectors();
    assert_eq!(dets.len(), 5);
    for det in &dets {
        for row in det.family_coverage() {
            assert_eq!(row.status, CapabilityStatus::Unavailable);
        }
        // Reserved detectors extract no candidates + emit no findings.
        assert!(det.candidates(&empty_surface("http://ex.com/")).is_empty());
    }
}

#[test]
fn reserved_detectors_names_match_cwes() {
    let names: Vec<&str> = RESERVED_FAMILY_CWES.iter().map(|(n, _)| *n).collect();
    let dets = evocrawl::detect::multistep::reserved_detectors();
    let det_names: Vec<&str> = dets.iter().map(|d| d.name()).collect();
    assert_eq!(names, det_names);
    // workflow-bypass is NOT in the reserved set (P71 shipped it as a real oracle).
    assert!(!det_names.contains(&"workflow-bypass"));
    // CWE-840 NEVER appears.
    for &(_, cwe) in RESERVED_FAMILY_CWES {
        assert_ne!(cwe, 840);
    }
}

#[test]
fn family_budgets_six_partitions_with_witness() {
    let fb = FamilyBudgets::with_defaults();
    assert_eq!(MULTISTEP_FAMILIES.len(), 6);
    for &name in MULTISTEP_FAMILIES {
        let partition = fb.for_family(name).expect("partition must exist");
        assert_eq!(partition.probe_budget().remaining(), 64);
        assert_eq!(partition.witness_budget().remaining(), 64);
    }
}

// ── TaintChainRegistry ─────────────────────────────────────────────────────────

#[test]
fn taint_chain_registry_record_take_dedup() {
    let reg = TaintChainRegistry::new();
    reg.record(PendingChain {
        marker: "EVOCHAIN1z-SSRF".into(),
        family: "chain-ssrf".into(),
        kind: "chain-ssrf".into(),
        cwe: 918,
        confidence: evocrawl::detect::findings::Confidence::Firm,
        source_endpoint: "/profile".into(),
        sink_url: "/fetch".into(),
        note: "test".into(),
    });
    assert_eq!(reg.pending_len(), 1);
    let taken = reg.take("EVOCHAIN1z-SSRF");
    assert!(taken.is_some());
    assert!(reg.take("EVOCHAIN1z-SSRF").is_none(), "dedup: second take is None");
}

#[test]
fn drain_and_correlate_chains_consumes_only_correlated() {
    let reg = TaintChainRegistry::new();
    for (marker, sink) in [("A", "/s1"), ("B", "/s2")] {
        reg.record(PendingChain {
            marker: marker.into(),
            family: "chain-sqli".into(),
            kind: "chain-sqli".into(),
            cwe: 89,
            confidence: evocrawl::detect::findings::Confidence::Firm,
            source_endpoint: "/src".into(),
            sink_url: sink.into(),
            note: "test".into(),
        });
    }
    let correlated = drain_and_correlate_chains(&reg, |m, _p| {
        if m == "A" {
            Some(ChainCorrelation {
                marker: m.into(),
                sink_url: "/s1".into(),
                evidence: "surfaced".into(),
            })
        } else {
            None
        }
    });
    assert_eq!(correlated.len(), 1);
    assert_eq!(correlated[0].marker, "A");
    assert_eq!(reg.pending_len(), 1, "B stays pending");
}

#[test]
fn chain_token_carries_marker_only() {
    let t = ChainToken::new("EVOCHAIN42z-CMDI");
    assert_eq!(t.marker, "EVOCHAIN42z-CMDI");
}

// ── Anti-inference type-level guard (MULTISTEP-08) ─────────────────────────────

/// FlowSource has exactly TWO variants: Declared + SpecDerived. There is NO TraceInferred variant
/// — the type system forbids an inferred state machine from ever becoming a probe target. This IS
/// the anti-inference hard rule, lifted verbatim from v11 BIZLOGIC-08 (InvariantSource).
#[test]
fn anti_inference_flowsource_has_no_trace_inferred() {
    // Exhaustive match: if a third variant were added, this would fail to compile.
    for source in [FlowSource::Declared, FlowSource::SpecDerived] {
        let s = match source {
            FlowSource::Declared => "declared",
            FlowSource::SpecDerived => "spec-derived",
        };
        assert!(!s.is_empty());
    }
}
