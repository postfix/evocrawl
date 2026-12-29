//! v15.0 Phase 86 — End-to-end trio witness + fitness + runtime honesty.
//!
//! The acceptance proof that v13's active-discovery loop is NO LONGER DORMANT — exercised
//! NET-FREE over the `tests/common` raw-tokio [`FixtureServer`] with the **PRODUCTION**
//! [`OpenApiAdapter`] over the **real gated door** (`Harness::replay_as_metered`), NOT a stub
//! (red-team m8). No live server; determinism preserved.
//!
//!   - **DISCOVER-10 (witness):** the production `OpenApiAdapter` + `discover_active` reach
//!     `Confirmed` reachability via an actually-executed ≥2-of-3 discriminator probe against a
//!     fixture that reflects the `_disc` token, and the production executor-realize path
//!     (`DefaultExecutor` → `realize_invoke_metered` → `OpenApiAdapter::synthesize` →
//!     `execute_for_discovery` → `replay_as_metered`) yields `calibrated_ops > 0`; a PAIRED
//!     non-reflecting endpoint stays `Unconfirmed`. The openapi GET leg is read-classified
//!     (`classify_probe` → `Idempotent`) so the witness runs net-free in the DEFAULT gate (no
//!     `--allow-destructive`).
//!   - **FIT-02:** a pre-registered ablation (discovery-ON vs discovery-OFF) over the same
//!     net-free fixture shows a `w_discover` fitness delta > 0 ATTRIBUTABLE to a REALIZED +
//!     canary-calibrated discovery (not fixture noise) — closing v13's moot-fitness gap
//!     (`calibrated_ops` was structurally 0 for the production adapter).
//!   - **DISCOVER-11 (two-axis honesty at runtime):** reachability reaches `Confirmed` ONLY via
//!     the executed ≥2-of-3 probe; an UNPROBED op renders `Unconfirmed` (never surface-inferred);
//!     SOURCING (`DiscoveryProvenance`) renders SEPARATELY from EVIDENCE-STATUS
//!     (`DiscoveryEvidence`); the closed enums carry NO `TraceInferred` variant.
//!
//! HONEST TRIO SCOPING (red-team m7): only the **openapi** leg reaches `Confirmed`+calibrated.
//! GraphQL's `synthesize` embeds the `_disc` binding as a selection-set FIELD NAME
//! (`query { <field> { _disc } }`), NOT the token VALUE — so a reflecting fixture cannot echo the
//! run-scoped token ⇒ `reachability_verdict` sees 0 hits ⇒ never `Confirmed`. WebSocket send is
//! write-ish egress ⇒ `classify_probe` ⇒ `Mutating` ⇒ `PolicyBlocked`, never probed. Both are
//! honestly DROPPED from the Confirmed-leg claim; openapi-alone satisfies the witness.

#![cfg(feature = "discover")]
// A `Weights` literal ends with `..Weights::default()`, so a weight that a feature adds does not stop it
// from compiling; with fewer features the literal names every field, and the update has no effect.
#![allow(clippy::needless_update)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use evocrawl::detect::harness::{Harness, Identity, ScanConfig};
use evocrawl::evo::{
    Action, DefaultExecutor, DiscoveryBudget, ElementRef, Executor, Fitness, Gene, Sequence,
    WeightedFitness, Weights, discover_active,
};
use evocrawl::protocol::openapi::OpenApiAdapter;
use evocrawl::protocol::{DiscoveryEvidence, DiscoveryPolicy, DiscoveryProvenance};
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::report::AttackSurface;
use evocrawl::scope::Scope;
use evocrawl::surface::DiscoveredEndpoint;

mod common;
use common::FixtureServer;

// ── net-free fixture substrate ──────────────────────────────────────────────────

/// Register a `/api` route on `server` that REFLECTS the `_disc` query param into the response
/// body — so a discriminator token (or an `esm` calibration canary) threaded onto the GET URL by
/// the production `OpenApiAdapter::execute_for_discovery` is echoed back (the ≥2-of-3 witness /
/// the canary-echo calibration oracle). Net-free (loopback).
fn register_reflecting_api(server: &FixtureServer) {
    server.register(
        "/api",
        Arc::new(|req: &common::FixtureRequest| {
            let disc = common::query_param(&req.query, "_disc").unwrap_or_default();
            (
                200u16,
                "text/plain".to_string(),
                format!("ok id=1 _disc={disc}"),
            )
        }),
    );
}

/// A `Harness` scoped to `base` (same-origin allowed) with an OBSERVABLE detect budget (so the
/// reserved-partition-only spend invariant can be asserted).
fn harness_for(base: &str, detect_budget: usize) -> Harness {
    let seed = url::Url::parse(base).unwrap();
    let scope = Scope::new(&seed, &[], &[], &[]);
    let config = Arc::new(ScanConfig {
        scope,
        allow_destructive: false,
        destructive_blocklist: vec![],
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(detect_budget)),
        budget_max: detect_budget,
    });
    let identity = Arc::new(Identity::anonymous().unwrap());
    Harness { config, identity }
}

/// Build an `AttackSurface` carrying ONE discovered endpoint (`method path` on `base`) so the
/// production `OpenApiAdapter::discover` (`recover_from_surface`) recovers a candidate op pointing
/// at the fixture. Mirrors the shipped `discover_active.rs` surface shape (all `proto`-gated fields
/// present under `discover`).
fn surface_with_endpoint(base: &str, path: &str, method: &str) -> AttackSurface {
    AttackSurface {
        seed: format!("{base}/"),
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
        discovered_endpoints: vec![DiscoveredEndpoint {
            url: format!("{base}{path}"),
            method: method.to_string(),
            source: "route-template".to_string(),
        }],
        evo: Default::default(),
        evo_fidelity: None,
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

fn policy(active: bool) -> DiscoveryPolicy {
    DiscoveryPolicy {
        allow_active_probe: active,
        enum_budget: 100,
    }
}

/// The producer `Invoke` gene the executor realizes. The op-id carries the ABSOLUTE URL (the
/// production `OpenApiAdapter::synthesize` recovers it via the op-id fallback), and the `_disc`
/// binding value is an `esm` calibration canary the reflecting fixture echoes back full-token.
fn openapi_invoke_gene(base: &str, canary: &str) -> Gene {
    Gene::new(
        ElementRef::new(format!("op:openapi:GET {base}/api")),
        Action::Invoke,
        Some(format!("{{\"_disc\":\"{canary}\"}}")),
    )
}

// ══ DISCOVER-10 witness — the acceptance proof (openapi Confirmed + calibrated) ══

#[tokio::test]
async fn witness_openapi_confirmed_reachability_and_calibrated_ops() {
    let server = FixtureServer::new().await;
    register_reflecting_api(&server);
    let base = server.base_url();

    // ── LEG A: Confirmed reachability via an actually-executed ≥2-of-3 probe ──
    // Production OpenApiAdapter + production discover_active orchestrator + the real metered GET
    // door (execute_for_discovery → replay_as_metered) + the loopback fixture reflecting `_disc`.
    let harness = harness_for(&base, 1000);
    let detect_before = harness.config.budget.load(Ordering::Acquire);
    let reserved = DiscoveryBudget::new(100);
    let adapter = OpenApiAdapter::new();
    let ops = discover_active(
        &adapter,
        &surface_with_endpoint(&base, "/api", "GET"),
        &policy(true),
        &reserved,
        &harness,
        7,
    )
    .await;
    let op = ops
        .iter()
        .find(|o| o.id.contains("/api"))
        .expect("the /api GET op was recovered + probed");
    assert!(
        op.reachable,
        "≥2-of-3 token echoes ⇒ reachable=true (Confirmed)"
    );
    assert_eq!(
        op.evidence_status,
        DiscoveryEvidence::Confirmed,
        "the EVIDENCE-STATUS axis is Confirmed (actually-executed ≥2-of-3 witness)"
    );
    assert_eq!(
        op.provenance,
        DiscoveryProvenance::Probed,
        "the SOURCING axis flips to Probed on confirmation"
    );
    // Non-starvation held at the REAL metered door: the reserved partition was spent, the shared
    // detect budget was UNTOUCHED (RT-13 / locked-constraint #7).
    assert!(
        reserved.remaining() < 100,
        "the K=3 probes spent the RESERVED partition"
    );
    assert_eq!(
        harness.config.budget.load(Ordering::Acquire),
        detect_before,
        "the shared detect budget is UNTOUCHED by discovery probing"
    );

    // ── LEG B: calibrated_ops > 0 through the PRODUCTION executor-realize path ──
    // DefaultExecutor → realize_invoke_metered → OpenApiAdapter::synthesize → execute_for_discovery
    // → replay_as_metered; the `esm7` canary echoes ⇒ the realized op is CALIBRATED.
    let harness2 = Arc::new(harness_for(&base, 1000));
    let detect_before2 = harness2.config.budget.load(Ordering::Acquire);
    let reserved2 = DiscoveryBudget::new(50);
    let mut exec = DefaultExecutor::new(Arc::clone(&harness2), vec![]);
    exec.register_adapter(Arc::new(OpenApiAdapter::new()));
    exec.set_discovery_budget(reserved2.clone());
    let seq = Sequence::new(vec![openapi_invoke_gene(&base, "esm7")]);
    let out = exec.evaluate(&seq).await;
    assert!(
        out.calibrated_ops > 0,
        "the PRODUCTION openapi realize path yields calibrated_ops>0 (canary echoed): got {}",
        out.calibrated_ops
    );
    assert!(
        out.recovered_ops > 0,
        "the realized+observed op was normalized (recovered_ops>0)"
    );
    assert_eq!(
        harness2.config.budget.load(Ordering::Acquire),
        detect_before2,
        "the realized Invoke spent the reserved partition, NOT the shared detect budget"
    );
    assert!(
        reserved2.remaining() < 50,
        "the realized Invoke spent the reserved partition via replay_as_metered's gate 4"
    );
}

/// DISCOVER-10 witness (paired control): a NON-reflecting endpoint is PROBED (K=3 actual sends)
/// but never echoes the token ⇒ stays `Unconfirmed`, `reachable=false` (no fixture short-circuit;
/// the same production adapter + real door, only the endpoint differs).
#[tokio::test]
async fn witness_paired_non_reflecting_endpoint_stays_unconfirmed() {
    let server = FixtureServer::new().await;
    register_reflecting_api(&server);
    let base = server.base_url();
    let harness = harness_for(&base, 1000);
    let adapter = OpenApiAdapter::new();
    // `/safe` is the FixtureServer's pre-registered static (non-reflecting) route.
    let ops = discover_active(
        &adapter,
        &surface_with_endpoint(&base, "/safe", "GET"),
        &policy(true),
        &DiscoveryBudget::new(100),
        &harness,
        7,
    )
    .await;
    let op = ops
        .iter()
        .find(|o| o.id.contains("/safe"))
        .expect("the /safe GET op was recovered + probed");
    assert!(!op.reachable, "0 token echoes ⇒ reachable=false");
    assert_eq!(
        op.evidence_status,
        DiscoveryEvidence::Unconfirmed,
        "a probed-but-unechoed op stays Unconfirmed (never a false Confirmed)"
    );
    assert_ne!(
        op.provenance,
        DiscoveryProvenance::Probed,
        "a non-confirmed op never flips SOURCING to Probed"
    );
}

// ══ FIT-02 — pre-registered ablation over the REAL realize path ══════════════════
//
// PRE-REGISTERED PROTOCOL (recorded here BEFORE the run):
//   Fixture: the loopback FixtureServer reflecting `_disc` at `/api` (net-free).
//   Executor: the REAL DefaultExecutor realizing ONE `op:openapi:GET <base>/api` Invoke gene
//     carrying an `esm7` calibration canary, through the metered door + the PRODUCTION adapter.
//   discovery-ON  = OpenApiAdapter registered  ⇒ the op is realized + canary-echoed ⇒ calibrated_ops>0.
//   discovery-OFF = NO adapter registered       ⇒ realize_invoke_metered finds no adapter ⇒ calibrated_ops=0.
//   Weights: w_discover=25 (all v3 proxies identical between arms; the Invoke-only sequence
//     produces zero submit/fill/surface/state signal in BOTH arms — RT-14 isolatability).
//   Metric: fitness delta = score(ON) - score(OFF). Threshold: delta > 0, AND delta ==
//     calibrated_ops(ON) * w_discover (the contribution is attributable ONLY to the realized
//     discovery, not to fixture noise). Seed-free (Invoke-only evaluate is RNG-free); single reading.

#[tokio::test]
async fn fit02_w_discover_ablation_delta_attributable_to_realized_discovery() {
    let server = FixtureServer::new().await;
    register_reflecting_api(&server);
    let base = server.base_url();

    let w_discover = 25.0_f64;
    let weights = Weights {
        w_submit: 10.0,
        w_fill: 5.0,
        w_surface: 20.0,
        w_state: 15.0,
        p_invalid: -2.0,
        w_discover,
        w_novel_ops: 0.0,
        ..Weights::default()
    };
    let scorer = WeightedFitness::new(weights);

    // discovery-ON: the PRODUCTION adapter is registered ⇒ the Invoke is realized + calibrated.
    let harness_on = Arc::new(harness_for(&base, 1000));
    let mut exec_on = DefaultExecutor::new(Arc::clone(&harness_on), vec![]);
    exec_on.register_adapter(Arc::new(OpenApiAdapter::new()));
    exec_on.set_discovery_budget(DiscoveryBudget::new(50));
    let out_on = exec_on
        .evaluate(&Sequence::new(vec![openapi_invoke_gene(&base, "esm7")]))
        .await;

    // discovery-OFF: NO adapter ⇒ the SAME gene realizes nothing ⇒ calibrated_ops=0.
    let harness_off = Arc::new(harness_for(&base, 1000));
    let mut exec_off = DefaultExecutor::new(Arc::clone(&harness_off), vec![]);
    exec_off.set_discovery_budget(DiscoveryBudget::new(50));
    let out_off = exec_off
        .evaluate(&Sequence::new(vec![openapi_invoke_gene(&base, "esm7")]))
        .await;

    let f_on = scorer.score(&out_on);
    let f_off = scorer.score(&out_off);
    let delta = f_on - f_off;

    // The single reading (printed).
    println!(
        "FIT-02 ablation (single reading): calibrated_ops on={} off={}, w_discover={}, \
         score_on={} score_off={} delta={}",
        out_on.calibrated_ops, out_off.calibrated_ops, w_discover, f_on, f_off, delta
    );

    assert!(
        out_on.calibrated_ops > 0,
        "discovery-ON realized a calibrated op (the effect under test)"
    );
    assert_eq!(
        out_off.calibrated_ops, 0,
        "discovery-OFF realizes nothing (no adapter) — the ablation control"
    );
    assert!(delta > 0.0, "w_discover contributes a NON-ZERO fitness term: {delta}");
    assert!(
        (delta - out_on.calibrated_ops as f64 * w_discover).abs() < 1e-9,
        "the fitness delta is attributable ONLY to the realized calibrated discovery \
         (delta {delta} == calibrated_ops {} * w_discover {w_discover})",
        out_on.calibrated_ops
    );
}

// ══ DISCOVER-11 — two-axis reachability honesty at runtime ═══════════════════════

#[tokio::test]
async fn discover11_two_axis_reachability_honesty() {
    let server = FixtureServer::new().await;
    register_reflecting_api(&server);
    let base = server.base_url();
    let harness = harness_for(&base, 1000);

    // (1) Confirmed ONLY via the executed ≥2-of-3 probe: the two axes are set INDEPENDENTLY.
    let confirmed = discover_active(
        &OpenApiAdapter::new(),
        &surface_with_endpoint(&base, "/api", "GET"),
        &policy(true),
        &DiscoveryBudget::new(100),
        &harness,
        7,
    )
    .await;
    let c = confirmed.iter().find(|o| o.id.contains("/api")).unwrap();
    assert_eq!(
        c.provenance,
        DiscoveryProvenance::Probed,
        "SOURCING axis = Probed"
    );
    assert_eq!(
        c.evidence_status,
        DiscoveryEvidence::Confirmed,
        "EVIDENCE-STATUS axis = Confirmed — a SEPARATE column from SOURCING"
    );
    assert!(c.reachable);

    // (2) An UNPROBED op (passive-only policy) renders Unconfirmed — NEVER surface-inferred — and
    // its SOURCING stays Observed (the two axes do not collapse: Unconfirmed evidence with a
    // non-Probed provenance).
    let unprobed = discover_active(
        &OpenApiAdapter::new(),
        &surface_with_endpoint(&base, "/api", "GET"),
        &policy(false),
        &DiscoveryBudget::new(100),
        &harness,
        7,
    )
    .await;
    let u = unprobed.iter().find(|o| o.id.contains("/api")).unwrap();
    assert!(!u.reachable, "an unprobed op is never reachable (no short-circuit)");
    assert_eq!(
        u.evidence_status,
        DiscoveryEvidence::Unconfirmed,
        "unprobed ⇒ Unconfirmed (never surface-inferred to Confirmed/Probed)"
    );
    assert_eq!(
        u.provenance,
        DiscoveryProvenance::Observed,
        "SOURCING renders SEPARATELY — still Observed, NOT promoted to Probed without a probe"
    );

    // (3) Closed-enum anti-inference guard: NEITHER axis has a `TraceInferred` variant.
    for v in [
        DiscoveryEvidence::Confirmed,
        DiscoveryEvidence::Probed,
        DiscoveryEvidence::Inferred,
        DiscoveryEvidence::Unconfirmed,
        DiscoveryEvidence::PolicyBlocked,
        DiscoveryEvidence::Unavailable,
    ] {
        let s = serde_json::to_string(&v).unwrap();
        assert!(!s.to_lowercase().contains("trace"), "EVIDENCE-STATUS has no TraceInferred: {s}");
    }
    for v in [
        DiscoveryProvenance::Declared,
        DiscoveryProvenance::SpecDerived,
        DiscoveryProvenance::Observed,
        DiscoveryProvenance::Inferred,
        DiscoveryProvenance::Probed,
    ] {
        let s = serde_json::to_string(&v).unwrap();
        assert!(!s.to_lowercase().contains("trace"), "SOURCING has no TraceInferred: {s}");
    }
}
