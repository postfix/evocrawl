//! v19.0 Phase 111 — BUILD-36 comprehensive end-to-end undocumented-discovery witness.
//!
//! The WHOLE loop, net-free, over the `tests/common` raw-tokio [`FixtureServer`] with BOTH
//! PRODUCTION adapters ([`OpenApiAdapter`] + [`GraphQlAdapter`]) registered and every probe riding
//! the real reserved `*_metered` doors on the reserved [`DiscoveryBudget`] — NOT a stub. A loopback
//! fixture serves a documented spec {A,B} + an UNDOCUMENTED op C + an UNDOCUMENTED GraphQL field.
//! Proves, end-to-end:
//!
//!   - **Ablation, attributable (BUILD-36):** discovery-ON reaches C (a 200-vs-404 calibrated
//!     differential) + the field `adminUsers` (a D107-U1 type-error differential) ⇒
//!     `confirmed_undoc_ops == 2`; discovery-OFF (empty sequence) confirms nothing. The `w_novel_ops`
//!     contribution is ISOLATED from the D110-DOUBLE-CREDIT (a Confirmed undoc op additively credits
//!     BOTH `calibrated_ops`→`w_discover` AND `confirmed_undoc_ops`→`w_novel_ops`): the marginal
//!     `w_novel_ops` steering is exactly `confirmed_undoc_ops * w_novel_ops`.
//!   - **The FULL firing negative-control set (BUILD-36):** soft-404-everything (op ⇒ Unconfirmed),
//!     blanket-echo (param ⇒ Unconfirmed — both the param key and the control key reflect),
//!     known-absent field (GraphQL ⇒ Unconfirmed), suggestions-disabled (GraphQL masks both the
//!     suggestion AND the error ⇒ Degraded, NOT a false Confirmed). Each ⇒ zero `confirmed_undoc_ops`
//!     + zero folded surface.
//!   - **Reserved budget bounds probes; detect budget UNTOUCHED (BUILD-36 / SEC-20):** every probe
//!     spends the reserved `DiscoveryBudget` partition; the shared detect budget delta is 0.
//!   - **Fixed-seed byte-identical re-run (BUILD-36):** two runs of the same fixture yield identical
//!     discovery counts + byte-identical folded surface.
//!   - **OUT-21 round-trip of the REAL produced surface:** the ops the loop actually confirmed fold
//!     back Guessed-tagged and round-trip across JSON / NDJSON / SARIF 2.1.0 as SURFACE facts (never a
//!     SARIF result), carrying `DiscoveryProvenance::Guessed` + `evidence_status=Confirmed`.

#![cfg(feature = "discover")]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use evocrawl::crawl::StopReason;
use evocrawl::detect::ScanReport;
use evocrawl::detect::harness::{Harness, Identity, ScanConfig};
use evocrawl::detect::sarif::to_sarif;
use evocrawl::evo::{
    Action, DefaultExecutor, DiscoveryBudget, ElementRef, Executor, Fitness, GUESSED_BINDING_KEY,
    GUESSED_ENDPOINT_KEY, GUESSED_EVIDENCE_TAG, Gene, Sequence, WeightedFitness, Weights,
    discovery_coverage_table, fold_ops_into_surface,
};
use evocrawl::protocol::graphql::GraphQlAdapter;
use evocrawl::protocol::openapi::OpenApiAdapter;
use evocrawl::protocol::{DiscoveryProvenance, RecoveredOperation};
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::report::AttackSurface;
use evocrawl::scope::Scope;
use evocrawl::surface::RestOperation;

mod common;
use common::{FixtureRequest, FixtureServer};

// ── net-free fixture substrate ──────────────────────────────────────────────────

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

fn guessed_rest_gene(op_ref: &str) -> Gene {
    Gene::new(
        ElementRef::new(op_ref.to_string()),
        Action::Invoke,
        Some(format!("{{\"{GUESSED_BINDING_KEY}\":\"1\"}}")),
    )
}

fn guessed_gql_gene(field: &str, endpoint: &str) -> Gene {
    let ep = serde_json::to_string(endpoint).unwrap();
    Gene::new(
        ElementRef::new(format!("op:graphql:query {field}")),
        Action::Invoke,
        Some(format!(
            "{{\"{GUESSED_BINDING_KEY}\":\"1\",\"{GUESSED_ENDPOINT_KEY}\":{ep}}}"
        )),
    )
}

const GQL_NOT_FOUND: &str =
    "{\"errors\":[{\"message\":\"Cannot query field \\\"X\\\" on type \\\"Query\\\".\"}]}";

/// The comprehensive fixture: a DOCUMENTED spec {A,B} (`/api/a`, `/api/b` — the known surface), an
/// UNDOCUMENTED op C (`/api/secret`: a distinct 200 vs the default-404 miss baseline), and an
/// UNDOCUMENTED GraphQL field (`adminUsers`: the D107-U1 differential — the real field yields no
/// error, every OTHER field incl. the bogus control yields `Cannot query field`). Undocumented C and
/// the field are NOT in the spec {A,B}, so reaching them is genuine beyond-spec discovery.
fn register_spec_and_undoc(server: &FixtureServer) {
    let doc = |body: &'static str| {
        let b = body.to_string();
        Arc::new(move |_r: &FixtureRequest| {
            (200u16, "application/json".to_string(), b.clone())
        }) as common::Handler
    };
    // Documented spec {A,B} (the known surface).
    server.register("/api/a", doc("{\"a\":1}"));
    server.register("/api/b", doc("{\"b\":2}"));
    // Undocumented op C — distinct 200 vs the default-404 miss baseline ⇒ calibrated differential.
    server.register("/api/secret", doc("{\"secret\":true}"));
    // Undocumented GraphQL field — the 04a type-error differential.
    server.register(
        "/graphql",
        Arc::new(|r: &FixtureRequest| {
            if r.body.contains("adminUsers") {
                (
                    200u16,
                    "application/json".to_string(),
                    "{\"data\":{\"adminUsers\":null}}".to_string(),
                )
            } else {
                (200u16, "application/json".to_string(), GQL_NOT_FOUND.to_string())
            }
        }),
    );
}

/// Build a discover executor with BOTH production adapters on a reserved budget.
fn undoc_executor(harness: &Arc<Harness>, reserved: &DiscoveryBudget) -> DefaultExecutor {
    let mut exec = DefaultExecutor::new(Arc::clone(harness), vec![]);
    exec.register_adapter(Arc::new(OpenApiAdapter::new()));
    exec.register_adapter(Arc::new(GraphQlAdapter::new()));
    exec.set_discovery_budget(reserved.clone());
    exec
}

fn full_weights(w_novel_ops: f64) -> Weights {
    Weights {
        w_submit: 10.0,
        w_fill: 5.0,
        w_surface: 20.0,
        w_state: 15.0,
        p_invalid: -2.0,
        w_discover: 12.0,
        w_novel_ops,
    }
}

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
        stopped_reason: StopReason::Completed,
        pages: vec![],
        forms: vec![],
        endpoints: vec![],
        discovered_endpoints: vec![],
        evo: Default::default(),
        evo_fidelity: None,
        declared_invariants: Vec::new(),
    }
}

/// The two guessed genes the ON run drives: the undocumented op C + the undocumented GraphQL field.
fn on_sequence(base: &str) -> Sequence {
    let rest = guessed_rest_gene(&format!("op:openapi:GET {base}/api/secret"));
    let gql = guessed_gql_gene("adminUsers", &format!("{base}/graphql"));
    Sequence::new(vec![rest, gql])
}

// ══ BUILD-36 core — ablation: ON reaches C + field Confirmed, OFF does not (attributable) ══════

#[tokio::test]
async fn discovery_on_reaches_undocumented_c_and_field_off_does_not() {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    register_spec_and_undoc(&server);

    // Discovery ON — the whole loop over the production adapters + real metered doors.
    let harness = Arc::new(harness_for(&base, 1000));
    let reserved = DiscoveryBudget::new(500);
    let mut exec = undoc_executor(&harness, &reserved);
    let on = exec.evaluate(&on_sequence(&base)).await;

    assert_eq!(
        on.confirmed_undoc_ops, 2,
        "ON: the undocumented op C + the undocumented GraphQL field both reach Confirmed \
         (beyond the documented spec {{A,B}})"
    );
    // The confirmed undocumented surface really folds back (Guessed-tagged, evidence Confirmed).
    let ops = exec.recovered_operations();
    assert_eq!(ops.len(), 2, "both confirmed undocumented ops are retained for fold-back");
    for op in ops {
        assert_eq!(op.provenance, DiscoveryProvenance::Guessed, "folded as Guessed provenance");
        assert_eq!(
            op.evidence_status,
            evocrawl::protocol::DiscoveryEvidence::Confirmed,
            "a Confirmed undocumented op carries evidence_status=Confirmed"
        );
        assert!(
            op.evidence.iter().any(|e| e == GUESSED_EVIDENCE_TAG),
            "carries the reserved Guessed evidence-string (✎RT-M3)"
        );
    }
    let confirmed_ids: Vec<&str> = ops.iter().map(|o| o.id.as_str()).collect();
    assert!(
        confirmed_ids.iter().any(|id| id.contains("/api/secret")),
        "the undocumented REST op C is among the confirmed surface"
    );
    assert!(
        confirmed_ids.iter().any(|id| id.contains("adminUsers")),
        "the undocumented GraphQL field is among the confirmed surface"
    );

    // Discovery OFF — the SAME fixture, but no guessed genes minted ⇒ nothing undocumented confirmed.
    let harness_off = Arc::new(harness_for(&base, 1000));
    let reserved_off = DiscoveryBudget::new(500);
    let mut exec_off = undoc_executor(&harness_off, &reserved_off);
    let off = exec_off.evaluate(&Sequence::new(vec![])).await;
    assert_eq!(off.confirmed_undoc_ops, 0, "OFF: no undocumented surface is confirmed");
    assert!(exec_off.recovered_operations().is_empty(), "OFF: no folded undocumented surface");
}

#[tokio::test]
async fn w_novel_ops_ablation_is_attributable_isolating_double_credit() {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    register_spec_and_undoc(&server);

    let harness = Arc::new(harness_for(&base, 1000));
    let reserved = DiscoveryBudget::new(500);
    let mut exec = undoc_executor(&harness, &reserved);
    let on = exec.evaluate(&on_sequence(&base)).await;
    let off = off_outcome();
    assert_eq!(on.confirmed_undoc_ops, 2, "ON confirms the op + the field");

    // Isolate w_novel_ops from the D110-DOUBLE-CREDIT: score the ON outcome with the weight ON vs OFF
    // (all other weights held constant — RT-14). The marginal contribution is exactly
    // confirmed_undoc_ops * w_novel_ops.
    let w_on = WeightedFitness::new(full_weights(12.0));
    let w_off = WeightedFitness::new(full_weights(0.0));
    let weight_delta = w_on.score(&on) - w_off.score(&on);
    assert_eq!(
        weight_delta,
        2.0 * 12.0,
        "the w_novel_ops term contributes exactly confirmed_undoc_ops * w_novel_ops"
    );
    assert!(weight_delta > 0.0, "attributable w_novel_ops delta > 0 (BUILD-36 ablation)");

    // The full discovery-ON-vs-OFF run advantage MIXES both rewards (double-credit); the w_novel_ops
    // marginal contribution to that advantage is exactly its 2*w_novel_ops (removing the weight
    // removes exactly that steering).
    let run_delta = w_on.score(&on) - w_on.score(&off);
    let advantage_without_novel = w_off.score(&on) - w_off.score(&off);
    assert_eq!(
        run_delta,
        2.0 * 12.0 + 2.0 * 12.0,
        "run advantage = calibrated_ops*w_discover + confirmed_undoc_ops*w_novel_ops (D110-DOUBLE-CREDIT)"
    );
    assert_eq!(
        run_delta - advantage_without_novel,
        2.0 * 12.0,
        "the ISOLATED w_novel_ops marginal contribution is exactly 2*w_novel_ops (double-credit accounted for)"
    );
    eprintln!(
        "BUILD-36 ABLATION: confirmed_undoc_ops={} w_novel_ops=12.0 => ATTRIBUTABLE weight_delta={weight_delta} \
         (=2*w_novel_ops, isolated); full run advantage(ON-OFF)={run_delta} (=2*w_discover + 2*w_novel_ops, \
         D110-DOUBLE-CREDIT); w_novel_ops marginal contribution={} (> 0)",
        on.confirmed_undoc_ops,
        run_delta - advantage_without_novel
    );
}

/// A discovery-OFF outcome (empty sequence, no adapters needed) — the ablation baseline.
fn off_outcome() -> evocrawl::evo::SequenceOutcome {
    evocrawl::evo::SequenceOutcome::default()
}

// ══ BUILD-36 — the FULL firing negative-control set ══════════════════════════════════════════════

#[tokio::test]
async fn firing_control_soft_404_everything_op_unconfirmed() {
    // soft-404-everything: every path (calibration controls AND the candidate) returns the SAME 200 ⇒
    // the op differential collapses ⇒ Unconfirmed (status!=404 alone is never a witness).
    let server = FixtureServer::new().await;
    let base = server.base_url();
    server.register_fallback(Arc::new(|_r: &FixtureRequest| {
        (200u16, "text/html".to_string(), "<html>ok</html>".to_string())
    }));

    let harness = Arc::new(harness_for(&base, 1000));
    let reserved = DiscoveryBudget::new(500);
    let mut exec = undoc_executor(&harness, &reserved);
    let out = exec
        .evaluate(&Sequence::new(vec![guessed_rest_gene(&format!(
            "op:openapi:GET {base}/api/ghost"
        ))]))
        .await;
    assert_eq!(out.confirmed_undoc_ops, 0, "soft-404-everything ⇒ op Unconfirmed ⇒ zero credit");
    assert!(exec.recovered_operations().is_empty(), "no surface promotion for a soft-404 op");
}

#[tokio::test]
async fn firing_control_blanket_echo_param_unconfirmed() {
    // blanket-echo: every path reflects the query string ⇒ BOTH the param key AND the non-param
    // control key reflect the token ⇒ NOT a real param ⇒ Unconfirmed (the reflection differential
    // collapses). Exercises the PARAM oracle leg (op_ref carries a `?query`).
    let server = FixtureServer::new().await;
    let base = server.base_url();
    server.register_fallback(Arc::new(|r: &FixtureRequest| {
        (200u16, "text/html".to_string(), format!("<html>{}</html>", r.query))
    }));

    let harness = Arc::new(harness_for(&base, 1000));
    let reserved = DiscoveryBudget::new(500);
    let mut exec = undoc_executor(&harness, &reserved);
    let out = exec
        .evaluate(&Sequence::new(vec![guessed_rest_gene(&format!(
            "op:openapi:GET {base}/api/thing?hidden=x"
        ))]))
        .await;
    assert_eq!(out.confirmed_undoc_ops, 0, "blanket-echo ⇒ param Unconfirmed (control also reflects)");
    assert!(exec.recovered_operations().is_empty(), "no surface promotion for a blanket-echo param");
}

#[tokio::test]
async fn firing_control_known_absent_field_unconfirmed() {
    // known-absent field: every field (the guessed one AND the bogus control) yields
    // `Cannot query field` ⇒ the guessed field is genuinely absent ⇒ Unconfirmed ⇒ zero credit.
    let server = FixtureServer::new().await;
    let base = server.base_url();
    server.register(
        "/graphql",
        Arc::new(|_r: &FixtureRequest| {
            (200u16, "application/json".to_string(), GQL_NOT_FOUND.to_string())
        }),
    );

    let harness = Arc::new(harness_for(&base, 1000));
    let reserved = DiscoveryBudget::new(500);
    let mut exec = undoc_executor(&harness, &reserved);
    let out = exec
        .evaluate(&Sequence::new(vec![guessed_gql_gene(
            "ghostField",
            &format!("{base}/graphql"),
        )]))
        .await;
    assert_eq!(out.confirmed_undoc_ops, 0, "known-absent field ⇒ Unconfirmed ⇒ zero credit");
    assert!(exec.recovered_operations().is_empty(), "no surface promotion for an absent field");
}

#[tokio::test]
async fn firing_control_suggestions_disabled_field_degraded_not_confirmed() {
    // suggestions-disabled: the engine masks BOTH suggestions AND the distinguishable error —
    // `{"data":null}` for EVERY field (incl. the bogus control) ⇒ the present-vs-absent differential
    // collapses ⇒ Degraded, NOT absent, NOT a false Confirmed ⇒ zero credit.
    let server = FixtureServer::new().await;
    let base = server.base_url();
    server.register(
        "/graphql",
        Arc::new(|_r: &FixtureRequest| {
            (200u16, "application/json".to_string(), "{\"data\":null}".to_string())
        }),
    );

    let harness = Arc::new(harness_for(&base, 1000));
    let reserved = DiscoveryBudget::new(500);
    let mut exec = undoc_executor(&harness, &reserved);
    let out = exec
        .evaluate(&Sequence::new(vec![guessed_gql_gene(
            "adminUsers",
            &format!("{base}/graphql"),
        )]))
        .await;
    assert_eq!(
        out.confirmed_undoc_ops, 0,
        "suggestions-disabled ⇒ Degraded ⇒ zero credit (never a false Confirmed)"
    );
    assert!(exec.recovered_operations().is_empty(), "no surface promotion for a Degraded verdict");
}

// ══ BUILD-36 — reserved budget bounds probes; shared detect budget UNTOUCHED ══════════════════════

#[tokio::test]
async fn reserved_budget_bounds_probes_detect_budget_untouched() {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    register_spec_and_undoc(&server);

    let harness = Arc::new(harness_for(&base, 1000));
    let detect_before = harness.config.budget.load(Ordering::Acquire);
    let reserved = DiscoveryBudget::new(500);
    let mut exec = undoc_executor(&harness, &reserved);
    let out = exec.evaluate(&on_sequence(&base)).await;

    assert_eq!(out.confirmed_undoc_ops, 2, "the loop confirms the op + the field");
    assert!(
        reserved.remaining() < 500,
        "probes were realized on the RESERVED DiscoveryBudget partition"
    );
    assert_eq!(
        harness.config.budget.load(Ordering::Acquire),
        detect_before,
        "the shared detect budget is UNTOUCHED (reserved EnumBudget partition only, harness.rs:490)"
    );
}

// ══ BUILD-36 — fixed-seed byte-identical re-run ══════════════════════════════════════════════════

#[tokio::test]
async fn fixed_seed_byte_identical_rerun() {
    async fn run(base: &str) -> (usize, usize, usize, Vec<(String, String, Vec<String>)>) {
        let harness = Arc::new(harness_for(base, 1000));
        let reserved = DiscoveryBudget::new(500);
        let mut exec = undoc_executor(&harness, &reserved);
        let out = exec.evaluate(&on_sequence(base)).await;
        let mut rest_ops: Vec<RestOperation> = Vec::new();
        let _ = fold_ops_into_surface(exec.recovered_operations(), &mut rest_ops);
        let surface: Vec<(String, String, Vec<String>)> = rest_ops
            .iter()
            .map(|o| (o.method.clone(), o.path.clone(), o.provenance.clone()))
            .collect();
        (out.confirmed_undoc_ops, out.novel_undoc_ops, out.calibrated_ops, surface)
    }

    let server = FixtureServer::new().await;
    let base = server.base_url();
    register_spec_and_undoc(&server);

    let a = run(&base).await;
    let b = run(&base).await;
    assert_eq!(a, b, "fixed-seed ⇒ byte-identical discovery counts + folded surface across runs");
    assert_eq!(a.0, 2, "both runs Confirm the op + the field");
}

// ══ BUILD-36 × OUT-21 — the REAL produced surface round-trips across JSON/NDJSON/SARIF ════════════

#[tokio::test]
async fn produced_undocumented_surface_round_trips_out21() {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    register_spec_and_undoc(&server);

    let harness = Arc::new(harness_for(&base, 1000));
    let reserved = DiscoveryBudget::new(500);
    let mut exec = undoc_executor(&harness, &reserved);
    let _ = exec.evaluate(&on_sequence(&base)).await;

    // The ops the loop ACTUALLY confirmed (not synthetic) — folded into a report as SURFACE facts.
    let produced: Vec<RecoveredOperation> = exec.recovered_operations().to_vec();
    assert_eq!(produced.len(), 2, "two produced undocumented ops to round-trip");

    let report = ScanReport {
        surface: empty_surface(&base),
        findings: Vec::new(),
        finding_fidelity: Vec::new(),
        coverage: Vec::new(),
        adapter_capabilities: Vec::new(),
        discovered_operations: produced.clone(),
        discovery_links: Vec::new(),
        discovery_coverage: discovery_coverage_table(),
        #[cfg(feature = "proto-grpcweb-mutate")]
        grpcweb_mutate_status: Vec::new(),
    };

    // ── JSON round-trip ──
    let json = serde_json::to_string(&report).unwrap();
    let back: ScanReport = serde_json::from_str(&json).unwrap();
    assert_eq!(back.discovered_operations, produced, "JSON round-trip changed the produced surface");
    assert!(json.contains("Guessed"), "produced surface carries the Guessed provenance in JSON");

    // ── NDJSON round-trip (per-record) ──
    let mut nd_buf = Vec::new();
    report.write_ndjson(&mut nd_buf).unwrap();
    let nd = String::from_utf8(nd_buf).unwrap();
    let mut nd_ops = Vec::new();
    for line in nd.lines() {
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        if v.get("kind").and_then(|k| k.as_str()) == Some("discovered_operation") {
            nd_ops.push(serde_json::from_value::<RecoveredOperation>(v).unwrap());
        }
    }
    assert_eq!(nd_ops, produced, "NDJSON round-trip changed the produced surface");

    // ── SARIF 2.1.0 — discovered ops are SURFACE facts (PropertyBag), NEVER results ──
    let sarif = to_sarif(&report);
    assert_eq!(sarif["version"], "2.1.0");
    let props = &sarif["runs"][0]["properties"];
    let sarif_ops: Vec<RecoveredOperation> =
        serde_json::from_value(props["evocrawl/discovered_operations"].clone()).unwrap();
    assert_eq!(sarif_ops, produced, "SARIF round-trip changed the produced surface");
    let results = sarif["runs"][0]["results"].as_array().expect("SARIF results array");
    assert!(
        results.is_empty(),
        "a discovered undocumented op is a SURFACE fact and must NEVER become a SARIF result"
    );
}
