//! v19.0 Phase 110 — the novel-surface fitness reward (UNDOC-02) + cooperative fold-back (UNDOC-05),
//! proven through the PRODUCTION adapters over the real reserved metered door — NOT a stub.
//!
//! Net-free, over the `tests/common` raw-tokio [`FixtureServer`] with the PRODUCTION [`OpenApiAdapter`]
//! + [`GraphQlAdapter`] registered. Proves:
//!
//!   - **In-phase ablation (✎RT-M2, criterion 2):** a MINIMAL fixture confirming ONE undocumented REST
//!     op (200-vs-404 calibrated differential) + ONE GraphQL field (D107-U1 type-error differential)
//!     yields `confirmed_undoc_ops == 2`; scoring that outcome with `w_novel_ops` ON vs OFF shows an
//!     ATTRIBUTABLE delta `= 2 * w_novel_ops > 0` (the discovery-ON run out-scores discovery-OFF).
//!   - **Confirmed-only reward (criterion 1):** an UNCONFIRMED guessed probe (WAF-constant-200) reveals
//!     novel surface (`novel_undoc_ops >= 1`) but earns ZERO `w_novel_ops` reward
//!     (`confirmed_undoc_ops == 0`) — the ✎RT-B1 quarantine held in the reward path.
//!   - **UNDOC-05 fold-back (criterion 3):** the confirmed guessed op folds into the detect surface
//!     (`fold_ops_into_surface`) tagged with `GUESSED_EVIDENCE_TAG` + seeds the frontier; a guessed op
//!     sharing `(method,path)` with a pre-existing SPEC op does NOT collide (spec provenance preserved,
//!     no duplicate, no Guessed pollution); an unconfirmed candidate NEVER folds as surface.
//!   - **Determinism + budget (criterion 4):** two runs of the SAME confirmable fixture yield identical
//!     `(confirmed_undoc_ops, novel_undoc_ops, calibrated_ops)` + byte-identical folded surface; the
//!     reserved `DiscoveryBudget` is spent while the shared detect budget is asserted UNTOUCHED.

#![cfg(feature = "discover")]
// A `Weights` literal ends with `..Weights::default()`, so a weight that a feature adds does not stop it
// from compiling; with fewer features the literal names every field, and the update has no effect.
#![allow(clippy::needless_update)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use evocrawl::detect::harness::{Harness, Identity, ScanConfig};
use evocrawl::evo::{
    Action, DefaultExecutor, DiscoveryBudget, ElementRef, Executor, Fitness, GUESSED_BINDING_KEY,
    GUESSED_ENDPOINT_KEY, GUESSED_EVIDENCE_TAG, Gene, Sequence, SequenceOutcome, WeightedFitness,
    Weights, fold_ops_into_surface,
};
use evocrawl::protocol::openapi::OpenApiAdapter;
use evocrawl::protocol::graphql::GraphQlAdapter;
use evocrawl::ratelimit::HostRateLimiter;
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

/// A fixture that Confirms the REST op `/api/secret` (distinct 200 vs the default-404 miss baseline)
/// AND the GraphQL field `adminUsers` (D107-U1 differential: the real field yields no error, every
/// other field — incl. the bogus control — yields `Cannot query field`).
fn register_confirmable(server: &FixtureServer) {
    server.register(
        "/api/secret",
        Arc::new(|_r: &FixtureRequest| {
            (
                200u16,
                "application/json".to_string(),
                "{\"secret\":true}".to_string(),
            )
        }),
    );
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
                (
                    200u16,
                    "application/json".to_string(),
                    GQL_NOT_FOUND.to_string(),
                )
            }
        }),
    );
}

/// Build a discover executor with BOTH production adapters on a reserved budget.
fn confirmable_executor(harness: &Arc<Harness>, reserved: &DiscoveryBudget) -> DefaultExecutor {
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
        ..Weights::default()
    }
}

// ══ CRITERION 2 — IN-PHASE ABLATION (discovery ON vs OFF, attributable delta) ══════

#[tokio::test]
async fn ablation_novel_ops_contribution_is_attributable() {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    register_confirmable(&server);

    let harness = Arc::new(harness_for(&base, 1000));
    let reserved = DiscoveryBudget::new(500);
    let mut exec = confirmable_executor(&harness, &reserved);

    // Discovery ON: one confirmable REST op + one confirmable GraphQL field.
    let rest = guessed_rest_gene(&format!("op:openapi:GET {base}/api/secret"));
    let gql = guessed_gql_gene("adminUsers", &format!("{base}/graphql"));
    let on = exec.evaluate(&Sequence::new(vec![rest, gql])).await;

    assert_eq!(
        on.confirmed_undoc_ops, 2,
        "one REST op + one GraphQL field both reach Confirmed ⇒ confirmed_undoc_ops == 2"
    );

    // Discovery OFF: the SAME target, but no guessed genes minted ⇒ confirmed_undoc_ops == 0.
    let harness_off = Arc::new(harness_for(&base, 1000));
    let reserved_off = DiscoveryBudget::new(500);
    let mut exec_off = confirmable_executor(&harness_off, &reserved_off);
    let off = exec_off.evaluate(&Sequence::new(vec![])).await;
    assert_eq!(off.confirmed_undoc_ops, 0, "discovery OFF confirms nothing");

    // The w_novel_ops contribution is isolatable: score the ON outcome with the weight ON vs OFF.
    let w_on = WeightedFitness::new(full_weights(12.0));
    let w_off = WeightedFitness::new(full_weights(0.0));
    let weight_delta = w_on.score(&on) - w_off.score(&on);
    assert_eq!(
        weight_delta,
        2.0 * 12.0,
        "the w_novel_ops term contributes exactly confirmed_undoc_ops * w_novel_ops"
    );
    assert!(weight_delta > 0.0, "attributable w_novel_ops delta > 0 (✎RT-M2)");

    // End-to-end: the discovery-ON run out-scores discovery-OFF. That advantage MIXES two rewards —
    // a Confirmed guessed op additively credits BOTH calibrated_ops (w_discover) AND
    // confirmed_undoc_ops (w_novel_ops) (D110-DOUBLE-CREDIT). The w_novel_ops-ATTRIBUTABLE portion is
    // isolated by the weight ablation above (weight_delta = 2 * w_novel_ops); the full run advantage
    // is 2*w_discover + 2*w_novel_ops.
    let run_delta = w_on.score(&on) - w_on.score(&off);
    assert!(run_delta > 0.0, "discovery-ON out-scores discovery-OFF");
    assert_eq!(
        run_delta,
        2.0 * 12.0 + 2.0 * 12.0,
        "run advantage = calibrated_ops*w_discover + confirmed_undoc_ops*w_novel_ops (double-credit)"
    );
    // The w_novel_ops term genuinely earns its keep: with it OFF, the run advantage drops by exactly
    // its contribution (the isolatable, ablation-derived weight).
    let advantage_without_novel = w_off.score(&on) - w_off.score(&off);
    assert_eq!(
        run_delta - advantage_without_novel,
        2.0 * 12.0,
        "removing w_novel_ops removes exactly its 2*w_novel_ops steering contribution"
    );

    eprintln!(
        "P110 ABLATION (✎RT-M2): confirmed_undoc_ops={} w_novel_ops=12.0 => \
         ATTRIBUTABLE weight_delta={weight_delta} (=2*w_novel_ops, isolated); \
         full run advantage(ON-OFF)={run_delta} (=2*w_discover + 2*w_novel_ops); \
         w_novel_ops marginal contribution={} (> 0)",
        on.confirmed_undoc_ops,
        run_delta - advantage_without_novel
    );
}

// ══ CRITERION 1 — CONFIRMED-ONLY REWARD (unconfirmed contributes zero) ════════════

#[tokio::test]
async fn unconfirmed_probe_reveals_but_earns_zero_reward() {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    // WAF-constant-200: EVERY path (calibration baseline AND the candidate) returns the same 200 ⇒
    // no differential ⇒ the REST oracle stays Unconfirmed (a soft-404/WAF must NOT false-confirm).
    server.register_fallback(Arc::new(|_r: &FixtureRequest| {
        (200u16, "text/html".to_string(), "<html>ok</html>".to_string())
    }));

    let harness = Arc::new(harness_for(&base, 1000));
    let reserved = DiscoveryBudget::new(500);
    let mut exec = confirmable_executor(&harness, &reserved);

    let gene = guessed_rest_gene(&format!("op:openapi:GET {base}/api/ghost"));
    let out = exec.evaluate(&Sequence::new(vec![gene])).await;

    assert_eq!(
        out.confirmed_undoc_ops, 0,
        "an unconfirmed guessed probe credits ZERO confirmed_undoc_ops"
    );
    assert!(
        out.novel_undoc_ops >= 1,
        "the realized guessed probe IS counted as a novel reveal (honest, distinct provenance)"
    );
    assert!(
        exec.recovered_operations().is_empty(),
        "an unconfirmed candidate NEVER folds as confirmed surface / never becomes a finding"
    );

    // The w_novel_ops reward reads confirmed_undoc_ops ONLY ⇒ this outcome earns zero steering.
    let f = WeightedFitness::new(full_weights(12.0));
    let baseline_out = SequenceOutcome::default();
    assert_eq!(
        f.score(&out),
        f.score(&baseline_out),
        "unconfirmed reveal earns ZERO w_novel_ops reward (✎RT-B1 quarantine in the reward path)"
    );
}

// ══ CRITERION 3 — UNDOC-05 FOLD-BACK NON-COLLISION ═══════════════════════════════

#[tokio::test]
async fn confirmed_op_folds_guessed_tagged_and_seeds_frontier() {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    register_confirmable(&server);

    let harness = Arc::new(harness_for(&base, 1000));
    let reserved = DiscoveryBudget::new(500);
    let mut exec = confirmable_executor(&harness, &reserved);
    let rest = guessed_rest_gene(&format!("op:openapi:GET {base}/api/secret"));
    let _ = exec.evaluate(&Sequence::new(vec![rest])).await;

    let ops = exec.recovered_operations();
    assert!(!ops.is_empty(), "the confirmed op is retained for fold-back");

    // Fold into an EMPTY detect surface: the guessed op lands Guessed-tagged + seeds the frontier.
    let mut rest_ops: Vec<RestOperation> = Vec::new();
    let seeds = fold_ops_into_surface(ops, &mut rest_ops);
    let folded = rest_ops
        .iter()
        .find(|o| o.method == "GET" && o.path == "/api/secret")
        .expect("confirmed guessed op folds into the detect surface");
    assert!(
        folded.provenance.iter().any(|p| p == GUESSED_EVIDENCE_TAG),
        "folded surface carries the reserved Guessed evidence-string (✎RT-M3)"
    );
    assert!(
        seeds.iter().any(|u| u.contains("/api/secret")),
        "the reachable GET op seeds the crawl frontier"
    );
}

#[tokio::test]
async fn guessed_op_does_not_collide_with_spec_op() {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    register_confirmable(&server);

    let harness = Arc::new(harness_for(&base, 1000));
    let reserved = DiscoveryBudget::new(500);
    let mut exec = confirmable_executor(&harness, &reserved);
    let rest = guessed_rest_gene(&format!("op:openapi:GET {base}/api/secret"));
    let _ = exec.evaluate(&Sequence::new(vec![rest])).await;
    let ops = exec.recovered_operations().to_vec();

    // Pre-seed the detect surface with a SPEC op at the SAME (method,path).
    let spec = RestOperation {
        method: "GET".to_string(),
        path: "/api/secret".to_string(),
        server: base.clone(),
        params: Vec::new(),
        has_request_body: false,
        request_body_media_types: Vec::new(),
        security: Vec::new(),
        provenance: vec!["openapi-spec".to_string()],
        reachable: false,
        mutating: false,
        request_body_schema: None,
        answer_fields: Default::default(),
    };
    let mut rest_ops = vec![spec];
    let _ = fold_ops_into_surface(&ops, &mut rest_ops);

    let matches: Vec<&RestOperation> = rest_ops
        .iter()
        .filter(|o| o.method == "GET" && o.path == "/api/secret")
        .collect();
    assert_eq!(
        matches.len(),
        1,
        "the (method,path) dedup keeps ONE entry — a guessed op never duplicates a spec op"
    );
    assert_eq!(
        matches[0].provenance,
        vec!["openapi-spec".to_string()],
        "the SPEC op's provenance is preserved — a guessed op never overwrites/pollutes spec surface"
    );
}

// ══ CRITERION 4 — DETERMINISM + RESERVED-BUDGET / DETECT-BUDGET UNTOUCHED ═════════

#[tokio::test]
async fn deterministic_and_reserved_budget_bounds_probes() {
    async fn run(base: &str) -> (usize, usize, usize, Vec<(String, String, Vec<String>)>, usize, usize) {
        let harness = Arc::new(harness_for(base, 1000));
        let detect_before = harness.config.budget.load(Ordering::Acquire);
        let reserved = DiscoveryBudget::new(500);
        let mut exec = {
            let mut e = DefaultExecutor::new(Arc::clone(&harness), vec![]);
            e.register_adapter(Arc::new(OpenApiAdapter::new()));
            e.register_adapter(Arc::new(GraphQlAdapter::new()));
            e.set_discovery_budget(reserved.clone());
            e
        };
        let rest = guessed_rest_gene(&format!("op:openapi:GET {base}/api/secret"));
        let gql = guessed_gql_gene("adminUsers", &format!("{base}/graphql"));
        let out = exec.evaluate(&Sequence::new(vec![rest, gql])).await;
        let mut rest_ops: Vec<RestOperation> = Vec::new();
        let _ = fold_ops_into_surface(exec.recovered_operations(), &mut rest_ops);
        let surface: Vec<(String, String, Vec<String>)> = rest_ops
            .iter()
            .map(|o| (o.method.clone(), o.path.clone(), o.provenance.clone()))
            .collect();
        let detect_after = harness.config.budget.load(Ordering::Acquire);
        (
            out.confirmed_undoc_ops,
            out.novel_undoc_ops,
            out.calibrated_ops,
            surface,
            reserved.remaining(),
            // detect budget delta (must be zero — reserved partition only)
            detect_before - detect_after,
        )
    }

    let server = FixtureServer::new().await;
    let base = server.base_url();
    register_confirmable(&server);

    let a = run(&base).await;
    let b = run(&base).await;

    assert_eq!(
        (a.0, a.1, a.2, &a.3),
        (b.0, b.1, b.2, &b.3),
        "fixed setup ⇒ byte-identical discovery counts + folded surface across runs"
    );
    assert_eq!(a.0, 2, "both runs Confirm the op + the field");
    assert!(a.4 < 500, "probes were realized on the RESERVED DiscoveryBudget partition");
    assert_eq!(a.5, 0, "the shared detect budget is UNTOUCHED (reserved partition only)");
    assert_eq!(b.5, 0, "detect budget untouched on the second run too");
}
