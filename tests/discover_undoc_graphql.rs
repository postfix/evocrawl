//! v19.0 Phase 109 — the GraphQL field-existence oracle (UNDOC-04a) + argument binding (UNDOC-04b)
//! + their IN-PHASE discriminating controls (✎RT-M1, ✎I-B1).
//!
//! Net-free, over the `tests/common` raw-tokio [`FixtureServer`] with the PRODUCTION [`GraphQlAdapter`]
//! registered + the real reserved metered read-classified POST door — NOT a stub. Proves:
//!
//!   - **UNDOC-04a PAIRED POSITIVE (criteria 1, 3):** a real undocumented query field reaches `Confirmed`
//!     for the FIRST time via the D107-U1 suggestion-INDEPENDENT type-error differential (guessed field
//!     yields NO field-not-found error WHILE a high-entropy bogus control field DOES). The P107 quarantine
//!     LIFTS: `calibrated_ops > 0` AND the op folds into `recovered_operations()` tagged
//!     `DiscoveryProvenance::Guessed` + `GUESSED_EVIDENCE_TAG` + `undoc-graphql-field`.
//!   - **UNDOC-04b PAIRED POSITIVE (criterion 2):** a reflecting-arg fixture ⇒ the folded op ALSO carries
//!     `undoc-graphql-arg` (the discriminator reflected as an argument VALUE via the new
//!     `graphql_synthesize` machinery). NEVER conflated with 04a.
//!   - **UNDOC-04b DEGRADED honesty (criterion 2):** a field-confirming but non-reflecting fixture ⇒ the
//!     op carries `undoc-graphql-field` but NOT `undoc-graphql-arg` (04b Degraded when thin — the correct
//!     honest outcome, distinct from 04a).
//!   - **FIRING NEGATIVES (criteria 1, 3):** a known-absent field (`Cannot query field` for everything) ⇒
//!     `Unconfirmed` ⇒ zero credit; a suppress-BOTH engine (`{"data":null}` for everything, no
//!     distinguishable error) ⇒ `Degraded`, NOT absent, NOT a false `Confirmed` ⇒ zero credit.
//!   - **SUGGESTION-INDEPENDENCE (criterion 1):** the confirm rides the error TEXT — an error body with NO
//!     `Did you mean` clause still yields the differential (`parse_field_suggestions` is source-only).
//!   - **DISCRIMINATION:** an always-`Unconfirmed` oracle FAILS the positive (`graphql_field_verdict`
//!     discrimination); mutation/subscription is PolicyBlocked BY CONSTRUCTION (oracle declines).
//!
//! Read-safe: every probe is a read-classified GraphQL query POST on the reserved `DiscoveryBudget`; the
//! shared detect budget is untouched.

#![cfg(feature = "discover")]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use evocrawl::detect::harness::{Harness, Identity, ScanConfig};
use evocrawl::evo::{
    Action, DefaultExecutor, DiscoveryBudget, ElementRef, Executor, GUESSED_BINDING_KEY,
    GUESSED_ENDPOINT_KEY, GUESSED_EVIDENCE_TAG, GRAPHQL_ARG_PREFIX, GraphQlFieldVerdict, Gene,
    Sequence, field_not_found_error, gene_is_guessed, graphql_field_verdict, seed_undoc_op_genes,
};
use evocrawl::protocol::graphql::GraphQlAdapter;
use evocrawl::protocol::{DiscoveryProvenance, RecoveredOperation};
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::scope::Scope;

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

/// A guessed GraphQL query-field candidate gene carrying the endpoint (reserved stripped binding) and,
/// optionally, a guessed `GRAPHQL_ARG_PREFIX` argument binding for the 04b witness.
fn guessed_gql_gene(field: &str, endpoint: &str, with_arg: bool) -> Gene {
    let ep = serde_json::to_string(endpoint).unwrap();
    let bindings = if with_arg {
        format!(
            "{{\"{GUESSED_BINDING_KEY}\":\"1\",\"{GUESSED_ENDPOINT_KEY}\":{ep},\"{GRAPHQL_ARG_PREFIX}filter\":\"undoc\"}}"
        )
    } else {
        format!("{{\"{GUESSED_BINDING_KEY}\":\"1\",\"{GUESSED_ENDPOINT_KEY}\":{ep}}}")
    };
    Gene::new(
        ElementRef::new(format!("op:graphql:query {field}")),
        Action::Invoke,
        Some(bindings),
    )
}

async fn eval_gql(
    server: &FixtureServer,
    gene: Gene,
    reserved: &DiscoveryBudget,
) -> (usize, DefaultExecutor) {
    let base = server.base_url();
    let harness = Arc::new(harness_for(&base, 1000));
    let mut exec = DefaultExecutor::new(Arc::clone(&harness), vec![]);
    exec.register_adapter(Arc::new(GraphQlAdapter::new()));
    exec.set_discovery_budget(reserved.clone());
    let out = exec.evaluate(&Sequence::new(vec![gene])).await;
    (out.calibrated_ops, exec)
}

const NOT_FOUND: &str = "{\"errors\":[{\"message\":\"Cannot query field \\\"X\\\" on type \\\"Query\\\".\"}]}";

/// A fixture that Confirms the field `real` (04a) and, when `reflect_arg`, reflects the request body
/// (carrying the arg discriminator) into `data` (04b). Every OTHER field (incl. the bogus control) yields
/// the D107-U1 `Cannot query field` error — the differential the oracle keys on.
fn register_gql_confirm(server: &FixtureServer, real: &'static str, reflect_arg: bool) {
    server.register(
        "/graphql",
        Arc::new(move |r: &FixtureRequest| {
            if r.body.contains(real) {
                let data = if reflect_arg {
                    // Reflect the whole request body (which carries the arg discriminator token).
                    serde_json::to_string(&r.body).unwrap_or_else(|_| "null".to_string())
                } else {
                    "null".to_string()
                };
                (
                    200u16,
                    "application/json".to_string(),
                    format!("{{\"data\":{{\"{real}\":{data}}}}}"),
                )
            } else {
                (200u16, "application/json".to_string(), NOT_FOUND.to_string())
            }
        }),
    );
}

// ══ UNDOC-04a PAIRED POSITIVE — field reaches Confirmed (quarantine LIFTS) ═════════

#[tokio::test]
async fn positive_field_confirms_credits_and_folds_guessed_surface() {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    register_gql_confirm(&server, "adminData", false);
    let endpoint = format!("{base}/graphql");

    let harness = Arc::new(harness_for(&base, 1000));
    let detect_before = harness.config.budget.load(Ordering::Acquire);
    let reserved = DiscoveryBudget::new(100);
    let mut exec = DefaultExecutor::new(Arc::clone(&harness), vec![]);
    exec.register_adapter(Arc::new(GraphQlAdapter::new()));
    exec.set_discovery_budget(reserved.clone());

    let gene = guessed_gql_gene("adminData", &endpoint, false);
    let out = exec.evaluate(&Sequence::new(vec![gene])).await;

    assert!(
        out.calibrated_ops > 0,
        "a Confirmed guessed field LIFTS the quarantine ⇒ credits calibrated_ops (first-ever GraphQL query-field Confirmed)"
    );
    let ops = exec.recovered_operations();
    assert_eq!(ops.len(), 1, "the confirmed field folds into recovered surface");
    let op = &ops[0];
    assert_eq!(op.id, "query adminData");
    assert_eq!(op.adapter, "graphql");
    assert_eq!(op.provenance, DiscoveryProvenance::Guessed, "folded as Guessed provenance");
    assert!(
        op.evidence.iter().any(|e| e == GUESSED_EVIDENCE_TAG),
        "carries the reserved Guessed evidence-string (✎RT-M3)"
    );
    assert!(
        op.evidence.iter().any(|e| e == "undoc-graphql-field"),
        "carries the 04a field-existence evidence tag"
    );
    assert!(
        !op.evidence.iter().any(|e| e == "undoc-graphql-arg"),
        "04b did NOT fire here (no arg reflection) ⇒ NO arg tag (never conflated with 04a)"
    );
    assert!(reserved.remaining() < 100, "probes were realized on the reserved partition");
    assert_eq!(
        harness.config.budget.load(Ordering::Acquire),
        detect_before,
        "the shared detect budget is UNTOUCHED (reserved partition only)"
    );
}

// ══ UNDOC-04b — argument reflection Confirms (distinct capability) ════════════════

#[tokio::test]
async fn positive_arg_reflection_adds_arg_tag() {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    register_gql_confirm(&server, "adminData", true); // reflects the arg discriminator
    let endpoint = format!("{base}/graphql");
    let reserved = DiscoveryBudget::new(100);

    let gene = guessed_gql_gene("adminData", &endpoint, true); // carries a guessed arg binding
    let (calibrated, exec) = eval_gql(&server, gene, &reserved).await;
    assert!(calibrated > 0, "04a still Confirms the field");
    let op = &exec.recovered_operations()[0];
    assert!(
        op.evidence.iter().any(|e| e == "undoc-graphql-field"),
        "04a field-existence tag present"
    );
    assert!(
        op.evidence.iter().any(|e| e == "undoc-graphql-arg"),
        "04b arg-reflection Confirmed ⇒ the DISTINCT arg tag is added (graphql_synthesize now renders the arg VALUE)"
    );
}

#[tokio::test]
async fn field_confirms_but_arg_degraded_no_arg_tag() {
    // The field Confirms (04a) but the fixture does NOT reflect the arg ⇒ 04b Degraded (thin) ⇒ NO arg
    // tag. Proves 04b is contingent + never conflated with 04a's field-existence Confirmed.
    let server = FixtureServer::new().await;
    let base = server.base_url();
    register_gql_confirm(&server, "adminData", false); // field confirms, no arg reflection
    let endpoint = format!("{base}/graphql");
    let reserved = DiscoveryBudget::new(100);

    let gene = guessed_gql_gene("adminData", &endpoint, true); // asks for the arg witness…
    let (calibrated, exec) = eval_gql(&server, gene, &reserved).await;
    assert!(calibrated > 0, "04a Confirms the field");
    let op = &exec.recovered_operations()[0];
    assert!(op.evidence.iter().any(|e| e == "undoc-graphql-field"));
    assert!(
        !op.evidence.iter().any(|e| e == "undoc-graphql-arg"),
        "…but the arg does NOT reflect ⇒ 04b Degraded ⇒ NO arg tag (honest, not conflated)"
    );
}

// ══ FIRING NEGATIVES — Unconfirmed / Degraded ⇒ zero credit ══════════════════════

#[tokio::test]
async fn negative_known_absent_field_unconfirmed() {
    // Every field (incl. the guessed one AND the bogus control) yields Cannot-query-field ⇒ the guessed
    // field is genuinely absent ⇒ Unconfirmed ⇒ zero credit + zero surface.
    let server = FixtureServer::new().await;
    let base = server.base_url();
    server.register(
        "/graphql",
        Arc::new(|_r: &FixtureRequest| (200u16, "application/json".to_string(), NOT_FOUND.to_string())),
    );
    let endpoint = format!("{base}/graphql");
    let reserved = DiscoveryBudget::new(100);
    let (calibrated, exec) =
        eval_gql(&server, guessed_gql_gene("ghostField", &endpoint, false), &reserved).await;
    assert_eq!(calibrated, 0, "known-absent field ⇒ Unconfirmed ⇒ zero credit");
    assert!(exec.recovered_operations().is_empty(), "no surface promotion for an absent field");
}

#[tokio::test]
async fn negative_suppressed_both_degraded_not_absent() {
    // The engine masks BOTH suggestions AND the distinguishable error: `{"data":null}` for EVERY field
    // (incl. the bogus control) ⇒ the present-vs-absent differential collapses ⇒ Degraded, NOT absent,
    // NOT a false Confirmed ⇒ zero credit.
    let server = FixtureServer::new().await;
    let base = server.base_url();
    server.register(
        "/graphql",
        Arc::new(|_r: &FixtureRequest| {
            (200u16, "application/json".to_string(), "{\"data\":null}".to_string())
        }),
    );
    let endpoint = format!("{base}/graphql");
    let reserved = DiscoveryBudget::new(100);
    let (calibrated, exec) =
        eval_gql(&server, guessed_gql_gene("adminData", &endpoint, false), &reserved).await;
    assert_eq!(calibrated, 0, "suppress-both engine ⇒ Degraded ⇒ zero credit (not a false Confirmed)");
    assert!(exec.recovered_operations().is_empty(), "no surface promotion for a Degraded verdict");

    // …and the pure verdict proves it is DEGRADED, NOT Unconfirmed (i.e. NOT reported absent):
    assert_eq!(
        graphql_field_verdict(Some("{\"data\":null}"), Some("{\"data\":null}")),
        GraphQlFieldVerdict::Degraded,
        "control yields no field-not-found error ⇒ Degraded (the D107-U1 honesty ceiling), NOT absent"
    );
}

// ══ SUGGESTION-INDEPENDENCE + DISCRIMINATION (pure verdict) ═══════════════════════

#[test]
fn suggestion_independent_and_discriminates() {
    // The matcher keys on the ERROR TEXT, never a `Did you mean` suggestion (which every engine disables).
    let err_no_suggestion = "{\"errors\":[{\"message\":\"Cannot query field \\\"x\\\" on type \\\"Query\\\".\"}]}";
    assert!(
        field_not_found_error(err_no_suggestion),
        "field-not-found matches the D107-U1 error text WITHOUT any suggestion clause"
    );
    // Alternation across engines (async-graphql / graphql-ruby wording).
    assert!(field_not_found_error("Unknown field \"x\" on type \"Query\""));
    assert!(field_not_found_error("Field 'x' doesn't exist on type 'Query'"));
    // A clean data response is NOT a field-not-found error.
    assert!(!field_not_found_error("{\"data\":{\"adminData\":[]}}"));

    // DISCRIMINATION: the real differential Confirms (guessed OK + control errors) while an always-
    // Unconfirmed oracle (no guessed observation) FAILS the positive.
    assert_eq!(
        graphql_field_verdict(Some("{\"data\":{\"adminData\":[]}}"), Some(err_no_suggestion)),
        GraphQlFieldVerdict::Confirmed,
        "guessed OK + bogus-control errors ⇒ Confirmed (suggestion-INDEPENDENT differential)"
    );
    assert_ne!(
        graphql_field_verdict(None, Some(err_no_suggestion)),
        GraphQlFieldVerdict::Confirmed,
        "an always-Unconfirmed oracle (no observation) FAILS the positive (discrimination)"
    );
    // A guessed field that ITSELF errors ⇒ Unconfirmed (absent), never Confirmed.
    assert_eq!(
        graphql_field_verdict(Some(err_no_suggestion), Some(err_no_suggestion)),
        GraphQlFieldVerdict::Unconfirmed
    );
}

// ══ MUTATION/SUBSCRIPTION PolicyBlocked BY CONSTRUCTION ══════════════════════════

#[tokio::test]
async fn mutation_gene_is_declined_by_construction() {
    // A guessed non-`query` op-id is declined by the oracle (mutation/subscription discovery is
    // PolicyBlocked by construction — such genes are never even minted, but the oracle refuses them too).
    let server = FixtureServer::new().await;
    let base = server.base_url();
    register_gql_confirm(&server, "deleteUser", true); // even if the server WOULD answer…
    let endpoint = format!("{base}/graphql");
    let reserved = DiscoveryBudget::new(100);
    let gene = Gene::new(
        ElementRef::new("op:graphql:mutation deleteUser".to_string()),
        Action::Invoke,
        Some(format!(
            "{{\"{GUESSED_BINDING_KEY}\":\"1\",\"{GUESSED_ENDPOINT_KEY}\":\"{endpoint}\"}}"
        )),
    );
    let (calibrated, exec) = eval_gql(&server, gene, &reserved).await;
    assert_eq!(calibrated, 0, "a mutation op-id is declined ⇒ zero credit (PolicyBlocked by construction)");
    assert!(exec.recovered_operations().is_empty());
}

// ══ GENE-SOURCE — seed mints graphql candidates carrying the endpoint (D109-ENDPOINT) ══

#[test]
fn seed_mints_graphql_candidates_with_endpoint_and_arg() {
    let ep = "http://127.0.0.1:9/graphql";
    let known = RecoveredOperation {
        adapter: "graphql".to_string(),
        id: "query me".to_string(),
        method: "query".to_string(),
        endpoint: ep.to_string(),
        ..Default::default()
    };
    let genes = seed_undoc_op_genes(&[known], 64);
    let gql: Vec<&Gene> = genes
        .iter()
        .filter(|g| g.element_ref.as_str().starts_with("op:graphql:"))
        .collect();
    assert!(!gql.is_empty(), "a known graphql endpoint ⇒ graphql field candidates are minted");
    for g in &gql {
        assert!(gene_is_guessed(g), "every graphql candidate is guessed (quarantined)");
        let v = g.value.as_deref().unwrap_or("");
        assert!(v.contains(GUESSED_ENDPOINT_KEY), "carries the endpoint binding (D109-ENDPOINT)");
        assert!(v.contains(ep), "the endpoint value is the known graphql endpoint");
        assert!(
            v.contains(GRAPHQL_ARG_PREFIX),
            "carries a guessed argument binding for the 04b witness"
        );
    }
    // Determinism.
    let known2 = RecoveredOperation {
        adapter: "graphql".to_string(),
        id: "query me".to_string(),
        method: "query".to_string(),
        endpoint: ep.to_string(),
        ..Default::default()
    };
    assert_eq!(genes, seed_undoc_op_genes(&[known2], 64), "minting is deterministic");
}

#[test]
fn seed_no_graphql_surface_mints_no_graphql_candidates() {
    // No graphql op in known_ops ⇒ no graphql candidates (you cannot guess fields on an unseen endpoint).
    let openapi = RecoveredOperation {
        adapter: "openapi".to_string(),
        id: "GET /api".to_string(),
        method: "GET".to_string(),
        endpoint: "http://127.0.0.1:9/api".to_string(),
        ..Default::default()
    };
    let genes = seed_undoc_op_genes(&[openapi], 64);
    assert!(
        !genes.iter().any(|g| g.element_ref.as_str().starts_with("op:graphql:")),
        "no graphql surface ⇒ zero graphql candidates (D109-ENDPOINT)"
    );
}
