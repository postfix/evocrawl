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

/// The first argument of the query in a request body, and its string value.
fn argument_of(body: &str) -> Option<(String, String)> {
    let document = serde_json::from_str::<serde_json::Value>(body).ok()?.get("query")?.as_str()?.to_string();
    let (name, rest) = document.split_once('(')?.1.split_once(':')?;
    let value = rest.split('"').nth(1)?;
    Some((name.to_string(), value.to_string()))
}

/// What graphql-js answers for an argument that the field does not have.
fn unknown_argument(name: &str) -> String {
    serde_json::json!({ "errors": [{ "message": format!("Unknown argument \"{name}\" on field \"Query.adminData\".") }] }).to_string()
}

/// A fixture that Confirms the field `real` (04a) and, when `reflect_arg`, reflects the request body
/// (carrying the arg discriminator) into `data` (04b). Every OTHER field (incl. the bogus control) yields
/// the D107-U1 `Cannot query field` error — the differential the oracle keys on.
fn register_gql_confirm(server: &FixtureServer, real: &'static str, reflect_arg: bool) {
    server.register(
        "/graphql",
        Arc::new(move |r: &FixtureRequest| {
            if r.body.contains(real) {
                let data = match argument_of(&r.body) {
                    Some((name, value)) if reflect_arg && name == "filter" => format!("\"{value}\""),
                    Some((name, _)) if reflect_arg => return (200, "application/json".to_string(), unknown_argument(&name)),
                    _ => "null".to_string(),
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

// ══ the answer to a guess counts only when it is a GraphQL answer ═════════════════

/// A fixture whose control field is refused as GraphQL does it, and whose answer to `adminData` is
/// `answer(n)` for the n-th time; counts the requests.
fn register_gql_guess(
    server: &FixtureServer,
    answer: impl Fn(usize) -> (u16, String) + Send + Sync + 'static,
) -> Arc<AtomicUsize> {
    let requests = Arc::new(AtomicUsize::new(0));
    let count = requests.clone();
    let guesses = AtomicUsize::new(0);
    server.register(
        "/graphql",
        Arc::new(move |r: &FixtureRequest| {
            count.fetch_add(1, Ordering::Relaxed);
            if !r.body.contains("adminData") {
                return (200u16, "application/json".to_string(), NOT_FOUND.to_string());
            }
            let (status, body) = answer(guesses.fetch_add(1, Ordering::Relaxed));
            (status, "application/json".to_string(), body)
        }),
    );
    requests
}

const EMPTY_DATA: &str = "{\"data\":{\"adminData\":null}}";

#[tokio::test]
async fn an_answer_that_is_no_graphql_answer_confirms_nothing() {
    for (status, body) in [
        (403, "<html>blocked</html>"),
        (429, EMPTY_DATA),
        (401, EMPTY_DATA),
        (408, EMPTY_DATA),
        (502, EMPTY_DATA),
        (200, ""),
        (200, "{}"),
        (200, "[1]"),
        (200, "{\"errors\":[]}"),
        (403, "{\"errors\":[{\"message\":\"forbidden\"}]}"),
    ] {
        let server = FixtureServer::new().await;
        register_gql_guess(&server, move |_| (status, body.to_string()));
        let endpoint = format!("{}/graphql", server.base_url());
        let (calibrated, exec) = eval_gql(&server, guessed_gql_gene("adminData", &endpoint, true), &DiscoveryBudget::new(100)).await;
        assert_eq!(calibrated, 0, "{status} {body:?} confirmed: {:?}", exec.recovered_operations());
    }
}

#[tokio::test]
async fn a_field_that_needs_a_selection_is_confirmed_and_one_failed_answer_of_three_is_tolerated() {
    let selection = "{\"errors\":[{\"message\":\"Field \\\"adminData\\\" of type \\\"T\\\" must have a selection of subfields.\"}]}";
    let server = FixtureServer::new().await;
    register_gql_guess(&server, move |n| if n == 0 { (429, "slow down".to_string()) } else { (400, selection.to_string()) });
    let endpoint = format!("{}/graphql", server.base_url());
    let (calibrated, _) = eval_gql(&server, guessed_gql_gene("adminData", &endpoint, false), &DiscoveryBudget::new(100)).await;
    assert!(calibrated > 0);

    // two failures of three do not confirm
    let server = FixtureServer::new().await;
    register_gql_guess(&server, move |n| if n < 2 { (429, "slow down".to_string()) } else { (200, EMPTY_DATA.to_string()) });
    let endpoint = format!("{}/graphql", server.base_url());
    let (calibrated, _) = eval_gql(&server, guessed_gql_gene("adminData", &endpoint, false), &DiscoveryBudget::new(100)).await;
    assert_eq!(calibrated, 0);
}

/// The verdict of a field at an address is kept: a later gene for it sends nothing.
#[tokio::test]
async fn a_field_is_probed_once_for_all_who_share_the_reserve() {
    let server = FixtureServer::new().await;
    let requests = register_gql_guess(&server, |_| (200, EMPTY_DATA.to_string()));
    let endpoint = format!("{}/graphql", server.base_url());
    let reserved = DiscoveryBudget::new(0);
    let (first, _) = eval_gql(&server, guessed_gql_gene("adminData", &endpoint, false), &reserved).await;
    let sent = requests.load(Ordering::Relaxed);
    let (second, exec) = eval_gql(&server, guessed_gql_gene("adminData", &endpoint, false), &reserved.clone()).await;
    assert!(first > 0 && second > 0);
    assert_eq!(exec.recovered_operations().len(), 1, "the kept verdict is reported");
    assert_eq!(requests.load(Ordering::Relaxed), sent, "probed again");
}

/// An endpoint address with characters that mean something in the gene's binding text is read whole.
#[tokio::test]
async fn an_address_with_commas_and_braces_reaches_the_oracle() {
    let server = FixtureServer::new().await;
    let requests = register_gql_guess(&server, |_| (200, EMPTY_DATA.to_string()));
    let endpoint = format!("{}/graphql?fields=a,b&x={{y}}", server.base_url());
    let gene = guessed_gql_gene("adminData", &endpoint, false);
    let (calibrated, exec) = eval_gql(&server, gene, &DiscoveryBudget::new(100)).await;
    assert!(calibrated > 0 && requests.load(Ordering::Relaxed) > 0);
    assert_eq!(exec.recovered_operations()[0].endpoint, endpoint);
}

// ══ an argument needs the same evidence as a field ═══════════════════════════════

/// `adminData` exists; a request with an argument is answered by `answer(document, name, value)`.
/// Counts the requests.
fn register_gql_argument(
    server: &FixtureServer,
    answer: impl Fn(&str, &str, &str) -> String + Send + Sync + 'static,
) -> Arc<AtomicUsize> {
    let requests = Arc::new(AtomicUsize::new(0));
    let count = requests.clone();
    server.register(
        "/graphql",
        Arc::new(move |r: &FixtureRequest| {
            count.fetch_add(1, Ordering::Relaxed);
            let body = if !r.body.contains("adminData") {
                NOT_FOUND.to_string()
            } else {
                match argument_of(&r.body) {
                    Some((name, value)) => answer(&r.body, &name, &value),
                    None => EMPTY_DATA.to_string(),
                }
            };
            (200u16, "application/json".to_string(), body)
        }),
    );
    requests
}

/// The evidence tags of `adminData` against a server whose arguments behave as `answer`.
async fn argument_evidence(
    answer: impl Fn(&str, &str, &str) -> String + Send + Sync + 'static,
) -> (Vec<String>, usize) {
    let server = FixtureServer::new().await;
    let requests = register_gql_argument(&server, answer);
    let endpoint = format!("{}/graphql", server.base_url());
    let (_, exec) = eval_gql(&server, guessed_gql_gene("adminData", &endpoint, true), &DiscoveryBudget::new(0)).await;
    (exec.recovered_operations()[0].evidence.clone(), requests.load(Ordering::Relaxed))
}

#[tokio::test]
async fn a_value_quoted_outside_data_or_taken_by_any_argument_confirms_no_argument() {
    let type_error = |_: &str, name: &str, value: &str| match name {
        "filter" => serde_json::json!({ "errors": [{ "message": format!("Expected value of type \"UserFilter\", found \"{value}\".") }] }).to_string(),
        other => unknown_argument(other),
    };
    let repeated = |document: &str, name: &str, _: &str| match name {
        "filter" => serde_json::json!({ "data": { "adminData": null }, "extensions": { "query": document } }).to_string(),
        other => unknown_argument(other),
    };
    let any = |_: &str, _: &str, value: &str| serde_json::json!({ "data": { "adminData": value } }).to_string();
    let unknown_and_echoed = |_: &str, name: &str, value: &str| {
        serde_json::json!({ "data": { "adminData": value }, "errors": [{ "message": format!("Unknown argument \"{name}\" on field \"Query.adminData\".") }] }).to_string()
    };
    for (case, evidence) in [
        ("type error", argument_evidence(type_error).await.0),
        ("repeated query", argument_evidence(repeated).await.0),
        ("any argument", argument_evidence(any).await.0),
        ("unknown argument", argument_evidence(unknown_and_echoed).await.0),
    ] {
        assert!(evidence.iter().any(|tag| tag == "undoc-graphql-field"), "{case}");
        assert!(!evidence.iter().any(|tag| tag == "undoc-graphql-arg"), "{case}: {evidence:?}");
    }
}

/// A known argument costs two guesses and two controls on top of the four requests of its field.
#[tokio::test]
async fn a_known_argument_is_confirmed_by_two_pairs() {
    let (evidence, requests) = argument_evidence(|_, name, value| match name {
        "filter" => serde_json::json!({ "data": { "adminData": value } }).to_string(),
        other => unknown_argument(other),
    })
    .await;
    assert!(evidence.iter().any(|tag| tag == "undoc-graphql-arg"), "{evidence:?}");
    assert_eq!(requests, 8);
}

/// An API that answers `data` to everything passes for GraphQL and knows no field: the control is
/// not refused.
#[tokio::test]
async fn an_api_that_answers_data_to_everything_confirms_nothing() {
    let server = FixtureServer::new().await;
    server.register("/graphql", Arc::new(|_: &FixtureRequest| (200, "application/json".to_string(), EMPTY_DATA.to_string())));
    let endpoint = format!("{}/graphql", server.base_url());
    let (calibrated, exec) = eval_gql(&server, guessed_gql_gene("adminData", &endpoint, true), &DiscoveryBudget::new(0)).await;
    assert_eq!(calibrated, 0, "{:?}", exec.recovered_operations());
}

/// The site chooses its addresses: the verdicts are kept for 1,000 of them, and no further address
/// is probed.
#[tokio::test]
async fn no_more_than_a_thousand_addresses_are_probed() {
    let server = FixtureServer::new().await;
    let requests = register_gql_guess(&server, |_| (200, EMPTY_DATA.to_string()));
    let base = server.base_url();
    let harness = harness_for(&base, 0);
    let adapter = GraphQlAdapter::new();
    let reserved = DiscoveryBudget::new(0);
    let ask = |n: usize| {
        let gene = guessed_gql_gene("adminData", &format!("{base}/graphql?n={n}"), false);
        let (adapter, harness, reserved) = (&adapter, &harness, &reserved);
        async move { evocrawl::evo::undoc_graphql_oracle_confirm(&gene, adapter, harness, reserved).await }
    };
    for n in 0..1_000 {
        assert!(ask(n).await.is_some(), "{n}");
    }
    let sent = requests.load(Ordering::Relaxed);
    assert!(ask(1_000).await.is_none());
    assert_eq!(requests.load(Ordering::Relaxed), sent);
    assert!(ask(0).await.is_some(), "a kept address is still answered");
}

/// `operation_reachable` is claimed only when a query for the field ran.
#[tokio::test]
async fn a_field_that_only_an_error_shows_is_not_reachable() {
    let denied = "{\"data\":null,\"errors\":[{\"message\":\"Not authorized\"}]}";
    for (body, reachable) in [(EMPTY_DATA, true), (denied, false)] {
        let server = FixtureServer::new().await;
        register_gql_guess(&server, move |_| (200, body.to_string()));
        let endpoint = format!("{}/graphql", server.base_url());
        let (calibrated, exec) = eval_gql(&server, guessed_gql_gene("adminData", &endpoint, false), &DiscoveryBudget::new(0)).await;
        assert!(calibrated > 0);
        assert_eq!(exec.recovered_operations()[0].reachable, reachable, "{body}");
    }
}
