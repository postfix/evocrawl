//! Integration tests for the Phase-15 default executor + guarded multi-field egress (EVO-04,
//! EVO-09). All tests use the in-process `FixtureServer` — no external network.
//!
//! Covered:
//! - allowed multi-field submit sends **all** fields through the shared harness gate chain;
//! - negative control (default-deny POST) sends **no** request (server hit-count unchanged) AND
//!   the outcome is fully NEUTRAL (`SequenceOutcome::default()`);
//! - negative control (destructive-URL blocklist) likewise sends nothing and stays neutral.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use parking_lot::Mutex;
use url::Url;

use evocrawl::detect::harness::{Harness, Identity};
use evocrawl::destructive::default_blocklist;
use evocrawl::evo::{DefaultExecutor, EvoEgressConfig, Executor, Sequence};
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::scope::Scope;
use evocrawl::surface::{Form, Input};

use common::{FixtureRequest, FixtureServer};

fn input(name: &str, kind: &str) -> Input {
    Input {
        name: name.to_string(),
        kind: kind.to_string(),
        value: None,
        placeholder: None,
    }
}

/// (hit counter, recorded (query, body) pairs) captured by a recording route.
type RecordState = (Arc<AtomicUsize>, Arc<Mutex<Vec<(String, String)>>>);

/// Register a `/submit` handler that records the received (query, body) and counts hits.
fn record_route(server: &FixtureServer, path: &str) -> RecordState {
    let hits = Arc::new(AtomicUsize::new(0));
    let seen: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let hits_c = hits.clone();
    let seen_c = seen.clone();
    server.register(
        path,
        Arc::new(move |req: &FixtureRequest| {
            hits_c.fetch_add(1, Ordering::SeqCst);
            seen_c.lock().push((req.query.clone(), req.body.clone()));
            (200, "text/html".to_string(), "<html>ok</html>".to_string())
        }),
    );
    (hits, seen)
}

/// Build a DefaultExecutor over one form, with the evo egress policy applied to its harness.
fn build_executor(seed: &Url, egress: EvoEgressConfig, form: Form) -> DefaultExecutor {
    let scope = Scope::new(seed, &[], &[], &[]);
    let cfg = egress.to_scan_config(scope, default_blocklist(), HostRateLimiter::new(0));
    let identity = Arc::new(Identity::anonymous().unwrap());
    let harness = Arc::new(Harness {
        config: Arc::new(cfg),
        identity,
    });
    DefaultExecutor::new(harness, vec![form])
}

// ── Test 1: allowed multi-field submit sends every field ─────────────────────────

#[tokio::test]
async fn allowed_multi_field_submit_sends_all_fields() {
    let server = FixtureServer::new().await;
    let (hits, seen) = record_route(&server, "/submit");
    let seed = Url::parse(&server.base_url()).unwrap();
    let action = format!("{}/submit", server.base_url());

    let form = Form {
        method: "POST".to_string(),
        action,
        inputs: vec![
            input("user", "text"),
            input("email", "email"),
            input("role", "select"),
        ],
    };
    let egress = EvoEgressConfig {
        submit_forms: true, // allow POST
        max_requests: 0,
    };
    let mut exec = build_executor(&seed, egress, form);

    let genes = exec.gene_pool(&[]);
    let seq = Sequence::new(genes);
    let outcome = exec.evaluate(&seq).await;

    // The submit "took": 3 fields + submit gene applied, nothing invalid.
    assert!(outcome.submitted, "allowed POST submit must report submitted");
    assert_eq!(outcome.applied_genes, 4, "3 fields + 1 submit applied");
    assert_eq!(outcome.invalid_genes, 0);

    // Exactly one request reached the fixture, carrying every field in the POST body.
    assert_eq!(hits.load(Ordering::SeqCst), 1, "one submit request sent");
    let seen = seen.lock();
    assert_eq!(seen.len(), 1);
    let body = &seen[0].1;
    assert!(body.contains("user="), "body must carry user field: {body}");
    assert!(body.contains("email="), "body must carry email field: {body}");
    assert!(body.contains("role="), "body must carry role field: {body}");

    // Response signals are retained internally for Phase 16.
    let retained = exec.last_response().expect("retained response after submit");
    assert_eq!(retained.status, 200);
    assert!(retained.final_url.contains("/submit"));
}

// ── Test 2: negative control — default-deny POST sends nothing, outcome is neutral ─

#[tokio::test]
async fn default_deny_post_sends_no_request_and_is_neutral() {
    let server = FixtureServer::new().await;
    let (hits, _seen) = record_route(&server, "/submit");
    let seed = Url::parse(&server.base_url()).unwrap();
    let action = format!("{}/submit", server.base_url());

    let form = Form {
        method: "POST".to_string(),
        action,
        inputs: vec![input("user", "text"), input("email", "email")],
    };
    // submit_forms=false → POST is default-denied by the method gate.
    let egress = EvoEgressConfig {
        submit_forms: false,
        max_requests: 0,
    };
    let mut exec = build_executor(&seed, egress, form);

    let genes = exec.gene_pool(&[]);
    let seq = Sequence::new(genes);
    let outcome = exec.evaluate(&seq).await;

    // No request reached the fixture …
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "default-deny POST must send NO request"
    );
    // … and the outcome is fully NEUTRAL (nothing to reward/penalize).
    assert_eq!(
        outcome,
        evocrawl::evo::SequenceOutcome::default(),
        "gate-denied submission must be a neutral outcome"
    );
    assert!(exec.last_response().is_none(), "no response retained");
}

// ── Test 3: negative control — destructive-URL blocklist sends nothing, stays neutral ─

#[tokio::test]
async fn destructive_url_submit_sends_no_request_and_is_neutral() {
    let server = FixtureServer::new().await;
    // Route matches a blocklisted token ("delete") → destructive-URL gate denies it.
    let (hits, _seen) = record_route(&server, "/delete");
    let seed = Url::parse(&server.base_url()).unwrap();
    let action = format!("{}/delete", server.base_url());

    let form = Form {
        method: "POST".to_string(),
        action,
        inputs: vec![input("id", "text")],
    };
    // Even with submit_forms=true, the destructive-URL filter is always on.
    let egress = EvoEgressConfig {
        submit_forms: true,
        max_requests: 0,
    };
    let mut exec = build_executor(&seed, egress, form);

    let genes = exec.gene_pool(&[]);
    let seq = Sequence::new(genes);
    let outcome = exec.evaluate(&seq).await;

    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "destructive-URL submit must send NO request"
    );
    assert_eq!(
        outcome,
        evocrawl::evo::SequenceOutcome::default(),
        "destructive-URL denial must be a neutral outcome"
    );
}
