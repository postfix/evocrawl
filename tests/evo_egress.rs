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

use evocrawl::destructive::default_blocklist;
use evocrawl::detect::harness::{Harness, Identity};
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
        action: action.into(),
        inputs: vec![
            input("user", "text"),
            input("email", "email"),
            input("role", "select"),
        ],
        enctype: None,
    };
    let egress = EvoEgressConfig {
        submit_forms: true, // allow POST
        max_requests: 0,
    };
    let mut exec = build_executor(&seed, egress, form);

    let genes = exec.gene_pool(&[]);
    let seq = Sequence::new(genes);
    let outcome = exec.evaluate(&seq).await;

    // The submit "took": 3 fields filled, nothing invalid, submission inferred.
    assert!(
        outcome.submitted,
        "allowed POST submit must report submitted"
    );
    assert!(
        outcome.submit_signals.any(),
        "200-without-error infers R_submit"
    );
    assert_eq!(outcome.filled, 3, "3 fields filled");
    assert_eq!(outcome.invalid, 0);

    // Exactly one request reached the fixture, carrying every field in the POST body.
    assert_eq!(hits.load(Ordering::SeqCst), 1, "one submit request sent");
    let seen = seen.lock();
    assert_eq!(seen.len(), 1);
    let body = &seen[0].1;
    assert!(body.contains("user="), "body must carry user field: {body}");
    assert!(
        body.contains("email="),
        "body must carry email field: {body}"
    );
    assert!(body.contains("role="), "body must carry role field: {body}");

    // Response signals are retained internally for Phase 16.
    let retained = exec
        .last_response()
        .expect("retained response after submit");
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
        action: action.into(),
        inputs: vec![input("user", "text"), input("email", "email")],
        enctype: None,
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
        action: action.into(),
        inputs: vec![input("id", "text")],
        enctype: None,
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

// ── Phase-16 R_submit oracle (EVO-05) ─────────────────────────────────────────────

/// Submit one form at `path` through an allow-destructive executor; return `(exec, outcome)`.
async fn submit_one(
    server: &FixtureServer,
    path: &str,
) -> (DefaultExecutor, evocrawl::evo::SequenceOutcome) {
    let seed = Url::parse(&server.base_url()).unwrap();
    let action = format!("{}{path}", server.base_url());
    let form = Form {
        method: "POST".to_string(),
        action: action.into(),
        inputs: vec![input("comment", "text")],
        enctype: None,
    };
    let egress = EvoEgressConfig {
        submit_forms: true,
        max_requests: 0,
    };
    let mut exec = build_executor(&seed, egress, form);
    let genes = exec.gene_pool(&[]);
    let seq = Sequence::new(genes);
    let out = exec.evaluate(&seq).await;
    (exec, out)
}

#[tokio::test]
async fn reflected_canary_infers_submission() {
    let server = FixtureServer::new().await;
    // Reflect the received POST body → the minted `esm{n}` canary appears in the response.
    server.register(
        "/reflect",
        Arc::new(|req: &FixtureRequest| {
            (
                200,
                "text/html".to_string(),
                format!("<html><body><pre>{}</pre></body></html>", req.body),
            )
        }),
    );
    let (_exec, out) = submit_one(&server, "/reflect").await;
    assert!(out.submitted);
    assert!(
        out.submit_signals.canary_echo,
        "reflected canary must set canary_echo (PRIMARY)"
    );
    assert!(out.submit_signals.any(), "R_submit inferred");
}

#[tokio::test]
async fn redirect_after_post_infers_submission() {
    let server = FixtureServer::new().await;
    server.register(
        "/prg",
        Arc::new(|_req: &FixtureRequest| {
            (
                302,
                "text/html".to_string(),
                "<html>see other</html>".to_string(),
            )
        }),
    );
    let (_exec, out) = submit_one(&server, "/prg").await;
    assert!(out.submit_signals.redirect_3xx, "302 must set redirect_3xx");
    assert!(!out.submit_signals.canary_echo, "no reflection → no canary");
    assert!(!out.submit_signals.success_2xx, "3xx is not a 2xx success");
}

#[tokio::test]
async fn nonce_only_body_is_not_novel_after_first() {
    let server = FixtureServer::new().await;
    let n = Arc::new(AtomicUsize::new(0));
    let nc = n.clone();
    // Only a CSRF token differs between renders — `idor::normalize` strips it, so the two
    // normalized bodies are identical.
    server.register(
        "/state",
        Arc::new(move |_req: &FixtureRequest| {
            let i = nc.fetch_add(1, Ordering::SeqCst);
            (
                200,
                "text/html".to_string(),
                format!("<html><body>account view token={i}</body></html>"),
            )
        }),
    );
    let seed = Url::parse(&server.base_url()).unwrap();
    let action = format!("{}/state", server.base_url());
    let form = Form {
        method: "POST".to_string(),
        action: action.into(),
        inputs: vec![input("comment", "text")],
        enctype: None,
    };
    let egress = EvoEgressConfig {
        submit_forms: true,
        max_requests: 0,
    };
    let mut exec = build_executor(&seed, egress, form);
    let genes = exec.gene_pool(&[]);
    let seq = Sequence::new(genes);
    let first = exec.evaluate(&seq).await;
    let second = exec.evaluate(&seq).await;
    assert!(first.state_novel, "first response body is novel (R_state)");
    assert!(
        !second.state_novel,
        "nonce-only-differing body is NOT novel after first"
    );
}

#[tokio::test]
async fn new_form_in_response_is_new_surface_and_reveals() {
    let server = FixtureServer::new().await;
    server.register(
        "/create",
        Arc::new(|_req: &FixtureRequest| {
            (
                200,
                "text/html".to_string(),
                r#"<html><body>created<form action="/reply" method="post"><input name="msg"></form></body></html>"#
                    .to_string(),
            )
        }),
    );
    let (exec, out) = submit_one(&server, "/create").await;
    assert!(
        out.new_surface > 0,
        "a new form in the response is new surface (R_surface)"
    );
    assert!(
        out.submit_signals.created_surface,
        "new surface implies created_surface"
    );
    assert!(
        out.revealed.iter().any(|e| e.as_str() == "msg"),
        "the new form's field is revealed"
    );
    // The reveal-map recorded the trigger→revealed edge (EVO-06).
    assert!(
        !exec.reveal_map().is_empty(),
        "reveal-map accumulated the observed edge"
    );
}

// ── High-throughput send-monopoly gate test (SEC-05, P20) ────────────────────────
//
// Drives concurrent/high-volume evo egress through the shared `Harness` gate chain
// (`submit_form_multi`) and asserts scope → method → destructive → budget → rate ALL hold under
// load: no bypass, no budget overrun, out-of-scope/destructive denied without sending, and the
// per-host rate limiter serializes concurrent submits. Deterministic (canned 200 responses + a
// fixed concurrency); the server hit-counter is the ground truth for "did a request escape a gate".

/// Build a shared allow-/deny-destructive harness over `seed`'s origin with an explicit budget and
/// per-host rate. One `Arc<Harness>` shared across all concurrent tasks (its `budget` is the single
/// atomic that bounds TOTAL egress — RT:MAJOR-12).
fn shared_harness(seed: &Url, allow_destructive: bool, budget: usize, rate: u32) -> Arc<Harness> {
    let scope = Scope::new(seed, &[], &[], &[]);
    let egress = EvoEgressConfig {
        submit_forms: allow_destructive,
        max_requests: budget,
    };
    let cfg = egress.to_scan_config(scope, default_blocklist(), HostRateLimiter::new(rate));
    Arc::new(Harness {
        config: Arc::new(cfg),
        identity: Arc::new(Identity::anonymous().unwrap()),
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn high_throughput_egress_all_gates_hold_under_load() {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    let seed = Url::parse(&base).unwrap();
    let (hits, _seen) = record_route(&server, "/submit");
    let target = format!("{base}/submit");
    let fields = vec![("q".to_string(), "v".to_string())];

    // ── Gate 4 (budget) under concurrency: fire FAR more submits than the budget allows. ──
    const BUDGET: usize = 50;
    const LOAD: usize = 400;
    let harness = shared_harness(&seed, true, BUDGET, 0);
    let mut tasks = Vec::with_capacity(LOAD);
    for _ in 0..LOAD {
        let h = harness.clone();
        let url = target.clone();
        let f = fields.clone();
        tasks.push(tokio::spawn(async move {
            h.submit_form_multi(h.owner(), &url, "GET", &f)
                .await
                .is_ok()
        }));
    }
    let mut ok = 0usize;
    for t in tasks {
        if t.await.unwrap() {
            ok += 1;
        }
    }
    let sent = hits.load(Ordering::SeqCst);
    // EXACTLY the budget succeeds — the atomic budget gate never overruns under concurrent load,
    // and the server (ground truth) received exactly that many requests: no gate was bypassed.
    assert_eq!(
        ok, BUDGET,
        "exactly the budget of concurrent submits may succeed"
    );
    assert_eq!(
        sent, BUDGET,
        "server hit-count must equal the budget — no budget overrun/bypass"
    );

    // ── Gate 1 (scope): a burst of OUT-OF-SCOPE submits is denied, sends nothing. ──
    let scope_h = shared_harness(&seed, true, 0, 0); // unlimited budget so scope is the ONLY gate
    let before = hits.load(Ordering::SeqCst);
    let mut scope_tasks = Vec::new();
    for _ in 0..100 {
        let h = scope_h.clone();
        let f = fields.clone();
        // A different host — outside the seed origin scope.
        scope_tasks.push(tokio::spawn(async move {
            h.submit_form_multi(h.owner(), "http://192.0.2.1:9/submit", "GET", &f)
                .await
                .is_err()
        }));
    }
    for t in scope_tasks {
        assert!(t.await.unwrap(), "every out-of-scope submit must be denied");
    }
    assert_eq!(
        hits.load(Ordering::SeqCst),
        before,
        "out-of-scope submits must send NOTHING to the in-scope server"
    );

    // ── Gate 2 (method) + Gate 3 (destructive-URL): denied without sending, budget untouched. ──
    let deny_h = shared_harness(&seed, false, 0, 0); // allow_destructive = false
    let before = hits.load(Ordering::SeqCst);
    let mut method_tasks = Vec::new();
    for _ in 0..100 {
        let h = deny_h.clone();
        let url = target.clone();
        let f = fields.clone();
        method_tasks.push(tokio::spawn(async move {
            h.submit_form_multi(h.owner(), &url, "POST", &f)
                .await
                .is_err()
        }));
    }
    for t in method_tasks {
        assert!(
            t.await.unwrap(),
            "every default-deny POST must be method-denied"
        );
    }
    // Destructive-URL blocklist (a GET to a blocklisted path) also denied.
    let del_url = format!("{base}/account/delete");
    assert!(
        deny_h
            .submit_form_multi(deny_h.owner(), &del_url, "GET", &fields)
            .await
            .is_err(),
        "a destructive-URL GET must be blocked by the destructive filter"
    );
    assert_eq!(
        hits.load(Ordering::SeqCst),
        before,
        "method/destructive-denied submits must send NOTHING"
    );

    // ── Gate 5 (rate): a finite per-host rate serializes concurrent in-scope submits. ──
    let (rate_hits, _s) = record_route(&server, "/rated");
    let rate_url = format!("{base}/rated");
    const RATE: u32 = 50; // 50/sec ⇒ ~20ms spacing per host, burst 1
    const RATE_LOAD: usize = 20;
    let rate_h = shared_harness(&seed, true, RATE_LOAD, RATE);
    let start = std::time::Instant::now();
    let mut rate_tasks = Vec::new();
    for _ in 0..RATE_LOAD {
        let h = rate_h.clone();
        let url = rate_url.clone();
        let f = fields.clone();
        rate_tasks.push(tokio::spawn(async move {
            h.submit_form_multi(h.owner(), &url, "GET", &f)
                .await
                .is_ok()
        }));
    }
    let mut rate_ok = 0usize;
    for t in rate_tasks {
        if t.await.unwrap() {
            rate_ok += 1;
        }
    }
    let elapsed = start.elapsed();
    assert_eq!(rate_ok, RATE_LOAD, "all in-budget rated submits succeed");
    assert_eq!(
        rate_hits.load(Ordering::SeqCst),
        RATE_LOAD,
        "rated submits all reached the server"
    );
    // Conservative lower bound: (RATE_LOAD-1) submits spaced at 1/RATE cannot finish faster than the
    // GCRA spacing allows — proving the limiter genuinely throttled the concurrent burst (not flaky:
    // a slower machine only makes `elapsed` larger).
    let min_ms = ((RATE_LOAD as u64 - 1) * 1000 / RATE as u64) / 2; // half the ideal spacing = slack
    assert!(
        elapsed.as_millis() as u64 >= min_ms,
        "rate limiter must serialize the concurrent burst (elapsed {}ms < min {}ms)",
        elapsed.as_millis(),
        min_ms
    );

    eprintln!(
        "HIGH-THROUGHPUT GATE: budget {LOAD}→{ok}/{BUDGET} sent={sent}; scope+method+destructive denied 0-sent; \
         rate {RATE_LOAD}@{RATE}/s in {}ms (>= {min_ms}ms)",
        elapsed.as_millis()
    );
}
