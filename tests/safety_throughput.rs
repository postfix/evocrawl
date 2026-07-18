//! Phase-25 signature artifact (SEC-05): the send-monopoly gate chain holds under **high
//! throughput** — many concurrent gated sends over the two new v4 egress paths (multipart upload +
//! BOLA sibling enumeration) all still funnel through the shared
//! `scope → method → destructive → budget → rate` gates in `src/detect/harness.rs`, and every
//! gate-denied send stays NEUTRAL (no request leaves, the relevant budget is untouched).
//!
//! These are the strongest guard tests in the suite because concurrency stresses the ONE gate that
//! could plausibly be raced — the atomic budget decrement (`try_spend` / `fetch_update`). If the
//! budget gate were not atomic, `M` concurrent sends against a `budget_max = N` harness would let
//! more than `N` requests escape; we assert the server sees EXACTLY `N` hits (never `N+1`), proving
//! the gate is race-free and that every send is funnelled through it.
//!
//! All tests are deterministic and in-process (`FixtureServer` — no external network). The outcome
//! asserted is on COUNTS (exactly-N Ok / exactly-N server hits), which is scheduling-independent, so
//! the concurrency introduces no flakiness.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use parking_lot::Mutex;
use tokio::task::JoinSet;
use url::Url;

use evocrawl::destructive::default_blocklist;
use evocrawl::detect::candidate::{Candidate, Locus};
use evocrawl::detect::harness::{
    EnumBudget, Harness, HarnessError, Identity, MultipartFile, ScanConfig,
};
use evocrawl::evo::default_executor::SynthUpload;
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::scope::Scope;

use common::{FixtureRequest, FixtureServer};

// ── Helpers ───────────────────────────────────────────────────────────────────

/// A route that counts every hit (used to prove the budget gate caps the wire exactly).
fn counting_route(server: &FixtureServer, path: &str) -> Arc<AtomicUsize> {
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    server.register(
        path,
        Arc::new(move |req: &FixtureRequest| {
            h.fetch_add(1, Ordering::SeqCst);
            (200, "text/plain".to_string(), req.body.clone())
        }),
    );
    hits
}

/// A route that records the method of every hit (proves BOLA enumeration is GET-only under load).
fn method_recording_route(server: &FixtureServer, path: &str) -> Arc<Mutex<Vec<String>>> {
    let seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let s = seen.clone();
    server.register(
        path,
        Arc::new(move |req: &FixtureRequest| {
            s.lock().push(req.method.clone());
            (200, "text/plain".to_string(), "ok".to_string())
        }),
    );
    seen
}

fn scan_cfg(seed: &Url, allow_destructive: bool, budget_max: usize) -> ScanConfig {
    let initial = if budget_max == 0 {
        usize::MAX
    } else {
        budget_max
    };
    ScanConfig {
        scope: Scope::new(seed, &[], &[], &[]),
        allow_destructive,
        destructive_blocklist: default_blocklist(),
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(initial)),
        budget_max,
    }
}

fn anon_harness(cfg: ScanConfig) -> Arc<Harness> {
    Arc::new(Harness {
        config: Arc::new(cfg),
        identity: Arc::new(Identity::anonymous().unwrap()),
    })
}

fn synth_file(field: &str) -> MultipartFile {
    let up = SynthUpload::for_filename("esm_upload0.txt");
    MultipartFile {
        field: field.to_string(),
        filename: up.filename,
        content: up.content,
        mime: up.mime,
    }
}

fn get_candidate(url: &str) -> Candidate {
    Candidate {
        method: "GET".to_string(),
        url: url.to_string(),
        locus: Locus::PathSegment(2),
        endpoint_template: "/obj/{id}".to_string(),
    }
}

/// Count `(ok, budget_exhausted, other_err)` over a batch of `Result<_, HarnessError>`.
fn tally(results: &[Result<(), HarnessError>]) -> (usize, usize, usize) {
    let mut ok = 0;
    let mut exhausted = 0;
    let mut other = 0;
    for r in results {
        match r {
            Ok(()) => ok += 1,
            Err(HarnessError::BudgetExhausted) => exhausted += 1,
            Err(_) => other += 1,
        }
    }
    (ok, exhausted, other)
}

const CONCURRENCY: usize = 200;

// ── SEC-05 signature: high-throughput MULTIPART UPLOAD — every gate holds ──────────

/// SEC-05 / RT:MINOR-2 — under `CONCURRENCY` simultaneous gated multipart uploads through the shared
/// gate chain, the atomic budget gate caps the wire at EXACTLY `budget_max` sends (no over-send race)
/// and the remainder are neutrally `BudgetExhausted`.
#[tokio::test]
async fn high_throughput_multipart_upload_budget_gate_is_race_free() {
    let server = FixtureServer::new().await;
    let hits = counting_route(&server, "/upload");
    let seed = Url::parse(&server.base_url()).unwrap();
    let url = format!("{}/upload", server.base_url());

    const BUDGET: usize = 50;
    let harness = anon_harness(scan_cfg(&seed, /*allow_destructive=*/ true, BUDGET));

    let mut set: JoinSet<Result<(), HarnessError>> = JoinSet::new();
    for _ in 0..CONCURRENCY {
        let h = harness.clone();
        let url = url.clone();
        set.spawn(async move {
            let text: [(String, String); 0] = [];
            let files = [synth_file("avatar")];
            h.submit_form_multipart(h.owner(), &url, &text, &files)
                .await
                .map(|_| ())
        });
    }
    let mut results = Vec::with_capacity(CONCURRENCY);
    while let Some(joined) = set.join_next().await {
        results.push(joined.expect("task did not panic"));
    }

    let (ok, exhausted, other) = tally(&results);
    assert_eq!(
        other, 0,
        "no send should fail for any reason other than the budget gate"
    );
    assert_eq!(ok, BUDGET, "exactly budget_max uploads may succeed");
    assert_eq!(
        exhausted,
        CONCURRENCY - BUDGET,
        "every over-budget upload is neutrally denied"
    );
    // The wire is the ground truth: the atomic budget gate let EXACTLY budget_max requests leave —
    // never budget_max+1 — even under CONCURRENCY simultaneous attempts (funnel + race-free).
    assert_eq!(
        hits.load(Ordering::SeqCst),
        BUDGET,
        "budget gate must cap the wire exactly"
    );
    // Budget fully drained, never underflowed.
    assert_eq!(harness.config.budget.load(Ordering::SeqCst), 0);
}

/// SEC-05 — under high throughput, a scope / method / destructive-URL denial stays NEUTRAL: no
/// request reaches the server AND the budget is left fully intact (the neutral-denial guarantee the
/// whole gate chain rests on, proven to survive concurrency).
#[tokio::test]
async fn high_throughput_multipart_denials_are_neutral_and_budget_untouched() {
    let server = FixtureServer::new().await;
    let in_scope_hits = counting_route(&server, "/upload");
    let seed = Url::parse(&server.base_url()).unwrap();

    const BUDGET: usize = 64;

    // (a) METHOD gate — `allow_destructive = false`: multipart is always a POST, so every upload is
    //     MethodDenied before the budget decrement.
    {
        let harness = anon_harness(scan_cfg(&seed, /*allow_destructive=*/ false, BUDGET));
        let url = format!("{}/upload", server.base_url());
        let mut set: JoinSet<Result<(), HarnessError>> = JoinSet::new();
        for _ in 0..CONCURRENCY {
            let h = harness.clone();
            let url = url.clone();
            set.spawn(async move {
                let text: [(String, String); 0] = [];
                let files = [synth_file("avatar")];
                h.submit_form_multipart(h.owner(), &url, &text, &files)
                    .await
                    .map(|_| ())
            });
        }
        let mut denied = 0;
        while let Some(j) = set.join_next().await {
            match j.expect("no panic") {
                Err(HarnessError::MethodDenied { .. }) => denied += 1,
                other => panic!("expected MethodDenied, got {other:?}"),
            }
        }
        assert_eq!(denied, CONCURRENCY);
        assert_eq!(
            harness.config.budget.load(Ordering::SeqCst),
            BUDGET,
            "method-denied ⇒ budget untouched"
        );
    }

    // (b) SCOPE gate — an off-origin target is rejected before any send (allow_destructive on, so the
    //     method gate would otherwise pass — isolates the scope gate).
    {
        let harness = anon_harness(scan_cfg(&seed, true, BUDGET));
        let off = "http://127.0.0.1:1/upload".to_string(); // never in scope of `seed`
        let mut set: JoinSet<Result<(), HarnessError>> = JoinSet::new();
        for _ in 0..CONCURRENCY {
            let h = harness.clone();
            let off = off.clone();
            set.spawn(async move {
                let text: [(String, String); 0] = [];
                let files = [synth_file("avatar")];
                h.submit_form_multipart(h.owner(), &off, &text, &files)
                    .await
                    .map(|_| ())
            });
        }
        let mut denied = 0;
        while let Some(j) = set.join_next().await {
            match j.expect("no panic") {
                Err(HarnessError::OutOfScope(_)) => denied += 1,
                other => panic!("expected OutOfScope, got {other:?}"),
            }
        }
        assert_eq!(denied, CONCURRENCY);
        assert_eq!(
            harness.config.budget.load(Ordering::SeqCst),
            BUDGET,
            "scope-denied ⇒ budget untouched"
        );
    }

    // (c) DESTRUCTIVE-URL gate — a blocklisted token in the path denies even with allow_destructive.
    {
        let _del_hits = counting_route(&server, "/delete");
        let harness = anon_harness(scan_cfg(&seed, true, BUDGET));
        let url = format!("{}/delete", server.base_url());
        let mut set: JoinSet<Result<(), HarnessError>> = JoinSet::new();
        for _ in 0..CONCURRENCY {
            let h = harness.clone();
            let url = url.clone();
            set.spawn(async move {
                let text: [(String, String); 0] = [];
                let files = [synth_file("avatar")];
                h.submit_form_multipart(h.owner(), &url, &text, &files)
                    .await
                    .map(|_| ())
            });
        }
        let mut denied = 0;
        while let Some(j) = set.join_next().await {
            match j.expect("no panic") {
                Err(HarnessError::DestructiveUrl(_)) => denied += 1,
                other => panic!("expected DestructiveUrl, got {other:?}"),
            }
        }
        assert_eq!(denied, CONCURRENCY);
        assert_eq!(
            harness.config.budget.load(Ordering::SeqCst),
            BUDGET,
            "destructive-denied ⇒ budget untouched"
        );
    }

    // Not one denied upload — of any class — reached the wire.
    assert_eq!(
        in_scope_hits.load(Ordering::SeqCst),
        0,
        "no denied upload may reach the server"
    );
}

// ── SEC-05 signature: high-throughput BOLA ENUMERATION — reserved budget holds ─────

/// SEC-05 / RT:MAJOR-1 — under `CONCURRENCY` simultaneous BOLA sibling reads through
/// `replay_as_metered`, the RESERVED enumeration partition caps the wire at EXACTLY its own ceiling
/// (race-free), every read is a GET, and the SHARED detect budget is left fully intact — enumeration
/// can never starve XSS / same-object IDOR, even at high throughput.
#[tokio::test]
async fn high_throughput_bola_enumeration_reserved_budget_holds_and_is_get_only() {
    let server = FixtureServer::new().await;
    let methods = method_recording_route(&server, "/obj/1042");
    let seed = Url::parse(&server.base_url()).unwrap();
    let url = format!("{}/obj/1042", server.base_url());

    const SHARED_BUDGET: usize = 1000;
    const ENUM_BUDGET: usize = 20;
    let harness = anon_harness(scan_cfg(
        &seed,
        /*allow_destructive=*/ false,
        SHARED_BUDGET,
    ));
    let enum_budget = Arc::new(EnumBudget::new(ENUM_BUDGET));

    let mut set: JoinSet<Result<(), HarnessError>> = JoinSet::new();
    for _ in 0..CONCURRENCY {
        let h = harness.clone();
        let eb = enum_budget.clone();
        let cand = get_candidate(&url);
        set.spawn(async move { h.replay_as_metered(h.owner(), &cand, &eb).await.map(|_| ()) });
    }
    let mut results = Vec::with_capacity(CONCURRENCY);
    while let Some(j) = set.join_next().await {
        results.push(j.expect("no panic"));
    }

    let (ok, exhausted, other) = tally(&results);
    assert_eq!(
        other, 0,
        "no enumeration read should fail outside the reserved budget gate"
    );
    assert_eq!(
        ok, ENUM_BUDGET,
        "exactly the reserved partition ceiling may succeed"
    );
    assert_eq!(
        exhausted,
        CONCURRENCY - ENUM_BUDGET,
        "every over-partition read is neutrally denied"
    );

    // Wire ground truth: exactly ENUM_BUDGET reads left, all GET.
    let seen = methods.lock();
    assert_eq!(
        seen.len(),
        ENUM_BUDGET,
        "reserved budget gate caps the wire exactly (race-free)"
    );
    assert!(
        seen.iter().all(|m| m == "GET"),
        "every enumerated read must be a GET (BOLA-02): {seen:?}"
    );
    drop(seen);

    // Reserved partition drained; the SHARED detect budget is UNTOUCHED (non-starvation, RT:MAJOR-1).
    assert_eq!(enum_budget.remaining(), 0, "reserved partition fully spent");
    assert_eq!(
        harness.config.budget.load(Ordering::SeqCst),
        SHARED_BUDGET,
        "BOLA enumeration must never deduct from the shared detect budget, even under load"
    );
}

/// SEC-05 — a scope-denied enumeration read under high throughput is neutral: no wire hit and the
/// reserved partition is left intact (a denied read never even reaches the budget gate).
#[tokio::test]
async fn high_throughput_bola_out_of_scope_reads_are_neutral() {
    let server = FixtureServer::new().await;
    let hits = counting_route(&server, "/obj/1042");
    let seed = Url::parse(&server.base_url()).unwrap();

    const ENUM_BUDGET: usize = 32;
    let harness = anon_harness(scan_cfg(&seed, false, 1000));
    let enum_budget = Arc::new(EnumBudget::new(ENUM_BUDGET));
    let off = "http://127.0.0.1:1/obj/1042".to_string();

    let mut set: JoinSet<Result<(), HarnessError>> = JoinSet::new();
    for _ in 0..CONCURRENCY {
        let h = harness.clone();
        let eb = enum_budget.clone();
        let cand = get_candidate(&off);
        set.spawn(async move { h.replay_as_metered(h.owner(), &cand, &eb).await.map(|_| ()) });
    }
    let mut denied = 0;
    while let Some(j) = set.join_next().await {
        match j.expect("no panic") {
            Err(HarnessError::OutOfScope(_)) => denied += 1,
            other => panic!("expected OutOfScope, got {other:?}"),
        }
    }
    assert_eq!(denied, CONCURRENCY);
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "no out-of-scope read may reach the server"
    );
    assert_eq!(
        enum_budget.remaining(),
        ENUM_BUDGET,
        "scope-denied ⇒ reserved partition untouched"
    );
}
