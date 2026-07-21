//! v14.0 RACE-01 substrate tests — `Harness::race_burst` (net-free).
//!
//! The load-bearing risk of a naive concurrent burst is proving it is *genuinely concurrent* over
//! HTTP/1.1 without a second egress door. This file proves it with a NET-FREE **rendezvous fixture**
//! (red-team BL-1/BL-2): a K-party logical barrier — an `AtomicUsize` arrival counter + a `watch`
//! release flag — that releases parked requests ONLY when ≥2 are simultaneously in the critical
//! window. A truly-concurrent `race_burst` reaches the rendezvous → releases → passes; a serialized
//! issuance leaves 1 arrival ⇒ the barrier never releases ⇒ a generous timeout FAILS (the deadlock
//! IS the concurrency proof). The release condition is a LOGICAL arrival count, never wall-clock.
//!
//! Plus: distinct round-robin identity distribution (MA-3), reserved-`RaceBudget` non-starvation
//! (MI-4), and destructive-POST method-gating (MI-2).
#![cfg(feature = "race")]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;

use evocrawl::detect::candidate::{Candidate, Locus};
use evocrawl::detect::harness::{EnumBudget, Harness, HarnessError, Identity, ScanConfig};
use evocrawl::detect::race::race_burst_degraded;
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::scope::Scope;

// ── Fixtures ─────────────────────────────────────────────────────────────────

/// A NET-FREE rendezvous server: each accepted connection increments a shared arrival counter and
/// parks on a `watch` release flag; when `threshold` arrivals accumulate the flag flips and every
/// parked (and future) request proceeds to a `200 redeemed`. Release is a LOGICAL arrival count —
/// no wall-clock. A serialized caller never reaches `threshold` (only 1 arrival) ⇒ deadlock.
async fn spawn_rendezvous(threshold: usize) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let counter = Arc::new(AtomicUsize::new(0));
    let (tx, rx) = tokio::sync::watch::channel(false);
    let tx = Arc::new(tx);
    tokio::spawn(async move {
        loop {
            let (mut sock, _) = match listener.accept().await {
                Ok(v) => v,
                Err(_) => break,
            };
            let counter = counter.clone();
            let tx = tx.clone();
            let mut rx = rx.clone();
            tokio::spawn(async move {
                // Drain enough of the request to know it arrived (reqwest has already written it).
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                // Rendezvous: arrive, and release everyone once ≥ threshold are parked.
                let n = counter.fetch_add(1, Ordering::SeqCst) + 1;
                if n >= threshold {
                    let _ = tx.send(true);
                }
                // Wait for release (version-compared watch ⇒ no lost wakeup).
                loop {
                    if *rx.borrow_and_update() {
                        break;
                    }
                    if rx.changed().await.is_err() {
                        break;
                    }
                }
                let body = b"redeemed";
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(head.as_bytes()).await;
                let _ = sock.write_all(body).await;
                let _ = sock.flush().await;
            });
        }
    });
    port
}

/// Build a Harness for a given base authority + destructive policy + budget ceilings.
fn harness_for(base: &str, allow_destructive: bool, detect_budget: usize) -> Harness {
    let seed = Url::parse(base).unwrap();
    let scope = Scope::new(&seed, &[], &[], &[]);
    let config = Arc::new(ScanConfig {
        scope,
        allow_destructive,
        destructive_blocklist: vec![],
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(detect_budget)),
        budget_max: detect_budget,
    });
    Harness {
        config,
        identity: Arc::new(Identity::anonymous().unwrap()),
    }
}

fn labelled_identity(label: &str) -> Arc<Identity> {
    let mut id = Identity::anonymous().unwrap();
    id.label = label.to_string();
    Arc::new(id)
}

fn post_candidate(url: &str) -> Candidate {
    Candidate {
        method: "POST".to_string(),
        url: url.to_string(),
        locus: Locus::QueryParam("coupon".to_string()),
        endpoint_template: url.to_string(),
    }
}

// ── SC1: the rendezvous concurrency spike ──────────────────────────────────────

/// A truly-concurrent `race_burst` reaches the ≥2-arrival rendezvous, which releases → every branch
/// returns `200`. Proves the burst genuinely overlaps (if reqwest serialized the sends, the barrier
/// would never release and this would time out). Generous timeout = deadlock guard, not a timing
/// assertion.
#[tokio::test]
async fn concurrent_burst_releases_rendezvous_and_passes() {
    let port = spawn_rendezvous(2).await;
    let base = format!("http://127.0.0.1:{port}/");
    let harness = harness_for(&base, true, 1000);
    let cand = post_candidate(&format!("{base}redeem"));
    let race_budget = EnumBudget::new(0); // unlimited reserved partition for this proof

    let responses = tokio::time::timeout(
        Duration::from_secs(15),
        harness.race_burst(&[], &cand, "x", 4, 0, &race_budget),
    )
    .await
    .expect("concurrent burst deadlocked — race_burst did NOT overlap (rendezvous never released)");

    assert_eq!(responses.len(), 4);
    for r in &responses {
        let res = r.result.as_ref().expect("burst branch should succeed");
        assert_eq!(res.status, 200, "each released branch returns 200");
        assert!(res.body.contains("redeemed"));
    }
}

/// A SERIALIZED issuance (await each send before the next) leaves only 1 arrival at the barrier ⇒ it
/// never releases ⇒ the first send never returns ⇒ the generous timeout ELAPSES = FAIL. This is the
/// discriminating half of the concurrency proof (the barrier is concurrency-STRUCTURE sensitive).
#[tokio::test]
async fn serialized_burst_deadlocks_rendezvous() {
    let port = spawn_rendezvous(2).await;
    let base = format!("http://127.0.0.1:{port}/");
    let harness = harness_for(&base, true, 1000);
    let cand = post_candidate(&format!("{base}redeem"));

    let serialized = async {
        for _ in 0..4 {
            // Sequential: await each send fully before issuing the next. Only 1 is ever in flight.
            let _ = harness.inject(&cand, "x").await;
        }
    };
    let outcome = tokio::time::timeout(Duration::from_secs(3), serialized).await;
    assert!(
        outcome.is_err(),
        "a serialized burst must DEADLOCK the ≥2-arrival rendezvous (never reaches the threshold) — \
         it completed, which would mean the fixture is not concurrency-structure sensitive"
    );
}

// ── SC2: identity distribution + budget + destructive gate ──────────────────────

/// With ≥2 supplied identities the K branches are distributed ROUND-ROBIN over them (distinct
/// `auth_ctx`/cookie jars, MA-3). Net-free (dead port ⇒ each send fails at gate 7, but the branch
/// still records which identity carried it).
#[tokio::test]
async fn distinct_identity_round_robin() {
    // A dead (unbound) local port: in scope, connection refused at gate 7 — fast + net-free.
    let base = "http://127.0.0.1:9/";
    let harness = harness_for(base, true, 1000);
    let cand = post_candidate("http://127.0.0.1:9/redeem");
    let race_budget = EnumBudget::new(0);
    let ids = vec![labelled_identity("alpha"), labelled_identity("beta")];

    let responses = harness.race_burst(&ids, &cand, "x", 4, 0, &race_budget).await;
    let labels: Vec<&str> = responses.iter().map(|r| r.identity_label.as_str()).collect();
    assert_eq!(
        labels,
        vec!["alpha", "beta", "alpha", "beta"],
        "K branches must distribute round-robin over the supplied identities (distinct auth ctx)"
    );

    // FORK 2 Option A: a single identity ⇒ shared-identity burst ⇒ Degraded (observable proxy).
    let one = vec![labelled_identity("solo")];
    let r2 = harness.race_burst(&one, &cand, "x", 4, 0, &race_budget).await;
    assert!(r2.iter().all(|r| r.identity_label == "solo"));
    assert!(
        race_burst_degraded(one.len(), 4, false),
        "a single-identity burst must report Degraded (session-lock false-negative risk)"
    );
}

/// The burst AND the connection-warming reads meter the RESERVED `RaceBudget` (EnumBudget), NEVER
/// the shared detect budget (non-starvation, MI-4). Net-free: dead-port sends deny at gate 7, but
/// the gate-4 deduction already happened — so the counters prove which budget was spent.
#[tokio::test]
async fn burst_and_warming_meter_reserved_budget_not_detect() {
    let base = "http://127.0.0.1:9/";
    let harness = harness_for(base, true, 100); // detect budget ceiling 100
    let cand = post_candidate("http://127.0.0.1:9/redeem");
    let race_budget = EnumBudget::new(50); // reserved partition ceiling 50

    let detect_before = harness.config.budget.load(Ordering::Acquire);
    let _ = harness
        .race_burst(&[], &cand, "x", /*k=*/ 4, /*warm=*/ 2, &race_budget)
        .await;

    assert_eq!(
        harness.config.budget.load(Ordering::Acquire),
        detect_before,
        "the shared detect budget must be UNTOUCHED by the burst + warming (non-starvation)"
    );
    assert_eq!(
        race_budget.remaining(),
        50 - (4 + 2),
        "the reserved RaceBudget must be debited exactly (k burst + warm warming) units"
    );
}

/// A destructive POST burst is METHOD-GATED (gate 2): without `--allow-destructive` every branch is
/// denied `MethodDenied` (PolicyBlocked, MI-2), no request leaves, and the reserved budget (gate 4,
/// AFTER the method gate) is untouched. Never a false clean.
#[tokio::test]
async fn destructive_post_blocked_without_allow_destructive() {
    let base = "http://127.0.0.1:9/";
    let harness = harness_for(base, /*allow_destructive=*/ false, 1000);
    let cand = post_candidate("http://127.0.0.1:9/redeem");
    let race_budget = EnumBudget::new(50);

    let responses = harness.race_burst(&[], &cand, "x", 4, 0, &race_budget).await;
    assert_eq!(responses.len(), 4);
    for r in &responses {
        assert!(
            matches!(r.result, Err(HarnessError::MethodDenied { .. })),
            "a destructive POST burst must be MethodDenied without --allow-destructive, got {:?}",
            r.result
        );
    }
    assert_eq!(
        race_budget.remaining(),
        50,
        "gate-2 method denial precedes gate-4 budget ⇒ the reserved budget stays intact"
    );
}
