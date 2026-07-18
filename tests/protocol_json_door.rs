//! Phase 34 (SEND-01, SEND-02): the gated JSON-body harness door + `Locus::JsonBody`.
//!
//! Gated on `proto` (the door + variant only exist then); a default `cargo test` sees zero tests
//! here, so the default build is untouched. All tests are deterministic + in-process (`FixtureServer`).
//!   cargo test --features proto --test protocol_json_door
#![cfg(feature = "proto")]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use parking_lot::Mutex;
use url::Url;

use evocrawl::detect::candidate::{Candidate, Locus};
use evocrawl::detect::harness::{Harness, HarnessError, Identity, ScanConfig};
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::scope::Scope;

use common::{FixtureRequest, FixtureServer};

fn harness_for(server: &FixtureServer, budget: usize, allow_destructive: bool) -> Harness {
    let seed = Url::parse(&server.base_url()).unwrap();
    let scope = Scope::new(&seed, &[], &[], &[]);
    let config = Arc::new(ScanConfig {
        scope,
        allow_destructive,
        destructive_blocklist: vec![],
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(budget)),
        budget_max: budget,
    });
    let identity = Arc::new(Identity::anonymous().unwrap());
    Harness { config, identity }
}

/// SC1: `inject_json` sends a JSON body end-to-end through the identical gate chain + the sole
/// `send()`; the payload lands at the nested path and the surrounding base body is preserved.
#[tokio::test]
async fn inject_json_sends_through_gate_chain_end_to_end() {
    let server = FixtureServer::new().await;
    let bodies: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(vec![]));
    let hits = Arc::new(AtomicUsize::new(0));
    {
        let bodies = bodies.clone();
        let hits = hits.clone();
        server.register(
            "/api/users",
            Arc::new(move |req: &FixtureRequest| {
                hits.fetch_add(1, Ordering::SeqCst);
                bodies.lock().push(req.body.clone());
                (200, "application/json".to_string(), req.body.clone())
            }),
        );
    }
    let harness = harness_for(&server, 100, true); // POST needs allow_destructive
    let url = format!("{}/api/users", server.base_url());
    let base = r#"{"user":{"name":"seed"},"active":true}"#;

    let res = harness
        .inject_json(
            harness.owner(),
            &url,
            "POST",
            base,
            &["user".to_string(), "name".to_string()],
            "INJECTED",
        )
        .await
        .expect("json send ok");

    assert_eq!(res.status, 200);
    assert_eq!(hits.load(Ordering::SeqCst), 1, "exactly one request left");
    let got = &bodies.lock()[0];
    let v: serde_json::Value = serde_json::from_str(got).expect("sent a valid JSON body");
    assert_eq!(
        v["user"]["name"], "INJECTED",
        "payload injected at nested path"
    );
    assert_eq!(v["active"], true, "base body preserved");
    assert!(
        res.body.contains("INJECTED"),
        "response echoes the injected body"
    );
}

/// SC2: POST/PUT/PATCH/DELETE JSON sends are destructive-gated; a gate-denied JSON send is neutral
/// (no request leaves, budget untouched).
#[tokio::test]
async fn json_body_methods_are_destructive_gated_neutral_denial() {
    let server = FixtureServer::new().await;
    let hits = Arc::new(AtomicUsize::new(0));
    {
        let hits = hits.clone();
        server.register(
            "/api/users",
            Arc::new(move |_r: &FixtureRequest| {
                hits.fetch_add(1, Ordering::SeqCst);
                (200, "application/json".to_string(), "{}".to_string())
            }),
        );
    }
    let harness = harness_for(&server, 100, false); // NOT destructive
    let url = format!("{}/api/users", server.base_url());

    for method in ["POST", "PUT", "PATCH", "DELETE"] {
        let r = harness
            .inject_json(harness.owner(), &url, method, "{}", &["x".to_string()], "p")
            .await;
        assert!(
            matches!(r, Err(HarnessError::MethodDenied { .. })),
            "{method} JSON body must be destructive-gated"
        );
    }
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "no request may leave on a gate denial"
    );
    assert_eq!(
        harness.config.budget.load(Ordering::SeqCst),
        100,
        "budget untouched on neutral denial (denial precedes the budget gate)"
    );
}

/// SC3: the existing XSS reflection oracle substrate runs unchanged on a JSON-body candidate — a
/// `Candidate` whose locus is `JsonBody` reflects the payload through the standard `inject` path.
#[tokio::test]
async fn xss_oracle_substrate_runs_on_json_body_candidate() {
    let server = FixtureServer::new().await;
    server.register(
        "/api/echo",
        Arc::new(|req: &FixtureRequest| {
            // Reflect the JSON body into an HTML sink — the reflected-XSS oracle's substrate.
            (200, "text/html".to_string(), format!("<p>{}</p>", req.body))
        }),
    );
    let harness = harness_for(&server, 100, true);
    let url = format!("{}/api/echo", server.base_url());
    let candidate = Candidate {
        method: "POST".to_string(),
        url: url.clone(),
        locus: Locus::JsonBody {
            base: r#"{"q":"seed"}"#.to_string(),
            path: vec!["q".to_string()],
        },
        endpoint_template: url.clone(),
    };
    let payload = "<script>alert(1)</script>";
    // The unchanged `Harness::inject` path handles the JSON-body candidate.
    let res = harness
        .inject(&candidate, payload)
        .await
        .expect("json inject");
    assert!(
        res.body.contains(payload),
        "payload reflected through the JSON body (XSS oracle substrate)"
    );
}

/// SC3 (IDOR substrate): the multi-identity replay path (`inject_as`) handles a JSON-body candidate
/// under an explicitly-supplied identity — the substrate an IDOR/BOLA differential needs.
#[tokio::test]
async fn idor_substrate_inject_as_handles_json_body_under_explicit_identity() {
    let server = FixtureServer::new().await;
    let hits = Arc::new(AtomicUsize::new(0));
    {
        let hits = hits.clone();
        server.register(
            "/api/obj",
            Arc::new(move |req: &FixtureRequest| {
                hits.fetch_add(1, Ordering::SeqCst);
                (200, "application/json".to_string(), req.body.clone())
            }),
        );
    }
    let harness = harness_for(&server, 100, true);
    let url = format!("{}/api/obj", server.base_url());
    let candidate = Candidate {
        method: "POST".to_string(),
        url: url.clone(),
        locus: Locus::JsonBody {
            base: r#"{"id":"seed"}"#.to_string(),
            path: vec!["id".to_string()],
        },
        endpoint_template: url.clone(),
    };
    let owner = Identity::anonymous().unwrap();
    let peer = Identity::anonymous().unwrap();
    let r1 = harness
        .inject_as(&owner, &candidate, "42")
        .await
        .expect("owner send");
    let r2 = harness
        .inject_as(&peer, &candidate, "42")
        .await
        .expect("peer send");
    assert_eq!(r1.status, 200);
    assert_eq!(r2.status, 200);
    assert_eq!(
        hits.load(Ordering::SeqCst),
        2,
        "both identities sent via inject_as"
    );
    assert!(r1.body.contains("42") && r2.body.contains("42"));
}

/// SC4: extending `Locus` breaks no v5-era candidate JSON deserialization (the new variant is
/// additive), and a `JsonBody` candidate round-trips.
#[test]
fn v5_candidate_json_still_deserializes_and_jsonbody_round_trips() {
    // A candidate serialized before `Locus::JsonBody` existed (v5-era shape).
    let v5 = r#"{"method":"GET","url":"http://x/a?id=1","locus":{"QueryParam":"id"},"endpoint_template":"/a?id"}"#;
    let c: Candidate = serde_json::from_str(v5).expect("v5-era candidate still deserializes");
    assert!(matches!(c.locus, Locus::QueryParam(_)));

    let jb = Candidate {
        method: "POST".to_string(),
        url: "http://x/api".to_string(),
        locus: Locus::JsonBody {
            base: r#"{"a":1}"#.to_string(),
            path: vec!["a".to_string()],
        },
        endpoint_template: "/api".to_string(),
    };
    let s = serde_json::to_string(&jb).unwrap();
    let back: Candidate = serde_json::from_str(&s).unwrap();
    assert!(matches!(back.locus, Locus::JsonBody { .. }));
}
