//! Integration tests for the Phase-21 cross-object IDOR / object-enumeration BOLA pass
//! (BOLA-01..04, CWE-639).
//!
//! All tests are deterministic and in-process (`FixtureServer` — no external network). The shared
//! `tests/common/mod.rs` is NOT edited; every fixture route is registered here.
//!
//! Threat model: the harness *owner* is the "reader" probing sibling ids it was never handed; the
//! extra `others` are the legitimate owners (owner-evidence); `user_c` is the paper's triad
//! noise-subtraction control. A cross-object finding requires the reader's fingerprint to match an
//! owner-evidence identity's PRIVATE object, the per-id FP guards to pass, and — for High/Firm — the
//! userC subtraction plus an enforcement witness (RT:BLOCKER-2).

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use parking_lot::Mutex;
use url::Url;

use evocrawl::auth::{Auth, AuthScope};
use evocrawl::crawl::StopReason;
use evocrawl::detect::candidate::{Candidate, Locus};
use evocrawl::detect::findings::{Finding, Severity};
use evocrawl::detect::harness::{Harness, Identity, ScanConfig};
use evocrawl::detect::idor::IdorDetector;
use evocrawl::detect::{Detector, DetectorRegistry, run_scan};
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::report::{AttackSurface, PageEntry};
use evocrawl::scope::Scope;

use common::{FixtureRequest, FixtureServer};

const JSON: &str = "application/json";

// ── Helpers ─────────────────────────────────────────────────────────────────────

fn surface_from_urls(seed: &str, pages: &[&str]) -> AttackSurface {
    AttackSurface {
        seed: seed.to_string(),
        target_revision: Default::default(),
        #[cfg(feature = "proto")]
        rest_operations: Vec::new(),
        #[cfg(feature = "proto")]
        graphql_operations: Vec::new(),
        #[cfg(feature = "proto")]
        ws_endpoints: Vec::new(),
        #[cfg(feature = "proto")]
        soap_operations: Vec::new(),
        #[cfg(feature = "proto")]
        grpcweb_endpoints: Vec::new(),
        #[cfg(feature = "proto")]
        asyncapi_channels: Vec::new(),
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
        stopped_reason: StopReason::MaxPages,
        pages: pages
            .iter()
            .map(|u| PageEntry {
                url: u.to_string(),
                status: 200,
                auth_state: "authenticated".to_string(),
            })
            .collect(),
        forms: vec![],
        endpoints: vec![],
        discovered_endpoints: vec![],
        evo: Default::default(),
        evo_fidelity: None,
        #[cfg(feature = "proto")]
        declared_invariants: Vec::new(),
        #[cfg(feature = "multistep")]
        declared_flows: Vec::new(),
    }
}

fn scan_config(scope: Scope, budget: usize) -> Arc<ScanConfig> {
    Arc::new(ScanConfig {
        scope,
        allow_destructive: false,
        destructive_blocklist: vec![],
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(budget)),
        budget_max: budget,
    })
}

fn authed(label: &str, token: &str, seed: &Url) -> Arc<Identity> {
    Arc::new(
        Identity::authenticated(
            label,
            Auth::Bearer(token.to_string()),
            AuthScope::new(seed),
            Default::default(),
            None,
        )
        .unwrap(),
    )
}

fn anon() -> Arc<Identity> {
    Arc::new(Identity::anonymous().unwrap())
}

fn bearer_of(req: &FixtureRequest) -> Option<String> {
    req.headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
        .and_then(|(_, v)| {
            v.trim()
                .strip_prefix("Bearer ")
                .or_else(|| v.trim().strip_prefix("bearer "))
                .map(str::to_string)
        })
}

/// A response body with `n` id-distinct tokens (so objects differ across ids) plus a per-user
/// personalization marker — the "same shell, different username" shape the paper's userC oracle
/// disambiguates (BOLA-03).
fn personalized_body(id: u64, viewer: &str) -> String {
    let blob: String = (0..30)
        .map(|i| format!("d{id}t{i}"))
        .collect::<Vec<_>>()
        .join(" ");
    format!("{{\"item\":{id},\"blob\":\"{blob}\",\"viewer\":\"{viewer}\"}}")
}

/// A private object body identical for every authorized reader (a genuine leak: the reader sees the
/// owner's actual bytes verbatim). Distinct per id.
fn private_body(id: u64, owner: &str) -> String {
    let blob: String = (0..30)
        .map(|i| format!("s{id}t{i}"))
        .collect::<Vec<_>>()
        .join(" ");
    format!("{{\"item\":{id},\"owner\":\"{owner}\",\"blob\":\"{blob}\"}}")
}

#[allow(clippy::too_many_arguments)]
async fn scan_bola(
    server: &FixtureServer,
    owner: Arc<Identity>,
    others: Vec<Arc<Identity>>,
    user_c: Option<Arc<Identity>>,
    page_url: &str,
    window: u64,
    max_per_locus: usize,
    reserved_budget: usize,
) -> Vec<Finding> {
    let seed = Url::parse(&server.base_url()).unwrap();
    let scope = Scope::new(&seed, &[], &[], &[]);
    let surface = surface_from_urls(&server.base_url(), &[page_url]);
    let config = scan_config(scope, 10_000);

    let mut registry = DetectorRegistry::new();
    registry.register(Box::new(
        IdorDetector::new(others, anon()).with_cross_object(
            user_c,
            window,
            max_per_locus,
            reserved_budget,
        ),
    ));

    run_scan(surface, registry, config, owner)
        .await
        .unwrap()
        .findings
}

/// Register `/api/order/1001` (userA's own, proper authz) + one or more leaking siblings whose id is
/// in `leak_ids` (org-scoping bug: userA and userB read them, userC is denied → authz exists).
fn register_leak_fixture(server: &FixtureServer, leak_ids: &[u64]) {
    server.register(
        "/api/order/1001",
        Arc::new(
            move |req: &FixtureRequest| match bearer_of(req).as_deref() {
                Some("A") => (200, JSON.to_string(), private_body(1001, "A")),
                Some(_) => (
                    403,
                    JSON.to_string(),
                    "{\"error\":\"forbidden\"}".to_string(),
                ),
                None => (
                    401,
                    JSON.to_string(),
                    "{\"error\":\"unauthorized\"}".to_string(),
                ),
            },
        ),
    );
    for &id in leak_ids {
        server.register(
            &format!("/api/order/{id}"),
            Arc::new(
                move |req: &FixtureRequest| match bearer_of(req).as_deref() {
                    // A (reader) and B (owner) both read B's private object → LEAK for A.
                    Some("A") | Some("B") => (200, JSON.to_string(), private_body(id, "B")),
                    // userC is a non-owner control → properly denied ⇒ per-object authz exists.
                    Some(_) => (
                        403,
                        JSON.to_string(),
                        "{\"error\":\"forbidden\"}".to_string(),
                    ),
                    None => (
                        401,
                        JSON.to_string(),
                        "{\"error\":\"unauthorized\"}".to_string(),
                    ),
                },
            ),
        );
    }
}

// ── SC1: cross-object leak → High/CWE-639 with userC ──────────────────────────────

#[tokio::test]
async fn bola_cross_object_leak_high_with_userc() {
    let server = FixtureServer::new().await;
    register_leak_fixture(&server, &[1002]);
    let seed = Url::parse(&server.base_url()).unwrap();

    let owner = authed("A", "A", &seed);
    let other = authed("B", "B", &seed);
    let userc = authed("C", "C", &seed);
    let base = format!("{}/api/order/1001", server.base_url());

    let findings = scan_bola(&server, owner, vec![other], Some(userc), &base, 5, 10, 0).await;

    assert_eq!(
        findings.len(),
        1,
        "expected one cross-object BOLA finding: {findings:?}"
    );
    let f = &findings[0];
    assert_eq!(f.kind, "idor");
    assert_eq!(f.cwe, Some(639));
    assert_eq!(
        f.severity,
        Severity::High,
        "triad + enforcement ⇒ High (RT:BLOCKER-2)"
    );
    assert!(
        f.evidence.contains("1002"),
        "leaked id listed in evidence: {}",
        f.evidence
    );
    assert!(
        f.evidence.contains("cross-object"),
        "self-labelled cross-object: {}",
        f.evidence
    );
}

// ── SC2: gated GET-only, no non-GET / no write ────────────────────────────────────

#[tokio::test]
async fn bola_enumeration_is_gated_get_only() {
    let server = FixtureServer::new().await;
    let methods: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

    // Recording wrapper over the leak fixture: capture the method of EVERY received request.
    let rec = methods.clone();
    let base_rec = rec.clone();
    server.register(
        "/api/order/1001",
        Arc::new(move |req: &FixtureRequest| {
            base_rec.lock().push(req.method.clone());
            match bearer_of(req).as_deref() {
                Some("A") => (200, JSON.to_string(), private_body(1001, "A")),
                Some(_) => (
                    403,
                    JSON.to_string(),
                    "{\"error\":\"forbidden\"}".to_string(),
                ),
                None => (
                    401,
                    JSON.to_string(),
                    "{\"error\":\"unauthorized\"}".to_string(),
                ),
            }
        }),
    );
    let leak_rec = rec.clone();
    server.register(
        "/api/order/1002",
        Arc::new(move |req: &FixtureRequest| {
            leak_rec.lock().push(req.method.clone());
            match bearer_of(req).as_deref() {
                Some("A") | Some("B") => (200, JSON.to_string(), private_body(1002, "B")),
                Some(_) => (
                    403,
                    JSON.to_string(),
                    "{\"error\":\"forbidden\"}".to_string(),
                ),
                None => (
                    401,
                    JSON.to_string(),
                    "{\"error\":\"unauthorized\"}".to_string(),
                ),
            }
        }),
    );

    let seed = Url::parse(&server.base_url()).unwrap();
    let owner = authed("A", "A", &seed);
    let other = authed("B", "B", &seed);
    let userc = authed("C", "C", &seed);
    let base = format!("{}/api/order/1001", server.base_url());

    let _ = scan_bola(&server, owner, vec![other], Some(userc), &base, 5, 10, 0).await;

    let captured = methods.lock();
    assert!(
        !captured.is_empty(),
        "enumeration must have issued requests"
    );
    for m in captured.iter() {
        assert_eq!(
            m, "GET",
            "every enumerated read must be a GET (no write path, BOLA-02)"
        );
    }
}

// ── BUILD-08: BOLA enumeration ORDER is deterministic across two runs ──────────────

/// BUILD-08 — the BOLA sibling-enumeration ORDER is byte-identical across two runs at a fixed seed.
/// Enumeration draws from a pure, sorted, RNG-free window (`enum_window_ids`) and issues its reads
/// sequentially, so the exact ordered sequence of enumerated request paths is reproducible. Both
/// runs use `req.path` (host/port stripped), so the only variable — the ephemeral fixture port —
/// cannot perturb the compared sequences.
#[tokio::test]
async fn bola_enumeration_order_is_byte_identical_across_two_runs() {
    async fn run() -> Vec<String> {
        let server = FixtureServer::new().await;
        let order: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        // A superset of every path the pass touches: the ±window ids, the {1,2} anchors, and the
        // soft-404 sentinel (`base + SENTINEL_OFFSET`, mirrored from idor.rs).
        let mut ids: Vec<u64> = (990..=1015).collect();
        ids.extend([1u64, 2, 1001u64.wrapping_add(987_654_321)]);
        for id in ids {
            let rec = order.clone();
            server.register(
                &format!("/api/order/{id}"),
                Arc::new(move |req: &FixtureRequest| {
                    rec.lock().push(req.path.clone());
                    match bearer_of(req).as_deref() {
                        // Reader A and owner B both read B's private object → the full leak pass runs.
                        Some("A") | Some("B") => (200, JSON.to_string(), private_body(id, "B")),
                        Some(_) => (
                            403,
                            JSON.to_string(),
                            "{\"error\":\"forbidden\"}".to_string(),
                        ),
                        None => (
                            401,
                            JSON.to_string(),
                            "{\"error\":\"unauthorized\"}".to_string(),
                        ),
                    }
                }),
            );
        }
        // Base 1001 = userA's own (proper authz) — overwrites the range registration above.
        let rec = order.clone();
        server.register(
            "/api/order/1001",
            Arc::new(move |req: &FixtureRequest| {
                rec.lock().push(req.path.clone());
                match bearer_of(req).as_deref() {
                    Some("A") => (200, JSON.to_string(), private_body(1001, "A")),
                    Some(_) => (
                        403,
                        JSON.to_string(),
                        "{\"error\":\"forbidden\"}".to_string(),
                    ),
                    None => (
                        401,
                        JSON.to_string(),
                        "{\"error\":\"unauthorized\"}".to_string(),
                    ),
                }
            }),
        );

        let seed = Url::parse(&server.base_url()).unwrap();
        let owner = authed("A", "A", &seed);
        let other = authed("B", "B", &seed);
        let userc = authed("C", "C", &seed);
        let base = format!("{}/api/order/1001", server.base_url());
        let _ = scan_bola(&server, owner, vec![other], Some(userc), &base, 5, 10, 0).await;
        order.lock().clone()
    }

    let a = run().await;
    let b = run().await;
    assert!(!a.is_empty(), "enumeration must issue requests");
    assert_eq!(
        a, b,
        "BOLA enumeration order must be byte-identical across two runs at a fixed seed"
    );
}

// ── SC3: personalized-but-not-leaked yields NO High without userC (RT:BLOCKER-2) ──

fn register_personalized_fixture(server: &FixtureServer, ids: &[u64]) {
    // Base: userA's own private report, proper authz (so the same-object pass does NOT fire).
    server.register(
        "/api/feed/5001",
        Arc::new(
            move |req: &FixtureRequest| match bearer_of(req).as_deref() {
                Some("A") => (200, JSON.to_string(), private_body(5001, "A")),
                Some(_) => (
                    403,
                    JSON.to_string(),
                    "{\"error\":\"forbidden\"}".to_string(),
                ),
                None => (
                    401,
                    JSON.to_string(),
                    "{\"error\":\"unauthorized\"}".to_string(),
                ),
            },
        ),
    );
    // Siblings: shared item, PERSONALIZED per viewer (same object shell, different username).
    for &id in ids {
        server.register(
            &format!("/api/feed/{id}"),
            Arc::new(move |req: &FixtureRequest| match bearer_of(req) {
                Some(viewer) => (200, JSON.to_string(), personalized_body(id, &viewer)),
                None => (
                    401,
                    JSON.to_string(),
                    "{\"error\":\"unauthorized\"}".to_string(),
                ),
            }),
        );
    }
}

#[tokio::test]
async fn bola_personalized_no_high_without_userc() {
    let server = FixtureServer::new().await;
    register_personalized_fixture(&server, &[5000, 5002, 5003]);
    let seed = Url::parse(&server.base_url()).unwrap();

    let owner = authed("A", "A", &seed);
    let other = authed("B", "B", &seed);
    let base = format!("{}/api/feed/5001", server.base_url());

    // WITHOUT userC: the naive owner-evidence match holds (shell dominates), but the honesty
    // contract caps at Medium/Tentative — NEVER High.
    let findings = scan_bola(&server, owner, vec![other], None, &base, 5, 10, 0).await;
    assert!(
        findings.iter().all(|f| f.severity != Severity::High),
        "personalized-but-not-leaked must yield NO High without userC: {findings:?}"
    );
}

#[tokio::test]
async fn bola_personalized_suppressed_with_userc() {
    let server = FixtureServer::new().await;
    register_personalized_fixture(&server, &[5000, 5002, 5003]);
    let seed = Url::parse(&server.base_url()).unwrap();

    let owner = authed("A", "A", &seed);
    let other = authed("B", "B", &seed);
    let userc = authed("C", "C", &seed);
    let base = format!("{}/api/feed/5001", server.base_url());

    // WITH userC: the triad subtracts the per-user personalization noise → NO finding at all.
    let findings = scan_bola(&server, owner, vec![other], Some(userc), &base, 5, 10, 0).await;
    assert!(
        findings.is_empty(),
        "userC noise-subtraction must suppress personalized-but-not-leaked: {findings:?}"
    );
}

// ── SC4a: negative control — properly-authorized endpoint yields no finding ───────

#[tokio::test]
async fn bola_negative_control_authorized_endpoint() {
    let server = FixtureServer::new().await;
    // Base = userA's own; every sibling is userB-owned and A is properly denied (403).
    server.register(
        "/api/secure/7001",
        Arc::new(
            move |req: &FixtureRequest| match bearer_of(req).as_deref() {
                Some("A") => (200, JSON.to_string(), private_body(7001, "A")),
                Some(_) => (
                    403,
                    JSON.to_string(),
                    "{\"error\":\"forbidden\"}".to_string(),
                ),
                None => (
                    401,
                    JSON.to_string(),
                    "{\"error\":\"unauthorized\"}".to_string(),
                ),
            },
        ),
    );
    for id in [7000u64, 7002, 7003, 7004] {
        server.register(
            &format!("/api/secure/{id}"),
            Arc::new(
                move |req: &FixtureRequest| match bearer_of(req).as_deref() {
                    Some("B") => (200, JSON.to_string(), private_body(id, "B")),
                    Some(_) => (
                        403,
                        JSON.to_string(),
                        "{\"error\":\"forbidden\"}".to_string(),
                    ),
                    None => (
                        401,
                        JSON.to_string(),
                        "{\"error\":\"unauthorized\"}".to_string(),
                    ),
                },
            ),
        );
    }
    let seed = Url::parse(&server.base_url()).unwrap();
    let owner = authed("A", "A", &seed);
    let other = authed("B", "B", &seed);
    let userc = authed("C", "C", &seed);
    let base = format!("{}/api/secure/7001", server.base_url());

    let findings = scan_bola(&server, owner, vec![other], Some(userc), &base, 5, 10, 0).await;
    assert!(
        findings.is_empty(),
        "properly-authorized endpoint must not fire: {findings:?}"
    );
}

// ── SC4b: reserved budget partition — XSS budget survives a capped BOLA pass ───────

#[tokio::test]
async fn bola_reserved_budget_does_not_starve_shared_pool() {
    let server = FixtureServer::new().await;
    register_leak_fixture(&server, &[1002]);
    let seed = Url::parse(&server.base_url()).unwrap();

    let owner = authed("A", "A", &seed);
    let other = authed("B", "B", &seed);
    let userc = authed("C", "C", &seed);
    let base = format!("{}/api/order/1001", server.base_url());

    // Shared detect budget = 100; RESERVED enumeration partition = 2 (BOLA caps almost immediately).
    let scope = Scope::new(&seed, &[], &[], &[]);
    let config = scan_config(scope, 100);
    let shared_budget = config.budget.clone();
    let harness = Harness {
        config: config.clone(),
        identity: owner,
    };

    let candidate = Candidate {
        method: "GET".to_string(),
        url: base.clone(),
        locus: Locus::PathSegment(2), // /api/order/1001 → seg[2] = "1001"
        endpoint_template: "/api/order/{id}".to_string(),
    };
    let detector = IdorDetector::new(vec![other], anon()).with_cross_object(Some(userc), 5, 10, 2);

    let _ = detector.run(&candidate, &harness).await.unwrap();

    // The shared detect budget was touched ONLY by the same-object base legs (owner+anon+other = 3),
    // NEVER by the ~dozens of enumeration reads (those drew from the reserved partition of 2).
    let remaining = shared_budget.load(Ordering::Acquire);
    assert!(
        remaining >= 90,
        "reserved BOLA partition must not deduct from the shared detect budget \
         (remaining={remaining}, expected ~97)"
    );

    // Proof the shared pool is intact: another detector's send (here /echo, standing in for XSS)
    // still runs to completion after the BOLA pass hit its cap (RT:MAJOR-1 / BOLA-04).
    let echo = Candidate {
        method: "GET".to_string(),
        url: format!("{}/echo?q=x", server.base_url()),
        locus: Locus::QueryParam("q".to_string()),
        endpoint_template: "/echo?q".to_string(),
    };
    let res = harness
        .inject(&echo, "<script>bola</script>")
        .await
        .expect("shared-budget inject must still succeed after a capped BOLA pass");
    assert!(
        (200..300).contains(&res.status),
        "echo inject returned {}",
        res.status
    );
}

// ── SC5: dedup — one finding per endpoint × identity-pair, leaked ids listed ──────

#[tokio::test]
async fn bola_dedup_one_finding_lists_all_leaked_ids() {
    let server = FixtureServer::new().await;
    register_leak_fixture(&server, &[1000, 1002]); // two leaking siblings in the window
    let seed = Url::parse(&server.base_url()).unwrap();

    let owner = authed("A", "A", &seed);
    let other = authed("B", "B", &seed);
    let userc = authed("C", "C", &seed);
    let base = format!("{}/api/order/1001", server.base_url());

    let findings = scan_bola(&server, owner, vec![other], Some(userc), &base, 5, 10, 0).await;

    assert_eq!(
        findings.len(),
        1,
        "one finding per endpoint × identity-pair: {findings:?}"
    );
    let ev = &findings[0].evidence;
    assert!(
        ev.contains("1000") && ev.contains("1002"),
        "both leaked ids listed: {ev}"
    );
}

// ── SC1/RT:MINOR-5: UUID / opaque ids are non-enumerable and skipped ──────────────

#[tokio::test]
async fn bola_uuid_locus_is_non_enumerable_and_skipped() {
    let server = FixtureServer::new().await;
    let paths: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let uuid = "550e8400-e29b-41d4-a716-446655440000";
    let rec = paths.clone();
    server.register(
        &format!("/api/doc/{uuid}"),
        Arc::new(move |req: &FixtureRequest| {
            rec.lock().push(req.path.clone());
            match bearer_of(req).as_deref() {
                Some("A") => (200, JSON.to_string(), private_body(1, "A")),
                Some(_) => (
                    403,
                    JSON.to_string(),
                    "{\"error\":\"forbidden\"}".to_string(),
                ),
                None => (
                    401,
                    JSON.to_string(),
                    "{\"error\":\"unauthorized\"}".to_string(),
                ),
            }
        }),
    );
    let seed = Url::parse(&server.base_url()).unwrap();
    let owner = authed("A", "A", &seed);
    let other = authed("B", "B", &seed);
    let userc = authed("C", "C", &seed);
    let base = format!("{}/api/doc/{uuid}", server.base_url());

    let findings = scan_bola(&server, owner, vec![other], Some(userc), &base, 5, 10, 0).await;
    assert!(
        findings.is_empty(),
        "UUID locus must not enumerate/fire: {findings:?}"
    );

    // Every request hit the base UUID path — enumeration built NO sibling URLs (skip, not "found
    // nothing"): the base uuid appears, no other id-shaped doc path does.
    let hit = paths.lock();
    assert!(
        hit.iter().all(|p| p.contains(uuid)),
        "no sibling paths enumerated: {hit:?}"
    );
}

// ── Guard (a): active per-id anonymous read classifies PUBLIC/shared objects out ──

#[tokio::test]
async fn bola_guard_public_resource_suppressed() {
    let server = FixtureServer::new().await;
    // Base: userA's own private (same-object won't fire since B is denied).
    server.register(
        "/api/pub/8001",
        Arc::new(
            move |req: &FixtureRequest| match bearer_of(req).as_deref() {
                Some("A") => (200, JSON.to_string(), private_body(8001, "A")),
                Some(_) => (
                    403,
                    JSON.to_string(),
                    "{\"error\":\"forbidden\"}".to_string(),
                ),
                None => (
                    401,
                    JSON.to_string(),
                    "{\"error\":\"unauthorized\"}".to_string(),
                ),
            },
        ),
    );
    // Sibling 8002 is PUBLIC: identical body for anon AND authenticated callers.
    for id in [8000u64, 8002, 8003] {
        server.register(
            &format!("/api/pub/{id}"),
            Arc::new(move |_req: &FixtureRequest| {
                (200, JSON.to_string(), private_body(id, "public"))
            }),
        );
    }
    let seed = Url::parse(&server.base_url()).unwrap();
    let owner = authed("A", "A", &seed);
    let other = authed("B", "B", &seed);
    let userc = authed("C", "C", &seed);
    let base = format!("{}/api/pub/8001", server.base_url());

    let findings = scan_bola(&server, owner, vec![other], Some(userc), &base, 5, 10, 0).await;
    assert!(
        findings.is_empty(),
        "public/shared objects must be classified out (guard a): {findings:?}"
    );
}

// ── Guard (b): per-identity soft-404 / not-found template classifies ABSENT out ───

#[tokio::test]
async fn bola_guard_soft_404_absent_suppressed() {
    let server = FixtureServer::new().await;
    let base_id = 9001u64;
    let sentinel = base_id.wrapping_add(987_654_321); // must match idor::SENTINEL_OFFSET
    let soft_404 = |_req: &FixtureRequest| {
        (
            200u16,
            JSON.to_string(),
            "{\"error\":\"no such record\"}".to_string(),
        )
    };

    server.register(
        "/api/soft/9001",
        Arc::new(
            move |req: &FixtureRequest| match bearer_of(req).as_deref() {
                Some("A") => (200, JSON.to_string(), private_body(9001, "A")),
                Some(_) => (
                    403,
                    JSON.to_string(),
                    "{\"error\":\"forbidden\"}".to_string(),
                ),
                None => (
                    401,
                    JSON.to_string(),
                    "{\"error\":\"unauthorized\"}".to_string(),
                ),
            },
        ),
    );
    // The reader's not-found template probe (sentinel) AND the "leak-shaped" siblings all return the
    // soft-404 body → the reader read is ABSENT, not a private object → suppressed.
    server.register(&format!("/api/soft/{sentinel}"), Arc::new(soft_404));
    for id in [9000u64, 9002, 9003] {
        server.register(&format!("/api/soft/{id}"), Arc::new(soft_404));
    }
    let seed = Url::parse(&server.base_url()).unwrap();
    let owner = authed("A", "A", &seed);
    let other = authed("B", "B", &seed);
    let userc = authed("C", "C", &seed);
    let base = format!("{}/api/soft/9001", server.base_url());

    let findings = scan_bola(&server, owner, vec![other], Some(userc), &base, 5, 10, 0).await;
    assert!(
        findings.is_empty(),
        "soft-404 template must classify siblings ABSENT (guard b): {findings:?}"
    );
}

// ── Guard (c): generic-template (no object distinctness) suppressed ───────────────

#[tokio::test]
async fn bola_guard_generic_template_suppressed() {
    let server = FixtureServer::new().await;
    server.register(
        "/api/tmpl/6001",
        Arc::new(
            move |req: &FixtureRequest| match bearer_of(req).as_deref() {
                Some("A") => (200, JSON.to_string(), private_body(6001, "A")),
                Some(_) => (
                    403,
                    JSON.to_string(),
                    "{\"error\":\"forbidden\"}".to_string(),
                ),
                None => (
                    401,
                    JSON.to_string(),
                    "{\"error\":\"unauthorized\"}".to_string(),
                ),
            },
        ),
    );
    // Every sibling returns the SAME body regardless of id → no object distinctness across window.
    let tmpl = "{\"page\":\"generic template — same for every id\"}";
    for id in [6000u64, 6002, 6003, 6004] {
        server.register(
            &format!("/api/tmpl/{id}"),
            Arc::new(move |req: &FixtureRequest| {
                if bearer_of(req).is_some() {
                    (200, JSON.to_string(), tmpl.to_string())
                } else {
                    (
                        401,
                        JSON.to_string(),
                        "{\"error\":\"unauthorized\"}".to_string(),
                    )
                }
            }),
        );
    }
    let seed = Url::parse(&server.base_url()).unwrap();
    let owner = authed("A", "A", &seed);
    let other = authed("B", "B", &seed);
    let userc = authed("C", "C", &seed);
    let base = format!("{}/api/tmpl/6001", server.base_url());

    let findings = scan_bola(&server, owner, vec![other], Some(userc), &base, 5, 10, 0).await;
    assert!(
        findings.is_empty(),
        "generic template (no distinctness) must be suppressed (guard c): {findings:?}"
    );
}

// ── Guard (d): no enforcement witness ⇒ never High (capped) ───────────────────────

#[tokio::test]
async fn bola_no_enforcement_witness_not_high() {
    let server = FixtureServer::new().await;
    // No endpoint ever returns 401/403 or a denied keyword: per-object authz is never witnessed.
    // Base differs per identity so the same-object pass does not fire.
    server.register(
        "/api/noenf/4001",
        Arc::new(
            move |req: &FixtureRequest| match bearer_of(req).as_deref() {
                Some("A") => (200, JSON.to_string(), private_body(4001, "A")),
                _ => (200, JSON.to_string(), personalized_body(4001, "other")),
            },
        ),
    );
    for id in [4000u64, 4002, 4003] {
        server.register(
            &format!("/api/noenf/{id}"),
            Arc::new(
                move |req: &FixtureRequest| match bearer_of(req).as_deref() {
                    // A (reader) and B (owner) see the same shared object → naive match.
                    Some("A") | Some("B") => (200, JSON.to_string(), private_body(id, "shared")),
                    // userC sees a DIFFERENT 2xx view (triad-confirmed) but this is NOT a denial.
                    Some(_) => (200, JSON.to_string(), personalized_body(id, "cview")),
                    // anon sees a different 2xx view (not public, but also not a denial).
                    None => (200, JSON.to_string(), personalized_body(id, "anonview")),
                },
            ),
        );
    }
    let seed = Url::parse(&server.base_url()).unwrap();
    let owner = authed("A", "A", &seed);
    let other = authed("B", "B", &seed);
    let userc = authed("C", "C", &seed);
    let base = format!("{}/api/noenf/4001", server.base_url());

    let findings = scan_bola(&server, owner, vec![other], Some(userc), &base, 5, 10, 0).await;
    assert!(
        findings.iter().all(|f| f.severity != Severity::High),
        "without an enforcement witness a finding must never be High (guard d): {findings:?}"
    );
}

// ── Send-monopoly: idor.rs adds no reqwest / .send() token ─────────────────────────

#[test]
fn bola_pass_holds_send_monopoly() {
    let idor = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/detect/idor.rs");
    let source = std::fs::read_to_string(&idor).expect("read src/detect/idor.rs");
    for (n, line) in source.lines().enumerate() {
        let s = line.trim();
        if s.starts_with("//") || s.starts_with('*') {
            continue;
        }
        assert!(
            !(s.contains("reqwest")
                || s.contains(".send().await")
                || s.contains(".execute().await")),
            "send-monopoly violated in idor.rs:{}: {s}",
            n + 1
        );
    }
}
