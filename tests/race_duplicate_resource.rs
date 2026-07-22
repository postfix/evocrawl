//! v14.0 RACE-04 — the `race-duplicate-resource` firing oracle (CWE-362) + the Declared-only
//! balance-TOCTOU leg (net-free).
//!
//! The discriminating fixture is a **deterministic two-phase logical rendezvous** create endpoint
//! (constraint 6 — no wall-clock). Each create request, keyed on its `resource` token: (1) ARRIVES
//! and parks until `w` peers (the `_evo_rv` cohort-width hint the burst carries) have arrived; (2)
//! CHECKs the id counter (time-of-check), then parks until all `w` have checked; (3) USEs. In the
//! VULNERABLE fixture the USE is a non-atomic check-then-use, so all `w` (each having read the SAME
//! stale counter) return the SAME id ⇒ DUPLICATE resource ids (CWE-362). In the UNIQUE fixture the
//! USE is an atomic `fetch_add` ⇒ every request gets a distinct id (the firing negative control).
//! The spaced baseline issues width-1 sends (a cohort of 1 releases immediately) ⇒ distinct ids.
//! Release conditions are LOGICAL arrival/check counts (`AtomicUsize` + `watch`), never `Instant`.
#![cfg(feature = "race")]

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use parking_lot::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;
use url::Url;

use evocrawl::capability::CapabilityStatus;
use evocrawl::detect::candidate::{Candidate, Locus};
use evocrawl::detect::findings::Confidence;
use evocrawl::detect::harness::{Harness, Identity, ScanConfig};
use evocrawl::detect::race::{RaceDuplicateResourceDetector, RaceKnobs};
use evocrawl::detect::Detector;
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::scope::Scope;

// ── The deterministic two-phase rendezvous create fixture ───────────────────────

/// Per-cohort (per resource token) rendezvous state.
struct CohortState {
    arrived: AtomicUsize,
    checked: AtomicUsize,
    arrive_tx: watch::Sender<bool>,
    check_tx: watch::Sender<bool>,
}

impl CohortState {
    fn new() -> Self {
        Self {
            arrived: AtomicUsize::new(0),
            checked: AtomicUsize::new(0),
            arrive_tx: watch::channel(false).0,
            check_tx: watch::channel(false).0,
        }
    }
}

/// Spawn the create fixture. `unique` ⇒ atomic id assignment (the firing negative control — every
/// request gets a distinct id); otherwise a non-atomic check-then-use ⇒ duplicate ids under a burst.
async fn spawn_create(unique: bool) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let cohorts: Arc<Mutex<HashMap<String, Arc<CohortState>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    // Global resource-id counter (starts at a multi-digit base for readable ids).
    let next_id = Arc::new(AtomicUsize::new(1000));

    tokio::spawn(async move {
        loop {
            let (mut sock, _) = match listener.accept().await {
                Ok(v) => v,
                Err(_) => break,
            };
            let cohorts = cohorts.clone();
            let next_id = next_id.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]);
                let reqline = head.lines().next().unwrap_or("").to_string();
                let method = reqline.split_whitespace().next().unwrap_or("");

                // Connection warming is a non-destructive GET (FP-mode c).
                if method == "GET" {
                    write_resp(&mut sock, 200, "{\"warm\":true}").await;
                    return;
                }

                // The create token rides the POST form body (`resource=<value>`); the rendezvous
                // cohort width rides the URL query (`_evo_rv=<w>`).
                let body = head.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
                let token = form_field(body, "resource")
                    .or_else(|| query_param(&reqline, "resource"))
                    .unwrap_or_else(|| "?".to_string());
                let w = query_param(&reqline, "_evo_rv")
                    .and_then(|s| s.parse::<usize>().ok())
                    .unwrap_or(1)
                    .max(1);

                let state = {
                    let mut m = cohorts.lock();
                    m.entry(token)
                        .or_insert_with(|| Arc::new(CohortState::new()))
                        .clone()
                };

                // Phase 1 — ARRIVE: park until `w` peers have arrived (logical count).
                let mut arrive_rx = state.arrive_tx.subscribe();
                if state.arrived.fetch_add(1, Ordering::SeqCst) + 1 >= w {
                    let _ = state.arrive_tx.send(true);
                }
                wait_release(&mut arrive_rx).await;

                // CHECK — read the id counter (time-of-check).
                let seen = next_id.load(Ordering::SeqCst);

                // Phase 2 — CHECKED: park until all `w` have read (opens the check-then-use window).
                let mut check_rx = state.check_tx.subscribe();
                if state.checked.fetch_add(1, Ordering::SeqCst) + 1 >= w {
                    let _ = state.check_tx.send(true);
                }
                wait_release(&mut check_rx).await;

                // USE (time-of-use) — assign the resource id.
                let id = if unique {
                    // Atomic: every request gets a distinct id (uniqueness preserved).
                    next_id.fetch_add(1, Ordering::SeqCst)
                } else {
                    // Non-atomic check-then-use: all `w` return the STALE `seen` ⇒ duplicate ids.
                    next_id.store(seen + 1, Ordering::SeqCst);
                    seen
                };
                write_resp(&mut sock, 200, &format!("{{\"id\":\"{id}\"}}")).await;
            });
        }
    });
    port
}

async fn wait_release(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow_and_update() {
            break;
        }
        if rx.changed().await.is_err() {
            break;
        }
    }
}

async fn write_resp(sock: &mut tokio::net::TcpStream, status: u16, body: &str) {
    let head = format!(
        "HTTP/1.1 {status} OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = sock.write_all(head.as_bytes()).await;
    let _ = sock.write_all(body.as_bytes()).await;
    let _ = sock.flush().await;
}

/// Extract a query param value from an HTTP request line ("POST /p?a=1&b=2 HTTP/1.1").
fn query_param(reqline: &str, key: &str) -> Option<String> {
    let target = reqline.split_whitespace().nth(1)?;
    let query = target.split_once('?')?.1;
    for pair in query.split('&') {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if k == key {
            return Some(v.to_string());
        }
    }
    None
}

/// Extract a form field value from a urlencoded POST body ("resource=abc&x=1").
fn form_field(body: &str, key: &str) -> Option<String> {
    for pair in body.trim().split('&') {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if k == key {
            return Some(v.to_string());
        }
    }
    None
}

// ── Harness / detector helpers ──────────────────────────────────────────────────

fn harness_for(base: &str, allow_destructive: bool) -> Harness {
    let seed = Url::parse(base).unwrap();
    let scope = Scope::new(&seed, &[], &[], &[]);
    let config = Arc::new(ScanConfig {
        scope,
        allow_destructive,
        destructive_blocklist: vec![],
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(1000)),
        budget_max: 1000,
    });
    Harness {
        config,
        identity: Arc::new(Identity::anonymous().unwrap()),
    }
}

fn identities(n: usize) -> Vec<Arc<Identity>> {
    (0..n)
        .map(|i| {
            let mut id = Identity::anonymous().unwrap();
            id.label = format!("id{i}");
            Arc::new(id)
        })
        .collect()
}

fn create_candidate(port: u16, path: &str) -> Candidate {
    let url = format!("http://127.0.0.1:{port}{path}");
    Candidate {
        method: "POST".to_string(),
        url: url.clone(),
        locus: Locus::QueryParam("resource".to_string()),
        endpoint_template: url,
    }
}

// ── SC1: duplicate-resource Firm + unique-per-request negative control ───────────

#[tokio::test]
async fn firm_on_duplicate_ids_rendezvous() {
    // A create-unique endpoint whose id assignment races ⇒ a concurrent burst yields DUPLICATE ids.
    let port = spawn_create(false).await;
    let k = 3;
    let det = RaceDuplicateResourceDetector::new(RaceKnobs::clamped(k, 2, 1), identities(k));
    let harness = harness_for(&format!("http://127.0.0.1:{port}/"), true);
    let findings = det.run(&create_candidate(port, "/create"), &harness).await.unwrap();
    assert_eq!(findings.len(), 1, "expected exactly one duplicate-resource finding: {findings:?}");
    let f = &findings[0];
    assert_eq!(f.kind, "race-duplicate-resource");
    assert_eq!(f.confidence, Confidence::Firm);
    assert_eq!(f.cwe, Some(362));
    assert!(f.evidence.contains("DUPLICATE"), "evidence must cite the uniqueness violation: {}", f.evidence);
    let cov = det.family_coverage();
    assert_eq!(cov[0].status, CapabilityStatus::Supported);
}

#[tokio::test]
async fn unique_per_request_does_not_fire() {
    // FIRING NEGATIVE CONTROL: an atomic (unique-per-request) create never collides ⇒ NO finding.
    let port = spawn_create(true).await;
    let k = 3;
    let det = RaceDuplicateResourceDetector::new(RaceKnobs::clamped(k, 2, 1), identities(k));
    let harness = harness_for(&format!("http://127.0.0.1:{port}/"), true);
    let findings = det.run(&create_candidate(port, "/create"), &harness).await.unwrap();
    assert!(findings.is_empty(), "unique-per-request must NOT fire: {findings:?}");
    let cov = det.family_coverage();
    assert_eq!(
        cov[0].status,
        CapabilityStatus::NotObserved,
        "unique endpoint: burst sent, no duplicate ⇒ NotObserved (≠ clean)"
    );
}

#[tokio::test]
async fn destructive_blocked_without_allow_destructive() {
    let port = spawn_create(false).await;
    let k = 3;
    let det = RaceDuplicateResourceDetector::new(RaceKnobs::clamped(k, 2, 1), identities(k));
    // allow_destructive = false ⇒ the create burst is method-gated (PolicyBlocked), NO finding.
    let harness = harness_for(&format!("http://127.0.0.1:{port}/"), false);
    let findings = det.run(&create_candidate(port, "/create"), &harness).await.unwrap();
    assert!(findings.is_empty(), "no burst without --allow-destructive");
    let cov = det.family_coverage();
    assert_eq!(cov[0].status, CapabilityStatus::PolicyBlocked);
}

// ── SC2: Declared-only balance-TOCTOU leg + anti-inference guards ────────────────

/// ANTI-INFERENCE (race-level): a burst that over-accepts (vulnerable fixture) produces the
/// directly-observable duplicate-id finding, but NEVER a balance finding — because no Declared
/// balance source was supplied (`candidates` was never fed a `--invariants` carrier ⇒ `balance_decls`
/// stays empty). Over-draw alone is never inferred into a balance-TOCTOU claim.
#[tokio::test]
async fn over_draw_without_declared_invariant_emits_no_balance_finding() {
    let port = spawn_create(false).await;
    let k = 3;
    let det = RaceDuplicateResourceDetector::new(RaceKnobs::clamped(k, 2, 1), identities(k));
    let harness = harness_for(&format!("http://127.0.0.1:{port}/"), true);
    // No candidates(surface) call ⇒ no Declared balance decl captured.
    let findings = det.run(&create_candidate(port, "/spend"), &harness).await.unwrap();
    assert!(
        findings.iter().all(|f| !f.evidence.contains("declared-balance")),
        "balance finding emitted with NO Declared source (anti-inference violated): {findings:?}"
    );
    // The directly-observable uniqueness violation still fires (proves the burst DID over-run).
    assert!(
        findings.iter().any(|f| f.confidence == Confidence::Firm),
        "the duplicate-id oracle should still fire on the vulnerable fixture: {findings:?}"
    );
}

/// The Declared balance-TOCTOU leg emits a Tentative finding — ONLY when the user supplies expected
/// balance semantics via the reused `--invariants` carrier. Gated on `proto` (the carrier field's
/// gate); the full `--invariants` CLI flag lives under `bizlogic` (⊇ proto).
#[cfg(feature = "proto")]
#[tokio::test]
async fn balance_toctou_tentative_with_declared_invariant() {
    use evocrawl::surface::{DeclaredInvariant, InvariantKind, InvariantSource};

    // A UNIQUE-id create endpoint (no duplicate-id fire) that has NO balance enforcement (accepts
    // every concurrent spend) — the balance over-draw is only knowable via the DECLARED ceiling.
    let port = spawn_create(true).await;
    let k = 3;
    let base = format!("http://127.0.0.1:{port}/");
    let action = format!("http://127.0.0.1:{port}/spend");

    // Reuse the v11 `--invariants` carrier: a Declared numeric-bounds invariant declaring the balance
    // ceiling `max=1` (start value 1, per-op delta default 1 ⇒ only 1 concurrent op allowed).
    let inv = DeclaredInvariant {
        method: "POST".into(),
        path: "/spend".into(),
        field: "resource".into(),
        kind: InvariantKind::NumericBounds,
        source: InvariantSource::Declared,
        constraint: serde_json::json!({"max": "1"}),
    };
    let surface = surface_with_form_and_invariants(&base, &action, vec![inv]);

    let det = RaceDuplicateResourceDetector::new(RaceKnobs::clamped(k, 2, 1), identities(k));
    let harness = harness_for(&base, true);
    let cands = det.candidates(&surface);
    assert_eq!(cands.len(), 1, "one create candidate from the form");
    let findings = det.run(&cands[0], &harness).await.unwrap();

    let balance: Vec<_> = findings
        .iter()
        .filter(|f| f.evidence.contains("declared-balance"))
        .collect();
    assert_eq!(balance.len(), 1, "one Declared balance-TOCTOU finding: {findings:?}");
    assert_eq!(balance[0].kind, "race-duplicate-resource");
    assert_eq!(balance[0].confidence, Confidence::Tentative, "the balance leg is Tentative (declared, not observed)");
    assert_eq!(balance[0].cwe, Some(362));
    // The unique-id fixture never collides ⇒ no Firm uniqueness finding accompanies it.
    assert!(
        findings.iter().all(|f| f.confidence != Confidence::Firm),
        "unique ids ⇒ no Firm uniqueness finding: {findings:?}"
    );
}

/// ANTI-INFERENCE GUARD (proto): with the balance leg COMPILED but an EMPTY `--invariants` carrier
/// (no Declared source), the leg is NOT emitted even though the burst over-draws. This is the strong
/// guard — the code path exists yet stays silent absent a Declared invariant.
#[cfg(feature = "proto")]
#[tokio::test]
async fn balance_leg_not_emitted_without_declared_invariant() {
    let port = spawn_create(true).await;
    let k = 3;
    let base = format!("http://127.0.0.1:{port}/");
    let action = format!("http://127.0.0.1:{port}/spend");
    // Same surface + form, but NO declared invariants (empty carrier).
    let surface = surface_with_form_and_invariants(&base, &action, Vec::new());

    let det = RaceDuplicateResourceDetector::new(RaceKnobs::clamped(k, 2, 1), identities(k));
    let harness = harness_for(&base, true);
    let cands = det.candidates(&surface);
    let findings = det.run(&cands[0], &harness).await.unwrap();
    assert!(
        findings.iter().all(|f| !f.evidence.contains("declared-balance")),
        "balance leg emitted with an EMPTY Declared carrier (anti-inference violated): {findings:?}"
    );
    // Unique ids + no Declared balance ⇒ NO finding at all.
    assert!(findings.is_empty(), "no finding without a Declared balance source: {findings:?}");
}

/// Build a surface carrying one POST form (→ a create candidate) and the given Declared invariants
/// (→ the balance-leg carrier, reused from `--invariants`).
#[cfg(feature = "proto")]
fn surface_with_form_and_invariants(
    base: &str,
    action: &str,
    invs: Vec<evocrawl::surface::DeclaredInvariant>,
) -> evocrawl::report::AttackSurface {
    use evocrawl::crawl::StopReason;
    use evocrawl::surface::{Form, PageForm};
    evocrawl::report::AttackSurface {
        seed: base.to_string(),
        stopped_reason: StopReason::Completed,
        pages: vec![],
        forms: vec![PageForm {
            url: base.to_string(),
            form: Form {
                method: "POST".to_string(),
                action: action.to_string(),
                inputs: vec![],
                enctype: None,
            },
        }],
        endpoints: vec![],
        discovered_endpoints: vec![],
        evo: Default::default(),
        evo_fidelity: None,
        target_revision: Default::default(),
        rest_operations: vec![],
        graphql_operations: vec![],
        ws_endpoints: vec![],
        soap_operations: vec![],
        grpcweb_endpoints: vec![],
        asyncapi_channels: vec![],
        declared_invariants: invs,
        #[cfg(feature = "multistep")]
        declared_flows: Vec::new(),
    }
}
