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

#[path = "cut_server/mod.rs"]
mod cut_server;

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
    spawn_create_named(unique, false).await
}

/// `spawn_create`; with `unique_names` the target also rejects (409) a name that an earlier create
/// already used, as a unique-name rule does (it keeps its data between two scans).
async fn spawn_create_named(unique: bool, unique_names: bool) -> u16 {
    spawn_create_inner(unique, unique_names, None).await
}

/// `spawn_create_named`; with `max_len` the target rejects (400) a name longer than that, as a column
/// with a length limit does.
async fn spawn_create_inner(unique: bool, unique_names: bool, max_len: Option<usize>) -> u16 {
    let taken: Arc<Mutex<std::collections::HashSet<String>>> = Arc::default();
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
            let taken = taken.clone();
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

                if max_len.is_some_and(|m| token.len() > m) {
                    write_resp(&mut sock, 400, "{\"error\":\"too long\"}").await;
                    return;
                }
                if unique_names && taken.lock().contains(&token) {
                    write_resp(&mut sock, 409, "{\"error\":\"name taken\"}").await;
                    return;
                }
                let state = {
                    let mut m = cohorts.lock();
                    m.entry(token.clone())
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
                // the name is used once its whole cohort has been served
                if state.arrived.load(Ordering::SeqCst) >= w {
                    taken.lock().insert(token);
                }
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
        server: String::new(),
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
            url: base.into(),
            form: Form {
                method: "POST".to_string(),
                action: action.into(),
                inputs: vec![],
                enctype: None,
            },
        }],
        endpoints: vec![],
        discovered_endpoints: vec![],
        evo: Default::default(),
        evo_fidelity: None,
        target_revision: Default::default(),
        #[cfg(feature = "proto")]
        rest_operations: vec![],
        #[cfg(feature = "proto")]
        graphql_operations: vec![],
        #[cfg(feature = "proto")]
        ws_endpoints: vec![],
        #[cfg(feature = "proto")]
        soap_operations: vec![],
        #[cfg(feature = "proto")]
        grpcweb_endpoints: vec![],
        #[cfg(feature = "proto")]
        asyncapi_channels: vec![],
        declared_invariants: invs,
        #[cfg(feature = "multistep")]
        declared_flows: Vec::new(),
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
    }
}

// ── detector-v1-1: a POST form and a PUT form with one action are both raced ──

/// A server that answers every request with 200 and counts the methods it saw.
async fn spawn_method_counter() -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let log: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let l = log.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else { break };
            let l = l.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let Ok(n) = s.read(&mut buf).await else { return };
                let text = String::from_utf8_lossy(&buf[..n]).to_string();
                if let Some(m) = text.split_whitespace().next() {
                    l.lock().push(m.to_string());
                }
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                    .await;
            });
        }
    });
    (port, log)
}

#[tokio::test]
async fn a_post_form_and_a_put_form_with_one_action_are_both_raced() {
    use evocrawl::crawl::StopReason;
    use evocrawl::surface::{Form, PageForm};
    let (port, log) = spawn_method_counter().await;
    let base = format!("http://127.0.0.1:{port}/");
    let form = |method: &str| PageForm {
        url: base.as_str().into(),
        form: Form { method: method.to_string(), action: "/act".into(), inputs: vec![], enctype: None },
    };
    let surface = evocrawl::report::AttackSurface {
        seed: base.clone(),
        stopped_reason: StopReason::Completed,
        pages: vec![],
        forms: vec![form("POST"), form("PUT")],
        endpoints: vec![],
        discovered_endpoints: vec![],
        evo: Default::default(),
        evo_fidelity: None,
        target_revision: Default::default(),
        #[cfg(feature = "proto")]
        rest_operations: vec![],
        #[cfg(feature = "proto")]
        graphql_operations: vec![],
        #[cfg(feature = "proto")]
        ws_endpoints: vec![],
        #[cfg(feature = "proto")]
        soap_operations: vec![],
        #[cfg(feature = "proto")]
        grpcweb_endpoints: vec![],
        #[cfg(feature = "proto")]
        asyncapi_channels: vec![],
        #[cfg(feature = "proto")]
        declared_invariants: vec![],
        #[cfg(feature = "multistep")]
        declared_flows: Vec::new(),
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
    };
    let det = RaceDuplicateResourceDetector::new(RaceKnobs::default(), identities(8));
    let harness = harness_for(&base, true);
    let cands = det.candidates(&surface);
    assert_eq!(cands.len(), 2, "{cands:?}");
    for c in &cands {
        let _ = det.run(c, &harness).await;
    }
    let sent = log.lock().clone();
    let count = |m: &str| sent.iter().filter(|x| x.as_str() == m).count();
    assert_eq!((count("POST"), count("PUT")), (32, 32), "{sent:?}");
}

// ── siblings-3: a branch that failed after it was sent may have been committed ──

/// A server that decides per request: `script(method, rv, post_index, burst_index)` gives the answer,
/// or `None` to close the connection without one (the write is then committed or not, unseen).
async fn spawn_scripted(script: impl Fn(&str, &str, usize, usize) -> Option<(u16, String)> + Send + Sync + 'static) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let script = Arc::new(script);
    let posts = Arc::new(AtomicUsize::new(0));
    let bursts = Arc::new(AtomicUsize::new(0));
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else { break };
            let (script, posts, bursts) = (script.clone(), posts.clone(), bursts.clone());
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let Ok(n) = s.read(&mut buf).await else { return };
                let text = String::from_utf8_lossy(&buf[..n]).to_string();
                let line = text.lines().next().unwrap_or("").to_string();
                let method = line.split_whitespace().next().unwrap_or("").to_string();
                let rv = query_param(&line, "_evo_rv").unwrap_or_default();
                let (post_idx, burst_idx) = if method == "GET" {
                    (0, 0)
                } else {
                    let p = posts.fetch_add(1, Ordering::SeqCst);
                    let b = if rv != "1" { bursts.fetch_add(1, Ordering::SeqCst) } else { 0 };
                    (p, b)
                };
                let answer = if method == "GET" { Some((200, "{}".to_string())) } else { script(&method, &rv, post_idx, burst_idx) };
                if let Some((status, body)) = answer {
                    write_resp(&mut s, status, &body).await;
                }
            });
        }
    });
    port
}

/// Every write is committed, one answer in three comes back: the answered view looks like the
/// limit/uniqueness holds, but the lost answers could change the verdict. Not "not observed".
#[tokio::test]
async fn committed_writes_without_an_answer_are_not_reported_as_not_observed() {
    let port = spawn_scripted(|_m, rv, post_idx, burst_idx| Some(if rv == "1" { (200, format!(r#"{{"id":"b{post_idx}"}}"#)) } else if burst_idx % 3 == 0 { (200, r#"{"id":"same"}"#.to_string()) } else { return None })).await;
    let base = format!("http://127.0.0.1:{port}/");
    let det = RaceDuplicateResourceDetector::new(RaceKnobs::clamped(3, 2, 1), identities(3));
    let findings = det.run(&create_candidate(port, "/create"), &harness_for(&base, true)).await.unwrap();
    assert!(findings.is_empty(), "{findings:?}");
    let c = det.family_coverage().remove(0);
    assert_eq!(c.status, CapabilityStatus::Unassessed, "{c:?}");
    assert!(c.note.contains("got no answer"), "{c:?}");
}

/// Only one write is committed and the rest get no answer: no finding, and not "not observed".
#[tokio::test]
async fn one_committed_write_and_no_answers_gives_no_finding() {
    let port = spawn_scripted(|_m, _rv, post_idx, _b| if post_idx == 0 { Some((200, r#"{"id":"x"}"#.to_string())) } else { None }).await;
    let base = format!("http://127.0.0.1:{port}/");
    let det = RaceDuplicateResourceDetector::new(RaceKnobs::clamped(3, 2, 1), identities(3));
    let findings = det.run(&create_candidate(port, "/create"), &harness_for(&base, true)).await.unwrap();
    assert!(findings.is_empty(), "{findings:?}");
    let c = det.family_coverage().remove(0);
    assert_eq!(c.status, CapabilityStatus::Unassessed, "{c:?}");
    assert!(c.note.contains("got no answer"), "{c:?}");
}

// ── unique-scan-values: a second scan never meets the names of the first ───────────────────────────
//
// A scan is one process. The test binary runs the scan as a CHILD process (`child_scan`, selected by
// the env var `EVO_CHILD_PORT`), so each scan has its own random value, as two real scans have. The
// parent keeps the target, with the names the first scan created, between the two scans.

/// Child side: one scan against the fixture on `EVO_CHILD_PORT`; prints one `RESULT:` line per finding.
#[tokio::test]
async fn child_scan() {
    let Ok(port) = std::env::var("EVO_CHILD_PORT") else { return };
    let port: u16 = port.parse().unwrap();
    let k = 3;
    let det = RaceDuplicateResourceDetector::new(RaceKnobs::clamped(k, 2, 1), identities(k));
    let harness = harness_for(&format!("http://127.0.0.1:{port}/"), true);
    for f in det.run(&create_candidate(port, "/create"), &harness).await.unwrap() {
        println!(
            "RESULT:{:?}|{}|{}|{}",
            f.confidence,
            f.payload,
            f.request.body.clone().unwrap_or_default(),
            f.evidence.contains(&f.payload)
        );
    }
}

fn scan_in_new_process(port: u16) -> Vec<String> {
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["child_scan", "--exact", "--nocapture", "--test-threads=1"])
        .env("EVO_CHILD_PORT", port.to_string())
        .output()
        .unwrap();
    assert!(out.status.success(), "child scan failed: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).lines().filter_map(|l| l.split_once("RESULT:").map(|(_, r)| r.to_string())).collect()
}

/// The target races its id assignment in both scans and rejects a name that was used before. Both
/// scans find it (before, the second scan met used names and found nothing). The reported payload is
/// the name that was sent, it is in the reported request, and it differs per scan.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_scan_finds_the_same_target_again_with_its_own_names() {
    let port = spawn_create_named(false, true).await;
    let first = scan_in_new_process(port);
    let second = scan_in_new_process(port);
    for scan in [&first, &second] {
        assert_eq!(scan.len(), 1, "one Firm finding per scan: {first:?} / {second:?}");
        let parts: Vec<&str> = scan[0].split('|').collect();
        assert_eq!(parts[0], "Firm", "{scan:?}");
        assert!(parts[1].starts_with("evo"), "known prefix kept: {}", parts[1]);
        assert!(parts[1].chars().all(|c| c.is_ascii_alphanumeric() || c == '-'), "short and plain: {}", parts[1]);
        assert_eq!(parts[2], format!("resource={}", parts[1]), "the request shows what was sent");
    }
    let name = |v: &Vec<String>| v[0].split('|').nth(1).unwrap().to_string();
    assert_ne!(name(&first), name(&second), "each scan has its own names");
}

// ── detector-truth-4: an answer that says nothing, and a branch that was never sent ──────────────────

fn harness_blocking(base: &str, words: &[&str]) -> Harness {
    let mut h = harness_for(base, true);
    Arc::get_mut(&mut h.config).unwrap().destructive_blocklist = words.iter().map(|w| w.to_string()).collect();
    h
}

fn dup_det(k: usize) -> RaceDuplicateResourceDetector {
    RaceDuplicateResourceDetector::new(RaceKnobs::clamped(k, 3, 1), identities(k))
}

/// 7 different baseline ids and one baseline create without an answer; every burst returns one id 8
/// times. The collision is in the bursts themselves, so it is real, but the baseline cannot show that
/// ids are unique: Tentative (before: no finding), and the evidence names the missing answer.
#[tokio::test]
async fn a_missing_baseline_answer_gives_a_tentative_duplicate_not_nothing() {
    let port = spawn_scripted(|_m, rv, post_idx, _b| if rv != "1" { Some((200, r#"{"id":"same"}"#.to_string())) } else if post_idx == 3 { None } else { Some((200, format!(r#"{{"id":"b{post_idx}"}}"#))) }).await;
    let det = dup_det(8);
    let findings = det.run(&create_candidate(port, "/create"), &harness_for(&format!("http://127.0.0.1:{port}/"), true)).await.unwrap();
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0].confidence, Confidence::Tentative);
    assert!(findings[0].evidence.contains("no answer"), "{}", findings[0].evidence);
}

/// One baseline create without an answer and nothing else odd: no finding, and `unassessed`, not
/// "not observed" (the baseline cannot show that ids are unique).
#[tokio::test]
async fn an_unanswered_baseline_create_makes_the_family_unassessed() {
    let port = spawn_scripted(|_m, rv, post_idx, burst_idx| if rv == "1" && post_idx == 3 { None } else { Some((200, format!(r#"{{"id":"x{post_idx}-{burst_idx}"}}"#))) }).await;
    let det = dup_det(8);
    let findings = det.run(&create_candidate(port, "/create"), &harness_for(&format!("http://127.0.0.1:{port}/"), true)).await.unwrap();
    assert!(findings.is_empty(), "{findings:?}");
    let c = det.family_coverage().remove(0);
    assert_eq!(c.status, CapabilityStatus::Unassessed, "{c:?}");
    assert!(c.note.contains("request(s) got no answer"), "{c:?}");
}

/// Every burst branch is answered 429: all sent, nothing judged.
#[tokio::test]
async fn every_burst_answered_429_is_unassessed_not_burst_sent() {
    let port = spawn_scripted(|_m, rv, post_idx, _b| Some(if rv == "1" { (200, format!(r#"{{"id":"b{post_idx}"}}"#)) } else { (429, "{}".to_string()) })).await;
    let det = dup_det(8);
    let findings = det.run(&create_candidate(port, "/create"), &harness_for(&format!("http://127.0.0.1:{port}/"), true)).await.unwrap();
    assert!(findings.is_empty(), "{findings:?}");
    let c = det.family_coverage().remove(0);
    assert_eq!(c.status, CapabilityStatus::Unassessed, "{c:?}");
    assert!(c.note.contains("got no answer") && !c.note.contains("burst sent"), "{c:?}");
}

/// A closed port: nothing is answered; the note counts requests, not "burst branches".
#[tokio::test]
async fn a_closed_port_counts_requests_without_answer() {
    let port = { let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap(); l.local_addr().unwrap().port() };
    let det = dup_det(2);
    det.run(&create_candidate(port, "/create"), &harness_for(&format!("http://127.0.0.1:{port}/"), true)).await.unwrap();
    let c = det.family_coverage().remove(0);
    assert_eq!(c.status, CapabilityStatus::Unassessed, "{c:?}");
    assert!(c.note.contains("request(s) got no answer"), "{c:?}");
}

/// Refused before sending: another host, a blocked word, and nine forms with the default width and the
/// default reserved budget. Each has its own reason; none says "burst sent".
#[tokio::test]
async fn forms_that_were_not_sent_are_unassessed_with_their_own_reason() {
    let port = spawn_scripted(|_m, rv, post_idx, burst_idx| Some(if rv == "1" { (200, format!(r#"{{"id":"b{post_idx}"}}"#)) } else { (200, format!(r#"{{"id":"u{burst_idx}"}}"#)) })).await;
    let base = format!("http://127.0.0.1:{port}/");
    let det = dup_det(2);
    let mut other = create_candidate(port, "/create");
    other.url = "http://other.invalid:1/create".to_string();
    other.endpoint_template = other.url.clone();
    det.run(&other, &harness_for(&base, true)).await.unwrap();
    let c = det.family_coverage().remove(0);
    assert_eq!(c.status, CapabilityStatus::Unassessed, "{c:?}");
    assert!(c.note.contains("not tested") && c.note.contains("outside the scan scope") && !c.note.contains("budget"), "{c:?}");

    let det = dup_det(2);
    det.run(&create_candidate(port, "/logout"), &harness_blocking(&base, &["logout"])).await.unwrap();
    let c = det.family_coverage().remove(0);
    assert_eq!(c.status, CapabilityStatus::PolicyBlocked, "{c:?}");
    assert!(c.note.contains("not tested") && c.note.contains("blocked word") && !c.note.contains("budget"), "{c:?}");

    let det = RaceDuplicateResourceDetector::new(RaceKnobs::default(), identities(8));
    for i in 0..9 {
        det.run(&create_candidate(port, &format!("/create{i}")), &harness_for(&base, true)).await.unwrap();
    }
    let c = det.family_coverage().remove(0);
    assert_eq!(c.status, CapabilityStatus::Degraded, "{c:?}");
    assert!(c.note.contains("not tested") && c.note.contains("--injection-budget"), "{c:?}");
}

/// Beside a finding the note names what was not tested: one form fires, the other never answers.
#[tokio::test]
async fn beside_a_finding_the_note_names_the_requests_without_answer() {
    let port = create_dup_server().await;
    let dead = spawn_scripted(|_m, _rv, _p, _b| None).await;
    let det = dup_det(3);
    assert_eq!(det.run(&create_candidate(port, "/create"), &harness_for(&format!("http://127.0.0.1:{port}/"), true)).await.unwrap().len(), 1);
    det.run(&create_candidate(dead, "/create"), &harness_for(&format!("http://127.0.0.1:{dead}/"), true)).await.unwrap();
    let c = det.family_coverage().remove(0);
    assert_eq!(c.status, CapabilityStatus::Supported, "{c:?}");
    assert!(c.note.contains("request(s) got no answer"), "{c:?}");
}

async fn create_dup_server() -> u16 {
    spawn_scripted(|_m, rv, post_idx, _b| Some(if rv == "1" { (200, format!(r#"{{"id":"b{post_idx}"}}"#)) } else { (200, r#"{"id":"same"}"#.to_string()) })).await
}

/// detector-v2-6: the default reserved budget grows with the number of operations. Nine forms with the
/// default width all get their requests (before: the ninth got none and the note said so).
#[tokio::test]
async fn the_default_budget_grows_with_the_number_of_forms() {
    use evocrawl::crawl::StopReason;
    use evocrawl::surface::{Form, PageForm};
    let posts = Arc::new(AtomicUsize::new(0));
    let counted = posts.clone();
    let port = spawn_scripted(move |_m, rv, post_idx, burst_idx| { counted.fetch_add(1, Ordering::SeqCst); Some(if rv == "1" { (409, format!(r#"{{"id":"b{post_idx}"}}"#)) } else { (409, format!(r#"{{"id":"u{burst_idx}"}}"#)) }) }).await;
    let base = format!("http://127.0.0.1:{port}/");
    let forms: Vec<PageForm> = (0..9).map(|i| PageForm { url: base.as_str().into(), form: Form { method: "POST".to_string(), action: format!("/act{i}").into(), inputs: vec![], enctype: None } }).collect();
    let surface = evocrawl::report::AttackSurface {
        seed: base.clone(),
        stopped_reason: StopReason::Completed,
        pages: vec![],
        forms,
        endpoints: vec![],
        discovered_endpoints: vec![],
        evo: Default::default(),
        evo_fidelity: None,
        target_revision: Default::default(),
        #[cfg(feature = "proto")]
        rest_operations: vec![],
        #[cfg(feature = "proto")]
        graphql_operations: vec![],
        #[cfg(feature = "proto")]
        ws_endpoints: vec![],
        #[cfg(feature = "proto")]
        soap_operations: vec![],
        #[cfg(feature = "proto")]
        grpcweb_endpoints: vec![],
        #[cfg(feature = "proto")]
        asyncapi_channels: vec![],
        #[cfg(feature = "proto")]
        declared_invariants: vec![],
        #[cfg(feature = "multistep")]
        declared_flows: Vec::new(),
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
    };
    let det = RaceDuplicateResourceDetector::new(RaceKnobs::default(), identities(8));
    let cands = det.candidates(&surface);
    assert_eq!(cands.len(), 9);
    for c in &cands {
        det.run(c, &harness_for(&base, true)).await.unwrap();
    }
    let c = det.family_coverage().remove(0);
    assert!(!c.note.contains("not tested"), "{c:?}");
    // 8 baseline + 3 x 8 burst writes for each of the 9 forms: none was cut by the budget.
    assert_eq!(posts.load(Ordering::SeqCst), 9 * 32);
}

/// own-3: `--injection-budget` also limits the race burst. 200 forms, default width (34 requests each,
/// 32 of them writes): a limit of 100 tests two addresses whole and starts no third; the default of
/// 500 tests 14; 0 (unlimited) tests all 200. The note names the number left out and the option.
#[tokio::test]
async fn the_injection_budget_limits_the_race_burst() {
    use evocrawl::crawl::StopReason;
    use evocrawl::surface::{Form, PageForm};
    for (limit, tested) in [(100usize, 2usize), (500, 14), (0, 200)] {
        let posts = Arc::new(AtomicUsize::new(0));
        let counted = posts.clone();
        let port = spawn_scripted(move |_m, rv, post_idx, burst_idx| { counted.fetch_add(1, Ordering::SeqCst); Some(if rv == "1" { (409, format!(r#"{{"id":"b{post_idx}"}}"#)) } else { (409, format!(r#"{{"id":"u{burst_idx}"}}"#)) }) }).await;
        let base = format!("http://127.0.0.1:{port}/");
        let forms: Vec<PageForm> = (0..200).map(|i| PageForm { url: base.as_str().into(), form: Form { method: "POST".to_string(), action: format!("/act{i}").into(), inputs: vec![], enctype: None } }).collect();
        let surface = evocrawl::report::AttackSurface {
            seed: base.clone(),
            stopped_reason: StopReason::Completed,
            pages: vec![],
            forms,
            endpoints: vec![],
            discovered_endpoints: vec![],
            evo: Default::default(),
            evo_fidelity: None,
            target_revision: Default::default(),
            #[cfg(feature = "proto")]
            rest_operations: vec![],
            #[cfg(feature = "proto")]
            graphql_operations: vec![],
            #[cfg(feature = "proto")]
            ws_endpoints: vec![],
            #[cfg(feature = "proto")]
            soap_operations: vec![],
            #[cfg(feature = "proto")]
            grpcweb_endpoints: vec![],
            #[cfg(feature = "proto")]
            asyncapi_channels: vec![],
            #[cfg(feature = "proto")]
            declared_invariants: vec![],
            #[cfg(feature = "multistep")]
            declared_flows: Vec::new(),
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
        };
        let det = RaceDuplicateResourceDetector::new(RaceKnobs::default(), identities(8));
        let mut h = harness_for(&base, true);
        Arc::get_mut(&mut h.config).unwrap().budget_max = limit;
        for c in det.candidates(&surface) {
            det.run(&c, &h).await.unwrap();
        }
        assert_eq!(posts.load(Ordering::SeqCst), tested * 32, "limit {limit}");
        let c = det.family_coverage().remove(0);
        if tested < 200 {
            let want = if tested > 0 { CapabilityStatus::Degraded } else { CapabilityStatus::Unassessed };
            assert_eq!(c.status, want, "limit {limit}: {c:?}");
            assert!(c.note.contains(&format!("{} address(es) not tested", 200 - tested)) && c.note.contains("--injection-budget"), "limit {limit}: {c:?}");
        } else {
            assert!(!c.note.contains("not tested"), "{c:?}");
        }
    }
}

// ── unique-v1-1/-2/-4: one length for every token, short tokens, tokens that differ per operation ──

/// A racy endpoint whose name column has a length limit is still found: the names have at most 12
/// characters (before, 19 and 22).
#[tokio::test]
async fn a_racy_endpoint_with_a_length_limit_is_found() {
    for max in [12, 16, 18, 32] {
        let port = spawn_create_inner(false, false, Some(max)).await;
        let det = RaceDuplicateResourceDetector::new(RaceKnobs::clamped(3, 2, 1), identities(3));
        let findings = det.run(&create_candidate(port, "/create"), &harness_for(&format!("http://127.0.0.1:{port}/"), true)).await.unwrap();
        assert_eq!(findings.len(), 1, "limit {max}: {findings:?}");
        assert_eq!(findings[0].confidence, evocrawl::detect::findings::Confidence::Firm, "limit {max}");
    }
}

/// A correct endpoint with a length limit gives no finding, whatever the limit.
#[tokio::test]
async fn a_correct_endpoint_with_a_length_limit_gives_no_finding() {
    for max in 8..=32 {
        let port = spawn_create_inner(true, false, Some(max)).await;
        let det = RaceDuplicateResourceDetector::new(RaceKnobs::clamped(3, 2, 1), identities(3));
        let findings = det.run(&create_candidate(port, "/create"), &harness_for(&format!("http://127.0.0.1:{port}/"), true)).await.unwrap();
        assert!(findings.is_empty(), "limit {max}: {findings:?}");
    }
}

/// Two racy creates on a target with a unique-name rule (one scan): the second gets other names than
/// the first used up, and is found too.
#[tokio::test]
async fn two_racy_creates_with_unique_names_are_both_found() {
    let port = spawn_create_named(false, true).await;
    let det = RaceDuplicateResourceDetector::new(RaceKnobs::clamped(3, 2, 1), identities(3));
    let harness = harness_for(&format!("http://127.0.0.1:{port}/"), true);
    for path in ["/create", "/admin/create"] {
        let findings = det.run(&create_candidate(port, path), &harness).await.unwrap();
        assert_eq!(findings.len(), 1, "{path}: {findings:?}");
    }
}

// ── detector-truth-4, point 5: an accepted create whose body was cut off has no id to compare ────────

fn port_of(base: &str) -> u16 {
    base.rsplit(':').next().unwrap().parse().unwrap()
}

/// Every create is answered 2xx and cut off: no id is known, so "no duplicate" would be a guess. The
/// family is not judged and the note says that answers were cut off (before: "burst sent, none seen").
#[tokio::test]
async fn creates_whose_answers_were_cut_off_cannot_be_judged_unique() {
    use cut_server::{spawn, Resp};
    for cut_baseline in [true, false] {
        let base = spawn(move |r| {
            let baseline = r.query.contains("_evo_rv=1");
            if baseline && !cut_baseline { cut_server::whole(&format!(r#"{{"id":"b{}"}}"#, r.post_idx)) } else { Resp::Cut(200) }
        })
        .await;
        let det = RaceDuplicateResourceDetector::new(RaceKnobs::clamped(3, 2, 1), identities(3));
        let findings = det.run(&create_candidate(port_of(&base), "/create"), &harness_for(&format!("{base}/"), true)).await.unwrap();
        assert!(findings.is_empty(), "{findings:?}");
        let c = det.family_coverage().remove(0);
        assert_eq!(c.status, CapabilityStatus::Unassessed, "cut baseline {cut_baseline}: {c:?}");
        assert!(c.note.contains("cut off"), "cut baseline {cut_baseline}: {c:?}");
    }
}
