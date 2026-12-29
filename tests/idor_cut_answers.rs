//! IDOR / BOLA with answers that are cut off (too large, broken transfer, time limit).
//!
//! A cut answer has an empty body, and two empty bodies are "the same object" (`similarity("", "")`
//! is 1.0). A cut answer must therefore never be judged: not the same, not different, not absent and
//! not a proof of isolation. The coverage table says how many reads were not judged, by reason.
//!
//! The servers here are raw TCP, so a test can announce a body and not deliver it. Every identity has
//! a client with a time limit of 60 s (a read that must come in whole never takes that long). Only the
//! client that has to time out gets a short limit (2 s), and
//! the server holds a stalled body for 30 s.

mod common;

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;

use evocrawl::auth::{Auth, AuthScope};
use evocrawl::detect::candidate::{Candidate, Locus};
use evocrawl::detect::findings::{Confidence, Finding, ReproducibleRequest, Severity};
use evocrawl::detect::harness::{Harness, Identity, ScanConfig};
use evocrawl::detect::idor::{IdorDetector, RelationTrial, RelationTrials};
use evocrawl::detect::relation::RelationClass;
use evocrawl::detect::Detector;
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::scope::Scope;

// ── Fixture server ─────────────────────────────────────────────────────────────

/// What the server does with one request.
#[derive(Clone)]
enum Reply {
    /// A complete answer.
    Body(u16, String),
    /// Announces more than the size limit; the body is never sent (too large).
    Big,
    /// Announces 1000 bytes, sends 4 and closes (broken transfer).
    Broken,
    /// Sends the header, then holds the body past the client's time limit (time limit).
    Stall,
    /// Announces 1000 bytes with this status, sends 4 and closes: a refusal whose page breaks off.
    Cut(u16),
    /// Closes the connection without any answer.
    Close,
}

/// The limit of a client whose reads must come in whole: far above what a local read takes.
const WHOLE_MS: u64 = 60_000;
/// The limit of the one client that has to time out on a stalled read.
const STALL_MS: u64 = 2000;

fn client(limit_ms: u64) -> reqwest::Client {
    reqwest::Client::builder()
        .use_preconfigured_tls(evocrawl::fetch::rustls_config().unwrap())
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_millis(limit_ms))
        .connect_timeout(Duration::from_secs(60))
        .build()
        .unwrap()
}

/// `who` is the bearer token ("A", "B", ...) or "anon". `path` includes the query.
async fn serve(handler: impl Fn(&str, &str) -> Reply + Send + Sync + 'static) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let handler = Arc::new(handler);
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else { return };
            let handler = handler.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let mut seen = Vec::new();
                while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    seen.extend_from_slice(&buf[..n]);
                }
                let head = String::from_utf8_lossy(&seen).into_owned();
                let path = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                let who = head
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        (k.eq_ignore_ascii_case("authorization") || k.eq_ignore_ascii_case("x-api-key") || k.eq_ignore_ascii_case("cookie"))
                            .then(|| v.trim().trim_start_matches("Bearer ").trim_start_matches("bearer ").trim_start_matches("sid=").to_string())
                    })
                    .unwrap_or_else(|| "anon".to_string());
                match handler(&path, &who) {
                    Reply::Body(status, body) => {
                        let _ = s
                            .write_all(
                                format!(
                                    "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                    body.len()
                                )
                                .as_bytes(),
                            )
                            .await;
                    }
                    Reply::Big => {
                        let _ = s
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11534336\r\nConnection: close\r\n\r\n")
                            .await;
                    }
                    Reply::Broken => {
                        let _ = s
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1000\r\nConnection: close\r\n\r\npart")
                            .await;
                    }
                    Reply::Cut(status) => {
                        let _ = s
                            .write_all(
                                format!("HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: 1000\r\nConnection: close\r\n\r\npart").as_bytes(),
                            )
                            .await;
                    }
                    Reply::Close => {}
                    Reply::Stall => {
                        let _ = s
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\npart")
                            .await;
                        tokio::time::sleep(Duration::from_secs(30)).await;
                    }
                }
            });
        }
    });
    base
}

fn authed_with(label: &str, token: &str, seed: &Url, limit_ms: u64) -> Arc<Identity> {
    let mut id = Identity::authenticated(label, Auth::Bearer(token.to_string()), AuthScope::new(seed), Default::default(), None).unwrap();
    id.client = client(limit_ms);
    Arc::new(id)
}

fn authed(label: &str, token: &str, seed: &Url) -> Arc<Identity> {
    authed_with(label, token, seed, WHOLE_MS)
}

/// An identity whose read is stalled by the server: it is the one that times out.
fn authed_stalled(label: &str, token: &str, seed: &Url) -> Arc<Identity> {
    authed_with(label, token, seed, STALL_MS)
}

fn anon_with(limit_ms: u64) -> Arc<Identity> {
    let mut id = Identity::anonymous().unwrap();
    id.client = client(limit_ms);
    Arc::new(id)
}

fn anon() -> Arc<Identity> {
    anon_with(WHOLE_MS)
}

fn harness(base: &str, owner: Arc<Identity>, allow_destructive: bool) -> Harness {
    let seed = Url::parse(base).unwrap();
    Harness {
        config: Arc::new(ScanConfig {
            scope: Scope::new(&seed, &[], &[], &[]),
            allow_destructive,
            destructive_blocklist: vec![],
            rate_limiter: HostRateLimiter::new(0),
            budget: Arc::new(AtomicUsize::new(10_000)),
            budget_max: 10_000,
        }),
        identity: owner,
    }
}

fn candidate(base: &str, prefix: &str, id: u64, method: &str) -> Candidate {
    Candidate {
        method: method.into(),
        url: format!("{base}{prefix}/{id}"),
        locus: Locus::PathSegment(prefix.matches('/').count()),
        endpoint_template: format!("{base}{prefix}/{{id}}"),
    }
}

/// A private object, distinct per id, identical for every reader that may read it.
fn obj(id: u64, tag: &str) -> String {
    let blob: String = (0..30).map(|i| format!("s{id}t{i}")).collect::<Vec<_>>().join(" ");
    format!("{{\"item\":{id},\"tag\":\"{tag}\",\"blob\":\"{blob}\"}}")
}

fn tenant_obj(tenant: &str, id: u64) -> String {
    let blob: String = (0..30).map(|i| format!("s{id}t{i}")).collect::<Vec<_>>().join(" ");
    format!("{{\"tenant\":\"{tenant}\",\"doc\":{id},\"blob\":\"{blob}\"}}")
}

fn denied() -> Reply {
    Reply::Body(403, "{\"error\":\"forbidden\"}".into())
}

fn unauthorized() -> Reply {
    Reply::Body(401, "{\"error\":\"unauthorized\"}".into())
}

fn not_found() -> Reply {
    Reply::Body(404, "{\"error\":\"not found\"}".into())
}

fn id_of(path: &str) -> u64 {
    path.rsplit('/').next().and_then(|s| s.split('?').next()).and_then(|s| s.parse().ok()).unwrap_or(0)
}

async fn run(det: &IdorDetector, h: &Harness, c: &Candidate) -> Vec<Finding> {
    det.run(c, h).await.unwrap()
}

/// The status label and the note of a coverage row.
fn row(det: &IdorDetector, class: RelationClass) -> (String, String) {
    let r = det.coverage_status().into_iter().find(|r| r.class == class).unwrap();
    (r.status.as_str().to_string(), r.note)
}

// ── same-object pass ────────────────────────────────────────────────────────────

/// Two identities, `/export` too large for both: no finding (not "Firm High"), and the table says
/// that nothing was judged.
#[tokio::test]
async fn an_export_too_large_for_both_identities_gives_no_finding_and_an_honest_status() {
    let base = serve(|path, who| match (who, path.starts_with("/api/export/")) {
        ("A" | "B", true) => Reply::Big,
        ("anon", true) => unauthorized(),
        _ => not_found(),
    })
    .await;
    let seed = Url::parse(&base).unwrap();
    let det = IdorDetector::new(vec![authed("B", "B", &seed)], anon());
    let h = harness(&base, authed("A", "A", &seed), false);
    let findings = run(&det, &h, &candidate(&base, "/api/export", 1001, "GET")).await;
    assert!(findings.is_empty(), "two cut answers are not the same object: {findings:?}");
    let (status, note) = row(&det, RelationClass::PeerSameTenant);
    assert_eq!(status, "not_assessed", "{note}");
    assert!(note.contains("too large"), "{note}");
}

/// The owner's answer is whole and the other one's is cut: not "assessed, nothing found".
#[tokio::test]
async fn an_other_identity_that_is_cut_is_not_assessed_clean() {
    let base = serve(|path, who| match (who, path.starts_with("/api/doc/1001")) {
        ("A", true) => Reply::Body(200, obj(1001, "A")),
        ("B", true) => Reply::Stall,
        ("anon", true) => unauthorized(),
        _ => not_found(),
    })
    .await;
    let seed = Url::parse(&base).unwrap();
    let det = IdorDetector::new(vec![authed_stalled("B", "B", &seed)], anon());
    let h = harness(&base, authed("A", "A", &seed), false);
    let findings = run(&det, &h, &candidate(&base, "/api/doc", 1001, "GET")).await;
    assert!(findings.is_empty(), "{findings:?}");
    let (status, note) = row(&det, RelationClass::PeerSameTenant);
    assert_eq!(status, "not_assessed", "{note}");
    assert!(note.contains("time limit"), "{note}");
}

/// Two peers, one cut and one whole: the whole one is judged (finding kept), the row says "in part".
#[tokio::test]
async fn of_two_peers_one_cut_the_other_is_still_judged() {
    let base = serve(|path, who| match (who, path.starts_with("/api/doc/1001")) {
        ("A" | "B", true) => Reply::Body(200, obj(1001, "A")),
        ("C", true) => Reply::Broken,
        ("anon", true) => unauthorized(),
        _ => not_found(),
    })
    .await;
    let seed = Url::parse(&base).unwrap();
    let det = IdorDetector::new(vec![authed("B", "B", &seed), authed("C", "C", &seed)], anon());
    let h = harness(&base, authed("A", "A", &seed), false);
    let findings = run(&det, &h, &candidate(&base, "/api/doc", 1001, "GET")).await;
    assert_eq!(findings.len(), 1, "the whole peer still leaks: {findings:?}");
    assert_eq!((findings[0].severity, findings[0].confidence), (Severity::High, Confidence::Firm));
    let (status, note) = row(&det, RelationClass::PeerSameTenant);
    assert_eq!(status, "assessed_in_part", "{note}");
    assert!(note.contains("broken"), "{note}");
}

/// The anonymous read is cut: the public check could not be made, so no finding is made from it.
#[tokio::test]
async fn an_anonymous_read_that_is_cut_gives_no_finding() {
    let base = serve(|path, who| match (who, path.starts_with("/api/doc/1001")) {
        ("A" | "B", true) => Reply::Body(200, obj(1001, "A")),
        ("anon", true) => Reply::Stall,
        _ => not_found(),
    })
    .await;
    let seed = Url::parse(&base).unwrap();
    let det = IdorDetector::new(vec![authed("B", "B", &seed)], anon_with(STALL_MS));
    let h = harness(&base, authed("A", "A", &seed), false);
    let findings = run(&det, &h, &candidate(&base, "/api/doc", 1001, "GET")).await;
    assert!(findings.is_empty(), "the resource may be public, the check was not made: {findings:?}");
    let (status, note) = row(&det, RelationClass::Anonymous);
    // changed from "assessed_in_part": the sibling reads of anonymous were whole but there was no
    // owner object at any sibling to compare them with, so only the cut read counts (security-v6-44)
    assert_eq!(status, "not_assessed", "{note}");
    assert!(note.contains("time limit"), "{note}");
}

/// A POST candidate without `--allow-destructive` is refused by the gate; the table says so.
#[tokio::test]
async fn a_refused_request_is_counted_in_the_table() {
    let base = serve(|_, _| not_found()).await;
    let seed = Url::parse(&base).unwrap();
    let det = IdorDetector::new(vec![authed("B", "B", &seed)], anon());
    let h = harness(&base, authed("A", "A", &seed), false);
    let findings = run(&det, &h, &candidate(&base, "/api/order", 1001, "POST")).await;
    assert!(findings.is_empty());
    let (status, note) = row(&det, RelationClass::Owner);
    assert_eq!(status, "not_assessed", "{note}");
    assert!(note.contains("method"), "{note}");
}

// ── cross-object pass ───────────────────────────────────────────────────────────

/// Window 1001 +- 3: 1002 is a real leak (A and B read B's object, C is denied); 1000 and 1003 are
/// too large for everybody. The cut siblings are not leaks and not listed; the table counts them.
#[tokio::test]
async fn cut_siblings_are_not_listed_as_leaks() {
    let base = serve(|path, who| {
        let id = id_of(path);
        match (id, who) {
            (1001, "A") => Reply::Body(200, obj(1001, "A")),
            (1001, "anon") => unauthorized(),
            (1001, _) => denied(),
            (1002, "A" | "B") => Reply::Body(200, obj(1002, "B")),
            (1000 | 1003, "A" | "B" | "C") => Reply::Big,
            (_, "anon") => unauthorized(),
            (1002, _) => denied(),
            _ => not_found(),
        }
    })
    .await;
    let seed = Url::parse(&base).unwrap();
    let det = IdorDetector::new(vec![authed("B", "B", &seed)], anon()).with_cross_object(None, 3, 10, 0);
    let h = harness(&base, authed("A", "A", &seed), false);
    let findings = run(&det, &h, &candidate(&base, "/api/order", 1001, "GET")).await;
    assert_eq!(findings.len(), 1, "{findings:?}");
    let e = &findings[0].evidence;
    assert!(e.contains("id[1002]"), "only the whole sibling is a leak: {e}");
    let (status, note) = row(&det, RelationClass::PeerSameTenant);
    assert_eq!(status, "assessed_in_part", "{note}");
    assert!(note.contains("too large"), "{note}");
}

/// userC's read is cut: that is not "userC saw something different", so it confirms nothing. The
/// leak stays (hiding it because a control was supplied would punish the scan), but not as High.
#[tokio::test]
async fn a_user_c_read_that_is_cut_does_not_confirm_a_leak() {
    let base = serve(|path, who| {
        let id = id_of(path);
        match (id, who) {
            (1001, "A") => Reply::Body(200, obj(1001, "A")),
            (1001, "anon") => unauthorized(),
            (1001, _) => denied(),
            (1002, "A" | "B") => Reply::Body(200, obj(1002, "B")),
            (1002, "C") => Reply::Big,
            (_, "anon") => unauthorized(),
            _ => not_found(),
        }
    })
    .await;
    let seed = Url::parse(&base).unwrap();
    let det = IdorDetector::new(vec![authed("B", "B", &seed)], anon())
        .with_cross_object(Some(authed("C", "C", &seed)), 3, 10, 0);
    let h = harness(&base, authed("A", "A", &seed), false);
    let findings = run(&det, &h, &candidate(&base, "/api/order", 1001, "GET")).await;
    assert_eq!(findings.len(), 1, "the leak stays: {findings:?}");
    assert_eq!((findings[0].severity, findings[0].confidence), (Severity::Medium, Confidence::Tentative));
    assert!(findings[0].evidence.ends_with("userC check not made"), "{}", findings[0].evidence);
}

/// The reader's own sibling reads are all cut: nothing is "absent", nothing is "the same page for
/// every id", and nothing is judged.
#[tokio::test]
async fn reader_reads_that_are_all_cut_judge_nothing() {
    let base = serve(|path, who| {
        let id = id_of(path);
        match (id, who) {
            (1001, "A") => Reply::Body(200, obj(1001, "A")),
            (1001, "anon") => unauthorized(),
            (1001, _) => denied(),
            (_, "A") => Reply::Broken,
            (_, "B") => Reply::Body(200, obj(id, "B")),
            (_, "anon") => unauthorized(),
            _ => not_found(),
        }
    })
    .await;
    let seed = Url::parse(&base).unwrap();
    let det = IdorDetector::new(vec![authed("B", "B", &seed)], anon()).with_cross_object(None, 3, 10, 0);
    let h = harness(&base, authed("A", "A", &seed), false);
    let findings = run(&det, &h, &candidate(&base, "/api/order", 1001, "GET")).await;
    assert!(findings.is_empty(), "{findings:?}");
    let (status, note) = row(&det, RelationClass::Owner);
    assert_eq!(status, "assessed_in_part", "the owner's own read at 1001 was whole: {note}");
    assert!(note.contains("broken"), "{note}");
}

// ── relation trials ─────────────────────────────────────────────────────────────

/// The tenant control's reads are cut: isolation is not confirmed from nothing, so the finding is
/// not the validated boundary violation.
#[tokio::test]
async fn a_tenant_control_that_is_cut_does_not_confirm_isolation() {
    let base = serve(|path, who| {
        let id = id_of(path);
        match (id, who) {
            (2001, "A") => Reply::Body(200, tenant_obj("A", 2001)),
            (2002, "A" | "B") => Reply::Body(200, tenant_obj("A", 2002)),
            (2002, "C") => Reply::Big,
            (2004, "B" | "C") => Reply::Body(200, tenant_obj("B", 2004)),
            (_, "anon") => unauthorized(),
            (2001 | 2002 | 2004, _) => denied(),
            _ => not_found(),
        }
    })
    .await;
    let seed = Url::parse(&base).unwrap();
    let det = IdorDetector::new(vec![], anon()).with_cross_object(None, 5, 10, 0).with_relations(RelationTrials {
        cross_tenant: Some(RelationTrial { trial: authed("trialB", "B", &seed), control: Some(authed("ctrlB2", "C", &seed)) }),
        ..Default::default()
    });
    let h = harness(&base, authed("A", "A", &seed), false);
    let findings = run(&det, &h, &candidate(&base, "/api/doc", 2001, "GET")).await;
    assert!(
        findings.iter().all(|f| f.kind != "security_boundary_violation_validated"),
        "an unread control confirms nothing: {findings:?}"
    );
    let (status, note) = row(&det, RelationClass::CrossTenant);
    assert_eq!(status, "assessed_in_part", "{note}");
    assert!(note.contains("too large"), "{note}");
}

/// A lower-role trial and a revoked session whose reads are all cut: both rows say nothing was
/// judged.
#[tokio::test]
async fn trial_reads_that_are_all_cut_leave_their_rows_not_assessed() {
    let base = serve(|path, who| {
        let id = id_of(path);
        match (id, who) {
            (3001, "A") => Reply::Body(200, obj(3001, "A")),
            (3001, "anon") => unauthorized(),
            (3002, "A") => Reply::Body(200, obj(3002, "A")),
            (3002, "anon") => unauthorized(),
            (3001 | 3002, "L" | "R") => Reply::Stall,
            (_, "anon") => unauthorized(),
            _ => not_found(),
        }
    })
    .await;
    let seed = Url::parse(&base).unwrap();
    let det = IdorDetector::new(vec![], anon()).with_cross_object(None, 5, 10, 0).with_relations(RelationTrials {
        lower_role: Some(RelationTrial { trial: authed_stalled("trialLow", "L", &seed), control: None }),
        revoked: Some(authed_stalled("revoked", "R", &seed)),
        ..Default::default()
    });
    let h = harness(&base, authed("A", "A", &seed), false);
    let findings = run(&det, &h, &candidate(&base, "/api/acct", 3001, "GET")).await;
    assert!(findings.is_empty(), "{findings:?}");
    let (status, note) = row(&det, RelationClass::LowerRole);
    assert_eq!(status, "not_assessed", "{note}");
    assert!(note.contains("time limit") && note.contains("noise-control absent"), "the missing control stays named: {note}");
    let (status, note) = row(&det, RelationClass::Revoked);
    assert_eq!(status, "not_assessed", "{note}");
    assert!(note.contains("time limit"), "{note}");
}

// ── ordinary results stay ───────────────────────────────────────────────────────

/// Nothing is cut: the same leak gives the same finding and the rows keep their old status.
#[tokio::test]
async fn whole_answers_keep_their_finding_and_their_rows() {
    let base = serve(|path, who| match (who, path.starts_with("/api/doc/1001")) {
        ("A" | "B", true) => Reply::Body(200, obj(1001, "A")),
        ("anon", true) => unauthorized(),
        _ => not_found(),
    })
    .await;
    let seed = Url::parse(&base).unwrap();
    let det = IdorDetector::new(vec![authed("B", "B", &seed)], anon());
    let h = harness(&base, authed("A", "A", &seed), false);
    let findings = run(&det, &h, &candidate(&base, "/api/doc", 1001, "GET")).await;
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!((findings[0].severity, findings[0].confidence), (Severity::High, Confidence::Firm));
    for class in [RelationClass::Owner, RelationClass::PeerSameTenant, RelationClass::Anonymous] {
        assert_eq!(row(&det, class).0, "assessed", "{class:?}");
    }
}

/// The new status is read and written like the others.
#[test]
fn assessed_in_part_round_trips_on_the_wire() {
    use evocrawl::detect::relation::CoverageStatus;
    assert_eq!(CoverageStatus::AssessedInPart.as_str(), "assessed_in_part");
    assert_eq!(CoverageStatus::from_wire("assessed_in_part"), Some(CoverageStatus::AssessedInPart));
}

// ── a refusal whose page breaks off (security-v6-41) ────────────────────────────

/// The anonymous answer is a 401 whose body breaks off: the status says "denied", and A and B read
/// the same object, so the finding stays. An anonymous 200 that breaks off still gives none.
#[tokio::test]
async fn an_anonymous_401_with_a_broken_body_keeps_the_finding() {
    let base = serve(|path, who| match (who, path.starts_with("/api/doc/1001")) {
        ("A" | "B", true) => Reply::Body(200, obj(1001, "A")),
        ("anon", true) => Reply::Cut(401),
        _ => not_found(),
    })
    .await;
    let seed = Url::parse(&base).unwrap();
    let det = IdorDetector::new(vec![authed("B", "B", &seed)], anon());
    let h = harness(&base, authed("A", "A", &seed), false);
    let findings = run(&det, &h, &candidate(&base, "/api/doc", 1001, "GET")).await;
    assert_eq!(findings.len(), 1, "a refused anonymous read still shows the object is not public: {findings:?}");
    assert_eq!((findings[0].severity, findings[0].confidence), (Severity::High, Confidence::Firm));
    let (status, note) = row(&det, RelationClass::Anonymous);
    assert_eq!(status, "assessed", "a 401 is a decided answer: {note}");
}

/// The trial's refusal on one sibling breaks off, and it reads another sibling: the refusal is the
/// role-restriction witness, so the finding stays.
#[tokio::test]
async fn a_lower_role_trial_with_a_broken_403_keeps_its_finding() {
    let base = serve(|path, who| match (id_of(path), who) {
        (_, "anon") => unauthorized(),
        (998..=1004, "A") => Reply::Body(200, obj(id_of(path), "A")),
        (1002, "L") => Reply::Cut(403),
        (1003, "L") => Reply::Body(200, obj(1003, "A")),
        _ => not_found(),
    })
    .await;
    let seed = Url::parse(&base).unwrap();
    let det = IdorDetector::new(vec![], anon()).with_cross_object(None, 3, 10, 0).with_relations(RelationTrials {
        lower_role: Some(RelationTrial { trial: authed("trialLow", "L", &seed), control: None }),
        ..Default::default()
    });
    let h = harness(&base, authed("A", "A", &seed), false);
    let findings = run(&det, &h, &candidate(&base, "/api/acct", 1001, "GET")).await;
    assert!(
        findings.iter().any(|f| f.kind == "suspicious_access_differential" && f.evidence.contains("id[1003]")),
        "the cut 403 is the witness: {findings:?}"
    );
}

/// The same for the revoked session: its 401 breaks off on a sibling where the anonymous read is
/// denied too (the revocation took effect), and it still reads another one.
#[tokio::test]
async fn a_revoked_session_with_a_broken_401_keeps_its_finding() {
    let base = serve(|path, who| match (id_of(path), who) {
        (_, "anon") => unauthorized(),
        (998..=1004, "A") => Reply::Body(200, obj(id_of(path), "A")),
        (1002, "R") => Reply::Cut(401),
        (1003, "R") => Reply::Body(200, obj(1003, "A")),
        _ => not_found(),
    })
    .await;
    let seed = Url::parse(&base).unwrap();
    let det = IdorDetector::new(vec![], anon())
        .with_cross_object(None, 3, 10, 0)
        .with_relations(RelationTrials { revoked: Some(authed("revoked", "R", &seed)), ..Default::default() });
    let h = harness(&base, authed("A", "A", &seed), false);
    let findings = run(&det, &h, &candidate(&base, "/api/acct", 1001, "GET")).await;
    assert!(
        findings.iter().any(|f| f.evidence.contains("lifecycle AUTHZ-03") && f.evidence.contains("id[1003]")),
        "{findings:?}"
    );
}

// ── a read without any answer (security-v6-42) ──────────────────────────────────

fn capture_log() -> (Arc<std::sync::Mutex<Vec<u8>>>, tracing::subscriber::DefaultGuard) {
    #[derive(Clone)]
    struct Sink(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Sink {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Sink {
        type Writer = Sink;
        fn make_writer(&'a self) -> Sink {
            self.clone()
        }
    }
    let buffer = Arc::new(std::sync::Mutex::new(Vec::new()));
    let subscriber = tracing_subscriber::fmt().with_writer(Sink(buffer.clone())).with_ansi(false).finish();
    common::init_tracing();
    (buffer, tracing::subscriber::set_default(subscriber))
}

/// Same object at 1001; the server closes the connection at every other id. The finding made before
/// the dead reads is returned once three reads in a row had no answer, the rows say "no answer", and
/// the log line names no address. (idor-cut-answers-5, idor-v2-1: was one dead read at 1002 ending the
/// candidate, and "no answer 1": a single dead read now only counts, see the new tests below.)
#[tokio::test]
async fn a_read_with_no_answer_keeps_the_findings_already_made() {
    let base = serve(|path, who| match (id_of(path), who) {
        (1001, "A" | "B") => Reply::Body(200, obj(1001, "A")),
        (1001, "D") => denied(),
        (1001, _) => unauthorized(),
        _ => Reply::Close,
    })
    .await;
    let seed = Url::parse(&base).unwrap();
    // D is refused at 1001, so the window is still read (a window whose peers are all reported is not)
    let det = IdorDetector::new(vec![authed("B", "B", &seed), authed("D", "D", &seed)], anon()).with_cross_object(None, 3, 10, 0);
    let h = harness(&base, authed("A", "A", &seed), false);
    let (log, _guard) = capture_log();
    let findings = run(&det, &h, &candidate(&base, "/api/doc", 1001, "GET")).await;
    assert_eq!(findings.len(), 1, "{findings:?}");
    for class in [RelationClass::Owner, RelationClass::PeerSameTenant] {
        let (_, note) = row(&det, class);
        assert!(note.contains("no answer"), "{class:?}: {note}");
    }
    let log = String::from_utf8(log.lock().unwrap().clone()).unwrap();
    assert!(log.contains("no answer"), "the keep is logged: {log}");
    assert!(!log.contains("127.0.0.1") && !log.contains("/api/doc") && !log.contains("error"), "no target text in the log: {log}");
}

/// With no finding made, the error is still returned, after the reads were counted. (idor-v2-1: the
/// server closes every id but 1001 now; was one dead read at 1002, which no longer ends the candidate.
/// The row note "no answer 1" is now "no answer".)
#[tokio::test]
async fn a_read_with_no_answer_and_no_finding_is_still_an_error() {
    let base = serve(|path, who| match (id_of(path), who) {
        (1001, "A") => Reply::Body(200, obj(1001, "A")),
        (1001, "B") => denied(),
        (1001, _) => unauthorized(),
        _ => Reply::Close,
    })
    .await;
    let seed = Url::parse(&base).unwrap();
    let det = IdorDetector::new(vec![authed("B", "B", &seed)], anon()).with_cross_object(None, 3, 10, 0);
    let h = harness(&base, authed("A", "A", &seed), false);
    assert!(det.run(&candidate(&base, "/api/doc", 1001, "GET"), &h).await.is_err());
    assert!(row(&det, RelationClass::Owner).1.contains("no answer"));
}

// ── the absent ID (security-v6-43) ──────────────────────────────────────────────

/// Every id that does not exist gets a "no such record" page with status 200 for the authenticated
/// identities; anonymous is denied. 1002 is the only real object. The first read of the absent ID
/// is cut off (its transfer breaks, so owner A needs no short limit) or both are.
async fn no_such_record_server(stall_both: bool) -> String {
    serve(move |path, who| {
        let id = id_of(path);
        let absent_read = id >= 100_000 && who == "A";
        if absent_read && (stall_both || id == 1001 + 987_654_321) {
            return Reply::Broken;
        }
        match (id, who) {
            (_, "anon") => unauthorized(),
            (1001, "A") => Reply::Body(200, obj(1001, "A")),
            (1001, _) => denied(),
            (1002, "A" | "B") => Reply::Body(200, obj(1002, "B")),
            (1002, _) => denied(),
            (_, "C") => denied(),
            _ => Reply::Body(200, "{\"error\":\"no such record\"}".to_string()),
        }
    })
    .await
}

#[tokio::test]
async fn a_stalled_first_read_of_the_absent_id_is_read_again() {
    let base = no_such_record_server(false).await;
    let seed = Url::parse(&base).unwrap();
    let det = IdorDetector::new(vec![authed("B", "B", &seed)], anon())
        .with_cross_object(Some(authed("C", "C", &seed)), 3, 10, 0);
    let h = harness(&base, authed("A", "A", &seed), false);
    let findings = run(&det, &h, &candidate(&base, "/api/doc", 1001, "GET")).await;
    // 1002 is a real leak; the "no such record" pages are not
    assert_eq!(findings.len(), 1, "{findings:?}");
    let e = &findings[0].evidence;
    assert!(e.contains("id[1002]") && !e.contains("not-found check not made"), "{e}");
    assert_eq!((findings[0].severity, findings[0].confidence), (Severity::High, Confidence::Firm));
}

#[tokio::test]
async fn when_both_reads_of_the_absent_id_stall_the_findings_are_capped_and_say_so() {
    let base = no_such_record_server(true).await;
    let seed = Url::parse(&base).unwrap();
    let det = IdorDetector::new(vec![authed("B", "B", &seed)], anon())
        .with_cross_object(Some(authed("C", "C", &seed)), 3, 10, 0);
    let h = harness(&base, authed("A", "A", &seed), false);
    let findings = run(&det, &h, &candidate(&base, "/api/doc", 1001, "GET")).await;
    assert!(!findings.is_empty(), "the real leak is still reported");
    for f in &findings {
        assert!(
            f.severity != Severity::High && f.confidence == Confidence::Tentative,
            "at most Medium/Tentative: {f:?}"
        );
        assert!(f.evidence.ends_with("not-found check not made"), "{}", f.evidence);
    }
}

// ── judged and not judged (security-v6-44, -45, -46) ────────────────────────────

/// Only UUID objects: nothing can be enumerated, so the trial rows compared nothing.
#[tokio::test]
async fn uuid_objects_leave_the_trial_rows_not_assessed() {
    let base = serve(|path, who| match (path.starts_with("/api/doc/"), who) {
        (true, "A") => Reply::Body(200, obj(7, "A")),
        (true, "anon") => unauthorized(),
        _ => not_found(),
    })
    .await;
    let seed = Url::parse(&base).unwrap();
    let det = IdorDetector::new(vec![], anon()).with_cross_object(None, 3, 10, 0).with_relations(RelationTrials {
        cross_tenant: Some(RelationTrial { trial: authed("trialB", "B", &seed), control: Some(authed("ctrlB2", "C", &seed)) }),
        lower_role: Some(RelationTrial { trial: authed("trialLow", "L", &seed), control: Some(authed("ctrlLow2", "M", &seed)) }),
        revoked: Some(authed("revoked", "R", &seed)),
    });
    let h = harness(&base, authed("A", "A", &seed), false);
    let uuid = "3f2b8c1e-9d4a-4b7e-8a61-5c0d2e9f7a13";
    let c = Candidate {
        method: "GET".into(),
        url: format!("{base}/api/doc/{uuid}"),
        locus: Locus::PathSegment(2),
        endpoint_template: format!("{base}/api/doc/{{id}}"),
    };
    assert!(run(&det, &h, &c).await.is_empty());
    for class in [RelationClass::CrossTenant, RelationClass::LowerRole, RelationClass::Revoked] {
        let (status, note) = row(&det, class);
        assert_eq!(status, "not_assessed", "{class:?}: {note}");
        assert!(note.contains("no object to compare"), "{class:?}: {note}");
    }
    assert_eq!(row(&det, RelationClass::Owner).0, "assessed");
}

/// 100 siblings, the lower-role trial and its control are denied everywhere. One trial read cut:
/// in part. None cut: assessed (a denial is a judged answer).
async fn lower_role_rows(cut_one: bool) -> (String, String) {
    let base = serve(move |path, who| {
        let id = id_of(path);
        match who {
            "anon" => unauthorized(),
            "A" => Reply::Body(200, obj(id, "A")),
            "L" if cut_one && id == 1010 => Reply::Stall,
            _ => denied(),
        }
    })
    .await;
    let seed = Url::parse(&base).unwrap();
    let det = IdorDetector::new(vec![], anon()).with_cross_object(None, 50, 100, 0).with_relations(RelationTrials {
        lower_role: Some(RelationTrial { trial: authed_stalled("trialLow", "L", &seed), control: Some(authed("ctrlLow2", "M", &seed)) }),
        ..Default::default()
    });
    let h = harness(&base, authed("A", "A", &seed), false);
    assert!(run(&det, &h, &candidate(&base, "/api/acct", 1001, "GET")).await.is_empty());
    row(&det, RelationClass::LowerRole)
}

#[tokio::test]
async fn ninety_nine_denials_and_one_cut_read_are_assessed_in_part() {
    let (status, note) = lower_role_rows(true).await;
    assert_eq!(status, "assessed_in_part", "{note}");
}

#[tokio::test]
async fn a_hundred_denials_are_assessed() {
    let (status, note) = lower_role_rows(false).await;
    assert_eq!(status, "assessed", "{note}");
}

/// The same-object pass reads only the owner, the anonymous identity and the peers: a cut there does
/// not count against the trial rows.
#[tokio::test]
async fn a_cut_in_the_same_object_pass_does_not_count_for_the_trial_rows() {
    let base = serve(|path, who| match (path.starts_with("/api/doc/"), who) {
        (true, "A") => Reply::Body(200, obj(1, "A")),
        (true, "anon") => Reply::Stall,
        _ => not_found(),
    })
    .await;
    let seed = Url::parse(&base).unwrap();
    let det = IdorDetector::new(vec![authed("B", "B", &seed)], anon_with(STALL_MS)).with_relations(RelationTrials {
        lower_role: Some(RelationTrial { trial: authed("trialLow", "L", &seed), control: None }),
        ..Default::default()
    });
    let h = harness(&base, authed("A", "A", &seed), false);
    let uuid = "3f2b8c1e-9d4a-4b7e-8a61-5c0d2e9f7a13";
    let c = Candidate {
        method: "GET".into(),
        url: format!("{base}/api/doc/{uuid}"),
        locus: Locus::PathSegment(2),
        endpoint_template: format!("{base}/api/doc/{{id}}"),
    };
    assert!(run(&det, &h, &c).await.is_empty());
    let (_, note) = row(&det, RelationClass::LowerRole);
    assert!(!note.contains("not judged"), "the trial was never read: {note}");
}

/// Five operations are cut: the note names three (method and address template) and "and 2 more".
#[tokio::test]
async fn the_row_names_up_to_three_operations() {
    let base = serve(|path, who| match (who, path.starts_with("/api/")) {
        ("A" | "B", true) => Reply::Big,
        ("anon", true) => unauthorized(),
        _ => not_found(),
    })
    .await;
    let seed = Url::parse(&base).unwrap();
    let det = IdorDetector::new(vec![authed("B", "B", &seed)], anon());
    let h = harness(&base, authed("A", "A", &seed), false);
    for n in 1..=5 {
        run(&det, &h, &candidate(&base, &format!("/api/export{n}"), 1001, "GET")).await;
    }
    let (_, note) = row(&det, RelationClass::Owner);
    for n in 1..=3 {
        assert!(note.contains(&format!("GET {base}/api/export{n}/{{id}}")), "{note}");
    }
    assert!(!note.contains("export4") && note.contains("and 2 more"), "{note}");
}

/// An address that holds a credential reported by the crawl is withheld from the note.
#[cfg(feature = "secretscan")]
#[tokio::test]
async fn a_note_that_names_a_reported_credential_is_withheld() {
    let token = ["ghp_", "0123456789", "abcdefghij", "0123456789", "abcdEF"].concat();
    let base = serve(|path, who| match (who, path.starts_with("/api/")) {
        ("A" | "B", true) => Reply::Big,
        _ => not_found(),
    })
    .await;
    let seed = Url::parse(&base).unwrap();
    let det = IdorDetector::new(vec![authed("B", "B", &seed)], anon());
    let h = harness(&base, authed("A", "A", &seed), false);
    run(&det, &h, &candidate(&base, &format!("/api/{token}"), 1001, "GET")).await;
    let coverage = det.coverage_status();
    assert!(coverage.iter().any(|r| r.note.contains(&token)), "the fixture must name the token");
    let mut report: evocrawl::detect::ScanReport = serde_json::from_value(serde_json::json!({
        "seed": "http://fixture.invalid/", "stopped_reason": "completed",
        "pages": [], "forms": [], "endpoints": [], "discovered_endpoints": [],
        "secret_findings": [{ "provider": "github", "source_kind": "inline_script",
            "url": "http://fixture.invalid/app.js", "value": token }],
        "findings": [],
        "coverage": serde_json::to_value(&coverage).unwrap()
    }))
    .unwrap();
    report.redact_secret_locations();
    let json = serde_json::to_string(&report.coverage).unwrap();
    assert!(!json.contains(&token), "the note leaked the credential");
    assert_eq!(report.coverage.len(), coverage.len(), "withheld, not dropped");
}

// ── points that work against each other ─────────────────────────────────────────

/// A first read of the absent ID that is cut but has a status that decides (404, 401, 403) is a known
/// answer: no second read, no limit to Medium/Tentative.
#[tokio::test]
async fn a_cut_not_found_status_for_the_absent_id_is_a_known_answer() {
    for status in [404u16, 401, 403] {
        let probes = Arc::new(AtomicUsize::new(0));
        let counted = probes.clone();
        let base = serve(move |path, who| {
            let id = id_of(path);
            if id >= 100_000 && who == "A" {
                counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                return Reply::Cut(status);
            }
            match (id, who) {
                (_, "anon") => unauthorized(),
                (1001, "A") => Reply::Body(200, obj(1001, "A")),
                (1002, "A" | "B") => Reply::Body(200, obj(1002, "B")),
                (1001 | 1002, _) => denied(),
                _ => not_found(),
            }
        })
        .await;
        let seed = Url::parse(&base).unwrap();
        let det = IdorDetector::new(vec![authed("B", "B", &seed)], anon())
            .with_cross_object(Some(authed("C", "C", &seed)), 3, 10, 0);
        let h = harness(&base, authed("A", "A", &seed), false);
        let findings = run(&det, &h, &candidate(&base, "/api/doc", 1001, "GET")).await;
        assert_eq!(probes.load(std::sync::atomic::Ordering::SeqCst), 1, "{status}: one read of the absent id");
        assert_eq!(findings.len(), 1, "{status}: {findings:?}");
        assert_eq!((findings[0].severity, findings[0].confidence), (Severity::High, Confidence::Firm), "{status}");
        assert!(!findings[0].evidence.contains("not-found check not made"), "{status}: {}", findings[0].evidence);
    }
}

/// A candidate that ends at a read without any answer shows "no answer" in every row it would have
/// judged, never "no object to compare" (that note is for rows with nothing judged and nothing skipped).
#[tokio::test]
async fn a_dead_read_shows_no_answer_in_every_row_never_no_object_to_compare() {
    let base = serve(|path, who| match (id_of(path), who) {
        (1001, "A") => Reply::Body(200, obj(1001, "A")),
        (1001, "anon") => unauthorized(),
        _ => Reply::Close,
    })
    .await;
    let seed = Url::parse(&base).unwrap();
    let det = IdorDetector::new(vec![authed("B", "B", &seed)], anon()).with_relations(RelationTrials {
        cross_tenant: Some(RelationTrial { trial: authed("trialB", "T", &seed), control: Some(authed("ctrlB2", "U", &seed)) }),
        lower_role: Some(RelationTrial { trial: authed("trialLow", "L", &seed), control: None }),
        revoked: Some(authed("revoked", "R", &seed)),
    });
    let h = harness(&base, authed("A", "A", &seed), false);
    assert!(det.run(&candidate(&base, "/api/doc", 1001, "GET"), &h).await.is_err());
    for class in [
        RelationClass::Owner,
        RelationClass::PeerSameTenant,
        RelationClass::Anonymous,
        RelationClass::CrossTenant,
        RelationClass::LowerRole,
        RelationClass::Revoked,
    ] {
        let (status, note) = row(&det, class);
        assert!(note.contains("no answer"), "{class:?}: {note}");
        assert!(!note.contains("no object to compare"), "{class:?}: {note}");
        // "assessed (...)" is for a row that judged something; the others name what was configured
        assert!(status != "not_assessed" || !note.starts_with("assessed ("), "{class:?} claims an assessment: {note}");
    }
}

// ── throttled or unavailable answers (408, 429, 503) ───────────────────────────

fn throttled() -> Reply {
    Reply::Body(429, "{\"error\":\"slow down\"}".into())
}

/// The lower-role trial is throttled on every read: nothing was compared.
#[tokio::test]
async fn a_trial_that_is_always_throttled_leaves_its_row_not_assessed() {
    let base = serve(|path, who| match (id_of(path), who) {
        (_, "anon") => unauthorized(),
        (998..=1004, "A") => Reply::Body(200, obj(id_of(path), "A")),
        (_, "L") => throttled(),
        _ => not_found(),
    })
    .await;
    let seed = Url::parse(&base).unwrap();
    let det = IdorDetector::new(vec![], anon()).with_cross_object(None, 3, 10, 0).with_relations(RelationTrials {
        lower_role: Some(RelationTrial { trial: authed("trialLow", "L", &seed), control: Some(authed("ctrlLow2", "M", &seed)) }),
        ..Default::default()
    });
    let h = harness(&base, authed("A", "A", &seed), false);
    assert!(run(&det, &h, &candidate(&base, "/api/acct", 1001, "GET")).await.is_empty());
    let (status, note) = row(&det, RelationClass::LowerRole);
    assert_eq!(status, "not_assessed", "{note}");
    assert!(note.contains("throttled or unavailable"), "{note}");
    assert!(!note.starts_with("assessed ("), "{note}");
}

/// One throttled read among denials: in part.
#[tokio::test]
async fn some_throttled_reads_among_denials_are_assessed_in_part() {
    let base = serve(|path, who| match (id_of(path), who) {
        (_, "anon") => unauthorized(),
        (998..=1004, "A") => Reply::Body(200, obj(id_of(path), "A")),
        (1002, "L") => throttled(),
        (_, "L" | "M") => denied(),
        _ => not_found(),
    })
    .await;
    let seed = Url::parse(&base).unwrap();
    let det = IdorDetector::new(vec![], anon()).with_cross_object(None, 3, 10, 0).with_relations(RelationTrials {
        lower_role: Some(RelationTrial { trial: authed("trialLow", "L", &seed), control: Some(authed("ctrlLow2", "M", &seed)) }),
        ..Default::default()
    });
    let h = harness(&base, authed("A", "A", &seed), false);
    assert!(run(&det, &h, &candidate(&base, "/api/acct", 1001, "GET")).await.is_empty());
    let (status, note) = row(&det, RelationClass::LowerRole);
    assert_eq!(status, "assessed_in_part", "{note}");
    assert!(note.contains("throttled or unavailable 1"), "{note}");
}

/// Same-object pass: a throttled anonymous read cannot show that the object is not public. The
/// finding stays but is at most Medium/Tentative. A 401 or a 500 decides (the anonymous identity did
/// not get the object): Firm as before.
#[tokio::test]
async fn a_throttled_anonymous_read_caps_the_same_object_finding() {
    for (status, capped) in [(429u16, true), (408, true), (503, true), (401, false), (500, false)] {
        let base = serve(move |path, who| match (who, path.starts_with("/api/doc/1001")) {
            ("A" | "B", true) => Reply::Body(200, obj(1001, "A")),
            ("anon", true) => Reply::Body(status, "{\"error\":\"x\"}".into()),
            _ => not_found(),
        })
        .await;
        let seed = Url::parse(&base).unwrap();
        let det = IdorDetector::new(vec![authed("B", "B", &seed)], anon());
        let h = harness(&base, authed("A", "A", &seed), false);
        let findings = run(&det, &h, &candidate(&base, "/api/doc", 1001, "GET")).await;
        assert_eq!(findings.len(), 1, "{status}: {findings:?}");
        let f = &findings[0];
        if capped {
            assert_eq!((f.severity, f.confidence), (Severity::Medium, Confidence::Tentative), "{status}");
            assert!(f.evidence.ends_with("public check not made"), "{status}: {}", f.evidence);
        } else {
            assert_eq!((f.severity, f.confidence), (Severity::High, Confidence::Firm), "{status}");
            assert!(!f.evidence.contains("public check not made"), "{status}: {}", f.evidence);
        }
    }
}

/// Sibling pass: the anonymous read of the real leak at 1002 is throttled.
#[tokio::test]
async fn a_throttled_anonymous_sibling_read_caps_the_window() {
    let base = serve(|path, who| match (id_of(path), who) {
        (1002, "anon") => throttled(),
        (_, "anon") => unauthorized(),
        (1001, "A") => Reply::Body(200, obj(1001, "A")),
        (1002, "A" | "B") => Reply::Body(200, obj(1002, "B")),
        (1001 | 1002, _) => denied(),
        _ => not_found(),
    })
    .await;
    let seed = Url::parse(&base).unwrap();
    let det = IdorDetector::new(vec![authed("B", "B", &seed)], anon())
        .with_cross_object(Some(authed("C", "C", &seed)), 3, 10, 0);
    let h = harness(&base, authed("A", "A", &seed), false);
    let findings = run(&det, &h, &candidate(&base, "/api/doc", 1001, "GET")).await;
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!((findings[0].severity, findings[0].confidence), (Severity::Medium, Confidence::Tentative));
    assert!(findings[0].evidence.ends_with("public check not made (1 id)"), "{}", findings[0].evidence);
}

/// The absent ID: throttled once, read again; throttled twice, the check was not made.
#[tokio::test]
async fn a_throttled_read_of_the_absent_id_is_read_again_and_then_capped() {
    for both in [false, true] {
        let base = serve(move |path, who| {
            let id = id_of(path);
            if id >= 100_000 && who == "A" && (both || id == 1001 + 987_654_321) {
                return throttled();
            }
            match (id, who) {
                (_, "anon") => unauthorized(),
                (1001, "A") => Reply::Body(200, obj(1001, "A")),
                (1001, _) => denied(),
                (1002, "A" | "B") => Reply::Body(200, obj(1002, "B")),
                (1002, _) => denied(),
                (_, "C") => denied(),
                _ => Reply::Body(200, "{\"error\":\"no such record\"}".to_string()),
            }
        })
        .await;
        let seed = Url::parse(&base).unwrap();
        let det = IdorDetector::new(vec![authed("B", "B", &seed)], anon())
            .with_cross_object(Some(authed("C", "C", &seed)), 3, 10, 0);
        let h = harness(&base, authed("A", "A", &seed), false);
        let findings = run(&det, &h, &candidate(&base, "/api/doc", 1001, "GET")).await;
        if both {
            assert!(!findings.is_empty());
            for f in &findings {
                assert!(f.severity != Severity::High && f.confidence == Confidence::Tentative, "{f:?}");
                assert!(f.evidence.ends_with("not-found check not made"), "{}", f.evidence);
            }
        } else {
            assert_eq!(findings.len(), 1, "{findings:?}");
            assert_eq!((findings[0].severity, findings[0].confidence), (Severity::High, Confidence::Firm));
        }
    }
}

// ── a throttled anonymous read in the relation trials ───────────────────────────

fn anon_reply(status: u16) -> Reply {
    Reply::Body(status, "{\"error\":\"x\"}".into())
}

fn trial_det(seed: &Url, which: &str) -> IdorDetector {
    let trial = |label: &str, tok: &str| RelationTrial { trial: authed(label, tok, seed), control: None };
    let mut t = RelationTrials::default();
    match which {
        "cross" => t.cross_tenant = Some(trial("trialB", "T")),
        "role" => t.lower_role = Some(RelationTrial { trial: authed("trialLow", "L", seed), control: Some(authed("ctrlLow2", "M", seed)) }),
        _ => t.revoked = Some(authed("revoked", "R", seed)),
    }
    IdorDetector::new(vec![], anon()).with_cross_object(None, 3, 10, 0).with_relations(t)
}

/// An anonymous read that is throttled (429) cannot show the object is private: the finding of the
/// cross-tenant and the lower-role classifier stays, capped, and says so. With an anonymous 401 the
/// role finding is High as before.
#[tokio::test]
async fn a_throttled_anonymous_read_caps_the_cross_tenant_and_role_findings() {
    for (which, marker) in [("cross", "cross-tenant AUTHZ-01"), ("role", "read-only BFLA AUTHZ-02")] {
        for anon_status in [429u16, 401] {
            let base = serve(move |path, who| match (id_of(path), who) {
                (_, "anon") => anon_reply(anon_status),
                (1002, "L") => denied(),
                (998..=1004, "A" | "T" | "L" | "M") => Reply::Body(200, obj(id_of(path), "A")),
                _ => not_found(),
            })
            .await;
            let seed = Url::parse(&base).unwrap();
            let det = trial_det(&seed, which);
            let h = harness(&base, authed("A", "A", &seed), false);
            let findings = run(&det, &h, &candidate(&base, "/api/acct", 1001, "GET")).await;
            let f = findings.iter().find(|f| f.evidence.contains(marker)).unwrap_or_else(|| panic!("{which} {anon_status}: {findings:?}"));
            if anon_status == 429 {
                assert_eq!((f.severity, f.confidence), (Severity::Medium, Confidence::Tentative), "{which}");
                assert!(f.evidence.contains("public check not made ("), "{which}: {}", f.evidence);
            } else {
                assert!(!f.evidence.contains("public check not made"), "{which}: {}", f.evidence);
                if which == "role" {
                    assert_eq!((f.severity, f.confidence), (Severity::High, Confidence::Firm), "{}", f.evidence);
                }
            }
        }
    }
}

/// The revoked control needs an anonymous denial: a throttled read is none. No finding, and the row
/// names the throttled reads, not "no object to compare".
#[tokio::test]
async fn a_throttled_anonymous_read_leaves_the_revoked_control_inconclusive_and_says_why() {
    let base = serve(|path, who| match (id_of(path), who) {
        (_, "anon") => anon_reply(429),
        (998..=1004, "A" | "R") => Reply::Body(200, obj(id_of(path), "A")),
        _ => not_found(),
    })
    .await;
    let seed = Url::parse(&base).unwrap();
    let det = trial_det(&seed, "revoked");
    let h = harness(&base, authed("A", "A", &seed), false);
    assert!(run(&det, &h, &candidate(&base, "/api/acct", 1001, "GET")).await.is_empty());
    let (_, note) = row(&det, RelationClass::Revoked);
    assert!(note.contains("throttled or unavailable"), "{note}");
    assert!(!note.contains("no object to compare"), "{note}");
}

/// The revoked finding with one denial-confirmed sibling and throttled others is capped; with every
/// anonymous read a 401 it is High.
#[tokio::test]
async fn a_revoked_finding_with_throttled_anonymous_reads_is_capped() {
    for anon_throttled in [true, false] {
        let base = serve(move |path, who| match (id_of(path), who) {
            (1002, "anon") => anon_reply(401),
            (_, "anon") => anon_reply(if anon_throttled { 429 } else { 401 }),
            (1002, "R") => denied(),
            (998..=1004, "A" | "R") => Reply::Body(200, obj(id_of(path), "A")),
            _ => not_found(),
        })
        .await;
        let seed = Url::parse(&base).unwrap();
        let det = trial_det(&seed, "revoked");
        let h = harness(&base, authed("A", "A", &seed), false);
        let findings = run(&det, &h, &candidate(&base, "/api/acct", 1001, "GET")).await;
        let f = findings.iter().find(|f| f.evidence.contains("lifecycle AUTHZ-03")).unwrap_or_else(|| panic!("{findings:?}"));
        if anon_throttled {
            assert_eq!((f.severity, f.confidence), (Severity::Medium, Confidence::Tentative));
            assert!(f.evidence.contains("public check not made ("), "{}", f.evidence);
        } else {
            assert_eq!((f.severity, f.confidence), (Severity::High, Confidence::Firm), "{}", f.evidence);
        }
    }
}

/// A window of two leaked ids: one anonymous read is throttled, the other a 401. The checked id
/// carries the finding, which stays High.
#[tokio::test]
async fn one_throttled_sibling_does_not_cap_a_window_with_a_checked_leak() {
    let base = serve(|path, who| match (id_of(path), who) {
        (1002, "anon") => anon_reply(429),
        (_, "anon") => unauthorized(),
        (1001, "A") => Reply::Body(200, obj(1001, "A")),
        (1002 | 1003, "A" | "B") => Reply::Body(200, obj(id_of(path), "B")),
        (1001..=1003, _) => denied(),
        _ => not_found(),
    })
    .await;
    let seed = Url::parse(&base).unwrap();
    let det = IdorDetector::new(vec![authed("B", "B", &seed)], anon())
        .with_cross_object(Some(authed("C", "C", &seed)), 3, 10, 0);
    let h = harness(&base, authed("A", "A", &seed), false);
    let findings = run(&det, &h, &candidate(&base, "/api/doc", 1001, "GET")).await;
    assert_eq!(findings.len(), 1, "{findings:?}");
    // the checked id (1003) carries the finding: its request is shown, the throttled id is counted
    assert_eq!((findings[0].severity, findings[0].confidence), (Severity::High, Confidence::Firm), "{}", findings[0].evidence);
    assert!(findings[0].evidence.contains("1002,1003") && findings[0].evidence.ends_with("public check not made (1 id)"), "{}", findings[0].evidence);
    assert!(findings[0].request.url.ends_with("/1003"), "{}", findings[0].request.url);
}

// ── security-v6-47 to -53 (idor-cut-answers-3) ──────────────────────────────────

/// -47: a gateway error (502, 504) decides nothing, for the anonymous read as for the trial; and
/// -52: a cut one is treated like a whole one.
#[tokio::test]
async fn a_gateway_error_for_the_anonymous_read_caps_the_finding_whole_or_cut() {
    for reply in [Reply::Body(504, "x".into()), Reply::Body(502, "x".into()), Reply::Cut(504), Reply::Cut(429)] {
        let r = reply.clone();
        let base = serve(move |path, who| match (id_of(path) == 1001, who) {
            (true, "A" | "B") => Reply::Body(200, obj(1001, "A")),
            (true, "anon") => r.clone(),
            _ => not_found(),
        })
        .await;
        let seed = Url::parse(&base).unwrap();
        let det = IdorDetector::new(vec![authed("B", "B", &seed)], anon());
        let h = harness(&base, authed("A", "A", &seed), false);
        let findings = run(&det, &h, &candidate(&base, "/api/doc", 1001, "GET")).await;
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!((findings[0].severity, findings[0].confidence), (Severity::Medium, Confidence::Tentative));
        assert!(findings[0].evidence.ends_with("public check not made"), "{}", findings[0].evidence);
    }
}

/// -47: a trial that only gets 502 compared nothing; with a whole 500 (decided, by the earlier
/// ruling) the row stays assessed.
#[tokio::test]
async fn a_trial_with_only_gateway_errors_is_not_assessed_and_a_500_stays_decided() {
    for (status, expected) in [(502u16, "not_assessed"), (504, "not_assessed"), (500, "not_assessed")] {
        let base = serve(move |path, who| match (id_of(path), who) {
            (_, "anon") => unauthorized(),
            (998..=1004, "A") => Reply::Body(200, obj(id_of(path), "A")),
            (_, "L") => Reply::Body(status, "x".into()),
            _ => not_found(),
        })
        .await;
        let seed = Url::parse(&base).unwrap();
        let det = trial_det(&seed, "role");
        let h = harness(&base, authed("A", "A", &seed), false);
        let _ = run(&det, &h, &candidate(&base, "/api/acct", 1001, "GET")).await;
        let (st, note) = row(&det, RelationClass::LowerRole);
        assert_eq!(st, expected, "{status}: {note}");
        if status != 500 {
            assert!(note.contains("throttled or unavailable"), "{note}");
        }
        // idor-v2-3: a run of only 5xx may be an expired login, 500 included (was: 500 stays assessed)
        assert!(note.contains("login may have expired"), "{status}: {note}");
    }
}

/// -47: a whole 5xx on the absent id says nothing about what an absent id looks like: it is read at
/// the other offset, and when that fails too the findings are capped. A decided "no such record"
/// page on the second read is the check.
#[tokio::test]
async fn a_server_error_on_the_absent_id_is_read_again_and_then_capped() {
    for (both, status) in [(false, 500u16), (true, 500), (true, 502)] {
        let base = serve(move |path, who| {
            let id = id_of(path);
            if id >= 100_000 && who == "A" && (both || id == 1001 + 987_654_321) {
                return Reply::Body(status, "x".into());
            }
            match (id, who) {
                (_, "anon") => unauthorized(),
                (1001, "A") => Reply::Body(200, obj(1001, "A")),
                (1001, _) => denied(),
                (1002, "A" | "B") => Reply::Body(200, obj(1002, "B")),
                (1002, _) => denied(),
                (_, "C") => denied(),
                _ => Reply::Body(200, "{\"error\":\"no such record\"}".to_string()),
            }
        })
        .await;
        let seed = Url::parse(&base).unwrap();
        let det = IdorDetector::new(vec![authed("B", "B", &seed)], anon())
            .with_cross_object(Some(authed("C", "C", &seed)), 3, 10, 0);
        let h = harness(&base, authed("A", "A", &seed), false);
        let findings = run(&det, &h, &candidate(&base, "/api/doc", 1001, "GET")).await;
        assert!(!findings.is_empty(), "{both} {status}");
        for f in &findings {
            if both {
                assert!(f.severity != Severity::High && f.evidence.ends_with("not-found check not made"), "{status}: {f:?}");
            } else {
                assert_eq!((f.severity, f.confidence), (Severity::High, Confidence::Firm), "{f:?}");
            }
        }
    }
}

/// -48: id 1000 is public (its anonymous read is throttled) and ctrlLow2 reads it; id 1002 is
/// checked and ctrlLow2 is refused there. The role-general proof comes from the public id only, so
/// the finding is Medium/Tentative, shows the request of id 1002 and counts the unchecked id.
#[tokio::test]
async fn a_public_id_does_not_lend_its_control_result_to_a_checked_one() {
    let base = serve(|path, who| match (id_of(path), who) {
        (1000, "anon") => anon_reply(429),
        (_, "anon") => unauthorized(),
        (1003, "L") => denied(),
        (1002, "M") => denied(),
        (1000 | 1002, "A" | "L" | "M") => Reply::Body(200, obj(id_of(path), "A")),
        (998..=1004, "A") => Reply::Body(200, obj(id_of(path), "A")),
        _ => not_found(),
    })
    .await;
    let seed = Url::parse(&base).unwrap();
    let det = trial_det(&seed, "role");
    let h = harness(&base, authed("A", "A", &seed), false);
    let findings = run(&det, &h, &candidate(&base, "/api/acct", 1001, "GET")).await;
    let f = findings.iter().find(|f| f.evidence.contains("BFLA")).unwrap_or_else(|| panic!("{findings:?}"));
    assert_eq!((f.severity, f.confidence), (Severity::Medium, Confidence::Tentative), "{}", f.evidence);
    assert!(f.request.url.ends_with("/1002"), "{}", f.request.url);
    assert!(f.evidence.ends_with("public check not made (1 id)"), "{}", f.evidence);
}

/// The control states of userC: a 500 and a 429 confirm nothing (capped, with their own notes), a 403
/// confirms (High), the same object suppresses the finding.
#[tokio::test]
async fn only_a_decided_user_c_answer_confirms_a_leak() {
    for (c_reply, expect) in [
        (Reply::Body(500, "x".into()), Some((Severity::Medium, Some("control gave no usable answer")))),
        (Reply::Body(429, "x".into()), Some((Severity::Medium, Some("userC check not made")))),
        // an expired login of userC answers 401 too: a shared object must not become High/Firm
        (Reply::Body(401, "{\"error\":\"unauthorized\"}".into()), Some((Severity::Medium, Some("control gave no usable answer")))),
        (Reply::Body(403, "{\"error\":\"forbidden\"}".into()), Some((Severity::High, None))),
        (Reply::Body(200, obj(1002, "B")), None),
    ] {
        let c = c_reply.clone();
        let base = serve(move |path, who| match (id_of(path), who) {
            (1001, "A") => Reply::Body(200, obj(1001, "A")),
            (1001, "anon") => unauthorized(),
            (1001, _) => denied(),
            (1002, "A" | "B") => Reply::Body(200, obj(1002, "B")),
            (1002, "C") => c.clone(),
            (_, "anon") => unauthorized(),
            _ => not_found(),
        })
        .await;
        let seed = Url::parse(&base).unwrap();
        let det = IdorDetector::new(vec![authed("B", "B", &seed)], anon())
            .with_cross_object(Some(authed("C", "C", &seed)), 3, 10, 0);
        let h = harness(&base, authed("A", "A", &seed), false);
        let findings = run(&det, &h, &candidate(&base, "/api/order", 1001, "GET")).await;
        match expect {
            None => assert!(findings.is_empty(), "{findings:?}"),
            Some((sev, note)) => {
                assert_eq!(findings.len(), 1, "{findings:?}");
                assert_eq!(findings[0].severity, sev, "{}", findings[0].evidence);
                let e = &findings[0].evidence;
                match note {
                    Some(n) => assert!(e.ends_with(n), "{e}"),
                    None => assert!(!e.contains("check not made") && !e.contains("no usable"), "{e}"),
                }
            }
        }
    }
}

/// The same for ctrlB2 of the cross-tenant classifier: a 500 confirms nothing.
#[tokio::test]
async fn a_tenant_control_with_a_server_error_confirms_nothing() {
    for (ctrl_reply, note) in [
        (Reply::Body(500, "x".into()), Some("control gave no usable answer")),
        (unauthorized(), Some("control gave no usable answer")),
        (denied(), None),
    ] {
        let c = ctrl_reply.clone();
        let base = serve(move |path, who| match (id_of(path), who) {
            (_, "anon") => unauthorized(),
            (998..=1004, "A" | "T") => Reply::Body(200, tenant_obj("a", id_of(path))),
            (998..=1004, "K") => c.clone(),
            _ => not_found(),
        })
        .await;
        let seed = Url::parse(&base).unwrap();
        let t = RelationTrials {
            cross_tenant: Some(RelationTrial { trial: authed("trialB", "T", &seed), control: Some(authed("ctrlB2", "K", &seed)) }),
            ..Default::default()
        };
        let det = IdorDetector::new(vec![], anon()).with_cross_object(None, 3, 10, 0).with_relations(t);
        let h = harness(&base, authed("A", "A", &seed), false);
        let findings = run(&det, &h, &candidate(&base, "/api/acct", 1001, "GET")).await;
        let f = findings.iter().find(|f| f.evidence.contains("cross-tenant AUTHZ-01")).unwrap_or_else(|| panic!("{findings:?}"));
        match note {
            Some(n) => {
                assert_eq!((f.severity, f.confidence), (Severity::Medium, Confidence::Tentative), "{}", f.evidence);
                assert!(f.evidence.ends_with(n), "{}", f.evidence);
            }
            None => assert!(!f.evidence.contains("no usable"), "{}", f.evidence),
        }
    }
}

/// -50: a revoked session that still reads every object, with the anonymous read denied: no finding
/// (nothing shows the revocation took effect), and the row says so, not "no object to compare".
/// Legitimate: the revoked session is denied everywhere: assessed.
#[tokio::test]
async fn a_revocation_without_any_effect_is_named_in_the_row() {
    for (rev_reads, expected) in [(true, "not_assessed"), (false, "assessed")] {
        let base = serve(move |path, who| match (id_of(path), who) {
            (_, "anon") => unauthorized(),
            (998..=1004, "R") if !rev_reads => unauthorized(),
            (998..=1004, "A" | "R") => Reply::Body(200, obj(id_of(path), "A")),
            _ => not_found(),
        })
        .await;
        let seed = Url::parse(&base).unwrap();
        let det = trial_det(&seed, "revoked");
        let h = harness(&base, authed("A", "A", &seed), false);
        let findings = run(&det, &h, &candidate(&base, "/api/acct", 1001, "GET")).await;
        assert!(findings.is_empty(), "{findings:?}");
        let (st, note) = row(&det, RelationClass::Revoked);
        assert_eq!(st, expected, "{note}");
        if rev_reads {
            assert!(note.contains("revocation not confirmed") && !note.contains("no object to compare"), "{note}");
        }
    }
}

/// -51: the owner's session fails after the first candidate (401, 403, 500): the second candidate
/// compared nothing, and the rows say "in part". A 404 is "no object" and stays uncounted.
#[tokio::test]
async fn an_owner_who_cannot_read_the_object_is_counted() {
    for (owner_status, in_part) in [(401u16, true), (403, true), (500, true), (404, false)] {
        let base = serve(move |path, who| match (path.starts_with("/api/doc/"), path.starts_with("/api/doc2/"), who) {
            (true, _, "A" | "B") => Reply::Body(200, obj(1001, "A")),
            (true, _, _) => unauthorized(),
            (_, true, "A") => Reply::Body(owner_status, "{}".into()),
            _ => unauthorized(),
        })
        .await;
        let seed = Url::parse(&base).unwrap();
        let det = IdorDetector::new(vec![authed("B", "B", &seed)], anon());
        let h = harness(&base, authed("A", "A", &seed), false);
        let _ = run(&det, &h, &candidate(&base, "/api/doc", 1001, "GET")).await;
        let _ = run(&det, &h, &candidate(&base, "/api/doc2", 1001, "GET")).await;
        let (st, note) = row(&det, RelationClass::Owner);
        if in_part {
            assert_eq!(st, "assessed_in_part", "{owner_status}: {note}");
            assert!(note.contains("owner could not read the object 1"), "{note}");
        } else {
            assert_eq!(st, "assessed", "{owner_status}: {note}");
        }
    }
}

/// -53: a finding without the public check does not keep out a later, fully checked one of the same
/// endpoint and pair; two capped ones are one finding.
#[tokio::test]
async fn a_capped_finding_does_not_hide_a_later_checked_one() {
    let base = serve(|path, who| match (id_of(path), who) {
        (1001 | 1009, "anon") => anon_reply(429),
        (_, "anon") => unauthorized(),
        (1001 | 1005 | 1009, "A" | "B") => Reply::Body(200, obj(id_of(path), "A")),
        _ => not_found(),
    })
    .await;
    let seed = Url::parse(&base).unwrap();
    let det = IdorDetector::new(vec![authed("B", "B", &seed)], anon());
    let h = harness(&base, authed("A", "A", &seed), false);
    let first = run(&det, &h, &candidate(&base, "/api/doc", 1001, "GET")).await;
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].severity, Severity::Medium);
    let second = run(&det, &h, &candidate(&base, "/api/doc", 1005, "GET")).await;
    assert_eq!(second.len(), 1, "{second:?}");
    assert_eq!((second[0].severity, second[0].confidence), (Severity::High, Confidence::Firm));
    let third = run(&det, &h, &candidate(&base, "/api/doc", 1009, "GET")).await;
    assert!(third.is_empty(), "the pair is reported once as High: {third:?}");
}

// ── the table of all answer combinations ────────────────────────────────────────

/// The six kinds of answer one identity can give to a read of the object.
const KINDS: [&str; 6] = ["decided", "cut", "429", "500", "502", "no answer"];

/// The kinds of answer userC can give besides the six: a redirect, a 401 (an expired login) and a
/// login page with status 200.
/// idor-cut-answers-5 adds two for a control whose login works: "own object" (a 2xx object that is
/// not the owner's) and "401 after own object" (its own object at 1000, a 401 at the other ids).
const CONTROL_KINDS: [&str; 11] = [
    "decided", "cut", "429", "500", "502", "no answer", "302", "401", "login page with 200", "own object", "401 after own object",
];

/// What `who` answers for `kind`: "decided" is the natural answer of that identity (the owner reads
/// the object, the peer reads the same object, the anonymous read and userC are refused).
fn answer(who: &str, kind: &str, id: u64) -> Reply {
    match kind {
        "cut" => Reply::Broken,
        "429" => Reply::Body(429, "x".into()),
        "500" => Reply::Body(500, "x".into()),
        "502" => Reply::Body(502, "x".into()),
        "no answer" => Reply::Close,
        "302" => Reply::Body(302, "".into()),
        "401" => unauthorized(),
        "login page with 200" => Reply::Body(200, "<html>You must be logged in to see this page</html>".into()),
        "own object" => Reply::Body(200, obj(id + 5000, "C")),
        "401 after own object" if id == 1000 => Reply::Body(200, obj(id + 5000, "C")),
        "401 after own object" => unauthorized(),
        _ => match who {
            "A" | "B" => Reply::Body(200, obj(id, "A")),
            "anon" => unauthorized(),
            _ => denied(),
        },
    }
}

/// Every combination of the owner's, the anonymous, the peer's and userC's answer (userC also with
/// a redirect, a 401, a login page and the two answers of a working login), run through both
/// passes. The table is written to the file named by `IDOR_TABLE_OUT` (terminal.md quotes it), and
/// the invariants that make a finding trustworthy are asserted for every row.
#[tokio::test]
async fn the_table_of_all_answer_combinations() {
    let mut table = String::from(
        "| owner | anonymous | peer | userC | result | Owner row | Anonymous row | Peer row |\n|---|---|---|---|---|---|---|---|\n",
    );
    for owner in KINDS {
        for anon_kind in KINDS {
            for peer in KINDS {
                for control in CONTROL_KINDS {
                    let (o, a, p, c) = (owner.to_string(), anon_kind.to_string(), peer.to_string(), control.to_string());
                    let base = serve(move |path, who| {
                        let id = id_of(path);
                        if id >= 100_000 {
                            return if who == "anon" || who == "C" { unauthorized() } else { not_found() };
                        }
                        let kind = match who {
                            "A" => &o,
                            "anon" => &a,
                            "B" => &p,
                            _ => &c,
                        };
                        if (1000..=1002).contains(&id) { answer(who, kind, id) } else { not_found() }
                    })
                    .await;
                    let seed = Url::parse(&base).unwrap();
                    let det = IdorDetector::new(vec![authed("B", "B", &seed)], anon())
                        .with_cross_object(Some(authed("C", "C", &seed)), 1, 10, 0);
                    let h = harness(&base, authed("A", "A", &seed), false);
                    let result = det.run(&candidate(&base, "/api/doc", 1001, "GET"), &h).await;
                    let cell = match &result {
                        Err(_) => "error".to_string(),
                        Ok(f) if f.is_empty() => "none".to_string(),
                        Ok(f) => f
                            .iter()
                            .map(|f| {
                                let notes: Vec<&str> = ["public check not made", "userC check not made", "control gave no usable answer", "not-found check not made"]
                                    .into_iter()
                                    .filter(|n| f.evidence.contains(n))
                                    .collect();
                                format!("{:?}/{:?} {}", f.severity, f.confidence, notes.join("; "))
                            })
                            .collect::<Vec<_>>()
                            .join(" + "),
                    };
                    if let Ok(f) = &result {
                        for f in f.iter().filter(|f| f.severity == Severity::High) {
                            assert!(
                                owner == "decided"
                                    && matches!(anon_kind, "decided" | "500")
                                    && peer == "decided"
                                    // userC grades the window only: the same-object finding needs none
                                    && (matches!(control, "decided" | "own object" | "401 after own object") || f.evidence.starts_with("cross-identity")),
                                "High without every answer decided: {owner}/{anon_kind}/{peer}/{control}: {}",
                                f.evidence
                            );
                        }
                        if owner != "decided" {
                            assert!(f.is_empty(), "no finding without the owner's object: {owner}/{anon_kind}/{peer}/{control}");
                        }
                    }
                    let r = |class| {
                        let (st, note) = row(&det, class);
                        let note = note.split("; ").skip(1).collect::<Vec<_>>().join("; ").replace(&base, "");
                        if note.is_empty() { st } else { format!("{st} ({note})") }
                    };
                    table.push_str(&format!(
                        "| {owner} | {anon_kind} | {peer} | {control} | {cell} | {} | {} | {} |\n",
                        r(RelationClass::Owner),
                        r(RelationClass::Anonymous),
                        r(RelationClass::PeerSameTenant)
                    ));
                }
            }
        }
    }
    if let Ok(path) = std::env::var("IDOR_TABLE_OUT") {
        std::fs::write(path, &table).unwrap();
    }
    assert!(table.lines().count() == 2 + 6 * 6 * 6 * 11);
}

// ── security-v6-66 to -71 (idor-cut-answers-4) ──────────────────────────────────

const SHORT_PAGE: &str = "Welcome guest, please sign in to continue with your session";

/// The userC cases of -66: what an expired login, a login page or a real refusal looks like.
fn user_c_server(c: Reply, anon_1002: Option<Reply>) -> impl Future<Output = String> {
    serve(move |path, who| match (id_of(path), who) {
        (1001, "A") => Reply::Body(200, obj(1001, "A")),
        (1001, "anon") => unauthorized(),
        (1001, _) => denied(),
        (1002, "A" | "B") => Reply::Body(200, obj(1002, "B")),
        (1002, "C") => c.clone(),
        (1002, "anon") if anon_1002.is_some() => anon_1002.clone().unwrap(),
        (_, "anon") => unauthorized(),
        _ => not_found(),
    })
}

/// -66: a redirect, a login page (by its text, or because it is the page the anonymous read got) and
/// a 401 confirm nothing: Medium/Tentative with the note. A real refusal (403, a 200 "access
/// denied"), "not found" and the control's own, different object stay a confirmation: High.
#[tokio::test]
async fn a_control_that_shows_a_login_confirms_nothing_and_a_refusal_does() {
    let cases: Vec<(&str, Reply, Option<Reply>, bool)> = vec![
        ("302", Reply::Body(302, "".into()), None, false),
        ("login text", Reply::Body(200, "<html>Login required. Please sign in.</html>".into()), None, false),
        ("page like the anonymous one", Reply::Body(200, SHORT_PAGE.into()), Some(Reply::Body(200, SHORT_PAGE.into())), false),
        ("401", unauthorized(), None, false),
        ("403", denied(), None, true),
        ("404", not_found(), None, true),
        ("200 access denied", Reply::Body(200, "{\"error\":\"access denied\"}".into()), None, true),
        ("own object", Reply::Body(200, obj(5000, "C")), None, true),
        // two short bodies are alike without being the same page
        ("short own object", Reply::Body(200, "{\"i\":2}".into()), Some(Reply::Body(200, "{\"e\":1}".into())), true),
    ];
    for (name, c, anon_1002, high) in cases {
        let base = user_c_server(c, anon_1002).await;
        let seed = Url::parse(&base).unwrap();
        let det = IdorDetector::new(vec![authed("B", "B", &seed)], anon())
            .with_cross_object(Some(authed("C", "C", &seed)), 3, 10, 0);
        let h = harness(&base, authed("A", "A", &seed), false);
        let findings = run(&det, &h, &candidate(&base, "/api/order", 1001, "GET")).await;
        assert_eq!(findings.len(), 1, "{name}: {findings:?}");
        let f = &findings[0];
        if high {
            assert_eq!(f.severity, Severity::High, "{name}: {}", f.evidence);
        } else {
            assert_eq!((f.severity, f.confidence), (Severity::Medium, Confidence::Tentative), "{name}: {}", f.evidence);
            assert!(f.evidence.ends_with("control gave no usable answer"), "{name}: {}", f.evidence);
        }
    }
}

/// -66 for ctrlB2: a redirect or a login page is no isolation either; a 403 is.
#[tokio::test]
async fn a_tenant_control_that_shows_a_login_confirms_nothing() {
    for (name, ctrl, note) in [
        ("302", Reply::Body(302, "".into()), true),
        ("login page", Reply::Body(200, "<html>Authentication required</html>".into()), true),
        ("403", denied(), false),
    ] {
        let c = ctrl.clone();
        let base = serve(move |path, who| match (id_of(path), who) {
            (_, "anon") => unauthorized(),
            (998..=1004, "A" | "T") => Reply::Body(200, tenant_obj("a", id_of(path))),
            (998..=1004, "K") => c.clone(),
            _ => not_found(),
        })
        .await;
        let seed = Url::parse(&base).unwrap();
        let t = RelationTrials {
            cross_tenant: Some(RelationTrial { trial: authed("trialB", "T", &seed), control: Some(authed("ctrlB2", "K", &seed)) }),
            ..Default::default()
        };
        let det = IdorDetector::new(vec![], anon()).with_cross_object(None, 3, 10, 0).with_relations(t);
        let h = harness(&base, authed("A", "A", &seed), false);
        let findings = run(&det, &h, &candidate(&base, "/api/acct", 1001, "GET")).await;
        let f = findings.iter().find(|f| f.evidence.contains("cross-tenant AUTHZ-01")).unwrap_or_else(|| panic!("{name}: {findings:?}"));
        assert_eq!(f.evidence.contains("control gave no usable answer"), note, "{name}: {}", f.evidence);
    }
}

/// -67: an identity that got nothing but 401 or redirects has an expired login: its row is not
/// assessed. One other answer lifts it; 403 everywhere is assessed; the anonymous reads and the
/// revoked session are exempt. An owner with only 401: the Owner row is not assessed and says so.
#[tokio::test]
async fn an_identity_answered_only_with_login_answers_is_not_assessed() {
    const TEXT: &str = "its login may have expired";
    // (peer's answer at the first candidate, at the second, expected peer row status)
    for (first, second, expected) in [
        (401u16, 401u16, "not_assessed"),
        (302, 401, "not_assessed"),
        (200, 401, "assessed"),
        (403, 403, "assessed"),
    ] {
        let base = serve(move |path, who| match (path.starts_with("/api/doc/"), who) {
            (_, "anon") => unauthorized(),
            (_, "A") => Reply::Body(200, obj(1001, "A")),
            (true, "B") => Reply::Body(first, "{}".into()),
            (false, "B") => Reply::Body(second, "{}".into()),
            _ => unauthorized(),
        })
        .await;
        let seed = Url::parse(&base).unwrap();
        let det = IdorDetector::new(vec![authed("B", "B", &seed)], anon());
        let h = harness(&base, authed("A", "A", &seed), false);
        let _ = run(&det, &h, &candidate(&base, "/api/doc", 1001, "GET")).await;
        let _ = run(&det, &h, &candidate(&base, "/api/doc2", 1001, "GET")).await;
        let (st, note) = row(&det, RelationClass::PeerSameTenant);
        assert_eq!(st, expected, "{first}/{second}: {note}");
        assert_eq!(note.contains(TEXT), expected == "not_assessed", "{first}/{second}: {note}");
        // the anonymous reads are always 401 and are exempt
        assert!(!row(&det, RelationClass::Anonymous).1.contains(TEXT));
    }
    // the owner who got only 401
    let base = serve(|_, who| if who == "A" { unauthorized() } else { Reply::Body(200, obj(1001, "A")) }).await;
    let seed = Url::parse(&base).unwrap();
    let det = IdorDetector::new(vec![authed("B", "B", &seed)], anon());
    let h = harness(&base, authed("A", "A", &seed), false);
    let _ = run(&det, &h, &candidate(&base, "/api/doc", 1001, "GET")).await;
    let (st, note) = row(&det, RelationClass::Owner);
    assert_eq!(st, "not_assessed", "{note}");
    assert!(note.contains(TEXT), "{note}");
}

/// -67: the revoked session is expected to get 401: its row never says the login expired.
#[tokio::test]
async fn the_revoked_session_with_only_401_is_not_a_login_problem() {
    let base = serve(|path, who| match (id_of(path), who) {
        (_, "anon" | "R") => unauthorized(),
        (998..=1004, "A") => Reply::Body(200, obj(id_of(path), "A")),
        _ => not_found(),
    })
    .await;
    let seed = Url::parse(&base).unwrap();
    let det = trial_det(&seed, "revoked");
    let h = harness(&base, authed("A", "A", &seed), false);
    let _ = run(&det, &h, &candidate(&base, "/api/acct", 1001, "GET")).await;
    let (st, note) = row(&det, RelationClass::Revoked);
    assert_eq!(st, "assessed", "{note}");
    assert!(!note.contains("login may have expired"), "{note}");
}

/// -53 rest: userC 503 on the first candidate (capped) and 403 on the second (confirmed): both are
/// reported, one Medium and one High.
#[tokio::test]
async fn a_finding_capped_by_its_control_does_not_hide_a_confirmed_one() {
    let base = serve(|path, who| match (id_of(path), who) {
        (_, "anon") => unauthorized(),
        (1002 | 1102, "A" | "B") => Reply::Body(200, obj(id_of(path), "B")),
        (1002, "C") => Reply::Body(503, "x".into()),
        (1102, "C") => denied(),
        (1001 | 1101, "A") => Reply::Body(200, obj(id_of(path), "A")),
        (1001 | 1101, _) => denied(),
        (998..=1004 | 1098..=1104, "A") => Reply::Body(200, obj(id_of(path), "A")),
        _ => not_found(),
    })
    .await;
    let seed = Url::parse(&base).unwrap();
    let det = IdorDetector::new(vec![authed("B", "B", &seed)], anon())
        .with_cross_object(Some(authed("C", "C", &seed)), 3, 10, 0);
    let h = harness(&base, authed("A", "A", &seed), false);
    let first = run(&det, &h, &candidate(&base, "/api/order", 1001, "GET")).await;
    let second = run(&det, &h, &candidate(&base, "/api/order", 1101, "GET")).await;
    assert_eq!(first.len(), 1, "{first:?}");
    assert_eq!(first[0].severity, Severity::Medium);
    assert_eq!(second.len(), 1, "{second:?}");
    assert_eq!(second[0].severity, Severity::High, "{}", second[0].evidence);
}

/// -68: a pair already reported in full is not reported again, weaker, when a later anonymous read
/// is throttled.
#[tokio::test]
async fn a_throttled_candidate_after_a_full_finding_adds_nothing() {
    let base = serve(|path, who| match (id_of(path), who) {
        (1005, "anon") => anon_reply(429),
        (_, "anon") => unauthorized(),
        (1001 | 1005, "A" | "B") => Reply::Body(200, obj(id_of(path), "A")),
        _ => not_found(),
    })
    .await;
    let seed = Url::parse(&base).unwrap();
    let det = IdorDetector::new(vec![authed("B", "B", &seed)], anon());
    let h = harness(&base, authed("A", "A", &seed), false);
    let first = run(&det, &h, &candidate(&base, "/api/doc", 1001, "GET")).await;
    assert_eq!((first.len(), first[0].severity), (1, Severity::High));
    let second = run(&det, &h, &candidate(&base, "/api/doc", 1005, "GET")).await;
    assert!(second.is_empty(), "{second:?}");
}

/// -69: two checked ids; userC was throttled at 1002 and refused (403) at 1003. The finding is
/// High because of 1003, shows the request of 1003 and counts the id without control check. The
/// same for ctrlLow2: it reads 1000, is refused at 1002.
#[tokio::test]
async fn the_score_and_request_come_from_the_ids_a_control_confirmed() {
    let base = serve(|path, who| match (id_of(path), who) {
        (1001, "A") => Reply::Body(200, obj(1001, "A")),
        (1001, "anon") => unauthorized(),
        (1001, _) => denied(),
        (1002 | 1003, "A" | "B") => Reply::Body(200, obj(id_of(path), "B")),
        (1002, "C") => Reply::Body(429, "x".into()),
        (1003, "C") => denied(),
        (_, "anon") => unauthorized(),
        _ => not_found(),
    })
    .await;
    let seed = Url::parse(&base).unwrap();
    let det = IdorDetector::new(vec![authed("B", "B", &seed)], anon())
        .with_cross_object(Some(authed("C", "C", &seed)), 3, 10, 0);
    let h = harness(&base, authed("A", "A", &seed), false);
    let findings = run(&det, &h, &candidate(&base, "/api/order", 1001, "GET")).await;
    assert_eq!(findings.len(), 1, "{findings:?}");
    let f = &findings[0];
    assert_eq!(f.severity, Severity::High, "{}", f.evidence);
    assert!(f.request.url.ends_with("/1003"), "{}", f.request.url);
    assert!(f.evidence.ends_with("1 id without control check"), "{}", f.evidence);

    // lower role: ctrlLow2 reads the same object at 1000 only
    let base = serve(|path, who| match (id_of(path), who) {
        (_, "anon") => unauthorized(),
        (1003, "L") => denied(),
        (1002, "M") => denied(),
        (1000 | 1002, "A" | "L") => Reply::Body(200, obj(id_of(path), "A")),
        (1000, "M") => Reply::Body(200, obj(1000, "A")),
        (998..=1004, "A") => Reply::Body(200, obj(id_of(path), "A")),
        _ => not_found(),
    })
    .await;
    let seed = Url::parse(&base).unwrap();
    let det = trial_det(&seed, "role");
    let h = harness(&base, authed("A", "A", &seed), false);
    let findings = run(&det, &h, &candidate(&base, "/api/acct", 1001, "GET")).await;
    let f = findings.iter().find(|f| f.evidence.contains("BFLA")).unwrap_or_else(|| panic!("{findings:?}"));
    assert!(f.request.url.ends_with("/1000"), "{}", f.request.url);
    assert!(f.evidence.ends_with("1 id without control check"), "{}", f.evidence);
}

/// -70: the evidence says "triad noise-subtraction applied" only when userC confirmed.
#[tokio::test]
async fn the_evidence_does_not_claim_a_triad_userc_did_not_give() {
    for (c, applied) in [(Reply::Body(503, "x".into()), false), (denied(), true)] {
        let base = user_c_server(c, None).await;
        let seed = Url::parse(&base).unwrap();
        let det = IdorDetector::new(vec![authed("B", "B", &seed)], anon())
            .with_cross_object(Some(authed("C", "C", &seed)), 3, 10, 0);
        let h = harness(&base, authed("A", "A", &seed), false);
        let findings = run(&det, &h, &candidate(&base, "/api/order", 1001, "GET")).await;
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].evidence.contains("noise-subtraction applied"), applied, "{}", findings[0].evidence);
    }
}

/// -71: a sibling whose anonymous read is throttled is counted once for the revoked row.
#[tokio::test]
async fn a_throttled_sibling_is_counted_once_in_the_revoked_row() {
    let base = serve(|path, who| match (id_of(path), who) {
        (1002, "anon") => anon_reply(429),
        (_, "anon") => unauthorized(),
        (998..=1004, "A" | "R") => Reply::Body(200, obj(id_of(path), "A")),
        _ => not_found(),
    })
    .await;
    let seed = Url::parse(&base).unwrap();
    let det = trial_det(&seed, "revoked");
    let h = harness(&base, authed("A", "A", &seed), false);
    let _ = run(&det, &h, &candidate(&base, "/api/acct", 1001, "GET")).await;
    let (_, note) = row(&det, RelationClass::Revoked);
    assert!(note.contains("throttled or unavailable 1"), "{note}");
    assert!(note.contains("revocation not confirmed 5"), "{note}");
}

const LOGIN_TEXTS: [&str; 3] = ["must be logged in", "login required", "authentication required"];

/// A page shared by all logged-in users may hold a login text itself ("login required to comment").
/// When the reader and the control get the same page it is shared content and the leak is
/// suppressed, whatever text the page holds: the control is compared with the object before it is
/// judged. A control whose login page differs from the object still caps the finding.
#[tokio::test]
async fn a_shared_page_with_a_login_text_is_suppressed_for_user_c() {
    for text in LOGIN_TEXTS {
        let page = format!("{} -- {text} to comment", obj(1002, "B"));
        let p = page.clone();
        let base = serve(move |path, who| match (id_of(path), who) {
            (1001, "A") => Reply::Body(200, obj(1001, "A")),
            (1001, "anon") => unauthorized(),
            (1001, _) => denied(),
            (1002, "A" | "B" | "C") => Reply::Body(200, p.clone()),
            (_, "anon") => unauthorized(),
            _ => not_found(),
        })
        .await;
        let seed = Url::parse(&base).unwrap();
        let det = IdorDetector::new(vec![authed("B", "B", &seed)], anon())
            .with_cross_object(Some(authed("C", "C", &seed)), 3, 10, 0);
        let h = harness(&base, authed("A", "A", &seed), false);
        let findings = run(&det, &h, &candidate(&base, "/api/order", 1001, "GET")).await;
        assert!(findings.is_empty(), "userC, {text}: {findings:?}");

    }
}

/// The same for ctrlB2 of the cross-tenant pass.
#[tokio::test]
async fn a_shared_page_with_a_login_text_is_suppressed_for_the_tenant_control() {
    for text in LOGIN_TEXTS {
        let base = serve(move |path, who| match (id_of(path), who) {
            (_, "anon") => unauthorized(),
            (998..=1004, "A" | "T" | "K") => Reply::Body(200, format!("{} -- {text} to comment", tenant_obj("a", id_of(path)))),
            _ => not_found(),
        })
        .await;
        let seed = Url::parse(&base).unwrap();
        let t = RelationTrials {
            cross_tenant: Some(RelationTrial { trial: authed("trialB", "T", &seed), control: Some(authed("ctrlB2", "K", &seed)) }),
            ..Default::default()
        };
        let det = IdorDetector::new(vec![], anon()).with_cross_object(None, 3, 10, 0).with_relations(t);
        let h = harness(&base, authed("A", "A", &seed), false);
        let findings = run(&det, &h, &candidate(&base, "/api/acct", 1001, "GET")).await;
        assert!(!findings.iter().any(|f| f.evidence.contains("cross-tenant AUTHZ-01")), "ctrlB2, {text}: {findings:?}");
    }
}

// ── idor-v2-1 to -7 and -10 (idor-cut-answers-5, from the review with running servers) ──────

use std::sync::atomic::Ordering;

/// idor-v2-1: a read without any answer inside the window (the connection is closed once) keeps
/// the leaks already seen. The finding names the ids that were answered and the row counts the
/// read. Peer, anonymous identity and userC alike.
#[tokio::test]
async fn one_read_without_an_answer_in_the_window_keeps_the_leaks_already_seen() {
    for dead in ["B", "anon", "C"] {
        let base = serve(move |path, who| match (id_of(path), who) {
            (1003, w) if w == dead => Reply::Close,
            (1001, "A") => Reply::Body(200, obj(1001, "A")),
            (1001, "anon") => unauthorized(),
            (1001, _) => denied(),
            (1002 | 1003, "A" | "B") => Reply::Body(200, obj(id_of(path), "B")),
            (1002 | 1003, "C") => denied(),
            (_, "anon") => unauthorized(),
            _ => not_found(),
        })
        .await;
        let seed = Url::parse(&base).unwrap();
        let det = IdorDetector::new(vec![authed("B", "B", &seed)], anon())
            .with_cross_object(Some(authed("C", "C", &seed)), 3, 10, 0);
        let h = harness(&base, authed("A", "A", &seed), false);
        let result = det.run(&candidate(&base, "/api/order", 1001, "GET"), &h).await;
        let findings = result.unwrap_or_else(|e| panic!("{dead}: the window was aborted: {e}"));
        assert!(findings.iter().any(|f| f.evidence.contains("id[1002")), "{dead}: {findings:?}");
        let rows: String = [RelationClass::Owner, RelationClass::Anonymous, RelationClass::PeerSameTenant]
            .into_iter()
            .map(|c| row(&det, c).1)
            .collect();
        assert!(rows.contains("no answer"), "{dead}: {rows}");
    }
}

/// idor-v2-1: the control of a relation trial is dead at one id: the finding of that relation and
/// the later relations are kept.
#[tokio::test]
async fn a_control_read_without_an_answer_keeps_the_relation_findings() {
    let base = serve(|path, who| match (id_of(path), who) {
        (_, "anon") => unauthorized(),
        (1003, "K") => Reply::Close,
        (998..=1004, "A" | "T") => Reply::Body(200, tenant_obj("a", id_of(path))),
        (998..=1004, "K") => denied(),
        _ => not_found(),
    })
    .await;
    let seed = Url::parse(&base).unwrap();
    let t = RelationTrials {
        cross_tenant: Some(RelationTrial { trial: authed("trialB", "T", &seed), control: Some(authed("ctrlB2", "K", &seed)) }),
        ..Default::default()
    };
    let det = IdorDetector::new(vec![], anon()).with_cross_object(None, 3, 10, 0).with_relations(t);
    let h = harness(&base, authed("A", "A", &seed), false);
    let findings = det
        .run(&candidate(&base, "/api/acct", 1001, "GET"), &h)
        .await
        .unwrap_or_else(|e| panic!("the relation was aborted: {e}"));
    assert!(findings.iter().any(|f| f.evidence.contains("cross-tenant AUTHZ-01")), "{findings:?}");
}

/// idor-v2-1: a host that answers the page id and nothing after it ends the candidate after three
/// reads in a row without an answer, with the error (never an endless walk of the window).
#[tokio::test]
async fn three_reads_in_a_row_without_an_answer_end_the_candidate() {
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    let base = serve(move |path, who| {
        if who == "B" {
            counter.fetch_add(1, Ordering::SeqCst);
        }
        match (id_of(path), who) {
            (1001, "A") => Reply::Body(200, obj(1001, "A")),
            (1001, "B") => denied(),
            (1001, _) => unauthorized(),
            (998..=1004, "A") => Reply::Body(200, obj(id_of(path), "A")),
            (_, "B") => Reply::Close,
            (_, "anon") => unauthorized(),
            _ => not_found(),
        }
    })
    .await;
    let seed = Url::parse(&base).unwrap();
    let det = IdorDetector::new(vec![authed("B", "B", &seed)], anon()).with_cross_object(None, 3, 10, 0);
    let h = harness(&base, authed("A", "A", &seed), false);
    let result = det.run(&candidate(&base, "/api/order", 1001, "GET"), &h).await;
    assert!(result.is_err(), "no finding and a dead host: the error is returned");
    assert_eq!(hits.load(Ordering::SeqCst), 1 + 3, "the page id, then three dead reads");
    assert!(row(&det, RelationClass::PeerSameTenant).1.contains("no answer"));
}

/// idor-v2-2: a correct server refuses a foreign id with a 200 page that is the same for every
/// foreign id. It is no object: no BOLA and no lower-role finding, though the owner, the peer, the
/// trial and the control all read that page. A real leak beside it is still found.
#[tokio::test]
async fn a_200_refusal_page_is_not_a_private_object() {
    const PAGE: &str = "{\"error\":\"you may not see this record\",\"hint\":\"ask the owner of the record for access\",\"code\":\"E_FOREIGN\"}";
    let base = serve(|path, who| {
        let id = id_of(path);
        match (id, who) {
            (_, "anon") => unauthorized(),
            (1001, "A") => Reply::Body(200, obj(1001, "A")),
            (1001, _) => denied(),
            // the owner's own objects
            (998 | 1003, "A") => Reply::Body(200, obj(id, "A")),
            // the user C's own object
            (1000, "C") => Reply::Body(200, obj(1000, "C")),
            (998..=1004, "A" | "B" | "C" | "L" | "M") => Reply::Body(200, PAGE.to_string()),
            _ => not_found(),
        }
    })
    .await;
    let seed = Url::parse(&base).unwrap();
    let t = RelationTrials {
        lower_role: Some(RelationTrial { trial: authed("trialLow", "L", &seed), control: Some(authed("ctrlLow2", "M", &seed)) }),
        ..Default::default()
    };
    let det = IdorDetector::new(vec![authed("B", "B", &seed)], anon())
        .with_cross_object(Some(authed("C", "C", &seed)), 3, 10, 0)
        .with_relations(t);
    let h = harness(&base, authed("A", "A", &seed), false);
    let findings = run(&det, &h, &candidate(&base, "/api/order", 1001, "GET")).await;
    assert!(findings.is_empty(), "the refusal page is no object: {findings:?}");
}

/// idor-v2-3: an identity answered only with a 200 login page, or only with 5xx, compared nothing:
/// not assessed, for the peer, the trial identities and the owner.
#[tokio::test]
async fn an_identity_answered_only_with_a_login_page_or_a_5xx_is_not_assessed() {
    const TEXT: &str = "its login may have expired";
    let page = Reply::Body(200, "<html>Login required. Please sign in.</html>".into());
    for (name, reply) in [("login page", page), ("500", Reply::Body(500, "x".into()))] {
        // the peer and the trial identities
        for (who, class) in [("B", RelationClass::PeerSameTenant), ("T", RelationClass::CrossTenant), ("L", RelationClass::LowerRole)] {
            let r = reply.clone();
            let base = serve(move |path, w| match (id_of(path), w) {
                (_, "anon") => unauthorized(),
                (998..=1004, "A") => Reply::Body(200, obj(id_of(path), "A")),
                (_, x) if x == who => r.clone(),
                _ => not_found(),
            })
            .await;
            let seed = Url::parse(&base).unwrap();
            let t = RelationTrials {
                cross_tenant: Some(RelationTrial { trial: authed("trialB", "T", &seed), control: None }),
                lower_role: Some(RelationTrial { trial: authed("trialLow", "L", &seed), control: None }),
                ..Default::default()
            };
            let det = IdorDetector::new(vec![authed("B", "B", &seed)], anon())
                .with_cross_object(None, 3, 10, 0)
                .with_relations(t);
            let h = harness(&base, authed("A", "A", &seed), false);
            let _ = run(&det, &h, &candidate(&base, "/api/acct", 1001, "GET")).await;
            let (st, note) = row(&det, class);
            assert_eq!(st, "not_assessed", "{name} {who}: {note}");
            assert!(note.contains(TEXT), "{name} {who}: {note}");
        }
    }
    // the owner's own login page
    let base = serve(|_, who| {
        if who == "A" { Reply::Body(200, "<html>Login required. Please sign in.</html>".into()) } else { unauthorized() }
    })
    .await;
    let seed = Url::parse(&base).unwrap();
    let det = IdorDetector::new(vec![authed("B", "B", &seed)], anon());
    let h = harness(&base, authed("A", "A", &seed), false);
    let _ = run(&det, &h, &candidate(&base, "/api/doc", 1001, "GET")).await;
    let (st, note) = row(&det, RelationClass::Owner);
    assert_eq!(st, "not_assessed", "{note}");
    assert!(note.contains(TEXT), "{note}");
}

/// idor-v2-4: a control whose login works (it reads an object of its own at another leaked id)
/// confirms with its 401 or 400 at a foreign id. An unverified control's 401 or 400 still caps.
#[tokio::test]
async fn a_working_control_confirms_with_its_401_and_an_unverified_one_does_not() {
    for (name, foreign, own_object, high) in [
        ("401, alive", unauthorized(), true, true),
        ("400, alive", Reply::Body(400, "{}".into()), true, true),
        ("401, unverified", unauthorized(), false, false),
        ("400, unverified", Reply::Body(400, "{}".into()), false, false),
    ] {
        let f = foreign.clone();
        let base = serve(move |path, who| match (id_of(path), who) {
            (1001, "A") => Reply::Body(200, obj(1001, "A")),
            (1001, "anon") => unauthorized(),
            (1001, _) => denied(),
            (1002 | 1003, "A" | "B") => Reply::Body(200, obj(id_of(path), "B")),
            (1003, "C") if own_object => Reply::Body(200, obj(5003, "C")),
            (1002 | 1003, "C") => f.clone(),
            (_, "anon") => unauthorized(),
            _ => not_found(),
        })
        .await;
        let seed = Url::parse(&base).unwrap();
        let det = IdorDetector::new(vec![authed("B", "B", &seed)], anon())
            .with_cross_object(Some(authed("C", "C", &seed)), 3, 10, 0);
        let h = harness(&base, authed("A", "A", &seed), false);
        let findings = run(&det, &h, &candidate(&base, "/api/order", 1001, "GET")).await;
        assert_eq!(findings.len(), 1, "{name}: {findings:?}");
        let f = &findings[0];
        if high {
            assert_eq!(f.severity, Severity::High, "{name}: {}", f.evidence);
            assert!(!f.evidence.contains("without control check"), "{name}: the 401 id is confirmed too: {}", f.evidence);
        } else {
            assert_eq!(f.severity, Severity::Medium, "{name}: {}", f.evidence);
            assert!(f.evidence.contains("control gave no usable answer"), "{name}: {}", f.evidence);
        }
    }
}

/// idor-v2-4 for ctrlB2: it reads an object of its own (tenant b) at one id and gets 401 at the
/// others: a working login, so the 401s are refusals.
#[tokio::test]
async fn a_working_tenant_control_confirms_with_its_401() {
    for (own, expect_note) in [(true, false), (false, true)] {
        let base = serve(move |path, who| match (id_of(path), who) {
            (_, "anon") => unauthorized(),
            (1003, "K") if own => Reply::Body(200, tenant_obj("b", 1003)),
            (998..=1004, "K") => unauthorized(),
            (998..=1004, "A" | "T") => Reply::Body(200, tenant_obj("a", id_of(path))),
            _ => not_found(),
        })
        .await;
        let seed = Url::parse(&base).unwrap();
        let t = RelationTrials {
            cross_tenant: Some(RelationTrial { trial: authed("trialB", "T", &seed), control: Some(authed("ctrlB2", "K", &seed)) }),
            ..Default::default()
        };
        let det = IdorDetector::new(vec![], anon()).with_cross_object(None, 3, 10, 0).with_relations(t);
        let h = harness(&base, authed("A", "A", &seed), false);
        let findings = run(&det, &h, &candidate(&base, "/api/acct", 1001, "GET")).await;
        let f = findings.iter().find(|f| f.evidence.contains("cross-tenant AUTHZ-01")).unwrap_or_else(|| panic!("{findings:?}"));
        assert_eq!(f.evidence.contains("no usable"), expect_note, "own={own}: {}", f.evidence);
        if !expect_note {
            assert_eq!(f.severity, Severity::High, "{}", f.evidence);
        }
    }
}

/// idor-v2-5: the same-object pass consults userC. userC reads the same object: shared, no finding.
/// userC refused: High/Firm. userC throttled: Medium with the note. No userC: the finding stays and
/// says that personalization was not excluded.
#[tokio::test]
async fn the_same_object_pass_consults_user_c() {
    for (name, c, expect) in [
        ("same object", Some(Reply::Body(200, obj(1001, "A"))), None),
        ("refused", Some(denied()), Some((Severity::High, "anonymous status 401"))),
        ("throttled", Some(Reply::Body(429, "x".into())), Some((Severity::Medium, "userC check not made"))),
        ("no userC", None, Some((Severity::High, "personalization not excluded"))),
    ] {
        let cc = c.clone();
        let base = serve(move |path, who| match (id_of(path) == 1001, who) {
            (true, "A" | "B") => Reply::Body(200, obj(1001, "A")),
            (true, "C") => cc.clone().unwrap(),
            (true, "anon") => unauthorized(),
            _ => not_found(),
        })
        .await;
        let seed = Url::parse(&base).unwrap();
        let mut det = IdorDetector::new(vec![authed("B", "B", &seed)], anon());
        if c.is_some() {
            det = det.with_cross_object(Some(authed("C", "C", &seed)), 3, 10, 0);
        }
        let h = harness(&base, authed("A", "A", &seed), false);
        let findings = run(&det, &h, &candidate(&base, "/api/doc", 1001, "GET")).await;
        match expect {
            None => assert!(findings.is_empty(), "{name}: {findings:?}"),
            Some((sev, text)) => {
                assert_eq!(findings.len(), 1, "{name}: {findings:?}");
                assert_eq!(findings[0].severity, sev, "{name}: {}", findings[0].evidence);
                assert!(findings[0].evidence.contains(text), "{name}: {}", findings[0].evidence);
            }
        }
    }
}

/// idor-v2-6: the window of an endpoint whose pair is already reported in full is not read again.
#[tokio::test]
async fn a_window_of_an_already_reported_pair_is_not_read() {
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    let base = serve(move |path, who| {
        counter.fetch_add(1, Ordering::SeqCst);
        match (id_of(path), who) {
            (_, "anon") => unauthorized(),
            (998..=1012, "A" | "B") => Reply::Body(200, obj(id_of(path), "A")),
            _ => not_found(),
        }
    })
    .await;
    let seed = Url::parse(&base).unwrap();
    let det = IdorDetector::new(vec![authed("B", "B", &seed)], anon()).with_cross_object(None, 3, 10, 0);
    let h = harness(&base, authed("A", "A", &seed), false);
    let first = run(&det, &h, &candidate(&base, "/api/doc", 1001, "GET")).await;
    assert_eq!(first.len(), 1, "{first:?}");
    let before = hits.load(Ordering::SeqCst);
    let second = run(&det, &h, &candidate(&base, "/api/doc", 1009, "GET")).await;
    assert!(second.is_empty(), "{second:?}");
    // the same-object reads of the owner, the anonymous identity and the peer, nothing else
    assert_eq!(hits.load(Ordering::SeqCst) - before, 3);
}

/// idor-v2-7: a long path does not cut the ids out of the evidence.
#[tokio::test]
async fn a_long_endpoint_path_keeps_the_ids_in_the_evidence() {
    let prefix = format!("/api/{}", "segment".repeat(22));
    let p = prefix.clone();
    let base = serve(move |path, who| match (path.starts_with(&p), id_of(path), who) {
        (true, 1001, "A") => Reply::Body(200, obj(1001, "A")),
        (true, 1001, "anon") => unauthorized(),
        (true, 1001, _) => denied(),
        (true, 1002, "A" | "B") => Reply::Body(200, obj(1002, "B")),
        (true, 1002, "C") => denied(),
        (_, _, "anon") => unauthorized(),
        _ => not_found(),
    })
    .await;
    let seed = Url::parse(&base).unwrap();
    let det = IdorDetector::new(vec![authed("B", "B", &seed)], anon())
        .with_cross_object(Some(authed("C", "C", &seed)), 3, 10, 0);
    let h = harness(&base, authed("A", "A", &seed), false);
    let findings = run(&det, &h, &candidate(&base, &prefix, 1001, "GET")).await;
    assert_eq!(findings.len(), 1, "{findings:?}");
    let e = &findings[0].evidence;
    assert!(e.contains("id[1002]") && e.contains("similarity"), "{e}");
}

// ── idor-v2-10: one test per guard whose mutation no test caught ────────────────

/// Twenty tokens of one object `n` and one extra: two such bodies of different ids share nothing.
fn words(n: u64, extra: &str) -> String {
    let w: Vec<String> = (0..20).map(|i| format!("p{n}x{i}")).collect();
    format!("{{\"d\":\"{} {extra}\"}}", w.join(" "))
}

/// A page that is 0.91 alike for every id: 20 common tokens and one of its own.
fn template_page(id: u64) -> String {
    let w: Vec<String> = (0..20).map(|i| format!("common{i}")).collect();
    format!("{{\"d\":\"{} own{id}\"}}", w.join(" "))
}

/// m08, guard (c): one page for every id, alike but not byte-alike (so the refusal-page rule does not
/// apply): nothing is reported, although the peer reads the same page and userC is refused.
#[tokio::test]
async fn guard_c_one_template_for_every_id_suppresses_the_window() {
    let base = serve(|path, who| match (id_of(path), who) {
        (1001, "A") => Reply::Body(200, obj(1001, "A")),
        (1001, "anon") => unauthorized(),
        (1001, _) => denied(),
        (_, "anon") => unauthorized(),
        (998..=1004, "A" | "B") => Reply::Body(200, template_page(id_of(path))),
        (998..=1004, "C") => denied(),
        _ => not_found(),
    })
    .await;
    let seed = Url::parse(&base).unwrap();
    let det = IdorDetector::new(vec![authed("B", "B", &seed)], anon())
        .with_cross_object(Some(authed("C", "C", &seed)), 3, 10, 0);
    let h = harness(&base, authed("A", "A", &seed), false);
    let findings = run(&det, &h, &candidate(&base, "/api/order", 1001, "GET")).await;
    assert!(findings.is_empty(), "{findings:?}");
}

/// m09, the per-id public guard of the sibling pass: the anonymous read gets the same object as the
/// owner at every id: public, no finding.
#[tokio::test]
async fn the_public_guard_of_the_sibling_pass_suppresses_a_public_object() {
    let base = serve(|path, who| match (id_of(path), who) {
        (998..=1004, "A" | "B" | "anon") => Reply::Body(200, words(id_of(path), "")),
        (998..=1004, "C") => denied(),
        _ => not_found(),
    })
    .await;
    let seed = Url::parse(&base).unwrap();
    let det = IdorDetector::new(vec![authed("B", "B", &seed)], anon())
        .with_cross_object(Some(authed("C", "C", &seed)), 3, 10, 0);
    let h = harness(&base, authed("A", "A", &seed), false);
    // the same-object pass has its own public guard; the page id is read as a public object too
    let findings = run(&det, &h, &candidate(&base, "/api/order", 1001, "GET")).await;
    assert!(findings.is_empty(), "{findings:?}");
}

/// m15, the public guard of `owner_fingerprints`: the trial reads the same objects as the owner, and
/// so does the anonymous identity: public, so no cross-tenant finding.
#[tokio::test]
async fn the_public_guard_of_the_fingerprints_suppresses_a_public_trial_read() {
    let base = serve(|path, who| match (id_of(path), who) {
        (998..=1004, "A" | "T" | "anon") => Reply::Body(200, tenant_obj("a", id_of(path))),
        _ => not_found(),
    })
    .await;
    let seed = Url::parse(&base).unwrap();
    let t = RelationTrials {
        cross_tenant: Some(RelationTrial { trial: authed("trialB", "T", &seed), control: None }),
        ..Default::default()
    };
    let det = IdorDetector::new(vec![], anon()).with_cross_object(None, 3, 10, 0).with_relations(t);
    let h = harness(&base, authed("A", "A", &seed), false);
    let findings = run(&det, &h, &candidate(&base, "/api/acct", 1001, "GET")).await;
    assert!(!findings.iter().any(|f| f.evidence.contains("cross-tenant AUTHZ-01")), "{findings:?}");
}

/// m13: score and confidence come from the checked ids. Id 1002 is checked and 0.91 alike (so
/// Tentative), id 1003 is unchecked (its anonymous read is throttled) and identical (1.0).
#[tokio::test]
async fn the_score_comes_from_the_checked_ids_only() {
    let base = serve(|path, who| match (id_of(path), who) {
        (1003, "anon") => anon_reply(429),
        (_, "anon") => unauthorized(),
        (1001, "A") => Reply::Body(200, obj(1001, "A")),
        (1001, _) => denied(),
        (1002, "A") => Reply::Body(200, words(1002, "")),
        (1002, "B") => Reply::Body(200, words(1002, "").replace("p1002x0 ", "")),
        (1003, "A" | "B") => Reply::Body(200, words(1003, "")),
        (1002 | 1003, "C") => denied(),
        _ => not_found(),
    })
    .await;
    let seed = Url::parse(&base).unwrap();
    let det = IdorDetector::new(vec![authed("B", "B", &seed)], anon())
        .with_cross_object(Some(authed("C", "C", &seed)), 3, 10, 0);
    let h = harness(&base, authed("A", "A", &seed), false);
    let findings = run(&det, &h, &candidate(&base, "/api/order", 1001, "GET")).await;
    assert_eq!(findings.len(), 1, "{findings:?}");
    let f = &findings[0];
    assert_eq!((f.severity, f.confidence), (Severity::High, Confidence::Tentative), "{}", f.evidence);
    assert!(f.evidence.ends_with("public check not made (1 id)"), "{}", f.evidence);
}

/// m16: the revocation control needs the anonymous denial too: the revoked session is denied, but
/// the anonymous read is throttled where it is denied: inconclusive, no finding.
#[tokio::test]
async fn a_revoked_denial_without_an_anonymous_denial_proves_nothing() {
    let base = serve(|path, who| match (id_of(path), who) {
        (_, "anon") => anon_reply(429),
        (1002, "R") => denied(),
        (998..=1004, "A" | "R") => Reply::Body(200, obj(id_of(path), "A")),
        _ => not_found(),
    })
    .await;
    let seed = Url::parse(&base).unwrap();
    let det = trial_det(&seed, "revoked");
    let h = harness(&base, authed("A", "A", &seed), false);
    let findings = run(&det, &h, &candidate(&base, "/api/acct", 1001, "GET")).await;
    assert!(!findings.iter().any(|f| f.evidence.contains("lifecycle AUTHZ-03")), "{findings:?}");
}

/// m18: VALIDATED needs two tenant namespaces in the window.
#[tokio::test]
async fn validated_needs_two_tenant_namespaces() {
    for (two, kind) in [(false, "suspicious_access_differential"), (true, "security_boundary_violation_validated")] {
        let base = serve(move |path, who| match (id_of(path), who) {
            (_, "anon") => unauthorized(),
            (1003, "K") if two => Reply::Body(200, tenant_obj("b", 1003)),
            (998..=1004, "K") => denied(),
            (998..=1004, "A" | "T") => Reply::Body(200, tenant_obj("a", id_of(path))),
            _ => not_found(),
        })
        .await;
        let seed = Url::parse(&base).unwrap();
        let t = RelationTrials {
            cross_tenant: Some(RelationTrial { trial: authed("trialB", "T", &seed), control: Some(authed("ctrlB2", "K", &seed)) }),
            ..Default::default()
        };
        let det = IdorDetector::new(vec![], anon()).with_cross_object(None, 3, 10, 0).with_relations(t);
        let h = harness(&base, authed("A", "A", &seed), false);
        let findings = run(&det, &h, &candidate(&base, "/api/acct", 1001, "GET")).await;
        let f = findings.iter().find(|f| f.evidence.contains("cross-tenant AUTHZ-01")).unwrap_or_else(|| panic!("{findings:?}"));
        assert_eq!(f.kind, kind, "{}", f.evidence);
    }
}

/// m20: a peer's 403 is a refusal even when its page holds the owner's text: not an object.
#[tokio::test]
async fn a_peer_403_page_is_not_compared_as_an_object() {
    let base = serve(|path, who| match (id_of(path), who) {
        (_, "anon") => unauthorized(),
        (1001, "A") => Reply::Body(200, obj(1001, "A")),
        (1001, _) => denied(),
        (1002, "A") => Reply::Body(200, obj(1002, "B")),
        (1002, "B") => Reply::Body(403, obj(1002, "B")),
        (1002, "C") => denied(),
        _ => not_found(),
    })
    .await;
    let seed = Url::parse(&base).unwrap();
    let det = IdorDetector::new(vec![authed("B", "B", &seed)], anon())
        .with_cross_object(Some(authed("C", "C", &seed)), 3, 10, 0);
    let h = harness(&base, authed("A", "A", &seed), false);
    let findings = run(&det, &h, &candidate(&base, "/api/order", 1001, "GET")).await;
    assert!(findings.is_empty(), "{findings:?}");
}

/// m23: the request of a cross-object finding is the READER's read of a leaked id. The reader
/// sends its credential in `Authorization`; the peer here sends it through a plain extra header,
/// which the request snapshot does not show, so the snapshot tells whose request it is.
#[tokio::test]
async fn the_shown_request_is_the_readers_read_of_a_leaked_id() {
    let base = serve(|path, who| match (id_of(path), who) {
        (_, "anon") => unauthorized(),
        (1001, "A") => Reply::Body(200, obj(1001, "A")),
        (1001, _) => denied(),
        (1002, "A" | "B") => Reply::Body(200, obj(1002, "B")),
        (1002, "C") => denied(),
        _ => not_found(),
    })
    .await;
    let seed = Url::parse(&base).unwrap();
    let mut extra = reqwest::header::HeaderMap::new();
    extra.insert("authorization", "Bearer B".parse().unwrap());
    let peer = Arc::new({
        let mut id = Identity::authenticated("B", Auth::None, AuthScope::new(&seed), extra, None).unwrap();
        id.client = client(WHOLE_MS);
        id
    });
    let det = IdorDetector::new(vec![peer], anon()).with_cross_object(Some(authed("C", "C", &seed)), 3, 10, 0);
    let h = harness(&base, authed("A", "A", &seed), false);
    let findings = run(&det, &h, &candidate(&base, "/api/order", 1001, "GET")).await;
    assert_eq!(findings.len(), 1, "{findings:?}");
    let r = &findings[0].request;
    assert!(r.url.ends_with("/1002"), "a leaked id: {}", r.url);
    assert!(r.headers.iter().any(|(k, _)| k == "Authorization"), "the reader's request: {:?}", r.headers);
}


// ── idor-v2-8 (idor-curl-header): the curl line names the real credential header and the identity ──

/// An identity with the given `auth` and extra (headers-file) headers.
fn identity_with(label: &str, auth: Auth, extra: &[(&str, &str)], seed: &Url) -> Arc<Identity> {
    let mut map = reqwest::header::HeaderMap::new();
    for (k, v) in extra {
        map.insert(reqwest::header::HeaderName::from_bytes(k.as_bytes()).unwrap(), v.parse().unwrap());
    }
    let mut id = Identity::authenticated(label, auth, AuthScope::new(seed), map, None).unwrap();
    id.client = client(WHOLE_MS);
    Arc::new(id)
}

/// The same object for owner A and peer B; every other id is absent.
async fn same_object_server() -> String {
    serve(|path, who| match (id_of(path), who) {
        (1001, "A" | "B") => Reply::Body(200, obj(1001, "A")),
        (_, "anon") => unauthorized(),
        _ => not_found(),
    })
    .await
}

/// A same-object finding of a peer with an API key shows the key's header name, never `Authorization`,
/// the value stays REDACTED, and the line names the peer: its credential reproduces the leak.
#[tokio::test]
async fn the_curl_line_of_a_peer_with_an_api_key_names_its_header_and_the_peer() {
    let base = same_object_server().await;
    let seed = Url::parse(&base).unwrap();
    let key = Auth::ApiKey { header: "X-Api-Key".into(), value: "B".into() };
    let peer = identity_with("peer-b", key, &[("X-Session", "hdr-secret-value")], &seed);
    let det = IdorDetector::new(vec![peer], anon());
    let h = harness(&base, authed("A", "A", &seed), false);
    let findings = run(&det, &h, &candidate(&base, "/api/doc", 1001, "GET")).await;
    assert_eq!(findings.len(), 1, "{findings:?}");
    let r = &findings[0].request;
    assert!(r.curl.contains("-H 'X-Api-Key: REDACTED'"), "{}", r.curl);
    // a headers file keeps no case: the name is shown as the header map holds it
    assert!(r.curl.contains("-H 'x-session: REDACTED'"), "headers-file header: {}", r.curl);
    assert!(!r.curl.contains("Authorization"), "{}", r.curl);
    assert!(!r.curl.contains("hdr-secret-value") && !r.headers.iter().any(|(_, v)| v == "hdr-secret-value" || v == "B"), "{r:?}");
    assert!(r.curl.ends_with(" # reproduce with identity 'peer-b'"), "{}", r.curl);
}

/// An imported or form session travels as a cookie: the request shown for it names `Cookie`.
#[tokio::test]
async fn the_request_of_a_cookie_session_shows_cookie() {
    let base = same_object_server().await;
    let seed = Url::parse(&base).unwrap();
    let h = harness(&base, authed("A", "A", &seed), false);
    let peer = identity_with("peer-b", Auth::ImportedSession, &[], &seed);
    let r: ReproducibleRequest = h.replay_as(&peer, &candidate(&base, "/api/doc", 1001, "GET")).await.unwrap().request;
    assert!(r.curl.contains("-H 'Cookie: REDACTED'"), "{}", r.curl);
    assert!(!r.curl.contains("Authorization"), "{}", r.curl);
}

/// A cross-object finding shows the READER's header and names the reader, not the peer.
#[tokio::test]
async fn a_cross_object_curl_line_names_the_reader_and_its_header() {
    let base = serve(|path, who| match (id_of(path), who) {
        (_, "anon") => unauthorized(),
        (1001, "A") => Reply::Body(200, obj(1001, "A")),
        (1001, _) => denied(),
        (1002, "A" | "B") => Reply::Body(200, obj(1002, "B")),
        (1002, "C") => denied(),
        _ => not_found(),
    })
    .await;
    let seed = Url::parse(&base).unwrap();
    let owner = identity_with("owner-a", Auth::ApiKey { header: "X-Api-Key".into(), value: "A".into() }, &[], &seed);
    let det = IdorDetector::new(vec![authed("B", "B", &seed)], anon()).with_cross_object(Some(authed("C", "C", &seed)), 3, 10, 0);
    let h = harness(&base, owner, false);
    let findings = run(&det, &h, &candidate(&base, "/api/order", 1001, "GET")).await;
    assert_eq!(findings.len(), 1, "{findings:?}");
    let r = &findings[0].request;
    assert!(r.url.ends_with("/1002"), "{}", r.url);
    assert!(r.curl.contains("-H 'X-Api-Key: REDACTED'") && !r.curl.contains("Authorization"), "{}", r.curl);
    assert!(r.curl.ends_with(" # reproduce with identity 'owner-a'"), "{}", r.curl);
}

/// Basic, Bearer, Digest and OAuth2 stay `Authorization`; the anonymous identity shows none.
#[tokio::test]
async fn bearer_stays_authorization_and_the_label_cannot_break_the_line() {
    let base = same_object_server().await;
    let seed = Url::parse(&base).unwrap();
    let det = IdorDetector::new(vec![authed("it's B\nx", "B", &seed)], anon());
    let h = harness(&base, authed("A", "A", &seed), false);
    let findings = run(&det, &h, &candidate(&base, "/api/doc", 1001, "GET")).await;
    assert_eq!(findings.len(), 1, "{findings:?}");
    let c = &findings[0].request.curl;
    assert!(c.contains("-H 'Authorization: REDACTED'") && !c.contains("Bearer"), "{c}");
    assert_eq!(c.lines().count(), 1, "one line: {c}");
}
