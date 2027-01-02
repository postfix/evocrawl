//! What the business-rule tests and the JWT test send to the target (task `write-safety`).
//!
//! The fixture records every request. The tests check what is sent (and what is not), not how a
//! detector reaches the decision.

#![cfg(any(feature = "bizlogic", feature = "authvuln"))]

use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::time::Duration;

use parking_lot::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;

use evocrawl::detect::Detector;
use evocrawl::detect::harness::{Harness, Identity, ScanConfig};
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::scope::Scope;

/// One request as the server saw it.
#[derive(Clone, Debug)]
struct Seen {
    // read only by the business-rule tests
    #[cfg(feature = "bizlogic")]
    method: String,
    #[cfg(feature = "bizlogic")]
    target: String,
    // read only by the JWT test (the token must not reach a foreign origin)
    #[cfg(feature = "authvuln")]
    authorization: Option<String>,
    #[cfg(feature = "bizlogic")]
    body: String,
}

type Log = Arc<Mutex<Vec<Seen>>>;

/// A server that answers 200 with a JSON echo of the target and records each request.
#[cfg(feature = "bizlogic")]
async fn recorder() -> (String, Log) {
    recorder_with(false).await
}

/// With `need_auth` a request without an `Authorization` header gets 401.
async fn recorder_with(need_auth: bool) -> (String, Log) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let log: Log = Arc::new(Mutex::new(Vec::new()));
    let seen = log.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else { return };
            let seen = seen.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                let mut data = Vec::new();
                loop {
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    data.extend_from_slice(&buf[..n]);
                    if let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&data[..end]).into_owned();
                        let len: usize = head
                            .lines()
                            .find_map(|l| l.split_once(':').filter(|(k, _)| k.eq_ignore_ascii_case("content-length")).map(|(_, v)| v.trim().parse().unwrap_or(0)))
                            .unwrap_or(0);
                        if data.len() >= end + 4 + len {
                            let mut first = head.lines().next().unwrap_or("").split_whitespace();
                            let method = first.next().unwrap_or("").to_string();
                            let target = first.next().unwrap_or("").to_string();
                            let authorization = head.lines().find_map(|l| l.split_once(':').filter(|(k, _)| k.eq_ignore_ascii_case("authorization")).map(|(_, v)| v.trim().to_string()));
                            let body = String::from_utf8_lossy(&data[end + 4..end + 4 + len]).into_owned();
                            let reply = format!("{{\"echo\":{:?}}}", format!("{target}{body}"));
                            let code = if need_auth && authorization.is_none() { "401 Unauthorized" } else { "200 OK" };
                            #[cfg(not(feature = "bizlogic"))]
                            let _ = (&method, &target, &body);
                            seen.lock().push(Seen {
                                #[cfg(feature = "bizlogic")]
                                method,
                                #[cfg(feature = "bizlogic")]
                                target,
                                #[cfg(feature = "authvuln")]
                                authorization,
                                #[cfg(feature = "bizlogic")]
                                body,
                            });
                            let _ = s
                                .write_all(format!("HTTP/1.1 {code}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}", reply.len()).as_bytes())
                                .await;
                            return;
                        }
                    }
                }
            });
        }
    });
    (base, log)
}

fn harness(base: &str, extra_hosts: &[String], allow_destructive: bool, owner: Arc<Identity>) -> Harness {
    let seed = Url::parse(base).unwrap();
    Harness {
        config: Arc::new(ScanConfig {
            scope: Scope::new(&seed, extra_hosts, &[], &[]),
            allow_destructive,
            destructive_blocklist: evocrawl::destructive::default_blocklist(),
            rate_limiter: HostRateLimiter::new(0),
            budget: Arc::new(AtomicUsize::new(10_000)),
            budget_max: 10_000,
        }),
        identity: owner,
    }
}

fn anon() -> Arc<Identity> {
    Arc::new(Identity::anonymous().unwrap())
}

#[cfg(feature = "bizlogic")]
/// Run every candidate of `det` for `surface`, one after the other.
async fn run_all(det: &dyn Detector, surface: &evocrawl::report::AttackSurface, h: &Harness) {
    for c in det.candidates(surface) {
        det.run(&c, h).await.unwrap();
    }
}

// ── The business-rule detectors ─────────────────────────────────────────────────

#[cfg(feature = "bizlogic")]
mod biz {
    use super::*;
    use evocrawl::capability::CapabilityStatus;
    use evocrawl::crawl::StopReason;
    use evocrawl::detect::bizlogic::{EnumRoleDetector, NonNegativeDetector, NumericBoundsDetector};
    use evocrawl::detect::candidate::Locus;
    use evocrawl::report::AttackSurface;
    use evocrawl::surface::{DeclaredInvariant, InvariantKind, InvariantSource, RestOperation, RestParam};

    pub fn op(server: &str, method: &str, path: &str, query: &[&str], body: bool) -> RestOperation {
        RestOperation {
            method: method.into(),
            path: path.into(),
            server: server.into(),
            params: query.iter().map(|n| RestParam { name: (*n).into(), location: "query".into(), required: false }).collect(),
            has_request_body: body,
            request_body_media_types: vec![],
            security: vec![],
            provenance: vec!["observed".into()],
            reachable: true,
            mutating: method != "GET",
            request_body_schema: None,
            answer_fields: Default::default(),
        }
    }

    pub fn inv(method: &str, path: &str, field: &str, kind: InvariantKind, source: InvariantSource, constraint: serde_json::Value) -> DeclaredInvariant {
        DeclaredInvariant { method: method.into(), path: path.into(), server: String::new(), field: field.into(), kind, source, constraint }
    }

    pub fn surface(base: &str, ops: Vec<RestOperation>, invs: Vec<DeclaredInvariant>) -> AttackSurface {
        AttackSurface {
            seed: base.to_string(),
            stopped_reason: StopReason::Completed,
            pages: vec![],
            forms: vec![],
            endpoints: vec![],
            discovered_endpoints: vec![],
            evo: Default::default(),
            evo_fidelity: None,
            target_revision: Default::default(),
            rest_operations: ops,
            graphql_operations: vec![],
            ws_endpoints: vec![],
            soap_operations: vec![],
            grpcweb_endpoints: vec![],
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

    /// The values of query parameter `name` in the recorded requests, in order.
    pub fn sent_values(log: &Log, name: &str) -> Vec<String> {
        log.lock()
            .iter()
            .filter_map(|s| {
                let url = Url::parse(&format!("http://h{}", s.target)).ok()?;
                url.query_pairs().find(|(k, _)| k == name).map(|(_, v)| v.into_owned())
            })
            .collect()
    }

    async fn enum_run(allowed: serde_json::Value) -> (Log, EnumRoleDetector) {
        let (base, log) = recorder().await;
        let det = EnumRoleDetector::default();
        let s = surface(
            &base,
            vec![op(&base, "GET", "/api/items", &["state"], false)],
            vec![inv("GET", "/api/items", "state", InvariantKind::EnumOrRole, InvariantSource::Declared, serde_json::json!({ "allowed": allowed }))],
        );
        let h = harness(&base, &[], false, anon());
        run_all(&det, &s, &h).await;
        (log, det)
    }

    // security-v6-30 (a)

    #[tokio::test]
    async fn an_enum_sends_the_first_allowed_value_without_a_blocked_word() {
        let (log, _) = enum_run(serde_json::json!(["delete", "open"])).await;
        let values = sent_values(&log, "state");
        assert!(!values.is_empty());
        assert!(values.iter().all(|v| v != "delete"), "a blocked value was sent: {values:?}");
        assert!(values.contains(&"open".to_string()), "{values:?}");
    }

    #[tokio::test]
    async fn an_enum_with_only_blocked_values_sends_nothing_and_is_counted() {
        for allowed in [serde_json::json!(["delete"]), serde_json::json!(["%64elete"]), serde_json::json!(["Remove", "DESTROY"])] {
            let (log, det) = enum_run(allowed.clone()).await;
            assert!(log.lock().is_empty(), "{allowed}: sent {:?}", log.lock());
            let row = &det.family_coverage()[0];
            assert_eq!(row.status, CapabilityStatus::PolicyBlocked, "{allowed}: {row:?}");
            assert!(row.note.contains("blocked word"), "{allowed}: {}", row.note);
        }
    }

    #[tokio::test]
    async fn a_role_name_with_a_blocked_word_is_not_sent() {
        let (base, log) = recorder().await;
        let others = vec![anon()];
        let det = EnumRoleDetector::new(others);
        let s = surface(
            &base,
            vec![op(&base, "GET", "/api/me", &["role"], false)],
            vec![inv("GET", "/api/me", "role", InvariantKind::EnumOrRole, InvariantSource::Declared, serde_json::json!({ "roles": ["delete", "viewer"] }))],
        );
        run_all(&det, &s, &harness(&base, &[], false, anon())).await;
        let values = sent_values(&log, "role");
        assert!(!values.is_empty());
        assert!(values.iter().all(|v| v != "delete"), "{values:?}");
    }

    // security-v6-40

    #[tokio::test]
    async fn a_field_name_with_a_quote_gives_valid_json_in_every_body() {
        let name = "a\"b";
        let (base, _) = recorder().await;
        let ops = vec![op(&base, "POST", "/api/x", &[], true)];
        let dets: Vec<(Box<dyn Detector>, AttackSurface)> = vec![
            (
                Box::new(EnumRoleDetector::default()),
                surface(&base, ops.clone(), vec![inv("POST", "/api/x", &format!("body.{name}"), InvariantKind::EnumOrRole, InvariantSource::Declared, serde_json::json!({"allowed": ["a"]}))]),
            ),
            (
                Box::new(NumericBoundsDetector::new()),
                surface(&base, ops.clone(), vec![inv("POST", "/api/x", &format!("body.{name}"), InvariantKind::NumericBounds, InvariantSource::Declared, serde_json::json!({"min": "1", "max": "9"}))]),
            ),
            (
                Box::new(NonNegativeDetector::new()),
                surface(&base, ops.clone(), vec![inv("POST", "/api/x", &format!("body.{name}"), InvariantKind::NonNegative, InvariantSource::Declared, serde_json::json!({}))]),
            ),
        ];
        for (det, s) in dets {
            let cands = det.candidates(&s);
            assert_eq!(cands.len(), 1, "{}", det.name());
            let Locus::JsonBody { base, path } = &cands[0].locus else { panic!("{}: not a JSON body locus", det.name()) };
            let parsed: serde_json::Value = serde_json::from_str(base).unwrap_or_else(|e| panic!("{}: {base}: {e}", det.name()));
            assert!(parsed.get(name).is_some(), "{}: {base}", det.name());
            assert_eq!(path, &vec![name.to_string()]);
        }
    }

    // numeric bounds: the valid value

    async fn bounds_run(constraint: serde_json::Value) -> (Log, NumericBoundsDetector) {
        let (base, log) = recorder().await;
        let det = NumericBoundsDetector::new();
        let s = surface(
            &base,
            vec![op(&base, "GET", "/api/q", &["qty"], false)],
            vec![inv("GET", "/api/q", "qty", InvariantKind::NumericBounds, InvariantSource::Declared, constraint)],
        );
        run_all(&det, &s, &harness(&base, &[], false, anon())).await;
        (log, det)
    }

    #[tokio::test]
    async fn the_valid_value_is_1_moved_to_the_nearest_end_of_the_range() {
        for (constraint, valid) in [
            (serde_json::json!({"min": "1", "max": "1000000"}), "1"),
            (serde_json::json!({"min": "500", "max": "900"}), "500"),
            (serde_json::json!({"min": "-20", "max": "-10"}), "-10"),
            (serde_json::json!({"exclusiveMin": "0"}), "1"),
            (serde_json::json!({"exclusiveMin": "499", "max": "900"}), "500"),
            (serde_json::json!({"min": "0", "exclusiveMax": "1000"}), "1"),
            (serde_json::json!({"exclusiveMax": "1"}), "0"),
            (serde_json::json!({"min": "5"}), "5"),
            (serde_json::json!({"max": "0"}), "0"),
        ] {
            let (log, _) = bounds_run(constraint.clone()).await;
            let sent = sent_values(&log, "qty");
            assert!(!sent.is_empty(), "{constraint}: nothing sent");
            // The first two requests are the two baselines: both carry the valid value.
            assert_eq!(&sent[..2], &[valid.to_string(), valid.to_string()], "{constraint}: {sent:?}");
        }
    }

    #[tokio::test]
    async fn a_range_without_a_valid_integer_is_not_tested_and_is_counted() {
        for constraint in [
            serde_json::json!({"min": "10", "max": "5"}),
            serde_json::json!({"exclusiveMin": "5", "exclusiveMax": "6"}),
            serde_json::json!({"exclusiveMin": "170141183460469231731687303715884105727"}),
        ] {
            let (log, det) = bounds_run(constraint.clone()).await;
            assert!(log.lock().is_empty(), "{constraint}: sent {:?}", log.lock());
            let row = &det.family_coverage()[0];
            assert_eq!(row.status, CapabilityStatus::Unassessed, "{constraint}: {row:?}");
            assert!(row.note.contains("no valid value"), "{constraint}: {}", row.note);
        }
    }

    #[tokio::test]
    async fn the_ends_of_i128_neither_panic_nor_overflow() {
        let max = i128::MAX.to_string();
        let min = i128::MIN.to_string();
        for constraint in [
            serde_json::json!({"min": min, "max": max}),
            serde_json::json!({"min": min}),
            serde_json::json!({"max": max}),
            serde_json::json!({"min": max}),
            serde_json::json!({"max": min}),
            serde_json::json!({"exclusiveMin": min, "exclusiveMax": max}),
            serde_json::json!({"min": max, "max": min}),
        ] {
            let (log, _) = bounds_run(constraint.clone()).await;
            // Whatever is sent is a decimal integer: no wrap-around text.
            for v in sent_values(&log, "qty") {
                assert!(v.parse::<i128>().is_ok(), "{constraint}: {v}");
            }
        }
    }

    // security-v6-32, the part without a loss

    #[tokio::test]
    async fn a_payment_address_is_seen_whole_server_and_path() {
        let (base, log) = recorder().await;
        let det = NonNegativeDetector::new();
        // The server holds the word, the path is "/": the whole address is `/payment/`.
        let server = format!("{base}/payment");
        let s = surface(
            &base,
            vec![op(&server, "POST", "/", &[], true)],
            vec![inv("POST", "/", "amount", InvariantKind::NonNegative, InvariantSource::SpecDerived, serde_json::json!({}))],
        );
        run_all(&det, &s, &harness(&base, &[], true, anon())).await;
        assert!(log.lock().is_empty(), "a money-moving address was probed: {:?}", log.lock());
        assert_eq!(det.family_coverage()[0].status, CapabilityStatus::PolicyBlocked);
    }

    #[tokio::test]
    async fn a_payment_host_name_does_not_count() {
        let (base, log) = recorder().await;
        let det = NonNegativeDetector::new();
        // Same listener, reached under a host name that holds the word.
        let port = Url::parse(&base).unwrap().port().unwrap();
        let server = format!("http://payment.localhost:{port}");
        let s = surface(
            &base,
            vec![op(&server, "POST", "/items", &[], true)],
            vec![inv("POST", "/items", "amount", InvariantKind::NonNegative, InvariantSource::SpecDerived, serde_json::json!({}))],
        );
        let h = harness(&base, &[format!("payment.localhost:{port}")], true, anon());
        run_all(&det, &s, &h).await;
        assert!(!log.lock().is_empty(), "a host name made the address money-moving");
        // What was sent is a POST with a JSON body.
        let posts: Vec<_> = log.lock().iter().filter(|r| r.method == "POST").cloned().collect();
        assert!(!posts.is_empty());
        for r in posts {
            assert!(serde_json::from_str::<serde_json::Value>(&r.body).is_ok(), "{}", r.body);
        }
    }
}

// ── Exact decimals ──────────────────────────────────────────────────────────────

/// CPU time the calling thread has used so far (Linux `schedstat`).
#[cfg(feature = "bizlogic")]
fn thread_cpu() -> Duration {
    let text = std::fs::read_to_string("/proc/thread-self/schedstat").expect("schedstat");
    Duration::from_nanos(text.split_whitespace().next().unwrap().parse().unwrap())
}

/// Two million leading zeros are read in time linear in their number: the cost is measured as CPU
/// time of this thread (a quadratic read takes minutes; the limit is far below that and far above
/// a linear read).
#[cfg(feature = "bizlogic")]
#[test]
fn a_number_of_two_million_zeros_is_read_in_small_cpu_time() {
    use evocrawl::detect::bizlogic::dec::Dec;
    let zeros = "0".repeat(2_000_000);
    for text in [format!("{zeros}7"), format!("-{zeros}7.5"), zeros.clone(), format!("0.{zeros}")] {
        let started = thread_cpu();
        let d = Dec::parse(&text);
        let used = thread_cpu() - started;
        assert!(d.is_some());
        assert!(used < Duration::from_secs(2), "{} chars took {used:?}", text.len());
    }
    assert_eq!(Dec::parse(&format!("{zeros}7")).unwrap().to_canonical_string(), "7");
}

// ── The JWT test ────────────────────────────────────────────────────────────────

#[cfg(feature = "authvuln")]
mod jwt {
    use super::*;
    use evocrawl::auth::{Auth, AuthScope};
    use evocrawl::crawl::StopReason;
    use evocrawl::detect::authvuln::jwt::JwtDetector;
    use evocrawl::report::{AttackSurface, PageEntry};

    /// A JWT-shaped token (the signature is not checked by the fixture).
    fn token() -> String {
        use base64::Engine;
        let b = |s: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s);
        format!("{}.{}.{}", b("{\"alg\":\"HS256\",\"typ\":\"JWT\"}"), b("{\"sub\":\"owner\"}"), b("real-signature-0123456789"))
    }

    fn surface(pages: &[String]) -> AttackSurface {
        AttackSurface {
            seed: pages[0].clone(),
            stopped_reason: StopReason::Completed,
            pages: pages.iter().map(|u| PageEntry { url: u.clone(), status: 200, auth_state: "bearer".into() }).collect(),
            forms: vec![],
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
        }
    }

    /// The owner's token belongs to origin A. A page on origin B (in the scan scope) must never get it.
    #[tokio::test]
    async fn the_real_token_does_not_go_to_another_origin() {
        let (base_a, log_a) = recorder_with(true).await;
        let (base_b, log_b) = recorder_with(true).await;
        let seed_a = Url::parse(&base_a).unwrap();
        let tok = token();
        let owner = Arc::new(Identity::authenticated("owner", Auth::Bearer(tok.clone()), AuthScope::new(&seed_a), Default::default(), None).unwrap());
        let b_authority = Url::parse(&base_b).unwrap();
        let b_authority = format!("{}:{}", b_authority.host_str().unwrap(), b_authority.port().unwrap());
        let h = harness(&base_a, &[b_authority], false, owner);
        let det = JwtDetector::new(Some(tok.clone()), anon());
        let s = surface(&[format!("{base_a}/api/me"), format!("{base_b}/api/me")]);
        for c in det.candidates(&s) {
            det.run(&c, &h).await.unwrap();
        }
        let real = format!("Bearer {tok}");
        assert!(log_b.lock().iter().all(|r| r.authorization.as_deref() != Some(real.as_str())), "the real token reached origin B: {:?}", log_b.lock());
        // Origin A is the owner's own: its address is still tested with the real token.
        assert!(log_a.lock().iter().any(|r| r.authorization.as_deref() == Some(real.as_str())), "the owner's origin was not tested: {:?}", log_a.lock());
        // The address that was not tested is counted.
        let row = &det.family_coverage()[0];
        assert!(row.note.contains("not tested"), "{row:?}");
        let _ = Duration::from_secs(0);
    }
}
