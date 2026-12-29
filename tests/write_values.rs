//! What the business-rule tests and the JWT test send, and how their rows count what they did not test
//! (task `write-safety-2`: write-sec-1 to write-sec-5).
//!
//! Invariants and operations are built from JSON, so a new field of either type does not break this
//! file. The fixture records every request.

#![cfg(any(feature = "bizlogic", feature = "authvuln"))]

mod common;

use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use parking_lot::Mutex;
use url::Url;

use evocrawl::capability::CapabilityStatus;
use evocrawl::crawl::StopReason;
use evocrawl::detect::Detector;
use evocrawl::detect::harness::{Harness, Identity, ScanConfig};
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::report::AttackSurface;
use evocrawl::scope::Scope;

use common::{FixtureRequest, FixtureServer};

/// `(method, path and query, body)` of each request the server saw.
type Log = Arc<Mutex<Vec<(String, String, String)>>>;

/// A server that records every request and answers `reply`. `reply` gets the request.
async fn recorder(reply: impl Fn(&FixtureRequest) -> (u16, String) + Send + Sync + 'static) -> (FixtureServer, String, Log) {
    let server = FixtureServer::new().await;
    let log: Log = Arc::new(Mutex::new(Vec::new()));
    let seen = log.clone();
    server.register_fallback(Arc::new(move |req: &FixtureRequest| {
        let target = if req.query.is_empty() { req.path.clone() } else { format!("{}?{}", req.path, req.query) };
        seen.lock().push((req.method.clone(), target, req.body.clone()));
        let (status, body) = reply(req);
        (status, "application/json".to_string(), body)
    }));
    let base = server.base_url();
    (server, base, log)
}

#[cfg(feature = "bizlogic")]
/// Answers 200 with an echo of the request: every distinct request gets a distinct answer.
fn echo(req: &FixtureRequest) -> (u16, String) {
    (200, format!("{{\"echo\":{:?}}}", format!("{} {}?{} {}", req.method, req.path, req.query, req.body)))
}

fn harness(base: &str, extra_hosts: &[String], allow_destructive: bool, owner: Arc<Identity>, budget: usize) -> Harness {
    let seed = Url::parse(base).unwrap();
    Harness {
        config: Arc::new(ScanConfig {
            scope: Scope::new(&seed, extra_hosts, &[], &[]),
            allow_destructive,
            destructive_blocklist: evocrawl::destructive::default_blocklist(),
            rate_limiter: HostRateLimiter::new(0),
            budget: Arc::new(AtomicUsize::new(budget)),
            budget_max: budget,
        }),
        identity: owner,
    }
}

fn anon() -> Arc<Identity> {
    Arc::new(Identity::anonymous().unwrap())
}

async fn run_all(det: &dyn Detector, surface: &AttackSurface, h: &Harness) {
    for c in det.candidates(surface) {
        det.run(&c, h).await.unwrap();
    }
}

fn surface(base: &str, rest_operations: serde_json::Value, declared_invariants: serde_json::Value, pages: &[String]) -> AttackSurface {
    AttackSurface {
        seed: base.to_string(),
        stopped_reason: StopReason::Completed,
        pages: pages
            .iter()
            .map(|u| evocrawl::report::PageEntry { url: u.clone(), status: 200, auth_state: "bearer".into() })
            .collect(),
        forms: vec![],
        endpoints: vec![],
        discovered_endpoints: vec![],
        evo: Default::default(),
        evo_fidelity: None,
        target_revision: Default::default(),
        #[cfg(feature = "proto")]
        rest_operations: serde_json::from_value(rest_operations).unwrap(),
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
        declared_invariants: serde_json::from_value(declared_invariants).unwrap(),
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

#[cfg(feature = "bizlogic")]
/// A REST operation as JSON. `query` are query parameter names; `body` says it has a JSON body.
fn op(server: &str, method: &str, path: &str, query: &[&str], body: bool) -> serde_json::Value {
    serde_json::json!({
        "method": method, "path": path, "server": server,
        "params": query.iter().map(|n| serde_json::json!({"name": n, "location": "query", "required": false})).collect::<Vec<_>>(),
        "has_request_body": body, "request_body_media_types": [], "security": [],
        "provenance": ["observed"], "reachable": true, "mutating": method != "GET",
        "request_body_schema": null
    })
}

#[cfg(feature = "bizlogic")]
fn inv(method: &str, path: &str, field: &str, kind: &str, source: &str, constraint: serde_json::Value) -> serde_json::Value {
    serde_json::json!({"method": method, "path": path, "field": field, "kind": kind, "source": source, "constraint": constraint})
}

#[cfg(feature = "bizlogic")]
/// The values of query parameter `name` in the recorded requests, in order.
fn sent_values(log: &Log, name: &str) -> Vec<String> {
    log.lock()
        .iter()
        .filter_map(|(_, target, _)| {
            let url = Url::parse(&format!("http://h{target}")).ok()?;
            url.query_pairs().find(|(k, _)| k == name).map(|(_, v)| v.into_owned())
        })
        .collect()
}

#[cfg(feature = "bizlogic")]
mod biz {
    use super::*;
    use evocrawl::detect::bizlogic::{EnumRoleDetector, NonNegativeDetector, NumericBoundsDetector};

    // ── write-sec-1: the valid value obeys every declared limit ─────────────────────

    async fn bounds_run(constraint: serde_json::Value) -> (Log, NumericBoundsDetector) {
        let (_server, base, log) = recorder(echo).await;
        let det = NumericBoundsDetector::new();
        let s = surface(
            &base,
            serde_json::json!([op(&base, "GET", "/api/q", &["qty"], false)]),
            serde_json::json!([inv("GET", "/api/q", "qty", "NumericBounds", "Declared", constraint)]),
            &[],
        );
        run_all(&det, &s, &harness(&base, &[], false, anon(), 10_000)).await;
        (log, det)
    }

    #[tokio::test]
    async fn the_valid_value_obeys_every_declared_limit() {
        // (rule, the value sent as the valid one)
        let rows = [
            (serde_json::json!({"min": "5.5", "max": "10"}), "6"),
            (serde_json::json!({"min": "1e3", "max": "5000"}), "1000"),
            (serde_json::json!({"min": "0", "max": "100", "multipleOf": "5"}), "0"),
            (serde_json::json!({"min": "0", "exclusiveMin": "10", "max": "100"}), "11"),
            (serde_json::json!({"min": "3", "multipleOf": "0.01"}), "3"),
            (serde_json::json!({"min": "3", "max": "100", "multipleOf": "2.5"}), "5"),
            (serde_json::json!({"min": 10.0, "max": 100.0}), "10"),
            (serde_json::json!({"exclusiveMin": "0.5"}), "1"),
            (serde_json::json!({"max": "-2.5"}), "-3"),
            (serde_json::json!({"min": "-50", "max": "50", "exclusiveMax": "0"}), "-1"),
            (serde_json::json!({"min": "0", "max": "3", "multipleOf": "5"}), "0"),
        ];
        for (constraint, valid) in rows {
            let (log, _) = bounds_run(constraint.clone()).await;
            let sent = sent_values(&log, "qty");
            assert!(sent.len() >= 2, "{constraint}: {sent:?}");
            assert_eq!(&sent[..2], &[valid.to_string(), valid.to_string()], "{constraint}: {sent:?}");
        }
    }

    #[tokio::test]
    async fn a_rule_with_no_valid_value_or_an_unreadable_limit_is_not_tested_and_is_counted() {
        for constraint in [
            serde_json::json!({"min": "1", "max": "4", "multipleOf": "5"}),
            serde_json::json!({"min": "1", "max": "10", "multipleOf": "0"}),
            serde_json::json!({"min": "1", "multipleOf": "-5"}),
            serde_json::json!({"min": "1e999999999"}),
            serde_json::json!({"min": "abc"}),
            serde_json::json!({"min": "1", "max": "oops"}),
            serde_json::json!({"min": true}),
        ] {
            let (log, det) = bounds_run(constraint.clone()).await;
            assert!(log.lock().is_empty(), "{constraint}: sent {:?}", log.lock());
            let row = &det.family_coverage()[0];
            assert_eq!(row.status, CapabilityStatus::Unassessed, "{constraint}: {row:?}");
            assert!(row.note.contains("no valid value"), "{constraint}: {}", row.note);
        }
    }

    /// 100,000 random rules against a brute-force search over whole numbers (limits in hundredths, so
    /// every comparison is exact integer arithmetic). Replay: the seed is fixed; change `SEED` to vary.
    #[test]
    fn plan_bounds_agrees_with_a_brute_force_search_on_100000_random_rules() {
        use evocrawl::detect::bizlogic::numeric_bounds::{plan_bounds, BoundsPlan};
        const SEED: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut state = SEED;
        let mut next = move |n: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % n
        };
        // A limit in hundredths as text; sometimes in exponent form (`3e1` for 30).
        let text = |h: i64, roll: u64| -> String {
            if h != 0 && h % 1000 == 0 && roll.is_multiple_of(3) {
                return format!("{}e1", h / 1000); // h hundredths = h/100 units; h/1000 tens
            }
            let (sign, a) = (if h < 0 { "-" } else { "" }, h.abs());
            format!("{sign}{}.{:02}", a / 100, a % 100)
        };
        let steps: [Option<i64>; 11] = [None, Some(100), Some(200), Some(300), Some(500), Some(700), Some(50), Some(250), Some(1), Some(30), Some(150)];
        let mut valid_n = 0;
        let mut none_n = 0;
        for i in 0..100_000 {
            let mut rule = serde_json::Map::new();
            let mut facets: [Option<i64>; 4] = [None; 4]; // min, max, exclusiveMin, exclusiveMax
            for (slot, key) in ["min", "max", "exclusiveMin", "exclusiveMax"].iter().enumerate() {
                if next(2) == 0 {
                    let h = next(6001) as i64 - 3000; // -30.00 .. 30.00
                    let h = if next(2) == 0 { h / 100 * 100 } else { h };
                    facets[slot] = Some(h);
                    rule.insert((*key).into(), serde_json::Value::String(text(h, next(9))));
                }
            }
            let step = steps[next(11) as usize];
            if let Some(st) = step {
                rule.insert("multipleOf".into(), serde_json::Value::String(text(st, 1)));
            }
            let value = serde_json::Value::Object(rule);
            let plan = plan_bounds(&value);
            if facets.iter().all(Option::is_none) {
                assert_eq!(plan, BoundsPlan::NoLimit, "{i}: {value}");
                continue;
            }
            let in_range = |k: i64| {
                let h = k * 100;
                facets[0].is_none_or(|m| h >= m) && facets[1].is_none_or(|m| h <= m) && facets[2].is_none_or(|m| h > m) && facets[3].is_none_or(|m| h < m)
            };
            let satisfies = |k: i64| in_range(k) && step.is_none_or(|st| (k * 100) % st == 0);
            let best = (-400i64..=400).filter(|k| satisfies(*k)).map(|k| (k - 1).abs()).min();
            match plan {
                BoundsPlan::Valid { valid, breach_a, breach_b, .. } => {
                    valid_n += 1;
                    let v = i64::try_from(valid).unwrap();
                    assert!(satisfies(v), "{i}: {value}: valid {valid} breaks a limit");
                    assert_eq!(Some((v - 1).abs()), best, "{i}: {value}: {valid} is not the nearest to 1");
                    assert_ne!(breach_a, breach_b, "{i}: {value}");
                    for b in [breach_a, breach_b] {
                        let b = i64::try_from(b).unwrap();
                        assert!(!in_range(b), "{i}: {value}: breach {b} lies inside the range");
                    }
                }
                BoundsPlan::NoneExists => {
                    none_n += 1;
                    assert_eq!(best, None, "{i}: {value}: a valid value exists");
                }
                other => panic!("{i}: {value}: {other:?}"),
            }
        }
        // The generator reaches both outcomes.
        assert!(valid_n > 10_000 && none_n > 1_000, "valid {valid_n}, none {none_n}");
    }

    // ── write-v1-4: noise in the answer does not decide the numeric probes ──────────

    /// A GET endpoint `/api/q?qty=` that clamps to `0..=100` and answers with `extra(n)`, a changing part.
    fn clamping(extra: fn(usize) -> String) -> impl Fn(&FixtureRequest) -> (u16, String) + Send + Sync + 'static {
        let n = Arc::new(AtomicUsize::new(0));
        move |req: &FixtureRequest| {
            let k = n.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
            let q: i64 = req.query.split('&').find_map(|p| p.strip_prefix("qty=")).and_then(|v| v.parse().ok()).unwrap_or(0);
            (200, format!("{{\"qty\":{},\"state\":\"accepted\",\"note\":\"the value was clamped to the allowed range\",\"extra\":\"{}\"}}", q.clamp(0, 100), extra(k)))
        }
    }

    async fn clamp_findings(extra: fn(usize) -> String) -> usize {
        let (_server, base, _log) = recorder(clamping(extra)).await;
        let det = NumericBoundsDetector::new();
        let s = surface(
            &base,
            serde_json::json!([op(&base, "GET", "/api/q", &["qty"], false)]),
            serde_json::json!([inv("GET", "/api/q", "qty", "NumericBounds", "Declared", serde_json::json!({"min": "0", "max": "100"}))]),
            &[],
        );
        let h = harness(&base, &[], false, anon(), 10_000);
        let mut n = 0;
        for c in det.candidates(&s) {
            n += det.run(&c, &h).await.unwrap().len();
        }
        n
    }

    #[tokio::test]
    async fn a_server_that_clamps_and_answers_with_a_request_number_gives_no_finding() {
        assert_eq!(clamp_findings(|k| format!("request {k}")).await, 0);
    }

    #[tokio::test]
    async fn a_server_that_clamps_and_answers_with_a_time_gives_no_finding() {
        assert_eq!(clamp_findings(|k| format!("2026-12-20T10:11:{:02}Z", k % 60)).await, 0);
    }

    /// `POST /api/items` creates a record: the answer is short and holds a new `id` each time.
    fn creating(enforce: bool) -> impl Fn(&FixtureRequest) -> (u16, String) + Send + Sync + 'static {
        let n = Arc::new(AtomicUsize::new(100));
        move |req: &FixtureRequest| {
            if req.method != "POST" {
                return (200, "{}".into());
            }
            let body: serde_json::Value = serde_json::from_str(&req.body).unwrap_or_default();
            let v = body.get("quantity").and_then(|v| v.as_str().map(str::to_string).or_else(|| Some(v.to_string()))).unwrap_or_default();
            if enforce && v.starts_with('-') {
                return (400, "{\"error\":\"negative\"}".into());
            }
            let id = n.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            (201, format!("{{\"id\":{id},\"quantity\":{v}}}"))
        }
    }

    async fn create_findings(enforce: bool) -> usize {
        let (_server, base, _log) = recorder(creating(enforce)).await;
        let det = NonNegativeDetector::new();
        let s = surface(
            &base,
            serde_json::json!([op(&base, "POST", "/api/items", &[], true)]),
            serde_json::json!([inv("POST", "/api/items", "quantity", "NonNegative", "Declared", serde_json::json!({}))]),
            &[],
        );
        let h = harness(&base, &[], true, anon(), 10_000);
        let mut n = 0;
        for c in det.candidates(&s) {
            n += det.run(&c, &h).await.unwrap().len();
        }
        n
    }

    #[tokio::test]
    async fn a_short_create_answer_with_a_new_id_is_tested_and_the_defect_found() {
        assert_eq!(create_findings(false).await, 1);
    }

    #[tokio::test]
    async fn an_enforcing_create_with_an_id_gives_no_finding() {
        assert_eq!(create_findings(true).await, 0);
    }

    // ── write-v1-5 part 1: a whole negative number as proof ─────────────────────────

    /// An integer-only field: a fraction is refused (422), a whole number is stored; GET shows the last.
    fn integer_only() -> impl Fn(&FixtureRequest) -> (u16, String) + Send + Sync + 'static {
        let stored = Arc::new(Mutex::new(String::from("0")));
        move |req: &FixtureRequest| {
            if req.method == "POST" {
                let body: serde_json::Value = serde_json::from_str(&req.body).unwrap_or_default();
                let v = body.get("quantity").map(|v| v.as_str().map(str::to_string).unwrap_or_else(|| v.to_string())).unwrap_or_default();
                if v.contains('.') {
                    return (422, "{\"error\":\"quantity must be an integer\"}".into());
                }
                *stored.lock() = v.clone();
                (200, format!("{{\"stored\":\"{v}\"}}"))
            } else {
                (200, format!("{{\"quantity\":{}}}", stored.lock()))
            }
        }
    }

    #[tokio::test]
    async fn an_integer_only_field_is_found_with_a_whole_number_as_proof_and_called_persisted() {
        let (_server, base, log) = recorder(integer_only()).await;
        let det = NonNegativeDetector::new();
        let s = surface(
            &base,
            serde_json::json!([op(&base, "POST", "/api/items", &[], true)]),
            serde_json::json!([inv("POST", "/api/items", "quantity", "NonNegative", "Declared", serde_json::json!({}))]),
            &[],
        );
        let h = harness(&base, &[], true, anon(), 10_000);
        let mut found = Vec::new();
        for c in det.candidates(&s) {
            found.extend(det.run(&c, &h).await.unwrap());
        }
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].evidence.contains("persisted"), "{}", found[0].evidence);
        // The last write is a whole negative number from this scan: at most 4 digits, above 1000.
        let posts: Vec<String> = log.lock().iter().filter(|(m, _, _)| m == "POST").map(|(_, _, b)| b.clone()).collect();
        let last: serde_json::Value = serde_json::from_str(posts.last().unwrap()).unwrap();
        let v: i64 = last["quantity"].as_i64().unwrap_or_else(|| last["quantity"].as_str().unwrap().parse().unwrap());
        assert!((-9999..=-1001).contains(&v), "{posts:?}");
    }

    // ── write-v1-5 part 2: a JSON number first, text only after a real refusal ──────

    /// `POST /api/items` takes `quantity` only as a JSON number (`numbers`) or only as text. A server with
    /// `enforce` refuses negative values (400); one without stores them and answers with the value.
    fn typed(numbers: bool, enforce: bool) -> impl Fn(&FixtureRequest) -> (u16, String) + Send + Sync + 'static {
        move |req: &FixtureRequest| {
            let body: serde_json::Value = serde_json::from_str(&req.body).unwrap_or_default();
            let q = body.get("quantity").cloned().unwrap_or_default();
            if q.is_number() != numbers || (!numbers && !q.is_string()) {
                return (422, "{\"error\":\"type\"}".into());
            }
            let text = q.as_str().map(str::to_string).unwrap_or_else(|| q.to_string());
            if enforce && text.starts_with('-') {
                return (400, "{\"error\":\"negative\"}".into());
            }
            if text.contains('.') && numbers {
                return (422, "{\"error\":\"integer\"}".into());
            }
            (200, format!("{{\"stored\":\"{text}\"}}"))
        }
    }

    async fn typed_run(numbers: bool, enforce: bool, reply: Option<u16>) -> (usize, Vec<String>) {
        let (_server, base, log) = recorder(move |req| match reply {
            Some(code) => (code, "{}".into()),
            None => typed(numbers, enforce)(req),
        })
        .await;
        let s = surface(
            &base,
            serde_json::json!([op(&base, "POST", "/api/items", &[], true)]),
            serde_json::json!([inv("POST", "/api/items", "quantity", "NonNegative", "Declared", serde_json::json!({}))]),
            &[],
        );
        let det = NonNegativeDetector::new();
        let h = harness(&base, &[], true, anon(), 10_000);
        let mut n = 0;
        for c in det.candidates(&s) {
            n += det.run(&c, &h).await.unwrap().len();
        }
        let bodies = log.lock().iter().filter(|(m, _, _)| m == "POST").map(|(_, _, b)| b.clone()).collect();
        (n, bodies)
    }

    #[tokio::test]
    async fn a_field_that_takes_only_json_numbers_is_found_and_sent_as_numbers() {
        let (n, bodies) = typed_run(true, false, None).await;
        assert_eq!(n, 1, "{bodies:?}");
        assert!(bodies.iter().all(|b| !b.contains(":\"")), "{bodies:?}");
    }

    #[tokio::test]
    async fn an_enforcing_field_that_takes_only_json_numbers_gives_no_finding() {
        let (n, bodies) = typed_run(true, true, None).await;
        assert_eq!(n, 0, "{bodies:?}");
        assert!(bodies.len() >= 3 && bodies.iter().all(|b| !b.contains(":\"")), "{bodies:?}");
    }

    #[tokio::test]
    async fn a_field_that_takes_only_text_is_found_after_one_refused_number() {
        let (n, bodies) = typed_run(false, false, None).await;
        assert_eq!(n, 1, "{bodies:?}");
        assert_eq!(bodies[0], "{\"quantity\":0}", "{bodies:?}");
        assert_eq!(bodies[1], "{\"quantity\":\"0\"}", "{bodies:?}");
        assert!(bodies[1..].iter().all(|b| b.contains(":\"")), "{bodies:?}");
    }

    #[tokio::test]
    async fn text_is_not_tried_after_a_throttle_a_server_error_or_a_timeout_answer() {
        for code in [429u16, 500, 503, 408] {
            let (n, bodies) = typed_run(false, false, Some(code)).await;
            assert_eq!(n, 0, "{code}");
            assert!(!bodies.is_empty() && bodies.iter().all(|b| !b.contains(":\"")), "{code}: {bodies:?}");
        }
    }

    #[tokio::test]
    async fn a_bounded_field_that_takes_only_json_numbers_is_found_by_numeric_bounds() {
        let (_server, base, log) = recorder(typed(true, false)).await;
        let s = surface(
            &base,
            serde_json::json!([op(&base, "POST", "/api/items", &[], true)]),
            serde_json::json!([inv("POST", "/api/items", "quantity", "NumericBounds", "Declared", serde_json::json!({"min": "0", "max": "100"}))]),
            &[],
        );
        let det = NumericBoundsDetector::new();
        let h = harness(&base, &[], true, anon(), 10_000);
        let mut n = 0;
        for c in det.candidates(&s) {
            n += det.run(&c, &h).await.unwrap().len();
        }
        let bodies: Vec<String> = log.lock().iter().map(|(_, _, b)| b.clone()).collect();
        assert_eq!(n, 1, "{bodies:?}");
        assert!(bodies.iter().all(|b| !b.contains(":\"")), "{bodies:?}");
    }

    /// The most a candidate sends is six probes: the baseline as a refused number, the baseline as text,
    /// the second baseline, two breaches (the second a fraction, refused) and the whole negative number.
    /// 100 operations of that kind must all be tested with the budget sized for them.
    #[tokio::test]
    async fn the_family_budget_covers_six_probes_for_every_operation() {
        let (_server, base, log) = recorder(|req: &FixtureRequest| {
            let body: serde_json::Value = serde_json::from_str(&req.body).unwrap_or_default();
            match body.get("quantity").and_then(|v| v.as_str()) {
                Some(t) if !t.contains('.') => (200, format!("{{\"stored\":\"{t}\"}}")),
                _ => (422, "{\"error\":\"whole numbers as text only\"}".into()),
            }
        })
        .await;
        let det = NonNegativeDetector::new();
        let ops: Vec<_> = (0..100).map(|i| op(&base, "POST", &format!("/api/i{i}"), &[], true)).collect();
        let invs: Vec<_> = (0..100).map(|i| inv("POST", &format!("/api/i{i}"), "quantity", "NonNegative", "Declared", serde_json::json!({}))).collect();
        let s = surface(&base, serde_json::Value::Array(ops), serde_json::Value::Array(invs), &[]);
        let h = harness(&base, &[], true, anon(), 100_000);
        let mut n = 0;
        for c in det.candidates(&s) {
            n += det.run(&c, &h).await.unwrap().len();
        }
        assert_eq!(n, 100, "every operation must be tested");
        let posts = log.lock().iter().filter(|(m, _, _)| m == "POST").count();
        assert_eq!(posts, 600, "six probes each");
    }

    // ── write-v1-9: enum values take no counter ──────────────────────────────────────

    #[tokio::test]
    async fn enum_values_stay_short_after_50000_counters_were_taken() {
        let _ = evocrawl::detect::findings::next_marker_counters(50_000);
        let (_server, base, log) = recorder(echo).await;
        let det = EnumRoleDetector::default();
        let s = surface(
            &base,
            serde_json::json!([op(&base, "GET", "/api/items", &["state"], false)]),
            serde_json::json!([inv("GET", "/api/items", "state", "EnumOrRole", "Declared", serde_json::json!({"allowed": ["open"]}))]),
            &[],
        );
        run_all(&det, &s, &harness(&base, &[], false, anon(), 10_000)).await;
        let values = sent_values(&log, "state");
        assert!(values.len() >= 4, "{values:?}");
        assert!(values.iter().all(|v| v.len() <= 22), "{values:?}");
    }

    // ── write-sec-3: the whole address, in its encoded spellings ────────────────────

    #[tokio::test]
    async fn a_payment_address_is_blocked_in_every_spelling() {
        for path in ["/payment", "/%70ayment", "/api%2Fpayment", "/pay\tment", "\\payment", "/%2570ayment", "/Pay\nment"] {
            let (_server, base, log) = recorder(echo).await;
            let det = NonNegativeDetector::new();
            let s = surface(
                &base,
                serde_json::json!([op(&base, "POST", path, &[], true)]),
                serde_json::json!([inv("POST", path, "amount", "NonNegative", "SpecDerived", serde_json::json!({}))]),
                &[],
            );
            run_all(&det, &s, &harness(&base, &[], true, anon(), 10_000)).await;
            assert!(log.lock().is_empty(), "{path:?}: sent {:?}", log.lock());
            assert_eq!(det.family_coverage()[0].status, CapabilityStatus::PolicyBlocked, "{path:?}");
        }
    }

    #[tokio::test]
    async fn an_ordinary_address_is_still_tested() {
        let (_server, base, log) = recorder(echo).await;
        let det = NonNegativeDetector::new();
        let s = surface(
            &base,
            serde_json::json!([op(&base, "POST", "/items", &[], true)]),
            serde_json::json!([inv("POST", "/items", "amount", "NonNegative", "SpecDerived", serde_json::json!({}))]),
            &[],
        );
        run_all(&det, &s, &harness(&base, &[], true, anon(), 10_000)).await;
        assert!(!log.lock().is_empty());
    }

    // ── write-sec-4: one payment address does not hide the rest ─────────────────────

    /// One payment operation and one ordinary operation; the ordinary one answers like `reply`.
    async fn mixed(reply: fn(&FixtureRequest) -> (u16, String)) -> NonNegativeDetector {
        let (_server, base, _log) = recorder(reply).await;
        let det = NonNegativeDetector::new();
        let s = surface(
            &base,
            serde_json::json!([op(&base, "POST", "/payment", &[], true), op(&base, "POST", "/api/v", &[], true)]),
            serde_json::json!([
                inv("POST", "/payment", "amount", "NonNegative", "SpecDerived", serde_json::json!({})),
                inv("POST", "/api/v", "amount", "NonNegative", "SpecDerived", serde_json::json!({}))
            ]),
            &[],
        );
        run_all(&det, &s, &harness(&base, &[], true, anon(), 10_000)).await;
        det
    }

    fn enforce(req: &FixtureRequest) -> (u16, String) {
        if req.body.contains('-') { (400, "{\"error\":\"negative\"}".into()) } else { (200, "{\"ok\":true}".into()) }
    }

    #[tokio::test]
    async fn a_finding_beside_a_blocked_payment_address_keeps_supported_with_the_number() {
        let det = mixed(echo).await;
        let row = &det.family_coverage()[0];
        assert_eq!(row.status, CapabilityStatus::Supported, "{row:?}");
        assert!(row.note.contains("1 candidate(s) not tested"), "{}", row.note);
    }

    #[tokio::test]
    async fn an_enforcing_address_beside_a_blocked_payment_address_is_degraded() {
        let det = mixed(enforce).await;
        let row = &det.family_coverage()[0];
        assert_eq!(row.status, CapabilityStatus::Degraded, "{row:?}");
        assert!(row.note.contains("1 candidate(s) not tested"), "{}", row.note);
    }

    #[tokio::test]
    async fn a_payment_address_alone_stays_policy_blocked() {
        let (_server, base, log) = recorder(echo).await;
        let det = NonNegativeDetector::new();
        let s = surface(
            &base,
            serde_json::json!([op(&base, "POST", "/payment", &[], true)]),
            serde_json::json!([inv("POST", "/payment", "amount", "NonNegative", "SpecDerived", serde_json::json!({}))]),
            &[],
        );
        run_all(&det, &s, &harness(&base, &[], true, anon(), 10_000)).await;
        assert!(log.lock().is_empty());
        let row = &det.family_coverage()[0];
        assert_eq!(row.status, CapabilityStatus::PolicyBlocked);
        assert!(row.note.contains("money-moving"), "{}", row.note);
    }

    // ── write-sec-5: the reasons in the counts ──────────────────────────────────────

    #[tokio::test]
    async fn an_enum_with_only_blocked_values_says_so_not_that_the_address_is_blocked() {
        let (_server, base, log) = recorder(echo).await;
        let det = EnumRoleDetector::default();
        let s = surface(
            &base,
            serde_json::json!([op(&base, "GET", "/api/items", &["state"], false)]),
            serde_json::json!([inv("GET", "/api/items", "state", "EnumOrRole", "Declared", serde_json::json!({"allowed": ["delete", "remove"]}))]),
            &[],
        );
        run_all(&det, &s, &harness(&base, &[], false, anon(), 10_000)).await;
        assert!(log.lock().is_empty());
        let row = &det.family_coverage()[0];
        assert_eq!(row.status, CapabilityStatus::PolicyBlocked, "{row:?}");
        assert!(row.note.contains("every allowed value"), "{}", row.note);
        assert!(!row.note.contains("the address holds"), "{}", row.note);
    }

    #[tokio::test]
    async fn a_rule_without_a_valid_value_beside_a_refused_method_is_unassessed() {
        let (_server, base, _log) = recorder(echo).await;
        let det = NumericBoundsDetector::new();
        let s = surface(
            &base,
            serde_json::json!([op(&base, "GET", "/a", &["q"], false), op(&base, "POST", "/b", &[], true)]),
            serde_json::json!([
                inv("GET", "/a", "q", "NumericBounds", "Declared", serde_json::json!({"min": "10", "max": "5"})),
                inv("POST", "/b", "qty", "NumericBounds", "Declared", serde_json::json!({"min": "1", "max": "9"}))
            ]),
            &[],
        );
        // No --allow-destructive: the POST is refused by the method rule.
        run_all(&det, &s, &harness(&base, &[], false, anon(), 10_000)).await;
        let row = &det.family_coverage()[0];
        assert_eq!(row.status, CapabilityStatus::Unassessed, "{row:?}");
    }
}

// ── security-v6-32: payment addresses are tested only for a rule declared with --invariants ─────

#[cfg(feature = "bizlogic")]
mod payment_gate {
    use super::*;
    use evocrawl::detect::bizlogic::{CrossFieldDetector, EnumRoleDetector, NumericBoundsDetector};

    /// (detector, rule kind, field for a body write, constraint)
    fn rules() -> Vec<(&'static str, &'static str, &'static str, serde_json::Value)> {
        vec![
            ("numeric", "NumericBounds", "body.qty", serde_json::json!({"min": "1", "max": "9"})),
            ("enum", "EnumOrRole", "body.kind", serde_json::json!({"allowed": ["a", "b"]})),
            ("cross", "CrossField", "total", serde_json::json!({"relation": "a * b == total"})),
        ]
    }

    fn detector(name: &str) -> Box<dyn Detector> {
        match name {
            "numeric" => Box::new(NumericBoundsDetector::new()),
            "enum" => Box::new(EnumRoleDetector::new(vec![])),
            _ => Box::new(CrossFieldDetector::new()),
        }
    }

    /// One rule on `method path` from `source`, with `--allow-destructive`; the requests that were sent
    /// and the coverage row.
    async fn run(name: &str, kind: &str, field: &str, constraint: serde_json::Value, method: &str, path: &str, source: &str) -> (Log, CapabilityStatus, String) {
        let (_server, base, log) = recorder(echo).await;
        let det = detector(name);
        let query: &[&str] = if method == "GET" { &["qty", "kind"] } else { &[] };
        let field = if method == "GET" { field.trim_start_matches("body.") } else { field };
        let s = surface(
            &base,
            serde_json::json!([op(&base, method, path, query, method != "GET")]),
            serde_json::json!([inv(method, path, field, kind, source, constraint)]),
            &[],
        );
        run_all(det.as_ref(), &s, &harness(&base, &[], true, anon(), 10_000)).await;
        let row = det.family_coverage().remove(0);
        (log, row.status, row.note)
    }

    #[tokio::test]
    async fn a_rule_from_the_description_on_a_payment_post_sends_nothing_and_is_counted() {
        for (name, kind, field, constraint) in rules() {
            let (log, status, note) = run(name, kind, field, constraint, "POST", "/payment", "SpecDerived").await;
            assert!(log.lock().is_empty(), "{name}: sent {:?}", log.lock());
            assert_eq!(status, CapabilityStatus::PolicyBlocked, "{name}: {note}");
            assert!(note.contains("money-moving"), "{name}: {note}");
        }
    }

    #[tokio::test]
    async fn the_same_rule_declared_with_invariants_is_tested() {
        for (name, kind, field, constraint) in rules() {
            let (log, _, _) = run(name, kind, field, constraint, "POST", "/payment", "Declared").await;
            assert!(!log.lock().is_empty(), "{name}: nothing was sent for a declared rule");
        }
    }

    #[tokio::test]
    async fn a_get_on_a_payment_address_is_tested_whatever_the_source() {
        // a GET is read-safe; the cross-field oracle writes a body and has no GET case
        for (name, kind, field, constraint) in rules().into_iter().filter(|r| r.0 != "cross") {
            let (log, _, _) = run(name, kind, field, constraint, "GET", "/payment", "SpecDerived").await;
            assert!(!log.lock().is_empty(), "{name}: a GET was not tested");
        }
    }
}


// ── write-sec-2: the JWT row says what was tested ─────────────────────────────────

#[cfg(feature = "authvuln")]
mod jwt {
    use super::*;
    use evocrawl::auth::{Auth, AuthScope};
    use evocrawl::detect::authvuln::jwt::JwtDetector;

    const RS256: &str = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhbGljZSIsInJvbGUiOiJ1c2VyIn0.IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI";

    /// A server that accepts only the exact token (a properly verifying one) when `verifies`, else rejects all.
    async fn server(verifies: bool) -> (FixtureServer, String, Log) {
        recorder(move |req: &FixtureRequest| {
            let bearer = req.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("authorization")).map(|(_, v)| v.trim().to_string());
            if req.path.contains(".well-known") {
                (404, "{}".into())
            } else if verifies && bearer.as_deref() == Some(format!("Bearer {RS256}").as_str()) {
                (200, "{}".into())
            } else {
                (401, "unauthorized".into())
            }
        })
        .await
    }

    #[derive(Debug)]
    struct Row {
        status: CapabilityStatus,
        note: String,
    }

    fn owner(seed: &str) -> Arc<Identity> {
        Arc::new(Identity::authenticated("owner", Auth::Bearer(RS256.into()), AuthScope::new(&Url::parse(seed).unwrap()), Default::default(), None).unwrap())
    }

    async fn row(pages: Vec<String>, seed: &str, hosts: &[String], owner_origin: &str, budget: usize) -> Row {
        let det = JwtDetector::new(Some(RS256.to_string()), anon());
        let s = surface(seed, serde_json::json!([]), serde_json::json!([]), &pages);
        run_all(&det, &s, &harness(seed, hosts, false, owner(owner_origin), budget)).await;
        let r = det.family_coverage().remove(0);
        Row { status: r.status, note: r.note }
    }

    fn authority(base: &str) -> String {
        let u = Url::parse(base).unwrap();
        format!("{}:{}", u.host_str().unwrap(), u.port().unwrap())
    }

    #[tokio::test]
    async fn a_server_that_verifies_signatures_stays_not_observed() {
        let (_s, base, _log) = server(true).await;
        let r = row(vec![format!("{base}/api")], &base, &[], &base, 10_000).await;
        assert_eq!(r.status, CapabilityStatus::NotObserved, "{r:?}");
    }

    #[tokio::test]
    async fn an_address_outside_the_owners_scope_is_not_tested_and_the_row_is_unassessed() {
        let (_a, base_a, _la) = server(true).await;
        let (_b, base_b, _lb) = server(true).await;
        let r = row(vec![format!("{base_b}/api")], &base_a, &[authority(&base_b)], &base_a, 10_000).await;
        assert_eq!(r.status, CapabilityStatus::Unassessed, "{r:?}");
        assert!(r.note.contains("not tested") && !r.note.contains("signatures verified"), "{}", r.note);
    }

    #[tokio::test]
    async fn a_rejected_owner_token_is_not_tested_and_the_row_is_unassessed() {
        let (_s, base, _log) = server(false).await;
        let r = row(vec![format!("{base}/api")], &base, &[], &base, 10_000).await;
        assert_eq!(r.status, CapabilityStatus::Unassessed, "{r:?}");
        assert!(r.note.contains("not accepted") && !r.note.contains("signatures verified"), "{}", r.note);
    }

    #[tokio::test]
    async fn a_spent_budget_is_not_tested_and_the_row_is_unassessed() {
        let (_s, base, _log) = server(true).await;
        // One request is all there is: the no-token check uses it.
        let r = row(vec![format!("{base}/api")], &base, &[], &base, 1).await;
        assert_eq!(r.status, CapabilityStatus::Unassessed, "{r:?}");
        assert!(r.note.contains("over the budget") && !r.note.contains("signatures verified"), "{}", r.note);
    }

    #[tokio::test]
    async fn some_tested_and_some_not_is_degraded() {
        let (_a, base_a, _la) = server(true).await;
        let (_b, base_b, _lb) = server(true).await;
        let r = row(vec![format!("{base_a}/api"), format!("{base_b}/api")], &base_a, &[authority(&base_b)], &base_a, 10_000).await;
        assert_eq!(r.status, CapabilityStatus::Degraded, "{r:?}");
        assert!(r.note.contains("not tested"), "{}", r.note);
    }
}
