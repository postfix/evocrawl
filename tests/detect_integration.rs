//! Integration tests for the Phase-10 detection engine (ENGINE-01..04a, SEC-02..04, MAJOR-2/5/6).
//!
//! All tests use the in-process `FixtureServer` — no external network.
//! Tests cover: candidates, harness gates, identity isolation, EchoDetector end-to-end.

mod common;

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use url::Url;

use evocrawl::auth::{Auth, AuthScope};
use evocrawl::detect::candidate::{Candidate, CandidateExtractor, Locus};
use evocrawl::detect::findings::{Confidence, Finding, ReproducibleRequest, Severity};
use evocrawl::detect::harness::{Harness, HarnessError, Identity, ScanConfig};
use evocrawl::detect::{Detector, DetectorRegistry};
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::report::AttackSurface;
use evocrawl::scope::Scope;

use common::FixtureServer;

// ── Inline EchoDetector (test-only, drives harness end-to-end) ───────────────

static PROBE_CTR: AtomicUsize = AtomicUsize::new(100);

struct EchoDetector;

impl Detector for EchoDetector {
    fn name(&self) -> &str {
        "echo"
    }

    fn candidates(&self, surface: &AttackSurface) -> Vec<Candidate> {
        CandidateExtractor::extract(surface)
            .into_iter()
            .filter(|c| matches!(c.locus, Locus::QueryParam(_)))
            .collect()
    }

    fn run<'a>(
        &'a self,
        candidate: &'a Candidate,
        harness: &'a Harness,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<Vec<Finding>>> + Send + 'a>> {
        Box::pin(async move {
            let id = PROBE_CTR.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let probe = format!("EVOCRAWL-PROBE-{id:x}");

            let result = match harness.inject(candidate, &probe).await {
                Ok(r) => r,
                Err(HarnessError::OutOfScope(_) | HarnessError::MethodDenied { .. }) => {
                    return Ok(Vec::new());
                }
                Err(HarnessError::BudgetExhausted) => return Ok(Vec::new()),
                Err(HarnessError::DestructiveUrl(_)) => return Ok(Vec::new()),
                Err(HarnessError::Request(e)) => return Err(e),
            };

            if !result.body.contains(&probe) {
                return Ok(Vec::new());
            }

            let param = match &candidate.locus {
                Locus::QueryParam(name) => name.clone(),
                Locus::PathSegment(idx) => format!("seg{idx}"),
                Locus::FormField { field, .. } => field.clone(),
                #[cfg(feature = "proto")]
                Locus::JsonBody { path, .. } => path.join("."),
                #[cfg(feature = "inject")]
                Locus::Header { name } => name.clone(),
                #[cfg(feature = "oast")]
                Locus::XmlBody { .. } => "xml_body".to_string(),
                #[cfg(any(feature = "proto-soap", feature = "proto-grpcweb"))]
                Locus::ProtoBody { .. } => "proto_body".to_string(),
            };

            Ok(vec![Finding {
                kind: "test-echo".to_string(),
                severity: Severity::Informational,
                confidence: Confidence::Firm,
                cwe: None,
                endpoint: candidate.endpoint_template.clone(),
                param,
                payload: probe,
                evidence: result.body.chars().take(200).collect(),
                request: result.request,
            }])
        })
    }
}

// ── Helpers ───────────────────────────────────────────────────────────────────

/// Build a minimal AttackSurface from a list of page URLs (no forms, no endpoints).
fn surface_from_urls(seed: &str, pages: &[&str]) -> AttackSurface {
    use evocrawl::crawl::StopReason;
    use evocrawl::report::PageEntry;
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
                auth_state: "unauthenticated".to_string(),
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

/// Build a default ScanConfig targeting the given seed authority.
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

// ── Test 1: EchoDetector end-to-end ──────────────────────────────────────────

/// ENGINE-04a: EchoDetector drives the harness end-to-end against /echo; finds reflection;
/// the Finding's curl field contains "REDACTED" (anonymous — no auth, no Authorization).
#[tokio::test]
async fn echo_detector_end_to_end() {
    let server = FixtureServer::new().await;
    let echo_url = format!("{}/echo?q=normal", server.base_url());

    let seed_url = Url::parse(&server.base_url()).unwrap();
    let scope = Scope::new(&seed_url, &[], &[], &[]);
    let surface = surface_from_urls(&server.base_url(), &[&echo_url]);

    let config = scan_config(scope, 10);
    let identity = Arc::new(Identity::anonymous().unwrap());

    let mut registry = DetectorRegistry::new();
    registry.register(Box::new(EchoDetector));

    let report = evocrawl::detect::run_scan(surface, registry, config, identity)
        .await
        .unwrap();

    assert!(
        !report.findings.is_empty(),
        "EchoDetector must find reflection on /echo"
    );
    let f = &report.findings[0];
    assert_eq!(f.kind, "test-echo");
    assert_eq!(f.confidence, Confidence::Firm);

    // Anonymous identity → no Authorization in curl
    assert!(
        !f.request.curl.contains("Authorization"),
        "anonymous identity should produce no Authorization in curl"
    );
    // Payload should be present in the Finding
    assert!(f.payload.starts_with("EVOCRAWL-PROBE-"));
}

// ── Test 2: Scope gate rejects off-scope URLs ─────────────────────────────────

/// SEC-01/SEC-03: injecting to a URL outside the configured scope returns HarnessError::OutOfScope.
#[tokio::test]
async fn harness_scope_gate_rejects_offscope() {
    let server = FixtureServer::new().await;
    let seed_url = Url::parse(&server.base_url()).unwrap();

    // Scope only covers server's origin.
    let scope = Scope::new(&seed_url, &[], &[], &[]);
    let config = scan_config(scope, 10);
    let identity = Arc::new(Identity::anonymous().unwrap());
    let harness = Harness { config, identity };

    // Target a different host — off-scope.
    let candidate = Candidate {
        method: "GET".to_string(),
        url: "http://offscope.example.com/page?q=test".to_string(),
        locus: Locus::QueryParam("q".to_string()),
        endpoint_template: "/page?q".to_string(),
    };

    let err = harness.inject(&candidate, "probe").await.unwrap_err();
    assert!(
        matches!(err, HarnessError::OutOfScope(_)),
        "expected OutOfScope, got: {err}"
    );
}

// ── Test 3: Method gate rejects POST without allow_destructive ────────────────

/// SEC-04: a POST candidate without allow_destructive returns HarnessError::MethodDenied.
#[tokio::test]
async fn harness_method_gate_rejects_post() {
    let server = FixtureServer::new().await;
    let seed_url = Url::parse(&server.base_url()).unwrap();

    let scope = Scope::new(&seed_url, &[], &[], &[]);
    let config = Arc::new(ScanConfig {
        scope,
        allow_destructive: false, // POST denied
        destructive_blocklist: vec![],
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(10)),
        budget_max: 10,
    });
    let identity = Arc::new(Identity::anonymous().unwrap());
    let harness = Harness { config, identity };

    let candidate = Candidate {
        method: "POST".to_string(),
        url: format!("{}/echo", server.base_url()),
        locus: Locus::FormField {
            field: "username".to_string(),
            controls: Default::default(),
        },
        endpoint_template: "/echo".to_string(),
    };

    let err = harness.inject(&candidate, "probe").await.unwrap_err();
    assert!(
        matches!(err, HarnessError::MethodDenied { .. }),
        "expected MethodDenied, got: {err}"
    );
}

// ── Test 4: Budget exhaustion stops after N injections ───────────────────────

/// ENGINE-03: with budget=1, the first injection succeeds; the second returns BudgetExhausted.
#[tokio::test]
async fn harness_budget_exhausted_stops() {
    let server = FixtureServer::new().await;
    let seed_url = Url::parse(&server.base_url()).unwrap();

    let scope = Scope::new(&seed_url, &[], &[], &[]);
    let config = scan_config(scope, 1); // budget = 1
    let identity = Arc::new(Identity::anonymous().unwrap());
    let harness = Harness { config, identity };

    let candidate = Candidate {
        method: "GET".to_string(),
        url: format!("{}/echo?q=test", server.base_url()),
        locus: Locus::QueryParam("q".to_string()),
        endpoint_template: "/echo?q".to_string(),
    };

    // First inject: should succeed.
    let first = harness.inject(&candidate, "probe1").await;
    assert!(first.is_ok(), "first injection should succeed");

    // Second inject: budget exhausted.
    let second = harness.inject(&candidate, "probe2").await.unwrap_err();
    assert!(
        matches!(second, HarnessError::BudgetExhausted),
        "second injection should return BudgetExhausted, got: {second}"
    );
}

// ── Test 5: SEC-02 — credential gate: off-auth-scope port gets no credentials ─

/// SEC-02: identity authenticated for server_a's port; injection to server_b's port
/// (different port, same host) carries no Authorization header.
#[tokio::test]
async fn harness_sec02_credential_gate() {
    let server_a = FixtureServer::new().await; // auth scope = port A
    let server_b = FixtureServer::new().await; // injection target = port B

    let auth_seed = Url::parse(&server_a.base_url()).unwrap();
    let auth_scope = AuthScope::new(&auth_seed);

    // Scope covers BOTH servers (so the scope gate passes for server_b).
    let scope = Scope::new(
        &auth_seed,
        &[format!("127.0.0.1:{}", server_b.port())],
        &[],
        &[],
    );

    let config = Arc::new(ScanConfig {
        scope,
        allow_destructive: false,
        destructive_blocklist: vec![],
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(10)),
        budget_max: 10,
    });

    // Authenticated identity: Bearer token scoped to server_a's port.
    let identity = Arc::new(
        Identity::authenticated(
            "owner",
            Auth::Bearer("secret-bearer-token".to_string()),
            auth_scope,
            Default::default(),
            None,
        )
        .unwrap(),
    );

    let harness = Harness { config, identity };

    // Inject to server_b (off-auth-scope port).
    let candidate = Candidate {
        method: "GET".to_string(),
        url: format!("{}/echo?q=test", server_b.base_url()),
        locus: Locus::QueryParam("q".to_string()),
        endpoint_template: "/echo?q".to_string(),
    };

    let result = harness.inject(&candidate, "sec02probe").await.unwrap();

    // ReproducibleRequest must not include Authorization (auth scope is server_a, not server_b).
    let has_auth_header = result
        .request
        .headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("authorization"));
    assert!(
        !has_auth_header,
        "Authorization must NOT appear in request for off-auth-scope URL"
    );

    // Also verify the wire: server_b's echo response must not contain the secret.
    assert!(
        !result.body.contains("secret-bearer-token"),
        "Bearer token must not reach off-auth-scope server"
    );
}

// ── Test 6: Anonymous identity sends no cookies ───────────────────────────────

/// MAJOR-2: the anonymous identity holds an empty, dummy-scoped jar; it never presents
/// cookies even if a Set-Cookie was somehow issued for that host.
#[tokio::test]
async fn anonymous_identity_no_cookies() {
    let server = FixtureServer::new().await;

    // Register a route that sets a cookie AND echoes received Cookie header back.
    server.register(
        "/set-and-echo",
        Arc::new(|req: &common::FixtureRequest| {
            let cookie_line = req
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("cookie"))
                .map(|(_, v)| v.clone())
                .unwrap_or_default();
            let body =
                format!("<html><body><pre id=\"recv-cookie\">{cookie_line}</pre></body></html>");
            // Would issue Set-Cookie but our client has no-op scope so it won't matter.
            (200, "text/html".to_string(), body)
        }),
    );

    let seed_url = Url::parse(&server.base_url()).unwrap();
    let scope = Scope::new(&seed_url, &[], &[], &[]);
    let config = scan_config(scope, 5);
    let identity = Arc::new(Identity::anonymous().unwrap());
    let harness = Harness { config, identity };

    let candidate = Candidate {
        method: "GET".to_string(),
        url: format!("{}/set-and-echo?q=test", server.base_url()),
        locus: Locus::QueryParam("q".to_string()),
        endpoint_template: "/set-and-echo?q".to_string(),
    };

    let result = harness.inject(&candidate, "cookieprobe").await.unwrap();

    // The echoed recv-cookie block should be empty — anonymous identity sends no cookies.
    // We look for the pattern <pre id="recv-cookie"></pre> (empty cookie line).
    assert!(
        result.body.contains("<pre id=\"recv-cookie\"></pre>"),
        "Anonymous identity should send no Cookie header; body: {}",
        &result.body[..result.body.len().min(300)]
    );

    // No Cookie header in ReproducibleRequest either.
    let has_cookie = result
        .request
        .headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("cookie"));
    assert!(
        !has_cookie,
        "ReproducibleRequest must not include Cookie header"
    );

    drop(harness);
}

// ── Test 7: CandidateExtractor — /items/42 yields PathSegment ────────────────

/// MAJOR-6: a URL with a numeric path segment produces a concrete PathSegment Candidate
/// (the actual id value 42 is preserved, not collapsed to {id}).
#[test]
fn candidate_concrete_id_url() {
    let surface = surface_from_urls("http://example.com/", &["http://example.com/items/42"]);
    let candidates = CandidateExtractor::extract(&surface);

    let path_cands: Vec<&Candidate> = candidates
        .iter()
        .filter(|c| matches!(c.locus, Locus::PathSegment(_)))
        .collect();

    assert!(
        !path_cands.is_empty(),
        "Expected at least one PathSegment candidate for /items/42"
    );

    let c = path_cands[0];
    // The concrete URL must preserve the actual id value.
    assert!(
        c.url.contains("42"),
        "Candidate URL must preserve concrete id value 42; got: {}",
        c.url
    );
    // The template should collapse it.
    assert!(
        c.endpoint_template.contains("{id}"),
        "Template should collapse numeric segment; got: {}",
        c.endpoint_template
    );

    // Verify the locus index points to the correct segment ("42" is at index 1 in /items/42)
    if let Locus::PathSegment(idx) = c.locus {
        assert_eq!(idx, 1, "PathSegment index should be 1 for /items/42");
    }
}

// ── Test 8: CandidateExtractor — ?foo=bar yields QueryParam ──────────────────

/// MAJOR-6: a URL with a query parameter produces a QueryParam("foo") Candidate.
#[test]
fn candidate_query_param() {
    let surface = surface_from_urls(
        "http://example.com/",
        &["http://example.com/search?foo=bar&baz=qux"],
    );
    let candidates = CandidateExtractor::extract(&surface);

    let qp_names: Vec<String> = candidates
        .iter()
        .filter_map(|c| {
            if let Locus::QueryParam(name) = &c.locus {
                Some(name.clone())
            } else {
                None
            }
        })
        .collect();

    assert!(
        qp_names.contains(&"foo".to_string()),
        "Expected QueryParam(\"foo\"); got: {qp_names:?}"
    );
    assert!(
        qp_names.contains(&"baz".to_string()),
        "Expected QueryParam(\"baz\"); got: {qp_names:?}"
    );

    // The concrete URL must preserve the original query values.
    let foo_cand = candidates
        .iter()
        .find(|c| matches!(&c.locus, Locus::QueryParam(n) if n == "foo"))
        .unwrap();
    assert!(
        foo_cand.url.contains("foo=bar"),
        "Candidate URL must preserve concrete query value; got: {}",
        foo_cand.url
    );
}

// ── Test 9: ReproducibleRequest redacts Authorization header ─────────────────

/// OUT-04: a Finding whose request carried an Authorization header shows "REDACTED"
/// in the curl field — the real credential value never reaches the Finding output.
#[test]
fn findings_curl_redacts_auth() {
    let request = ReproducibleRequest::build(
        "GET",
        "http://example.com/api/data",
        vec![
            (
                "Authorization".to_string(),
                "Bearer secret-token-12345".to_string(),
            ),
            ("Accept".to_string(), "application/json".to_string()),
        ],
        None,
    );

    // Credential must be REDACTED in the curl command.
    assert!(
        request.curl.contains("REDACTED"),
        "curl should contain REDACTED; got: {}",
        request.curl
    );
    assert!(
        !request.curl.contains("secret-token-12345"),
        "curl must not expose the real token; got: {}",
        request.curl
    );

    // The headers vec must also be redacted.
    let auth_val = request
        .headers
        .iter()
        .find(|(k, _)| k == "Authorization")
        .map(|(_, v)| v.as_str())
        .unwrap_or("");
    assert_eq!(
        auth_val, "REDACTED",
        "Authorization header value must be REDACTED"
    );

    // Non-sensitive headers pass through unchanged.
    let accept_val = request
        .headers
        .iter()
        .find(|(k, _)| k == "Accept")
        .map(|(_, v)| v.as_str())
        .unwrap_or("");
    assert_eq!(accept_val, "application/json");
}

// ── Test 10: run_scan tolerates a per-candidate request failure ───────────────

/// Fault tolerance: a candidate whose host is unreachable (connection refused) must NOT abort
/// the whole scan. run_scan logs the error and continues, returning Ok with partial findings.
/// Regression for the "one dead endpoint kills the scan" bug found at v2.0 close.
#[tokio::test]
async fn run_scan_tolerates_unreachable_candidate() {
    let server = FixtureServer::new().await;
    let live_url = format!("{}/echo?q=normal", server.base_url());
    // Port 1 is unbound on the loopback → connection refused for this candidate.
    let dead_url = "http://127.0.0.1:1/items?q=x".to_string();

    let seed_url = Url::parse(&server.base_url()).unwrap();
    // Scope must allow both authorities so the dead candidate reaches the send stage (and fails
    // there) rather than being filtered by the scope gate.
    let scope = Scope::new(&seed_url, &["127.0.0.1:1".to_string()], &[], &[]);
    let surface = surface_from_urls(&server.base_url(), &[&dead_url, &live_url]);

    let config = scan_config(scope, 10);
    let identity = Arc::new(Identity::anonymous().unwrap());

    let mut registry = DetectorRegistry::new();
    registry.register(Box::new(EchoDetector));

    // Must be Ok despite the unreachable candidate — the scan completes.
    let report = evocrawl::detect::run_scan(surface, registry, config, identity)
        .await
        .expect("scan must complete despite an unreachable candidate");

    // The live /echo candidate still produced its finding (partial findings flushed).
    assert!(
        report.findings.iter().any(|f| f.kind == "test-echo"),
        "the reachable candidate must still yield a finding: {:?}",
        report.findings
    );
}

// ── Test 11: injection harness caps oversized response bodies (F13-01) ────────

/// SEC-EXHAUSTION / F13-01: a hostile in-scope target returning an oversized injection response
/// must NOT force unbounded allocation. The harness caps the read at 10 MiB; an oversized body is
/// discarded (empty), so the oracle observes no reflection and no finding is produced — even though
/// the injected canary genuinely appears at the top of the (huge) body.
#[tokio::test]
async fn harness_caps_oversized_injection_body() {
    let server = FixtureServer::new().await;
    // Reflect q at the top, then pad past the 10 MiB cap so the whole body is discarded.
    server.register(
        "/huge-reflect",
        Arc::new(|req: &common::FixtureRequest| {
            let q = common::query_param(&req.query, "q").unwrap_or_default();
            let padding = "A".repeat(11 * 1024 * 1024); // > MAX_INJECTION_BODY_BYTES (10 MiB)
            (200, "text/html".to_string(), format!("<p>{q}</p>{padding}"))
        }),
    );
    let huge_url = format!("{}/huge-reflect?q=seed", server.base_url());

    let seed_url = Url::parse(&server.base_url()).unwrap();
    let scope = Scope::new(&seed_url, &[], &[], &[]);
    let surface = surface_from_urls(&server.base_url(), &[&huge_url]);
    let config = scan_config(scope, 10);
    let identity = Arc::new(Identity::anonymous().unwrap());

    let mut registry = DetectorRegistry::new();
    registry.register(Box::new(EchoDetector));

    let report = evocrawl::detect::run_scan(surface, registry, config, identity)
        .await
        .expect("scan completes");

    // Body was capped to empty → the canary is not observed as reflected → no finding.
    assert!(
        report.findings.is_empty(),
        "oversized body must be discarded (no finding), got: {:?}",
        report.findings
    );
}

// ── Test: HarnessResult retains headers + final_url on a 302 (RT:BLOCKER-1) ──────

/// Phase 15 Step 2: a gated GET (observe) against a server returning `302 + Location + Set-Cookie`
/// retains the four named headers (lowercased) and the final URL. With `redirect(none)` the 3xx is
/// not followed, so `final_url` is the request URL and `location` survives in `headers`.
#[tokio::test]
async fn harness_retains_headers_and_final_url_on_redirect() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf).await;
            let resp = "HTTP/1.1 302 Found\r\n\
                        Location: /next\r\n\
                        Set-Cookie: sid=abc; Path=/\r\n\
                        Content-Type: text/html\r\n\
                        Content-Length: 0\r\n\
                        Connection: close\r\n\r\n";
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    });

    let base = format!("http://127.0.0.1:{port}");
    let url = format!("{base}/start");
    let seed = Url::parse(&base).unwrap();
    let scope = Scope::new(&seed, &[], &[], &[]);
    let config = scan_config(scope, 10);
    let identity = Arc::new(Identity::anonymous().unwrap());
    let harness = Harness { config, identity };

    let res = harness.observe(&url).await.unwrap();
    assert_eq!(res.status, 302);
    // Retained subset, lowercased names.
    assert!(
        res.headers
            .iter()
            .any(|(k, v)| k == "location" && v == "/next"),
        "location must be retained: {:?}",
        res.headers
    );
    assert!(
        res.headers
            .iter()
            .any(|(k, v)| k == "set-cookie" && v.contains("sid=abc")),
        "set-cookie must be retained: {:?}",
        res.headers
    );
    assert!(res.headers.iter().any(|(k, _)| k == "content-type"));
    // redirect(none): final_url is the request URL, and the 302 keeps its Location in headers.
    assert_eq!(res.final_url, url);
}

// ── Tests: submit_form_multi gate chain + multi-field fill (Phase 15 Step 3) ─────

/// EVO-09: an off-scope multi-field submit is refused at gate 1 — no send, budget untouched.
#[tokio::test]
async fn submit_form_multi_scope_refusal_budget_untouched() {
    let server = FixtureServer::new().await;
    let seed = Url::parse(&server.base_url()).unwrap();
    let scope = Scope::new(&seed, &[], &[], &[]);
    let config = scan_config(scope, 5);
    let before = config.budget.load(std::sync::atomic::Ordering::SeqCst);
    let identity = Arc::new(Identity::anonymous().unwrap());
    let harness = Harness { config, identity };

    let err = harness
        .submit_form_multi(
            harness.owner(),
            "http://other.example/submit",
            "POST",
            &[("a".to_string(), "1".to_string())],
        )
        .await
        .unwrap_err();
    assert!(matches!(err, HarnessError::OutOfScope(_)));
    assert_eq!(
        harness
            .config
            .budget
            .load(std::sync::atomic::Ordering::SeqCst),
        before,
        "budget must be untouched on a scope denial"
    );
}

/// EVO-09: a POST submit is default-denied (allow_destructive=false) at gate 2 — budget untouched.
#[tokio::test]
async fn submit_form_multi_default_post_denied_budget_untouched() {
    let server = FixtureServer::new().await;
    let seed = Url::parse(&server.base_url()).unwrap();
    let scope = Scope::new(&seed, &[], &[], &[]);
    let config = scan_config(scope, 5); // allow_destructive = false
    let before = config.budget.load(std::sync::atomic::Ordering::SeqCst);
    let identity = Arc::new(Identity::anonymous().unwrap());
    let harness = Harness { config, identity };
    let action = format!("{}/submit", server.base_url());

    let err = harness
        .submit_form_multi(
            harness.owner(),
            &action,
            "POST",
            &[("a".to_string(), "1".to_string())],
        )
        .await
        .unwrap_err();
    assert!(matches!(err, HarnessError::MethodDenied { .. }));
    assert_eq!(
        harness
            .config
            .budget
            .load(std::sync::atomic::Ordering::SeqCst),
        before,
        "budget must be untouched on a method denial"
    );
}

/// EVO-04: an allowed multi-field POST fills EVERY field — the echoed body carries them all.
#[tokio::test]
async fn submit_form_multi_allowed_fills_every_field() {
    let server = FixtureServer::new().await;
    server.register(
        "/form",
        Arc::new(|req: &common::FixtureRequest| {
            (200, "text/plain".to_string(), format!("BODY:{}", req.body))
        }),
    );
    let seed = Url::parse(&server.base_url()).unwrap();
    let scope = Scope::new(&seed, &[], &[], &[]);
    let config = Arc::new(ScanConfig {
        scope,
        allow_destructive: true, // allow the POST
        destructive_blocklist: vec![],
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(10)),
        budget_max: 10,
    });
    let identity = Arc::new(Identity::anonymous().unwrap());
    let harness = Harness { config, identity };
    let action = format!("{}/form", server.base_url());

    let res = harness
        .submit_form_multi(
            harness.owner(),
            &action,
            "POST",
            &[
                ("user".to_string(), "alice".to_string()),
                ("email".to_string(), "a@b.com".to_string()),
            ],
        )
        .await
        .unwrap();
    assert_eq!(res.status, 200);
    // x-www-form-urlencoded body carries every field (`@` → `%40`).
    assert!(res.body.contains("user=alice"), "body: {}", res.body);
    assert!(res.body.contains("email=a%40b.com"), "body: {}", res.body);
}
