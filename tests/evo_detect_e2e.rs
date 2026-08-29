//! Phase-18 detector-wiring proof (EVO-08b), authenticated evo egress (P18 Step 1), the
//! `crawl --evo` → `scan` pipeline (EVO-11), and fidelity self-labelling (OUT-06) — all over a
//! deterministic in-process fixture (no external network). The cargo gate.
//!
//! **NO detector-engine changes.** These tests drive the SHIPPED `XssDetector` + `IdorDetector`
//! (the exact registry `main.rs` builds) over the evo-enriched surface. An XSS AND an IDOR finding
//! land on surface reachable ONLY via an evolved fill→submit→reveal sequence; a BFS-only control
//! finds neither. The findings come entirely from the existing `CandidateExtractor` + v2 detectors.

mod common;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::time::Duration;

use evocrawl::auth::{Auth, AuthScope};
use evocrawl::crawl::{CrawlOptions, EvoRunConfig, crawl};
use evocrawl::destructive::default_blocklist;
use evocrawl::detect::harness::{Identity, ScanConfig};
use evocrawl::detect::idor::IdorDetector;
use evocrawl::detect::xss::XssDetector;
use evocrawl::detect::{DetectorRegistry, ScanReport, run_scan};
use evocrawl::evo::{EngineConfig, EvoEgressConfig};
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::report::{AttackSurface, ReportFormat, SignalFidelity};
use evocrawl::scope::Scope;
use url::Url;

use common::{FixtureRequest, FixtureServer};

// ── Fixtures ────────────────────────────────────────────────────────────────────

/// Percent-decode a named query parameter (the shipped harness URL-encodes injected XSS breakouts;
/// the fixture must decode to reflect them raw, mirroring the xss_integration fixtures).
fn decoded_query_param(query: &str, name: &str) -> Option<String> {
    url::form_urlencoded::parse(query.as_bytes())
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.into_owned())
}

/// The detector-wiring fixture: an XSS-vulnerable query param AND an IDOR-vulnerable endpoint
/// reachable ONLY via the evolved fill→submit→reveal of the `POST /submit` form.
///
/// - `/` seed: a BFS link to `/about` + a `POST /submit` form (`item` field).
/// - `/about` a plain BFS-reachable page.
/// - `/submit` reveals links to `/report?name=guest` (XSS surface) AND `/record/1001` (IDOR
///   surface) ONLY when the filled `item` field is submitted — never reached by BFS.
/// - `/report` reflects the `name` query param UNENCODED into an HTML text sink (reflected XSS).
/// - `/record/1001` returns the owner's private object to ANY authenticated identity (no per-object
///   authz check → IDOR); an unauthenticated request sees a distinct "login" page.
async fn detect_fixture() -> FixtureServer {
    let server = FixtureServer::new().await;

    server.register(
        "/",
        Arc::new(|_req| {
            (
                200,
                "text/html".to_string(),
                "<html><body>\
                 <a href=\"/about\">about</a>\
                 <form method=\"post\" action=\"/submit\">\
                 <input name=\"item\" type=\"text\">\
                 </form>\
                 </body></html>"
                    .to_string(),
            )
        }),
    );
    server.register(
        "/about",
        Arc::new(|_req| {
            (
                200,
                "text/html".to_string(),
                "<html><body><p>about page</p></body></html>".to_string(),
            )
        }),
    );
    // Fill→submit→reveal: the two vulnerable links appear ONLY when `item=` is submitted.
    server.register(
        "/submit",
        Arc::new(|req: &FixtureRequest| {
            let body = if req.body.contains("item=") {
                "<html><body><p>created</p>\
                 <a href=\"/report?name=guest\">report</a>\
                 <a href=\"/record/1001\">record</a>\
                 </body></html>"
                    .to_string()
            } else {
                "<html><body><p>nothing revealed</p></body></html>".to_string()
            };
            (200, "text/html".to_string(), body)
        }),
    );
    // Reflected XSS: `name` echoed UNENCODED into an HTML text context.
    server.register(
        "/report",
        Arc::new(|req: &FixtureRequest| {
            let name = decoded_query_param(&req.query, "name").unwrap_or_default();
            (
                200,
                "text/html".to_string(),
                format!("<html><body><p class=\"reflected\">{name}</p></body></html>"),
            )
        }),
    );
    // IDOR: the object is served to ANY authenticated identity (no per-object ownership check);
    // an unauthenticated client sees a distinct login page (the distinctness precondition holds).
    server.register(
        "/record/1001",
        Arc::new(|req: &FixtureRequest| {
            let authed = req
                .headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("authorization"));
            let body = if authed {
                "<html><body><h1>Order 1001</h1>\
                 <p>owner: alice, total: 42.00, items: widget, status: shipped</p>\
                 </body></html>"
                    .to_string()
            } else {
                "<html><body><p>please log in to view this record</p></body></html>".to_string()
            };
            (200, "text/html".to_string(), body)
        }),
    );

    server
}

/// The authenticated-egress fixture (P18 Step 1): the deep link is revealed ONLY when the `item`
/// submit ALSO carries a credential (an `Authorization` header) — i.e. a submit *behind a login*.
/// An unauthenticated evo run submits but the reveal never fires, so `/deep` stays unreachable.
async fn auth_gated_fixture() -> FixtureServer {
    let server = FixtureServer::new().await;

    server.register(
        "/",
        Arc::new(|_req| {
            (
                200,
                "text/html".to_string(),
                "<html><body>\
                 <form method=\"post\" action=\"/submit\">\
                 <input name=\"item\" type=\"text\">\
                 </form>\
                 </body></html>"
                    .to_string(),
            )
        }),
    );
    server.register(
        "/submit",
        Arc::new(|req: &FixtureRequest| {
            let filled = req.body.contains("item=");
            let authed = req
                .headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("authorization"));
            let body = if filled && authed {
                "<html><body><p>created</p><a href=\"/deep\">deep</a></body></html>".to_string()
            } else {
                "<html><body><p>nothing revealed</p></body></html>".to_string()
            };
            (200, "text/html".to_string(), body)
        }),
    );
    server.register(
        "/deep",
        Arc::new(|_req| {
            (
                200,
                "text/html".to_string(),
                "<html><body><h1>AUTHENTICATED DEEP STATE</h1></body></html>".to_string(),
            )
        }),
    );

    server
}

// ── Helpers ─────────────────────────────────────────────────────────────────────

/// Deterministic single-worker crawl options (evo `None` unless overridden), no auth.
fn base_opts() -> CrawlOptions {
    CrawlOptions {
        concurrency: 1,
        max_depth: 10,
        max_pages: 100,
        crawl_timeout: None,
        request_timeout: Duration::from_secs(5),
        max_redirects: 10,
        scope_hosts: Vec::new(),
        includes: Vec::new(),
        excludes: Vec::new(),
        rate_per_sec: 0,
        respect_robots: false,
        destructive_filter: true,
        destructive_blocklist: default_blocklist(),
        user_agent: "evocrawl-test/0.1".to_string(),
        auth: Auth::None,
        cookies_txt: None,
        cookies_json: None,
        headers_file: None,
        relogin_max_attempts: 0,
        relogin_backoff: Duration::from_millis(1),
        relogin_markers: Vec::new(),
        ladder: evocrawl::ladder::LadderConfig::default(),
        evo: None,
        deployment_id: None,
    }
}

/// A populated evo config: fixed seed, submit-forms permitted.
fn evo_cfg(seed: u64) -> EvoRunConfig {
    EvoRunConfig {
        engine: EngineConfig {
            seed,
            generations: 5,
            ..Default::default()
        },
        egress: EvoEgressConfig {
            submit_forms: true,
            max_requests: 0,
        },
        sidecar_bin: None,
        #[cfg(feature = "discover")]
        undoc_discovery: false,
        #[cfg(feature = "discover")]
        undoc_probe_budget: 0,
    }
}

/// The set of page URLs in a surface.
fn page_set(surface: &AttackSurface) -> BTreeSet<String> {
    surface.pages.iter().map(|p| p.url.clone()).collect()
}

/// Build a bearer-authenticated identity scoped to the seed origin.
fn bearer_identity(seed: &Url, label: &str, token: &str) -> Arc<Identity> {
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

/// Scan a frozen surface with the SHIPPED detector registry (`main.rs` shape): the reflected/stored
/// `XssDetector` + the cross-identity `IdorDetector` (owner + one "other" identity + anonymous).
/// No detector-engine changes — this is the exact registry the binary builds.
async fn scan_surface(base: &str, surface: AttackSurface) -> ScanReport {
    let seed = Url::parse(base).unwrap();
    let scope = Scope::new(&seed, &[], &[], &[]);
    let config = Arc::new(ScanConfig {
        scope,
        allow_destructive: false, // read-only default; XSS query params + IDOR GET replays only
        destructive_blocklist: default_blocklist(),
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(usize::MAX)),
        budget_max: 0,
    });

    let owner = bearer_identity(&seed, "owner", "owner-token");
    let other = bearer_identity(&seed, "other", "other-token");
    let anon = Arc::new(Identity::anonymous().unwrap());

    let mut registry = DetectorRegistry::new();
    registry.register(Box::new(XssDetector::new()));
    registry.register(Box::new(IdorDetector::new(vec![other], anon)));

    run_scan(surface, registry, config, owner).await.unwrap()
}

// ── Step 2 / EVO-08b: the detector-wiring payoff ─────────────────────────────────

#[tokio::test]
async fn evo_only_surface_yields_xss_and_idor_via_shipped_detectors() {
    let server = detect_fixture().await;
    let base = server.base_url();

    // BFS baseline pages (no evo).
    let bfs = crawl(&base, base_opts()).await.unwrap();
    let bfs_pages = page_set(&AttackSurface::from_report(&bfs));

    // Evo crawl: fill→submit→reveal surfaces the vulnerable pages.
    let mut evo_opts = base_opts();
    evo_opts.evo = Some(evo_cfg(42));
    let evo = crawl(&base, evo_opts).await.unwrap();
    let evo_surface = AttackSurface::from_report(&evo);
    let evo_pages = page_set(&evo_surface);
    let evo_only: BTreeSet<String> = evo_pages.difference(&bfs_pages).cloned().collect();

    // Sanity: the vulnerable surface is evo-ONLY (BFS never submitted the form).
    assert!(
        evo_only.iter().any(|u| u.contains("/report")),
        "evo-only surface must include the XSS /report page; evo_only={evo_only:?}"
    );
    assert!(
        evo_only.iter().any(|u| u.contains("/record/1001")),
        "evo-only surface must include the IDOR /record/1001 page; evo_only={evo_only:?}"
    );

    // Scan the evo surface with the shipped detectors — NO detector-engine changes.
    let report = scan_surface(&base, evo_surface).await;

    let xss = report
        .findings
        .iter()
        .find(|f| f.kind == "xss")
        .unwrap_or_else(|| panic!("expected an XSS finding; got {:?}", report.findings));
    let idor = report
        .findings
        .iter()
        .find(|f| f.kind == "idor")
        .unwrap_or_else(|| panic!("expected an IDOR finding; got {:?}", report.findings));

    // Both findings land on the evo-ONLY surface.
    assert!(
        xss.request.url.contains("/report") && xss.endpoint.contains("/report"),
        "XSS finding must be on the evo-only /report surface: {xss:?}"
    );
    assert!(
        idor.request.url.contains("/record/1001") && idor.endpoint.contains("/record"),
        "IDOR finding must be on the evo-only /record surface: {idor:?}"
    );
    assert_eq!(idor.cwe, Some(639), "IDOR is CWE-639");
    assert_eq!(xss.cwe, Some(79), "XSS is CWE-79");

    eprintln!(
        "EVO-ONLY FINDINGS: xss endpoint={} ({:?}); idor endpoint={} ({:?})",
        xss.endpoint, xss.confidence, idor.endpoint, idor.confidence
    );
}

// ── Step 2 control: BFS-only crawl → scan finds NEITHER ──────────────────────────

#[tokio::test]
async fn bfs_only_control_finds_neither_xss_nor_idor() {
    let server = detect_fixture().await;
    let base = server.base_url();

    // Plain BFS crawl never submits the form → the vulnerable pages are never revealed/crawled.
    let bfs = crawl(&base, base_opts()).await.unwrap();
    let bfs_surface = AttackSurface::from_report(&bfs);
    let report = scan_surface(&base, bfs_surface).await;

    assert!(
        report
            .findings
            .iter()
            .all(|f| f.kind != "xss" && f.kind != "idor"),
        "BFS-only control must find neither XSS nor IDOR (they are on evo-only surface): {:?}",
        report.findings
    );
}

// ── Step 1 / P18: authenticated evo egress reaches state unauth evo cannot ────────

#[tokio::test]
async fn authenticated_evo_reaches_state_unauth_evo_cannot() {
    let server = auth_gated_fixture().await;
    let base = server.base_url();

    // Unauthenticated evo run: submits, but the auth-gated reveal never fires → no /deep.
    let mut unauth = base_opts();
    unauth.evo = Some(evo_cfg(42));
    let u = crawl(&base, unauth).await.unwrap();
    let u_pages = page_set(&AttackSurface::from_report(&u));
    assert!(
        !u_pages.iter().any(|p| p.ends_with("/deep")),
        "unauthenticated evo must NOT reach the login-gated /deep: {u_pages:?}"
    );

    // Authenticated evo run: the SAME seed, now with a bearer credential the evo identity inherits
    // from the crawl session → the submit carries `Authorization` → the reveal fires → /deep.
    let mut auth = base_opts();
    auth.auth = Auth::Bearer("sekret".to_string());
    auth.evo = Some(evo_cfg(42));
    let a = crawl(&base, auth).await.unwrap();
    let a_pages = page_set(&AttackSurface::from_report(&a));
    assert!(
        a_pages.iter().any(|p| p.ends_with("/deep")),
        "authenticated evo (sharing the crawl session) must reach the login-gated /deep: {a_pages:?}"
    );
}

// ── Step 3 / EVO-11: crawl --evo -o file → scan file pipeline ─────────────────────

#[tokio::test]
async fn crawl_evo_to_file_then_scan_pipeline() {
    let server = detect_fixture().await;
    let base = server.base_url();

    let mut evo_opts = base_opts();
    evo_opts.evo = Some(evo_cfg(42));
    let evo = crawl(&base, evo_opts).await.unwrap();
    let surface = AttackSurface::from_report(&evo);

    // Emit the enriched surface to a file exactly as `crawl --evo -o surface.json` does.
    let path =
        std::env::temp_dir().join(format!("evocrawl_p18_pipeline_{}.json", std::process::id()));
    surface.write_to(&path, ReportFormat::Json).unwrap();

    // Read it back as `scan surface.json` does; the evo provenance + fidelity survive the round-trip.
    let data = std::fs::read_to_string(&path).unwrap();
    let loaded: AttackSurface = serde_json::from_str(&data).unwrap();
    assert!(
        !loaded.evo.is_empty(),
        "evo provenance persisted to the surface file"
    );
    assert!(
        loaded.evo_fidelity.is_some(),
        "the evo-run fidelity block persisted to the surface file"
    );

    let report = scan_surface(&base, loaded).await;
    assert!(report.findings.iter().any(|f| f.kind == "xss"));
    assert!(report.findings.iter().any(|f| f.kind == "idor"));

    let _ = std::fs::remove_file(&path);
}

// ── Step 4 / OUT-06: fidelity self-labelling in JSON + summary ────────────────────

#[tokio::test]
async fn evo_run_and_findings_self_label_fidelity() {
    let server = detect_fixture().await;
    let base = server.base_url();

    let mut evo_opts = base_opts();
    evo_opts.evo = Some(evo_cfg(42));
    let evo = crawl(&base, evo_opts).await.unwrap();
    let evo_surface = AttackSurface::from_report(&evo);

    // Crawl surface carries the honest top-level evo-run fidelity block (JSON + summary).
    let crawl_fid = evo_surface
        .evo_fidelity
        .expect("evo crawl surface carries the run fidelity block");
    assert_eq!(crawl_fid.submission, SignalFidelity::Inferred);
    assert_eq!(crawl_fid.state, SignalFidelity::Observed);
    assert_eq!(crawl_fid.surface, SignalFidelity::Observed);
    assert_eq!(crawl_fid.xss, SignalFidelity::Structural);
    let crawl_summary = evo_surface.summary();
    assert!(
        crawl_summary.contains("evo fidelity")
            && crawl_summary.contains("submission=Inferred")
            && crawl_summary.contains("xss=Structural"),
        "crawl summary must carry the honest fidelity line:\n{crawl_summary}"
    );
    let crawl_json = evo_surface.to_json_pretty().unwrap();
    assert!(
        crawl_json.contains("\"evo_fidelity\""),
        "crawl JSON carries evo_fidelity"
    );

    // Scan report: top-level block + per-finding labels in JSON.
    let report = scan_surface(&base, evo_surface).await;
    let json = serde_json::to_string_pretty(&report).unwrap();
    assert!(
        json.contains("\"evo_fidelity\""),
        "scan JSON carries evo_fidelity"
    );
    assert!(
        json.contains("\"finding_fidelity\""),
        "scan JSON carries finding_fidelity"
    );

    // The XSS finding self-labels: confirmation=structural, evo-derived, reached via inferred submit.
    let (xss_i, _) = report
        .findings
        .iter()
        .enumerate()
        .find(|(_, f)| f.kind == "xss")
        .expect("an XSS finding");
    let xss_fid = &report.finding_fidelity[xss_i];
    assert_eq!(
        xss_fid.confirmation,
        SignalFidelity::Structural,
        "xss is structural, not execution"
    );
    assert!(xss_fid.evo_derived, "xss finding is evo-derived");
    assert_eq!(
        xss_fid.reached_via_submission,
        Some(SignalFidelity::Inferred),
        "evo-derived finding reached via the INFERRED submission proxy"
    );

    // The IDOR finding self-labels: confirmation=observed (differential replay), evo-derived.
    let (idor_i, _) = report
        .findings
        .iter()
        .enumerate()
        .find(|(_, f)| f.kind == "idor")
        .expect("an IDOR finding");
    let idor_fid = &report.finding_fidelity[idor_i];
    assert_eq!(idor_fid.confirmation, SignalFidelity::Observed);
    assert!(idor_fid.evo_derived, "idor finding is evo-derived");

    // The scan summary carries the honest block + per-finding labels (OUT-06 summary side).
    let summary = report.summary();
    assert!(
        summary.contains("evo-run fidelity")
            && summary.contains("submission=Inferred")
            && summary.contains("xss=Structural"),
        "scan summary must carry the honest evo-run fidelity block:\n{summary}"
    );
    eprintln!("SCAN FIDELITY SUMMARY:\n{summary}");
}
