//! The stored-XSS pass as `scan` runs it: through `run_scan`, after every detector's candidates.

mod common;

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use parking_lot::Mutex;
use url::Url;

use evocrawl::detect::candidate::{Candidate, CandidateExtractor};
use evocrawl::detect::findings::{Confidence, Finding};
use evocrawl::detect::harness::{Harness, Identity, ScanConfig};
use evocrawl::detect::sarif::to_sarif;
use evocrawl::detect::xss::XssDetector;
use evocrawl::detect::{Detector, DetectorRegistry, ScanReport, run_scan};
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::report::{AttackSurface, PageEntry};
use evocrawl::scope::Scope;
use evocrawl::surface::{Form, Input, PageForm};

use common::{FixtureRequest, FixtureServer, blank_surface};

// ── fixtures ─────────────────────────────────────────────────────────────────

/// A site with a memory: `/write` keeps every value it receives, `/read` shows them all.
#[derive(Default)]
struct Site {
    values: Mutex<Vec<String>>,
    /// `METHOD /path?query` of every request, in order.
    seen: Mutex<Vec<String>>,
}

fn field_values(req: &FixtureRequest) -> Vec<String> {
    let source = if req.method == "GET" { &req.query } else { &req.body };
    url::form_urlencoded::parse(source.as_bytes()).map(|(_, v)| v.into_owned()).collect()
}

fn page(content: &str) -> (u16, String, String) {
    (200, "text/html".to_string(), format!("<html><body><p>{content}</p></body></html>"))
}

impl Site {
    fn record(&self, req: &FixtureRequest) {
        let query = if req.query.is_empty() { String::new() } else { format!("?{}", req.query) };
        self.seen.lock().push(format!("{} {}{query}", req.method, req.path));
    }

    /// Register `path` as a write that answers `ok` and keeps what it was given.
    fn write_at(self: &Arc<Self>, server: &FixtureServer, path: &str) {
        let site = self.clone();
        server.register(
            path,
            Arc::new(move |req: &FixtureRequest| {
                site.record(req);
                site.values.lock().extend(field_values(req));
                page("ok")
            }),
        );
    }

    /// Register `path` as a page that shows every kept value through `show`.
    fn read_at(self: &Arc<Self>, server: &FixtureServer, path: &str, show: fn(&str) -> String) {
        let site = self.clone();
        server.register(
            path,
            Arc::new(move |req: &FixtureRequest| {
                site.record(req);
                page(&site.values.lock().iter().map(|v| show(v)).collect::<String>())
            }),
        );
    }

    fn requests(&self) -> Vec<String> {
        self.seen.lock().clone()
    }
}

fn raw(v: &str) -> String {
    v.to_string()
}

fn surface(base: &str, pages: &[&str]) -> AttackSurface {
    let mut surface = blank_surface(base);
    surface.pages = pages
        .iter()
        .map(|p| PageEntry { url: format!("{base}{p}"), status: 200, auth_state: "unauthenticated".to_string() })
        .collect();
    surface
}

fn add_form(surface: &mut AttackSurface, method: &str, action: &str, fields: &[&str]) {
    let seed = surface.seed.clone();
    surface.forms.push(PageForm {
        url: format!("{seed}/").into(),
        form: Form {
            method: method.into(),
            action: format!("{seed}{action}").into(),
            inputs: fields
                .iter()
                .map(|f| Input { name: (*f).into(), kind: "text".into(), value: None, placeholder: None })
                .collect(),
            enctype: None,
        },
    });
}

fn config(base: &str, allow_destructive: bool, budget: usize) -> Arc<ScanConfig> {
    let seed = Url::parse(base).unwrap();
    Arc::new(ScanConfig {
        scope: Scope::new(&seed, &[], &[], &[]),
        allow_destructive,
        destructive_blocklist: vec![],
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(budget)),
        budget_max: budget,
    })
}

async fn scan(surface: AttackSurface, allow_destructive: bool, budget: usize) -> ScanReport {
    let mut registry = DetectorRegistry::new();
    registry.register(Box::new(XssDetector::new()));
    scan_with(registry, surface, allow_destructive, budget).await
}

async fn scan_with(registry: DetectorRegistry, surface: AttackSurface, allow_destructive: bool, budget: usize) -> ScanReport {
    let config = config(&surface.seed, allow_destructive, budget);
    run_scan(surface, registry, config, Arc::new(Identity::anonymous().unwrap())).await.unwrap()
}

fn stored(report: &ScanReport) -> Vec<&Finding> {
    report.findings.iter().filter(|f| f.evidence.starts_with("stored xss")).collect()
}

// ── tests ────────────────────────────────────────────────────────────────────

/// A value written by one address and shown on another is one Firm finding that names both.
#[tokio::test]
async fn a_stored_value_on_another_page_is_reported_once() {
    let server = FixtureServer::new().await;
    let site = Arc::new(Site::default());
    site.write_at(&server, "/write");
    site.read_at(&server, "/read", raw);
    let base = server.base_url();
    let mut s = surface(&base, &["/read"]);
    add_form(&mut s, "GET", "/write", &["q"]);

    let report = scan(s, false, 0).await;

    assert_eq!(report.findings.len(), 1, "{:?}", report.findings);
    let f = &report.findings[0];
    assert_eq!((f.kind.as_str(), f.cwe, f.confidence, f.param.as_str()), ("xss", Some(79), Confidence::Firm, "q"));
    assert!(f.evidence.starts_with("stored xss"), "{}", f.evidence);
    assert!(f.evidence.contains(&format!("inject: {base}/write ")), "{}", f.evidence);
    assert!(f.evidence.contains(&format!("observe: {base}/read]")), "{}", f.evidence);
    assert!(report.notes.is_empty(), "{:?}", report.notes);
}

/// A form that posts to its own page (a guest book): the page is read after the plant. Without
/// `allow_destructive` nothing is posted, and the field is counted once.
#[tokio::test]
async fn a_form_that_posts_to_its_own_page_is_reported_only_with_allow_destructive() {
    let server = FixtureServer::new().await;
    let site = Arc::new(Site::default());
    let guest = site.clone();
    server.register(
        "/guest",
        Arc::new(move |req: &FixtureRequest| {
            guest.record(req);
            if req.method == "POST" {
                guest.values.lock().extend(field_values(req));
                return page("thanks");
            }
            page(&guest.values.lock().concat())
        }),
    );
    let base = server.base_url();
    let mut s = surface(&base, &["/guest"]);
    add_form(&mut s, "POST", "/guest", &["q"]);

    let report = scan(s.clone(), true, 0).await;
    assert_eq!(report.findings.len(), 1, "{:?}", report.findings);
    assert_eq!(stored(&report).len(), 1, "{:?}", report.findings);
    assert!(report.notes.is_empty(), "{:?}", report.notes);

    site.seen.lock().clear();
    site.values.lock().clear();
    let report = scan(s, false, 0).await;
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    assert!(site.requests().iter().all(|r| !r.starts_with("POST")), "{:?}", site.requests());
    assert_eq!(report.notes, ["xss (1 field not tested: 1 refused by the method gate)"]);
}

fn encoded(v: &str) -> String {
    v.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

/// The encoded twin of the stored value is no finding.
#[tokio::test]
async fn a_stored_value_shown_encoded_is_no_finding() {
    let server = FixtureServer::new().await;
    let site = Arc::new(Site::default());
    site.write_at(&server, "/write");
    site.read_at(&server, "/read", encoded);
    let base = server.base_url();
    let mut s = surface(&base, &["/read"]);
    add_form(&mut s, "GET", "/write", &["q"]);

    let report = scan(s, false, 0).await;

    assert!(report.findings.is_empty(), "{:?}", report.findings);
    assert!(site.requests().iter().any(|r| r == "GET /read"), "the page was read: {:?}", site.requests());
}

/// A field whose request fails and a page whose request fails do not lose the finding of the
/// others, and the note names both.
#[tokio::test]
async fn one_failing_field_and_one_failing_page_do_not_lose_the_finding() {
    let server = FixtureServer::new().await;
    let site = Arc::new(Site::default());
    site.write_at(&server, "/write");
    site.read_at(&server, "/read", raw);
    // a handler that panics drops the connection: the request fails
    server.register("/boom", Arc::new(|_: &FixtureRequest| panic!("no answer")));
    let base = server.base_url();
    let mut s = surface(&base, &["/boom", "/read"]);
    add_form(&mut s, "GET", "/boom", &["q"]);
    add_form(&mut s, "GET", "/write", &["q"]);

    let report = scan(s, false, 0).await;

    // `/boom` is also a page: it is read, and fails too
    assert_eq!(stored(&report).len(), 1, "{:?}", report.findings);
    assert_eq!(report.notes.len(), 1, "{:?}", report.notes);
    assert!(report.notes[0].contains("1 field not tested: 1 request failed"), "{:?}", report.notes);
}

#[tokio::test]
async fn a_failing_page_does_not_lose_the_finding_of_a_later_page() {
    let server = FixtureServer::new().await;
    let site = Arc::new(Site::default());
    site.write_at(&server, "/write");
    site.read_at(&server, "/read", raw);
    server.register("/boom", Arc::new(|_: &FixtureRequest| panic!("no answer")));
    let base = server.base_url();
    let mut s = surface(&base, &["/boom", "/read"]);
    add_form(&mut s, "GET", "/write", &["q"]);

    let report = scan(s, false, 0).await;

    assert_eq!(stored(&report).len(), 1, "{:?}", report.findings);
    assert_eq!(report.notes, ["xss: stored pass: 1 page not read (refused, cut, failed or answered with an error status)"]);
}

/// The addresses of planted GET query and path fields are read after every other page address, and
/// each address is read once, however often the surface lists it.
#[tokio::test]
async fn addresses_of_planted_get_fields_are_read_last_and_once() {
    let server = FixtureServer::new().await;
    let site = Arc::new(Site::default());
    site.write_at(&server, "/write");
    site.read_at(&server, "/read", raw);
    site.read_at(&server, "/other", raw);
    let base = server.base_url();
    let s = surface(&base, &["/write?q=seed", "/read", "/read", "/other"]);

    let report = scan(s, false, 0).await;

    assert_eq!(stored(&report).len(), 1, "{:?}", report.findings);
    let reads: Vec<String> = site
        .requests()
        .into_iter()
        .filter(|r| ["GET /write?q=seed", "GET /read", "GET /other"].contains(&r.as_str()))
        .collect();
    assert_eq!(reads, ["GET /read", "GET /other", "GET /write?q=seed"]);
}

/// Two addresses of one endpoint and field are one finding, although both planted values are shown.
#[tokio::test]
async fn two_values_of_one_endpoint_and_field_are_one_stored_finding() {
    let server = FixtureServer::new().await;
    let site = Arc::new(Site::default());
    site.write_at(&server, "/write");
    site.read_at(&server, "/read", raw);
    let base = server.base_url();
    let s = surface(&base, &["/write?q=a", "/write?q=b", "/read"]);

    let report = scan(s, false, 0).await;

    assert_eq!(stored(&report).len(), 1, "{:?}", report.findings);
}

/// A later detector that counts what it could send.
struct Later(Arc<Mutex<usize>>);

impl Detector for Later {
    fn name(&self) -> &str {
        "later"
    }

    fn candidates(&self, surface: &AttackSurface) -> Vec<Candidate> {
        CandidateExtractor::extract(surface).into_iter().take(1).collect()
    }

    fn run<'a>(
        &'a self,
        candidate: &'a Candidate,
        harness: &'a Harness,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<Vec<Finding>>> + Send + 'a>> {
        Box::pin(async move {
            if harness.inject(candidate, "later").await.is_ok() {
                *self.0.lock() += 1;
            }
            Ok(Vec::new())
        })
    }
}

/// Three fields that answer `ok` (one reflected-pass request each), then one request of a later
/// detector, then the stored pass with what is left of `budget`.
async fn limited(budget: usize) -> (ScanReport, usize, Vec<String>) {
    let server = FixtureServer::new().await;
    let site = Arc::new(Site::default());
    site.write_at(&server, "/write");
    for p in ["/p1", "/p2", "/p3"] {
        site.read_at(&server, p, raw);
    }
    let base = server.base_url();
    let mut s = surface(&base, &["/p1", "/p2", "/p3"]);
    add_form(&mut s, "GET", "/write", &["a", "b", "c"]);
    let later = Arc::new(Mutex::new(0));
    let mut registry = DetectorRegistry::new();
    registry.register(Box::new(XssDetector::new()));
    registry.register(Box::new(Later(later.clone())));
    let report = scan_with(registry, s, false, budget).await;
    let later = *later.lock();
    (report, later, site.requests())
}

/// 8 requests: 3 reflected, 1 of the later detector, 4 left. Half is kept for reading, so two
/// fields are planted and two pages read.
#[tokio::test]
async fn a_small_limit_holds_and_the_note_names_what_was_left_out() {
    let (report, later, requests) = limited(8).await;

    assert_eq!(requests.len(), 8, "{requests:?}");
    assert_eq!(later, 1, "{requests:?}");
    assert_eq!(requests.iter().filter(|r| r.contains("data-evo")).count(), 2, "{requests:?}");
    assert_eq!(requests.iter().filter(|r| r.starts_with("GET /p")).count(), 2, "{requests:?}");
    assert_eq!(stored(&report).len(), 2, "{:?}", report.findings);
    assert_eq!(report.notes, ["xss: stored pass over the injection limit: 1 field not planted, 1 form not planted as a whole, 1 page not read"]);
}

/// With one request left a plant could never be seen: nothing is sent, and all is counted.
#[tokio::test]
async fn with_fewer_than_two_requests_left_the_stored_pass_sends_nothing() {
    for (budget, total) in [(5, 4), (4, 4)] {
        let (report, later, requests) = limited(budget).await;
        assert_eq!(requests.len(), total, "{budget}: {requests:?}");
        assert_eq!(later, 1, "{budget}");
        assert!(!requests.iter().any(|r| r.contains("data-evo")), "{budget}: {requests:?}");
        assert_eq!(report.notes, ["xss: stored pass over the injection limit: 3 fields not planted, 1 form not planted as a whole, 3 pages not read"], "{budget}");
    }
}

/// A limit that covers everything adds no note.
#[tokio::test]
async fn a_limit_that_covers_the_stored_pass_adds_no_note() {
    let (report, _, requests) = limited(100).await;
    // 3 reflected, the later detector, 3 fields, the whole form, 3 pages
    assert_eq!(requests.len(), 3 + 1 + 3 + 1 + 3, "{requests:?}");
    assert!(report.notes.is_empty(), "{:?}", report.notes);
}

fn fingerprints(report: &ScanReport) -> Vec<String> {
    to_sarif(report)["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["partialFingerprints"]["evocrawl/v1"].as_str().unwrap().to_string())
        .collect()
}

/// A field that is reflected and also stored gives both findings, with different fingerprints; the
/// fingerprint of a reflected finding stays what it was (FNV-1a of `kind|method|endpoint|param`).
#[tokio::test]
async fn a_reflected_and_a_stored_finding_of_one_field_have_different_fingerprints() {
    let server = FixtureServer::new().await;
    let site = Arc::new(Site::default());
    let writer = site.clone();
    server.register(
        "/write",
        Arc::new(move |req: &FixtureRequest| {
            let values = field_values(req);
            writer.values.lock().extend(values.clone());
            page(&values.concat())
        }),
    );
    site.read_at(&server, "/read", raw);
    let base = server.base_url();
    let mut s = surface(&base, &["/read"]);
    add_form(&mut s, "GET", "/write", &["q"]);

    let mut report = scan(s, false, 0).await;

    assert_eq!(report.findings.len(), 2, "{:?}", report.findings);
    assert_eq!(stored(&report).len(), 1, "{:?}", report.findings);
    let prints = fingerprints(&report);
    assert_ne!(prints[0], prints[1]);

    let mut fixed = report.findings.iter().find(|f| !f.evidence.starts_with("stored xss")).unwrap().clone();
    fixed.endpoint = "http://h/s?q".to_string();
    report.findings = vec![fixed];
    assert_eq!(fingerprints(&report), ["680939c38e510d16"]);
}

/// The command: `scan --scan xss` on a surface file reports the stored finding.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_scan_command_reports_a_stored_finding() {
    let server = FixtureServer::new().await;
    let site = Arc::new(Site::default());
    site.write_at(&server, "/write");
    site.read_at(&server, "/read", raw);
    let base = server.base_url();
    let mut s = surface(&base, &["/read"]);
    add_form(&mut s, "GET", "/write", &["q"]);
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"));
    let input = dir.join(format!("stored_xss_{}.json", std::process::id()));
    let output = dir.join(format!("stored_xss_{}.out.json", std::process::id()));
    std::fs::write(&input, serde_json::to_string(&s).unwrap()).unwrap();

    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_evocrawl"));
    command.arg("scan").arg(&input).args(["--scan", "xss", "--format", "json", "-o"]).arg(&output);
    let ran = tokio::task::spawn_blocking(move || command.env("TOKIO_WORKER_THREADS", "4").output().unwrap()).await.unwrap();

    assert!(ran.status.success(), "{}", String::from_utf8_lossy(&ran.stderr));
    let report: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&output).unwrap()).unwrap();
    let _ = std::fs::remove_file(&input);
    let _ = std::fs::remove_file(&output);
    let findings = report["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert!(findings[0]["evidence"].as_str().unwrap().starts_with("stored xss"), "{findings:?}");
}

/// A field and a page whose address the secret scan withheld are left out, with no request and no
/// note.
#[cfg(feature = "secretscan")]
#[tokio::test]
async fn a_withheld_address_is_neither_planted_nor_read() {
    let server = FixtureServer::new().await;
    let site = Arc::new(Site::default());
    site.write_at(&server, "/write");
    site.read_at(&server, "/read", raw);
    let base = server.base_url();
    let mut s = surface(&base, &["/read"]);
    add_form(&mut s, "GET", "/write", &["q"]);
    // what the scan puts in place of an address that held a credential
    let withheld = "https://redacted.invalid/";
    s.pages.push(PageEntry { url: withheld.to_string(), status: 200, auth_state: "unauthenticated".to_string() });
    add_form(&mut s, "GET", "/write", &["r"]);
    s.forms[1].form.action = withheld.into();

    let report = scan(s, false, 0).await;

    assert_eq!(stored(&report).len(), 1, "{:?}", report.findings);
    assert!(report.notes.is_empty(), "{:?}", report.notes);
}

/// With `inject` the family-coverage table says what the note says, also when only the stored pass
/// left something out.
#[cfg(feature = "inject")]
#[tokio::test]
async fn a_stored_pass_gap_is_a_degraded_family_coverage_row() {
    let (report, _, _) = limited(8).await;

    let row = report.family_coverage.iter().find(|r| r.family == "xss").unwrap_or_else(|| panic!("{:?}", report.family_coverage));
    assert_eq!(row.status, evocrawl::capability::CapabilityStatus::Degraded);
    assert!(row.note.contains("1 field not planted, 1 form not planted as a whole, 1 page not read"), "{}", row.note);
}

/// `/post?id=1` has the GET field `id` and also shows the comments that its POST form stores.
#[tokio::test]
async fn a_comment_form_on_a_page_with_a_query_is_found() {
    let server = FixtureServer::new().await;
    let site = Arc::new(Site::default());
    let post = site.clone();
    server.register(
        "/post",
        Arc::new(move |req: &FixtureRequest| {
            post.record(req);
            if req.method == "POST" {
                post.values.lock().extend(field_values(req));
                return page("thanks");
            }
            page(&post.values.lock().concat())
        }),
    );
    let base = server.base_url();
    let mut s = surface(&base, &["/post?id=1"]);
    add_form(&mut s, "POST", "/post?id=1", &["comment"]);

    let report = scan(s, true, 0).await;

    let found = stored(&report);
    assert_eq!(found.iter().map(|f| f.param.as_str()).collect::<Vec<_>>(), ["comment"], "{:?}", report.findings);
}

/// A GET search form with action `/` does not stop `/` from being read.
#[tokio::test]
async fn a_get_form_does_not_stop_its_action_page_from_being_read() {
    let server = FixtureServer::new().await;
    let site = Arc::new(Site::default());
    site.write_at(&server, "/write");
    site.read_at(&server, "/", raw);
    let base = server.base_url();
    let mut s = surface(&base, &["/"]);
    add_form(&mut s, "GET", "/", &["s"]);
    add_form(&mut s, "GET", "/write", &["q"]);

    let report = scan(s, false, 0).await;

    assert_eq!(stored(&report).len(), 1, "{:?} {:?}", report.findings, site.requests());
}

/// A surface without a page address plants nothing and says so.
#[tokio::test]
async fn without_a_page_to_read_nothing_is_planted() {
    let server = FixtureServer::new().await;
    let site = Arc::new(Site::default());
    site.write_at(&server, "/write");
    let base = server.base_url();
    let mut s = surface(&base, &[]);
    add_form(&mut s, "GET", "/write", &["q", "r"]);

    let report = scan(s, false, 0).await;

    assert!(!site.requests().iter().any(|r| r.contains("data-evo")), "{:?}", site.requests());
    assert_eq!(report.notes, ["xss: stored pass: 2 fields not tested: no page to read"]);
}

/// A detector that may change the scan's account: it sends as much as it is allowed to.
struct Changer(Arc<Mutex<usize>>);

impl Detector for Changer {
    fn name(&self) -> &str {
        "changer"
    }

    fn may_change_account(&self) -> bool {
        true
    }

    fn candidates(&self, surface: &AttackSurface) -> Vec<Candidate> {
        CandidateExtractor::extract(surface).into_iter().take(1).collect()
    }

    fn run<'a>(
        &'a self,
        candidate: &'a Candidate,
        harness: &'a Harness,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<Vec<Finding>>> + Send + 'a>> {
        Box::pin(async move {
            for _ in 0..50 {
                if harness.inject(candidate, "changer").await.is_ok() {
                    *self.0.lock() += 1;
                }
            }
            Ok(Vec::new())
        })
    }
}

/// The stored pass runs before the detector that may change the account, and leaves it half of the
/// remaining limit: 13 requests are 3 reflected, 5 of the stored pass and 5 of the later detector.
#[tokio::test]
async fn the_stored_pass_runs_before_a_detector_that_may_change_the_account() {
    let server = FixtureServer::new().await;
    let site = Arc::new(Site::default());
    site.write_at(&server, "/write");
    for p in ["/p1", "/p2", "/p3"] {
        site.read_at(&server, p, raw);
    }
    let base = server.base_url();
    let mut s = surface(&base, &["/p1", "/p2", "/p3"]);
    add_form(&mut s, "GET", "/write", &["a", "b", "c"]);
    let sent = Arc::new(Mutex::new(0));
    let mut registry = DetectorRegistry::new();
    registry.register(Box::new(XssDetector::new()));
    registry.register(Box::new(Changer(sent.clone())));

    let report = scan_with(registry, s, false, 13).await;

    let requests = site.requests();
    assert_eq!(requests.len(), 13, "{requests:?}");
    assert_eq!(*sent.lock(), 5, "{requests:?}");
    let first_change = requests.iter().position(|r| r.contains("changer")).unwrap();
    assert_eq!(first_change, 8, "{requests:?}");
    assert_eq!(requests.iter().filter(|r| r.contains("data-evo")).count(), 2, "{requests:?}");
    assert_eq!(report.notes, ["xss: stored pass over the injection limit: 1 field not planted, 1 form not planted as a whole"]);
}

/// A plant whose answer is cut may have been stored: its marker is looked for, and the field is not
/// counted as untested.
#[tokio::test]
async fn a_cut_answer_to_the_plant_does_not_lose_the_finding() {
    let server = FixtureServer::new().await;
    let site = Arc::new(Site::default());
    let writer = site.clone();
    server.register(
        "/write",
        Arc::new(move |req: &FixtureRequest| {
            let values = field_values(req);
            let plant = values.iter().any(|v| v.contains("data-evo"));
            writer.values.lock().extend(values);
            // over the body limit of the harness (10 MiB)
            page(&if plant { "x".repeat(11 * 1024 * 1024) } else { "ok".to_string() })
        }),
    );
    site.read_at(&server, "/read", raw);
    let base = server.base_url();
    let mut s = surface(&base, &["/read"]);
    add_form(&mut s, "GET", "/write", &["q"]);

    let report = scan(s, false, 0).await;

    assert_eq!(stored(&report).len(), 1, "{:?} {:?}", report.findings, report.notes);
    assert!(report.notes.is_empty(), "{:?}", report.notes);
}

/// A POST field that the method gate refuses is counted for that reason only, also when the limit
/// is used up: three GET fields are over the limit, not four.
#[tokio::test]
async fn a_refused_post_field_is_not_counted_for_the_limit_too() {
    let server = FixtureServer::new().await;
    let site = Arc::new(Site::default());
    site.write_at(&server, "/write");
    let base = server.base_url();
    let mut s = surface(&base, &["/p1", "/p2", "/p3"]);
    add_form(&mut s, "GET", "/write", &["a", "b", "c"]);
    add_form(&mut s, "POST", "/write", &["d"]);

    let report = scan(s, false, 4).await;

    assert_eq!(
        report.notes,
        ["xss (1 field not tested: 1 refused by the method gate); stored pass over the injection limit: 3 fields not planted, 1 form not planted as a whole, 3 pages not read"]
    );
}

// ── what a browser renders ───────────────────────────────────────────────────

/// The kept values inside a JSON answer: a browser does not render it as markup.
fn json_read(server: &FixtureServer, site: &Arc<Site>, path: &str) {
    let site = site.clone();
    server.register(
        path,
        Arc::new(move |req: &FixtureRequest| {
            site.record(req);
            (200, "application/json".to_string(), serde_json::json!({ "text": site.values.lock().concat() }).to_string())
        }),
    );
}

/// A marker in an answer that is not markup is at most Tentative, and a later page that renders it
/// replaces that finding: one Firm finding, naming the rendering page.
#[tokio::test]
async fn a_stored_value_in_a_json_answer_is_not_firm() {
    let server = FixtureServer::new().await;
    let site = Arc::new(Site::default());
    site.write_at(&server, "/write");
    json_read(&server, &site, "/api");
    site.read_at(&server, "/read", raw);
    let base = server.base_url();
    let mut s = surface(&base, &["/api"]);
    add_form(&mut s, "GET", "/write", &["q"]);

    let report = scan(s.clone(), false, 0).await;
    assert_eq!(stored(&report).iter().map(|f| f.confidence).collect::<Vec<_>>(), [Confidence::Tentative], "{:?}", report.findings);

    s.pages.extend(surface(&base, &["/read"]).pages);
    let report = scan(s, false, 0).await;
    let found = stored(&report);
    assert_eq!(found.len(), 1, "{:?}", report.findings);
    assert_eq!(found[0].confidence, Confidence::Firm);
    assert!(found[0].evidence.contains(&format!("observe: {base}/read]")), "{}", found[0].evidence);
}

/// The same for the reflected pass.
#[tokio::test]
async fn a_value_reflected_in_a_json_answer_is_not_firm() {
    let server = FixtureServer::new().await;
    server.register(
        "/j",
        Arc::new(|req: &FixtureRequest| {
            (200, "application/json".to_string(), serde_json::json!({ "q": field_values(req).concat() }).to_string())
        }),
    );
    let base = server.base_url();

    let report = scan(surface(&base, &["/j?q=seed"]), false, 0).await;

    assert_eq!(report.findings.iter().map(|f| f.confidence).collect::<Vec<_>>(), [Confidence::Tentative], "{:?}", report.findings);
}

/// A page that the bounded parse cannot follow to the end gives Tentative; a later page that renders
/// the value replaces it.
#[tokio::test]
async fn a_later_firm_page_replaces_a_tentative_one() {
    let server = FixtureServer::new().await;
    let site = Arc::new(Site::default());
    site.write_at(&server, "/write");
    site.read_at(&server, "/deep", |v| format!("{}<svg><p></p><style>{v}</style>", "<div>".repeat(100)));
    site.read_at(&server, "/read", raw);
    let base = server.base_url();
    let mut s = surface(&base, &["/deep"]);
    add_form(&mut s, "GET", "/write", &["q"]);

    let report = scan(s.clone(), false, 0).await;
    assert_eq!(stored(&report).iter().map(|f| f.confidence).collect::<Vec<_>>(), [Confidence::Tentative], "{:?}", report.findings);

    s.pages.extend(surface(&base, &["/read"]).pages);
    let report = scan(s, false, 0).await;
    let found = stored(&report);
    assert_eq!(found.iter().map(|f| f.confidence).collect::<Vec<_>>(), [Confidence::Firm], "{:?}", report.findings);
    assert!(found[0].evidence.contains(&format!("observe: {base}/read]")), "{}", found[0].evidence);
}

// ── a form that keeps one record ─────────────────────────────────────────────

/// `/profile` keeps ONE record of `name` and `bio`: every write replaces both. The field `shown_raw`
/// is shown as it is, the other encoded. A write without the hidden token is refused.
async fn profile(shown_raw: &'static str) -> (Vec<(String, Confidence)>, ScanReport) {
    let server = FixtureServer::new().await;
    let record: Arc<Mutex<Vec<(String, String)>>> = Arc::default();
    let kept = record.clone();
    server.register(
        "/profile",
        Arc::new(move |req: &FixtureRequest| {
            if req.method == "POST" {
                let sent: Vec<(String, String)> = url::form_urlencoded::parse(req.body.as_bytes()).into_owned().collect();
                if !sent.iter().any(|(k, v)| k == "token" && v == "t0k") {
                    return page("refused");
                }
                *kept.lock() = sent;
                return page("saved");
            }
            let shown: String = kept
                .lock()
                .iter()
                .filter(|(k, _)| k != "token")
                .map(|(k, v)| if k == shown_raw { v.clone() } else { encoded(v) })
                .collect();
            page(&shown)
        }),
    );
    let base = server.base_url();
    let mut s = surface(&base, &["/profile"]);
    add_form(&mut s, "POST", "/profile", &["name", "bio", "token"]);
    s.forms[0].form.inputs[2] = Input { name: "token".into(), kind: "hidden".into(), value: Some("t0k".into()), placeholder: None };
    let report = scan(s, true, 0).await;
    let found = stored(&report).iter().map(|f| (f.param.clone(), f.confidence)).collect();
    (found, report)
}

#[tokio::test]
async fn an_earlier_field_of_a_one_record_form_is_found() {
    let (found, report) = profile("name").await;
    assert_eq!(found, [("name".to_string(), Confidence::Firm)], "{:?}", report.findings);
    assert!(report.notes.is_empty(), "{:?}", report.notes);
}

#[tokio::test]
async fn the_last_field_of_a_one_record_form_is_found_once() {
    let (found, report) = profile("bio").await;
    assert_eq!(found, [("bio".to_string(), Confidence::Firm)], "{:?}", report.findings);
}

// ── counting ─────────────────────────────────────────────────────────────────

/// A GET field refused for its address is counted for that reason, not for the limit too.
#[tokio::test]
async fn a_refused_get_field_is_not_counted_for_the_limit_too() {
    let server = FixtureServer::new().await;
    let site = Arc::new(Site::default());
    site.write_at(&server, "/write");
    let base = server.base_url();
    let mut s = surface(&base, &["/p1"]);
    add_form(&mut s, "GET", "/write", &["a", "b"]);
    add_form(&mut s, "GET", "/write", &["c"]);
    s.forms[1].form.action = "http://other.invalid/write".into();

    let report = scan(s, false, 3).await;

    assert_eq!(
        report.notes,
        ["xss (1 field not tested: 1 out of scope); stored pass over the injection limit: 2 fields not planted, 1 form not planted as a whole, 1 page not read"]
    );
}

/// A page that redirects, asks for a login or fails is searched, and counts as not read.
#[tokio::test]
async fn a_page_with_an_error_status_counts_as_not_read() {
    for status in [302u16, 401, 403, 429, 500, 503] {
        let server = FixtureServer::new().await;
        let site = Arc::new(Site::default());
        site.write_at(&server, "/write");
        site.read_at(&server, "/read", raw);
        server.register("/gone", Arc::new(move |_: &FixtureRequest| (status, "text/html".to_string(), String::new())));
        let shown = site.clone();
        server.register("/error", Arc::new(move |_: &FixtureRequest| (status, "text/html".to_string(), shown.values.lock().concat())));
        let base = server.base_url();
        let mut s = surface(&base, &["/gone", "/error"]);
        add_form(&mut s, "GET", "/write", &["q"]);

        let report = scan(s, false, 0).await;

        assert_eq!(stored(&report).len(), 1, "{status}: {:?}", report.findings);
        let expected = if status == 302 { Confidence::Tentative } else { Confidence::Firm };
        assert_eq!(stored(&report)[0].confidence, expected, "{status}");
        assert_eq!(report.notes, ["xss: stored pass: 2 pages not read (refused, cut, failed or answered with an error status)"], "{status}");
    }
}

// ── order, share and hook ────────────────────────────────────────────────────

/// The address of a planted path segment is read last too.
#[tokio::test]
async fn the_address_of_a_planted_path_segment_is_read_last() {
    let server = FixtureServer::new().await;
    let site = Arc::new(Site::default());
    site.read_at(&server, "/read", raw);
    let other = site.clone();
    server.register_fallback(Arc::new(move |req: &FixtureRequest| {
        other.record(req);
        page("ok")
    }));
    let base = server.base_url();

    scan(surface(&base, &["/item/42", "/read"]), false, 0).await;

    let reads: Vec<String> = site.requests().into_iter().filter(|r| ["GET /item/42", "GET /read"].contains(&r.as_str())).collect();
    assert_eq!(reads, ["GET /read", "GET /item/42"]);
}

/// The half of an odd rest is rounded down for the stored pass: of 11 it gets 5, the later
/// detector 6.
#[tokio::test]
async fn the_share_before_an_account_changing_detector_is_rounded_down() {
    let server = FixtureServer::new().await;
    let site = Arc::new(Site::default());
    site.write_at(&server, "/write");
    for p in ["/p1", "/p2", "/p3"] {
        site.read_at(&server, p, raw);
    }
    let base = server.base_url();
    let mut s = surface(&base, &["/p1", "/p2", "/p3"]);
    add_form(&mut s, "GET", "/write", &["a", "b", "c"]);
    let sent = Arc::new(Mutex::new(0));
    let mut registry = DetectorRegistry::new();
    registry.register(Box::new(XssDetector::new()));
    registry.register(Box::new(Changer(sent.clone())));

    scan_with(registry, s, false, 14).await;

    assert_eq!(*sent.lock(), 6, "{:?}", site.requests());
}

/// Fields that a gate refuses take nothing from the share of the stored pass.
#[tokio::test]
async fn a_refused_plant_does_not_use_up_the_share() {
    let server = FixtureServer::new().await;
    let site = Arc::new(Site::default());
    site.write_at(&server, "/write");
    for p in ["/p1", "/p2", "/p3"] {
        site.read_at(&server, p, raw);
    }
    let base = server.base_url();
    let mut s = surface(&base, &["/p1", "/p2", "/p3"]);
    // one field for each form: no plant of a whole form
    add_form(&mut s, "POST", "/write", &["d"]);
    add_form(&mut s, "POST", "/write", &["e"]);
    add_form(&mut s, "GET", "/write", &["a"]);
    add_form(&mut s, "GET", "/write", &["b"]);
    let sent = Arc::new(Mutex::new(0));
    let mut registry = DetectorRegistry::new();
    registry.register(Box::new(XssDetector::new()));
    registry.register(Box::new(Changer(sent.clone())));

    // 2 reflected, 10 left, 5 for the stored pass: 2 plants and 3 reads
    scan_with(registry, s, false, 12).await;

    let requests = site.requests();
    assert_eq!(requests.iter().filter(|r| r.contains("data-evo")).count(), 2, "{requests:?}");
    assert_eq!(requests.iter().filter(|r| r.starts_with("GET /p")).count(), 3, "{requests:?}");
}

/// A detector whose pass over the surface fails.
struct Failing;

impl Detector for Failing {
    fn name(&self) -> &str {
        "failing"
    }

    fn candidates(&self, _surface: &AttackSurface) -> Vec<Candidate> {
        Vec::new()
    }

    fn run<'a>(
        &'a self,
        _candidate: &'a Candidate,
        _harness: &'a Harness,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<Vec<Finding>>> + Send + 'a>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn after_candidates<'a>(
        &'a self,
        _surface: &'a AttackSurface,
        _harness: &'a Harness,
        _allowance: Option<usize>,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<Vec<Finding>>> + Send + 'a>> {
        Box::pin(async { Err(anyhow::anyhow!("text of the target")) })
    }
}

#[derive(Clone, Default)]
struct Log(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Log {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A failing pass is logged, the passes after it run, and with the secret scan the log holds no text
/// of the target.
#[tokio::test]
async fn a_failing_pass_is_logged_and_the_others_run() {
    let server = FixtureServer::new().await;
    let site = Arc::new(Site::default());
    site.write_at(&server, "/write");
    site.read_at(&server, "/read", raw);
    let base = server.base_url();
    let mut s = surface(&base, &["/read"]);
    add_form(&mut s, "GET", "/write", &["q"]);
    let log = Log::default();
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt().with_writer(move || writer.clone()).with_ansi(false).finish();
    common::init_tracing();
    let _guard = tracing::subscriber::set_default(subscriber);
    let mut registry = DetectorRegistry::new();
    registry.register(Box::new(Failing));
    registry.register(Box::new(XssDetector::new()));

    let report = scan_with(registry, s, false, 0).await;

    assert_eq!(stored(&report).len(), 1, "{:?}", report.findings);
    let log = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
    assert!(log.contains("detector error after the candidates") && log.contains("failing"), "{log}");
    let shown = if cfg!(feature = "secretscan") { "[target text withheld]" } else { "text of the target" };
    assert!(log.contains(shown), "{log}");
    assert_eq!(log.contains("text of the target"), !cfg!(feature = "secretscan"), "{log}");
}

/// The two detectors that can change the role of the scan's account say so.
#[cfg(feature = "authvuln")]
#[test]
fn mass_assignment_may_change_the_account() {
    assert!(evocrawl::detect::authvuln::mass_assignment::MassAssignmentDetector::new().may_change_account());
    assert!(!XssDetector::new().may_change_account());
}

#[cfg(feature = "bizlogic")]
#[test]
fn enum_role_may_change_the_account() {
    assert!(evocrawl::detect::bizlogic::EnumRoleDetector::new(Vec::new()).may_change_account());
}

// ── forms with one text field, and the plant of a whole form ─────────────────

/// `/settings` keeps ONE record: every write replaces it. `display_name` is shown raw.
async fn settings(site: &Arc<Site>, server: &FixtureServer) {
    let site = site.clone();
    server.register(
        "/settings",
        Arc::new(move |req: &FixtureRequest| {
            site.record(req);
            if req.method == "POST" {
                let name: String = url::form_urlencoded::parse(req.body.as_bytes())
                    .filter(|(k, _)| k == "display_name")
                    .map(|(_, v)| v.into_owned())
                    .collect();
                *site.values.lock() = vec![name];
                return page("saved");
            }
            page(&site.values.lock().concat())
        }),
    );
}

/// The later single plant of the submit button sends the recorded name again.
#[tokio::test]
async fn a_one_record_form_with_one_text_field_and_a_button_is_found() {
    let server = FixtureServer::new().await;
    let site = Arc::new(Site::default());
    settings(&site, &server).await;
    let base = server.base_url();
    let mut s = surface(&base, &["/settings"]);
    add_form(&mut s, "POST", "/settings", &["display_name", "save"]);
    s.forms[0].form.inputs[0].value = Some("John".into());
    s.forms[0].form.inputs[1] = Input { name: "save".into(), kind: "submit".into(), value: Some("Save".into()), placeholder: None };

    let report = scan(s, true, 0).await;

    assert_eq!(
        stored(&report).iter().map(|f| (f.param.as_str(), f.confidence)).collect::<Vec<_>>(),
        [("display_name", Confidence::Firm)],
        "{:?}",
        report.findings
    );
}

/// The field of a one-field form is planted before another field of the same address that a second
/// form holds, and that later plant sends the recorded name again.
#[tokio::test]
async fn a_one_field_form_is_found_when_another_form_writes_the_same_record() {
    let server = FixtureServer::new().await;
    let site = Arc::new(Site::default());
    settings(&site, &server).await;
    let base = server.base_url();
    let mut s = surface(&base, &["/settings"]);
    add_form(&mut s, "POST", "/settings", &["display_name"]);
    add_form(&mut s, "POST", "/settings", &["lang", "display_name"]);
    s.forms[1].form.inputs[0] = Input { name: "lang".into(), kind: "select".into(), value: Some("en".into()), placeholder: None };

    let report = scan(s, true, 0).await;

    assert_eq!(
        stored(&report).iter().map(|f| (f.param.as_str(), f.confidence)).collect::<Vec<_>>(),
        [("display_name", Confidence::Firm)],
        "{:?}",
        report.findings
    );
}

/// How many requests carried more than one marker.
fn whole_plants(site: &Site) -> usize {
    site.requests().iter().filter(|r| r.matches("data-evo").count() > 1).count()
}

/// A two-field POST form that two pages hold is planted as a whole once; without
/// `allow_destructive` nothing is posted and the fields are counted once, the form not at all.
#[tokio::test]
async fn a_form_on_two_pages_is_planted_as_a_whole_once() {
    let server = FixtureServer::new().await;
    let site = Arc::new(Site::default());
    let kept = site.clone();
    server.register(
        "/write",
        Arc::new(move |req: &FixtureRequest| {
            // the body holds the values, so that the whole plant can be told
            kept.seen.lock().push(format!("{} {}", req.method, url::form_urlencoded::parse(req.body.as_bytes()).map(|(_, v)| v.into_owned()).collect::<String>()));
            page("ok")
        }),
    );
    let base = server.base_url();
    let mut s = surface(&base, &["/p"]);
    add_form(&mut s, "POST", "/write", &["a", "b"]);
    add_form(&mut s, "POST", "/write", &["a", "b"]);

    scan(s.clone(), true, 0).await;
    assert_eq!(whole_plants(&site), 1, "{:?}", site.requests());

    site.seen.lock().clear();
    let report = scan(s, false, 0).await;
    assert!(site.requests().iter().all(|r| !r.starts_with("POST")), "{:?}", site.requests());
    assert_eq!(report.notes, ["xss (2 fields not tested: 2 refused by the method gate)"]);
}

/// A plant of the whole form that gets no answer is counted.
#[tokio::test]
async fn a_failed_plant_of_a_whole_form_is_counted() {
    let server = FixtureServer::new().await;
    let site = Arc::new(Site::default());
    site.read_at(&server, "/read", raw);
    server.register(
        "/write",
        Arc::new(|req: &FixtureRequest| {
            assert!(req.query.matches("data-evo").count() < 2, "no answer for the whole form");
            page("ok")
        }),
    );
    let base = server.base_url();
    let mut s = surface(&base, &["/read"]);
    add_form(&mut s, "GET", "/write", &["a", "b"]);

    let report = scan(s, false, 0).await;

    assert_eq!(report.notes, ["xss: stored pass: 1 form not planted as a whole (refused or failed)"]);
}

/// A GET form that keeps one record: the whole plant finds the first field.
#[tokio::test]
async fn a_get_form_that_keeps_one_record_is_found() {
    let server = FixtureServer::new().await;
    let site = Arc::new(Site::default());
    let kept = site.clone();
    server.register(
        "/save",
        Arc::new(move |req: &FixtureRequest| {
            let name = url::form_urlencoded::parse(req.query.as_bytes()).filter(|(k, _)| k == "name").map(|(_, v)| v.into_owned()).collect();
            *kept.values.lock() = vec![name];
            page("saved")
        }),
    );
    site.read_at(&server, "/read", raw);
    let base = server.base_url();
    let mut s = surface(&base, &["/read"]);
    add_form(&mut s, "GET", "/save", &["name", "bio"]);

    let report = scan(s, false, 0).await;

    assert_eq!(stored(&report).iter().map(|f| f.param.as_str()).collect::<Vec<_>>(), ["name"], "{:?}", report.findings);
}

// ── reflected dedup, redirects and the note without a page ───────────────────

/// A JSON answer of one address does not hide the HTML answer of another with the same dedup key.
#[tokio::test]
async fn a_tentative_json_reflection_does_not_hide_a_firm_html_one() {
    let server = FixtureServer::new().await;
    server.register(
        "/search",
        Arc::new(|req: &FixtureRequest| {
            let get = |name: &str| url::form_urlencoded::parse(req.query.as_bytes()).find(|(k, _)| k == name).map(|(_, v)| v.into_owned()).unwrap_or_default();
            let content = if get("format") == "json" { "application/json" } else { "text/html" };
            (200, content.to_string(), format!("{{\"q\": \"{}\"}}", get("q")))
        }),
    );
    let base = server.base_url();

    let report = scan(surface(&base, &["/search?format=json&q=a", "/search?format=html&q=a"]), false, 0).await;

    let q: Vec<Confidence> = report.findings.iter().filter(|f| f.param == "q" && !f.evidence.starts_with("stored")).map(|f| f.confidence).collect();
    assert_eq!(q, [Confidence::Tentative, Confidence::Firm], "{:?}", report.findings);
}

/// An address that answers the first probe as HTML and the breakout as JSON gives a Tentative
/// finding, which does not hide the Firm one of another address with the same dedup key.
#[tokio::test]
async fn a_breakout_answered_as_json_does_not_hide_a_firm_html_one() {
    let server = FixtureServer::new().await;
    server.register(
        "/search",
        Arc::new(|req: &FixtureRequest| {
            let get = |name: &str| url::form_urlencoded::parse(req.query.as_bytes()).find(|(k, _)| k == name).map(|(_, v)| v.into_owned()).unwrap_or_default();
            let json = get("mode") == "strict" && get("q").contains('<');
            (200, if json { "application/json" } else { "text/html" }.to_string(), format!("<p>{}</p>", get("q")))
        }),
    );
    let base = server.base_url();

    let report = scan(surface(&base, &["/search?mode=strict&q=a", "/search?mode=open&q=a"]), false, 0).await;

    let q: Vec<Confidence> = report.findings.iter().filter(|f| f.param == "q" && !f.evidence.starts_with("stored")).map(|f| f.confidence).collect();
    assert_eq!(q, [Confidence::Tentative, Confidence::Firm], "{:?}", report.findings);
}

/// A reflection in the body of a redirect is not Firm: a browser does not show that body.
#[tokio::test]
async fn a_value_reflected_in_a_redirect_is_not_firm() {
    let server = FixtureServer::new().await;
    server.register("/r", Arc::new(|req: &FixtureRequest| (302, "text/html".to_string(), format!("<p>{}</p>", field_values(req).concat()))));
    let base = server.base_url();

    let report = scan(surface(&base, &["/r?q=a"]), false, 0).await;

    let reflected: Vec<Confidence> = report.findings.iter().filter(|f| !f.evidence.starts_with("stored")).map(|f| f.confidence).collect();
    assert_eq!(reflected, [Confidence::Tentative], "{:?}", report.findings);
}

/// Without a page a field that a gate refused is counted once.
#[tokio::test]
async fn without_a_page_a_refused_field_is_counted_once() {
    let server = FixtureServer::new().await;
    let base = server.base_url();
    let mut s = surface(&base, &[]);
    add_form(&mut s, "GET", "/write", &["q"]);
    add_form(&mut s, "POST", "/write", &["p"]);

    let report = scan(s, false, 0).await;

    assert_eq!(report.notes, ["xss (1 field not tested: 1 refused by the method gate); stored pass: 1 field not tested: no page to read"]);
}
