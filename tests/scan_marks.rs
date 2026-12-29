//! What the scan writes to a target carries the characters of the scan (`scan_marker`), so that
//!
//! 1. a value that an EARLIER scan stored on the target is never taken for the proof of this one, and
//! 2. an operator who reads the start line of `--allow-destructive` can find what the scan left behind.
//!
//! Before this change `xss`, `ssti`, `cmdi` and `host-injection` sent fixed forms (`EVOXSS0z`,
//! `EVOSSTIp0z`, `EVOCMDm0a`, `evohost0.invalid`, ...) with a counter that starts at 0 in every
//! process, and ssti/cmdi draw their operands from a fixed seed: the second scan of a target repeated
//! the first scan's values byte for byte.
//!
//! Runs with the `inject` feature. The widths of the marker are not assumed anywhere here: the characters of the scan are found with
//! `scan_marker` itself (`scan_chars`).

#![cfg(feature = "inject")]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use common::{FixtureRequest, FixtureServer};
use parking_lot::Mutex;

use evocrawl::detect::findings::{scan_marker, scan_nonce};

// ── the characters of this process's scan ────────────────────────────────────────────────────────

/// The characters that every marker of this process shares (the nonce part), found without knowing
/// the widths: the longest common prefix of two markers built without a prefix whose counters differ
/// in their first character (0 and 1296 differ in every width scheme of `scan_marker`).
fn scan_chars() -> String {
    let n = scan_nonce();
    let a = scan_marker("", 0, n);
    let b = scan_marker("", 1296, n);
    let common: String = a
        .chars()
        .zip(b.chars())
        .take_while(|(x, y)| x == y)
        .map(|(x, _)| x)
        .collect();
    assert!(common.len() >= 3, "the scan characters must be a real part of the marker: {common}");
    common
}

// ── a target with a memory ───────────────────────────────────────────────────────────────────────

/// What the target received.
#[derive(Clone, Debug)]
struct Seen {
    method: String,
    path: String,
    query: String,
    body: String,
    headers: Vec<(String, String)>,
}

impl Seen {
    /// Everything of the request that a probe can ride in: address, body, and header values.
    fn text(&self) -> String {
        let mut t = format!("{} {}?{} {}", self.method, self.path, self.query, self.body);
        for (k, v) in &self.headers {
            t.push_str(&format!(" {k}: {v}"));
        }
        // the values are percent-encoded on the wire: compare the decoded form too
        t.push(' ');
        t.push_str(&url::form_urlencoded::parse(self.query.as_bytes()).map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("&"));
        t.push(' ');
        t.push_str(&url::form_urlencoded::parse(self.body.as_bytes()).map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("&"));
        t
    }
}

/// An application with a memory. While `vulnerable` it reflects every value it receives into an HTML
/// page, evaluates a template or shell arithmetic in it, builds absolute links from a spoofed host,
/// and KEEPS all of that in a log that it shows on every page. When it is no longer vulnerable (it was
/// "fixed") it shows only the log: the old stored output is still there, nothing is reflected now.
struct App {
    vulnerable: AtomicBool,
    log: Mutex<String>,
    seen: Mutex<Vec<Seen>>,
    own_authority: Mutex<String>,
}

impl App {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            vulnerable: AtomicBool::new(true),
            log: Mutex::new(String::new()),
            seen: Mutex::new(Vec::new()),
            own_authority: Mutex::new(String::new()),
        })
    }

    fn handle(&self, req: &FixtureRequest) -> (u16, String, String) {
        self.seen.lock().push(Seen {
            method: req.method.clone(),
            path: req.path.clone(),
            query: req.query.clone(),
            body: req.body.clone(),
            headers: req.headers.clone(),
        });
        if self.vulnerable.load(Ordering::SeqCst) {
            let mut values: Vec<String> = Vec::new();
            for src in [&req.query, &req.body] {
                for (_, v) in url::form_urlencoded::parse(src.as_bytes()) {
                    values.push(v.into_owned());
                }
            }
            let own = self.own_authority.lock().clone();
            let mut log = self.log.lock();
            for v in &values {
                log.push_str(&format!("<p>{v}</p>\n"));
                log.push_str(&format!("<p>{}</p>\n", evaluate(v)));
            }
            for (k, v) in &req.headers {
                let k = k.to_ascii_lowercase();
                if (k == "host" && *v != own) || k == "x-forwarded-host" {
                    log.push_str(&format!("<a href=\"https://{v}/reset\">reset</a>\n"));
                }
            }
        }
        let body = format!("<html><body>\n{}</body></html>", self.log.lock());
        (200, "text/html".to_string(), body)
    }
}

/// What a vulnerable application renders for a value: template arithmetic and shell arithmetic,
/// evaluated.
fn evaluate(v: &str) -> String {
    use regex::Regex;
    let tpl = Regex::new(r"(?:\{\{|\$\{|<%=|\{|#set\(\$e=)\s*(\d+)\*(\d+)\s*(?:\}\}|\}|%>|\)\$e)").unwrap();
    let out = tpl.replace_all(v, |c: &regex::Captures| {
        let (a, b): (u64, u64) = (c[1].parse().unwrap(), c[2].parse().unwrap());
        (a * b).to_string()
    });
    let out = out.replace("{{7*'7'}}", "7777777");
    let sh = Regex::new(r"echo (\w+)\$\(\((\d+)\*(\d+)\)\)(\w+)").unwrap();
    sh.replace_all(&out, |c: &regex::Captures| {
        let (a, b): (u64, u64) = (c[2].parse().unwrap(), c[3].parse().unwrap());
        format!("{}{}{}", &c[1], a * b, &c[4])
    })
    .into_owned()
}

async fn app_server() -> (FixtureServer, Arc<App>) {
    let server = FixtureServer::new().await;
    let app = App::new();
    *app.own_authority.lock() = format!("127.0.0.1:{}", server.port());
    let a = app.clone();
    server.register_fallback(Arc::new(move |req| a.handle(req)));
    (server, app)
}

/// The attack surface that every test here uses: one page with a query field, one GET form and one
/// POST form.
fn surface_json(base: &str) -> String {
    serde_json::json!({
        "seed": format!("{base}/"),
        "stopped_reason": "max_pages",
        "pages": [{ "url": format!("{base}/item?name=a"), "status": 200, "auth_state": "authenticated" }],
        "forms": [
            { "url": format!("{base}/"), "method": "GET", "action": format!("{base}/search"),
              "inputs": [{ "name": "q", "type": "text" }] },
            { "url": format!("{base}/"), "method": "POST", "action": format!("{base}/note"),
              "inputs": [{ "name": "text", "type": "text" }] }
        ],
        "endpoints": [],
        "discovered_endpoints": []
    })
    .to_string()
}

// ── 1. a stored value of an earlier scan is not the proof of this one ────────────────────────────

/// `scan` as a child process, as the operator runs it: a new process has a new counter and a new
/// nonce. Returns the kinds of the findings.
async fn scan_child(base: &str, names: &str) -> Vec<String> {
    let dir = std::path::PathBuf::from(std::env::var("TMPDIR").unwrap());
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let tag = format!("{}_{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed));
    let surface = dir.join(format!("scan_marks_{tag}.json"));
    let out = dir.join(format!("scan_marks_{tag}.out.json"));
    std::fs::write(&surface, surface_json(base)).unwrap();
    let argv: Vec<String> = [
        "scan",
        surface.to_str().unwrap(),
        "--scan",
        names,
        "--allow-destructive",
        "--format",
        "json",
        "-o",
        out.to_str().unwrap(),
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let bin = env!("CARGO_BIN_EXE_evocrawl").to_string();
    let output = tokio::task::spawn_blocking(move || std::process::Command::new(bin).args(&argv).env("RUST_LOG", "off")
            .env("TOKIO_WORKER_THREADS", "4").output().unwrap())
        .await
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let report: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    let _ = std::fs::remove_file(&surface);
    let _ = std::fs::remove_file(&out);
    report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["kind"].as_str().unwrap().to_string())
        .collect()
}

/// The first scan finds a vulnerable application, which stores what it rendered. The application is
/// then "fixed": it reflects and evaluates nothing, but the old output is still on its pages. A second
/// scan (a new process) must find nothing: its values are not the stored ones.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_value_stored_by_an_earlier_scan_is_not_taken_for_proof() {
    let (server, app) = app_server().await;
    let base = server.base_url();
    let names = "xss,ssti,cmdi,host-injection";
    let wanted = ["xss", "ssti", "cmdi", "host-injection"];

    // control: the vulnerable application is found by each of the four
    let first = scan_child(&base, names).await;
    for kind in wanted {
        assert!(first.iter().any(|k| k == kind), "the control scan must find {kind}: {first:?}");
    }

    app.vulnerable.store(false, Ordering::SeqCst);
    let before = app.seen.lock().len();
    let second = scan_child(&base, names).await;
    assert!(app.seen.lock().len() > before, "the second scan must have sent its probes");
    let false_kinds: Vec<&&str> = wanted.iter().filter(|k| second.iter().any(|f| f == **k)).collect();
    assert!(
        false_kinds.is_empty(),
        "a value stored by the first scan was taken for the proof of the second: {false_kinds:?} (all findings: {second:?})"
    );
}

// ── 2. every write carries the characters of the scan ────────────────────────────────────────────

/// A command that only prints the user (`; id`) has nothing after it that could carry a mark without
/// changing what runs (cmdi sends it only when the arithmetic canary did not answer); it is the one
/// write of these detectors that is exempt, and only in this form.
fn is_bare_id(s: &Seen) -> bool {
    let decoded = |src: &str| url::form_urlencoded::parse(src.as_bytes()).map(|(_, v)| v.into_owned()).collect::<Vec<_>>();
    let values: Vec<String> = decoded(&s.query).into_iter().chain(decoded(&s.body)).collect();
    !values.is_empty()
        && values.iter().any(|v| ["; id", "| id", "&& id", "|| id", "\nid"].contains(&v.as_str()))
        && values.iter().all(|v| ["; id", "| id", "&& id", "|| id", "\nid"].contains(&v.as_str()) || !v.contains("echo"))
}

async fn run_detectors_in_process(app: &Arc<App>, base: &str) -> Vec<evocrawl::detect::findings::Finding> {
    use std::sync::atomic::AtomicUsize;

    use evocrawl::detect::harness::{Identity, ScanConfig};
    use evocrawl::detect::{DetectorRegistry, run_scan};
    use evocrawl::ratelimit::HostRateLimiter;
    use evocrawl::report::AttackSurface;
    use evocrawl::scope::Scope;

    let _ = app;
    let seed = url::Url::parse(base).unwrap();
    let config = Arc::new(ScanConfig {
        scope: Scope::new(&seed, &[], &[], &[]),
        allow_destructive: true,
        destructive_blocklist: vec![],
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(usize::MAX)),
        budget_max: 0,
    });
    let surface: AttackSurface = serde_json::from_str(&surface_json(base)).unwrap();
    let mut registry = DetectorRegistry::new();
    registry.register(Box::new(evocrawl::detect::xss::XssDetector::new()));
    registry.register(Box::new(evocrawl::detect::ssti::SstiDetector::new()));
    registry.register(Box::new(evocrawl::detect::cmdi::CmdiDetector::new()));
    registry.register(Box::new(evocrawl::detect::header_injection::HeaderInjectionDetector::new()));
    let report = run_scan(surface, registry, config, Arc::new(Identity::anonymous().unwrap()))
        .await
        .unwrap();
    report.findings
}

/// Every request of xss, ssti, cmdi and host-injection carries the characters of the scan, in its
/// address, body or a header value; the exceptions are the bare `id` probe (see `is_bare_id`) and the
/// stored pass of xss reading the page address of the surface as it was recorded (`is_page_read`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_write_of_the_four_detectors_carries_the_characters_of_the_scan() {
    let (server, app) = app_server().await;
    let base = server.base_url();
    let findings = run_detectors_in_process(&app, &base).await;
    for kind in ["xss", "ssti", "cmdi", "host-injection"] {
        assert!(findings.iter().any(|f| f.kind == kind), "the vulnerable target must be found by {kind}");
    }
    let chars = scan_chars();
    let seen = app.seen.lock().clone();
    assert!(seen.len() > 10);
    let bad: Vec<String> = seen
        .iter()
        .filter(|s| !is_bare_id(s) && !is_page_read(s) && !s.text().contains(&chars))
        .map(|s| format!("{} {}?{} {:?}", s.method, s.path, s.query, s.body))
        .collect();
    assert!(bad.is_empty(), "requests without the characters `{chars}` of this scan: {bad:#?}");
    // (host-injection sends the same address with a marked header)
    assert_eq!(seen.iter().filter(|s| is_page_read(s) && !s.text().contains(&chars)).count(), 1, "the page is read once");
}

/// The read of the one page address of `surface_json`, unchanged: it writes nothing of the scan's.
fn is_page_read(s: &Seen) -> bool {
    s.method == "GET" && s.path == "/item" && s.query == "name=a" && s.body.is_empty()
}

/// The marker of the stored pass of xss, too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_stored_xss_pass_marks_its_writes_too() {
    use std::sync::atomic::AtomicUsize;

    use evocrawl::detect::harness::{Harness, Identity, ScanConfig};
    use evocrawl::detect::xss::XssDetector;
    use evocrawl::ratelimit::HostRateLimiter;
    use evocrawl::report::AttackSurface;
    use evocrawl::scope::Scope;

    let (server, app) = app_server().await;
    let base = server.base_url();
    let seed = url::Url::parse(&base).unwrap();
    let config = Arc::new(ScanConfig {
        scope: Scope::new(&seed, &[], &[], &[]),
        allow_destructive: true,
        destructive_blocklist: vec![],
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(usize::MAX)),
        budget_max: 0,
    });
    let harness = Harness { config, identity: Arc::new(Identity::anonymous().unwrap()) };
    let surface: AttackSurface = serde_json::from_str(&surface_json(&base)).unwrap();
    let _ = XssDetector::new().stored_pass(&surface, &harness).await.unwrap();
    let chars = scan_chars();
    let seen = app.seen.lock().clone();
    let writes: Vec<&Seen> = seen.iter().filter(|s| s.text().contains("data-evo")).collect();
    assert!(!writes.is_empty(), "the stored pass must have planted its marker");
    assert!(writes.iter().all(|s| s.text().contains(&chars)), "a stored marker without the characters `{chars}`");
}

// ── 3. what cannot carry a mark is named, per detector ───────────────────────────────────────────

/// How a detector's writes relate to the characters of the scan.
enum Mark {
    /// Every value it writes that can carry text carries the characters of the scan.
    Carries,
    /// It writes nothing that can carry them, for this reason.
    Cannot(&'static str),
    /// It writes values that could carry them and does not yet (a later task).
    NotYet(&'static str),
}

/// EVERY name that `--scan` accepts in some build. A detector that is not here fails
/// `every_detector_of_this_build_is_classified`: whoever adds one decides, in this table, whether its
/// writes carry the characters of the scan.
fn marks() -> Vec<(&'static str, Mark)> {
    use Mark::*;
    const NUMBERS: &str = "its values are numbers or dates of an exact type; a text mark would change what is tested";
    const READS: &str = "it reads or sends frames and requests without a value it stores (no write that can be found afterwards)";
    const CALLBACK: &str = "its value is a host name or token under the collaborator's domain, chosen by the collaborator";
    const CREDENTIAL: &str = "its values are credentials, tokens or login fields of an exact form";
    vec![
        ("xss", Carries),
        ("ssti", Carries),
        ("cmdi", Carries),
        ("host-injection", Carries),
        ("mass-assignment", Carries),
        ("workflow-bypass", Carries),
        ("race-limit-overrun", Carries),
        ("race-duplicate-resource", Carries),
        ("enum-role", Carries),
        ("grpcweb-mutate", Carries),
        ("numeric-bounds", Cannot(NUMBERS)),
        ("non-negative", Cannot(NUMBERS)),
        ("cross-field", Cannot(NUMBERS)),
        ("idor", Cannot("its values are the object identifiers of the target (numbers, ids)")),
        ("path-traversal", Cannot("the payload is a traversal path whose form is the test; its benign baseline value could carry a mark (not yet)")),
        ("sqli-blind-oob", Cannot(CALLBACK)),
        ("cmdi-blind-oob", Cannot(CALLBACK)),
        ("ssrf", Cannot(CALLBACK)),
        ("xxe-oob", Cannot(CALLBACK)),
        ("rfi", Cannot(CALLBACK)),
        ("session-fixation", Cannot(CREDENTIAL)),
        ("oauth", Cannot(CREDENTIAL)),
        ("jwt", Cannot(CREDENTIAL)),
        ("grpcweb-bola", Cannot(READS)),
        ("hidden-h2", Cannot(READS)),
        ("downgrade", Cannot(READS)),
        ("rapid-reset", Cannot(READS)),
        ("rapid-reset-vuln-confirm", Cannot(READS)),
        ("tunnelling", Cannot(READS)),
        ("h2.CL", Cannot(READS)),
        ("h2.TE", Cannot(READS)),
        ("h2-header-injection", Cannot(READS)),
        ("h2-pseudo-injection", Cannot(READS)),
        ("continuation-flood", Cannot(READS)),
        ("open-redirect", NotYet("its canary host `evoredir<n>.invalid` and the fixed value forms have the counter of every scan from 0")),
        ("sqli", NotYet("its benign baseline value `evobenign<n>` has the counter of every scan from 0")),
        ("nosqli", NotYet("its benign baseline value `evobenign<n>` has the counter of every scan from 0")),
        ("sqli-blind-time", NotYet("its delay payloads are fixed expressions; a trailing comment could carry a mark")),
        ("cmdi-blind-time", NotYet("its delay payloads are fixed expressions; a trailing comment could carry a mark")),
        ("cors", NotYet("its Origin value is a random label, not the characters of the scan")),
        ("csrf", NotYet("its probe values are fixed forms")),
        ("chain-sqli", NotYet("its taint tokens are seeded by the nonce of the scan but do not show its characters")),
        ("chain-cmdi", NotYet("its taint tokens are seeded by the nonce of the scan but do not show its characters")),
        ("chain-ssrf", NotYet("its taint tokens are seeded by the nonce of the scan but do not show its characters")),
        ("chain-redirect", NotYet("its taint tokens are seeded by the nonce of the scan but do not show its characters")),
        ("chain-authz", NotYet("its taint tokens are seeded by the nonce of the scan but do not show its characters")),
    ]
}

/// The names of the detectors of this build, as `--scan` lists them in its error.
async fn available_names() -> Vec<String> {
    let dir = std::path::PathBuf::from(std::env::var("TMPDIR").unwrap());
    let surface = dir.join(format!("scan_marks_names_{}.json", std::process::id()));
    std::fs::write(&surface, surface_json("http://127.0.0.1:1")).unwrap();
    let bin = env!("CARGO_BIN_EXE_evocrawl").to_string();
    let path = surface.clone();
    let output = tokio::task::spawn_blocking(move || {
        std::process::Command::new(bin)
            .args(["scan", path.to_str().unwrap(), "--scan", "no-such-detector"])
            .env("RUST_LOG", "off")
            .env("TOKIO_WORKER_THREADS", "4")
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    let _ = std::fs::remove_file(&surface);
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let list = stderr
        .split("Available: ")
        .nth(1)
        .unwrap_or_else(|| panic!("no list of names in: {stderr}"))
        .lines()
        .next()
        .unwrap()
        .trim_end_matches('.');
    list.split(", ").map(|s| s.to_string()).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_detector_of_this_build_is_classified() {
    let table = marks();
    let mut seen = std::collections::HashSet::new();
    for (name, _) in &table {
        assert!(seen.insert(*name), "{name} is in the table twice");
    }
    let unclassified: Vec<String> = available_names()
        .await
        .into_iter()
        .filter(|n| !seen.contains(n.as_str()))
        .collect();
    assert!(
        unclassified.is_empty(),
        "detectors without a line in `marks()` of tests/scan_marks.rs (do their writes carry the characters of the scan? say so there): {unclassified:?}"
    );
    // the table is not decoration: what it calls Carries is tested above for the four of this task,
    // the others by their own tests (scan_marker callers); NotYet is the list for the next task
    let not_yet: Vec<&str> = table
        .iter()
        .filter_map(|(n, m)| matches!(m, Mark::NotYet(_)).then_some(*n))
        .collect();
    assert!(!not_yet.is_empty());
    // the start line of `scan` (src/main.rs) is printed for exactly the detectors that carry them
    let carries: std::collections::BTreeSet<&str> =
        table.iter().filter_map(|(n, m)| matches!(m, Mark::Carries).then_some(*n)).collect();
    assert_eq!(carries, evocrawl::detect::findings::MARKING_DETECTORS.iter().copied().collect());
    // every exemption and every open item names its reason
    for (name, m) in &table {
        if let Mark::Cannot(why) | Mark::NotYet(why) = m {
            assert!(why.len() > 20, "{name}: say why");
        }
    }
}
