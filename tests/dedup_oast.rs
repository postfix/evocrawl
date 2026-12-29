//! method-in-dedup-keys, OAST detector group (xss, blind time, blind OOB): a GET and a POST of one
//! path and field are both tested, and a field that could not be tested is counted in the note
//! instead of reading as "nothing found".

mod common;

use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use url::Url;

use evocrawl::detect::candidate::{Candidate, Locus};
use evocrawl::detect::findings::Finding;
use evocrawl::detect::harness::{Harness, Identity, ScanConfig};
use evocrawl::detect::xss::XssDetector;
use evocrawl::detect::Detector;
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::scope::Scope;

use common::{FixtureRequest, FixtureServer};

fn harness(base: &str, allow_destructive: bool, blocklist: &[&str]) -> Harness {
    let seed = Url::parse(base).unwrap();
    Harness {
        config: Arc::new(ScanConfig {
            scope: Scope::new(&seed, &[], &[], &[]),
            allow_destructive,
            destructive_blocklist: blocklist.iter().map(|s| s.to_string()).collect(),
            rate_limiter: HostRateLimiter::new(0),
            budget: Arc::new(AtomicUsize::new(10_000)),
            budget_max: 10_000,
        }),
        identity: Arc::new(Identity::anonymous().unwrap()),
    }
}

/// A GET candidate (query parameter `q`) and a POST candidate (form field `q`) of the same path.
fn get_and_post(base: &str, path: &str) -> (Candidate, Candidate) {
    let get = Candidate {
        method: "GET".into(),
        url: format!("{base}{path}?q=seed"),
        locus: Locus::QueryParam("q".into()),
        endpoint_template: path.into(),
    };
    let post = Candidate {
        method: "POST".into(),
        url: format!("{base}{path}"),
        locus: Locus::FormField { field: "q".into(), controls: Arc::from(Vec::new()) },
        endpoint_template: path.into(),
    };
    (get, post)
}

/// The value of `q` from the query (GET) or the urlencoded body (POST).
fn q_of(req: &FixtureRequest) -> String {
    let raw = if req.method == "POST" { req.body.as_str() } else { req.query.as_str() };
    url::form_urlencoded::parse(raw.as_bytes()).find(|(k, _)| k == "q").map(|(_, v)| v.into_owned()).unwrap_or_default()
}

async fn reflecting_server(path: &str) -> FixtureServer {
    let server = FixtureServer::new().await;
    server.register(
        path,
        Arc::new(|req: &FixtureRequest| (200, "text/html".to_string(), format!("<html><body><p>{}</p></body></html>", q_of(req)))),
    );
    server
}

async fn run_all(det: &dyn Detector, h: &Harness, cands: &[&Candidate]) -> Vec<Finding> {
    let mut out = Vec::new();
    for c in cands {
        out.extend(det.run(c, h).await.unwrap());
    }
    out
}

// ── xss ─────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn xss_get_and_post_of_one_path_and_field_are_two_findings() {
    let server = reflecting_server("/s").await;
    let base = server.base_url();
    let (get, post) = get_and_post(&base, "/s");
    let det = XssDetector::new();
    let found = run_all(&det, &harness(&base, true, &[]), &[&get, &post]).await;
    assert_eq!(found.len(), 2, "{found:?}");
    let methods: Vec<&str> = found.iter().map(|f| f.request.method.as_str()).collect();
    assert!(methods.contains(&"GET") && methods.contains(&"POST"), "{methods:?}");
}

#[tokio::test]
async fn xss_post_field_without_allow_destructive_is_counted_not_hidden() {
    let server = reflecting_server("/s").await;
    let base = server.base_url();
    let (_, post) = get_and_post(&base, "/s");
    let det = XssDetector::new();
    assert!(det.untested_note().is_none(), "nothing refused yet: no text");
    let found = run_all(&det, &harness(&base, false, &[]), &[&post]).await;
    assert!(found.is_empty());
    let note = det.untested_note().expect("the refusal is counted");
    assert!(note.contains("1 field not tested") && note.contains("refused by the method gate"), "{note}");
}

#[tokio::test]
async fn xss_blocked_word_in_a_get_url_is_counted() {
    let server = reflecting_server("/logout").await;
    let base = server.base_url();
    let (get, _) = get_and_post(&base, "/logout");
    let det = XssDetector::new();
    let found = run_all(&det, &harness(&base, false, &["logout"]), &[&get]).await;
    assert!(found.is_empty());
    let note = det.untested_note().expect("counted");
    assert!(note.contains("1 field not tested") && note.contains("refused by the destructive-URL gate"), "{note}");
}

// ── blind time ──────────────────────────────────────────────────────────────────

#[cfg(feature = "oast")]
mod blind_time {
    use super::*;
    use evocrawl::capability::CapabilityStatus;
    use evocrawl::detect::blind_time::BlindTimeDetector;
    use evocrawl::oast::clock::MockClock;
    use std::time::Duration;

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    /// The scripted elapsed times of one field that fires: baseline, dose 1, dose 2, false control.
    fn fires() -> Vec<Duration> {
        let mut s = Vec::new();
        s.extend([ms(50); 5]);
        s.extend([ms(2000); 5]);
        s.extend([ms(4000); 5]);
        s.extend([ms(55); 5]);
        s
    }

    #[tokio::test]
    async fn get_and_post_of_one_path_and_field_are_both_measured() {
        let server = reflecting_server("/s").await;
        let base = server.base_url();
        let (get, post) = get_and_post(&base, "/s");
        let script: Vec<Duration> = fires().into_iter().chain(fires()).collect();
        let det = BlindTimeDetector::sqli().with_clock(Arc::new(MockClock::from_elapsed(script)));
        let found = run_all(&det, &harness(&base, true, &[]), &[&get, &post]).await;
        assert_eq!(found.len(), 2, "{found:?}");
    }

    #[tokio::test]
    async fn post_field_without_allow_destructive_is_counted_by_the_method_gate() {
        let server = reflecting_server("/s").await;
        let base = server.base_url();
        let (_, post) = get_and_post(&base, "/s");
        let det = BlindTimeDetector::sqli().with_clock(Arc::new(MockClock::from_elapsed(vec![ms(50); 60])));
        let found = run_all(&det, &harness(&base, false, &[]), &[&post]).await;
        assert!(found.is_empty());
        let row = &det.family_coverage()[0];
        assert!(row.note.contains("1 field not tested") && row.note.contains("refused by the method gate"), "{}", row.note);
        assert_eq!(row.status, CapabilityStatus::PolicyBlocked, "{}", row.note);
    }

    #[tokio::test]
    async fn blocked_word_in_a_get_url_is_counted() {
        let server = reflecting_server("/logout").await;
        let base = server.base_url();
        let (get, _) = get_and_post(&base, "/logout");
        let det = BlindTimeDetector::sqli().with_clock(Arc::new(MockClock::from_elapsed(vec![ms(50); 60])));
        let found = run_all(&det, &harness(&base, false, &["logout"]), &[&get]).await;
        assert!(found.is_empty());
        let note = det.family_coverage()[0].note.clone();
        assert!(note.contains("1 field not tested") && note.contains("refused by the destructive-URL gate"), "{note}");
    }
}

// ── blind OOB ───────────────────────────────────────────────────────────────────

#[cfg(feature = "oast")]
mod blind_oob {
    use super::*;
    use evocrawl::detect::blind_oob::OobDetector;
    use evocrawl::oast::pending::PendingRegistry;
    use evocrawl::oast::MockCollaborator;

    fn detector() -> (OobDetector, Arc<PendingRegistry>) {
        let pending = Arc::new(PendingRegistry::new());
        let det = OobDetector::sqli_oob(pending.clone(), Some(Arc::new(MockCollaborator::new("oast.example", 11))));
        (det, pending)
    }

    #[tokio::test]
    async fn get_and_post_of_one_path_and_field_are_both_planted() {
        let server = reflecting_server("/s").await;
        let base = server.base_url();
        let (get, post) = get_and_post(&base, "/s");
        let (det, pending) = detector();
        let h = harness(&base, true, &[]);
        let _ = run_all(&det, &h, &[&get]).await;
        let one = pending.pending_len();
        assert!(one >= 1);
        let _ = run_all(&det, &h, &[&post]).await;
        assert_eq!(pending.pending_len(), 2 * one, "the POST field is planted as well, not skipped as seen");
    }

    #[tokio::test]
    async fn post_field_without_allow_destructive_is_counted_by_the_method_gate() {
        let server = reflecting_server("/s").await;
        let base = server.base_url();
        let (get, post) = get_and_post(&base, "/s");
        let (det, pending) = detector();
        let h = harness(&base, false, &[]);
        let _ = run_all(&det, &h, &[&get, &post]).await;
        // the GET field was planted, so the POST field is a second input of the family
        let unprobed: usize = pending.unprobed("sqli-blind-oob").iter().map(|(_, n)| n).sum();
        assert_eq!(unprobed, 1, "{:?}", pending.unprobed("sqli-blind-oob"));
        let note = det.family_coverage()[0].note.clone();
        assert!(note.contains("1 field not tested") && note.contains("refused by the method gate"), "{note}");
    }

    #[tokio::test]
    async fn blocked_word_in_a_get_url_is_counted() {
        let server = reflecting_server("/logout").await;
        let base = server.base_url();
        let (get, _) = get_and_post(&base, "/logout");
        let (det, _) = detector();
        let _ = run_all(&det, &harness(&base, false, &["logout"]), &[&get]).await;
        let note = det.family_coverage()[0].note.clone();
        assert!(note.contains("1 field not tested") && note.contains("refused by the destructive-URL gate"), "{note}");
    }
}

// ── the untested count reaches the output of a default build ────────────────────

/// A log of this thread's `tracing` events (the scan runs on it: `#[tokio::test]` is one thread).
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

/// A surface with one page and one POST form on the same path.
fn surface_with_post_form(base: &str, path: &str) -> evocrawl::report::AttackSurface {
    use evocrawl::surface::{Form, Input, PageForm};
    let mut surface = evocrawl::report::AttackSurface {
        seed: base.to_string(),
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
        stopped_reason: evocrawl::crawl::StopReason::MaxPages,
        pages: vec![],
        forms: vec![],
        endpoints: vec![],
        discovered_endpoints: vec![],
        evo: Default::default(),
        evo_fidelity: None,
        #[cfg(feature = "proto")]
        declared_invariants: Vec::new(),
        #[cfg(feature = "multistep")]
        declared_flows: Vec::new(),
    };
    // the stored pass of xss needs a page to read; without one it says so in a note
    surface.pages = vec![evocrawl::report::PageEntry { url: format!("{base}/"), status: 200, auth_state: "unauthenticated".into() }];
    surface.forms.push(PageForm {
        url: format!("{base}/").into(),
        form: Form {
            method: "POST".into(),
            action: format!("{base}{path}").into(),
            inputs: vec![Input { name: "q".into(), kind: "text".into(), value: None, placeholder: None }],
            enctype: None,
        },
    });
    surface
}

async fn scan_xss(base: &str, surface: evocrawl::report::AttackSurface, allow_destructive: bool) -> evocrawl::detect::ScanReport {
    let seed = Url::parse(base).unwrap();
    let config = Arc::new(ScanConfig {
        scope: Scope::new(&seed, &[], &[], &[]),
        allow_destructive,
        destructive_blocklist: vec![],
        rate_limiter: HostRateLimiter::new(0),
        budget: Arc::new(AtomicUsize::new(10_000)),
        budget_max: 10_000,
    });
    let mut registry = evocrawl::detect::DetectorRegistry::new();
    registry.register(Box::new(XssDetector::new()));
    evocrawl::detect::run_scan(surface, registry, config, Arc::new(Identity::anonymous().unwrap())).await.unwrap()
}

/// The xss POST field is refused by the method gate: the scan finds nothing, and says so, with the count
/// and the reason, where a default build shows it (the log of the scan).
#[tokio::test]
async fn a_refused_xss_field_is_named_in_the_output_of_a_default_scan() {
    let server = reflecting_server("/s").await;
    let base = server.base_url();
    let (log, _guard) = capture_log();
    let report = scan_xss(&base, surface_with_post_form(&base, "/s"), false).await;
    assert!(report.findings.is_empty());
    let log = String::from_utf8(log.lock().unwrap().clone()).unwrap();
    assert!(log.contains("xss") && log.contains("1 field not tested") && log.contains("refused by the method gate"), "{log}");
}

/// A clean run writes nothing about untested fields.
#[tokio::test]
async fn a_clean_xss_scan_says_nothing_about_untested_fields() {
    let server = reflecting_server("/s").await;
    let base = server.base_url();
    let (log, _guard) = capture_log();
    let report = scan_xss(&base, surface_with_post_form(&base, "/s"), true).await;
    assert_eq!(report.findings.len(), 1);
    let log = String::from_utf8(log.lock().unwrap().clone()).unwrap();
    assert!(!log.contains("not tested"), "{log}");
}
