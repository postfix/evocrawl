//! Hostile pages must not keep the workers of a crawl for as long as the child processes take: a
//! page whose scripts need a child process (larger than the in-process token limit) waits for one
//! of a few. A page that waits a long time holds its worker, so the pages behind it in the queue
//! are never fetched before the crawl deadline. A document therefore waits for a child only for a
//! bounded time that depends on the time left to the crawl deadline; the scripts it could not get a
//! child for take the regex sweep, and one warning reports it. A crawl with ample time left waits
//! and keeps the full analysis of every script.
//!
//! The children are a stub that never answers (`sleep`), so the test does not depend on how fast a
//! real child is. Time is only used as a generous upper bound on a wait that must not last.

mod common;

use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use url::Url;

use evocrawl::jsanalyze::{child_stats, enable_child_isolation_with, set_crawl_deadline};
use evocrawl::ladder::{Ladder, LadderConfig, ResponseCtx};

#[derive(Clone, Default)]
struct LogBuf(Arc<Mutex<Vec<u8>>>);

impl Write for LogBuf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogBuf {
    type Writer = LogBuf;
    fn make_writer(&'a self) -> LogBuf {
        self.clone()
    }
}

/// A script above the in-process token limit (4,000), so it needs a child.
fn large_script(tag: &str) -> String {
    format!("axios.post('/api/{tag}',{{}});{}", "var a=1;".repeat(6000))
}

fn page(tags: &[&str]) -> ResponseCtx {
    let scripts: String = tags
        .iter()
        .map(|t| format!("<script>{}</script>", large_script(t)))
        .collect();
    ResponseCtx {
        url: Url::parse("http://ex.com/").unwrap(),
        status: 200,
        content_type: "text/html".into(),
        body: format!("<html><body>{scripts}</body></html>"),
    }
}

const EVOCRAWL: &str = env!("CARGO_BIN_EXE_evocrawl");

/// The children and the deadline are process-wide: one test at a time.
fn serial() -> MutexGuard<'static, ()> {
    static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());
    ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner())
}

fn stub(name: &str, body: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    let path = dir.join(format!("script-children-{name}-{}.sh", std::process::id()));
    std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

/// Four pages that hold every child permit; returns when all four children have started.
fn hold_every_child() -> Vec<std::thread::JoinHandle<()>> {
    let before = child_stats().0;
    let holders = (0..4)
        .map(|i| {
            std::thread::spawn(move || {
                Ladder::new(LadderConfig::default()).run(&page(&[&format!("hold{i}")]));
            })
        })
        .collect();
    let started = Instant::now();
    while child_stats().0 < before + 4 {
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "the holders did not start their children"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    holders
}

fn run_logged(tags: &[&str]) -> (evocrawl::ladder::LadderOutcome, String, Duration) {
    let log = LogBuf::default();
    let sub = tracing_subscriber::fmt()
        .with_writer(log.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .finish();
    common::init_tracing();
    let began = Instant::now();
    let out = tracing::subscriber::with_default(sub, || {
        Ladder::new(LadderConfig::default()).run(&page(tags))
    });
    let text = String::from_utf8_lossy(&log.0.lock().unwrap()).into_owned();
    (out, text, began.elapsed())
}

/// A crawl that is nearly over: a page that finds every child busy gives up waiting after a short
/// time, so its worker is free for the pages behind it.
#[test]
fn a_page_of_a_nearly_finished_crawl_waits_only_a_bounded_time_for_a_child() {
    let _serial = serial();
    // Children that hold their permit for 12 s: killed at the document budget.
    let stub = stub("never", "exec sleep 1000");
    assert!(enable_child_isolation_with(stub, Duration::from_secs(12)));
    let _deadline = set_crawl_deadline(Some(Instant::now() + Duration::from_secs(10)));
    let holders = hold_every_child();
    let spawned = child_stats().0;

    // A fifth page with three scripts that need a child: no permit is free.
    let (out, text, waited) = run_logged(&["a", "b", "c"]);
    for h in holders {
        h.join().unwrap();
    }

    assert!(
        waited < Duration::from_secs(8),
        "the page held its worker for {waited:?} waiting for a child"
    );
    // The regex sweep still finds the addresses of the scripts that got no child.
    for tag in ["a", "b", "c"] {
        assert!(
            out.discovered
                .endpoints
                .iter()
                .any(|e| e.url.ends_with(&format!("/api/{tag}"))),
            "lost /api/{tag}"
        );
    }
    assert_eq!(text.matches("WARN").count(), 1, "{text}");
    assert!(text.contains("skipped_scripts=3"), "{text}");
    assert_eq!(
        child_stats().0,
        spawned,
        "a child was started without a free permit"
    );
}

/// A crawl with ample time left: a page that finds every child busy waits for one (longer than the
/// shortest wait a nearly finished crawl allows) and keeps the full analysis of its script.
#[test]
fn a_page_of_a_crawl_with_time_left_waits_for_a_child_and_keeps_its_full_analysis() {
    keeps_full_analysis_after_waiting(4, 400);
}

/// A crawl that has time for the wait but not a great deal of it: a wait of 7 s in a crawl with 20 s
/// left (more than a third of it, less than half) still ends with the full analysis.
#[test]
fn a_page_waits_for_up_to_half_of_the_time_left_and_keeps_its_full_analysis() {
    keeps_full_analysis_after_waiting(7, 20);
}

/// Each child holds its permit for `hold` s, then does what a real child does; the crawl ends in
/// `left` s.
fn keeps_full_analysis_after_waiting(hold: u64, left: u64) {
    let _serial = serial();
    let stub = stub("slow", &format!("sleep {hold}\nexec '{EVOCRAWL}' \"$@\""));
    assert!(enable_child_isolation_with(stub, Duration::from_secs(60)));
    let _deadline = set_crawl_deadline(Some(Instant::now() + Duration::from_secs(left)));
    let holders = hold_every_child();

    let (out, text, _) = run_logged(&["late"]);
    for h in holders {
        h.join().unwrap();
    }

    assert!(
        out.discovered
            .endpoints
            .iter()
            .any(|e| e.url.ends_with("/api/late")
                && e.method == "POST"
                && e.source.starts_with("jstier2:axios")),
        "the script lost its full analysis: {:?}",
        out.discovered
            .endpoints
            .iter()
            .map(|e| (&e.url, &e.source))
            .collect::<Vec<_>>()
    );
    assert_eq!(text.matches("WARN").count(), 0, "{text}");
}
