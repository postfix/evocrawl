//! The addresses that one page adds are limited in total, over all their sources (links, forms,
//! addresses in scripts, WebSocket addresses): a short address on a page with a long address is
//! stored in full, several times, so a hostile page multiplies its own size.
//!
//! The tests count bytes and results, never seconds. A page whose own address is 60,000 bytes long
//! reaches the limit with a few thousand short references, so the real limit is used.

mod common;

use std::io::Write;
use std::sync::{Arc, Mutex};

use url::Url;

use evocrawl::ladder::{Ladder, LadderConfig, LadderOutcome, ResponseCtx};
use evocrawl::normalize::MAX_ADDRESS_BYTES;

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

/// The pages of this process share one pool of bytes (see `MAX_ADDRESS_BYTES_IN_FLIGHT`), and an
/// outcome holds its part until the test ends: one test at a time, so that the result of a test
/// does not depend on the others.
fn serial() -> std::sync::MutexGuard<'static, ()> {
    static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());
    ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner())
}

/// Run the ladder on `body` at `base`; returns the outcome and the warnings that were logged. The
/// analysis is bounded (30 s on a thread of its own): a pool that is never given back, or a wait
/// that ignores the deadline, fails the test that meets it instead of hanging the suite.
fn run(base: &str, content_type: &str, body: String) -> (LadderOutcome, Vec<String>) {
    run_within(30, base, content_type, body)
}

fn run_unbounded(base: &str, content_type: &str, body: String) -> (LadderOutcome, Vec<String>) {
    let buf = LogBuf::default();
    let sub = tracing_subscriber::fmt()
        .with_writer(buf.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .finish();
    let ctx = ResponseCtx {
        url: Url::parse(base).unwrap(),
        status: 200,
        content_type: content_type.to_string(),
        body,
    };
    common::init_tracing();
    let out =
        tracing::subscriber::with_default(sub, || Ladder::new(LadderConfig::default()).run(&ctx));
    let text = String::from_utf8_lossy(&buf.0.lock().unwrap()).into_owned();
    if std::env::var("SHOW_LOG").is_ok() {
        eprintln!("{text}");
    }
    // (A script that is too large for this process takes the regex sweep, and says so: not counted.)
    let warnings = text
        .lines()
        .filter(|l| l.contains("WARN") && l.contains("left_out="))
        .map(str::to_string)
        .collect();
    (out, warnings)
}

/// `<script>` elements that hold `items` (JavaScript expressions), `per` to a script: a script of
/// at most 4,000 tokens (a string counts one token for each of its characters) is parsed in this process; a larger one needs a child process, which a
/// library caller has not turned on (it would take the regex sweep, which finds fewer addresses).
fn scripts_of(items: impl Iterator<Item = String>, per: usize) -> String {
    let items: Vec<String> = items.collect();
    items
        .chunks(per)
        .map(|c| format!("<script>var a=[{}];</script>", c.join(",")))
        .collect()
}

fn long_base() -> String {
    format!("http://ex.com/{}/", "p".repeat(60_000))
}

/// Bytes of the addresses that the outcome holds, as the limit counts them.
fn held_bytes(out: &LadderOutcome) -> usize {
    let d = &out.discovered;
    let links: usize = d
        .links
        .iter()
        .map(|n| n.fetch_url.as_str().len() + n.key.len())
        .sum();
    let endpoints: usize = d.endpoints.iter().map(|e| e.url.len()).sum();
    let forms: usize = d.forms.iter().map(|f| f.action.len()).sum();
    #[cfg(feature = "proto")]
    let ws: usize = d.ws.iter().map(|w| w.url.len()).sum();
    #[cfg(not(feature = "proto"))]
    let ws = 0;
    links + endpoints + forms + ws
}

/// The number named by `left_out=N` in the warning.
fn left_out_of(warning: &str) -> usize {
    let at = warning
        .find("left_out=")
        .expect("the warning names the number");
    warning[at + 9..]
        .chars()
        .take_while(char::is_ascii_digit)
        .collect::<String>()
        .parse()
        .unwrap()
}

// The limit is at least 64 MB.
const _: () = assert!(MAX_ADDRESS_BYTES >= 64 * 1024 * 1024);

#[test]
fn short_links_on_a_page_with_a_long_address_stop_at_the_limit_with_one_warning() {
    let _serial = serial();
    let html = format!(
        "<html><body>{}</body></html>",
        (0..15_000)
            .map(|i| format!("<a href='?{i}'>x</a>"))
            .collect::<String>()
    );
    let (out, warnings) = run(&long_base(), "text/html", html);
    assert!(
        held_bytes(&out) <= MAX_ADDRESS_BYTES,
        "{} bytes",
        held_bytes(&out)
    );
    let kept = out.discovered.links.len();
    assert!(kept > 1_000 && kept < 15_000, "{kept} links");
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert_eq!(kept + left_out_of(&warnings[0]), 15_000, "{}", warnings[0]);
}

#[cfg(feature = "jstier2")]
#[test]
fn short_addresses_in_a_script_stop_at_the_limit_with_one_warning() {
    let _serial = serial();
    let scripts = scripts_of((0..5_000).map(|i| format!("'./{i}'")), 400);
    let html = format!("<html><body>{scripts}</body></html>");
    let (out, warnings) = run(&long_base(), "text/html", html);
    assert!(
        held_bytes(&out) <= MAX_ADDRESS_BYTES,
        "{} bytes",
        held_bytes(&out)
    );
    let kept = out.discovered.endpoints.len();
    assert!(kept > 500 && kept < 5_000, "{kept} endpoints");
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(left_out_of(&warnings[0]) >= 5_000 - kept, "{}", warnings[0]);
}

#[test]
fn forms_count_toward_the_limit() {
    let _serial = serial();
    let html = format!(
        "<html><body>{}</body></html>",
        (0..15_000)
            .map(|i| format!("<form action='?{i}'><input name=q></form>"))
            .collect::<String>()
    );
    let (out, warnings) = run(&long_base(), "text/html", html);
    assert!(
        held_bytes(&out) <= MAX_ADDRESS_BYTES,
        "{} bytes",
        held_bytes(&out)
    );
    let kept = out.discovered.forms.len();
    assert!(kept > 1_000 && kept < 15_000, "{kept} forms");
    assert_eq!(warnings.len(), 1, "{warnings:?}");
}

/// The sources share one limit: a page that fills it with links leaves nothing for the rest, and
/// the total stays below the limit.
#[cfg(feature = "jstier2")]
#[test]
fn all_sources_of_a_page_share_one_limit() {
    let _serial = serial();
    let links: String = (0..4_000)
        .map(|i| format!("<a href='?l{i}'>x</a>"))
        .collect();
    let forms: String = (0..4_000)
        .map(|i| format!("<form action='?f{i}'><input name=q></form>"))
        .collect();
    let scripts = scripts_of((0..4_000).map(|i| format!("'./s{i}'")), 400);
    let html = format!("<html><body>{links}{forms}{scripts}</body></html>");
    let (out, warnings) = run(&long_base(), "text/html", html);
    assert!(
        held_bytes(&out) <= MAX_ADDRESS_BYTES,
        "{} bytes",
        held_bytes(&out)
    );
    assert_eq!(warnings.len(), 1, "{warnings:?}");
}

/// What HEAD reports for an ordinary page is still all reported: a page of ordinary addresses
/// loses none, and says nothing.
#[test]
fn a_page_of_ordinary_addresses_keeps_every_address() {
    let _serial = serial();
    let html = format!(
        "<html><body>{}</body></html>",
        (0..100_000)
            .map(|i| format!("<a href=/p{i}>x</a>"))
            .collect::<String>()
    );
    let (out, warnings) = run("http://ex.com/dir/", "text/html", html);
    assert_eq!(out.discovered.links.len(), 100_000);
    assert!(warnings.is_empty(), "{warnings:?}");
}

#[cfg(feature = "jstier2")]
#[test]
fn a_script_of_ordinary_addresses_keeps_every_address() {
    let _serial = serial();
    let html = format!(
        "<html><body>{}</body></html>",
        scripts_of((0..100_000).map(|i| format!("'/a{i}'")), 500)
    );
    let (out, warnings) = run("http://ex.com/", "text/html", html);
    assert_eq!(out.discovered.endpoints.len(), 100_000);
    assert_eq!(out.discovered.links.len(), 100_000);
    assert!(warnings.is_empty(), "{warnings:?}");
}

#[cfg(feature = "proto-ws")]
#[test]
fn two_hundred_thousand_websocket_addresses_are_all_reported() {
    let _serial = serial();
    let html = format!(
        "<html><body>{}</body></html>",
        scripts_of((0..200_000).map(|i| format!("'ws://127.0.0.1/p{i}'")), 200)
    );
    let (out, warnings) = run("http://ex.com/", "text/html", html);
    assert_eq!(out.discovered.ws.len(), 200_000);
    assert!(warnings.is_empty(), "{warnings:?}");
}

/// With `secretscan` the warning names no text of the target.
#[cfg(feature = "secretscan")]
#[test]
fn the_warning_holds_no_text_of_the_target_with_secretscan() {
    let _serial = serial();
    let html = format!(
        "<html><body>{}</body></html>",
        (0..15_000)
            .map(|i| format!("<a href='?{i}'>x</a>"))
            .collect::<String>()
    );
    let (_, warnings) = run(&long_base(), "text/html", html);
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(
        !warnings[0].contains("ex.com") && !warnings[0].contains("pppp"),
        "{}",
        warnings[0]
    );
}

/// Every permit for large pages, held by other pages.
/// As [`run`], with the bound `secs`: a failure instead of a hang when the analysis of the page
/// does not end in time.
fn run_within(
    secs: u64,
    base: &str,
    content_type: &str,
    body: String,
) -> (LadderOutcome, Vec<String>) {
    let (tx, rx) = std::sync::mpsc::channel();
    let (base, content_type) = (base.to_string(), content_type.to_string());
    std::thread::spawn(move || {
        let _ = tx.send(run_unbounded(&base, &content_type, body));
    });
    rx.recv_timeout(std::time::Duration::from_secs(secs))
        .expect("the analysis of the page did not end: a permit is not given back or the deadline is ignored")
}

/// All of the pool but `left` bytes, held by other pages.
fn hold_pool_leaving(left: usize) -> Vec<evocrawl::normalize::PoolBytes> {
    vec![
        evocrawl::normalize::PoolBytes::try_take(evocrawl::normalize::ADDRESS_POOL_BYTES - left)
            .expect("a free pool"),
    ]
}

fn hold_all_permits() -> Vec<evocrawl::normalize::PoolBytes> {
    vec![
        evocrawl::normalize::PoolBytes::try_take(evocrawl::normalize::ADDRESS_POOL_BYTES)
            .expect("a free pool"),
    ]
}

/// A page that needs 12 MB of addresses: more than its guaranteed 4 MiB, far below the limit for
/// one page. A page address of 2,000 bytes and 3,000 links.
fn large_page() -> (String, String, usize) {
    let base = format!("http://ex.com/{}/", "p".repeat(2_000));
    let links = 3_000;
    let html = format!(
        "<html><body>{}</body></html>",
        (0..links)
            .map(|i| format!("<a href='?{i}'>x</a>"))
            .collect::<String>()
    );
    (base, html, links)
}

/// While other pages hold every permit, an ordinary page loses nothing: the first bytes of every
/// page are its own guaranteed share and need no permit.
#[test]
fn an_ordinary_page_keeps_every_link_while_other_pages_hold_every_permit() {
    let _serial = serial();
    let held = hold_all_permits();
    let html = format!(
        "<html><body>{}</body></html>",
        (0..10_000)
            .map(|i| format!("<a href=/p{i}>x</a>"))
            .collect::<String>()
    );
    let (out, warnings) = run("http://ex.com/dir/", "text/html", html);
    assert_eq!(out.discovered.links.len(), 10_000);
    assert!(warnings.is_empty(), "{warnings:?}");
    drop(held);
}

/// The permits are back when the analysis of a page ends, also when the page was large, and none is
/// taken by a page that stays within its guaranteed share.
#[test]
fn the_permits_are_back_when_the_analysis_of_a_page_ends() {
    let _serial = serial();
    assert_eq!(evocrawl::normalize::pool_bytes_in_use(), 0);
    let (base, html, links) = large_page();
    let (out, warnings) = run(&base, "text/html", html);
    // the outcome is still alive: the analysis is over, and so is the hold on the permit
    assert_eq!(evocrawl::normalize::pool_bytes_in_use(), 0);
    assert_eq!(out.discovered.links.len(), links);
    assert!(warnings.is_empty(), "{warnings:?}");
    let small = format!(
        "<html><body>{}</body></html>",
        "<a href=/x>x</a>".repeat(100)
    );
    let (out, _) = run("http://ex.com/", "text/html", small);
    assert_eq!(out.discovered.links.len(), 1);
    assert_eq!(evocrawl::normalize::pool_bytes_in_use(), 0);
}

/// A page that needs more than its share waits for a permit and then loses nothing, whatever the
/// other pages do meanwhile (rule 2 of the decision).
#[test]
fn a_large_page_waits_for_a_permit_and_loses_nothing() {
    let _serial = serial();
    let held = hold_all_permits();
    let (base, html, links) = large_page();
    let giver = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(400));
        drop(held);
    });
    let started = std::time::Instant::now();
    let (out, warnings) = run_within(60, &base, "text/html", html);
    assert!(
        started.elapsed() >= std::time::Duration::from_millis(300),
        "it did not wait"
    );
    giver.join().unwrap();
    assert_eq!(out.discovered.links.len(), links);
    assert!(warnings.is_empty(), "{warnings:?}");
}

/// A page that still waits at the crawl deadline keeps its guaranteed share, with one warning.
#[test]
fn a_page_that_waits_at_the_deadline_keeps_its_share_with_one_warning() {
    let _serial = serial();
    let held = hold_all_permits();
    // The page is small (60 KB, one parse of it takes some 50 ms in a debug build): the crawl
    // deadline is 3 s away, so the parse ends 60 times before it and the page then waits for the
    // pool until the deadline, which is what the test is about. A parse stops 250 ms after the
    // deadline, so a deadline closer than the parse of this page would cut the page instead.
    let _deadline = evocrawl::normalize::set_permit_deadline(Some(
        std::time::Instant::now() + std::time::Duration::from_secs(3),
    ));
    let (base, html, links) = large_page();
    let started = std::time::Instant::now();
    let (out, warnings) = run_within(60, &base, "text/html", html);
    let waited = started.elapsed();
    assert!(
        waited >= std::time::Duration::from_millis(250)
            && waited < std::time::Duration::from_secs(30),
        "{waited:?}"
    );
    let kept = out.discovered.links.len();
    assert!(kept > 100 && kept < links, "{kept} links");
    assert!(held_bytes(&out) <= evocrawl::normalize::ADDRESS_BYTES_GUARANTEED);
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert_eq!(kept + left_out_of(&warnings[0]), links);
    drop(held);
}

/// The extraction of a page and the ladder keep separate budgets for the same page. A page that
/// holds pool bytes must not wait for more: with 20 MiB of the pool free (the two stages need about
/// 14) the page ends with no deadline set and loses nothing.
#[test]
fn a_page_that_is_large_in_both_stages_takes_what_it_needs_from_the_pool() {
    let _serial = serial();
    let held = hold_pool_leaving(20 * 1024 * 1024);
    // 3,000 links (extraction, 12 MB) and 3,000 script addresses (ladder stage, a second 12 MB on
    // top of what the links already took)
    let base = format!("http://ex.com/{}/", "p".repeat(2_000));
    let links: String = (0..3_000)
        .map(|i| format!("<a href='?l{i}'>x</a>"))
        .collect();
    let forms: String = (0..3_000)
        .map(|i| format!("<form action='?f{i}'></form>"))
        .collect();
    let html = format!("<html><body>{links}{forms}</body></html>");
    let (tx, rx) = std::sync::mpsc::channel();
    let page = std::thread::spawn(move || {
        let r = run_unbounded(&base, "text/html", html);
        let _ = tx.send(());
        r
    });
    // no deadline is set: a page that waited for more pool bytes would wait for ever
    assert!(
        rx.recv_timeout(std::time::Duration::from_secs(60)).is_ok(),
        "the page waits for pool bytes while it holds some"
    );
    let (out, warnings) = page.join().unwrap();
    assert_eq!(out.discovered.links.len(), 3_000);
    assert_eq!(out.discovered.forms.len(), 3_000);
    assert!(warnings.is_empty(), "{warnings:?}");
    drop(held);
}

// ── robustness7-1: a form is stored with the shared address of its page ─────────────────────────

/// The report stores the address of a page once, shared by all of its forms (`PageForm::url` is an
/// `Arc<str>`), so a form costs its own address only: many short forms on a page with a long
/// address are not a multiplication of that address and none is left out.
#[test]
fn a_form_is_charged_by_its_action_only() {
    let _serial = serial();
    let base = long_base();
    let html = format!(
        "<html><body>{}</body></html>",
        "<form action=/a></form>".repeat(8_000)
    );
    let (out, warnings) = run(&base, "text/html", html);
    assert_eq!(out.discovered.forms.len(), 8_000);
    assert!(warnings.is_empty(), "{warnings:?}");
}

/// Two budgets of one page that are alive together (the extraction's and the ladder's would be, if
/// either kept its budget) share one reservation, the larger of their needs. With 1 MiB of the pool
/// free, the first budget takes it; the second, which needs more, is refused at once and does not
/// wait for the pool while the page holds some (no deadline ends a wait here).
#[test]
fn a_second_budget_of_a_page_that_holds_pool_bytes_is_refused_not_kept_waiting() {
    use evocrawl::normalize::{AddressBudget, PageScope};
    let _serial = serial();
    let held = hold_pool_leaving(1024 * 1024);
    let (tx, rx) = std::sync::mpsc::channel();
    let page = std::thread::spawn(move || {
        let _page = PageScope::enter();
        let (mut a, mut b) = (AddressBudget::default(), AddressBudget::default());
        let kept = (a.admit(5 * 1024 * 1024), b.admit(7 * 1024 * 1024));
        let _ = tx.send(());
        kept
    });
    assert!(
        rx.recv_timeout(std::time::Duration::from_secs(10)).is_ok(),
        "the second budget of the page waits for pool bytes while the page holds some"
    );
    assert_eq!(page.join().unwrap(), (true, false));
    drop(held);
    assert_eq!(evocrawl::normalize::pool_bytes_in_use(), 0);
}

// ── robustness7-4: a page that holds a large share does not keep other large pages waiting ──────

/// One page that is large in its analysis (here: it holds 5 MiB of addresses until told to end) and
/// a second large page of 12 MB: the second one is analysed while the first still holds its share,
/// with no deadline to end a wait. (With one permit for the whole crawl, the second page waited for
/// the whole analysis of the first, up to 30 s of script analysis for each hostile page.)
#[test]
fn a_large_page_does_not_wait_for_another_large_page_to_end() {
    use evocrawl::normalize::{AddressBudget, PageScope};
    let _serial = serial();
    let (held_tx, held_rx) = std::sync::mpsc::channel();
    let (end_tx, end_rx) = std::sync::mpsc::channel::<()>();
    let first = std::thread::spawn(move || {
        let _page = PageScope::enter();
        let mut budget = AddressBudget::default();
        let kept = budget.admit(5 * 1024 * 1024);
        let _ = held_tx.send(kept);
        // hold the share until the second page is done (bounded, so a failing test ends)
        let _ = end_rx.recv_timeout(std::time::Duration::from_secs(60));
    });
    assert_eq!(
        held_rx.recv_timeout(std::time::Duration::from_secs(10)),
        Ok(true)
    );
    let (base, html, links) = large_page();
    let (out, warnings) = run_within(20, &base, "text/html", html);
    assert_eq!(out.discovered.links.len(), links);
    assert!(warnings.is_empty(), "{warnings:?}");
    let _ = end_tx.send(());
    first.join().unwrap();
}

// ── robustness7-7: the pool gives its bytes back and ends a wait at the deadline, with bounds ────

/// Pool bytes are exactly counted and come back when the holder is dropped (also a partial hold).
#[test]
fn pool_bytes_come_back_when_their_holder_is_dropped() {
    use evocrawl::normalize::{ADDRESS_POOL_BYTES, PoolBytes, pool_bytes_in_use};
    let _serial = serial();
    assert_eq!(pool_bytes_in_use(), 0);
    let all = PoolBytes::try_take(ADDRESS_POOL_BYTES).expect("the whole pool is free");
    assert!(
        PoolBytes::try_take(1).is_none(),
        "the pool gave out more than it has"
    );
    assert_eq!(pool_bytes_in_use(), ADDRESS_POOL_BYTES);
    drop(all);
    assert_eq!(pool_bytes_in_use(), 0, "bytes were not given back");
    let (a, b) = (
        PoolBytes::try_take(10).unwrap(),
        PoolBytes::try_take(20).unwrap(),
    );
    assert_eq!(pool_bytes_in_use(), 30);
    drop(a);
    assert_eq!(pool_bytes_in_use(), 20);
    drop(b);
    assert_eq!(pool_bytes_in_use(), 0);
}

/// A wait for pool bytes ends at the crawl deadline with `None`, and ends earlier when bytes are
/// given back. The waits run on threads and are bounded, so a wait that ignores the deadline or a
/// holder that never wakes it fails the test instead of hanging it.
#[test]
fn a_wait_for_pool_bytes_ends_at_the_deadline_or_when_bytes_come_back() {
    use evocrawl::normalize::{ADDRESS_POOL_BYTES, PoolBytes, set_permit_deadline};
    let _serial = serial();
    // The thread hands its bytes back through `join`, so that the test holds them until it
    // lets them go: the pool is empty only after that, not when the answer is sent.
    let wait = |bytes: usize| {
        let (tx, rx) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            let got = PoolBytes::take_waiting(bytes);
            let _ = tx.send(got.is_some());
            got
        });
        (rx, thread)
    };
    // deadline: nothing is given back, the wait ends with None
    let held = PoolBytes::try_take(ADDRESS_POOL_BYTES).unwrap();
    let deadline = set_permit_deadline(Some(
        std::time::Instant::now() + std::time::Duration::from_millis(300),
    ));
    let started = std::time::Instant::now();
    let (rx, thread) = wait(1);
    let got = rx
        .recv_timeout(std::time::Duration::from_secs(20))
        .expect("the wait ignores the deadline");
    assert!(!got && started.elapsed() >= std::time::Duration::from_millis(250));
    assert!(thread.join().unwrap().is_none());
    drop(deadline);
    // no deadline: the wait ends when the holder lets go
    let (rx, thread) = wait(ADDRESS_POOL_BYTES);
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert!(
        rx.try_recv().is_err(),
        "the wait ended while the bytes were held"
    );
    drop(held);
    assert!(
        rx.recv_timeout(std::time::Duration::from_secs(20))
            .expect("giving bytes back does not wake the wait"),
        "the wait did not get the bytes"
    );
    // the bytes are still held by the thread's result until it is dropped
    let taken = thread.join().unwrap().expect("bytes");
    assert_eq!(evocrawl::normalize::pool_bytes_in_use(), ADDRESS_POOL_BYTES);
    drop(taken);
    assert_eq!(evocrawl::normalize::pool_bytes_in_use(), 0);
}

// ── robustness6-5: charges that no test covered ──────────────────────────────────────────────────

/// The first stage, called directly: the extraction of a page limits links, script addresses and
/// forms by itself, before the ladder sees them.
#[test]
fn the_extraction_of_a_page_limits_links_and_script_addresses_by_itself() {
    let _serial = serial();
    // No crawl deadline: the extraction is called directly, so it never waits for the pool, and a
    // deadline would also stop its parse 250 ms after it (a loaded machine cuts the page).
    let held = hold_all_permits();
    let base = Url::parse(&format!("http://ex.com/{}/", "p".repeat(2_000))).unwrap();
    let guaranteed = evocrawl::normalize::ADDRESS_BYTES_GUARANTEED;
    // each link is stored twice (the address and its key): about 4,000 bytes, so 4 MiB holds ~1,000
    let links: String = (0..2_000)
        .map(|i| format!("<a href='?l{i}'>x</a>"))
        .collect();
    let page =
        evocrawl::extract::extract_page(&format!("<html><body>{links}</body></html>"), &base);
    let held_links: usize = page
        .links
        .iter()
        .map(|n| n.fetch_url.as_str().len() + n.key.len())
        .sum();
    assert!(held_links <= guaranteed, "{held_links} bytes of links");
    assert!(
        page.links.len() > 500 && page.links.len() < 2_000,
        "{} links",
        page.links.len()
    );
    assert_eq!(page.links.len() + page.left_out, 2_000);
    // the same for the script addresses
    let srcs: String = (0..2_000)
        .map(|i| format!("<script src='?s{i}'></script>"))
        .collect();
    let page = evocrawl::extract::extract_page(&format!("<html><body>{srcs}</body></html>"), &base);
    let held_srcs: usize = page
        .script_srcs
        .iter()
        .map(|n| n.fetch_url.as_str().len() + n.key.len())
        .sum();
    assert!(
        held_srcs <= guaranteed,
        "{held_srcs} bytes of script addresses"
    );
    assert_eq!(page.script_srcs.len() + page.left_out, 2_000);
    drop(held);
}

/// WebSocket addresses are charged: nothing else limits them.
#[cfg(feature = "proto-ws")]
#[test]
fn websocket_addresses_are_charged_to_the_limit_of_the_page() {
    let _serial = serial();
    // No crawl deadline: a deadline also stops the parse of this 4.5 MB page 250 ms after it, and
    // the page would wait for the pool until then. The pool has 64 KiB free instead: the first
    // entry beyond the guaranteed share is served from it at once (the page holds nothing yet),
    // and then the page holds some, never waits, and is refused at the step that does not fit.
    let free = 64 * 1024;
    let held = hold_pool_leaving(free);
    // 1,500 addresses of about 3,000 bytes, one to a script (a string counts a token per character)
    let scripts: String = (0..1_500)
        .map(|i| {
            format!(
                "<script>var a='ws://127.0.0.1/{i}/{}';</script>",
                "w".repeat(2_900)
            )
        })
        .collect();
    let (out, warnings) = run(
        "http://ex.com/",
        "text/html",
        format!("<html><body>{scripts}</body></html>"),
    );
    let bytes: usize = out.discovered.ws.iter().map(|w| w.url.len()).sum();
    assert!(
        bytes <= evocrawl::normalize::ADDRESS_BYTES_GUARANTEED + free,
        "{bytes} bytes of WebSocket addresses"
    );
    assert!(out.discovered.ws.len() > 500 && out.discovered.ws.len() < 1_500);
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    drop(held);
}

/// The first refusal ends the page: a later, smaller entry is refused too, so that the pages of one
/// target that are cut keep prefixes of the same list.
#[test]
fn a_page_goes_on_refusing_after_its_first_refusal() {
    let mut budget = evocrawl::normalize::AddressBudget::with_limit(100);
    assert!(budget.admit(80));
    assert!(!budget.admit(30));
    assert!(
        !budget.admit(5),
        "an entry that would fit was kept after a refusal"
    );
    assert_eq!(budget.left_out(), 2);
}

// ── robustness6-7: small scripts share a thread ──────────────────────────────────────────────────

/// 40,000 tiny scripts on one page: a thread for each took 23.7 s (0.33 s with one for all). The
/// scripts of a page that fit the small stack are parsed on one thread, and every one is still
/// analysed (each names its own address, and every address is found).
#[cfg(feature = "jstier2")]
#[test]
fn many_tiny_scripts_are_parsed_on_one_thread() {
    let _serial = serial();
    let scripts: String = (0..40_000)
        .map(|i| format!("<script>fetch('/api/{i}')</script>"))
        .collect();
    let before = evocrawl::jsanalyze::small_thread_count();
    let started = std::time::Instant::now();
    let (out, _) = run(
        "http://ex.com/",
        "text/html",
        format!("<html><body>{scripts}</body></html>"),
    );
    let took = started.elapsed();
    let threads = evocrawl::jsanalyze::small_thread_count() - before;
    assert!(
        (1..=2).contains(&threads),
        "{threads} threads for the small scripts of one page"
    );
    assert!(took < std::time::Duration::from_secs(12), "{took:?}");
    let found = out
        .discovered
        .endpoints
        .iter()
        .filter(|e| e.url.contains("/api/"))
        .count();
    assert!(found > 1_000, "{found} endpoints from 40,000 scripts");
}
