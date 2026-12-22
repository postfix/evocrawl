//! The time that the parse of a page may use is bounded by the crawl deadline and shared by the
//! parses of one page, not only by the CPU net of each parse (7-8, 7-9).
//!
//! The pages are ordinary: nothing here is hostile, only large. Without a limit they parse to the
//! end, so a parse that stops early was stopped by the budget or the deadline under test.
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;

use evocrawl::crawl::{CrawlOptions, StopReason, crawl};
use evocrawl::destructive::default_blocklist;
use evocrawl::extract::parse_page_checked;

/// The deadline and the budget of a scope are values of the process: the tests of this file run
/// one after the other.
static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// An ordinary page of `links` links, some 40 bytes each.
fn page(links: usize) -> String {
    let body: String = (0..links)
        .map(|i| format!("<div><a href='/page/{i}'>link {i}</a></div>"))
        .collect();
    format!("<html><body>{body}</body></html>")
}

fn base() -> Url {
    Url::parse("http://127.0.0.1/").unwrap()
}

/// What an ordinary page of this size takes to parse, with the result: the control for every
/// test below, which cuts the same page short.
fn full_parse(html: &str) -> (Duration, bool) {
    let started = Instant::now();
    let (_, complete) = parse_page_checked(html, &base(), &[]);
    (started.elapsed(), complete)
}

/// A parse that starts before the crawl deadline stops at it: the crawl waits for no parse
/// longer than the deadline plus a small margin (the CPU net alone lets it run for 30 s).
#[test]
fn a_parse_stops_at_the_crawl_deadline() {
    let _one = ONE_AT_A_TIME.blocking_lock();
    let html = page(150_000);
    let (whole, complete) = full_parse(&html);
    assert!(complete, "the control page parses to the end");
    assert!(
        whole > Duration::from_millis(600),
        "the page is too small to tell: {whole:?}"
    );
    let _deadline =
        evocrawl::normalize::set_permit_deadline(Some(Instant::now() + Duration::from_millis(200)));
    let started = Instant::now();
    let (_, complete) = parse_page_checked(&html, &base(), &[]);
    let took = started.elapsed();
    assert!(
        !complete,
        "the parse went on past the deadline ({took:?}, the whole page took {whole:?})"
    );
    assert!(
        took < Duration::from_millis(200) + whole / 2,
        "{took:?} against {whole:?}"
    );
}

/// Serve `page(path)` for every request. Returns the base address.
async fn serve(page: impl Fn(&str) -> String + Send + Sync + 'static) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let page = std::sync::Arc::new(page);
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let page = page.clone();
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut buf = [0u8; 8192];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => head.extend_from_slice(&buf[..n]),
                    }
                }
                let text = String::from_utf8_lossy(&head).into_owned();
                let path = text.split_whitespace().nth(1).unwrap_or("/").to_string();
                let body = page(&path);
                let _ = sock
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .await;
                let _ = sock.shutdown().await;
            });
        }
    });
    base
}

fn opts(max_pages: usize) -> CrawlOptions {
    CrawlOptions {
        concurrency: 8,
        max_depth: 3,
        max_pages,
        crawl_timeout: Some(Duration::from_secs(600)),
        request_timeout: Duration::from_secs(30),
        max_redirects: 10,
        scope_hosts: Vec::new(),
        includes: Vec::new(),
        excludes: Vec::new(),
        rate_per_sec: 0,
        respect_robots: false,
        destructive_filter: true,
        destructive_blocklist: default_blocklist(),
        user_agent: "evocrawl-test/0.1".to_string(),
        auth: evocrawl::auth::Auth::None,
        cookies_txt: None,
        cookies_json: None,
        headers_file: None,
        relogin_max_attempts: 3,
        relogin_backoff: Duration::from_millis(1),
        relogin_markers: Vec::new(),
        ladder: evocrawl::ladder::LadderConfig::default(),
        evo: None,
        deployment_id: None,
    }
}

/// A crawl ends at its deadline with a large page still being parsed: the report is written and
/// says why it stopped. The seed is small (the probe of the start page runs before the deadline
/// starts); the page behind it takes seconds to parse in this build.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_crawl_ends_at_its_deadline_while_a_large_page_parses() {
    let _one = ONE_AT_A_TIME.lock().await;
    let big = page(150_000);
    let base = serve(move |path| match path {
        "/" => "<html><body><a href='/big'>big</a></body></html>".to_string(),
        "/big" => big.clone(),
        _ => "<html></html>".to_string(),
    })
    .await;
    let (whole, _) = full_parse(&page(150_000));
    assert!(
        whole > Duration::from_secs(2),
        "the page is too small to tell: {whole:?}"
    );
    let mut o = opts(100);
    o.concurrency = 1;
    o.crawl_timeout = Some(Duration::from_secs(1));
    let started = Instant::now();
    let report = crawl(&format!("{base}/"), o).await.unwrap();
    let took = started.elapsed();
    assert_eq!(report.stopped_reason, StopReason::Deadline);
    // What the parse read is then extracted (about as long again in this build), so the crawl ends
    // some time after the deadline, not at it; a crawl that parses to the end takes the two parses
    // and more.
    assert!(
        took < Duration::from_secs(1) + whole,
        "{took:?} for a deadline of 1 s (a parse takes {whole:?})"
    );
}

/// The parses of one page share one budget: what the first uses is no longer there for the
/// second (the same body is parsed again by each tier and by the evo steps; 30 s each would be
/// minutes for one page). The budget here is 400 ms of CPU; the page takes seconds.
#[test]
fn the_parses_of_one_page_share_one_budget() {
    let _one = ONE_AT_A_TIME.blocking_lock();
    let html = page(150_000);
    let (whole, complete) = full_parse(&html);
    assert!(complete && whole > Duration::from_secs(1), "{whole:?}");
    let _page = evocrawl::extract::ParseScope::enter_with(Duration::from_millis(400));
    let (first, complete) = {
        let started = Instant::now();
        let (_, complete) = parse_page_checked(&html, &base(), &[]);
        (started.elapsed(), complete)
    };
    assert!(!complete, "the first parse used its budget: {first:?}");
    let started = Instant::now();
    let (_, complete) = parse_page_checked(&html, &base(), &[]);
    let second = started.elapsed();
    assert!(!complete);
    assert!(
        second < Duration::from_millis(150),
        "the second parse got the budget again: {second:?} after {first:?}"
    );
}

/// Outside a scope, and after one ends, a parse has its whole budget: nothing is left over from
/// the page before.
#[test]
fn a_scope_leaves_no_budget_behind() {
    let _one = ONE_AT_A_TIME.blocking_lock();
    let html = page(20_000);
    {
        let _page = evocrawl::extract::ParseScope::enter_with(Duration::ZERO);
        assert!(
            !parse_page_checked(&html, &base(), &[]).1,
            "no budget, no parse beyond the first look"
        );
    }
    assert!(parse_page_checked(&html, &base(), &[]).1);
}

/// `Ladder::run` is the analysis of a page: the parses of Tier 1 and the tiers after it share one
/// budget (400 ms here; each parse of this page takes seconds).
#[test]
fn the_ladder_runs_a_page_on_one_budget() {
    let _one = ONE_AT_A_TIME.blocking_lock();
    let ctx = evocrawl::ladder::ResponseCtx {
        url: base(),
        status: 200,
        content_type: "text/html".to_string(),
        body: page(150_000),
    };
    let ladder = evocrawl::ladder::Ladder::new(evocrawl::ladder::LadderConfig::default());
    let _budget = evocrawl::extract::set_page_budget(Duration::from_millis(400));
    let started = Instant::now();
    let out = ladder.run(&ctx);
    let took = started.elapsed();
    assert!(!out.tiers_run.is_empty());
    assert!(
        took < Duration::from_millis(900),
        "{took:?} for a page budget of 400 ms: {:?}",
        out.tiers_run
    );
}

/// The signature of a page (links and forms, two parses of one body) is one page: one budget.
#[test]
fn the_signature_of_a_page_is_made_on_one_budget() {
    let _one = ONE_AT_A_TIME.blocking_lock();
    let html = page(150_000);
    let _budget = evocrawl::extract::set_page_budget(Duration::from_millis(400));
    let started = Instant::now();
    let _ = evocrawl::state::signature_for_page(&html, &base());
    let took = started.elapsed();
    assert!(
        took < Duration::from_millis(900),
        "{took:?} for a page budget of 400 ms"
    );
}
