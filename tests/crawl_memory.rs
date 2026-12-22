//! No page and no number of pages may fill the memory of a crawl with long addresses.
//!
//! The server is in-process (no network). The memory is the peak resident size of this process
//! (`VmHWM`), reset before each crawl; the tests of this file run one after the other.
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use evocrawl::crawl::{CrawlOptions, CrawlReport, crawl};
use evocrawl::destructive::default_blocklist;

#[derive(Clone, Default)]
struct LogBuf(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for LogBuf {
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

/// The warnings of the whole process (pages are analysed on threads of their own).
fn log() -> &'static LogBuf {
    static LOG: std::sync::OnceLock<LogBuf> = std::sync::OnceLock::new();
    LOG.get_or_init(|| {
        let buf = LogBuf::default();
        let sub = tracing_subscriber::fmt()
            .with_writer(buf.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .finish();
        tracing::subscriber::set_global_default(sub).expect("no other global subscriber");
        buf
    })
}

fn warnings_with(needle: &str) -> usize {
    String::from_utf8_lossy(&log().0.lock().unwrap())
        .lines()
        .filter(|l| l.contains(needle))
        .count()
}

static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// The peak resident size of the process in bytes, after it was reset.
fn peak_bytes() -> usize {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let kb: usize = status
        .lines()
        .find_map(|l| l.strip_prefix("VmHWM:"))
        .and_then(|v| v.trim().trim_end_matches("kB").trim().parse().ok())
        .expect("VmHWM");
    kb * 1024
}

fn reset_peak() {
    std::fs::write("/proc/self/clear_refs", "5").expect("reset VmHWM");
}

/// Serve `page(path)` for every request. Returns the base address and the request counter.
async fn serve(page: impl Fn(&str) -> String + Send + Sync + 'static) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let hits = Arc::new(AtomicUsize::new(0));
    let (page, h) = (Arc::new(page), hits.clone());
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else { return };
            let (page, h) = (page.clone(), h.clone());
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut buf = [0u8; 8192];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => head.extend_from_slice(&buf[..n]),
                    }
                }
                h.fetch_add(1, Ordering::SeqCst);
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
    (base, hits)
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

async fn run(base: &str, max_pages: usize) -> CrawlReport {
    run_with(base, max_pages, 8).await
}

async fn run_with(base: &str, max_pages: usize, concurrency: usize) -> CrawlReport {
    let mut o = opts(max_pages);
    o.max_depth = 100;
    o.concurrency = concurrency;
    crawl(&format!("{base}/"), o).await.unwrap()
}

const TOTAL_WARNING: &str = "used up the total for the crawl";

/// 200 pages of 44 KB, each with 5,000 short script addresses and an address of 60,000 bytes: the
/// frontier and the report would keep some 600 MB of addresses for each page. With default settings
/// the crawl stays below 4 GB and says so once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_hundred_pages_with_long_addresses_stay_below_four_gigabytes() {
    let _one = ONE_AT_A_TIME.lock().await;
    let _ = log();
    // The full size in a release build; a debug build keeps several times more memory per page, so
    // it runs 12 pages, which still use up the total of the crawl (it ends after six).
    let pages: usize = if cfg!(debug_assertions) { 12 } else { 200 };
    let (base, _) = serve(move |path| {
        if path == "/" {
            let hubs: String = (0..4).map(|h| format!("<a href='/h/{h}'>x</a>")).collect();
            format!("<html><body>{hubs}</body></html>")
        } else if let Some(h) = path.strip_prefix("/h/") {
            // 50 pages for each of 4 hubs; each hub is far below the limit for a body
            let h: usize = h.parse().unwrap();
            let links: String = (0..50)
                .map(|i| format!("<a href='/p/{:0>59990}'>x</a>", h * 50 + i))
                .collect();
            format!("<html><body>{links}</body></html>")
        } else {
            let srcs: String = (0..5_000).map(|i| format!("<script src='?{i}'></script>")).collect();
            format!("<html><body>{srcs}</body></html>")
        }
    })
    .await;
    let before = warnings_with(TOTAL_WARNING);
    reset_peak();
    // One worker in a debug build: the memory then is what the crawl keeps and not what the
    // allocator keeps of eight analyses at once (that was 2.8 GB with or without the total).
    let report = run_with(&base, pages + 5, if cfg!(debug_assertions) { 1 } else { 8 }).await;
    let peak = peak_bytes();
    eprintln!("peak {} MB", peak >> 20);
    assert!(report.fetched.len() > pages, "{} pages fetched", report.fetched.len());
    // Measured: 1.1 GB in a debug build with the total of the crawl, 1.8 GB without it. Release: the
    // limit of the task (the shipped musl program measures 1.3 GB, the glibc test binary keeps
    // 3.3 GB of freed memory in its arenas).
    let limit = if cfg!(debug_assertions) { 1500usize << 20 } else { 4usize << 30 };
    assert!(peak < limit, "peak {} MB", peak >> 20);
    assert_eq!(warnings_with(TOTAL_WARNING) - before, 1);
}

/// Pages of forms under addresses of 60,000 bytes (robustness7-1): the report stores the address of
/// a page once for all of its forms, so a form costs what the page sent. All forms are kept, the
/// total of the crawl is not touched, and the memory stays small. (Before the correction each form
/// was charged and stored with the address again: 900 pages were killed at 6 GB.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pages_of_forms_under_long_addresses_keep_every_form_in_little_memory() {
    let _one = ONE_AT_A_TIME.lock().await;
    let _ = log();
    let pages: usize = if cfg!(debug_assertions) { 12 } else { 200 };
    let (base, _) = serve(move |path| {
        if path == "/" {
            let hubs: String = (0..4).map(|h| format!("<a href='/h/{h}'>x</a>")).collect();
            format!("<html><body>{hubs}</body></html>")
        } else if let Some(h) = path.strip_prefix("/h/") {
            let h: usize = h.parse().unwrap();
            let links: String = (0..50)
                .map(|i| format!("<a href='/p/{:0>59990}'>x</a>", h * 50 + i))
                .collect();
            format!("<html><body>{links}</body></html>")
        } else {
            let forms = "<form action=/a></form>".repeat(5_000);
            format!("<html><body>{forms}</body></html>")
        }
    })
    .await;
    let before = (warnings_with(TOTAL_WARNING), warnings_with("were left out"));
    reset_peak();
    let report = run_with(&base, pages + 5, if cfg!(debug_assertions) { 1 } else { 8 }).await;
    let peak = peak_bytes();
    eprintln!("peak {} MB, {} forms", peak >> 20, report.forms.len());
    assert!(report.fetched.len() > pages, "{} pages fetched", report.fetched.len());
    // every page of forms keeps all 5,000 of them
    let form_pages = report.fetched.len() - 1 - 4;
    assert_eq!(report.forms.len(), form_pages * 5_000);
    assert_eq!(
        (warnings_with(TOTAL_WARNING), warnings_with("were left out")),
        before,
        "entries were left out"
    );
    let limit = if cfg!(debug_assertions) { 1500usize << 20 } else { 2usize << 30 };
    assert!(peak < limit, "peak {} MB", peak >> 20);
}

/// The crawl tells the pages that wait for a permit when it ends (robustness7-7): with the only
/// permit held by this test, the seed page needs more than its guaranteed share, waits, and the
/// crawl still ends at its deadline with the page and its guaranteed share. A crawl that does not
/// set the permit deadline waits for ever; the wait here is bounded.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_crawl_does_not_wait_for_a_permit_past_its_deadline() {
    let _one = ONE_AT_A_TIME.lock().await;
    let _ = log();
    let held: Vec<_> = vec![evocrawl::normalize::PoolBytes::try_take(evocrawl::normalize::ADDRESS_POOL_BYTES).expect("a free pool")];
    // 1,500 links of 2,000 bytes are some 6 MB of addresses: more than the 4 MiB without a permit
    let (base, _) = serve(|_| {
        let links: String = (0..1_500).map(|i| format!("<a href='/{i:0>1990}'>x</a>")).collect();
        format!("<html><body>{links}</body></html>")
    })
    .await;
    let mut o = opts(5);
    o.max_depth = 0;
    o.crawl_timeout = Some(Duration::from_secs(3));
    let started = std::time::Instant::now();
    let report = tokio::time::timeout(Duration::from_secs(90), crawl(&format!("{base}/"), o))
        .await
        .expect("the crawl waits for a permit past its deadline")
        .unwrap();
    assert!(started.elapsed() < Duration::from_secs(60), "{:?}", started.elapsed());
    assert_eq!(report.fetched.len(), 1);
    drop(held);
    assert_eq!(evocrawl::normalize::pool_bytes_in_use(), 0);
}

/// An ordinary large crawl never touches the total and loses nothing: 600 pages with 40 links each
/// of ordinary length, one of them to every other page.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ordinary_large_crawl_loses_nothing() {
    let _one = ONE_AT_A_TIME.lock().await;
    let _ = log();
    let pages = 600;
    let (base, _) = serve(move |path| {
        let n: usize = path.trim_start_matches("/p").parse().unwrap_or(0);
        let links: String = (1..=40)
            .map(|k| format!("<a href='/p{}'>link number {k}</a>", (n + k * 13) % pages))
            .collect();
        format!("<html><body>{links}</body></html>")
    })
    .await;
    let before = warnings_with("were left out");
    let report = run(&base, 10_000).await;
    assert_eq!(report.fetched.len(), pages + 1, "{} pages", report.fetched.len());
    assert_eq!(warnings_with("were left out"), before);
}

/// Rows of the table of rule 3 (run in a release build with `--ignored --nocapture`): pages whose
/// own address has 2,000 bytes lose no address that the limit of one page allowed before, and the
/// crawl says nothing about entries left out. Prints the time and the peak of each row.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "measurement: minutes in a debug build"]
async fn pages_with_addresses_of_two_thousand_bytes_lose_nothing() {
    let _one = ONE_AT_A_TIME.lock().await;
    let _ = log();
    for (name, links, srcs) in [("10,000 links", 10_000usize, 0usize), ("5,000 script addresses", 0, 5_000)] {
        let (base, _) = serve(move |path| {
            if path == "/" {
                let hubs: String = (0..8).map(|h| format!("<a href='/{:0>1990}'>x</a>", h)).collect();
                format!("<html><body>{hubs}</body></html>")
            } else {
                let l: String = (0..links).map(|i| format!("<a href='?l{i}'>x</a>")).collect();
                let s: String = (0..srcs).map(|i| format!("<script src='?s{i}'></script>")).collect();
                format!("<html><body>{l}{s}</body></html>")
            }
        })
        .await;
        let (before_a, before_b) = (warnings_with("were left out"), warnings_with(TOTAL_WARNING));
        reset_peak();
        let started = std::time::Instant::now();
        let report = run(&base, 9).await;
        eprintln!(
            "ROW {name}: {:?}, peak {} MB, pages {}, left-out warnings {}",
            started.elapsed(),
            peak_bytes() >> 20,
            report.fetched.len(),
            warnings_with("were left out") - before_a + warnings_with(TOTAL_WARNING) - before_b
        );
        assert_eq!(warnings_with("were left out"), before_a);
        assert_eq!(warnings_with(TOTAL_WARNING), before_b);
    }
}

/// Rows of robustness6-1 and -3 with a page address of 60,000 bytes (release build, `--ignored
/// --nocapture`): prints time, peak and the entries of the crawl for each row.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "measurement: minutes in a debug build"]
async fn rows_with_a_page_address_of_sixty_thousand_bytes() {
    let _one = ONE_AT_A_TIME.lock().await;
    let _ = log();
    for (name, links, srcs, forms) in [
        ("40,000 forms (920 KB)", 0usize, 0usize, 40_000usize),
        ("1,500 script addresses (12 KB)", 0, 1_500, 0),
        ("3,000 links (62 KB)", 3_000, 0, 0),
    ] {
        let (base, _) = serve(move |path| {
            if path == "/" {
                format!("<html><body><a href='/{:0>59990}'>x</a></body></html>", 1)
            } else {
                let l: String = (0..links).map(|i| format!("<a href='?l{i}'>x</a>")).collect();
                let s: String = (0..srcs).map(|i| format!("<script src='?s{i}'></script>")).collect();
                let f: String = (0..forms).map(|i| format!("<form action='?f{i}'></form>")).collect();
                format!("<html><body>{l}{s}{f}</body></html>")
            }
        })
        .await;
        reset_peak();
        let started = std::time::Instant::now();
        let report = run(&base, 3).await;
        eprintln!(
            "ROW {name}: {:?}, peak {} MB, pages {}, forms {}, warnings (ladder {}, crawl {})",
            started.elapsed(),
            peak_bytes() >> 20,
            report.fetched.len(),
            report.forms.len(),
            warnings_with("were left out"),
            warnings_with(TOTAL_WARNING)
        );
    }
}
