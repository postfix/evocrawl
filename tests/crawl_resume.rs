//! A start page whose revision is unknown (the probe was cut by time, its request failed, its
//! transfer broke off or it answered 5xx) never overwrites a stored checkpoint that has another key.
//!
//! One checkpoint file, three runs against one site of 12 linked pages:
//! 1. `max_pages` 8: eight pages, a checkpoint with the revision of the start page;
//! 2. resume, and the probe of the start page fails once: the revision is unknown, the key differs
//!    from the stored one, so the crawl runs without storing;
//! 3. resume, ordinary: continues from run 1 and fetches none of the pages of run 1 again.
//!
//! The server counts the requests of each path, so no test depends on how long anything takes
//! except those that cut the probe by time (its limit is 2 s and the answer never ends or is slower).
#![cfg(feature = "persist")]

mod common;

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use parking_lot::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use evocrawl::crawl::{CrawlOptions, CrawlReport, crawl_resumable};
use evocrawl::destructive::default_blocklist;
use evocrawl::persist::{FrontierStore, PersistOptions, RedbStore};

/// How the probe of the start page is answered (the first `/` of a run).
#[derive(Clone, Copy, PartialEq)]
enum Probe {
    Ordinary,
    /// Headers, then one byte every 50 ms for ever.
    Cut,
    /// `Content-Length: 5000`, 10 bytes, closed.
    Broken,
    /// The given status with `Server: X9` (and `Location: /login`, which only a 3xx uses).
    Status(u16),
    /// The ordinary page, after 3 s.
    Slow,
    /// The connection is closed without an answer.
    Closed,
    /// The request is read and never answered.
    Silent,
    /// `Content-Length: 20000000` (above the size limit), a few bytes, closed.
    Huge,
    /// 200 with `application/json` and `Server: X9`: a known revision that holds only the headers.
    Json,
}

/// The pages that the site serves.
#[derive(Clone, Copy, PartialEq)]
enum Kind {
    /// `/` links `/p0` to `/p11`.
    Flat,
    /// `/` links `/chain1`, `/chainK` links `/chain{K+1}` up to `/chain12`.
    Chain,
    /// `/` links `/t/1`; `/t/n` links `/t/2n` and `/t/2n+1`, as long as they are at most `n_nodes`.
    Tree(usize),
}

const CHAIN_LAST: usize = 12;

struct Site {
    base: String,
    hits: Arc<Mutex<HashMap<String, usize>>>,
    /// The number of requests of `/` at which the next probe happens, and how it is answered.
    probe_at: Arc<AtomicUsize>,
    probe: Arc<Mutex<Probe>>,
    /// When set, every request of `/` is answered as this, not only the probe.
    always: Arc<Mutex<Option<Probe>>>,
    /// A link that the start page gains (`Kind::Flat`).
    extra: Arc<Mutex<Option<String>>>,
    /// The time that a page of the tree takes to answer, in milliseconds.
    delay_ms: Arc<AtomicUsize>,
    /// A path and a file: when the path is requested, whether the file then holds `"tries":1`.
    watch: Arc<Mutex<Option<(String, std::path::PathBuf)>>>,
    watched: Arc<Mutex<Option<bool>>>,
    /// Every request, in the order in which it arrived.
    order: Arc<Mutex<Vec<String>>>,
}

const PAGES: usize = 12;

impl Site {
    async fn start() -> Site {
        Site::with(Kind::Flat).await
    }

    async fn with(kind: Kind) -> Site {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let hits: Arc<Mutex<HashMap<String, usize>>> = Arc::default();
        let probe_at = Arc::new(AtomicUsize::new(usize::MAX));
        let probe = Arc::new(Mutex::new(Probe::Ordinary));
        let always: Arc<Mutex<Option<Probe>>> = Arc::default();
        let extra: Arc<Mutex<Option<String>>> = Arc::default();
        let delay_ms = Arc::new(AtomicUsize::new(0));
        let (h, at, pr, al) = (hits.clone(), probe_at.clone(), probe.clone(), always.clone());
        let (ex, dl) = (extra.clone(), delay_ms.clone());
        let watch: Arc<Mutex<Option<(String, std::path::PathBuf)>>> = Arc::default();
        let watched: Arc<Mutex<Option<bool>>> = Arc::default();
        let (wt, wd) = (watch.clone(), watched.clone());
        let order: Arc<Mutex<Vec<String>>> = Arc::default();
        let od = order.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                let (h, at, pr, al) = (h.clone(), at.clone(), pr.clone(), al.clone());
                let (ex, dl) = (ex.clone(), dl.clone());
                let (wt, wd) = (wt.clone(), wd.clone());
                let od = od.clone();
                tokio::spawn(async move {
                    let mut head = Vec::new();
                    let mut buf = [0u8; 2048];
                    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                        match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => head.extend_from_slice(&buf[..n]),
                        }
                    }
                    let text = String::from_utf8_lossy(&head).into_owned();
                    let path = text.split_whitespace().nth(1).unwrap_or("/").to_string();
                    od.lock().push(path.clone());
                    if let Some((watched_path, file)) = wt.lock().clone()
                        && path == watched_path
                    {
                        let bytes = std::fs::read(&file).unwrap_or_default();
                        let found = bytes.windows(9).any(|w| w == b"\"tries\":1");
                        *wd.lock() = Some(found);
                    }
                    let nth = {
                        let mut h = h.lock();
                        let n = h.entry(path.clone()).or_insert(0);
                        *n += 1;
                        *n - 1
                    };
                    let mode = if path == "/" && nth == at.load(Ordering::SeqCst) {
                        *pr.lock()
                    } else if let (true, Some(m)) = (path == "/", *al.lock()) {
                        m
                    } else {
                        Probe::Ordinary
                    };
                    let ok = |body: String| {
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nServer: X9\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    };
                    let _ = match mode {
                        Probe::Cut => {
                            let _ = sock
                                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
                                .await;
                            while sock.write_all(b"1\r\na\r\n").await.is_ok() {
                                tokio::time::sleep(Duration::from_millis(50)).await;
                            }
                            return;
                        }
                        Probe::Broken => {
                            let mut out = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nServer: X9\r\nContent-Length: 5000\r\nConnection: close\r\n\r\n".to_vec();
                            out.extend_from_slice(&[b'a'; 10]);
                            sock.write_all(&out).await
                        }
                        Probe::Status(code) => {
                            sock.write_all(format!("HTTP/1.1 {code} X\r\nServer: X9\r\nLocation: /login\r\nContent-Type: text/html\r\nContent-Length: 2\r\nConnection: close\r\n\r\nno").as_bytes()).await
                        }
                        Probe::Closed => return,
                        Probe::Silent => {
                            tokio::time::sleep(Duration::from_secs(30)).await;
                            return;
                        }
                        Probe::Huge => {
                            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nServer: X9\r\nContent-Length: 20000000\r\nConnection: close\r\n\r\nabc").await
                        }
                        Probe::Json => {
                            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nServer: X9\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}").await
                        }
                        Probe::Slow => {
                            tokio::time::sleep(Duration::from_millis(3000)).await;
                            let links: String = (0..PAGES)
                                .map(|i| format!("<a href='/p{i}'>p{i}</a>"))
                                .collect();
                            sock.write_all(ok(format!("<html><body>{links}</body></html>")).as_bytes()).await
                        }
                        Probe::Ordinary => {
                            if path.starts_with("/t/") {
                                tokio::time::sleep(Duration::from_millis(dl.load(Ordering::SeqCst) as u64)).await;
                            }
                            let link = |to: &str| format!("<a href='{to}'>x</a>");
                            let links: String = match (kind, path.as_str()) {
                                (Kind::Flat, "/") => {
                                    let extra = ex.lock().clone().map(|e| link(&e)).unwrap_or_default();
                                    (0..PAGES).map(|i| link(&format!("/p{i}"))).collect::<String>() + &extra
                                }
                                (Kind::Chain, "/") => link("/chain1"),
                                (Kind::Chain, p) => p
                                    .strip_prefix("/chain")
                                    .and_then(|k| k.parse::<usize>().ok())
                                    .filter(|k| *k < CHAIN_LAST)
                                    .map(|k| link(&format!("/chain{}", k + 1)))
                                    .unwrap_or_default(),
                                (Kind::Tree(_), "/") => link("/t/1"),
                                (Kind::Tree(n), p) => p
                                    .strip_prefix("/t/")
                                    .and_then(|k| k.parse::<usize>().ok())
                                    .map(|k| [2 * k, 2 * k + 1].into_iter().filter(|c| *c <= n).map(|c| link(&format!("/t/{c}"))).collect())
                                    .unwrap_or_default(),
                                _ => String::new(),
                            };
                            let body = if links.is_empty() {
                                format!("<html><body>{path}</body></html>")
                            } else {
                                format!("<html><body>{links}</body></html>")
                            };
                            sock.write_all(ok(body).as_bytes()).await
                        }
                    };
                    let _ = sock.shutdown().await;
                });
            }
        });
        Site { base, hits, probe_at, probe, always, extra, delay_ms, watch, watched, order }
    }

    fn hits(&self, path: &str) -> usize {
        self.hits.lock().get(path).copied().unwrap_or(0)
    }

    fn snapshot(&self) -> HashMap<String, usize> {
        self.hits.lock().clone()
    }

    /// The next run's probe is answered as `mode`.
    fn next_probe(&self, mode: Probe) {
        self.probe_at.store(self.hits("/"), Ordering::SeqCst);
        *self.probe.lock() = mode;
    }

    async fn run(
        &self,
        path: &std::path::Path,
        resume: bool,
        max_pages: usize,
        crawl_timeout: Option<Duration>,
    ) -> CrawlReport {
        self.run_with(path, resume, max_pages, crawl_timeout, |_| {}).await
    }

    /// The options of a run, as `run` has them, before `tweak` changes them.
    fn options(max_pages: usize, crawl_timeout: Option<Duration>) -> CrawlOptions {
        CrawlOptions {
            concurrency: 1,
            max_depth: 3,
            max_pages,
            crawl_timeout,
            request_timeout: Duration::from_secs(10),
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

    async fn run_with(
        &self,
        path: &std::path::Path,
        resume: bool,
        max_pages: usize,
        crawl_timeout: Option<Duration>,
        tweak: impl FnOnce(&mut CrawlOptions),
    ) -> CrawlReport {
        let mut opts = Site::options(max_pages, crawl_timeout);
        tweak(&mut opts);
        crawl_resumable(
            &format!("{}/", self.base),
            opts,
            PersistOptions {
                path: path.to_path_buf(),
                resume,
            },
        )
        .await
        .unwrap()
    }
}

fn tmp_path(tag: &str) -> std::path::PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let p = std::env::temp_dir().join(format!(
        "evocrawl_resume_{tag}_{}_{}.redb",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_file(&p);
    p
}

fn paths(report: &CrawlReport) -> Vec<String> {
    report
        .fetched
        .iter()
        .map(|p| p.url.rsplit_once(':').map_or(p.url.clone(), |(_, r)| r.split_once('/').map_or("/".into(), |(_, x)| format!("/{x}"))))
        .collect()
}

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

/// The three runs with the probe of run 2 answered as `mode`. Run 2 cannot see the start page, so
/// its key without the revision decides: it equals the stored one, run 2 resumes from run 1 and
/// keeps the stored key (bodies-v2-1), with one warning that changes of the start page cannot be
/// seen (bodies-v2-6). Run 3 sees the page again, finds the stored key and has nothing left to do.
async fn three_runs(mode: Probe, tag: &str) {
    let site = Site::start().await;
    let file = tmp_path(tag);
    // run 1: eight pages, no checkpoint before
    let first = site.run(&file, false, 8, None).await;
    let first_paths = paths(&first);
    assert_eq!(first.pages_fetched(), 8, "{first_paths:?}");
    // run 2: resume, and the probe of the start page fails
    site.next_probe(mode);
    let log = LogBuf::default();
    let sub = tracing_subscriber::fmt()
        .with_writer(log.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .finish();
    common::init_tracing();
    let guard = tracing::subscriber::set_default(sub);
    let timeout = matches!(mode, Probe::Cut | Probe::Silent).then(|| Duration::from_secs(2));
    let before = site.snapshot();
    let second = site.run(&file, true, 100, timeout).await;
    drop(guard);
    let warnings = String::from_utf8_lossy(&log.0.lock().unwrap()).into_owned();
    let again: Vec<&String> = first_paths
        .iter()
        .filter(|p| p.as_str() != "/" && site.hits(p) != before.get(p.as_str()).copied().unwrap_or(0))
        .collect();
    assert!(again.is_empty(), "run 2 fetched these pages of run 1 again: {again:?}");
    let mut all: Vec<String> = first_paths.iter().cloned().chain(paths(&second)).collect();
    all.sort();
    all.dedup();
    assert_eq!(all.len(), PAGES + 1, "run 1 and run 2 together reach every page: {all:?}; second {:?} stopped {:?}; {warnings}", paths(&second), second.stopped_reason);
    assert_eq!(
        warnings.lines().filter(|l| l.contains("cannot be seen")).count(),
        1,
        "one warning that changes of the start page cannot be seen, and it names --persist: {warnings}"
    );
    assert!(warnings.contains("--persist"), "{warnings}");
    // run 3: resume, ordinary: nothing of runs 1 and 2 again
    site.next_probe(Probe::Ordinary);
    let before = site.snapshot();
    site.run(&file, true, 100, None).await;
    let again: Vec<&String> = all
        .iter()
        .filter(|p| p.as_str() != "/" && site.hits(p) != before.get(p.as_str()).copied().unwrap_or(0))
        .collect();
    assert!(again.is_empty(), "run 3 fetched these pages again: {again:?}");
    let _ = std::fs::remove_file(&file);
}

#[tokio::test(flavor = "current_thread")]
async fn a_probe_cut_by_time_does_not_overwrite_the_checkpoint() {
    three_runs(Probe::Cut, "cut").await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_probe_whose_transfer_breaks_off_does_not_overwrite_the_checkpoint() {
    three_runs(Probe::Broken, "broken").await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_probe_answered_503_does_not_overwrite_the_checkpoint() {
    three_runs(Probe::Status(503), "unavailable").await;
}

/// With the same unknown revision in both runs (a start page that always answers 5xx on the probe)
/// the keys match: run 2 resumes from run 1 and stores, as before.
/// A start page that is throttled (429) or times out (408) once says as little as a 5xx.
#[tokio::test(flavor = "current_thread")]
async fn a_probe_answered_429_does_not_overwrite_the_checkpoint() {
    three_runs(Probe::Status(429), "throttled").await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_probe_answered_408_does_not_overwrite_the_checkpoint() {
    three_runs(Probe::Status(408), "timeout").await;
}

/// Every status that is not 2xx says nothing about the page: a block (403), an expired session
/// (401), a redirect to a login page (302) and a missing page (404) are unknown, as 5xx is
/// (bodies-v2-3). Changed from the test "a_probe_answered_404_is_a_known_revision", which demanded
/// the opposite for 404 and looked only at run 2.
#[tokio::test(flavor = "current_thread")]
async fn a_probe_answered_404_does_not_overwrite_the_checkpoint() {
    three_runs(Probe::Status(404), "notfound").await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_probe_answered_401_does_not_overwrite_the_checkpoint() {
    three_runs(Probe::Status(401), "unauthorized").await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_probe_answered_403_does_not_overwrite_the_checkpoint() {
    three_runs(Probe::Status(403), "forbidden").await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_probe_answered_with_a_redirect_does_not_overwrite_the_checkpoint() {
    three_runs(Probe::Status(302), "redirect").await;
}

/// A probe that fails without any answer (the connection is closed) or is cut before the headers
/// arrive says nothing about the page either (bodies-v2-7).
#[tokio::test(flavor = "current_thread")]
async fn a_probe_closed_without_an_answer_does_not_overwrite_the_checkpoint() {
    three_runs(Probe::Closed, "closed").await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_probe_that_sends_nothing_does_not_overwrite_the_checkpoint() {
    three_runs(Probe::Silent, "silent").await;
}

/// A start page above the size limit looks the same on each run: its degraded revision is known and
/// replaces a checkpoint of another key (bodies-v2-7).
#[tokio::test(flavor = "current_thread")]
async fn a_start_page_above_the_size_limit_is_a_known_revision() {
    let site = Site::start().await;
    let file = tmp_path("huge");
    site.run(&file, false, 8, None).await;
    site.next_probe(Probe::Huge);
    let before = site.snapshot();
    site.run(&file, true, 100, None).await;
    // the key differs and the checkpoint is replaced: run 2 starts afresh
    let again = (0..8).filter(|i| site.hits(&format!("/p{i}")) != before.get(&format!("/p{i}")).copied().unwrap_or(0)).count();
    assert!(again > 0, "run 2 resumed although the revision was known and different");
    let _ = std::fs::remove_file(&file);
}

/// bodies-v2-1: a start page that is always slower than `--crawl-timeout` cannot be read in time on
/// any run. Run 2 resumes from run 1 and fetches the five missing pages; runs 3 and 4 have nothing
/// left. (Before: no page at all in runs 2 to 4, and the five stayed missing.)
#[tokio::test(flavor = "current_thread")]
async fn a_start_page_that_is_always_slow_resumes_on_every_run() {
    let site = Site::start().await;
    let file = tmp_path("slow");
    let first = site.run(&file, false, 8, None).await;
    let first_paths = paths(&first);
    *site.always.lock() = Some(Probe::Slow);
    let timeout = Some(Duration::from_secs(2));
    let before = site.snapshot();
    let second = site.run(&file, true, 100, timeout).await;
    let mut all: Vec<String> = first_paths.iter().cloned().chain(paths(&second)).collect();
    all.sort();
    all.dedup();
    assert_eq!(all.len(), PAGES + 1, "runs 1 and 2 reach every page: {all:?}");
    for run in 3..=4 {
        let before = site.snapshot();
        let report = site.run(&file, true, 100, timeout).await;
        let new: Vec<String> = paths(&report)
            .into_iter()
            .filter(|p| p != "/" && site.hits(p) != before.get(p.as_str()).copied().unwrap_or(0))
            .collect();
        assert!(new.is_empty(), "run {run} fetched pages again: {new:?}");
    }
    let again: Vec<&String> = first_paths
        .iter()
        .filter(|p| p.as_str() != "/" && site.hits(p) != before.get(p.as_str()).copied().unwrap_or(0))
        .collect();
    assert!(again.is_empty(), "run 2 fetched these pages of run 1 again: {again:?}");
    let _ = std::fs::remove_file(&file);
}

/// bodies-v2-2: the rule "an unknown revision never overwrites another key" holds for `--resume`
/// only. `--persist` starts a new checkpoint, also when the start page answers 503 on every run:
/// the file holds site A, site B is crawled with `--persist`, and `--resume` then continues B.
#[tokio::test(flavor = "current_thread")]
async fn persist_replaces_another_crawls_checkpoint_when_the_revision_is_unknown() {
    let a = Site::start().await;
    let b = Site::start().await;
    let file = tmp_path("replace");
    a.run(&file, false, 8, None).await;
    b.next_probe(Probe::Status(503));
    let first = b.run(&file, false, 8, None).await;
    let first_paths = paths(&first);
    assert!(first.pages_fetched() >= 7, "{first_paths:?}");
    // `--resume` on B: continues what `--persist` stored, three more pages, then the rest
    let before = b.snapshot();
    b.next_probe(Probe::Status(503));
    let second = b.run(&file, true, 3, None).await;
    b.next_probe(Probe::Status(503));
    let third = b.run(&file, true, 100, None).await;
    let mut all: Vec<String> = first_paths.iter().cloned().chain(paths(&second)).chain(paths(&third)).collect();
    let n = all.len();
    all.sort();
    all.dedup();
    assert_eq!(all.len(), n, "a page was fetched twice: {all:?}");
    assert_eq!(all.len(), PAGES + 1, "{all:?}");
    let again: Vec<&String> = first_paths
        .iter()
        .filter(|p| p.as_str() != "/" && b.hits(p) != before.get(p.as_str()).copied().unwrap_or(0))
        .collect();
    assert!(again.is_empty(), "{again:?}");
    let _ = std::fs::remove_file(&file);
}

/// bodies-v2-2 and bodies-v2-6: `--resume` on a file that holds another crawl, with an unknown
/// revision, keeps the file and says that `--persist` replaces it.
#[tokio::test(flavor = "current_thread")]
async fn resume_with_an_unknown_revision_and_another_key_keeps_the_file_and_names_persist() {
    let a = Site::start().await;
    let b = Site::start().await;
    let file = tmp_path("keep");
    let a_paths = paths(&a.run(&file, false, 8, None).await);
    b.next_probe(Probe::Status(503));
    let log = LogBuf::default();
    let sub = tracing_subscriber::fmt().with_writer(log.clone()).with_ansi(false).with_max_level(tracing::Level::WARN).finish();
    common::init_tracing();
    let guard = tracing::subscriber::set_default(sub);
    b.run(&file, true, 100, None).await;
    drop(guard);
    let warnings = String::from_utf8_lossy(&log.0.lock().unwrap()).into_owned();
    assert!(warnings.contains("runs without storing") && warnings.contains("--persist"), "{warnings}");
    // the checkpoint of A is intact: A resumes and has nothing left in its first eight pages
    let before = a.snapshot();
    a.run(&file, true, 100, None).await;
    let again: Vec<&String> = a_paths
        .iter()
        .filter(|p| p.as_str() != "/" && a.hits(p) != before.get(p.as_str()).copied().unwrap_or(0))
        .collect();
    assert!(again.is_empty(), "the checkpoint of site A was replaced: {again:?}");
    let _ = std::fs::remove_file(&file);
}

#[tokio::test(flavor = "current_thread")]
async fn the_same_unknown_revision_resumes_and_stores_as_before() {
    let site = Site::start().await;
    let file = tmp_path("same");
    site.next_probe(Probe::Status(503));
    let first = site.run(&file, false, 8, None).await;
    let first_paths = paths(&first);
    assert_eq!(first.pages_fetched(), 8, "{first_paths:?}");
    site.next_probe(Probe::Status(503));
    let before = site.snapshot();
    let second = site.run(&file, true, 100, None).await;
    let again: Vec<&String> = first_paths
        .iter()
        .filter(|p| p.as_str() != "/" && site.hits(p) != before.get(p.as_str()).copied().unwrap_or(0))
        .collect();
    assert!(again.is_empty(), "run 2 fetched these pages of run 1 again: {again:?}");
    assert!(second.pages_fetched() >= 5, "the rest of the site: {}", second.pages_fetched());
    // and it stored: a third run has nothing left to fetch
    site.next_probe(Probe::Status(503));
    let before = site.snapshot();
    let third = site.run(&file, true, 100, None).await;
    let new_pages = paths(&third)
        .into_iter()
        .filter(|p| p != "/" && site.hits(p) != before.get(p.as_str()).copied().unwrap_or(0))
        .count();
    assert_eq!(new_pages, 0, "run 3 fetched pages again");
    let _ = std::fs::remove_file(&file);
}

/// Without a checkpoint, a run with an unknown revision stores one, as before.
#[tokio::test(flavor = "current_thread")]
async fn an_unknown_revision_without_a_checkpoint_stores_one() {
    let site = Site::start().await;
    let file = tmp_path("fresh");
    site.next_probe(Probe::Status(503));
    site.run(&file, false, 8, None).await;
    let store = RedbStore::open(&file).unwrap();
    assert!(store.load().is_some(), "a checkpoint was stored");
    drop(store);
    let _ = std::fs::remove_file(&file);
}


async fn warned(site: &Site, file: &std::path::Path, resume: bool, max_pages: usize) -> (CrawlReport, String) {
    warned_with(site, file, resume, max_pages, |_| {}).await
}

async fn warned_with(
    site: &Site,
    file: &std::path::Path,
    resume: bool,
    max_pages: usize,
    tweak: impl FnOnce(&mut CrawlOptions),
) -> (CrawlReport, String) {
    let log = LogBuf::default();
    let sub = tracing_subscriber::fmt().with_writer(log.clone()).with_ansi(false).with_max_level(tracing::Level::WARN).finish();
    common::init_tracing();
    let guard = tracing::subscriber::set_default(sub);
    let report = site.run_with(file, resume, max_pages, None, tweak).await;
    drop(guard);
    let out = String::from_utf8_lossy(&log.0.lock().unwrap()).into_owned();
    (report, out)
}

/// bodies-v2-4 and security-v6-16: a run whose file is in use by another run (`redb` refuses the
/// lock) warns, runs without storing and leaves the file, for `--persist` and for `--resume`. The
/// first run can still save and a later `--resume` continues from it.
#[tokio::test(flavor = "current_thread")]
async fn a_second_run_on_a_file_in_use_leaves_the_file_alone() {
    use std::os::unix::fs::MetadataExt;
    let site = Site::start().await;
    let file = tmp_path("inuse");
    let first_paths = paths(&site.run(&file, false, 8, None).await);
    // the first run holds the file
    let mut store = RedbStore::open(&file).unwrap();
    let checkpoint = store.load().expect("the checkpoint of run 1");
    let inode = std::fs::metadata(&file).unwrap().ino();
    for resume in [false, true] {
        let (_, warnings) = warned(&site, &file, resume, 100).await;
        assert!(warnings.contains("in use"), "resume {resume}: {warnings}");
        assert_eq!(std::fs::metadata(&file).unwrap().ino(), inode, "resume {resume}: the file was replaced");
    }
    // run 1 can still save, and its checkpoint is what `--resume` continues from
    store.save(&checkpoint).unwrap();
    drop(store);
    let before = site.snapshot();
    site.run(&file, true, 100, None).await;
    let again: Vec<&String> = first_paths
        .iter()
        .filter(|p| p.as_str() != "/" && site.hits(p) != before.get(p.as_str()).copied().unwrap_or(0))
        .collect();
    assert!(again.is_empty(), "the checkpoint of run 1 was lost: {again:?}");
    let _ = std::fs::remove_file(&file);
}

/// security-v6-16: a file that cannot be read is not a damaged database: it stays, for both modes.
#[tokio::test(flavor = "current_thread")]
async fn an_unreadable_file_stays() {
    use std::os::unix::fs::PermissionsExt;
    let site = Site::start().await;
    for resume in [false, true] {
        let file = tmp_path(&format!("unreadable{resume}"));
        std::fs::write(&file, b"notes of the operator").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o000)).unwrap();
        let _ = warned(&site, &file, resume, 3).await;
        assert!(file.exists(), "resume {resume}: the file was deleted");
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(std::fs::read(&file).unwrap(), b"notes of the operator", "resume {resume}");
        let _ = std::fs::remove_file(&file);
    }
}

/// security-v6-15: the restored queue passes the rules of a new address. An edited checkpoint with
/// an address outside the scope, a destructive one, one too deep and one with too many redirect
/// hops sends none of them, and the report lists the refused ones as a crawl would.
#[tokio::test(flavor = "current_thread")]
async fn an_edited_checkpoint_cannot_send_what_a_crawl_would_refuse() {
    use evocrawl::persist::QueueItemWire;
    let site = Site::start().await;
    let file = tmp_path("edited");
    site.run(&file, false, 8, None).await;
    let mut store = RedbStore::open(&file).unwrap();
    let mut ck = store.load().unwrap();
    let wire = |url: String, depth: usize, hops: usize, seq: u64| QueueItemWire { url, depth, redirect_hops: hops, score: 0.0, seq, in_flight: false, tries: 0 };
    let n = ck.frontier.next_seq;
    ck.frontier.queue.push(wire("http://outside.example/away".into(), 1, 0, n));
    ck.frontier.queue.push(wire(format!("{}/logout", site.base), 1, 0, n + 1));
    ck.frontier.queue.push(wire(format!("{}/deep", site.base), 99, 0, n + 2));
    ck.frontier.queue.push(wire(format!("{}/hops", site.base), 1, 99, n + 3));
    ck.frontier.next_seq = n + 4;
    store.save(&ck).unwrap();
    drop(store);
    let report = site.run(&file, true, 100, None).await;
    for p in ["/logout", "/deep", "/hops"] {
        assert_eq!(site.hits(p), 0, "{p} was sent");
    }
    assert!(report.fetched.iter().all(|f| !f.url.contains("outside.example")));
    assert!(report.errors.iter().all(|(u, _)| !u.contains("outside.example")), "{:?}", report.errors);
    assert!(report.off_scope.iter().any(|u| u.contains("outside.example")), "{:?}", report.off_scope);
    assert!(report.skipped_destructive.iter().any(|u| u.contains("/logout")), "{:?}", report.skipped_destructive);
    assert!(report.errors.iter().any(|(u, e)| u.contains("/hops") && e.contains("redirect chain")), "{:?}", report.errors);
    let _ = std::fs::remove_file(&file);
}

/// An unedited checkpoint resumes with the same queue in the same order.
#[tokio::test(flavor = "current_thread")]
async fn an_unedited_checkpoint_resumes_with_the_same_queue_in_the_same_order() {
    let site = Site::start().await;
    let file = tmp_path("order");
    site.run(&file, false, 8, None).await;
    let store = RedbStore::open(&file).unwrap();
    let ck = store.load().unwrap();
    drop(store);
    let queued: Vec<String> = ck
        .frontier
        .queue
        .iter()
        .map(|q| q.url.strip_prefix(site.base.as_str()).unwrap().to_string())
        .collect();
    assert!(queued.len() >= 4, "{queued:?}");
    let second = site.run(&file, true, 100, None).await;
    assert_eq!(paths(&second)[..queued.len()], queued[..], "{:?}", paths(&second));
    let _ = std::fs::remove_file(&file);
}

/// The reverse of bodies-v2-1 (own-5): run 1 cannot see the start page (blocked with 403), crawls
/// other pages and stores. Run 2 sees the page: nothing changed, so it resumes (only the missing
/// pages) and stores with its own key; run 3 has nothing left. Before: run 2 started afresh.
#[tokio::test(flavor = "current_thread")]
async fn a_checkpoint_stored_without_seeing_the_start_page_resumes_when_it_is_seen() {
    let site = Site::start().await;
    let file = tmp_path("reverse");
    site.next_probe(Probe::Status(403));
    let first = site.run(&file, false, 8, None).await;
    let first_paths = paths(&first);
    let before = site.snapshot();
    let second = site.run(&file, true, 100, None).await;
    let again: Vec<&String> = first_paths
        .iter()
        .filter(|p| p.as_str() != "/" && site.hits(p) != before.get(p.as_str()).copied().unwrap_or(0))
        .collect();
    assert!(again.is_empty(), "run 2 fetched these pages of run 1 again: {again:?}");
    let mut all: Vec<String> = first_paths.iter().cloned().chain(paths(&second)).collect();
    all.sort();
    all.dedup();
    assert_eq!(all.len(), PAGES + 1, "{all:?}");
    // run 3: nothing left, and the key is now the known one
    let before = site.snapshot();
    let third = site.run(&file, true, 100, None).await;
    let new: Vec<String> = paths(&third)
        .into_iter()
        .filter(|p| p != "/" && site.hits(p) != before.get(p.as_str()).copied().unwrap_or(0))
        .collect();
    assert!(new.is_empty(), "run 3 fetched pages again: {new:?}");
    // a page that really changed between run 2 and run 3 (another known revision) starts afresh
    site.next_probe(Probe::Huge);
    let before = site.snapshot();
    site.run(&file, true, 100, None).await;
    let fresh = (0..PAGES).filter(|i| site.hits(&format!("/p{i}")) != before.get(&format!("/p{i}")).copied().unwrap_or(0)).count();
    assert!(fresh > 0, "a known and different revision resumed");
    let _ = std::fs::remove_file(&file);
}

/// bodies-v2-9: a checkpoint file cut short (to a half, to one page, by one byte) or with its first
/// page overwritten (`redb` reports all of these as `Corrupted`) is our own damaged
/// file: `--resume` and `--persist` warn and run a fresh crawl, which stores again. (With redb 4.1.0
/// this ended the program with a panic inside `redb`.)
#[tokio::test(flavor = "current_thread")]
async fn a_truncated_checkpoint_gives_a_warning_and_a_fresh_crawl() {
    for cut in ["half", "one page", "one byte", "first page overwritten"] {
        for resume in [true, false] {
            let site = Site::start().await;
            let file = tmp_path("truncated");
            site.run(&file, false, 8, None).await;
            let len = std::fs::metadata(&file).unwrap().len();
            let new_len = match cut {
                "half" => len / 2,
                "one page" => 4096,
                _ => len - 1,
            };
            if cut == "first page overwritten" {
                // everything after the magic bytes of the first page: `redb` reports it as corrupted
                let mut bytes = std::fs::read(&file).unwrap();
                bytes[9..4096].fill(0xFF);
                std::fs::write(&file, bytes).unwrap();
            } else {
                std::fs::OpenOptions::new().write(true).open(&file).unwrap().set_len(new_len).unwrap();
            }
            let (report, warnings) = warned(&site, &file, resume, 100).await;
            assert!(report.pages_fetched() > PAGES, "{cut}, resume {resume}: a fresh crawl, {} pages", report.pages_fetched());
            assert!(!warnings.is_empty(), "{cut}, resume {resume}: no warning");
            // it stores again: a later `--resume` has nothing left
            let before = site.snapshot();
            let again = site.run(&file, true, 100, None).await;
            let new: Vec<String> = paths(&again)
                .into_iter()
                .filter(|p| p != "/" && site.hits(p) != before.get(p.as_str()).copied().unwrap_or(0))
                .collect();
            assert!(new.is_empty(), "{cut}, resume {resume}: {new:?}");
            let _ = std::fs::remove_file(&file);
        }
    }
}

/// A healthy checkpoint that cannot be opened for another reason than damage (here: write-protected,
/// mode 0400, in a folder we can write to) is never replaced, by `--resume` or `--persist`: the run
/// warns and finishes without storing, the file keeps its inode and content, and after `chmod 0600`
/// `--resume` continues from it.
#[tokio::test(flavor = "current_thread")]
async fn a_write_protected_checkpoint_is_left_as_it_is() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    for resume in [true, false] {
        let site = Site::start().await;
        let file = tmp_path(&format!("readonly{resume}"));
        let first = site.run(&file, false, 8, None).await;
        let first_paths = paths(&first);
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o400)).unwrap();
        if std::fs::OpenOptions::new().write(true).open(&file).is_ok() {
            eprintln!("skipped: this user can write to a mode 0400 file (root?)");
            let _ = std::fs::remove_file(&file);
            return;
        }
        let (inode, content) = (std::fs::metadata(&file).unwrap().ino(), std::fs::read(&file).unwrap());
        let (report, warnings) = warned(&site, &file, resume, 100).await;
        assert!(report.pages_fetched() > 0 && !warnings.is_empty(), "resume {resume}: {warnings}");
        assert_eq!(std::fs::metadata(&file).unwrap().ino(), inode, "resume {resume}: the file was replaced");
        assert_eq!(std::fs::read(&file).unwrap(), content, "resume {resume}: the content changed");
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let before = site.snapshot();
        site.run(&file, true, 100, None).await;
        let again: Vec<&String> = first_paths
            .iter()
            .filter(|p| p.as_str() != "/" && site.hits(p) != before.get(p.as_str()).copied().unwrap_or(0))
            .collect();
        assert!(again.is_empty(), "resume {resume}: the checkpoint was lost: {again:?}");
        let _ = std::fs::remove_file(&file);
    }
}

// ── crawl-resume-4: the findings of the review of crawl-resume-3 ─────────────────────────────

/// The pages of `names` (other than `/`) that the site was asked for since `before`.
fn asked_again(site: &Site, before: &HashMap<String, usize>, names: &[String]) -> Vec<String> {
    names
        .iter()
        .filter(|p| p.as_str() != "/" && site.hits(p) != before.get(p.as_str()).copied().unwrap_or(0))
        .cloned()
        .collect()
}

fn flat(i: usize) -> String {
    format!("/p{i}")
}

fn capture() -> (LogBuf, tracing::subscriber::DefaultGuard) {
    let log = LogBuf::default();
    let sub = tracing_subscriber::fmt().with_writer(log.clone()).with_ansi(false).with_max_level(tracing::Level::WARN).finish();
    common::init_tracing();
    let guard = tracing::subscriber::set_default(sub);
    (log, guard)
}

fn text(log: &LogBuf) -> String {
    String::from_utf8_lossy(&log.0.lock().unwrap()).into_owned()
}

/// resume-v1-1: the site is down (or asks for a login) on EVERY request of the start page in run 1.
/// Run 1 finds no links and stores "start page visited, queue empty, revision unknown". Run 2 sees
/// the page: it resumes and puts the start page back into the queue, so the pages behind it are
/// found. Run 3 has nothing left. (Before: run 2 and run 3 fetched nothing, for ever.)
async fn a_site_that_is_down_in_run_1(mode: Probe, tag: &str) {
    let site = Site::start().await;
    let file = tmp_path(tag);
    *site.always.lock() = Some(mode);
    let first = site.run(&file, false, 100, None).await;
    let mut all = paths(&first);
    *site.always.lock() = None;
    let second = site.run(&file, true, 100, None).await;
    all.extend(paths(&second));
    for i in 0..PAGES {
        assert!(all.contains(&flat(i)), "{tag}: {} was never fetched: {all:?}", flat(i));
    }
    // run 3: nothing is fetched again
    let before = site.snapshot();
    site.run(&file, true, 100, None).await;
    let again = asked_again(&site, &before, &all);
    assert!(again.is_empty(), "{tag}: run 3 fetched {again:?} again");
    let _ = std::fs::remove_file(&file);
}

#[tokio::test(flavor = "current_thread")]
async fn a_site_that_answers_503_on_every_request_in_run_1_is_crawled_in_run_2() {
    a_site_that_is_down_in_run_1(Probe::Status(503), "down503").await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_start_page_that_redirects_to_a_login_in_run_1_is_crawled_in_run_2() {
    a_site_that_is_down_in_run_1(Probe::Status(302), "down302").await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_start_page_that_is_closed_on_every_request_in_run_1_is_crawled_in_run_2() {
    a_site_that_is_down_in_run_1(Probe::Closed, "downclosed").await;
}

/// resume-v1-1, the change: run 1 cannot see the start page but crawls 8 pages; the start page then
/// gains `/new`. Run 2 sees it, resumes, reads the start page again and finds `/new`; the eight
/// pages of run 1 are not fetched again.
#[tokio::test(flavor = "current_thread")]
async fn a_start_page_that_gains_a_link_while_it_was_unseen_is_read_again() {
    let site = Site::start().await;
    let file = tmp_path("gains");
    site.next_probe(Probe::Status(503));
    let first_paths = paths(&site.run(&file, false, 8, None).await);
    *site.extra.lock() = Some("/new".to_string());
    let before = site.snapshot();
    let second = paths(&site.run(&file, true, 100, None).await);
    assert!(second.contains(&"/new".to_string()), "/new was not found: {second:?}");
    let again = asked_again(&site, &before, &first_paths);
    assert!(again.is_empty(), "run 2 fetched these pages of run 1 again: {again:?}");
    let mut all: Vec<String> = first_paths.into_iter().chain(second).collect();
    all.sort();
    let n = all.len();
    all.dedup();
    assert_eq!(all.len(), PAGES + 2, "every page: {all:?}");
    assert_eq!(n - all.len(), 1, "only the start page is fetched twice");
    let _ = std::fs::remove_file(&file);
}

/// resume-v1-1, the count: the start page is fetched once and counts once against `--max-pages`; with
/// a limit of 1 it is the one page that run 2 fetches, and run 3 does not fetch it again.
#[tokio::test(flavor = "current_thread")]
async fn the_start_page_that_is_put_back_comes_first_and_counts_once() {
    let site = Site::start().await;
    let file = tmp_path("first");
    site.next_probe(Probe::Status(503));
    site.run(&file, false, 8, None).await;
    let start = site.hits("/");
    let second = site.run(&file, true, 1, None).await;
    assert_eq!(paths(&second), vec!["/".to_string()], "{:?}", paths(&second));
    // the probe and the fetch of the page
    assert_eq!(site.hits("/") - start, 2);
    let start = site.hits("/");
    site.run(&file, true, 100, None).await;
    // only the probe
    assert_eq!(site.hits("/") - start, 1, "the start page was fetched again");
    let _ = std::fs::remove_file(&file);
}

/// resume-v1-2: the deployment ID is part of the identity. Run 1 cannot see the start page (ID A);
/// run 2 sees it under ID B and starts afresh, as for a known revision that differs.
#[tokio::test(flavor = "current_thread")]
async fn a_new_deployment_id_starts_afresh_after_an_unseen_start_page() {
    let site = Site::start().await;
    let file = tmp_path("idnew");
    site.next_probe(Probe::Status(503));
    let first_paths = paths(&site.run_with(&file, false, 8, None, |o| o.deployment_id = Some("A".into())).await);
    let before = site.snapshot();
    site.run_with(&file, true, 100, None, |o| o.deployment_id = Some("B".into())).await;
    let again = asked_again(&site, &before, &first_paths);
    assert!(!again.is_empty(), "run 2 resumed the crawl of deployment A");
    let _ = std::fs::remove_file(&file);
}

/// resume-v1-2: run 1 with ID A stores; run 2 with ID B cannot see the start page: it must not resume
/// the crawl of A. It crawls everything, keeps the file of A and names `--persist`. A later run with
/// ID A resumes its own crawl.
#[tokio::test(flavor = "current_thread")]
async fn a_new_deployment_id_with_an_unseen_start_page_keeps_the_file_of_the_old_one() {
    let site = Site::start().await;
    let file = tmp_path("idkeep");
    let first_paths = paths(&site.run_with(&file, false, 8, None, |o| o.deployment_id = Some("A".into())).await);
    site.next_probe(Probe::Status(503));
    let before = site.snapshot();
    let (second, warnings) = warned_with(&site, &file, true, 100, |o| o.deployment_id = Some("B".into())).await;
    assert!(second.pages_fetched() > PAGES, "{} pages", second.pages_fetched());
    assert!(asked_again(&site, &before, &first_paths).len() >= 7, "run 2 resumed the crawl of A");
    assert!(warnings.contains("--persist"), "{warnings}");
    let before = site.snapshot();
    site.run_with(&file, true, 100, None, |o| o.deployment_id = Some("A".into())).await;
    let again = asked_again(&site, &before, &first_paths);
    assert!(again.is_empty(), "the checkpoint of A was replaced: {again:?}");
    let _ = std::fs::remove_file(&file);
}

/// resume-v1-3: a chain of pages, run 1 with `--max-depth 10` and 6 pages leaves `/chain6` (depth 6)
/// in the queue. Run 2 with `--max-depth 3` cannot fetch it: it names one deferred page and keeps it
/// in the file. Run 3 with `--max-depth 10` fetches it and the rest of the chain.
#[tokio::test(flavor = "current_thread")]
async fn a_lower_max_depth_defers_queued_pages_and_a_later_run_fetches_them() {
    let site = Site::with(Kind::Chain).await;
    let file = tmp_path("deferred");
    let first = site.run_with(&file, false, 6, None, |o| o.max_depth = 10).await;
    assert_eq!(first.pages_fetched(), 6, "{:?}", paths(&first));
    let (second, warnings) = warned_with(&site, &file, true, 100, |o| o.max_depth = 3).await;
    assert_eq!(second.pages_fetched(), 0, "{:?}", paths(&second));
    assert_eq!(site.hits("/chain6"), 0);
    assert!(warnings.contains("deferred") && warnings.contains("1 "), "run 2 names one deferred page: {warnings}");
    assert!(!warnings.contains("chain6"), "no address in a log line: {warnings}");
    // run 3 with the old depth
    let third = paths(&site.run_with(&file, true, 100, None, |o| o.max_depth = 20).await);
    assert_eq!(third.first().map(String::as_str), Some("/chain6"), "{third:?}");
    assert_eq!(third.len(), CHAIN_LAST - 5, "{third:?}");
    let _ = std::fs::remove_file(&file);
}

/// resume-v1-3: the same for a lower limit of redirect hops. An entry with 5 hops is refused with a
/// limit of 3 (it is named in the errors of the report, as before), stays in the file, and a run
/// with a limit of 10 fetches it.
#[tokio::test(flavor = "current_thread")]
async fn a_lower_redirect_limit_defers_queued_pages_and_a_later_run_fetches_them() {
    use evocrawl::persist::QueueItemWire;
    let site = Site::start().await;
    let file = tmp_path("deferredhops");
    site.run(&file, false, 8, None).await;
    let mut store = RedbStore::open(&file).unwrap();
    let mut ck = store.load().unwrap();
    let n = ck.frontier.next_seq;
    ck.frontier.queue.push(QueueItemWire { url: format!("{}/hops", site.base), depth: 1, redirect_hops: 5, score: 0.0, seq: n, in_flight: false, tries: 0 });
    ck.frontier.next_seq = n + 1;
    store.save(&ck).unwrap();
    drop(store);
    let (second, warnings) = warned_with(&site, &file, true, 100, |o| o.max_redirects = 3).await;
    assert_eq!(site.hits("/hops"), 0);
    assert!(second.errors.iter().any(|(u, e)| u.contains("/hops") && e.contains("redirect chain")), "{:?}", second.errors);
    assert!(warnings.contains("deferred"), "{warnings}");
    let third = paths(&site.run_with(&file, true, 100, None, |o| o.max_redirects = 10).await);
    assert!(third.contains(&"/hops".to_string()), "{third:?}");
    let _ = std::fs::remove_file(&file);
}

/// resume-v1-3: what is refused for its scope or its words stays refused for good: it is not kept.
#[tokio::test(flavor = "current_thread")]
async fn an_address_refused_for_its_scope_or_its_words_is_not_deferred() {
    use evocrawl::persist::QueueItemWire;
    let site = Site::start().await;
    let file = tmp_path("notdeferred");
    site.run(&file, false, 8, None).await;
    let mut store = RedbStore::open(&file).unwrap();
    let mut ck = store.load().unwrap();
    let n = ck.frontier.next_seq;
    let wire = |url: String, seq: u64| QueueItemWire { url, depth: 1, redirect_hops: 0, score: 0.0, seq, in_flight: false, tries: 0 };
    ck.frontier.queue.push(wire("http://outside.example/away".into(), n));
    ck.frontier.queue.push(wire(format!("{}/logout", site.base), n + 1));
    ck.frontier.next_seq = n + 2;
    store.save(&ck).unwrap();
    drop(store);
    let (_, warnings) = warned(&site, &file, true, 100).await;
    assert!(!warnings.contains("deferred"), "{warnings}");
    let store = RedbStore::open(&file).unwrap();
    let ck = store.load().unwrap();
    assert!(ck.frontier.queue.iter().all(|q| !q.url.contains("outside") && !q.url.contains("logout")), "{:?}", ck.frontier.queue);
    let _ = std::fs::remove_file(&file);
}

/// resume-v1-7 (bodies-v2-6): the same unknown revision twice gives the warning too: the keys are
/// equal, so the stored checkpoint is resumed, and the run says that changes of the start page cannot
/// be seen and names `--persist`.
#[tokio::test(flavor = "current_thread")]
async fn the_same_unknown_revision_twice_warns_and_names_persist() {
    let site = Site::start().await;
    let file = tmp_path("twice");
    site.next_probe(Probe::Status(503));
    site.run(&file, false, 8, None).await;
    *site.extra.lock() = Some("/new".to_string());
    site.next_probe(Probe::Status(503));
    let (log, guard) = capture();
    site.run(&file, true, 100, None).await;
    drop(guard);
    let warnings = text(&log);
    assert_eq!(warnings.lines().filter(|l| l.contains("cannot be seen")).count(), 1, "{warnings}");
    assert!(warnings.contains("--persist"), "{warnings}");
    let _ = std::fs::remove_file(&file);
}

/// resume-v1-8: a known revision never turns into an unknown one. Run 1: the start page is JSON, a
/// known revision that holds only the headers. Run 2: 503 with the same headers, so the keys are
/// equal. Run 3: the page is HTML with links: another known revision, so run 3 starts afresh.
#[tokio::test(flavor = "current_thread")]
async fn a_known_revision_stays_known_after_a_run_that_could_not_see_the_page() {
    let site = Site::start().await;
    let file = tmp_path("staysknown");
    site.next_probe(Probe::Json);
    let first_paths = paths(&site.run(&file, false, 8, None).await);
    site.next_probe(Probe::Status(503));
    site.run(&file, true, 100, None).await;
    *site.extra.lock() = Some("/new".to_string());
    let before = site.snapshot();
    site.run(&file, true, 100, None).await;
    let again = asked_again(&site, &before, &first_paths);
    assert!(!again.is_empty(), "run 3 resumed although the revision changed from known to known");
    let _ = std::fs::remove_file(&file);
}

/// resume-v1-11: known, then unknown (503), then known and changed: the unknown run keeps the stored
/// key and the stored flag, so run 3 sees two known revisions that differ and starts afresh.
#[tokio::test(flavor = "current_thread")]
async fn known_then_unseen_then_known_and_changed_starts_afresh() {
    let site = Site::start().await;
    let file = tmp_path("kuk");
    let first_paths = paths(&site.run(&file, false, 8, None).await);
    site.next_probe(Probe::Status(503));
    site.run(&file, true, 100, None).await;
    *site.extra.lock() = Some("/new".to_string());
    let before = site.snapshot();
    site.run(&file, true, 100, None).await;
    let again = asked_again(&site, &before, &first_paths);
    assert!(!again.is_empty(), "run 3 resumed although the start page changed");
    let _ = std::fs::remove_file(&file);
}

/// resume-v1-11: the restored queue keeps the scores of its entries.
#[tokio::test(flavor = "current_thread")]
async fn a_restored_queue_keeps_its_scores() {
    use evocrawl::persist::QueueItemWire;
    let site = Site::start().await;
    let file = tmp_path("scores");
    site.run(&file, false, 8, None).await;
    let mut store = RedbStore::open(&file).unwrap();
    let mut ck = store.load().unwrap();
    let n = ck.frontier.next_seq;
    ck.frontier.queue.clear();
    for (i, score) in [5.5f64, 2.25, 0.0, 9.0].into_iter().enumerate() {
        ck.frontier.queue.push(QueueItemWire { url: format!("{}/s{i}", site.base), depth: 1, redirect_hops: 0, score, seq: n + i as u64, in_flight: false, tries: 0 });
    }
    ck.frontier.next_seq = n + 4;
    store.save(&ck).unwrap();
    drop(store);
    // a limit of 0: nothing is fetched, the restored queue is stored again
    site.run(&file, true, 0, None).await;
    let store = RedbStore::open(&file).unwrap();
    let ck = store.load().unwrap();
    let mut scores: Vec<(String, f64)> = ck.frontier.queue.iter().map(|q| (q.url.rsplit('/').next().unwrap().to_string(), q.score)).collect();
    scores.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(scores, vec![("s0".into(), 5.5), ("s1".into(), 2.25), ("s2".into(), 0.0), ("s3".into(), 9.0)]);
    let _ = std::fs::remove_file(&file);
}

/// A healthy database of another program in an older file format (here: a table `orders` with the
/// format version of both commit slots set to 2) is not ours: `--persist` and `--resume` leave the
/// file byte for byte as it is, warn, and finish without storing (resume-v1-6).
#[tokio::test(flavor = "current_thread")]
async fn a_healthy_database_of_another_program_in_an_older_format_is_left_as_it_is() {
    for resume in [true, false] {
        let site = Site::start().await;
        let file = tmp_path("foreign");
        {
            let db = redb::Database::create(&file).unwrap();
            let tx = db.begin_write().unwrap();
            {
                let mut t = tx.open_table(redb::TableDefinition::<&str, &str>::new("orders")).unwrap();
                t.insert("o1", "two books").unwrap();
            }
            tx.commit().unwrap();
        }
        let mut bytes = std::fs::read(&file).unwrap();
        // the version byte of commit slot 0 and of commit slot 1
        bytes[64] = 2;
        bytes[64 + 128] = 2;
        std::fs::write(&file, &bytes).unwrap();
        match redb::Database::create(&file) {
            Err(redb::DatabaseError::UpgradeRequired(2)) => {}
            other => panic!("the file should need an upgrade: {:?}", other.map(|_| ())),
        }
        let (report, warnings) = warned(&site, &file, resume, 100).await;
        assert!(report.pages_fetched() > 0, "resume {resume}: the crawl did not run");
        assert!(!warnings.is_empty(), "resume {resume}: no warning");
        assert_eq!(std::fs::read(&file).unwrap(), bytes, "resume {resume}: the file changed");
        let _ = std::fs::remove_file(&file);
    }
}

/// resume-v1-9: a damaged file that is a symbolic link: the link stays a link and its target holds
/// the new database (before: the link was replaced by a regular file and the target stayed damaged).
#[tokio::test(flavor = "current_thread")]
async fn a_symbolic_link_to_a_damaged_file_stays_a_link() {
    for resume in [true, false] {
        let site = Site::start().await;
        let target = tmp_path("linktarget");
        let link = tmp_path("link");
        site.run(&target, false, 8, None).await;
        let len = std::fs::metadata(&target).unwrap().len();
        std::fs::OpenOptions::new().write(true).open(&target).unwrap().set_len(len / 2).unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let (report, warnings) = warned(&site, &link, resume, 100).await;
        assert!(report.pages_fetched() > PAGES, "resume {resume}");
        assert!(!warnings.is_empty(), "resume {resume}");
        assert!(std::fs::symlink_metadata(&link).unwrap().file_type().is_symlink(), "resume {resume}: the link was replaced");
        let store = RedbStore::open(&target).unwrap();
        assert!(store.load().is_some(), "resume {resume}: the target was not replaced by a database that stores");
        drop(store);
        let _ = std::fs::remove_file(&link);
        let _ = std::fs::remove_file(&target);
    }
}

/// resume-v1-4, the crash case: a crawl with 8 workers is cut off (its future is dropped, as by a
/// kill) after the checkpoint of its 50th page. The pages that were in flight at that checkpoint had
/// left the queue, and their links were never read: every page below them was lost. They are in the
/// stored queue now, so the next run reaches every page of the tree.
#[tokio::test(flavor = "current_thread")]
async fn pages_in_flight_at_a_checkpoint_are_not_lost_when_the_crawl_is_killed() {
    const NODES: usize = 400;
    let site = Site::with(Kind::Tree(NODES)).await;
    site.delay_ms.store(20, Ordering::SeqCst);
    let file = tmp_path("killed");
    let cut = async {
        let _ = site
            .run_with(&file, false, 10_000, None, |o| {
                o.concurrency = 8;
                o.max_depth = 20;
            })
            .await;
    };
    let watch = async {
        // after the checkpoint of the 50th page and before that of the 100th (about 2.5 ms a page)
        while site.snapshot().iter().filter(|(p, _)| p.starts_with("/t/")).count() < 60 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    };
    tokio::select! {
        _ = cut => panic!("the crawl ended before it was cut off"),
        _ = watch => {}
    }
    let asked_in_run_1: Vec<String> = site.snapshot().keys().cloned().collect();
    let requested = asked_in_run_1.iter().filter(|p| p.starts_with("/t/")).count();
    assert!((60..100).contains(&requested), "the cut was not between the two checkpoints: {requested}");
    // run 2 (the server is fast now)
    site.delay_ms.store(0, Ordering::SeqCst);
    site.run_with(&file, true, 10_000, None, |o| {
        o.concurrency = 8;
        o.max_depth = 20;
    })
    .await;
    let missing: Vec<usize> = (1..=NODES).filter(|n| site.hits(&format!("/t/{n}")) == 0).collect();
    assert!(missing.is_empty(), "{} pages of the tree were never fetched: {:?}", missing.len(), &missing[..missing.len().min(10)]);
    // A page whose result was merged before the checkpoint is not requested again: only the pages that
    // were in flight at the checkpoint (8) and those merged after it and before the cut are fetched
    // twice (the cut came with at most ten requests more than the 50 of the checkpoint).
    let twice = (1..=NODES).filter(|n| site.hits(&format!("/t/{n}")) > 1).count();
    assert!(twice <= 20, "{twice} pages of the tree were fetched twice");
    let _ = std::fs::remove_file(&file);
}

/// resume-v1-4: the raised count of restores of an entry that was in flight is in the file before the
/// page is requested again, so a page that ends the process cannot make a loop of runs.
#[tokio::test(flavor = "current_thread")]
async fn the_count_of_an_entry_that_was_in_flight_is_stored_before_it_is_requested() {
    use evocrawl::persist::QueueItemWire;
    let site = Site::start().await;
    let file = tmp_path("countfirst");
    site.run(&file, false, 8, None).await;
    let mut store = RedbStore::open(&file).unwrap();
    let mut ck = store.load().unwrap();
    let n = ck.frontier.next_seq;
    ck.frontier.queue.insert(
        0,
        QueueItemWire { url: format!("{}/poison", site.base), depth: 1, redirect_hops: 0, score: 0.0, seq: n, in_flight: true, tries: 0 },
    );
    ck.frontier.next_seq = n + 1;
    store.save(&ck).unwrap();
    drop(store);
    *site.watch.lock() = Some(("/poison".to_string(), file.clone()));
    let second = paths(&site.run(&file, true, 100, None).await);
    assert_eq!(second.first().map(String::as_str), Some("/poison"), "the page in flight is requested first: {second:?}");
    assert_eq!(*site.watched.lock(), Some(true), "the raised count was not in the file when the page was requested");
    let _ = std::fs::remove_file(&file);
}

/// A crawl without `--persist` and one with it send the same requests in the same order as before
/// the change: the probe of the start page, the start page, and the twelve pages in order.
#[tokio::test(flavor = "current_thread")]
async fn a_crawl_sends_the_same_requests_in_the_same_order_with_and_without_persist() {
    let expected: Vec<String> = ["/", "/"].into_iter().map(String::from).chain((0..PAGES).map(flat)).collect();
    let plain = Site::start().await;
    let report = evocrawl::crawl::crawl(&format!("{}/", plain.base), Site::options(100, None)).await.unwrap();
    assert_eq!(report.pages_fetched(), PAGES + 1);
    assert_eq!(*plain.order.lock(), expected);
    let stored = Site::start().await;
    let file = tmp_path("order_same");
    stored.run(&file, false, 100, None).await;
    assert_eq!(*stored.order.lock(), expected);
    let _ = std::fs::remove_file(&file);
}

// ── the table of section 1 of the review of crawl-resume-3, and the cost of a large queue ─────────

#[derive(Clone, Copy, Debug)]
enum Mode {
    Persist,
    Known,
    Unknown,
}

/// One cell of the table: a site of 13 pages, a first run of 8 pages, the file of the row, and one
/// run in `mode`. The result: pages fetched, how many of the pages that were already fetched were
/// fetched again, whether a checkpoint can be loaded afterwards, whether the file is byte for byte
/// what it was, and whether the run warned.
async fn table_cell(row: &str, mode: Mode) -> String {
    use std::os::unix::fs::PermissionsExt;
    let site = Site::start().await;
    let file = tmp_path("table");
    let link = tmp_path("tablelink");
    let mut path = file.clone();
    let mut hold: Option<RedbStore> = None;
    match row {
        "missing" => {}
        "another crawl" => {
            Site::start().await.run(&file, false, 8, None).await;
        }
        "stored unknown" => {
            site.next_probe(Probe::Status(503));
            site.run(&file, false, 8, None).await;
        }
        _ => {
            site.run(&file, false, 8, None).await;
        }
    }
    let pages_of = |p: &std::path::Path| std::fs::metadata(p).map(|m| m.len() as usize / 4096).unwrap_or(0);
    let cut = |p: &std::path::Path| {
        let len = std::fs::metadata(p).unwrap().len();
        std::fs::OpenOptions::new().write(true).open(p).unwrap().set_len(len / 2).unwrap();
    };
    match row {
        "old schema" => {
            let mut store = RedbStore::open(&file).unwrap();
            let mut ck = store.load().unwrap();
            ck.schema_version = 2;
            store.save(&ck).unwrap();
        }
        "cut to half" => cut(&file),
        "damaged in the middle" => {
            let healthy = std::fs::read(&file).unwrap();
            let copy = tmp_path("tablecopy");
            let page = (1..pages_of(&file))
                .find(|page| {
                    let mut b = healthy.clone();
                    b[page * 4096..(page + 1) * 4096].fill(0xAB);
                    std::fs::write(&copy, &b).unwrap();
                    RedbStore::open(&copy).is_err()
                })
                .expect("a page that the checkpoint depends on");
            let mut b = healthy.clone();
            b[page * 4096..(page + 1) * 4096].fill(0xAB);
            std::fs::write(&file, &b).unwrap();
            let _ = std::fs::remove_file(&copy);
        }
        "in use" => hold = Some(RedbStore::open(&file).unwrap()),
        "write-protected" => std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o400)).unwrap(),
        "text file" => std::fs::write(&file, b"important notes of the operator, longer than a header").unwrap(),
        "directory" => {
            std::fs::remove_file(&file).unwrap();
            std::fs::create_dir(&file).unwrap();
        }
        "database of another program" | "the same in format 2" => {
            std::fs::remove_file(&file).unwrap();
            {
                let db = redb::Database::create(&file).unwrap();
                let tx = db.begin_write().unwrap();
                {
                    let mut t = tx.open_table(redb::TableDefinition::<&str, &str>::new("orders")).unwrap();
                    t.insert("o1", "two books").unwrap();
                }
                tx.commit().unwrap();
            }
            if row == "the same in format 2" {
                let mut b = std::fs::read(&file).unwrap();
                b[64] = 2;
                b[64 + 128] = 2;
                std::fs::write(&file, b).unwrap();
            }
        }
        "link to this crawl" => {
            std::os::unix::fs::symlink(&file, &link).unwrap();
            path = link.clone();
        }
        "link to a damaged file" => {
            cut(&file);
            std::os::unix::fs::symlink(&file, &link).unwrap();
            path = link.clone();
        }
        _ => {}
    }
    // Opening a database runs the check of its integrity, which writes to it: the checkpoint that is
    // read here is compared with the one that is read after the run.
    let checkpoint = |hold: &Option<RedbStore>| -> Option<String> {
        let ck = match hold {
            Some(h) => h.load(),
            None => RedbStore::open(&file).ok().and_then(|s| s.load()),
        };
        ck.map(|c| serde_json::to_string(&c).unwrap())
    };
    let before_ck = checkpoint(&hold);
    let before_bytes = std::fs::read(&file).ok();
    let before = site.snapshot();
    let done: Vec<String> = before.keys().filter(|p| p.starts_with("/p")).cloned().collect();
    let (report, warnings) = match mode {
        Mode::Persist => warned(&site, &path, false, 100).await,
        Mode::Known => warned(&site, &path, true, 100).await,
        Mode::Unknown => {
            site.next_probe(Probe::Status(503));
            warned(&site, &path, true, 100).await
        }
    };
    let again = done.iter().filter(|p| site.hits(p) != before.get(p.as_str()).copied().unwrap_or(0)).count();
    // the bytes are read before the held database is closed, which writes too
    let bytes_after = std::fs::read(&file).ok();
    drop(hold);
    let after_ck = checkpoint(&None);
    let is_link = std::fs::symlink_metadata(&link).map(|m| m.file_type().is_symlink()).unwrap_or(false);
    let file_state = if bytes_after == before_bytes {
        "as it was"
    } else if after_ck == before_ck {
        "same checkpoint"
    } else {
        "changed"
    };
    let stored = after_ck.is_some() && after_ck != before_ck;
    let _ = std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600));
    let _ = std::fs::remove_file(&link);
    let _ = std::fs::remove_dir(&file);
    let _ = std::fs::remove_file(&file);
    format!(
        "{} pages, {} again, stored {}, file {}, {}{}",
        report.pages_fetched(),
        again,
        if stored { "yes" } else { "no" },
        file_state,
        if warnings.is_empty() { "no warning" } else { "warning" },
        if matches!(row, "link to this crawl" | "link to a damaged file") {
            if is_link { ", link kept" } else { ", LINK REPLACED" }
        } else {
            ""
        }
    )
}

const TABLE_ROWS: [&str; 15] = [
    "missing",
    "this crawl",
    "stored unknown",
    "another crawl",
    "old schema",
    "cut to half",
    "damaged in the middle",
    "in use",
    "write-protected",
    "text file",
    "directory",
    "database of another program",
    "the same in format 2",
    "link to this crawl",
    "link to a damaged file",
];

const TABLE_EXPECTED: &str = r#"missing | Persist | 13 pages, 0 again, stored yes, file changed, no warning
missing | Known | 13 pages, 0 again, stored yes, file changed, warning
missing | Unknown | 13 pages, 0 again, stored yes, file changed, warning
this crawl | Persist | 13 pages, 7 again, stored yes, file changed, no warning
this crawl | Known | 5 pages, 0 again, stored yes, file changed, no warning
this crawl | Unknown | 5 pages, 0 again, stored yes, file changed, warning
stored unknown | Persist | 13 pages, 7 again, stored yes, file changed, no warning
stored unknown | Known | 6 pages, 0 again, stored yes, file changed, no warning
stored unknown | Unknown | 5 pages, 0 again, stored yes, file changed, warning
another crawl | Persist | 13 pages, 0 again, stored yes, file changed, no warning
another crawl | Known | 13 pages, 0 again, stored yes, file changed, warning
another crawl | Unknown | 13 pages, 0 again, stored no, file same checkpoint, warning
old schema | Persist | 13 pages, 7 again, stored yes, file changed, no warning
old schema | Known | 13 pages, 7 again, stored yes, file changed, warning
old schema | Unknown | 13 pages, 7 again, stored no, file same checkpoint, warning
cut to half | Persist | 13 pages, 7 again, stored yes, file changed, warning
cut to half | Known | 13 pages, 7 again, stored yes, file changed, warning
cut to half | Unknown | 13 pages, 7 again, stored yes, file changed, warning
damaged in the middle | Persist | 13 pages, 7 again, stored yes, file changed, warning
damaged in the middle | Known | 13 pages, 7 again, stored yes, file changed, warning
damaged in the middle | Unknown | 13 pages, 7 again, stored yes, file changed, warning
in use | Persist | 13 pages, 7 again, stored no, file as it was, warning
in use | Known | 13 pages, 7 again, stored no, file as it was, warning
in use | Unknown | 13 pages, 7 again, stored no, file as it was, warning
write-protected | Persist | 13 pages, 7 again, stored no, file as it was, warning
write-protected | Known | 13 pages, 7 again, stored no, file as it was, warning
write-protected | Unknown | 13 pages, 7 again, stored no, file as it was, warning
text file | Persist | 13 pages, 7 again, stored no, file as it was, warning
text file | Known | 13 pages, 7 again, stored no, file as it was, warning
text file | Unknown | 13 pages, 7 again, stored no, file as it was, warning
directory | Persist | 13 pages, 7 again, stored no, file as it was, warning
directory | Known | 13 pages, 7 again, stored no, file as it was, warning
directory | Unknown | 13 pages, 7 again, stored no, file as it was, warning
database of another program | Persist | 13 pages, 7 again, stored yes, file changed, no warning
database of another program | Known | 13 pages, 7 again, stored yes, file changed, warning
database of another program | Unknown | 13 pages, 7 again, stored yes, file changed, warning
the same in format 2 | Persist | 13 pages, 7 again, stored no, file as it was, warning
the same in format 2 | Known | 13 pages, 7 again, stored no, file as it was, warning
the same in format 2 | Unknown | 13 pages, 7 again, stored no, file as it was, warning
link to this crawl | Persist | 13 pages, 7 again, stored yes, file changed, no warning, link kept
link to this crawl | Known | 5 pages, 0 again, stored yes, file changed, no warning, link kept
link to this crawl | Unknown | 5 pages, 0 again, stored yes, file changed, warning, link kept
link to a damaged file | Persist | 13 pages, 7 again, stored yes, file changed, warning, link kept
link to a damaged file | Known | 13 pages, 7 again, stored yes, file changed, warning, link kept
link to a damaged file | Unknown | 13 pages, 7 again, stored yes, file changed, warning, link kept
"#;

/// The table of section 1 of the review, row by row and mode by mode (`Persist`, `--resume` with the
/// start page seen, `--resume` with it unseen). It fixes what each file state does.
#[tokio::test(flavor = "current_thread")]
async fn section_1_table_of_the_review() {
    let mut out = String::new();
    for row in TABLE_ROWS {
        for mode in [Mode::Persist, Mode::Known, Mode::Unknown] {
            out.push_str(&format!("{row} | {mode:?} | {}\n", table_cell(row, mode).await));
        }
    }
    println!("{out}");
    assert_eq!(out, TABLE_EXPECTED, "the table changed; the new one is above");
}

/// 100,000 queued entries: the time of a `--resume` that loads, restores and stores them again, and
/// the size of the file. Run with `--ignored --nocapture`.
#[tokio::test(flavor = "current_thread")]
#[ignore = "a measurement, not a check"]
async fn a_checkpoint_of_100000_queued_entries_resumes() {
    let site = Site::start().await;
    let file = tmp_path("large");
    site.run(&file, false, 8, None).await;
    let mut store = RedbStore::open(&file).unwrap();
    let mut ck = store.load().unwrap();
    let template = ck.frontier.queue[0].clone();
    ck.frontier.queue.clear();
    for i in 0..100_000u64 {
        let mut q = template.clone();
        q.url = format!("{}/large/{i}?utm_source=x&page={i}", site.base);
        q.seq = i;
        ck.frontier.queue.push(q);
    }
    ck.frontier.next_seq = 100_000;
    store.save(&ck).unwrap();
    drop(store);
    let size_before = std::fs::metadata(&file).unwrap().len();
    let start = std::time::Instant::now();
    let report = site.run(&file, true, 0, None).await;
    let took = start.elapsed();
    let size_after = std::fs::metadata(&file).unwrap().len();
    let store = RedbStore::open(&file).unwrap();
    let stored = store.load().unwrap().frontier.queue.len();
    println!("MEASURE 100000 entries: resume with a limit of 0 took {took:?}; file {size_before} -> {size_after} bytes; {} pages; {stored} entries stored again", report.pages_fetched());
    drop(store);
    let _ = std::fs::remove_file(&file);
}
