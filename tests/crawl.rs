//! Deterministic, network-free integration tests for the Phase-2 crawl engine.
//!
//! Each test stands up an in-process raw-tokio HTTP/1.1 fixture server bound to an ephemeral
//! `127.0.0.1` port (plus a second listener for the cross-origin case), serving a small linked
//! site, and asserts a Phase-2 success criterion against per-path request counters + a
//! peak-concurrency gauge. No external network is touched.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use dashmap::DashMap;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use evocrawl::crawl::{CrawlOptions, StopReason, crawl};
use evocrawl::destructive::default_blocklist;

// ---------------------------------------------------------------------------
// Fixture HTTP server
// ---------------------------------------------------------------------------

/// Records per-path request counts and peak concurrency for one listener.
struct ServerState {
    counts: DashMap<String, usize>,
    inflight: AtomicUsize,
    peak: AtomicUsize,
}

impl ServerState {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            counts: DashMap::new(),
            inflight: AtomicUsize::new(0),
            peak: AtomicUsize::new(0),
        })
    }
    fn hit(&self, path: &str) {
        *self.counts.entry(path.to_string()).or_insert(0) += 1;
    }
    fn count(&self, path: &str) -> usize {
        self.counts.get(path).map(|v| *v).unwrap_or(0)
    }
    fn total(&self) -> usize {
        self.counts.iter().map(|e| *e.value()).sum()
    }
    fn peak(&self) -> usize {
        self.peak.load(Ordering::SeqCst)
    }
}

/// A running fixture: main site + a second cross-origin listener.
struct Fixture {
    base: String,
    off_base: String,
    state: Arc<ServerState>,
    off_state: Arc<ServerState>,
}

async fn spawn_fixture(delay: Duration) -> Fixture {
    // Cross-origin listener (different port ⇒ off-scope).
    let off_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let off_port = off_listener.local_addr().unwrap().port();
    let off_state = ServerState::new();
    {
        let st = off_state.clone();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = off_listener.accept().await else {
                    break;
                };
                let st = st.clone();
                tokio::spawn(async move { serve_off(stream, st).await });
            }
        });
    }

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let state = ServerState::new();
    {
        let st = state.clone();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let st = st.clone();
                tokio::spawn(async move { serve_main(stream, st, off_port, delay).await });
            }
        });
    }

    Fixture {
        base: format!("http://127.0.0.1:{port}"),
        off_base: format!("http://127.0.0.1:{off_port}"),
        state,
        off_state,
    }
}

/// Read the request target (path incl. query) from a GET request.
async fn read_target(stream: &mut TcpStream) -> Option<String> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    loop {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 65536 {
            break;
        }
    }
    let text = String::from_utf8_lossy(&buf);
    let first = text.lines().next()?;
    let mut parts = first.split_whitespace();
    let _method = parts.next()?;
    Some(parts.next()?.to_string())
}

async fn write_html(stream: &mut TcpStream, body: &str) {
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.flush().await;
}

async fn write_text(stream: &mut TcpStream, body: &str) {
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.flush().await;
}

async fn write_redirect(stream: &mut TcpStream, loc: &str) {
    let resp = format!(
        "HTTP/1.1 302 Found\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.flush().await;
}

async fn write_404(stream: &mut TcpStream) {
    let resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.flush().await;
}

async fn serve_main(mut stream: TcpStream, st: Arc<ServerState>, off_port: u16, delay: Duration) {
    let Some(target) = read_target(&mut stream).await else {
        return;
    };
    let path = target.split('?').next().unwrap_or("/").to_string();
    st.hit(&path);
    let cur = st.inflight.fetch_add(1, Ordering::SeqCst) + 1;
    st.peak.fetch_max(cur, Ordering::SeqCst);
    if !delay.is_zero() {
        tokio::time::sleep(delay).await;
    }

    match path.as_str() {
        "/" => {
            let body = format!(
                "<a href='/a'>a</a><a href='/b'>b</a>\
                 <a href='/a#frag'>af</a><a href='/a?utm_source=x'>at</a>\
                 <a href='/q?b=2&a=1'>q1</a><a href='/q?a=1&b=2'>q2</a>\
                 <a href='/logout'>logout</a><a href='/delete/item'>del</a>\
                 <a href='/private/secret'>priv</a>\
                 <a href='/redir-in'>rin</a><a href='/redir-off'>roff</a>\
                 <a href='http://127.0.0.1:{off_port}/evilpage'>ext</a>"
            );
            write_html(&mut stream, &body).await;
        }
        "/a" => {
            write_html(
                &mut stream,
                "<a href='/b'>b</a><a href='/c'>c</a><a href='/deep'>d</a>",
            )
            .await
        }
        "/b" => {
            write_html(
                &mut stream,
                "<a href='/a'>a</a><a href='/c'>c</a><a href='/deep'>d</a>",
            )
            .await
        }
        "/c" => write_html(&mut stream, "leaf c").await,
        "/deep" => write_html(&mut stream, "deep leaf").await,
        "/q" => write_html(&mut stream, "leaf q").await,
        "/logout" => write_html(&mut stream, "logged out").await,
        "/delete/item" => write_html(&mut stream, "deleted").await,
        "/private/secret" => write_html(&mut stream, "secret").await,
        "/redir-in" => write_redirect(&mut stream, "/c").await,
        "/redir-off" => {
            write_redirect(&mut stream, &format!("http://127.0.0.1:{off_port}/evil")).await
        }
        "/robots.txt" => write_text(&mut stream, "User-agent: *\nDisallow: /private\n").await,
        _ => write_404(&mut stream).await,
    }
    st.inflight.fetch_sub(1, Ordering::SeqCst);
}

async fn serve_off(mut stream: TcpStream, st: Arc<ServerState>) {
    let Some(target) = read_target(&mut stream).await else {
        return;
    };
    let path = target.split('?').next().unwrap_or("/").to_string();
    st.hit(&path);
    write_html(&mut stream, "evil").await;
}

// ---------------------------------------------------------------------------
// Options
// ---------------------------------------------------------------------------

/// Test-baseline options: politeness OFF (fast + deterministic) unless a test enables it.
fn base_opts() -> CrawlOptions {
    CrawlOptions {
        concurrency: 4,
        max_depth: 10,
        max_pages: 1000,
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

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// CRAWL-01 + CRAWL-02: concurrent fetching, and no canonical URL fetched twice.
#[tokio::test]
async fn concurrency_and_no_double_fetch() {
    let fx = spawn_fixture(Duration::from_millis(40)).await;
    let opts = CrawlOptions {
        concurrency: 4,
        ..base_opts()
    };
    let report = crawl(&fx.base, opts).await.unwrap();

    // /a is reachable via 3 dedup variants (#frag, ?utm_source, ?b=2&a=1) + a /b↔/a cycle —
    // yet fetched exactly once.
    assert_eq!(fx.state.count("/a"), 1, "/a must be fetched exactly once");
    assert_eq!(fx.state.count("/b"), 1);
    assert_eq!(fx.state.count("/c"), 1);
    // Real concurrency: at least two requests were in flight at once.
    assert!(
        fx.state.peak() >= 2,
        "expected concurrent in-flight >= 2, got {}",
        fx.state.peak()
    );
    assert!(report.pages_fetched() >= 4);
}

/// CRAWL-03: an out-of-scope host is never fetched and is recorded.
#[tokio::test]
async fn offhost_link_never_fetched_and_recorded() {
    let fx = spawn_fixture(Duration::ZERO).await;
    let report = crawl(&fx.base, base_opts()).await.unwrap();

    assert_eq!(
        fx.off_state.total(),
        0,
        "off-host must receive zero requests"
    );
    assert!(
        report.off_scope.iter().any(|u| u.starts_with(&fx.off_base)),
        "external link must be recorded off-scope: {:?}",
        report.off_scope
    );
}

/// CRAWL-04: max-pages stops the crawl cleanly.
#[tokio::test]
async fn max_pages_stops_the_crawl() {
    let fx = spawn_fixture(Duration::ZERO).await;
    let opts = CrawlOptions {
        max_pages: 2,
        concurrency: 1,
        ..base_opts()
    };
    let report = crawl(&fx.base, opts).await.unwrap();

    assert!(
        report.pages_fetched() <= 2,
        "fetched {} pages, expected <= 2",
        report.pages_fetched()
    );
    assert_eq!(report.stopped_reason, StopReason::MaxPages);
}

/// CRAWL-04: max-depth bounds discovery (a depth-2-only page is never fetched at max_depth=1).
#[tokio::test]
async fn max_depth_limits_discovery() {
    let fx = spawn_fixture(Duration::ZERO).await;
    let opts = CrawlOptions {
        max_depth: 1,
        ..base_opts()
    };
    let report = crawl(&fx.base, opts).await.unwrap();

    // /deep is only reachable from /a or /b (both depth 1) ⇒ depth 2 ⇒ excluded.
    assert_eq!(
        fx.state.count("/deep"),
        0,
        "/deep is depth 2, beyond max_depth=1"
    );
    assert_eq!(fx.state.count("/a"), 1);
    assert_eq!(fx.state.count("/b"), 1);
    assert_eq!(report.stopped_reason, StopReason::Completed);
}

/// CRAWL-04: a wall-clock deadline stops the crawl gracefully (returns a flushed report, no hang).
#[tokio::test]
async fn deadline_stops_gracefully() {
    let fx = spawn_fixture(Duration::from_millis(80)).await;
    let opts = CrawlOptions {
        crawl_timeout: Some(Duration::from_millis(120)),
        concurrency: 1,
        ..base_opts()
    };
    let report = crawl(&fx.base, opts).await.unwrap();

    assert_eq!(report.stopped_reason, StopReason::Deadline);
    assert!(
        report.pages_fetched() >= 1,
        "graceful stop must flush at least the seed"
    );
}

/// CRAWL-05: robots.txt Disallow is honored (path not fetched, recorded skipped).
#[tokio::test]
async fn robots_disallow_respected() {
    let fx = spawn_fixture(Duration::ZERO).await;
    let opts = CrawlOptions {
        respect_robots: true,
        ..base_opts()
    };
    let report = crawl(&fx.base, opts).await.unwrap();

    assert_eq!(
        fx.state.count("/private/secret"),
        0,
        "robots-disallowed path must not be fetched"
    );
    assert!(
        report
            .skipped_robots
            .iter()
            .any(|u| u.contains("/private/secret")),
        "disallowed path must be recorded: {:?}",
        report.skipped_robots
    );
}

/// CRAWL-05: robots is toggleable — disabled, the disallowed path IS fetched.
#[tokio::test]
async fn robots_toggle_off_fetches_disallowed() {
    let fx = spawn_fixture(Duration::ZERO).await;
    let opts = CrawlOptions {
        respect_robots: false,
        ..base_opts()
    };
    let report = crawl(&fx.base, opts).await.unwrap();

    assert_eq!(fx.state.count("/private/secret"), 1);
    assert!(report.skipped_robots.is_empty());
}

/// CRAWL-06: destructive links (logout / delete) are skipped by default and recorded.
#[tokio::test]
async fn destructive_links_skipped_by_default() {
    let fx = spawn_fixture(Duration::ZERO).await;
    let report = crawl(&fx.base, base_opts()).await.unwrap();

    assert_eq!(fx.state.count("/logout"), 0, "/logout must not be followed");
    assert_eq!(
        fx.state.count("/delete/item"),
        0,
        "/delete/item must not be followed"
    );
    assert!(
        report
            .skipped_destructive
            .iter()
            .any(|u| u.contains("/logout"))
    );
    assert!(
        report
            .skipped_destructive
            .iter()
            .any(|u| u.contains("/delete/item"))
    );
}

/// CRAWL-06: the destructive filter is toggleable — disabled, those links ARE followed.
#[tokio::test]
async fn destructive_filter_toggle_off_follows() {
    let fx = spawn_fixture(Duration::ZERO).await;
    let opts = CrawlOptions {
        destructive_filter: false,
        ..base_opts()
    };
    let _ = crawl(&fx.base, opts).await.unwrap();

    assert_eq!(fx.state.count("/logout"), 1);
    assert_eq!(fx.state.count("/delete/item"), 1);
}

/// SEC-01: an off-scope redirect is recorded but NOT followed; an in-scope redirect IS followed.
#[tokio::test]
async fn offscope_redirect_recorded_not_followed() {
    let fx = spawn_fixture(Duration::ZERO).await;
    let report = crawl(&fx.base, base_opts()).await.unwrap();

    // The 302 from /redir-off points off-scope → its target is never fetched.
    assert_eq!(
        fx.off_state.count("/evil"),
        0,
        "SEC-01: off-scope redirect target must not be fetched"
    );
    assert!(
        report
            .off_scope_redirects
            .iter()
            .any(|r| r.to.contains("/evil")),
        "off-scope redirect must be recorded: {:?}",
        report.off_scope_redirects
    );
    // The in-scope 302 /redir-in → /c IS followed (via the frontier), so /c is fetched.
    assert_eq!(fx.state.count("/c"), 1);
}

/// EXTRACT-01 + SC5: in-scope links are enqueued and crawled transitively.
#[tokio::test]
async fn transitive_in_scope_crawl() {
    let fx = spawn_fixture(Duration::ZERO).await;
    let report = crawl(&fx.base, base_opts()).await.unwrap();

    for p in ["/a", "/b", "/c", "/deep"] {
        assert_eq!(fx.state.count(p), 1, "{p} should be crawled exactly once");
    }
    assert_eq!(report.stopped_reason, StopReason::Completed);
}
