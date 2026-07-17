//! Phase-7 (RENDER-04/05): deterministic, network-free tests for Tier-4 bounded QuickJS.
//!
//! Only compiled with `--features jstier4_qjs`. Three concerns, per the Phase-7 success criteria:
//!  - (a) a page whose endpoint is built ONLY by client-side request-construction JS → Tier 4
//!    discovers a request Tiers 1-3 miss, and it reaches the surface + frontier (SC3);
//!  - (b) hostile scripts (infinite loop / deep recursion / allocation bomb) are bounded and killed,
//!    not the crawler, and a hostile page does not hang the crawl (SC2);
//!  - (c) Tier 4 runs only when the ladder escalates to it (executable JS present), never on a
//!    pure-HTML page (SC4).
//!
//! Bound tests run on a watchdog thread (Phase-1 idiom) so a regression surfaces as a *timeout
//! failure*, never a hang.

#![cfg(feature = "jstier4_qjs")]

use std::sync::Arc;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use dashmap::DashMap;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use url::Url;

use evocrawl::crawl::{CrawlOptions, crawl};
use evocrawl::destructive::default_blocklist;
use evocrawl::ladder::{Ladder, LadderConfig, ResponseCtx, TierId};
use evocrawl::qjs::{BoundedOutcome, QjsBounds, run_page_logic};
use evocrawl::report::AttackSurface;

// ---------------------------------------------------------------------------
// (b) Hostile-input bound tests — direct on the engine, watchdog-guarded.
// ---------------------------------------------------------------------------

/// Run `f` on a separate thread; fail the test if it does not finish within `watchdog`.
fn with_watchdog<T, F>(watchdog: Duration, f: F) -> T
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(watchdog)
        .expect("bounded QuickJS page logic did not terminate within the watchdog — it HUNG")
}

fn assert_bounded(outcome: BoundedOutcome, what: &str) {
    match outcome {
        BoundedOutcome::Bounded(msg) => assert!(!msg.is_empty(), "expected engine error text"),
        BoundedOutcome::Completed => panic!("{what} 'completed' — its bound did not fire"),
    }
}

#[test]
fn interrupt_bounds_infinite_loop() {
    let out = with_watchdog(Duration::from_secs(5), || {
        let bounds = QjsBounds {
            time: Duration::from_millis(100),
            ..QjsBounds::default()
        };
        run_page_logic(&["while (true) {}".to_string()], "http://x/", &bounds)
    });
    assert_bounded(out.outcome, "infinite loop");
}

#[test]
fn stack_limit_bounds_deep_recursion() {
    let out = with_watchdog(Duration::from_secs(10), || {
        let bounds = QjsBounds {
            stack_bytes: 256 * 1024,
            time: Duration::from_secs(5),
            ..QjsBounds::default()
        };
        run_page_logic(
            &["function r(){ return 1 + r(); } r();".to_string()],
            "http://x/",
            &bounds,
        )
    });
    assert_bounded(out.outcome, "deep recursion");
}

#[test]
fn memory_limit_bounds_allocation_bomb() {
    let out = with_watchdog(Duration::from_secs(15), || {
        // Small memory ceiling, generous time budget → the MEMORY limit is what fires.
        let bounds = QjsBounds {
            memory_bytes: 8 * 1024 * 1024,
            stack_bytes: 512 * 1024,
            time: Duration::from_secs(10),
        };
        run_page_logic(
            &["var a = []; while (true) { a.push(new Array(100000).fill(7)); }".to_string()],
            "http://x/",
            &bounds,
        )
    });
    assert_bounded(out.outcome, "allocation bomb");
}

#[test]
fn benign_request_construction_is_captured() {
    let out = with_watchdog(Duration::from_secs(5), || {
        run_page_logic(
            &[concat!(
                "var b = '/api'; var id = 6 * 7; fetch(b + '/item/' + id);\n",
                "var xhr = new XMLHttpRequest(); xhr.open('POST', '/api/save/' + id); xhr.send('payload');\n",
                "history.pushState({}, '', '/route/' + id);"
            )
            .to_string()],
            "http://x/",
            &QjsBounds::default(),
        )
    });
    assert!(
        matches!(out.outcome, BoundedOutcome::Completed),
        "benign script should complete"
    );
    // Runtime-concatenated fetch URL — invisible to static analysis.
    assert!(
        out.requests
            .iter()
            .any(|r| r.url == "/api/item/42" && r.method == "GET" && r.kind == "fetch"),
        "runtime-constructed fetch URL captured: {:?}",
        out.requests
    );
    // XHR with a runtime URL + method + body.
    assert!(
        out.requests.iter().any(|r| r.url == "/api/save/42"
            && r.method == "POST"
            && r.kind == "xhr"
            && r.body.as_deref() == Some("payload")),
        "runtime-constructed XHR captured with method + body: {:?}",
        out.requests
    );
    // Route registered with a runtime-concatenated path.
    assert!(
        out.routes
            .iter()
            .any(|r| r.path == "/route/42" && r.kind == "history"),
        "runtime-constructed pushState route captured: {:?}",
        out.routes
    );
}

// ---------------------------------------------------------------------------
// (c) Escalation: Tier 4 runs only when executable JS is present.
// ---------------------------------------------------------------------------

fn rctx(body: &str) -> ResponseCtx {
    ResponseCtx {
        url: Url::parse("http://example.test/").unwrap(),
        status: 200,
        content_type: "text/html".to_string(),
        body: body.to_string(),
    }
}

#[test]
fn tier4_skipped_on_pure_html_page() {
    let ladder = Ladder::new(LadderConfig::default());
    let out = ladder.run(&rctx(
        "<html><body><p>static content</p><a href=\"/x\">x</a></body></html>",
    ));
    assert!(
        !out.tiers_run.contains(&TierId::Qjs),
        "Tier 4 must not run on a script-free page: {:?}",
        out.tiers_run
    );
}

#[test]
fn tier4_runs_on_scripted_page() {
    let ladder = Ladder::new(LadderConfig::default());
    let out = ladder.run(&rctx(
        "<html><body><script>fetch('/api/ping');</script></body></html>",
    ));
    assert!(
        out.tiers_run.contains(&TierId::Qjs),
        "Tier 4 must run when executable JS is present: {:?}",
        out.tiers_run
    );
}

#[test]
fn tier4_toggle_disables_it_on_scripted_page() {
    let cfg = LadderConfig {
        tier4: false,
        ..LadderConfig::default()
    };
    let ladder = Ladder::new(cfg);
    let out = ladder.run(&rctx(
        "<html><body><script>fetch('/api/ping');</script></body></html>",
    ));
    assert!(
        !out.tiers_run.contains(&TierId::Qjs),
        "disabled Tier 4 must not run: {:?}",
        out.tiers_run
    );
}

// ---------------------------------------------------------------------------
// (a) Integration: JS-constructed endpoints reach the surface + frontier; a hostile
//     page does not hang the crawl.
// ---------------------------------------------------------------------------

struct ServerState {
    counts: DashMap<String, usize>,
}

impl ServerState {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            counts: DashMap::new(),
        })
    }
    fn hit(&self, path: &str) {
        *self.counts.entry(path.to_string()).or_insert(0) += 1;
    }
    fn count(&self, path: &str) -> usize {
        self.counts.get(path).map(|v| *v).unwrap_or(0)
    }
}

struct Fixture {
    base: String,
    state: Arc<ServerState>,
}

async fn spawn_fixture() -> Fixture {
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
                tokio::spawn(async move { serve(stream, st).await });
            }
        });
    }
    Fixture {
        base: format!("http://127.0.0.1:{port}"),
        state,
    }
}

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

async fn write_body(stream: &mut TcpStream, content_type: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.flush().await;
}

async fn write_404(stream: &mut TcpStream) {
    let resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.flush().await;
}

async fn serve(mut stream: TcpStream, st: Arc<ServerState>) {
    let Some(target) = read_target(&mut stream).await else {
        return;
    };
    let path = target.split('?').next().unwrap_or("/").to_string();
    st.hit(&path);

    match path.as_str() {
        // Landing page. The endpoint `/api/item/42` is NEVER present as a literal — it is built at
        // runtime by concatenation (`b + '/item/' + id`), so only executing the JS (Tier 4) yields
        // it. `history.pushState` registers a route also invisible to static analysis. A link to
        // `/hostile` (whose inline JS is an infinite loop) proves a hostile page cannot hang the crawl.
        "/" => {
            write_body(
                &mut stream,
                "text/html; charset=utf-8",
                r#"<html><body>
                     <a href="/hostile">hostile</a>
                     <script>
                       var b = '/api';
                       var id = 6 * 7;
                       fetch(b + '/item/' + id);
                       history.pushState({}, '', '/spa/profile');
                     </script>
                   </body></html>"#,
            )
            .await
        }
        // Hostile page: an infinite loop inline. Tier 4 must bound it (≤ time budget) and the crawl
        // must move on.
        "/hostile" => {
            write_body(
                &mut stream,
                "text/html; charset=utf-8",
                r#"<html><body><script>while (true) { var x = 1; }</script></body></html>"#,
            )
            .await
        }
        // 200 leaves for the runtime-constructed endpoint + registered route so they are fetchable.
        "/api/item/42" | "/spa/profile" => write_body(&mut stream, "text/html", "ok").await,
        _ => write_404(&mut stream).await,
    }
}

fn base_opts(ladder: LadderConfig) -> CrawlOptions {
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
        ladder,
        evo: None,
        deployment_id: None,
    }
}

fn discovered(surface: &AttackSurface, suffix: &str) -> bool {
    surface
        .discovered_endpoints
        .iter()
        .any(|e| e.url.ends_with(suffix))
}

/// SC3: Tier 4 discovers a request built only by runtime JS concatenation, and it reaches the
/// surface + frontier. SC2: the hostile `/hostile` page is bounded and the crawl completes.
#[tokio::test]
async fn tier4_discovers_runtime_constructed_endpoint_and_survives_hostile() {
    let fx = spawn_fixture().await;
    let seed = format!("{}/", fx.base);
    // A generous outer timeout: if the hostile page ever hangs the crawl, this fails loudly instead
    // of hanging the whole suite.
    let report = tokio::time::timeout(
        Duration::from_secs(60),
        crawl(&seed, base_opts(LadderConfig::default())),
    )
    .await
    .expect("crawl hung — a hostile Tier-4 page was not bounded")
    .unwrap();
    let surface = AttackSurface::from_report(&report);

    // The runtime-constructed request reached the surface…
    assert!(
        discovered(&surface, "/api/item/42"),
        "Tier 4 must discover the runtime-constructed fetch URL: {:?}",
        surface.discovered_endpoints
    );
    // …with jstier4 provenance…
    let ep = surface
        .discovered_endpoints
        .iter()
        .find(|e| e.url.ends_with("/api/item/42"))
        .unwrap();
    assert_eq!(ep.method, "GET");
    assert!(
        ep.source.starts_with("jstier4:"),
        "provenance: {}",
        ep.source
    );
    // …and reached the frontier (it was actually fetched).
    assert!(
        fx.state.count("/api/item/42") >= 1,
        "runtime endpoint was crawled"
    );

    // The history.pushState route is discovered too.
    assert!(
        discovered(&surface, "/spa/profile"),
        "pushState route discovered"
    );
    assert!(
        fx.state.count("/spa/profile") >= 1,
        "registered route was crawled"
    );

    // The hostile page was still fetched (crawl continued past it).
    assert!(
        fx.state.count("/hostile") >= 1,
        "hostile page fetched; crawl continued"
    );
}

/// SC3 (negative): with Tier 4 disabled, the runtime-constructed endpoint is NOT discovered —
/// proving Tiers 1-3 (HTML + static JS + handlers) genuinely miss it.
#[tokio::test]
async fn tiers_1_3_miss_the_runtime_constructed_endpoint() {
    let fx = spawn_fixture().await;
    let seed = format!("{}/", fx.base);
    let ladder = LadderConfig {
        tier4: false,
        ..LadderConfig::default()
    };
    let report = crawl(&seed, base_opts(ladder)).await.unwrap();
    let surface = AttackSurface::from_report(&report);

    assert!(
        !discovered(&surface, "/api/item/42"),
        "without Tier 4, the runtime-constructed URL must NOT be found: {:?}",
        surface.discovered_endpoints
    );
    assert_eq!(
        fx.state.count("/api/item/42"),
        0,
        "runtime endpoint never crawled without Tier 4"
    );
}
