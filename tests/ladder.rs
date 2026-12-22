//! Deterministic, network-free integration tests for the Phase-6 analysis ladder (RENDER-01/02/03).
//!
//! Stands up an in-process raw-tokio HTTP/1.1 fixture (same pattern as `tests/surface.rs`) serving a
//! JS-driven site whose endpoints appear ONLY inside inline JavaScript, a linked bundle, a JSON route
//! manifest, and a `data-endpoint` attribute — none reachable by Tier-1 HTML extraction. Asserts:
//!  - Tier 2 (static JS) discovers endpoints Tier-1 alone misses, and they reach the surface;
//!  - Tier 3 (deterministic handlers) synthesizes endpoints from a route manifest + data attribute;
//!  - escalation is justified-only (a pure-HTML page yields no ladder discoveries);
//!  - per-tier toggles disable a tier's discoveries.
//!
//! No external network is touched.

use std::sync::Arc;
use std::time::Duration;

use dashmap::DashMap;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use evocrawl::crawl::{CrawlOptions, crawl};
use evocrawl::destructive::default_blocklist;
use evocrawl::ladder::LadderConfig;
use evocrawl::report::AttackSurface;

// ---------------------------------------------------------------------------
// Fixture HTTP server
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
        // JS-driven landing page: the only place /api/ping and the route table live is inside JS,
        // plus a linked bundle. A pure HTML link points at /plain (a Tier-1-visible control page).
        "/" => {
            write_body(
                &mut stream,
                "text/html; charset=utf-8",
                r#"<html><body>
                     <a href="/plain">plain</a>
                     <script src="/bundle.js"></script>
                     <script>
                       fetch('/api/ping');
                       const routes = [{ path: '/dashboard' }, { path: '/reports' }];
                     </script>
                   </body></html>"#,
            )
            .await
        }
        // Bundled JS with axios + fetch calls — endpoints invisible to HTML extraction.
        "/bundle.js" => {
            write_body(
                &mut stream,
                "application/javascript",
                "axios.get('/api/widgets'); fetch('/api/orders');",
            )
            .await
        }
        // Tier-3 page: a JSON route manifest + a data-endpoint attribute.
        "/spa" => {
            write_body(
                &mut stream,
                "text/html; charset=utf-8",
                r#"<html><body>
                     <div id="root"></div>
                     <div data-endpoint="/api/status"></div>
                     <script type="application/json" id="__ROUTES__">
                       {"routes":[{"path":"/admin"},{"path":"/api/list"}]}
                     </script>
                   </body></html>"#,
            )
            .await
        }
        // Pure-HTML control page — no scripts, no markers (must NOT trigger Tier 2/3).
        "/plain" => {
            write_body(
                &mut stream,
                "text/html; charset=utf-8",
                r#"<a href="/">home</a><p>plain content</p>"#,
            )
            .await
        }
        // Simple 200 leaves for every discoverable endpoint so they are fetchable.
        "/api/ping" | "/api/orders" | "/api/widgets" | "/api/status" | "/api/list"
        | "/dashboard" | "/reports" | "/admin" => write_body(&mut stream, "text/html", "ok").await,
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

/// Was any discovered endpoint recorded whose URL ends with `suffix`?
fn discovered(surface: &AttackSurface, suffix: &str) -> bool {
    surface
        .discovered_endpoints
        .iter()
        .any(|e| e.url.ends_with(suffix))
}

/// Does the normalized endpoint inventory contain a template ending with `suffix`?
fn in_inventory(surface: &AttackSurface, suffix: &str) -> bool {
    surface
        .endpoints
        .iter()
        .any(|e| e.template.ends_with(suffix))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// RENDER-02 + SC4: Tier-2 static-JS analysis discovers endpoints that live only inside inline JS
/// and a linked bundle — and they reach the frontier (fetched) + attack surface.
#[tokio::test]
async fn tier2_discovers_js_only_endpoints_reaching_surface() {
    let fx = spawn_fixture().await;
    let seed = format!("{}/", fx.base);
    let report = crawl(&seed, base_opts(LadderConfig::default()))
        .await
        .unwrap();
    let surface = AttackSurface::from_report(&report);

    // Inline fetch, bundled fetch, and bundled axios.get — none are <a href> links.
    assert!(
        discovered(&surface, "/api/ping"),
        "inline fetch endpoint discovered"
    );
    assert!(
        discovered(&surface, "/api/orders"),
        "bundle fetch endpoint discovered"
    );
    assert!(
        discovered(&surface, "/api/widgets"),
        "bundle axios endpoint discovered"
    );
    // Route-table paths from the inline JS.
    assert!(
        discovered(&surface, "/dashboard"),
        "route-table path discovered"
    );

    // They reach the normalized inventory (attack surface).
    assert!(in_inventory(&surface, "/api/ping"));
    assert!(in_inventory(&surface, "/api/widgets"));

    // And they reach the frontier: concrete GET endpoints were actually fetched.
    assert!(
        fx.state.count("/api/ping") >= 1,
        "inline fetch endpoint was crawled"
    );
    assert!(
        fx.state.count("/api/orders") >= 1,
        "bundle endpoint was crawled"
    );
    assert!(
        fx.state.count("/bundle.js") >= 1,
        "linked bundle was fetched"
    );

    // The axios method is recorded with provenance.
    let widgets = surface
        .discovered_endpoints
        .iter()
        .find(|e| e.url.ends_with("/api/widgets"))
        .unwrap();
    assert_eq!(widgets.method, "GET");
    assert!(
        widgets.source.starts_with("jstier2:"),
        "provenance: {}",
        widgets.source
    );
}

/// RENDER-02 + SC4: with Tier 2 disabled, the JS-only endpoints are NOT found — proving Tier 2 is
/// what discovers surface that Tier-1 HTML extraction alone misses.
#[tokio::test]
async fn tier1_only_misses_js_endpoints() {
    let fx = spawn_fixture().await;
    let seed = format!("{}/", fx.base);
    let ladder = LadderConfig {
        tier2: false,
        tier3: false,
        tier4: false,
        ..LadderConfig::default()
    };
    let report = crawl(&seed, base_opts(ladder)).await.unwrap();
    let surface = AttackSurface::from_report(&report);

    assert!(
        !discovered(&surface, "/api/ping"),
        "Tier-1 alone must not find inline fetch"
    );
    assert!(
        !discovered(&surface, "/api/orders"),
        "Tier-1 alone must not find bundle fetch"
    );
    assert!(
        !discovered(&surface, "/api/widgets"),
        "Tier-1 alone must not find bundle axios"
    );
    assert!(!in_inventory(&surface, "/api/ping"));
    assert_eq!(
        fx.state.count("/api/ping"),
        0,
        "JS-only endpoint never crawled without Tier 2"
    );

    // The Tier-1-visible link (/plain) and linked bundle are still found/fetched.
    assert!(fx.state.count("/plain") >= 1, "HTML link still crawled");
    assert!(
        fx.state.count("/bundle.js") >= 1,
        "script src still enqueued by Tier 1"
    );
}

/// RENDER-03: Tier-3 deterministic handlers synthesize endpoints from a JSON route manifest and a
/// `data-endpoint` attribute — without executing JavaScript.
#[tokio::test]
async fn tier3_synthesizes_from_manifest_and_data_attr() {
    let fx = spawn_fixture().await;
    let seed = format!("{}/spa", fx.base);
    let report = crawl(&seed, base_opts(LadderConfig::default()))
        .await
        .unwrap();
    let surface = AttackSurface::from_report(&report);

    assert!(discovered(&surface, "/admin"), "manifest route synthesized");
    assert!(
        discovered(&surface, "/api/list"),
        "manifest route synthesized"
    );
    assert!(
        discovered(&surface, "/api/status"),
        "data-endpoint synthesized"
    );

    let manifest_ep = surface
        .discovered_endpoints
        .iter()
        .find(|e| e.url.ends_with("/admin"))
        .unwrap();
    assert_eq!(manifest_ep.source, "jstier3:route-manifest");
    let data_ep = surface
        .discovered_endpoints
        .iter()
        .find(|e| e.url.ends_with("/api/status"))
        .unwrap();
    assert_eq!(data_ep.source, "jstier3:data-attr");

    // Synthesized concrete GET endpoints reach the frontier.
    assert!(fx.state.count("/admin") >= 1);
    assert!(fx.state.count("/api/status") >= 1);
}

/// RENDER-03 toggle: with Tier 3 disabled, the manifest/data-attr endpoints are not synthesized.
#[tokio::test]
async fn tier3_toggle_disables_synthesis() {
    let fx = spawn_fixture().await;
    let seed = format!("{}/spa", fx.base);
    let ladder = LadderConfig {
        tier3: false,
        ..LadderConfig::default()
    };
    let report = crawl(&seed, base_opts(ladder)).await.unwrap();
    let surface = AttackSurface::from_report(&report);

    assert!(
        !discovered(&surface, "/admin"),
        "manifest route must not be synthesized"
    );
    assert!(
        !discovered(&surface, "/api/status"),
        "data-endpoint must not be synthesized"
    );
    assert_eq!(fx.state.count("/admin"), 0);
}

/// RENDER-01 (escalate-only-when-justified): a pure-HTML page yields NO ladder discoveries — the
/// higher tiers are never invoked because no justification rule fires.
#[tokio::test]
async fn pure_html_page_yields_no_ladder_discoveries() {
    let fx = spawn_fixture().await;
    let seed = format!("{}/plain", fx.base);
    // Depth 0: fetch only the seed so the (script-heavy) `/` it links to is never crawled.
    let opts = CrawlOptions {
        max_depth: 0,
        ..base_opts(LadderConfig::default())
    };
    let report = crawl(&seed, opts).await.unwrap();
    let surface = AttackSurface::from_report(&report);

    assert!(
        surface.discovered_endpoints.is_empty(),
        "pure-HTML page must not produce Tier-2/3 discoveries: {:?}",
        surface.discovered_endpoints
    );
    // The page itself + its single HTML link are still crawled (Tier 1 works normally).
    assert!(fx.state.count("/plain") >= 1);
}

// ---------------------------------------------------------------------------
// The lists of found addresses stay linear in their size (robustness3-2)
// ---------------------------------------------------------------------------

mod discovered_lists {
    use std::time::{Duration, Instant};

    use evocrawl::ladder::Discovered;
    use evocrawl::normalize::normalize;
    use evocrawl::surface::DiscoveredEndpoint;
    use url::Url;

    const N: usize = 150_000;

    fn base() -> Url {
        Url::parse("http://ex.com/").unwrap()
    }

    /// Fails as soon as `what` has used more than 20 s (the quadratic version needs minutes at
    /// this size, the linear one well under a second).
    fn within_limit(t: Instant, what: &str, i: usize) {
        assert!(
            t.elapsed() < Duration::from_secs(20),
            "{what}: {i} of {N} distinct entries took {:?}",
            t.elapsed()
        );
    }

    #[test]
    fn many_distinct_links_are_added_in_linear_time() {
        let mut acc = Discovered::default();
        let t = Instant::now();
        for i in 0..N {
            acc.push_link(normalize(&base(), &format!("/s0x{i}")).unwrap());
            if i % 1000 == 0 {
                within_limit(t, "links", i);
            }
        }
        assert_eq!(acc.links.len(), N);
    }

    #[test]
    fn many_distinct_endpoints_are_added_in_linear_time() {
        let mut acc = Discovered::default();
        let t = Instant::now();
        for i in 0..N {
            acc.push_endpoint(DiscoveredEndpoint {
                url: format!("http://ex.com/s0x{i}"),
                method: "GET".into(),
                source: "t".into(),
            });
            if i % 1000 == 0 {
                within_limit(t, "endpoints", i);
            }
        }
        assert_eq!(acc.endpoints.len(), N);
    }

    /// The order of the results is the order of first sight, a repeat changes nothing, and an
    /// endpoint is distinct by method AND url.
    #[test]
    fn duplicates_are_dropped_and_first_seen_order_is_kept() {
        let mut acc = Discovered::default();
        for p in ["/b", "/a", "/b", "/c", "/a?x=1&utm_source=t", "/a?x=1"] {
            acc.push_link(normalize(&base(), p).unwrap());
        }
        let keys: Vec<&str> = acc.links.iter().map(|l| l.key.as_str()).collect();
        assert_eq!(
            keys,
            [
                "http://ex.com/b",
                "http://ex.com/a",
                "http://ex.com/c",
                "http://ex.com/a?x=1"
            ]
        );
        let ep = |m: &str, u: &str, s: &str| DiscoveredEndpoint {
            url: u.into(),
            method: m.into(),
            source: s.into(),
        };
        for e in [
            ep("GET", "http://ex.com/x", "first"),
            ep("POST", "http://ex.com/x", "post"),
            ep("GET", "http://ex.com/x", "second"),
            ep("GET", "http://ex.com/y", "y"),
        ] {
            acc.push_endpoint(e);
        }
        let got: Vec<(&str, &str, &str)> = acc
            .endpoints
            .iter()
            .map(|e| (e.method.as_str(), e.url.as_str(), e.source.as_str()))
            .collect();
        assert_eq!(
            got,
            [
                ("GET", "http://ex.com/x", "first"),
                ("POST", "http://ex.com/x", "post"),
                ("GET", "http://ex.com/y", "y"),
            ]
        );
    }
}
