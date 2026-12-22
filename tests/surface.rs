//! Deterministic, network-free integration tests for the Phase-3 attack-surface extraction +
//! output (EXTRACT-02, EXTRACT-03, OUT-01, OUT-02).
//!
//! Stands up an in-process raw-tokio HTTP/1.1 fixture (same pattern as `tests/crawl.rs`) serving
//! a form page (with varied input types) and parameterized URLs (`/item/1`, `/item/2`, `/p?id=1`,
//! `/p?id=2`), crawls it, and asserts the surface is captured, dynamic duplicates collapse, and the
//! JSON/NDJSON report + human summary are correct. No external network is touched.

use std::sync::Arc;
use std::time::Duration;

use dashmap::DashMap;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use evocrawl::crawl::{CrawlOptions, crawl};
use evocrawl::destructive::default_blocklist;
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

async fn write_html(stream: &mut TcpStream, body: &str) {
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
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
    st.hit(&target); // record full target (incl. query) so we can see ?id=1 vs ?id=2

    match path.as_str() {
        "/" => {
            write_html(
                &mut stream,
                "<a href='/form'>form</a>\
                 <a href='/item/1'>i1</a><a href='/item/2'>i2</a>\
                 <a href='/p?id=1'>p1</a><a href='/p?id=2'>p2</a>",
            )
            .await
        }
        "/form" => {
            write_html(
                &mut stream,
                "<form method='POST' action='/submit'>\
                   <input type='text' name='user'>\
                   <input type='email' name='email'>\
                   <input type='password' name='pass'>\
                   <input type='hidden' name='csrf'>\
                   <input type='checkbox' name='agree'>\
                   <input name='plain'>\
                   <select name='country'><option>x</option></select>\
                   <textarea name='comment'></textarea>\
                 </form>",
            )
            .await
        }
        "/item/1" | "/item/2" => write_html(&mut stream, "item leaf").await,
        "/p" => write_html(&mut stream, "param leaf").await,
        _ => write_404(&mut stream).await,
    }
}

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

/// EXTRACT-02: every form is captured with method, action, and each input's name/type.
#[tokio::test]
async fn forms_captured_with_method_action_and_inputs() {
    let fx = spawn_fixture().await;
    let report = crawl(&fx.base, base_opts()).await.unwrap();

    let form = report
        .forms
        .iter()
        .find(|f| f.form.action.ends_with("/submit"))
        .expect("the /submit form must be captured");

    assert_eq!(form.form.method, "POST");
    assert_eq!(&*form.form.action, format!("{}/submit", fx.base));
    assert_eq!(&*form.url, format!("{}/form", fx.base));

    let got: Vec<(&str, &str)> = form
        .form
        .inputs
        .iter()
        .map(|i| (i.name.as_str(), i.kind.as_str()))
        .collect();
    assert_eq!(
        got,
        vec![
            ("user", "text"),
            ("email", "email"),
            ("pass", "password"),
            ("csrf", "hidden"),
            ("agree", "checkbox"),
            ("plain", "text"),
            ("country", "select"),
            ("comment", "textarea"),
        ]
    );
}

/// EXTRACT-03: the normalized inventory collapses dynamic-value duplicates.
#[tokio::test]
async fn inventory_collapses_dynamic_duplicates() {
    let fx = spawn_fixture().await;
    let report = crawl(&fx.base, base_opts()).await.unwrap();

    // Both parameterized variants were actually fetched (distinct URLs).
    assert_eq!(fx.state.count("/item/1"), 1);
    assert_eq!(fx.state.count("/item/2"), 1);
    assert_eq!(fx.state.count("/p?id=1"), 1);
    assert_eq!(fx.state.count("/p?id=2"), 1);

    let surface = AttackSurface::from_report(&report);

    // /item/1 and /item/2 collapse to exactly one templated endpoint.
    let item_eps: Vec<_> = surface
        .endpoints
        .iter()
        .filter(|e| e.template.ends_with("/item/{id}"))
        .collect();
    assert_eq!(
        item_eps.len(),
        1,
        "item ids must collapse: {:?}",
        surface.endpoints
    );
    assert!(item_eps[0].params.contains(&"item".to_string()));

    // /p?id=1 and /p?id=2 collapse to one endpoint whose params include `id`.
    let p_eps: Vec<_> = surface
        .endpoints
        .iter()
        .filter(|e| e.template.contains("/p?") && e.params.contains(&"id".to_string()))
        .collect();
    assert_eq!(
        p_eps.len(),
        1,
        "?id values must collapse: {:?}",
        surface.endpoints
    );

    // The full URL set (6 fetched) collapsed to 5 endpoints (+ /submit form action) — fewer than
    // the number of fetched pages, proving collapse happened.
    assert!(
        surface.endpoints.len() < surface.pages.len() + 1,
        "endpoints ({}) should be fewer than pages ({}) due to collapse",
        surface.endpoints.len(),
        surface.pages.len()
    );
}

/// OUT-01: the JSON report deserializes and contains the expected surface (+ NDJSON streams).
#[tokio::test]
async fn json_report_deserializes_with_expected_surface() {
    let fx = spawn_fixture().await;
    let report = crawl(&fx.base, base_opts()).await.unwrap();
    let surface = AttackSurface::from_report(&report);

    // Pretty JSON round-trips back to an identical structure.
    let json = surface.to_json_pretty().unwrap();
    let back: AttackSurface = serde_json::from_str(&json).unwrap();
    assert_eq!(surface, back);

    // Every page carries a status + auth_state field (OUT-01 per-URL fields).
    assert!(!back.pages.is_empty());
    assert!(back.pages.iter().all(|p| p.status == 200));
    assert!(back.pages.iter().all(|p| p.auth_state == "unauthenticated"));

    // The form + its 8 inputs survive serialization.
    let form = back
        .forms
        .iter()
        .find(|f| f.form.action.ends_with("/submit"))
        .unwrap();
    assert_eq!(form.form.inputs.len(), 8);

    // NDJSON: one parseable, tagged record per line; a page/form/endpoint of each kind exists.
    let mut buf = Vec::new();
    surface.write_ndjson(&mut buf).unwrap();
    let text = String::from_utf8(buf).unwrap();
    let kinds: Vec<String> = text
        .lines()
        .map(|l| {
            let v: serde_json::Value = serde_json::from_str(l).expect("each ndjson line parses");
            v.get("kind").unwrap().as_str().unwrap().to_string()
        })
        .collect();
    assert_eq!(kinds[0], "meta");
    assert!(kinds.iter().any(|k| k == "page"));
    assert!(kinds.iter().any(|k| k == "form"));
    assert!(kinds.iter().any(|k| k == "endpoint"));
    assert_eq!(
        kinds.len(),
        1 + back.pages.len() + back.forms.len() + back.endpoints.len()
    );
}

/// OUT-02: the human summary prints the correct counts.
#[tokio::test]
async fn summary_prints_correct_counts() {
    let fx = spawn_fixture().await;
    let report = crawl(&fx.base, base_opts()).await.unwrap();
    let surface = AttackSurface::from_report(&report);
    let out = surface.summary();

    assert!(
        out.contains(&format!("pages:      {}", surface.pages.len())),
        "summary: {out}"
    );
    assert!(
        out.contains(&format!(
            "forms:      {} ({} inputs)",
            surface.forms.len(),
            surface.input_count()
        )),
        "summary: {out}"
    );
    assert!(
        out.contains(&format!(
            "endpoints:  {} ({} params)",
            surface.endpoints.len(),
            surface.param_count()
        )),
        "summary: {out}"
    );
    // At least one notable form + endpoint line rendered.
    assert!(out.contains("notable forms:"));
    assert!(out.contains("POST"));
    assert!(out.contains("notable endpoints:"));
}

// ---------------------------------------------------------------------------
// robustness4-3: the memory of `canonical` does not grow with length times count
// ---------------------------------------------------------------------------

mod memory {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::cell::Cell;

    /// Counts the live bytes of blocks of 4 KiB or more allocated by the current thread, and their
    /// peak. Other threads (other tests) do not disturb it.
    pub struct Counting;

    thread_local! {
        static LIVE: Cell<usize> = const { Cell::new(0) };
        static PEAK: Cell<usize> = const { Cell::new(0) };
    }

    const BIG: usize = 4096;

    unsafe impl GlobalAlloc for Counting {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            if l.size() >= BIG {
                LIVE.with(|v| v.set(v.get() + l.size()));
                PEAK.with(|p| p.set(p.get().max(LIVE.with(Cell::get))));
            }
            unsafe { System.alloc(l) }
        }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            if l.size() >= BIG {
                LIVE.with(|v| v.set(v.get().saturating_sub(l.size())));
            }
            unsafe { System.dealloc(p, l) }
        }
        unsafe fn realloc(&self, p: *mut u8, l: Layout, new: usize) -> *mut u8 {
            let (old, big_new) = (l.size() >= BIG, new >= BIG);
            if old {
                LIVE.with(|v| v.set(v.get().saturating_sub(l.size())));
            }
            if big_new {
                LIVE.with(|v| v.set(v.get() + new));
                PEAK.with(|p| p.set(p.get().max(LIVE.with(Cell::get))));
            }
            unsafe { System.realloc(p, l, new) }
        }
    }

    /// Peak live big-block bytes of this thread while `f` runs.
    pub fn peak_during(f: impl FnOnce()) -> usize {
        let base = LIVE.with(Cell::get);
        PEAK.with(|p| p.set(base));
        f();
        PEAK.with(Cell::get) - base
    }
}

#[global_allocator]
static ALLOC: memory::Counting = memory::Counting;

#[test]
fn a_long_path_with_many_numeric_parts_does_not_copy_its_name_for_each() {
    use evocrawl::surface::SurfaceInventory;
    // One part of 20,000 bytes, then 20,000 numeric parts: the template and the parameter names
    // are about 100 KB in all, but a copy of the long part for each numeric one is 400 MB.
    let url = url::Url::parse(&format!(
        "http://ex.com/{}{}",
        "a".repeat(20_000),
        "/1".repeat(20_000)
    ))
    .unwrap();
    let mut inventory = SurfaceInventory::new();
    let peak = memory::peak_during(|| inventory.observe(&url));
    assert!(peak < 8 << 20, "peak {} MiB", peak >> 20);
    let endpoints = inventory.into_endpoints();
    assert_eq!(endpoints.len(), 1);
    // The long part is one parameter name, once, and the 19,999 later numeric parts add no more.
    assert_eq!(endpoints[0].params.len(), 1);
    assert_eq!(endpoints[0].params[0].len(), 20_000);
}
