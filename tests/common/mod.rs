//! In-process HTTP/1.1 fixture server for integration tests (MAJOR-5).
//!
//! Pattern follows `tests/sec_regression.rs`: raw `tokio::net::TcpListener`, no external deps.
//! The server dispatches requests to registered route handlers via a shared `parking_lot::Mutex`
//! map so tests can add routes after construction.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

// ── Public types ──────────────────────────────────────────────────────────────

/// Parsed HTTP/1.1 request (minimal — enough for injection tests).
#[allow(dead_code)] // some fields are public API for custom handlers registered per test
pub struct FixtureRequest {
    pub method: String,
    pub path: String,
    pub query: String,
    /// Raw request headers (name, value) in arrival order.
    pub headers: Vec<(String, String)>,
    /// Raw request body (everything after the blank line); empty for bodyless requests.
    pub body: String,
}

/// Handler: `(request) → (status_code, content_type, body)`.
pub type Handler = Arc<dyn Fn(&FixtureRequest) -> (u16, String, String) + Send + Sync>;

/// Raw handler: `(request) → (status_code, headers, body)` — full control over response headers so a
/// test can emit a real `Location:` on a 3xx (open-redirect) or arbitrary headers. Additive; the
/// plain [`Handler`] path is unchanged.
pub type RawHandler = Arc<dyn Fn(&FixtureRequest) -> (u16, Vec<(String, String)>, String) + Send + Sync>;

/// An in-process HTTP/1.1 server with a routing table that can be extended after construction.
pub struct FixtureServer {
    pub port: u16,
    _handle: tokio::task::JoinHandle<()>,
    routes: Arc<Mutex<HashMap<String, Handler>>>,
    raw_routes: Arc<Mutex<HashMap<String, RawHandler>>>,
    /// Catch-all handler used when no exact route matches — lets a test serve a TRUE soft-404-
    /// everything / blanket-echo-everything (v19.0 P108 oracle firing controls). `None` ⇒ the
    /// default 404 (existing behavior preserved for every test that does not register one).
    fallback: Arc<Mutex<Option<Handler>>>,
}

impl FixtureServer {
    /// Spawn a fixture server on a random port with the built-in routes pre-registered.
    ///
    /// Pre-registered routes:
    /// - `/echo?q=VALUE` — reflects `q` and echoes received headers in the response body
    /// - `/safe` — static page with no reflection
    pub async fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let routes: Arc<Mutex<HashMap<String, Handler>>> = Arc::new(Mutex::new(HashMap::new()));
        let raw_routes: Arc<Mutex<HashMap<String, RawHandler>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let fallback: Arc<Mutex<Option<Handler>>> = Arc::new(Mutex::new(None));

        // Pre-register /echo — reflects q param + all received headers.
        {
            let mut r = routes.lock();
            r.insert(
                "/echo".to_string(),
                Arc::new(|req: &FixtureRequest| {
                    let q = query_param(&req.query, "q").unwrap_or_default();
                    // Embed received headers so tests can assert on Cookie / Authorization presence.
                    let hdrs = req
                        .headers
                        .iter()
                        .map(|(k, v)| format!("{k}: {v}"))
                        .collect::<Vec<_>>()
                        .join("\n");
                    let body = format!(
                        "<html><body>\
                         <p class=\"reflected\">{q}</p>\
                         <pre id=\"recv-headers\">{hdrs}</pre>\
                         </body></html>"
                    );
                    (200, "text/html".to_string(), body)
                }),
            );

            // Pre-register /safe — static, no reflection.
            r.insert(
                "/safe".to_string(),
                Arc::new(|_req: &FixtureRequest| {
                    (
                        200,
                        "text/html".to_string(),
                        "<html><body><p>safe page</p></body></html>".to_string(),
                    )
                }),
            );
        }

        let routes_task = routes.clone();
        let raw_routes_task = raw_routes.clone();
        let fallback_task = fallback.clone();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let routes = routes_task.clone();
                let raw_routes = raw_routes_task.clone();
                let fallback = fallback_task.clone();
                tokio::spawn(async move {
                    // Read request (one read; fixtures send small requests).
                    let mut buf = vec![0u8; 16384];
                    let n = match tokio::time::timeout(
                        Duration::from_millis(500),
                        stream.read(&mut buf),
                    )
                    .await
                    {
                        Ok(Ok(n)) => n,
                        _ => return,
                    };

                    let raw = String::from_utf8_lossy(&buf[..n]);
                    let req = parse_http_request(&raw);

                    // Raw handlers (full header control) take precedence, then plain handlers.
                    let (status, headers, body) = {
                        let raw_r = raw_routes.lock();
                        if let Some(handler) = raw_r.get(&req.path) {
                            handler(&req)
                        } else {
                            drop(raw_r);
                            let r = routes.lock();
                            if let Some(handler) = r.get(&req.path) {
                                let (status, content_type, body) = handler(&req);
                                (status, vec![("Content-Type".to_string(), content_type)], body)
                            } else {
                                let fb = fallback.lock();
                                if let Some(handler) = fb.as_ref() {
                                    let (status, content_type, body) = handler(&req);
                                    (
                                        status,
                                        vec![("Content-Type".to_string(), content_type)],
                                        body,
                                    )
                                } else {
                                    (
                                        404,
                                        vec![("Content-Type".to_string(), "text/plain".to_string())],
                                        "Not Found".to_string(),
                                    )
                                }
                            }
                        }
                    };

                    let mut header_block = String::new();
                    for (k, v) in &headers {
                        header_block.push_str(&format!("{k}: {v}\r\n"));
                    }
                    let response = format!(
                        "HTTP/1.1 {status} OK\r\n\
                         {header_block}\
                         Content-Length: {len}\r\n\
                         Connection: close\r\n\
                         \r\n\
                         {body}",
                        len = body.len()
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        Self {
            port,
            _handle: handle,
            routes,
            raw_routes,
            fallback,
        }
    }

    #[allow(dead_code)] // used only by test crates that need the raw port
    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    /// Register (or replace) a handler for the given exact path.
    pub fn register(&self, path: &str, handler: Handler) {
        self.routes.lock().insert(path.to_string(), handler);
    }

    /// Register (or replace) a RAW handler (full response-header control) for the given exact path.
    /// Raw handlers take precedence over plain [`Handler`]s on the same path.
    #[allow(dead_code)] // used only by test crates that need custom response headers (open-redirect)
    pub fn register_raw(&self, path: &str, handler: RawHandler) {
        self.raw_routes.lock().insert(path.to_string(), handler);
    }

    /// Register (or replace) the CATCH-ALL fallback handler used when no exact route matches — a
    /// TRUE soft-404-everything / blanket-echo-everything for the P108 oracle firing controls.
    #[allow(dead_code)] // used only by the v19 undoc-oracle test crate
    pub fn register_fallback(&self, handler: Handler) {
        *self.fallback.lock() = Some(handler);
    }
}

// ── Request parsing ───────────────────────────────────────────────────────────

/// Parse a minimal HTTP/1.1 request from raw bytes.
fn parse_http_request(raw: &str) -> FixtureRequest {
    let mut lines = raw.lines();

    // Request line: `METHOD /path?query HTTP/1.1`
    let request_line = lines.next().unwrap_or("");
    let mut rl_parts = request_line.splitn(3, ' ');
    let method = rl_parts.next().unwrap_or("GET").to_string();
    let full_path = rl_parts.next().unwrap_or("/").to_string();

    let (path, query) = match full_path.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (full_path, String::new()),
    };

    // Headers until blank line
    let mut headers: Vec<(String, String)> = Vec::new();
    for line in &mut lines {
        if line.is_empty() || line == "\r" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }

    // Body: everything after the header/body separator (small fixture requests only).
    let body = raw
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();

    FixtureRequest {
        method,
        path,
        query,
        headers,
        body,
    }
}

/// Extract a named query parameter from a query string.
pub fn query_param(query: &str, name: &str) -> Option<String> {
    for pair in query.split('&') {
        match pair.split_once('=') {
            Some((k, v)) if k == name => return Some(v.to_string()),
            _ => {}
        }
    }
    None
}
