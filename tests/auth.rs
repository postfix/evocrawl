//! Deterministic, network-free integration tests for Phase-4 stateless auth + SEC-02.
//!
//! An in-process raw-tokio HTTP/1.1 fixture stands up a main site on an ephemeral `127.0.0.1` port
//! plus a **cross-origin sink** on a second port. Protected endpoints return `401` without valid
//! credentials and `200` with them; every listener records the `Authorization` + `Cookie` header it
//! received per path, so the SEC-02 test can prove the sink saw no credential material. HTTP Digest
//! is verified server-side by recomputing the RFC2617 response with MD5 — the crawl only passes the
//! Digest test if `diqwest` computed a correct challenge answer. No external network is touched.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use dashmap::DashMap;
use md5::{Digest, Md5};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use evocrawl::auth::Auth;
use evocrawl::crawl::{CrawlOptions, crawl};
use evocrawl::destructive::default_blocklist;
use evocrawl::login::FormLogin;
use evocrawl::oauth::{self, OAuth2Grant, OAuth2Settings};

// ---------------------------------------------------------------------------
// Credentials shared by fixture + tests
// ---------------------------------------------------------------------------

const USER: &str = "user";
const PASS: &str = "pass";
const REALM: &str = "evocrawl";
const NONCE: &str = "abc123nonce";
const BEARER: &str = "T0P-secret-token";
const API_KEY_HEADER: &str = "X-API-Key";
const API_KEY_VALUE: &str = "k-secret-value";
const SESSION_COOKIE: &str = "sid=SESSIONSECRET";

// ---------------------------------------------------------------------------
// Fixture HTTP server
// ---------------------------------------------------------------------------

#[derive(Default, Clone, Debug)]
struct ReqRecord {
    authorization: Option<String>,
    cookie: Option<String>,
}

/// Per-listener request log: count per path + the last `Authorization`/`Cookie` seen per path.
struct ServerState {
    counts: DashMap<String, usize>,
    records: DashMap<String, ReqRecord>,
}

impl ServerState {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            counts: DashMap::new(),
            records: DashMap::new(),
        })
    }
    fn record(&self, path: &str, headers: &HashMap<String, String>) {
        *self.counts.entry(path.to_string()).or_insert(0) += 1;
        self.records.insert(
            path.to_string(),
            ReqRecord {
                authorization: headers.get("authorization").cloned(),
                cookie: headers.get("cookie").cloned(),
            },
        );
    }
    fn count(&self, path: &str) -> usize {
        self.counts.get(path).map(|v| *v).unwrap_or(0)
    }
    fn total(&self) -> usize {
        self.counts.iter().map(|e| *e.value()).sum()
    }
    fn record_for(&self, path: &str) -> ReqRecord {
        self.records
            .get(path)
            .map(|r| r.clone())
            .unwrap_or_default()
    }
    /// True if ANY recorded request on this listener carried an Authorization or Cookie header.
    fn any_credentials(&self) -> bool {
        self.records
            .iter()
            .any(|e| e.value().authorization.is_some() || e.value().cookie.is_some())
    }
}

struct Fixture {
    base: String,
    sink_base: String,
    state: Arc<ServerState>,
    sink_state: Arc<ServerState>,
}

async fn spawn_fixture() -> Fixture {
    // Cross-origin sink listener (different port ⇒ off-origin).
    let sink_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sink_port = sink_listener.local_addr().unwrap().port();
    let sink_state = ServerState::new();
    {
        let st = sink_state.clone();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = sink_listener.accept().await else {
                    break;
                };
                let st = st.clone();
                tokio::spawn(async move { serve_sink(stream, st).await });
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
                tokio::spawn(async move { serve_main(stream, st, sink_port).await });
            }
        });
    }

    Fixture {
        base: format!("http://127.0.0.1:{port}"),
        sink_base: format!("http://127.0.0.1:{sink_port}"),
        state,
        sink_state,
    }
}

/// Read one HTTP request: method, target (path incl. query), lowercased headers, and the body
/// (read fully per `Content-Length` so POST form params are available to the fixture).
async fn read_request(
    stream: &mut TcpStream,
) -> Option<(String, String, HashMap<String, String>, String)> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 2048];
    // Phase 1: read through the end of the header block.
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 65536 {
            break buf.len();
        }
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            break buf
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .map(|p| p + 4)
                .unwrap_or(buf.len());
        }
        buf.extend_from_slice(&tmp[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..header_end.min(buf.len())]).to_string();
    let mut lines = head.lines();
    let first = lines.next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let mut headers = HashMap::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    // Phase 2: read the body per Content-Length.
    let content_length: usize = headers
        .get("content-length")
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(0);
    while buf.len() < header_end + content_length {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let body = String::from_utf8_lossy(&buf[header_end.min(buf.len())..]).to_string();
    Some((method, target, headers, body))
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

async fn write_401(stream: &mut TcpStream, challenge: Option<&str>) {
    let ch = challenge
        .map(|c| format!("WWW-Authenticate: {c}\r\n"))
        .unwrap_or_default();
    let resp = format!(
        "HTTP/1.1 401 Unauthorized\r\n{ch}Content-Type: text/html\r\nContent-Length: 12\r\nConnection: close\r\n\r\nunauthorized"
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

/// Write a 302 redirect with an optional `Set-Cookie` header.
async fn write_redirect_cookie(stream: &mut TcpStream, loc: &str, set_cookie: Option<&str>) {
    let sc = set_cookie
        .map(|c| format!("Set-Cookie: {c}\r\n"))
        .unwrap_or_default();
    let resp = format!(
        "HTTP/1.1 302 Found\r\nLocation: {loc}\r\n{sc}Content-Length: 0\r\nConnection: close\r\n\r\n"
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.flush().await;
}

/// Parse an `application/x-www-form-urlencoded` body into a map (test helper).
fn parse_urlencoded(body: &str) -> HashMap<String, String> {
    url::form_urlencoded::parse(body.as_bytes())
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

/// Parse RFC2617 Digest `Authorization` params (`k=v`, values optionally quoted).
fn parse_digest_params(authz: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let rest = authz.trim().strip_prefix("Digest ").unwrap_or("");
    for part in rest.split(',') {
        if let Some((k, v)) = part.split_once('=') {
            let v = v.trim().trim_matches('"');
            map.insert(k.trim().to_ascii_lowercase(), v.to_string());
        }
    }
    map
}

fn md5_hex(s: &str) -> String {
    let mut h = Md5::new();
    h.update(s.as_bytes());
    hex::encode(h.finalize())
}

/// Verify a Digest `Authorization` header against the fixed credentials + nonce (server side).
fn verify_digest(authz: &str, method: &str) -> bool {
    let p = parse_digest_params(authz);
    let (Some(user), Some(realm), Some(nonce), Some(uri), Some(response)) = (
        p.get("username"),
        p.get("realm"),
        p.get("nonce"),
        p.get("uri"),
        p.get("response"),
    ) else {
        return false;
    };
    if user != USER || realm != REALM || nonce != NONCE {
        return false;
    }
    let ha1 = md5_hex(&format!("{USER}:{REALM}:{PASS}"));
    let ha2 = md5_hex(&format!("{method}:{uri}"));
    let expected = match (p.get("qop"), p.get("nc"), p.get("cnonce")) {
        (Some(qop), Some(nc), Some(cnonce)) => {
            md5_hex(&format!("{ha1}:{nonce}:{nc}:{cnonce}:{qop}:{ha2}"))
        }
        _ => md5_hex(&format!("{ha1}:{nonce}:{ha2}")),
    };
    expected.eq_ignore_ascii_case(response)
}

async fn serve_main(mut stream: TcpStream, st: Arc<ServerState>, sink_port: u16) {
    let Some((method, target, headers, _body)) = read_request(&mut stream).await else {
        return;
    };
    let path = target.split('?').next().unwrap_or("/").to_string();
    st.record(&path, &headers);
    let authz = headers.get("authorization").cloned().unwrap_or_default();
    let cookie = headers.get("cookie").cloned().unwrap_or_default();

    match path.as_str() {
        "/basic" => {
            let expected = format!("Basic {}", base64_std(&format!("{USER}:{PASS}")));
            if authz == expected {
                write_html(&mut stream, "basic ok").await;
            } else {
                write_401(&mut stream, Some("Basic realm=\"evocrawl\"")).await;
            }
        }
        "/digest" => {
            if !authz.is_empty() && verify_digest(&authz, &method) {
                write_html(&mut stream, "digest ok").await;
            } else {
                let ch = format!("Digest realm=\"{REALM}\", nonce=\"{NONCE}\", qop=\"auth\"");
                write_401(&mut stream, Some(&ch)).await;
            }
        }
        "/bearer" => {
            if authz == format!("Bearer {BEARER}") {
                write_html(&mut stream, "bearer ok").await;
            } else {
                write_401(&mut stream, None).await;
            }
        }
        "/apikey" => {
            if headers
                .get(&API_KEY_HEADER.to_ascii_lowercase())
                .map(String::as_str)
                == Some(API_KEY_VALUE)
            {
                write_html(&mut stream, "apikey ok").await;
            } else {
                write_401(&mut stream, None).await;
            }
        }
        "/session" => {
            if cookie.split(';').any(|c| c.trim() == SESSION_COOKIE) {
                write_html(&mut stream, "session ok").await;
            } else {
                write_401(&mut stream, None).await;
            }
        }
        // SEC-02 seed: links to an in-origin endpoint, a cross-origin sink link, and a
        // cross-origin redirect.
        "/" => {
            let body = format!(
                "<a href='/mine'>mine</a>\
                 <a href='http://127.0.0.1:{sink_port}/leak'>leak</a>\
                 <a href='/redir-off'>r</a>"
            );
            write_html(&mut stream, &body).await;
        }
        // In-origin endpoint — records the credentials it received (control: creds ARE sent here).
        "/mine" => write_html(&mut stream, "mine ok").await,
        "/redir-off" => {
            write_redirect(
                &mut stream,
                &format!("http://127.0.0.1:{sink_port}/redir-target"),
            )
            .await
        }
        _ => write_html(&mut stream, "ok").await,
    }
}

async fn serve_sink(mut stream: TcpStream, st: Arc<ServerState>) {
    let Some((_method, target, headers, _body)) = read_request(&mut stream).await else {
        return;
    };
    let path = target.split('?').next().unwrap_or("/").to_string();
    st.record(&path, &headers);
    write_html(&mut stream, "sink").await;
}

/// Minimal standard-base64 (no external dep) for the Basic-auth expected header.
fn base64_std(input: &str) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes = input.as_bytes();
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | (b[2] as u32);
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            T[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            T[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

// ---------------------------------------------------------------------------
// Options
// ---------------------------------------------------------------------------

fn base_opts() -> CrawlOptions {
    CrawlOptions {
        concurrency: 2,
        max_depth: 3,
        max_pages: 100,
        crawl_timeout: None,
        request_timeout: Duration::from_secs(5),
        max_redirects: 5,
        scope_hosts: Vec::new(),
        includes: Vec::new(),
        excludes: Vec::new(),
        rate_per_sec: 0,
        respect_robots: false,
        destructive_filter: true,
        destructive_blocklist: default_blocklist(),
        user_agent: "evocrawl-test/0.1".to_string(),
        auth: Auth::None,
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

/// Write `content` to a unique temp file and return its path.
fn temp_file(name: &str, content: &str) -> std::path::PathBuf {
    let mut p = std::env::temp_dir();
    let uniq = format!(
        "evocrawl-{}-{}-{name}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    p.push(uniq);
    std::fs::write(&p, content).unwrap();
    p
}

fn status_of(report: &evocrawl::crawl::CrawlReport, url: &str) -> Option<u16> {
    report
        .fetched
        .iter()
        .find(|p| p.url == url)
        .map(|p| p.status)
}

// ---------------------------------------------------------------------------
// AUTH-02: Basic
// ---------------------------------------------------------------------------

#[tokio::test]
async fn basic_auth_authenticates_and_no_auth_is_401() {
    let fx = spawn_fixture().await;
    let seed = format!("{}/basic", fx.base);

    // No credentials → 401.
    let report = crawl(&seed, base_opts()).await.unwrap();
    assert_eq!(
        status_of(&report, &seed),
        Some(401),
        "no-auth Basic must be 401"
    );

    // With Basic credentials → 200.
    let opts = CrawlOptions {
        auth: Auth::Basic {
            user: USER.into(),
            pass: PASS.into(),
        },
        ..base_opts()
    };
    let report = crawl(&seed, opts).await.unwrap();
    assert_eq!(
        status_of(&report, &seed),
        Some(200),
        "Basic auth must reach 200"
    );
    // The report stamps the mechanism as the auth state.
    let page = report.fetched.iter().find(|p| p.url == seed).unwrap();
    assert_eq!(page.auth_state, "basic");
}

// ---------------------------------------------------------------------------
// AUTH-02: Digest
// ---------------------------------------------------------------------------

#[tokio::test]
async fn digest_auth_authenticates_and_no_auth_is_401() {
    let fx = spawn_fixture().await;
    let seed = format!("{}/digest", fx.base);

    let report = crawl(&seed, base_opts()).await.unwrap();
    assert_eq!(
        status_of(&report, &seed),
        Some(401),
        "no-auth Digest must be 401"
    );

    let opts = CrawlOptions {
        auth: Auth::Digest {
            user: USER.into(),
            pass: PASS.into(),
        },
        ..base_opts()
    };
    let report = crawl(&seed, opts).await.unwrap();
    assert_eq!(
        status_of(&report, &seed),
        Some(200),
        "Digest auth (diqwest challenge/response) must reach 200"
    );
    assert_eq!(
        report
            .fetched
            .iter()
            .find(|p| p.url == seed)
            .unwrap()
            .auth_state,
        "digest"
    );
}

// ---------------------------------------------------------------------------
// AUTH-03: Bearer + API-key
// ---------------------------------------------------------------------------

#[tokio::test]
async fn bearer_token_authenticates() {
    let fx = spawn_fixture().await;
    let seed = format!("{}/bearer", fx.base);

    assert_eq!(
        status_of(&crawl(&seed, base_opts()).await.unwrap(), &seed),
        Some(401)
    );

    let opts = CrawlOptions {
        auth: Auth::Bearer(BEARER.into()),
        ..base_opts()
    };
    let report = crawl(&seed, opts).await.unwrap();
    assert_eq!(
        status_of(&report, &seed),
        Some(200),
        "Bearer must reach 200"
    );
    // The Authorization the server saw is exactly the bearer header.
    assert_eq!(
        fx.state.record_for("/bearer").authorization.as_deref(),
        Some(&*format!("Bearer {BEARER}"))
    );
}

#[tokio::test]
async fn api_key_header_authenticates() {
    let fx = spawn_fixture().await;
    let seed = format!("{}/apikey", fx.base);

    assert_eq!(
        status_of(&crawl(&seed, base_opts()).await.unwrap(), &seed),
        Some(401)
    );

    let opts = CrawlOptions {
        auth: Auth::ApiKey {
            header: API_KEY_HEADER.into(),
            value: API_KEY_VALUE.into(),
        },
        ..base_opts()
    };
    let report = crawl(&seed, opts).await.unwrap();
    assert_eq!(
        status_of(&report, &seed),
        Some(200),
        "API-key must reach 200"
    );
}

// ---------------------------------------------------------------------------
// AUTH-04: imported session (Netscape + JSON)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn imported_netscape_cookies_authenticate() {
    let fx = spawn_fixture().await;
    let seed = format!("{}/session", fx.base);

    // No session → 401.
    assert_eq!(
        status_of(&crawl(&seed, base_opts()).await.unwrap(), &seed),
        Some(401)
    );

    // Netscape cookies.txt: host-only sid cookie for 127.0.0.1.
    let netscape = "# Netscape HTTP Cookie File\n\
                    127.0.0.1\tFALSE\t/\tFALSE\t0\tsid\tSESSIONSECRET\n";
    let path = temp_file("cookies.txt", netscape);
    let opts = CrawlOptions {
        auth: Auth::ImportedSession,
        cookies_txt: Some(path.to_string_lossy().into_owned()),
        ..base_opts()
    };
    let report = crawl(&seed, opts).await.unwrap();
    assert_eq!(
        status_of(&report, &seed),
        Some(200),
        "imported Netscape session must reach 200"
    );
    assert_eq!(
        report
            .fetched
            .iter()
            .find(|p| p.url == seed)
            .unwrap()
            .auth_state,
        "imported_session"
    );
    let _ = std::fs::remove_file(path);
}

#[tokio::test]
async fn imported_json_cookies_authenticate() {
    let fx = spawn_fixture().await;
    let seed = format!("{}/session", fx.base);

    let json = r#"[{"name":"sid","value":"SESSIONSECRET","domain":"127.0.0.1","path":"/","secure":false,"hostOnly":true}]"#;
    let path = temp_file("cookies.json", json);
    let opts = CrawlOptions {
        auth: Auth::ImportedSession,
        cookies_json: Some(path.to_string_lossy().into_owned()),
        ..base_opts()
    };
    let report = crawl(&seed, opts).await.unwrap();
    assert_eq!(
        status_of(&report, &seed),
        Some(200),
        "imported JSON session must reach 200"
    );
    let _ = std::fs::remove_file(path);
}

// ---------------------------------------------------------------------------
// SEC-02: credentials never leak cross-origin (link OR redirect)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn credentials_never_leak_cross_origin() {
    let fx = spawn_fixture().await;
    let seed = format!("{}/", fx.base);
    let sink_authority = fx.sink_base.trim_start_matches("http://").to_string();

    // Import a host-only cookie for 127.0.0.1 (shared across ports — the exact port-blind leak
    // cookie_store alone would allow) AND configure a Bearer token. The sink is IN crawl scope
    // (so it is actually fetched) but is a DIFFERENT origin (port) than the authenticated seed.
    let netscape = "127.0.0.1\tFALSE\t/\tFALSE\t0\tsid\tSESSIONSECRET\n";
    let cookie_path = temp_file("sec02-cookies.txt", netscape);
    let opts = CrawlOptions {
        auth: Auth::Bearer(BEARER.into()),
        cookies_txt: Some(cookie_path.to_string_lossy().into_owned()),
        scope_hosts: vec![sink_authority],
        ..base_opts()
    };
    let _report = crawl(&seed, opts).await.unwrap();

    // Sanity: the sink WAS actually crawled (via the cross-origin link and/or redirect target).
    assert!(
        fx.sink_state.total() > 0,
        "sink must have been crawled for the SEC-02 assertion to be meaningful"
    );

    // SEC-02: NOTHING the sink received carried an Authorization header or a Cookie.
    assert!(
        !fx.sink_state.any_credentials(),
        "SEC-02 VIOLATION: sink received credentials: leak={:?} redir={:?}",
        fx.sink_state.record_for("/leak"),
        fx.sink_state.record_for("/redir-target"),
    );

    // Control: the in-origin endpoint DID receive both the bearer token and the session cookie —
    // proving credentials are attached on-origin (the gate is selective, not a blanket off switch).
    let mine = fx.state.record_for("/mine");
    assert_eq!(
        mine.authorization.as_deref(),
        Some(&*format!("Bearer {BEARER}")),
        "in-origin request must carry the bearer token"
    );
    assert_eq!(
        mine.cookie.as_deref(),
        Some(SESSION_COOKIE),
        "in-origin request must carry the imported cookie"
    );

    // And the seed page discovered the cross-origin link/redirect (so the scope really spanned it).
    assert!(fx.state.count("/redir-off") >= 1);
    let _ = std::fs::remove_file(cookie_path);
}

// ===========================================================================
// Phase 5 — stateful-auth fixture (form login + CSRF, OAuth2, session lifecycle)
// ===========================================================================

const CSRF_TOKEN: &str = "csrf-tok-9f3a2b";
const OAUTH_CC_TOKEN: &str = "cc-access-token-abc";
const OAUTH_AC_TOKEN: &str = "ac-access-token-def";

/// Session lifecycle state for the stateful fixture.
struct SessState {
    active_sid: String,
    valid: bool,
    ok_serves: usize,
    expiries: usize,
    next_id: usize,
}

/// State + config for the Phase-5 stateful fixture.
struct SState {
    counts: DashMap<String, usize>,
    /// Last parsed urlencoded POST body per path (CSRF / OAuth param assertions).
    bodies: DashMap<String, HashMap<String, String>>,
    sess: parking_lot::Mutex<SessState>,
    /// Protected serves before the session expires; `0` = never expire.
    expire_after: usize,
    /// Whether `/dologin` re-establishes a valid session (false = permanently-failing login).
    login_works: bool,
}

impl SState {
    fn count(&self, path: &str) -> usize {
        self.counts.get(path).map(|v| *v).unwrap_or(0)
    }
    fn body_field(&self, path: &str, field: &str) -> Option<String> {
        self.bodies.get(path).and_then(|b| b.get(field).cloned())
    }
}

struct SFixtureCfg {
    expire_after: usize,
    login_works: bool,
}

struct SFixture {
    base: String,
    state: Arc<SState>,
}

async fn spawn_sfixture(cfg: SFixtureCfg) -> SFixture {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let state = Arc::new(SState {
        counts: DashMap::new(),
        bodies: DashMap::new(),
        sess: parking_lot::Mutex::new(SessState {
            active_sid: String::new(),
            valid: false,
            ok_serves: 0,
            expiries: 0,
            next_id: 0,
        }),
        expire_after: cfg.expire_after,
        login_works: cfg.login_works,
    });
    {
        let st = state.clone();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let st = st.clone();
                tokio::spawn(async move { serve_stateful(stream, st).await });
            }
        });
    }
    SFixture {
        base: format!("http://127.0.0.1:{port}"),
        state,
    }
}

/// Extract the `sid` cookie value from the request headers.
fn cookie_sid(headers: &HashMap<String, String>) -> Option<String> {
    headers.get("cookie").and_then(|c| {
        c.split(';')
            .find_map(|kv| kv.trim().strip_prefix("sid=").map(|v| v.to_string()))
    })
}

async fn write_json(stream: &mut TcpStream, json: &str) {
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        json.len(),
        json
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.flush().await;
}

async fn serve_stateful(mut stream: TcpStream, st: Arc<SState>) {
    let Some((method, target, headers, body)) = read_request(&mut stream).await else {
        return;
    };
    let path = target.split('?').next().unwrap_or("/").to_string();
    *st.counts.entry(path.clone()).or_insert(0) += 1;
    if method == "POST" {
        st.bodies.insert(path.clone(), parse_urlencoded(&body));
    }

    match path.as_str() {
        // Login form with a hidden anti-CSRF token (AUTH-01).
        "/login" => {
            let form = format!(
                "<html><body><form action=\"/dologin\" method=\"post\">\
                 <input type=\"hidden\" name=\"csrf\" value=\"{CSRF_TOKEN}\">\
                 <input type=\"text\" name=\"username\" value=\"\">\
                 <input type=\"password\" name=\"password\" value=\"\">\
                 <button type=\"submit\">Login</button></form></body></html>"
            );
            write_html(&mut stream, &form).await;
        }
        // Form submission: requires the echoed CSRF token + correct credentials.
        "/dologin" => {
            let fields = parse_urlencoded(&body);
            let csrf_ok = fields.get("csrf").map(String::as_str) == Some(CSRF_TOKEN);
            let creds_ok = fields.get("username").map(String::as_str) == Some(USER)
                && fields.get("password").map(String::as_str) == Some(PASS);
            if st.login_works && csrf_ok && creds_ok {
                let sid = {
                    let mut s = st.sess.lock();
                    s.next_id += 1;
                    s.active_sid = format!("S{}", s.next_id);
                    s.valid = true;
                    s.active_sid.clone()
                };
                write_redirect_cookie(&mut stream, "/hub", Some(&format!("sid={sid}; Path=/")))
                    .await;
            } else {
                // Failed login bounces back to the login page (login_succeeded => false).
                write_redirect(&mut stream, "/login").await;
            }
        }
        // Public hub listing protected sub-pages.
        "/hub" => {
            write_html(
                &mut stream,
                "<a href='/p/1'>1</a><a href='/p/2'>2</a><a href='/p/3'>3</a>\
                 <a href='/p/4'>4</a><a href='/p/5'>5</a>",
            )
            .await;
        }
        // OAuth2 token endpoint: issues a token per grant (records the body for PKCE assertions).
        "/token" => {
            let fields = parse_urlencoded(&body);
            let token =
                if fields.get("grant_type").map(String::as_str) == Some("authorization_code") {
                    OAUTH_AC_TOKEN
                } else {
                    OAUTH_CC_TOKEN
                };
            let json = format!(
                "{{\"access_token\":\"{token}\",\"token_type\":\"bearer\",\"expires_in\":3600}}"
            );
            write_json(&mut stream, &json).await;
        }
        // OAuth2-protected resource: 200 only with a valid Bearer token.
        "/oauth-protected" => {
            let authz = headers
                .get("authorization")
                .map(String::as_str)
                .unwrap_or("");
            if authz == format!("Bearer {OAUTH_CC_TOKEN}")
                || authz == format!("Bearer {OAUTH_AC_TOKEN}")
            {
                write_html(&mut stream, "oauth ok").await;
            } else {
                write_401(&mut stream, None).await;
            }
        }
        // Protected pages: 200 with the current valid session, else 302 -> /login. Expires the
        // session once after `expire_after` serves to exercise the re-login guard (AUTH-06).
        p if p == "/protected" || p.starts_with("/p/") => {
            let ok = {
                let mut s = st.sess.lock();
                let matches = s.valid
                    && !s.active_sid.is_empty()
                    && cookie_sid(&headers).as_deref() == Some(s.active_sid.as_str());
                if matches {
                    s.ok_serves += 1;
                    if st.expire_after > 0 && s.ok_serves >= st.expire_after && s.expiries < 1 {
                        s.valid = false;
                        s.expiries += 1;
                    }
                }
                matches
            };
            if ok {
                write_html(&mut stream, "protected ok").await;
            } else {
                write_redirect(&mut stream, "/login").await;
            }
        }
        _ => write_html(&mut stream, "ok").await,
    }
}

fn form_login(base: &str) -> Auth {
    Auth::Form(FormLogin {
        login_url: format!("{base}/login"),
        user_field: "username".to_string(),
        pass_field: "password".to_string(),
        username: USER.to_string(),
        password: PASS.to_string(),
    })
}

// ---------------------------------------------------------------------------
// AUTH-01: form login captures the hidden CSRF token and authenticates
// ---------------------------------------------------------------------------

#[tokio::test]
async fn form_login_captures_csrf_and_authenticates() {
    let fx = spawn_sfixture(SFixtureCfg {
        expire_after: 0,
        login_works: true,
    })
    .await;
    let seed = format!("{}/protected", fx.base);

    // No auth → the protected page is not reached (it redirects to /login, so it is never a 200).
    let report = crawl(&seed, base_opts()).await.unwrap();
    assert_ne!(
        status_of(&report, &seed),
        Some(200),
        "unauthenticated protected page must not be a 200"
    );

    // Form login: GET /login (captures the hidden CSRF), POST /dologin, capture the session cookie.
    let opts = CrawlOptions {
        auth: form_login(&fx.base),
        ..base_opts()
    };
    let report = crawl(&seed, opts).await.unwrap();
    assert_eq!(
        status_of(&report, &seed),
        Some(200),
        "form login must authenticate the protected page"
    );
    assert_eq!(
        report
            .fetched
            .iter()
            .find(|p| p.url == seed)
            .unwrap()
            .auth_state,
        "form"
    );
    // The hidden CSRF token was parsed from the login form and echoed back in the POST.
    assert_eq!(
        fx.state.body_field("/dologin", "csrf").as_deref(),
        Some(CSRF_TOKEN),
        "hidden CSRF token must be captured from the form and echoed on submit"
    );
    // The submitted credentials were the configured ones.
    assert_eq!(
        fx.state.body_field("/dologin", "username").as_deref(),
        Some(USER)
    );
}

// ---------------------------------------------------------------------------
// AUTH-05: OAuth2 — client-credentials AND authorization-code + PKCE
// ---------------------------------------------------------------------------

#[tokio::test]
async fn oauth2_client_credentials_and_auth_code_authenticate() {
    let fx = spawn_sfixture(SFixtureCfg {
        expire_after: 0,
        login_works: true,
    })
    .await;
    let seed = format!("{}/oauth-protected", fx.base);

    // Unauthenticated → 401.
    assert_eq!(
        status_of(&crawl(&seed, base_opts()).await.unwrap(), &seed),
        Some(401)
    );

    // --- Client-credentials grant ---
    let cc = OAuth2Settings {
        grant: OAuth2Grant::ClientCredentials,
        client_id: "client-id".to_string(),
        client_secret: Some("client-secret".to_string()),
        auth_url: None,
        token_url: format!("{}/token", fx.base),
        redirect_url: None,
        scopes: vec!["read".to_string()],
        auth_code: None,
        pkce_verifier: None,
    };
    let report = crawl(
        &seed,
        CrawlOptions {
            auth: Auth::OAuth2(cc),
            ..base_opts()
        },
    )
    .await
    .unwrap();
    assert_eq!(
        status_of(&report, &seed),
        Some(200),
        "client-credentials token must authenticate the request"
    );
    assert_eq!(
        report
            .fetched
            .iter()
            .find(|p| p.url == seed)
            .unwrap()
            .auth_state,
        "oauth2"
    );
    assert_eq!(
        fx.state.body_field("/token", "grant_type").as_deref(),
        Some("client_credentials")
    );

    // --- Authorization-code + PKCE grant ---
    let (challenge, verifier) = oauth::pkce_pair();
    let ac = OAuth2Settings {
        grant: OAuth2Grant::AuthorizationCode,
        client_id: "client-id".to_string(),
        client_secret: Some("client-secret".to_string()),
        auth_url: Some(format!("{}/authorize", fx.base)),
        token_url: format!("{}/token", fx.base),
        redirect_url: Some("http://127.0.0.1:1/callback".to_string()),
        scopes: vec!["read".to_string()],
        auth_code: Some("the-auth-code".to_string()),
        pkce_verifier: Some(verifier),
    };
    // The authorize URL carries the PKCE challenge (the browser-facing half of the flow).
    let (auth_url, _csrf) = oauth::authorize_url(&ac, challenge).unwrap();
    assert!(auth_url.contains("code_challenge="));
    assert!(auth_url.contains("code_challenge_method=S256"));

    let report = crawl(
        &seed,
        CrawlOptions {
            auth: Auth::OAuth2(ac),
            ..base_opts()
        },
    )
    .await
    .unwrap();
    assert_eq!(
        status_of(&report, &seed),
        Some(200),
        "authorization-code token must authenticate the request"
    );
    // The token exchange used the authorization-code grant and sent the PKCE code_verifier.
    assert_eq!(
        fx.state.body_field("/token", "grant_type").as_deref(),
        Some("authorization_code")
    );
    assert!(
        fx.state.body_field("/token", "code_verifier").is_some(),
        "PKCE code_verifier must be sent on the auth-code exchange"
    );
}

// ---------------------------------------------------------------------------
// AUTH-06: bounded re-login — recovers on expiry, and gives up on permanent failure
// ---------------------------------------------------------------------------

#[tokio::test]
async fn bounded_relogin_recovers_after_session_expiry() {
    // The session expires after the first protected serve; a working login re-establishes it.
    let fx = spawn_sfixture(SFixtureCfg {
        expire_after: 1,
        login_works: true,
    })
    .await;
    let seed = format!("{}/hub", fx.base);

    let opts = CrawlOptions {
        concurrency: 1, // deterministic ordering for the expiry scenario
        auth: form_login(&fx.base),
        relogin_max_attempts: 3,
        relogin_backoff: Duration::from_millis(1),
        ..base_opts()
    };
    let report = crawl(&seed, opts).await.unwrap();

    assert!(
        report.relogin_attempts >= 1,
        "re-login must fire on detected session expiry"
    );
    assert!(
        report.relogin_succeeded >= 1,
        "re-login must succeed and re-authenticate the session"
    );
    assert!(!report.auth_gave_up, "a recoverable login must not give up");
    // After re-auth, the protected pages are reached (most of /p/1../p/5 as 200).
    let reached = (1..=5)
        .filter(|n| status_of(&report, &format!("{}/p/{n}", fx.base)) == Some(200))
        .count();
    assert!(
        reached >= 4,
        "protected pages must be reached after re-auth (got {reached})"
    );
}

#[tokio::test]
async fn bounded_relogin_gives_up_after_the_bound() {
    // A permanently-failing login: expiry forces re-login, which never succeeds. The guard must
    // stop after exactly the bound — no infinite loop / hang.
    let fx = spawn_sfixture(SFixtureCfg {
        expire_after: 1,
        login_works: false,
    })
    .await;
    let seed = format!("{}/hub", fx.base);

    let opts = CrawlOptions {
        concurrency: 1,
        auth: form_login(&fx.base),
        relogin_max_attempts: 2,
        relogin_backoff: Duration::from_millis(1),
        ..base_opts()
    };
    // If re-login looped forever this test would hang; reaching the asserts proves boundedness.
    let report = crawl(&seed, opts).await.unwrap();

    assert!(
        report.auth_gave_up,
        "a permanently-failing login must give up"
    );
    assert_eq!(
        report.relogin_attempts, 2,
        "re-login must attempt exactly the bound, then stop (no infinite loop)"
    );
    assert_eq!(report.relogin_succeeded, 0);
    // Sanity: the crawl actually exercised the protected pages that triggered re-login.
    assert!(fx.state.count("/login") >= 1);
}
