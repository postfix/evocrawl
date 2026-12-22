//! Every place that reads an answer reads it in pieces up to a limit, so that an endless answer
//! ends at the limit instead of filling memory, and a slow one ends at its time limit.
//!
//! The server below is in-process (no network). `Reply::Endless` sends an endless chunked answer
//! without a `Content-Length`, as fast as the client reads; the test counts what the server managed
//! to write, which is the limit plus what the sockets buffer, never the whole answer. Counting bytes
//! instead of measuring seconds keeps the tests independent of the load of the machine.
//!
//! Every test has a runtime of 4 worker threads, not one per core: the tests run side by side, and
//! a runtime per test with one worker per core (32 here) needs more threads than a scope with
//! `TasksMax=512` allows. A worker that cannot start is not reported: its tasks just never run, and
//! the test hangs.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use evocrawl::crawl::{CrawlOptions, StopReason, crawl};
use evocrawl::destructive::default_blocklist;

/// What the sockets of both sides may hold on top of the limit before the writer notices that the
/// reader has gone.
const SLACK: usize = 16 * 1024 * 1024;
/// An endless answer stops by itself here, so that a reader without a limit ends the test with a
/// failed assertion instead of exhausting the machine.
const SERVER_CAP: usize = 96 * 1024 * 1024;
const CHUNK: usize = 16 * 1024;

#[derive(Clone)]
enum Reply {
    /// An endless chunked answer (no `Content-Length`).
    Endless { content_type: &'static str },
    /// Headers, then one byte every 50 ms, without end.
    Drip,
    /// As `Drip`, with one more header line (`Server: X9`).
    DripServer,
    /// `Content-Length: announced`, then `sent` bytes, then the connection is closed.
    Truncated { announced: usize, sent: usize },
    /// The answer after the delay (the clock is the real one).
    Delayed(Duration, Box<Reply>),
    /// A complete answer with `Content-Length`.
    Fixed {
        status: u16,
        content_type: &'static str,
        body: Vec<u8>,
    },
}

type Route = Arc<dyn Fn(&str, usize) -> Reply + Send + Sync>;

struct Srv {
    base: String,
    /// Payload bytes written per path, by endless and dripping answers.
    sent: Arc<Mutex<HashMap<String, usize>>>,
    _task: tokio::task::JoinHandle<()>,
}

impl Srv {
    /// `route(path, nth)` decides the answer to the `nth` (from 0) request of `path`.
    async fn start(route: impl Fn(&str, usize) -> Reply + Send + Sync + 'static) -> Srv {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let route: Route = Arc::new(route);
        let sent: Arc<Mutex<HashMap<String, usize>>> = Arc::new(Mutex::new(HashMap::new()));
        let hits: Arc<Mutex<HashMap<String, usize>>> = Arc::new(Mutex::new(HashMap::new()));
        let task = {
            let sent = Arc::clone(&sent);
            tokio::spawn(async move {
                loop {
                    let Ok((sock, _)) = listener.accept().await else {
                        return;
                    };
                    let (route, sent, hits) =
                        (Arc::clone(&route), Arc::clone(&sent), Arc::clone(&hits));
                    tokio::spawn(async move {
                        let _ = serve(sock, route, sent, hits).await;
                    });
                }
            })
        };
        Srv {
            base: format!("http://127.0.0.1:{port}"),
            sent,
            _task: task,
        }
    }

    fn sent(&self, path: &str) -> usize {
        self.sent.lock().get(path).copied().unwrap_or(0)
    }
}

async fn serve(
    mut sock: TcpStream,
    route: Route,
    sent: Arc<Mutex<HashMap<String, usize>>>,
    hits: Arc<Mutex<HashMap<String, usize>>>,
) -> std::io::Result<()> {
    let mut head = Vec::new();
    let mut buf = [0u8; 4096];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = sock.read(&mut buf).await?;
        if n == 0 {
            return Ok(());
        }
        head.extend_from_slice(&buf[..n]);
    }
    let line = String::from_utf8_lossy(&head);
    let target = line.split_whitespace().nth(1).unwrap_or("/").to_string();
    let path = target.split('?').next().unwrap_or("/").to_string();
    // The body of a POST (login, token) is not needed: the answer does not depend on it.
    let nth = {
        let mut h = hits.lock();
        let n = h.entry(path.clone()).or_insert(0);
        *n += 1;
        *n - 1
    };
    let mut reply = route(&path, nth);
    while let Reply::Delayed(delay, inner) = reply {
        tokio::time::sleep(delay).await;
        reply = *inner;
    }
    match reply {
        Reply::Delayed(..) => unreachable!("unwrapped above"),
        Reply::Truncated { announced, sent: n } => {
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {announced}\r\nConnection: close\r\n\r\n"
            );
            sock.write_all(head.as_bytes()).await?;
            sock.write_all(&vec![b'a'; n]).await?;
            sock.shutdown().await
        }
        Reply::DripServer => {
            let head = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nServer: X9\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
            sock.write_all(head.as_bytes()).await?;
            loop {
                if sock.write_all(b"1\r\na\r\n").await.is_err() {
                    break;
                }
                *sent.lock().entry(path.clone()).or_insert(0) += 1;
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Ok(())
        }
        Reply::Fixed {
            status,
            content_type,
            body,
        } => {
            let head = format!(
                "HTTP/1.1 {status} X\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            sock.write_all(head.as_bytes()).await?;
            sock.write_all(&body).await?;
            sock.shutdown().await
        }
        Reply::Endless { content_type } => {
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
            );
            sock.write_all(head.as_bytes()).await?;
            let mut frame = format!("{CHUNK:x}\r\n").into_bytes();
            frame.extend(std::iter::repeat_n(b'a', CHUNK));
            frame.extend_from_slice(b"\r\n");
            let mut total = 0usize;
            while total < SERVER_CAP {
                if sock.write_all(&frame).await.is_err() {
                    break;
                }
                total += CHUNK;
                *sent.lock().entry(path.clone()).or_insert(0) += CHUNK;
            }
            Ok(())
        }
        Reply::Drip => {
            let head = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
            sock.write_all(head.as_bytes()).await?;
            loop {
                if sock.write_all(b"1\r\na\r\n").await.is_err() {
                    break;
                }
                *sent.lock().entry(path.clone()).or_insert(0) += 1;
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Ok(())
        }
    }
}

fn html(body: &str) -> Reply {
    Reply::Fixed {
        status: 200,
        content_type: "text/html",
        body: body.as_bytes().to_vec(),
    }
}

fn client(timeout: Duration) -> reqwest::Client {
    reqwest::Client::builder()
        .use_preconfigured_tls(evocrawl::fetch::rustls_config().unwrap())
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout)
        .build()
        .unwrap()
}

// ---------------------------------------------------------------------------
// The shared function
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_shared_reader_ends_an_endless_answer_at_the_limit() {
    let srv = Srv::start(|_, _| Reply::Endless {
        content_type: "text/plain",
    })
    .await;
    let mut resp = client(Duration::from_secs(60))
        .get(format!("{}/x", srv.base))
        .send()
        .await
        .unwrap();
    let limit = 1024 * 1024;
    let got = evocrawl::crawl::read_body_capped(&mut resp, limit).await;
    assert!(
        matches!(got, Err(evocrawl::crawl::BodyError::TooLarge { .. })),
        "{got:?}"
    );
    drop(resp);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let sent = srv.sent("/x");
    assert!(sent < limit + SLACK, "the server wrote {sent} bytes");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_shared_reader_returns_an_answer_of_exactly_the_limit_and_refuses_one_byte_more() {
    let srv = Srv::start(|path, _| Reply::Fixed {
        status: 200,
        content_type: "text/plain",
        body: vec![b'z'; if path == "/exact" { 1000 } else { 1001 }],
    })
    .await;
    let c = client(Duration::from_secs(30));
    let mut ok = c.get(format!("{}/exact", srv.base)).send().await.unwrap();
    let body = evocrawl::crawl::read_body_capped(&mut ok, 1000)
        .await
        .unwrap();
    assert_eq!(body, vec![b'z'; 1000]);
    let mut big = c.get(format!("{}/over", srv.base)).send().await.unwrap();
    let got = evocrawl::crawl::read_body_capped(&mut big, 1000).await;
    assert!(
        matches!(got, Err(evocrawl::crawl::BodyError::TooLarge { .. })),
        "{got:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_shared_text_reader_decodes_as_the_client_does() {
    let raw: Vec<u8> = vec![b'a', 0xff, b'b', 0xc3, 0xa9];
    let want = String::from_utf8_lossy(&raw).into_owned();
    let body = raw.clone();
    let srv = Srv::start(move |_, _| Reply::Fixed {
        status: 200,
        content_type: "text/html",
        body: body.clone(),
    })
    .await;
    let c = client(Duration::from_secs(30));
    let by_client = c
        .get(format!("{}/t", srv.base))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let resp = c.get(format!("{}/t", srv.base)).send().await.unwrap();
    let ours = evocrawl::crawl::read_text_capped(resp, 1024).await.unwrap();
    assert_eq!(ours, by_client);
    assert_eq!(ours, want);
}

/// The client timeout covers the reading of the body, so a slow endless answer ends by itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dripping_answer_ends_at_the_client_timeout() {
    let srv = Srv::start(|_, _| Reply::Drip).await;
    let started = Instant::now();
    let mut resp = client(Duration::from_secs(1))
        .get(format!("{}/d", srv.base))
        .send()
        .await
        .unwrap();
    let got = evocrawl::crawl::read_body_capped(&mut resp, 1024 * 1024).await;
    assert!(
        matches!(got, Err(evocrawl::crawl::BodyError::Read(_))),
        "{got:?}"
    );
    assert!(started.elapsed() < Duration::from_secs(20));
    // About twenty bytes in a second: a time limit, not the size limit, ended it.
    assert!(srv.sent("/d") < 200, "{}", srv.sent("/d"));
}

// ---------------------------------------------------------------------------
// robots.txt
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_endless_robots_txt_is_read_up_to_the_limit_and_means_allow_all() {
    let srv = Srv::start(|_, _| Reply::Endless {
        content_type: "text/plain",
    })
    .await;
    let robots =
        evocrawl::robots::RobotsCache::new(true, "evocrawl-test", client(Duration::from_secs(60)));
    let url = url::Url::parse(&format!("{}/private/x", srv.base)).unwrap();
    assert!(
        robots.allowed(&url).await,
        "an unreadable robots.txt allows all"
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    let sent = srv.sent("/robots.txt");
    assert!(sent < 512 * 1024 + SLACK, "the server wrote {sent} bytes");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_robots_txt_just_below_the_limit_still_applies() {
    let mut body = b"User-agent: *\nDisallow: /private\n".to_vec();
    body.extend(std::iter::repeat_n(b'#', 512 * 1024 - body.len()));
    let srv = Srv::start(move |_, _| Reply::Fixed {
        status: 200,
        content_type: "text/plain",
        body: body.clone(),
    })
    .await;
    let robots =
        evocrawl::robots::RobotsCache::new(true, "evocrawl-test", client(Duration::from_secs(30)));
    let url = url::Url::parse(&format!("{}/private/x", srv.base)).unwrap();
    assert!(!robots.allowed(&url).await);
}

// ---------------------------------------------------------------------------
// login
// ---------------------------------------------------------------------------

fn form_login(base: &str) -> evocrawl::login::FormLogin {
    evocrawl::login::FormLogin {
        login_url: format!("{base}/login"),
        user_field: "user".into(),
        pass_field: "pass".into(),
        username: "u".into(),
        password: "p".into(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_endless_login_page_is_an_error_at_the_limit() {
    let srv = Srv::start(|_, _| Reply::Endless {
        content_type: "text/html",
    })
    .await;
    let got =
        evocrawl::login::submit(&form_login(&srv.base), &client(Duration::from_secs(60))).await;
    let err = got.expect_err("an endless login page must fail visibly");
    assert!(err.to_string().contains("limit"), "{err}");
    tokio::time::sleep(Duration::from_millis(200)).await;
    let sent = srv.sent("/login");
    assert!(
        sent < 10 * 1024 * 1024 + SLACK,
        "the server wrote {sent} bytes"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ordinary_login_still_works() {
    let srv = Srv::start(|path, _| match path {
        "/login" => html(
            "<form method=post action=/do><input type=hidden name=csrf value=t>\
             <input name=user><input type=password name=pass></form>",
        ),
        _ => html("welcome"),
    })
    .await;
    let ok = evocrawl::login::submit(&form_login(&srv.base), &client(Duration::from_secs(30)))
        .await
        .unwrap();
    assert!(ok);
}

#[cfg(feature = "authvuln")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_endless_login_page_ends_the_session_fixation_probe_with_an_error() {
    let srv = Srv::start(|_, _| Reply::Endless {
        content_type: "text/html",
    })
    .await;
    let got = evocrawl::login::session_fixation_probe(&form_login(&srv.base)).await;
    assert!(got.is_err());
    tokio::time::sleep(Duration::from_millis(200)).await;
    let sent = srv.sent("/login");
    assert!(
        sent < 10 * 1024 * 1024 + SLACK,
        "the server wrote {sent} bytes"
    );
}

// ---------------------------------------------------------------------------
// OAuth token endpoint
// ---------------------------------------------------------------------------

fn oauth_settings(base: &str) -> evocrawl::oauth::OAuth2Settings {
    evocrawl::oauth::OAuth2Settings {
        grant: evocrawl::oauth::OAuth2Grant::ClientCredentials,
        client_id: "id".into(),
        client_secret: Some("secret".into()),
        auth_url: None,
        token_url: format!("{base}/token"),
        redirect_url: None,
        scopes: vec![],
        auth_code: None,
        pkce_verifier: None,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_endless_token_answer_is_an_error_at_the_limit() {
    let srv = Srv::start(|_, _| Reply::Endless {
        content_type: "application/json",
    })
    .await;
    let got = evocrawl::oauth::exchange_client_credentials(
        &oauth_settings(&srv.base),
        &client(Duration::from_secs(60)),
    )
    .await;
    assert!(got.is_err());
    tokio::time::sleep(Duration::from_millis(200)).await;
    let sent = srv.sent("/token");
    assert!(
        sent < 10 * 1024 * 1024 + SLACK,
        "the server wrote {sent} bytes"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ordinary_token_answer_still_works() {
    let srv = Srv::start(|_, _| Reply::Fixed {
        status: 200,
        content_type: "application/json",
        body: br#"{"access_token":"tok","token_type":"bearer"}"#.to_vec(),
    })
    .await;
    let token = evocrawl::oauth::exchange_client_credentials(
        &oauth_settings(&srv.base),
        &client(Duration::from_secs(30)),
    )
    .await
    .unwrap();
    assert_eq!(token, "tok");
}

// ---------------------------------------------------------------------------
// The crawl: the start page probe and the pages
// ---------------------------------------------------------------------------

fn opts() -> CrawlOptions {
    CrawlOptions {
        concurrency: 2,
        max_depth: 2,
        max_pages: 50,
        crawl_timeout: None,
        request_timeout: Duration::from_secs(60),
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

const MAX_PAGE: usize = 10 * 1024 * 1024;

/// The first request of the start page (the revision probe) is endless, the later ones are an
/// ordinary page: only the probe can have read an endless answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_endless_start_page_ends_the_revision_probe_at_the_limit() {
    let srv = Srv::start(|path, nth| match (path, nth) {
        ("/", 0) => Reply::Endless {
            content_type: "text/html",
        },
        ("/", _) => html("<html><body><a href='/two'>two</a></body></html>"),
        _ => html("<html><body>two</body></html>"),
    })
    .await;
    let report = crawl(&format!("{}/", srv.base), opts()).await.unwrap();
    assert_eq!(report.stopped_reason, StopReason::Completed);
    assert_eq!(report.pages_fetched(), 2, "the crawl itself went on");
    let sent = srv.sent("/");
    assert!(sent < MAX_PAGE + SLACK, "the server wrote {sent} bytes");
}

/// An endless linked page is a fetched page without surface (what a page above the limit is
/// today), and the crawl goes on and ends normally.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_endless_linked_page_ends_at_the_limit_and_the_crawl_goes_on() {
    let srv = Srv::start(|path, _| match path {
        "/" => html("<html><body><a href='/big'>big</a><a href='/ok'>ok</a></body></html>"),
        "/big" => Reply::Endless {
            content_type: "text/html",
        },
        _ => html("<html><body>ok</body></html>"),
    })
    .await;
    let report = crawl(&format!("{}/", srv.base), opts()).await.unwrap();
    assert_eq!(report.stopped_reason, StopReason::Completed);
    let fetched: Vec<&str> = report.fetched.iter().map(|p| p.url.as_str()).collect();
    assert!(fetched.iter().any(|u| u.ends_with("/ok")), "{fetched:?}");
    assert!(fetched.iter().any(|u| u.ends_with("/big")), "{fetched:?}");
    let sent = srv.sent("/big");
    assert!(sent < MAX_PAGE + SLACK, "the server wrote {sent} bytes");
}

/// A page just below the limit is analysed as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_page_just_below_the_limit_is_still_analysed() {
    let mut page = b"<html><body><a href='/found'>f</a><!--".to_vec();
    page.extend(std::iter::repeat_n(b'x', MAX_PAGE - page.len() - 20));
    page.extend_from_slice(b"--></body></html>");
    assert!(page.len() < MAX_PAGE);
    let srv = Srv::start(move |path, _| match path {
        "/" => Reply::Fixed {
            status: 200,
            content_type: "text/html",
            body: page.clone(),
        },
        _ => html("<html><body>f</body></html>"),
    })
    .await;
    let report = crawl(&format!("{}/", srv.base), opts()).await.unwrap();
    let fetched: Vec<&str> = report.fetched.iter().map(|p| p.url.as_str()).collect();
    assert!(fetched.iter().any(|u| u.ends_with("/found")), "{fetched:?}");
}

/// The probe of the start page runs inside `--crawl-timeout`: a start page that answers its headers
/// and then drips for ever ends the probe at the deadline (2 s), not at the request timeout (10 s).
/// Only the first request (the probe) drips; the crawl's own fetch of the start page is ordinary.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_revision_probe_of_a_dripping_start_page_ends_at_the_crawl_deadline() {
    let srv = Srv::start(|_, nth| {
        if nth == 0 {
            Reply::Drip
        } else {
            html("<html><body>ok</body></html>")
        }
    })
    .await;
    let started = Instant::now();
    let report = crawl(
        &format!("{}/", srv.base),
        CrawlOptions {
            crawl_timeout: Some(Duration::from_secs(2)),
            request_timeout: Duration::from_secs(10),
            ..opts()
        },
    )
    .await
    .unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(8),
        "{:?}",
        started.elapsed()
    );
    assert!(
        report.pages_fetched() >= 1,
        "the start page is still crawled"
    );
    // 20 bytes a second: about 40 up to the deadline, about 200 up to the request timeout.
    assert!(srv.sent("/") < 100, "{}", srv.sent("/"));
}

// ---------------------------------------------------------------------------
// bodies-v1-2: the crawl deadline starts after the probe, so no page is lost
// ---------------------------------------------------------------------------

/// The start page takes 3 s to answer, both the probe and the crawl's own request; every other page
/// answers at once; the crawl may run 5 s. The probe is not part of the crawl time, so the deadline
/// is 8 s after the start: the start page ends at 6 s and its three links, answered at once, are
/// all fetched before it: 4 pages, `Completed`. With the probe counted the deadline is 5 s, inside
/// the start page: 1 page, `Deadline`. The margins are 2 s to the deadline of the right result and
/// 1 s to the wrong one; a slow machine only moves the end of the start page later, so the second
/// margin cannot shrink, and the first would need a delay of 2 s between two answers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_probe_does_not_use_up_the_crawl_time() {
    let srv = Srv::start(|path, _| match path {
        "/" => Reply::Delayed(
            Duration::from_secs(3),
            Box::new(html(
                "<html><body><a href='/a'>a</a><a href='/b'>b</a><a href='/c'>c</a></body></html>",
            )),
        ),
        _ => html("<html><body>leaf</body></html>"),
    })
    .await;
    let report = crawl(
        &format!("{}/", srv.base),
        CrawlOptions {
            concurrency: 2,
            crawl_timeout: Some(Duration::from_secs(5)),
            request_timeout: Duration::from_secs(30),
            ..opts()
        },
    )
    .await
    .unwrap();
    let urls: Vec<&String> = report.fetched.iter().map(|p| &p.url).collect();
    assert_eq!(report.pages_fetched(), 4, "{urls:?}");
    assert_eq!(report.stopped_reason, StopReason::Completed);
}

// ---------------------------------------------------------------------------
// bodies-v1-4: a probe cut by the deadline keeps the headers it already had
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cut_probe_keeps_the_headers_it_had() {
    let srv = Srv::start(|_, nth| {
        if nth == 0 {
            Reply::DripServer
        } else {
            html("<html><body>ok</body></html>")
        }
    })
    .await;
    let report = crawl(
        &format!("{}/", srv.base),
        CrawlOptions {
            crawl_timeout: Some(Duration::from_secs(1)),
            request_timeout: Duration::from_secs(10),
            ..opts()
        },
    )
    .await
    .unwrap();
    assert_eq!(
        report
            .target_revision
            .build_headers
            .get("server")
            .map(String::as_str),
        Some("X9"),
        "{:?}",
        report.target_revision.build_headers
    );
}

// ---------------------------------------------------------------------------
// bodies-v1-5: three behaviours that no test covered
// ---------------------------------------------------------------------------

/// An announced length above the limit is refused before any byte is read, whatever the server
/// sends after it (here 10 bytes and a closed connection, which would be a `Read` error).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_announced_length_above_the_limit_is_refused_before_the_body_is_read() {
    let srv = Srv::start(|_, _| Reply::Truncated {
        announced: 2000,
        sent: 10,
    })
    .await;
    let mut resp = client(Duration::from_secs(30))
        .get(format!("{}/x", srv.base))
        .send()
        .await
        .unwrap();
    let got = evocrawl::crawl::read_body_capped(&mut resp, 1000).await;
    assert!(
        matches!(got, Err(evocrawl::crawl::BodyError::TooLarge { limit: 1000 })),
        "{got:?}"
    );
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

/// The warnings of the whole process go here (the pages are parsed on threads of their own, so a
/// subscriber of the test thread would not see them). Only one test of this file parses a page
/// that is nested deeper than the limit, so the lines about it are that test's.
fn process_log() -> &'static LogBuf {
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

/// Warnings about a page nested deeper than the limit that a whole crawl of `srv` logged.
async fn nesting_warnings_of_a_crawl(srv: &Srv) -> usize {
    let log = process_log();
    let count = || {
        String::from_utf8_lossy(&log.0.lock().unwrap())
            .lines()
            .filter(|l| l.contains("nested deeper than the limit"))
            .count()
    };
    let before = count();
    crawl(&format!("{}/", srv.base), opts()).await.unwrap();
    count() - before
}

/// A start page nested deeper than the parse limit logs one warning for each parse of it. The crawl
/// parses the page itself for its links and forms; the probe adds exactly one parse to that.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_revision_probe_parses_the_start_page_once() {
    let deep = format!(
        "<html><body>{}<a href='/x'>x</a></body></html>",
        "<div>".repeat(400)
    );
    // the probe is answered with an error page (no parse); the crawl gets the deep page
    let page = deep.clone();
    let without = Srv::start(move |path, nth| match (path, nth) {
        ("/", 0) => Reply::Fixed {
            status: 404,
            content_type: "text/html",
            body: b"no".to_vec(),
        },
        ("/", _) => html(&page),
        _ => html("<html><body>x</body></html>"),
    })
    .await;
    let own = nesting_warnings_of_a_crawl(&without).await;
    assert!(own >= 1, "the crawl itself must cut the parse: {own}");
    let page = deep;
    let with = Srv::start(move |path, _| match path {
        "/" => html(&page),
        _ => html("<html><body>x</body></html>"),
    })
    .await;
    let total = nesting_warnings_of_a_crawl(&with).await;
    assert_eq!(total, own + 1, "the probe parsed the start page more than once");
}

/// A page whose transfer breaks off is an error entry of the crawl, not a fetched page.
#[cfg(not(feature = "secretscan"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_page_that_breaks_off_is_an_error_of_the_crawl() {
    let srv = Srv::start(|path, _| match path {
        "/" => html("<html><body><a href='/cut'>c</a></body></html>"),
        "/cut" => Reply::Truncated {
            announced: 5000,
            sent: 10,
        },
        _ => html("x"),
    })
    .await;
    let report = crawl(&format!("{}/", srv.base), opts()).await.unwrap();
    assert!(
        report.errors.iter().any(|(u, _)| u.ends_with("/cut")),
        "{:?}",
        report.errors
    );
    assert!(!report.fetched.iter().any(|p| p.url.ends_with("/cut")));
}

// ---------------------------------------------------------------------------
// bodies-v1-6: the cause of a failed read stays available through source()
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_read_keeps_its_cause_in_source_and_names_no_address_with_secretscan() {
    use std::error::Error;
    let srv = Srv::start(|_, _| Reply::Truncated {
        announced: 500,
        sent: 10,
    })
    .await;
    let mut resp = client(Duration::from_secs(30))
        .get(format!("{}/secret-path", srv.base))
        .send()
        .await
        .unwrap();
    let err = evocrawl::crawl::read_body_capped(&mut resp, 1000)
        .await
        .expect_err("the transfer breaks off");
    assert!(matches!(err, evocrawl::crawl::BodyError::Read(_)), "{err:?}");
    let cause = err.source().expect("the cause is kept");
    // the cause is not printed twice: the text of the error does not hold it
    assert!(
        !err.to_string().contains(&cause.to_string()),
        "{err} / {cause}"
    );
    if cfg!(feature = "secretscan") {
        let mut shown = vec![format!("{err}"), format!("{err:?}")];
        let mut at: Option<&dyn Error> = Some(&err);
        while let Some(e) = at {
            shown.push(format!("{e}"));
            shown.push(format!("{e:?}"));
            at = e.source();
        }
        for text in shown {
            assert!(
                !text.contains("127.0.0.1") && !text.contains("secret-path") && !text.contains(&srv.base),
                "an address in {text}"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// bodies-v2-8: the warning of a failed login says why
// ---------------------------------------------------------------------------

/// A login page whose transfer breaks off: the warning names the cause after the outer text (not
/// only "reading the answer failed"). With `secretscan` the line holds no cause and no address.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_warning_of_a_failed_login_names_the_cause() {
    let srv = Srv::start(|path, _| match path {
        "/login" => Reply::Truncated {
            announced: 5000,
            sent: 10,
        },
        _ => html("<html><body>x</body></html>"),
    })
    .await;
    let log = process_log();
    let mut o = opts();
    o.auth = evocrawl::auth::Auth::Form(form_login(&srv.base));
    crawl(&format!("{}/", srv.base), o).await.unwrap();
    let text = String::from_utf8_lossy(&log.0.lock().unwrap()).into_owned();
    let line = text
        .lines()
        .find(|l| l.contains("form login request failed"))
        .unwrap_or_else(|| panic!("no warning: {text}"));
    if cfg!(feature = "secretscan") {
        assert!(line.contains("[redacted]") && !line.contains("127.0.0.1"), "{line}");
    } else {
        assert!(line.contains("reading the answer failed: "), "{line}");
    }
}
