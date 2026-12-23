//! The form login sends the user name and password only to the ORIGIN of the login address (scheme,
//! host and port) and to the hosts named with `--scope-host`: an action or a redirect on another
//! port of the login host, or one that goes from https down to http, does not receive them. The
//! upgrade from http to https on the same host stays allowed.
//!
//! Deterministic: raw loopback servers on 127.0.0.1. The default test build has no TLS fixture, so
//! the https cases are decided at the guard (`LoginGuard::allows`, the one rule that the form's
//! action, the redirects of the login client and the session-fixation gate all call); the port
//! cases run through a real crawl login.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use evocrawl::auth::Auth;
use evocrawl::crawl::{CrawlOptions, crawl};
use evocrawl::login::{FormLogin, LoginGuard};
use url::Url;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const PASSWORD: &str = "Pw-origin-test-1";

type Seen = Arc<Mutex<Vec<String>>>;

/// A server on `ip` that records every request (head and body) and answers by `reply(head)`.
async fn server<F>(ip: &str, reply: F) -> (u16, Seen)
where
    F: Fn(&str) -> String + Send + Sync + 'static,
{
    let listener = tokio::net::TcpListener::bind((ip, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen: Seen = Arc::default();
    let (log, reply) = (seen.clone(), Arc::new(reply));
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let (log, reply) = (log.clone(), reply.clone());
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    let Ok(n) = sock.read(&mut chunk).await else { return };
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    let text = String::from_utf8_lossy(&buf).to_string();
                    if let Some(end) = text.find("\r\n\r\n") {
                        let want = text
                            .lines()
                            .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap_or(0)))
                            .unwrap_or(0);
                        if buf.len() >= end + 4 + want {
                            break;
                        }
                    }
                }
                let text = String::from_utf8_lossy(&buf).to_string();
                log.lock().unwrap().push(text.clone());
                let _ = sock.write_all(reply(&text).as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    (port, seen)
}

fn http(status: &str, headers: &str, body: &str) -> String {
    format!("HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
}


fn form_page(action: &str) -> String {
    http(
        "200 OK",
        "Content-Type: text/html\r\n",
        &format!("<form method=post action='{action}'><input name=user><input type=password name=pass></form>"),
    )
}

fn login(port: u16) -> FormLogin {
    FormLogin {
        login_url: format!("http://127.0.0.1:{port}/login"),
        user_field: "user".into(),
        pass_field: "pass".into(),
        username: "alice".into(),
        password: PASSWORD.into(),
    }
}

fn count_with_password(seen: &Seen) -> usize {
    seen.lock().unwrap().iter().filter(|r| r.contains(PASSWORD)).count()
}

fn opts(login: FormLogin, scope_hosts: &[&str]) -> CrawlOptions {
    CrawlOptions {
        concurrency: 1,
        max_depth: 1,
        max_pages: 5,
        crawl_timeout: None,
        request_timeout: Duration::from_secs(5),
        max_redirects: 5,
        scope_hosts: scope_hosts.iter().map(|h| h.to_string()).collect(),
        includes: Vec::new(),
        excludes: Vec::new(),
        rate_per_sec: 0,
        respect_robots: false,
        destructive_filter: true,
        destructive_blocklist: evocrawl::destructive::default_blocklist(),
        user_agent: "evocrawl-test/0.1".to_string(),
        auth: Auth::Form(login),
        cookies_txt: None,
        cookies_json: None,
        headers_file: None,
        relogin_max_attempts: 1,
        relogin_backoff: Duration::from_millis(1),
        relogin_markers: Vec::new(),
        ladder: evocrawl::ladder::LadderConfig::default(),
        evo: None,
        deployment_id: None,
    }
}

async fn crawl_with_login(login: FormLogin, scope_hosts: &[&str]) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let seed = login.login_url.replace("/login", "/");
    crawl(&seed, opts(login, scope_hosts)).await.unwrap();
}



fn ok_page() -> String {
    http("200 OK", "Content-Type: text/html\r\n", "<html>ok</html>")
}

/// A login page on `port` whose form posts to `action`, and a login server that answers the rest.
async fn login_server_with_action(action: String) -> u16 {
    server("127.0.0.1", move |head| if head.starts_with("GET /login") { form_page(&action) } else { ok_page() }).await.0
}

#[tokio::test]
async fn an_action_on_another_port_of_the_login_host_does_not_receive_the_login() {
    let (other, other_seen) = server("127.0.0.1", |_| http("200 OK", "", "in")).await;
    let port = login_server_with_action(format!("http://127.0.0.1:{other}/do")).await;
    crawl_with_login(login(port), &[]).await;
    assert_eq!(count_with_password(&other_seen), 0, "the password reached another port");
}

#[tokio::test]
async fn a_307_to_another_port_of_the_login_host_does_not_carry_the_login() {
    let (other, other_seen) = server("127.0.0.1", |_| http("200 OK", "", "in")).await;
    let (port, _) = server("127.0.0.1", move |head| {
        if head.starts_with("GET /login") {
            form_page("/do")
        } else if head.starts_with("POST /do") {
            http("307 Temporary Redirect", &format!("Location: http://127.0.0.1:{other}/landing\r\n"), "")
        } else {
            ok_page()
        }
    })
    .await;
    crawl_with_login(login(port), &[]).await;
    assert_eq!(count_with_password(&other_seen), 0, "the password reached another port");
    assert_eq!(other_seen.lock().unwrap().len(), 0, "the other port is not requested");
}

#[tokio::test]
async fn an_action_on_the_login_origin_still_receives_the_login() {
    let (port, seen) = server("127.0.0.1", |head| if head.starts_with("GET /login") { form_page("/do") } else { ok_page() }).await;
    crawl_with_login(login(port), &[]).await;
    assert_eq!(count_with_password(&seen), 1, "the login origin gets the login once");
}

#[tokio::test]
async fn a_scope_host_that_names_the_port_receives_the_login_on_that_port() {
    let (other, other_seen) = server("127.0.0.1", |_| http("200 OK", "", "in")).await;
    let port = login_server_with_action(format!("http://127.0.0.1:{other}/do")).await;
    crawl_with_login(login(port), &[&format!("127.0.0.1:{other}")]).await;
    assert_eq!(count_with_password(&other_seen), 1, "the named port gets the login once");
}

#[test]
fn the_guard_refuses_https_to_http_and_other_ports_and_allows_the_upgrade() {
    let https = LoginGuard::new("https://app.test/login", &[]);
    let yes = |g: &LoginGuard, u: &str| g.allows(&Url::parse(u).unwrap());
    // the origin itself
    assert!(yes(&https, "https://app.test/do") && yes(&https, "https://APP.test:443/do"));
    // https down to http, on the host and port of the login, and on the default http port
    assert!(!yes(&https, "http://app.test/do"), "https to http on the login host");
    assert!(!yes(&https, "http://app.test:443/do"), "https to http on the https port");
    // another port of the login host
    assert!(!yes(&https, "https://app.test:8443/do"));
    // the login on a port of its own
    let own = LoginGuard::new("https://app.test:8443/login", &[]);
    assert!(yes(&own, "https://app.test:8443/do") && !yes(&own, "https://app.test/do") && !yes(&own, "http://app.test:8443/do"));
    // http up to https on the same host stays allowed (the https port, or the login's own port)
    let http_login = LoginGuard::new("http://app.test/login", &[]);
    assert!(yes(&http_login, "http://app.test/do") && yes(&http_login, "https://app.test/do"));
    assert!(!yes(&http_login, "https://app.test:8443/do"), "an upgrade to another port");
    let dev = LoginGuard::new("http://app.test:8080/login", &[]);
    assert!(yes(&dev, "https://app.test:8080/do") && yes(&dev, "https://app.test/do") && !yes(&dev, "http://app.test/do"));
    // another host, another scheme
    assert!(!yes(&https, "https://evil.test/do") && !yes(&https, "ftp://app.test/"));
    // a scope host widens it: the host on any port and scheme, or host:port exactly
    let scoped = LoginGuard::new("https://app.test/login", &["app.test".into(), "files.test:8080".into()]);
    assert!(yes(&scoped, "http://app.test/do") && yes(&scoped, "https://app.test:8443/do"));
    assert!(yes(&scoped, "http://files.test:8080/x") && !yes(&scoped, "http://files.test/x"));
}

// ── the refusal warning names the host, unless a secret scan finds a marker in it ────────────────

#[derive(Clone, Default)]
struct LogBuf(Arc<Mutex<Vec<u8>>>);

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

/// Log of the refusal of a login whose form posts to `action` (refused before any request is made,
/// so the host need not exist), and the text that the guard records for the caller.
///
/// The tests of this binary reach the same callsite from other threads with no subscriber, and a
/// callsite that was registered then may stay "never": the log of an attempt is then empty, and the
/// attempt is repeated (the refusal itself is checked on every attempt).
async fn refusal_log(action: &str) -> (String, String) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let (port, _) = server("127.0.0.1", {
        let page = form_page(action);
        move |_| page.clone()
    })
    .await;
    for _ in 0..50 {
        let log = LogBuf::default();
        let sub = tracing_subscriber::fmt().with_writer(log.clone()).with_ansi(false).finish();
        let _scope = tracing::subscriber::set_default(sub);
        tracing::callsite::rebuild_interest_cache();
        let login = login(port);
        let guard = LoginGuard::new(&login.login_url, &[]);
        let client = reqwest::Client::builder().use_preconfigured_tls(evocrawl::fetch::rustls_config().unwrap()).build().unwrap();
        let ok = evocrawl::login::submit_guarded(&login, &client, &guard).await.unwrap_or(true);
        assert!(!ok, "the login counts as failed");
        let text = String::from_utf8_lossy(&log.0.lock().unwrap()).into_owned();
        if !text.is_empty() {
            return (text, guard.refusal().expect("the refusal is recorded"));
        }
    }
    panic!("the refusal was never logged");
}

#[tokio::test]
async fn the_refusal_names_an_ordinary_host_and_the_flag_that_allows_it() {
    let (log, recorded) = refusal_log("http://app.other.test/do").await;
    for text in [&log, &recorded] {
        assert!(text.contains("app.other.test") && text.contains("--scope-host"), "{text}");
    }
}

/// A host label of the form's action can be a credential (an AWS key id): with `secretscan` the host
/// is not logged, and the flag still is.
#[cfg(feature = "secretscan")]
#[tokio::test]
async fn the_refusal_withholds_a_host_that_holds_a_marker() {
    let (log, recorded) = refusal_log("http://AKIAABCDEFGHIJKLMNOP.other.test/do").await;
    for text in [&log, &recorded] {
        assert!(!text.to_ascii_lowercase().contains("akiaabcdefghijklmnop"), "the host was logged: {text}");
        assert!(text.contains("--scope-host"), "{text}");
    }
}

/// The host of an address that is not http(s) is whatever follows the scheme, and the url crate keeps
/// its case: a token written there is not a host that `--scope-host` could name, so no refusal
/// shows it, with or without `secretscan`.
#[tokio::test]
async fn the_refusal_of_a_non_http_address_names_no_host() {
    let (log, recorded) = refusal_log("x-a://GHP_abcdefghijklmnopqrstuvwxyz0123456789/do").await;
    for text in [&log, &recorded] {
        assert!(!text.to_ascii_lowercase().contains("ghp_abcdefghijklmnop"), "the token was logged: {text}");
        assert!(text.contains("non-http"), "{text}");
    }
}
