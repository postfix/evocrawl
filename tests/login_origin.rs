//! The form login sends the user name and password only to the host of the login address and to
//! the hosts named with `--scope-host`: the form's action, every redirect, and the re-login.
//! Deterministic: raw loopback servers on 127.0.0.1 (the login host) and 127.0.0.2 (another host).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use evocrawl::auth::Auth;
use evocrawl::crawl::{CrawlOptions, crawl};
use evocrawl::login::FormLogin;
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

fn redirecting_login_server(other: u16) -> impl Fn(&str) -> String + Send + Sync + 'static {
    move |head| {
        if head.starts_with("GET /login") {
            form_page("/do")
        } else if head.starts_with("POST /do") {
            http("307 Temporary Redirect", &format!("Location: http://127.0.0.2:{other}/landing\r\n"), "")
        } else {
            http("200 OK", "Content-Type: text/html\r\n", "<html>ok</html>")
        }
    }
}

#[tokio::test]
async fn submit_does_not_send_the_login_to_an_action_on_another_host() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let (other, other_seen) = server("127.0.0.2", |_| http("200 OK", "", "in")).await;
    let (port, _) = server("127.0.0.1", move |_| form_page(&format!("http://127.0.0.2:{other}/do"))).await;
    let client = reqwest::Client::builder().use_preconfigured_tls(evocrawl::fetch::rustls_config().unwrap()).build().unwrap();
    let ok = evocrawl::login::submit(&login(port), &client).await.unwrap_or(false);
    assert!(!ok, "the login counts as failed");
    assert_eq!(count_with_password(&other_seen), 0, "the password reached the other host");
}

#[tokio::test]
async fn a_crawl_login_does_not_send_the_login_to_an_action_on_another_host() {
    let (other, other_seen) = server("127.0.0.2", |_| http("200 OK", "", "in")).await;
    let (port, _) = server("127.0.0.1", move |head| {
        if head.starts_with("GET /login") {
            form_page(&format!("http://127.0.0.2:{other}/do"))
        } else {
            http("200 OK", "Content-Type: text/html\r\n", "<html>ok</html>")
        }
    })
    .await;
    crawl_with_login(login(port), &[]).await;
    assert_eq!(count_with_password(&other_seen), 0, "the password reached the other host");
}

#[tokio::test]
async fn a_307_of_the_crawl_login_to_another_host_does_not_carry_the_login() {
    let (other, other_seen) = server("127.0.0.2", |_| http("200 OK", "", "in")).await;
    let (port, _) = server("127.0.0.1", redirecting_login_server(other)).await;
    crawl_with_login(login(port), &[]).await;
    assert_eq!(count_with_password(&other_seen), 0, "the password reached the other host");
    assert_eq!(other_seen.lock().unwrap().len(), 0, "the other host is not requested");
}

#[tokio::test]
async fn a_scope_host_receives_the_crawl_login() {
    let (other, other_seen) = server("127.0.0.2", |_| http("200 OK", "", "in")).await;
    let (port, _) = server("127.0.0.1", move |head| {
        if head.starts_with("GET /login") {
            form_page(&format!("http://127.0.0.2:{other}/do"))
        } else {
            http("200 OK", "Content-Type: text/html\r\n", "<html>ok</html>")
        }
    })
    .await;
    crawl_with_login(login(port), &["127.0.0.2"]).await;
    assert_eq!(count_with_password(&other_seen), 1, "the allowed host gets the login once");
}
