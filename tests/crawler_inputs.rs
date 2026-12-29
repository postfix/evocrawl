//! Inputs that a hostile server controls and the crawler reads: a `robots.txt` with a huge number of
//! wildcard rules, a login form with a huge number of fields, and a failed login by GET.
//!
//! Time is measured as the CPU time of the one thread that does the work, against a fixed limit that
//! is a fraction of what the defect needs; a limit in seconds of wall-clock time would depend on
//! what else the machine does.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use common::FixtureServer;
use evocrawl::robots::RobotsCache;

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .use_preconfigured_tls(evocrawl::fetch::rustls_config().unwrap())
        .redirect(reqwest::redirect::Policy::limited(10))
        .timeout(Duration::from_secs(120))
        .build()
        .unwrap()
}

/// CPU time the calling thread has used so far (Linux `schedstat`, nanoseconds).
fn thread_cpu() -> Duration {
    let text = std::fs::read_to_string("/proc/thread-self/schedstat")
        .expect("/proc/thread-self/schedstat");
    let ns: u64 = text.split_whitespace().next().unwrap().parse().unwrap();
    Duration::from_nanos(ns)
}

/// Run `work` on a fresh thread with its own single-threaded runtime (the fixture server runs on the
/// test's runtime, on other threads) and return its result with the CPU time that thread used. The
/// thread does a little work first, so that a clock that stays at zero is noticed.
async fn measured<T: Send + 'static>(
    work: impl std::future::Future<Output = T> + Send + 'static,
) -> (T, Duration) {
    let handle = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let mut x = 0u64;
        for i in 0..2_000_000u64 {
            x = std::hint::black_box(x.wrapping_add(i).rotate_left(3));
        }
        std::hint::black_box(x);
        let started = thread_cpu();
        assert!(
            !started.is_zero(),
            "the CPU clock of the thread does not count"
        );
        let result = rt.block_on(work);
        (result, thread_cpu() - started)
    });
    tokio::task::spawn_blocking(move || handle.join().unwrap())
        .await
        .unwrap()
}

/// What `tracing` wrote while the guard of `capture` lived.
#[derive(Clone, Default)]
struct Sink(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Sink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Sink {
    type Writer = Sink;
    fn make_writer(&'a self) -> Sink {
        self.clone()
    }
}

fn capture() -> (Sink, tracing::subscriber::DefaultGuard) {
    common::init_tracing();
    let sink = Sink::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(sink.clone())
        .with_ansi(false)
        .finish();
    (sink.clone(), tracing::subscriber::set_default(subscriber))
}

fn log_of(sink: &Sink) -> String {
    String::from_utf8(sink.0.lock().unwrap().clone()).unwrap()
}

fn serve_robots(server: &FixtureServer, body: Vec<u8>) -> Arc<AtomicUsize> {
    let hits = Arc::new(AtomicUsize::new(0));
    let counted = hits.clone();
    server.register_raw(
        "/robots.txt",
        Arc::new(move |_| {
            counted.fetch_add(1, Ordering::SeqCst);
            (
                200,
                vec![("Content-Type".into(), "text/plain".into())],
                String::from_utf8_lossy(&body).into_owned(),
            )
        }),
    );
    hits
}

async fn allowed(cache: &RobotsCache, base: &str, path: &str) -> bool {
    cache
        .allowed(&url::Url::parse(&format!("{base}{path}")).unwrap())
        .await
}

// ── security-v6-11: many wildcard rules ──────────────────────────────────────────────────────────

/// 52,000 rules of ten bytes, each with a `$`: each becomes a regular expression.
fn many_dollar_rules() -> Vec<u8> {
    let mut body = b"User-agent: *\n".to_vec();
    for _ in 0..52_000 {
        body.extend_from_slice(b"Allow:*Q$\n");
    }
    assert!(body.len() < 512 * 1024);
    body
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_robots_txt_of_52000_wildcard_rules_costs_little_cpu_time_for_1000_addresses() {
    let server = FixtureServer::new().await;
    serve_robots(&server, many_dollar_rules());
    let base = server.base_url();
    let ((), cpu) = measured(async move {
        let cache = RobotsCache::new(true, "evocrawl-test", client());
        for i in 0..1000 {
            assert!(allowed(&cache, &base, &format!("/page/{i}")).await);
        }
    })
    .await;
    eprintln!("cpu for 52,000 rules and 1,000 addresses: {cpu:?}");
    assert!(cpu < Duration::from_millis(LIMIT_52000_MS), "{cpu:?}");
}
/// The defect needs 175 s (debug build, measured); with the limit applied the same run needs 12 s.
const LIMIT_52000_MS: u64 = 90_000;

/// 5,000 rules that count, each a regular expression of 100 bytes of pattern.
fn five_thousand_long_dollar_rules() -> Vec<u8> {
    let mut body = b"User-agent: *\n".to_vec();
    for i in 0..5_000 {
        body.extend_from_slice(format!("Disallow:/{i:04}{}*Q$\n", "ab/".repeat(28)).as_bytes());
    }
    assert!(body.len() < 512 * 1024);
    body
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_address_of_2000_or_65000_bytes_is_tested_against_5000_dollar_rules_in_bounded_time() {
    let server = FixtureServer::new().await;
    serve_robots(&server, five_thousand_long_dollar_rules());
    let base = server.base_url();
    let ((first, per_2000, per_65000), _) = measured(async move {
        let cache = RobotsCache::new(true, "evocrawl-test", client());
        // the first address fetches and parses the file
        let started = thread_cpu();
        assert!(allowed(&cache, &base, "/warm").await);
        let first = thread_cpu() - started;
        let started = thread_cpu();
        for _ in 0..20 {
            assert!(allowed(&cache, &base, &format!("/{}", "z".repeat(2_000))).await);
        }
        let per_2000 = (thread_cpu() - started) / 20;
        let started = thread_cpu();
        for _ in 0..20 {
            assert!(allowed(&cache, &base, &format!("/{}", "z".repeat(65_000))).await);
        }
        (first, per_2000, (thread_cpu() - started) / 20)
    })
    .await;
    eprintln!(
        "first {first:?}, per address of 2000 bytes {per_2000:?}, of 65000 bytes {per_65000:?}"
    );
    assert!(per_2000 < Duration::from_millis(200), "{per_2000:?}");
    assert!(per_65000 < Duration::from_millis(200), "{per_65000:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_address_above_65534_bytes_is_not_tested_and_robots_txt_is_not_even_fetched() {
    let server = FixtureServer::new().await;
    let hits = serve_robots(&server, b"User-agent: *\nDisallow: /\n".to_vec());
    let cache = RobotsCache::new(true, "evocrawl-test", client());
    let base = server.base_url();
    let long = |n: usize| {
        let url = url::Url::parse(&format!("{base}/{}", "z".repeat(n))).unwrap();
        assert_eq!(url.as_str().len(), base.len() + 1 + n);
        url
    };
    // the limit is on the whole address
    let at_limit = long(65_534 - base.len() - 1);
    let above = long(65_535 - base.len());
    assert!(
        cache.allowed(&above).await,
        "an address that cannot be sent is not tested"
    );
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "and nothing is fetched for it"
    );
    assert!(
        !cache.allowed(&at_limit).await,
        "an address of 65,534 bytes is tested"
    );
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_the_first_5000_wildcard_rules_count_and_the_others_are_named_once() {
    let server = FixtureServer::new().await;
    let mut body = b"User-agent: *\n".to_vec();
    for i in 1..=5_100 {
        body.extend_from_slice(format!("Disallow: /r{i}/*\n").as_bytes());
        if i == 2_500 {
            body.extend_from_slice(b"Disallow: /plain-early\n");
        }
    }
    body.extend_from_slice(b"Disallow: /plain-late\nDisallow: /late$\n");
    serve_robots(&server, body);
    let cache = RobotsCache::new(true, "evocrawl-test", client());
    let base = server.base_url();
    let (sink, guard) = capture();
    assert!(!allowed(&cache, &base, "/r1/x").await);
    assert!(
        !allowed(&cache, &base, "/r5000/x").await,
        "the 5000th wildcard rule counts"
    );
    assert!(
        allowed(&cache, &base, "/r5001/x").await,
        "the 5001st is ignored"
    );
    assert!(
        !allowed(&cache, &base, "/late").await,
        "a rule with a `$` counts on its own, so the one after the `*` limit stays"
    );
    assert!(
        !allowed(&cache, &base, "/plain-early").await,
        "a rule without wildcard stays"
    );
    assert!(
        !allowed(&cache, &base, "/plain-late").await,
        "also after the limit"
    );
    drop(guard);
    let log = log_of(&sink);
    let warnings: Vec<&str> = log.lines().filter(|l| l.contains("WARN")).collect();
    assert_eq!(warnings.len(), 1, "{log}");
    assert!(
        warnings[0].contains("ignored=100") && warnings[0].contains("limit=5000"),
        "{log}"
    );
    assert!(
        !log.contains("/r5001") && !log.contains(&base),
        "no text of the file or the target: {log}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_robots_txt_above_the_limit_still_forbids_what_its_first_part_forbids() {
    let server = FixtureServer::new().await;
    let mut body = b"User-agent: *\nDisallow: /private\n".to_vec();
    while body.len() < 512 * 1024 - 12 {
        body.extend_from_slice(b"# padding\n");
    }
    // the limit cuts this line right after `Disallow: /`, which on its own would forbid everything
    body.truncate(512 * 1024 - 12);
    body.extend_from_slice(b"\nDisallow: /public-but-cut\nDisallow: /more\n");
    assert!(body.len() > 512 * 1024);
    let cut_at = body
        .iter()
        .take(512 * 1024)
        .rposition(|b| *b == b'\n')
        .unwrap();
    assert!(
        body[cut_at + 1..].starts_with(b"Disallow: /public"),
        "the test file must cross the limit inside a rule"
    );
    serve_robots(&server, body);
    let cache = RobotsCache::new(true, "evocrawl-test", client());
    let base = server.base_url();
    let (sink, guard) = capture();
    assert!(
        !allowed(&cache, &base, "/private/x").await,
        "the first part applies"
    );
    assert!(
        allowed(&cache, &base, "/public").await,
        "a rule cut by the limit does not apply"
    );
    assert!(allowed(&cache, &base, "/more").await, "nor does the rest");
    drop(guard);
    let log = log_of(&sink);
    let warnings: Vec<&str> = log.lines().filter(|l| l.contains("WARN")).collect();
    assert_eq!(warnings.len(), 1, "{log}");
    assert!(!log.contains("private") && !log.contains(&base), "{log}");
}

// A file with some hundred rules is read exactly as before: the verdicts equal those of a reference
// written here from the rules of robots.txt (longest pattern wins, an allow wins a tie, `*` is any
// run, a trailing `$` anchors the end, everything else is a prefix).

struct Lcg(u64);
impl Lcg {
    fn next(&mut self, n: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        ((self.0 >> 33) as usize) % n
    }
}

/// `pattern` (as written in the rule) against the path and query of an address.
fn reference_matches(pattern: &str, path: &str) -> bool {
    let (body, anchored) = match pattern.strip_suffix('$') {
        Some(b) => (b, true),
        None => (pattern, false),
    };
    fn go(p: &[u8], t: &[u8], anchored: bool) -> bool {
        match p.split_first() {
            None => !anchored || t.is_empty(),
            Some((b'*', rest)) => (0..=t.len()).any(|i| go(rest, &t[i..], anchored)),
            Some((c, rest)) => t.first() == Some(c) && go(rest, &t[1..], anchored),
        }
    }
    go(body.as_bytes(), path.as_bytes(), anchored)
}

struct Rule {
    group: usize,
    allow: bool,
    pattern: String,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_of_some_hundred_rules_gives_the_verdicts_of_the_reference() {
    let pieces = ["a", "b", "ab", "/", "/a", "/b/", "x", "*", "*", "*a", "b*"];
    let mut rng = Lcg(7);
    let mut rules = Vec::new();
    for _ in 0..400 {
        let mut pattern = String::from("/");
        for _ in 0..1 + rng.next(4) {
            pattern.push_str(pieces[rng.next(pieces.len())]);
        }
        if rng.next(3) == 0 {
            pattern.push('$');
        }
        // groups: 0 = another agent, 1 = ours (named), 2 = `*`; ours wins when it is named
        rules.push(Rule {
            group: rng.next(3),
            allow: rng.next(2) == 0,
            pattern,
        });
    }
    // equal lengths, an allow and a disallow of the same pattern, and a rule with a wildcard in the
    // middle that is as long as a plain one
    rules.push(Rule {
        group: 1,
        allow: true,
        pattern: "/tie*".into(),
    });
    rules.push(Rule {
        group: 1,
        allow: false,
        pattern: "/tie*".into(),
    });
    rules.push(Rule {
        group: 1,
        allow: false,
        pattern: "/tied".into(),
    });
    rules.push(Rule {
        group: 1,
        allow: true,
        pattern: "/ti*d".into(),
    });
    let names = ["other-bot", "evocrawl-test", "*"];
    let mut text = String::new();
    for (g, name) in names.iter().enumerate() {
        text.push_str(&format!("User-agent: {name}\n"));
        for r in rules.iter().filter(|r| r.group == g) {
            text.push_str(&format!(
                "{}: {}\n",
                if r.allow { "Allow" } else { "Disallow" },
                r.pattern
            ));
        }
        text.push('\n');
    }
    let server = FixtureServer::new().await;
    serve_robots(&server, text.into_bytes());
    let cache = RobotsCache::new(true, "evocrawl-test", client());
    let base = server.base_url();
    let ours: Vec<&Rule> = rules.iter().filter(|r| r.group == 1).collect();
    let mut paths: Vec<String> = vec![
        "/".into(),
        "/tie".into(),
        "/tied".into(),
        "/tiexd".into(),
        "/ti".into(),
    ];
    for _ in 0..400 {
        let mut path = String::from("/");
        for _ in 0..rng.next(5) {
            path.push_str(pieces[rng.next(7)]);
        }
        paths.push(path);
    }
    let mut disagreements = Vec::new();
    let (mut yes, mut no) = (0, 0);
    for path in &paths {
        let expected = ours
            .iter()
            .filter(|r| reference_matches(&r.pattern, path))
            .max_by_key(|r| (r.pattern.len(), r.allow))
            .is_none_or(|r| r.allow);
        if expected {
            yes += 1
        } else {
            no += 1
        }
        if allowed(&cache, &base, path).await != expected {
            disagreements.push((path.clone(), expected));
        }
    }
    assert!(
        yes > 50 && no > 50,
        "the paths must give both verdicts: {yes} allowed, {no} forbidden"
    );
    assert!(
        disagreements.is_empty(),
        "{} paths differ from the reference: {:?}",
        disagreements.len(),
        &disagreements[..disagreements.len().min(5)]
    );
}

// ── security-v6-17 and -18: the login ────────────────────────────────────────────────────────────

fn form_login(base: &str, password: &str) -> evocrawl::login::FormLogin {
    evocrawl::login::FormLogin {
        login_url: format!("{base}/login"),
        user_field: "user".into(),
        pass_field: "pass".into(),
        username: "alice".into(),
        password: password.into(),
    }
}

fn html(body: String) -> (u16, String, String) {
    (200, "text/html".to_string(), body)
}

/// A server that reads one whole request (the fixture server reads only the first 16 KiB), answers
/// 200 and stores the length of the body.
async fn read_everything_server(received: Arc<AtomicUsize>) -> u16 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let received = received.clone();
            tokio::spawn(async move {
                let mut data = Vec::new();
                let mut buf = vec![0u8; 64 * 1024];
                loop {
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    data.extend_from_slice(&buf[..n]);
                    let Some(head_end) = data.windows(4).position(|w| w == b"\r\n\r\n") else {
                        continue;
                    };
                    let head = String::from_utf8_lossy(&data[..head_end]).to_lowercase();
                    let length: usize = head
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length:"))
                        .and_then(|v| v.trim().parse().ok())
                        .unwrap_or(0);
                    if data.len() >= head_end + 4 + length {
                        received.store(length, Ordering::SeqCst);
                        let _ = stream
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 7\r\n\r\nwelcome")
                            .await;
                        return;
                    }
                }
            });
        }
    });
    port
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_login_form_of_200000_names_costs_little_cpu_time() {
    let server = FixtureServer::new().await;
    let posted = Arc::new(AtomicUsize::new(0));
    let sink_port = read_everything_server(posted.clone()).await;
    let mut page = format!("<form method=post action='http://127.0.0.1:{sink_port}/do'>");
    for i in 0..200_000 {
        page.push_str(&format!("<input name=n{i} value=v>"));
    }
    page.push_str("<input name=user><input type=password name=pass></form>");
    server.register("/login", Arc::new(move |_| html(page.clone())));
    let login = form_login(&server.base_url(), "s3cr3t");
    // the sink is another port than the login's: the operator names it, as with `--scope-host`
    let guard = scoped_guard(&login, sink_port);
    let (got, cpu) = measured(async move {
        evocrawl::login::submit_guarded(&login, &client(), &guard).await.unwrap()
    })
    .await;
    eprintln!("cpu for a form of 200,000 names: {cpu:?}");
    assert!(got, "the login succeeds");
    assert!(
        posted.load(Ordering::SeqCst) > 200_000 * 8,
        "every field is sent"
    );
    assert!(cpu < Duration::from_millis(LIMIT_FORM_MS), "{cpu:?}");
}
/// The defect needs 100 s (debug build, measured).
const LIMIT_FORM_MS: u64 = 25_000;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_repeated_field_name_keeps_its_first_position_with_its_last_value_and_the_credentials_win()
 {
    let server = FixtureServer::new().await;
    server.register(
        "/login",
        Arc::new(|_| {
            html(
                "<form method=post action=/do><input name=a value=1><input name=b value=2>\
                 <input name=a value=3><input name=user value=old><input name=c value=4>\
                 <input type=password name=pass value=old><input name=user value=older></form>"
                    .into(),
            )
        }),
    );
    let body = Arc::new(std::sync::Mutex::new(String::new()));
    let seen = body.clone();
    server.register(
        "/do",
        Arc::new(move |req| {
            *seen.lock().unwrap() = req.body.clone();
            html("welcome".into())
        }),
    );
    let login = form_login(&server.base_url(), "p@ss w");
    assert!(evocrawl::login::submit(&login, &client()).await.unwrap());
    assert_eq!(
        *body.lock().unwrap(),
        "a=3&b=2&user=alice&c=4&pass=p%40ss+w"
    );
}

/// A port that nothing listens on.
fn closed_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

const PASSWORD: &str = "p@ss w/ord&x$1";

/// Nothing of the password, in any spelling, and nothing of the address that carried it.
fn assert_no_password(what: &str, err: &anyhow::Error, port: u16) {
    for text in [format!("{err}"), format!("{err:#}"), format!("{err:?}")] {
        for spelling in [
            PASSWORD,
            "p%40ss+w%2Ford%26x%241",
            "p%40ss%20w%2Ford%26x%241",
            "p%40ss",
        ] {
            assert!(
                !text.contains(spelling),
                "{what}: {spelling:?} is in {text:?}"
            );
        }
        assert!(
            !text.contains(&port.to_string()),
            "{what}: the address of the request is in {text:?}"
        );
    }
    assert!(
        format!("{err:#}").to_lowercase().contains("connect"),
        "{what}: the cause is gone: {err:#}"
    );
}

/// The guard of a login that also trusts `127.0.0.1:port`, the way `--scope-host 127.0.0.1:<port>`
/// widens the origin of the login.
fn scoped_guard(login: &evocrawl::login::FormLogin, port: u16) -> evocrawl::login::LoginGuard {
    evocrawl::login::LoginGuard::new(&login.login_url, &[format!("127.0.0.1:{port}")])
}

/// A server on a port of its own that answers its first request (the login page, with a GET form
/// whose action is on the same port) and then closes its listener: the next connection is refused.
#[cfg(feature = "authvuln")]
async fn login_page_then_closed() -> u16 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            // closed before the answer, so that no later connection can reach it
            drop(listener);
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await;
            let body = get_form_page(port);
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(reply.as_bytes()).await;
            let _ = sock.shutdown().await;
        }
    });
    port
}

fn get_form_page(closed: u16) -> String {
    format!(
        "<form method=get action='http://127.0.0.1:{closed}/go'><input name=user>\
         <input type=password name=pass></form>"
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_login_by_get_does_not_put_the_password_in_the_error_of_submit() {
    let server = FixtureServer::new().await;
    let closed = closed_port();
    server.register("/login", Arc::new(move |_| html(get_form_page(closed))));
    let login = form_login(&server.base_url(), PASSWORD);
    // the closed port is another origin than the login's: named like a `--scope-host`
    let guard = scoped_guard(&login, closed);
    let err = evocrawl::login::submit_guarded(&login, &client(), &guard)
        .await
        .expect_err("the submission cannot connect");
    assert_no_password("submit", &err, closed);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_login_page_that_cannot_be_fetched_names_no_address_in_the_error_of_submit() {
    let closed = closed_port();
    let login = form_login(&format!("http://127.0.0.1:{closed}"), PASSWORD);
    let err = evocrawl::login::submit(&login, &client())
        .await
        .expect_err("the page cannot be fetched");
    assert_no_password("page of submit", &err, closed);
}

#[cfg(feature = "authvuln")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_login_by_get_does_not_put_the_password_in_the_error_of_the_session_fixation_probe()
 {
    // the probe trusts only the origin of the login address (the scan has no `--scope-host`): the
    // form's action is on that origin, whose server is gone after its page
    let own = login_page_then_closed().await;
    let login = form_login(&format!("http://127.0.0.1:{own}"), PASSWORD);
    let err = evocrawl::login::session_fixation_probe(&login)
        .await
        .expect_err("the submission cannot connect");
    assert_no_password("probe", &err, own);
    let closed_page = closed_port();
    let login = form_login(&format!("http://127.0.0.1:{closed_page}"), PASSWORD);
    let err = evocrawl::login::session_fixation_probe(&login)
        .await
        .expect_err("the page cannot be fetched");
    assert_no_password("page of probe", &err, closed_page);
}

// ── crawler-inputs-2: groups, the `$` limit, memory, the conditions that had no test ─────────────

fn warnings_of(sink: &Sink) -> Vec<String> {
    log_of(sink).lines().filter(|l| l.contains("WARN")).map(str::to_string).collect()
}

/// The warnings reach `capture` even when another thread with no subscriber of its own, as a test of
/// this binary without `capture`, reaches their callsites first while the capture lives. The order is
/// forced in a child process that runs this test alone, so that no callsite was reached before.
#[test]
fn a_warning_reaches_capture_when_a_thread_without_a_subscriber_reaches_its_callsite_first() {
    const CHILD: &str = "CRAWLER_INPUTS_CALLSITE_CHILD";
    const NAME: &str = "a_warning_reaches_capture_when_a_thread_without_a_subscriber_reaches_its_callsite_first";
    // two rules of each kind and a limit of one: the warning of each limit once per call
    const BODY: &[u8] = b"User-agent: *\nDisallow: /a*\nDisallow: /b*\nDisallow: /c$\nDisallow: /d$\n";
    if std::env::var_os(CHILD).is_some() {
        let (sink, guard) = capture();
        std::thread::spawn(|| evocrawl::robots::limit_wildcard_rules(BODY, 1, 1).len())
            .join()
            .unwrap();
        evocrawl::robots::limit_wildcard_rules(BODY, 1, 1);
        drop(guard);
        let warnings = warnings_of(&sink);
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert!(warnings[0].contains("`*`") && warnings[1].contains("`$`"), "{warnings:?}");
        return;
    }
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", NAME, "--test-threads=1"])
        .env(CHILD, "1")
        .output()
        .unwrap();
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(out.status.success(), "{text}");
    assert!(text.contains("1 passed"), "the child ran the test: {text}");
}

/// crawler-v1-1: every rule of a group is dropped and the group still ends: the agent lines of the next
/// group must not join it, or the rules of another agent (`badbot`) would apply to us.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_group_whose_rules_were_all_dropped_does_not_join_the_next_group() {
    let mut body = b"User-agent: first\n".to_vec();
    for i in 0..500 {
        body.extend_from_slice(format!("Disallow: /f{i}*$\n").as_bytes());
    }
    body.extend_from_slice(b"User-agent: otherbot\n");
    for i in 0..100 {
        body.extend_from_slice(format!("Disallow: /o{i}*$\n").as_bytes());
    }
    body.extend_from_slice(b"User-agent: *\nDisallow: /*.pdf$\nUser-agent: badbot\nDisallow: /\n");
    let server = FixtureServer::new().await;
    serve_robots(&server, body);
    let cache = RobotsCache::new(true, "evocrawl-test", client());
    let base = server.base_url();
    assert!(allowed(&cache, &base, "/index").await, "the rules of badbot are not ours");
    assert!(allowed(&cache, &base, "/a.pdf").await, "our own rule was ignored by the limit");
}

/// crawler-v1-1: 10,000 random files, each against the library alone, with the rules that the limit
/// leaves out replaced by a rule that no tested path matches: the only difference is those rules.
#[test]
fn random_files_give_the_verdicts_of_the_library_without_the_rules_that_were_left_out() {
    use texting_robots::Robot;
    let mut rng = Lcg(2024);
    let agents = ["other-bot", "evocrawl-test", "*", "bad-bot"];
    let plain = ["/a", "/ab/", "/b", "/x"];
    let star = ["/a*", "/*b", "/a*b", "/*"];
    let dollar = ["/a$", "/ab$", "/*b$", "/a*b$"];
    let paths = ["/", "/a", "/ab/", "/ab", "/b/x", "/axb", "/aab", "/x", "/a/", "/bab", "/abab", "/xa"];
    let (mut dropped_files, mut forbidden, mut allowed_n) = (0, 0, 0);
    for _ in 0..10_000 {
        let (mut actual, mut oracle) = (String::new(), String::new());
        let (mut stars, mut dollars, mut dropped) = (0, 0, false);
        for _ in 0..2 + rng.next(4) {
            // one to three agent lines in a row, then the rules
            for _ in 0..1 + rng.next(3) {
                let line = format!("User-agent: {}\n", agents[rng.next(agents.len())]);
                actual.push_str(&line);
                oracle.push_str(&line);
            }
            for _ in 0..rng.next(8) {
                let verb = if rng.next(2) == 0 { "Allow" } else { "Disallow" };
                let (pattern, kind) = match rng.next(3) {
                    0 => (plain[rng.next(plain.len())], 0),
                    1 => (star[rng.next(star.len())], 1),
                    _ => (dollar[rng.next(dollar.len())], 2),
                };
                let line = format!("{verb}: {pattern}\n");
                actual.push_str(&line);
                let kept = match kind {
                    1 => { stars += 1; stars <= 2 }
                    2 => { dollars += 1; dollars <= 2 }
                    _ => true,
                };
                dropped |= !kept;
                oracle.push_str(if kept { &line } else { "Allow: /never-tested\n" });
            }
        }
        let limited = evocrawl::robots::limit_wildcard_rules(actual.as_bytes(), 2, 2);
        let got = Robot::new("evocrawl-test", &limited).unwrap();
        let want = Robot::new("evocrawl-test", oracle.as_bytes()).unwrap();
        for path in paths {
            let url = format!("http://ex.com{path}");
            assert_eq!(got.allowed(&url), want.allowed(&url), "{path} in {actual:?}");
            if want.allowed(&url) { allowed_n += 1 } else { forbidden += 1 }
        }
        dropped_files += usize::from(dropped);
    }
    assert!(dropped_files > 1_000, "files with a dropped rule: {dropped_files}");
    assert!(forbidden > 10_000 && allowed_n > 10_000, "{forbidden} forbidden, {allowed_n} allowed");
}

/// crawler-v1-2: the 501st rule with a `$` is ignored, a rule with `*` only after it still counts, and
/// the warning names the limit and the number.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_501st_dollar_rule_is_ignored_and_a_star_rule_after_it_counts() {
    let mut body = b"User-agent: *\n".to_vec();
    for i in 1..=502 {
        body.extend_from_slice(format!("Disallow: /d{i}$\n").as_bytes());
    }
    body.extend_from_slice(b"Disallow: /star*\nDisallow: /plain\n");
    let server = FixtureServer::new().await;
    serve_robots(&server, body);
    let cache = RobotsCache::new(true, "evocrawl-test", client());
    let base = server.base_url();
    let (sink, guard) = capture();
    assert!(!allowed(&cache, &base, "/d500").await, "the 500th counts");
    assert!(allowed(&cache, &base, "/d501").await, "the 501st is ignored");
    assert!(allowed(&cache, &base, "/d502").await, "so is the 502nd");
    assert!(!allowed(&cache, &base, "/star-x").await, "a `*` rule after them counts");
    assert!(!allowed(&cache, &base, "/plain").await);
    drop(guard);
    let warnings = warnings_of(&sink);
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(warnings[0].contains("ignored=2") && warnings[0].contains("limit=500") && warnings[0].contains('$'), "{warnings:?}");
    assert!(!warnings[0].contains("/d501") && !warnings[0].contains(&base), "{warnings:?}");
}

/// The file of the review: 5,000 rules of 80 letters and `Q$` (454 KB) and 200 links of 2,000 letters.
/// The peak memory of a child process (so that nothing else in the test run counts) stays below
/// 250 MiB; with 5,000 `$` rules it was 1.3 GiB (release build).
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn five_thousand_dollar_rules_and_200_long_links_stay_below_250_mib_in_a_child_process() {
    const CHILD: &str = "CRAWLER_INPUTS_MEMORY_CHILD";
    if std::env::var_os(CHILD).is_some() {
        let mut body = b"User-agent: *\n".to_vec();
        for _ in 0..5_000 {
            body.extend_from_slice(format!("Disallow:*{}Q$\n", "a".repeat(80)).as_bytes());
        }
        assert!(body.len() > 450_000 && body.len() < 512 * 1024);
        let server = FixtureServer::new().await;
        serve_robots(&server, body);
        let cache = Arc::new(RobotsCache::new(true, "evocrawl-test", client()));
        let base = server.base_url();
        let started = std::time::Instant::now();
        assert!(allowed(&cache, &base, "/warm").await);
        let mut tasks = Vec::new();
        for i in 0..200 {
            let (cache, base) = (cache.clone(), base.clone());
            tasks.push(tokio::spawn(async move {
                allowed(&cache, &base, &format!("/{}{i}", "a".repeat(2_000))).await
            }));
        }
        for t in tasks {
            assert!(t.await.unwrap());
        }
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let peak: u64 = status.lines().find_map(|l| l.strip_prefix("VmHWM:")).unwrap().split_whitespace().next().unwrap().parse().unwrap();
        println!("PEAK_KIB={peak} SECONDS={:.1}", started.elapsed().as_secs_f64());
        return;
    }
    let out = tokio::task::spawn_blocking(|| {
        std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "five_thousand_dollar_rules_and_200_long_links_stay_below_250_mib_in_a_child_process", "--nocapture", "--test-threads=1"])
            .env(CHILD, "1")
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{text}{}", String::from_utf8_lossy(&out.stderr));
    let peak_kib: u64 = text.split("PEAK_KIB=").nth(1).unwrap().split_whitespace().next().unwrap().parse().unwrap();
    eprintln!("child: {}", text.lines().find(|l| l.contains("PEAK_KIB")).unwrap());
    assert!(peak_kib < 250 * 1024, "peak {} MiB", peak_kib / 1024);
}

/// crawler-v1-4: the conditions of the rule filter, one row each (limit 1 for each kind; the second rule
/// of a kind is dropped when `dropped`, and the third line is a rule that must stay).
#[test]
fn the_rule_filter_reads_lines_and_spellings_as_the_parser_does() {
    use evocrawl::robots::limit_wildcard_rules as limit;
    // (what, text with two rules of one kind, the second must be dropped)
    let rows: &[(&str, &[u8])] = &[
        ("a line ends at CR", b"Disallow: /a*\rDisallow: /b*\rDisallow: /keep\r"),
        ("a line ends at LF", b"Disallow: /a*\nDisallow: /b*\nDisallow: /keep\n"),
        ("a line ends at NUL", b"Disallow: /a*\0Disallow: /b*\0Disallow: /keep\0"),
        ("blanks before a rule", b"Disallow: /a*\n   \t Disallow: /b*\nDisallow: /keep\n"),
        ("the spelling diasllow", b"Disallow: /a*\nDiasllow: /b*\nDisallow: /keep\n"),
        ("the spelling dissalow", b"Disallow: /a*\nDissalow: /b*\nDisallow: /keep\n"),
        ("allow", b"Allow: /a*\nAllow: /b*\nDisallow: /keep\n"),
        ("upper case", b"DISALLOW: /a*\nDISALLOW: /b*\nDisallow: /keep\n"),
        ("a dollar rule", b"Disallow: /a$\nDisallow: /b$\nDisallow: /keep\n"),
    ];
    for (what, text) in rows {
        let out = limit(text, 1, 1);
        let out = String::from_utf8_lossy(&out);
        assert!(out.contains("/a"), "{what}: the first rule is kept: {out:?}");
        assert!(!out.contains("/b"), "{what}: the second rule is dropped: {out:?}");
        assert!(out.contains("/keep"), "{what}: a plain rule stays: {out:?}");
    }
    // a `*` after a `#` is a comment, not a wildcard; a `$` and a `*` rule have their own count
    let text = b"Disallow: /a # *\nDisallow: /b # *\nDisallow: /c#$\nDisallow: /d*\nDisallow: /e$\n";
    let out = limit(text, 1, 1);
    assert_eq!(out.as_ref(), text.as_slice(), "no rule here holds a wildcard before its comment, and each kind has room for one");
}

/// crawler-v1-4: a file that is cut at the limit is cut after a CR as well, and a transfer that fails
/// allows everything.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cut_file_ends_at_a_carriage_return_and_a_failed_transfer_allows_everything() {
    // 1. CR line ends only; the limit cuts inside `Disallow: /public`
    let mut body = b"User-agent: *\rDisallow: /private\r".to_vec();
    while body.len() < 512 * 1024 - 12 {
        body.extend_from_slice(b"# padding\r");
    }
    body.truncate(512 * 1024 - 12);
    body.extend_from_slice(b"\rDisallow: /public-but-cut\r");
    let server = FixtureServer::new().await;
    serve_robots(&server, body);
    let cache = RobotsCache::new(true, "evocrawl-test", client());
    let base = server.base_url();
    assert!(!allowed(&cache, &base, "/private").await, "the first part applies");
    assert!(allowed(&cache, &base, "/public").await, "the cut line does not");
    // 2. a transfer that breaks off: all allowed
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let broken = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else { break };
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf).await;
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\nUser-agent: *\nDisallow: /\n").await;
            drop(s); // fewer bytes than announced
        }
    });
    let cache = RobotsCache::new(true, "evocrawl-test", client());
    assert!(allowed(&cache, &broken, "/anything").await, "a transfer that fails allows everything");
}

// ── crawler-v1-4: a GET login form is sent by GET ────────────────────────────────────────────────

/// A server that answers each request by `answer(request line, path)` and records the head of every
/// request. Returns its port and the records.
async fn recording_server(
    answer: impl Fn(&str) -> String + Send + Sync + 'static,
) -> (u16, Arc<std::sync::Mutex<Vec<String>>>) {
    recording_server_on("127.0.0.1", answer).await
}

/// `recording_server` bound to `ip` (another address of the loopback range is another host).
async fn recording_server_on(
    ip: &str,
    answer: impl Fn(&str) -> String + Send + Sync + 'static,
) -> (u16, Arc<std::sync::Mutex<Vec<String>>>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind((ip, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let (records, answer) = (seen.clone(), Arc::new(answer));
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else { break };
            let (records, answer) = (records.clone(), answer.clone());
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16 * 1024];
                let mut n = 0;
                while !buf[..n].windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut buf[n..]).await {
                        Ok(0) | Err(_) => return,
                        Ok(k) => n += k,
                    }
                }
                let head = String::from_utf8_lossy(&buf[..n]).into_owned();
                let reply = answer(&head);
                records.lock().unwrap().push(head);
                let _ = s.write_all(reply.as_bytes()).await;
                let _ = s.shutdown().await;
            });
        }
    });
    (port, seen)
}

fn http_reply(status: &str, extra: &str, body: &str) -> String {
    format!("HTTP/1.1 {status}\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
}

fn get_form_html() -> String {
    "<form method=get action=/do><input name=user><input type=password name=pass></form>".to_string()
}

/// A GET form is really sent by GET (so that the tests of the password in an error test something).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_get_login_form_is_sent_by_get_with_the_fields_in_the_query() {
    let (port, seen) = recording_server(|head| {
        if head.starts_with("GET /login") {
            http_reply("200 OK", "Content-Type: text/html\r\n", &get_form_html())
        } else {
            http_reply("200 OK", "", "ok")
        }
    })
    .await;
    let login = form_login(&format!("http://127.0.0.1:{port}"), "pw1");
    assert!(evocrawl::login::submit(&login, &client()).await.unwrap());
    let seen = seen.lock().unwrap();
    let form = seen.iter().find(|h| h.contains("/do")).expect("the form was sent");
    assert!(form.starts_with("GET /do?"), "{form}");
    assert!(form.lines().next().unwrap().contains("user=alice") && form.lines().next().unwrap().contains("pass=pw1"), "{form}");
}

// ── Referer: the password of a GET login does not travel on in a header ──────────────────────────

fn assert_password_only_in_the_form_request(seen: &[String], other: &[String], password: &str) {
    for head in seen.iter().filter(|h| !h.starts_with("GET /do?")).chain(other.iter()) {
        assert!(!head.contains(password), "a request other than the form carries the password:\n{head}");
    }
    for head in seen.iter().filter(|h| h.starts_with("GET /do?")) {
        for line in head.lines().skip(1) {
            assert!(!line.contains(password), "a header of the form request carries the password: {line}");
        }
    }
}

async fn get_login_with_redirect_to(second_host: bool) {
    let (second_port, second_seen) = recording_server_on("127.0.0.2", |_| http_reply("200 OK", "", "landed")).await;
    let target = if second_host { format!("http://127.0.0.2:{second_port}/landing") } else { "/landing".to_string() };
    let (port, seen) = recording_server(move |head| {
        if head.starts_with("GET /login") {
            http_reply("200 OK", "Content-Type: text/html\r\n", &get_form_html())
        } else if head.starts_with("GET /do?") {
            http_reply("302 Found", &format!("Location: {target}\r\n"), "")
        } else {
            http_reply("200 OK", "", "landed")
        }
    })
    .await;
    let login = form_login(&format!("http://127.0.0.1:{port}"), "S3cretPwXyz");
    let jar = Arc::new(reqwest::cookie::Jar::default());
    let login_client = evocrawl::fetch::build_login_client("ua", Duration::from_secs(10), 10, jar).unwrap();
    assert!(evocrawl::login::submit(&login, &login_client).await.unwrap());
    let seen = seen.lock().unwrap().clone();
    assert!(seen.iter().any(|h| h.starts_with("GET /do?")), "the form was sent");
    let landed = if second_host { second_seen.lock().unwrap().len() } else { seen.iter().filter(|h| h.starts_with("GET /landing")).count() };
    assert_eq!(landed, 1, "the redirect was followed");
    assert_password_only_in_the_form_request(&seen, &second_seen.lock().unwrap(), "S3cretPwXyz");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_a_get_login_that_redirects_on_the_same_host_no_header_carries_the_password() {
    get_login_with_redirect_to(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_a_get_login_that_redirects_to_a_second_host_no_header_carries_the_password() {
    get_login_with_redirect_to(true).await;
}

/// The client of the session-fixation probe does not follow a redirect to another host than the login
/// host (the scan has no `--scope-host`): the second host gets no request at all.
#[cfg(feature = "authvuln")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_session_fixation_probe_does_not_follow_a_redirect_to_a_second_host() {
    let (second_port, second_seen) = recording_server_on("127.0.0.2", |_| http_reply("200 OK", "", "landed")).await;
    let target = format!("http://127.0.0.2:{second_port}/landing");
    let (port, seen) = recording_server(move |head| {
        if head.starts_with("GET /login") {
            http_reply("200 OK", "Content-Type: text/html\r\n", &get_form_html())
        } else if head.starts_with("GET /do?") {
            http_reply("302 Found", &format!("Location: {target}\r\n"), "")
        } else {
            http_reply("200 OK", "", "landed")
        }
    })
    .await;
    let login = form_login(&format!("http://127.0.0.1:{port}"), "S3cretPwXyz");
    let _ = evocrawl::login::session_fixation_probe(&login).await;
    let seen = seen.lock().unwrap().clone();
    assert!(seen.iter().any(|h| h.starts_with("GET /do?")), "the form was sent");
    assert_eq!(second_seen.lock().unwrap().len(), 0, "the redirect to another host was followed");
    assert_password_only_in_the_form_request(&seen, &second_seen.lock().unwrap(), "S3cretPwXyz");
}

// ── crawler-v1-6: an unparseable action ─────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unparseable_form_action_is_not_in_the_error() {
    let server = FixtureServer::new().await;
    server.register(
        "/login",
        Arc::new(|_| html("<form method=post action='http://u:HIDDENVALUE@h:99999/x'><input name=user><input type=password name=pass></form>".into())),
    );
    let login = form_login(&server.base_url(), "pw");
    let err = evocrawl::login::submit(&login, &client()).await.expect_err("the action cannot be parsed");
    for text in [format!("{err}"), format!("{err:#}"), format!("{err:?}")] {
        assert!(!text.contains("HIDDENVALUE") && !text.contains("99999") && !text.contains("u:"), "{text}");
    }
    assert!(format!("{err:#}").contains("unparseable login form action"), "the cause is named: {err:#}");
}
