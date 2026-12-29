//! SLICE-3: body capture and the JSON walk (SECRET-01, SECRET-07). Every credential is synthetic and
//! built at run time from parts; assertions use fixed messages so a failure never prints a value.
#![cfg(feature = "secretscan")]

mod common;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use evocrawl::crawl::{crawl, CrawlOptions, CrawlReport};
use evocrawl::report::AttackSurface;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const MAX: usize = 10 * 1024 * 1024;

/// A synthetic GitHub-shaped token, distinct for each `n`: `ghp_` + 36 base62 characters.
fn token(n: u32) -> String {
    ["ghp", "_", "Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op", &format!("{n:06}")].concat()
}

/// `token(n)` with its `p` written as the JSON escape `\u0070`.
fn escaped(n: u32) -> String {
    token(n).replacen('p', "\\u0070", 1)
}

enum Route {
    Plain(u16, &'static str, Vec<u8>),
    Chunked(&'static str, Vec<Vec<u8>>),
    /// Headers with `Content-Length: len`, then the connection is held with no body.
    Advertise(&'static str, usize),
    /// A 200 body with these header lines (each ending in `\r\n`).
    Headed(&'static str, Vec<u8>),
}

struct Server {
    port: u16,
    requests: Arc<Mutex<Vec<String>>>,
}

impl Server {
    async fn start<S: Into<String>>(routes: Vec<(S, Route)>) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let routes: Arc<HashMap<String, Route>> = Arc::new(routes.into_iter().map(|(p, r)| (p.into(), r)).collect());
        let requests = Arc::new(Mutex::new(Vec::new()));
        let seen = requests.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let (routes, seen) = (routes.clone(), seen.clone());
                tokio::spawn(async move {
                    let mut head = Vec::new();
                    let mut chunk = [0u8; 2048];
                    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                        match stream.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => head.extend_from_slice(&chunk[..n]),
                        }
                    }
                    let head = String::from_utf8_lossy(&head).into_owned();
                    let path = head.split_whitespace().nth(1).unwrap_or("/").to_owned();
                    seen.lock().unwrap().push(path.clone());
                    // write errors are expected when the client stops reading an oversized body
                    let _ = match routes.get(&path) {
                        Some(Route::Plain(status, ct, body)) => {
                            let head = format!("HTTP/1.1 {status} X\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                            async { stream.write_all(head.as_bytes()).await?; stream.write_all(body).await }.await
                        }
                        Some(Route::Chunked(ct, chunks)) => {
                            let head = format!("HTTP/1.1 200 X\r\nContent-Type: {ct}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n");
                            async {
                                stream.write_all(head.as_bytes()).await?;
                                for part in chunks {
                                    stream.write_all(format!("{:x}\r\n", part.len()).as_bytes()).await?;
                                    stream.write_all(part).await?;
                                    stream.write_all(b"\r\n").await?;
                                }
                                stream.write_all(b"0\r\n\r\n").await
                            }
                            .await
                        }
                        Some(Route::Advertise(ct, len)) => {
                            let head = format!("HTTP/1.1 200 X\r\nContent-Type: {ct}\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n");
                            let sent = stream.write_all(head.as_bytes()).await;
                            tokio::time::sleep(Duration::from_secs(60)).await;
                            sent
                        }
                        Some(Route::Headed(lines, body)) => {
                            let head = format!("HTTP/1.1 200 X\r\n{lines}Content-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                            async { stream.write_all(head.as_bytes()).await?; stream.write_all(body).await }.await
                        }
                        None => stream.write_all(b"HTTP/1.1 404 X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await,
                    };
                    let _ = stream.shutdown().await;
                });
            }
        });
        Self { port, requests }
    }

    fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.port)
    }

    fn was_requested(&self, path: &str) -> bool {
        self.requests.lock().unwrap().iter().any(|p| p == path)
    }
}

fn opts(request_timeout: Duration) -> CrawlOptions {
    CrawlOptions {
        concurrency: 2,
        max_depth: 1,
        max_pages: 100,
        crawl_timeout: None,
        request_timeout,
        max_redirects: 3,
        scope_hosts: Vec::new(),
        includes: Vec::new(),
        excludes: Vec::new(),
        rate_per_sec: 0,
        respect_robots: false,
        destructive_filter: true,
        destructive_blocklist: evocrawl::destructive::default_blocklist(),
        user_agent: "evocrawl-secretscan-test/0.1".to_string(),
        auth: evocrawl::auth::Auth::None,
        cookies_txt: None,
        cookies_json: None,
        headers_file: None,
        relogin_max_attempts: 1,
        relogin_backoff: std::time::Duration::from_millis(1),
        relogin_markers: Vec::new(),
        ladder: evocrawl::ladder::LadderConfig::default(),
        evo: None,
        deployment_id: None,
    }
}

fn index(links: &[&str]) -> Route {
    let anchors: String = links.iter().map(|l| format!("<a href=\"{l}\">x</a>")).collect();
    Route::Plain(200, "text/html", format!("<html><body>{anchors}</body></html>").into_bytes())
}

async fn run<S: Into<String>>(routes: Vec<(S, Route)>) -> (Server, CrawlReport) {
    let server = Server::start(routes).await;
    let report = crawl(&server.url("/"), opts(Duration::from_secs(30))).await.expect("crawl");
    (server, report)
}

/// The scan of a crawl: the scan report as JSON, with the findings of every format reachable.
async fn scan(report: &CrawlReport) -> evocrawl::detect::ScanReport {
    use evocrawl::detect::harness::{Identity, ScanConfig};
    let surface = AttackSurface::from_report(report);
    let seed = url::Url::parse(&report.seed).unwrap();
    let config = Arc::new(ScanConfig {
        scope: evocrawl::scope::Scope::new(&seed, &[], &[], &[]),
        allow_destructive: false,
        destructive_blocklist: vec![],
        rate_limiter: evocrawl::ratelimit::HostRateLimiter::new(0),
        budget: Arc::new(std::sync::atomic::AtomicUsize::new(10)),
        budget_max: 10,
    });
    let identity = Arc::new(Identity::anonymous().unwrap());
    evocrawl::detect::run_scan(surface, evocrawl::detect::DetectorRegistry::default(), config, identity).await.expect("scan")
}

/// `(source_kind, provider, value)` of the surface findings served from `path`.
fn found(report: &CrawlReport, server: &Server, path: &str) -> Vec<(String, String, String)> {
    let url = server.url(path);
    let surface = serde_json::to_value(AttackSurface::from_report(report)).unwrap();
    surface["secret_findings"]
        .as_array()
        .map(|all| {
            all.iter()
                .filter(|f| f["url"] == url.as_str())
                .map(|f| (f["source_kind"].as_str().unwrap().to_owned(), f["provider"].as_str().unwrap().to_owned(), f["value"].as_str().unwrap().to_owned()))
                .collect()
        })
        .unwrap_or_default()
}

fn coverage(report: &CrawlReport) -> Value {
    serde_json::to_value(report).unwrap()["secret_coverage"].clone()
}

#[tokio::test]
async fn a_json_body_is_reported_with_its_kind_and_escaped_tokens_once() {
    let service_account = format!(
        r#"{{"type":"service_account","client_email":"a@b.invalid","private_key_id":"id1","private_key":"{}"}}"#,
        "-----BEGIN PRIVATE KEY-----\\nMAMCAQA=\\n-----END PRIVATE KEY-----\\n"
    );
    let (server, report) = run(vec![
        ("/", index(&["/plain.json", "/escaped.json", "/twice.json", "/account.json"])),
        ("/plain.json", Route::Plain(200, "application/json", format!(r#"{{"k":"{}"}}"#, token(1)).into_bytes())),
        ("/escaped.json", Route::Plain(200, "application/json", format!(r#"{{"k":"{}"}}"#, escaped(2)).into_bytes())),
        // the same token unescaped inside a string that has an escape
        ("/twice.json", Route::Plain(200, "application/json", format!(r#"{{"k":"line\n{}"}}"#, token(3)).into_bytes())),
        ("/account.json", Route::Plain(200, "application/json", service_account.into_bytes())),
    ])
    .await;
    assert_eq!(found(&report, &server, "/plain.json"), [("api_json".into(), "github".into(), token(1))]);
    assert_eq!(found(&report, &server, "/escaped.json"), [("api_json".into(), "github".into(), token(2))], "decoded value, once");
    assert_eq!(found(&report, &server, "/twice.json"), [("api_json".into(), "github".into(), token(3))], "reported once");
    let account = found(&report, &server, "/account.json");
    assert!(account.iter().any(|f| f.1 == "gcp") && account.iter().all(|f| f.1 != "private-key"), "no second private-key finding");
    let scan = serde_json::to_value(scan(&report).await).unwrap();
    assert!(scan["findings"].as_array().unwrap().iter().any(|f| f["kind"] == "secret: exposed"
        && f["payload"] == "github credential in API JSON body"
        && f["endpoint"] == server.url("/plain.json").as_str()));
}

#[tokio::test]
async fn config_and_error_bodies_are_reported_with_their_kind() {
    let page = |n| format!("<script>var k=\"{}\";</script><a href=\"/only-on-404\">x</a>", token(n)).into_bytes();
    let plain = |n| format!("key: {}\n", token(n)).into_bytes();
    let (server, report) = run(vec![
        ("/", index(&["/c.yml", "/app.env", "/err.json", "/missing", "/gone.png", "/ok.png", "/b.js"])),
        ("/c.yml", Route::Plain(200, "text/yaml", plain(11))),
        ("/app.env", Route::Plain(200, "application/octet-stream", plain(12))),
        ("/err.json", Route::Plain(500, "application/json", format!(r#"{{"k":"{}"}}"#, token(13)).into_bytes())),
        ("/missing", Route::Plain(404, "text/html", page(14))),
        ("/gone.png", Route::Plain(404, "image/png", plain(15))),
        ("/ok.png", Route::Plain(200, "image/png", plain(16))),
        ("/b.js", Route::Plain(200, "application/javascript", format!("var k=\"{}\";", token(17)).into_bytes())),
    ])
    .await;
    let kind = |path: &str| found(&report, &server, path).into_iter().map(|f| (f.0, f.2)).collect::<Vec<_>>();
    assert_eq!(kind("/c.yml"), [("config_body".to_owned(), token(11))]);
    assert_eq!(kind("/app.env"), [("config_body".to_owned(), token(12))]);
    assert_eq!(kind("/err.json"), [("api_json".to_owned(), token(13))]);
    assert_eq!(kind("/missing"), [("inline_script".to_owned(), token(14))]);
    assert_eq!(kind("/gone.png"), [("config_body".to_owned(), token(15))]);
    assert!(kind("/ok.png").is_empty(), "a 200 image is not read");
    assert_eq!(kind("/b.js"), [("external_bundle".to_owned(), token(17))]);
    assert!(!server.was_requested("/only-on-404"), "a link on an error page is not followed");
}

#[tokio::test]
async fn nesting_beyond_the_cap_is_not_walked_and_is_partial() {
    let deep = format!("{}\"{}\"{}", "[".repeat(100), escaped(22), "]".repeat(100));
    let body = format!(r#"{{"shallow":{{"k":"{}"}},"deep":{deep}}}"#, escaped(21));
    let (server, report) = run(vec![("/", index(&["/n.json"])), ("/n.json", Route::Plain(200, "application/json", body.into_bytes()))]).await;
    let values: Vec<String> = found(&report, &server, "/n.json").into_iter().map(|f| f.2).collect();
    assert_eq!(values, [token(21)], "the token at depth 2 only");
    assert_eq!(coverage(&report), "partial");
}

#[tokio::test]
async fn a_body_advertised_over_the_limit_is_refused_before_reading() {
    let server = Server::start(vec![
        ("/", index(&["/huge.json", "/ok.json"])),
        ("/huge.json", Route::Advertise("application/json", MAX + 1)),
        ("/ok.json", Route::Plain(200, "application/json", format!(r#"{{"k":"{}"}}"#, token(31)).into_bytes())),
    ])
    .await;
    let started = std::time::Instant::now();
    let report = tokio::time::timeout(Duration::from_secs(20), crawl(&server.url("/"), opts(Duration::from_secs(120))))
        .await
        .expect("the crawl waited for the body")
        .expect("crawl");
    assert!(started.elapsed() < Duration::from_secs(20));
    assert!(found(&report, &server, "/huge.json").is_empty());
    assert_eq!(found(&report, &server, "/ok.json").len(), 1, "a second ordinary page is still reported");
    assert_eq!(coverage(&report), "partial");
}

#[tokio::test]
async fn a_capture_branch_body_advertised_over_the_limit_is_refused_before_reading() {
    // text/plain takes the scan-only capture branch, not the HTML/JS ladder branch
    let server = Server::start(vec![
        ("/", index(&["/huge.txt", "/ok.txt"])),
        ("/huge.txt", Route::Advertise("text/plain", MAX + 1)),
        ("/ok.txt", Route::Plain(200, "text/plain", format!("key: {}\n", token(32)).into_bytes())),
    ])
    .await;
    let report = tokio::time::timeout(Duration::from_secs(20), crawl(&server.url("/"), opts(Duration::from_secs(120))))
        .await
        .expect("the crawl waited for the body")
        .expect("crawl");
    assert!(found(&report, &server, "/huge.txt").is_empty());
    assert_eq!(found(&report, &server, "/ok.txt").len(), 1, "a second ordinary page is still reported");
    assert_eq!(coverage(&report), "partial");
}

fn chunks(total: usize, first: &str, last: &str) -> Vec<Vec<u8>> {
    let mut out = vec![first.as_bytes().to_vec()];
    let mut sent = first.len();
    while sent + 65536 + last.len() < total {
        out.push(vec![b' '; 65536]);
        sent += 65536;
    }
    out.push([vec![b' '; total - sent - last.len()], last.as_bytes().to_vec()].concat());
    out
}

#[tokio::test]
async fn an_unknown_length_body_over_the_limit_is_dropped_and_one_at_the_limit_is_scanned() {
    let (server, report) = run(vec![
        ("/", index(&["/over.txt"])),
        ("/over.txt", Route::Chunked("text/plain", chunks(MAX + 1, &format!("key: {}\n", token(41)), ""))),
    ])
    .await;
    assert!(found(&report, &server, "/over.txt").is_empty(), "no finding from a rejected body");
    assert_eq!(coverage(&report), "partial");

    let (server, report) = run(vec![
        ("/", index(&["/exact.txt"])),
        ("/exact.txt", Route::Chunked("text/plain", chunks(MAX, "start\n", &format!(" {}", token(42))))),
    ])
    .await;
    assert_eq!(found(&report, &server, "/exact.txt").len(), 1);
    assert_eq!(coverage(&report), Value::Null, "complete coverage is not serialized");
    let surface = serde_json::to_value(AttackSurface::from_report(&report)).unwrap();
    assert!(surface["secret_scanned_bodies"].as_u64().unwrap() > 0);
}

#[tokio::test]
async fn limits_count_bytes_and_multibyte_text_keeps_its_exact_value() {
    // exactly MAX bytes of 2-byte characters
    let tail = format!(" {}", token(51));
    let mut exact = "\u{e9}".repeat((MAX - tail.len()) / 2).into_bytes();
    exact.extend_from_slice(tail.as_bytes());
    exact.resize(MAX, b' ');
    // MAX + 1 bytes but under MAX / 2 characters (4-byte characters, one ASCII byte), token first
    let mut wide = format!("{} ", token(52)).into_bytes();
    wide.extend("\u{1f600}".repeat((MAX - wide.len()) / 4).into_bytes());
    wide.resize(MAX + 1, b'a');
    assert!(String::from_utf8_lossy(&wide).chars().count() < MAX / 2);
    // ends inside a multibyte sequence, token before it
    let mut cut = format!("key: {}\n", token(53)).into_bytes();
    cut.extend_from_slice(&[0xe2, 0x82]);
    // beside multibyte characters
    let beside = format!("\u{e9}{}\u{e9}", token(54)).into_bytes();
    let (server, report) = run(vec![
        ("/", index(&["/exact.txt", "/wide.txt", "/cut.txt", "/beside.txt"])),
        ("/exact.txt", Route::Plain(200, "text/plain", exact)),
        ("/wide.txt", Route::Plain(200, "text/plain", wide)),
        ("/cut.txt", Route::Plain(200, "text/plain", cut)),
        ("/beside.txt", Route::Plain(200, "text/plain", beside)),
    ])
    .await;
    let values = |path: &str| found(&report, &server, path).into_iter().map(|f| f.2).collect::<Vec<_>>();
    assert_eq!(values("/exact.txt"), [token(51)]);
    assert!(values("/wide.txt").is_empty(), "rejected by bytes, not characters");
    assert_eq!(values("/cut.txt"), [token(53)]);
    assert_eq!(values("/beside.txt"), [token(54)]);
    assert_eq!(coverage(&report), "partial", "only the rejected body");
}

#[tokio::test]
async fn many_tokens_stay_within_the_budgets_and_every_format_renders_them() {
    const PAGES: u32 = 24;
    const PER_PAGE: u32 = 400;
    let name = |p: u32| format!("/s{p:02}.json");
    let planted = |p: u32, i: u32| token(p * 1000 + i);
    let links: Vec<String> = (0..PAGES).map(name).collect();
    let mut routes = vec![("/".to_owned(), index(&links.iter().map(String::as_str).collect::<Vec<_>>()))];
    for p in 0..PAGES {
        let strings: Vec<String> = (0..PER_PAGE)
            .map(|i| if p == 3 { escaped(p * 1000 + i) } else { planted(p, i) })
            .map(|t| format!("\"{t}\""))
            .collect();
        routes.push((name(p), Route::Plain(200, "application/json", format!("[{}]", strings.join(",")).into_bytes())));
    }
    let (_server, report) = run(routes).await;
    assert_eq!(coverage(&report), "partial");
    let cost = |f: &evocrawl::secretscan::SecretFinding| std::mem::size_of_val(f) + f.provider.len() + f.url.len() + f.value.expose().len();
    let total: usize = report.secret_findings.iter().map(cost).sum();
    assert!(total <= 512 * 1024, "aggregate retention over the limit");
    let mut per_page: HashMap<&str, usize> = HashMap::new();
    for f in &report.secret_findings {
        *per_page.entry(f.url.as_str()).or_default() += cost(f);
    }
    assert!(per_page.values().all(|c| *c <= 32 * 1024), "a page admitted more than its budget");
    let every: std::collections::HashSet<String> = (0..PAGES).flat_map(|p| (0..PER_PAGE).map(move |i| token(p * 1000 + i))).collect();
    assert!(report.secret_findings.iter().all(|f| every.contains(f.value.expose())), "a retained value is not a whole planted token");
    let one = cost(&report.secret_findings[0]);
    assert!(report.secret_findings.len() < (PAGES as usize) * (32 * 1024 / one), "the aggregate budget dropped nothing");

    let scan = scan(&report).await;
    let surface = AttackSurface::from_report(&report);
    let (mut sndjson, mut sc_ndjson) = (Vec::new(), Vec::new());
    surface.write_ndjson(&mut sndjson).unwrap();
    scan.write_ndjson(&mut sc_ndjson).unwrap();
    let sndjson = String::from_utf8(sndjson).unwrap();
    let meta: Value = serde_json::from_str(sndjson.lines().next().unwrap()).unwrap();
    assert!(meta["secret_scanned_bodies"].as_u64().unwrap() > 0, "the surface NDJSON meta carries the scanned count");
    let outputs = [
        serde_json::to_string_pretty(&surface).unwrap(),
        sndjson,
        serde_json::to_string_pretty(&scan).unwrap(),
        String::from_utf8(sc_ndjson).unwrap(),
        serde_json::to_string_pretty(&evocrawl::detect::sarif::to_sarif(&scan)).unwrap(),
    ];
    for (i, text) in outputs.iter().enumerate() {
        assert!(text.len() <= 4 << 20, "output {i} over 4 MiB");
        assert!(report.secret_findings.iter().all(|f| text.contains(f.value.expose())), "output {i} lacks a retained value");
    }
}

/// The scan of a 2xx JSON body (it takes the HTML/JS ladder path) runs off the async executor: with
/// one runtime worker, a ticker task keeps running while a large body is scanned. Compared with the
/// time one direct scan of the same body takes, so the check does not depend on the machine's speed.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn the_scan_of_a_large_2xx_json_body_does_not_block_the_async_executor() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let mut body = b"{\"big\":\"".to_vec();
    while body.len() < 8 << 20 {
        body.extend_from_slice(b"line\\n");
    }
    body.extend_from_slice(b"\"}");
    let started = std::time::Instant::now();
    let _ = evocrawl::secretscan::scan_json_body(&body, "https://fixture.invalid/");
    let scan_time = started.elapsed();
    assert!(scan_time >= Duration::from_millis(200), "the body must take long enough to scan to show a stall");

    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    let ticker = tokio::spawn(async move {
        let mut longest = Duration::ZERO;
        while !flag.load(Ordering::SeqCst) {
            let tick = std::time::Instant::now();
            tokio::time::sleep(Duration::from_millis(5)).await;
            longest = longest.max(tick.elapsed());
        }
        longest
    });
    let (_server, _report) = run(vec![("/", index(&["/big.json"])), ("/big.json", Route::Plain(200, "application/json", body))]).await;
    stop.store(true, Ordering::SeqCst);
    let longest = ticker.await.unwrap();
    assert!(longest < scan_time / 2, "the executor stalled for {longest:?} while a scan of {scan_time:?} ran");
}

fn utf16(mark: bool, text: &str) -> Vec<u8> {
    let mark: &[u8] = if mark { &[0xff, 0xfe] } else { &[] };
    mark.iter().copied().chain(text.encode_utf16().flat_map(u16::to_le_bytes)).collect()
}

#[tokio::test]
async fn a_compressed_or_utf16_body_is_not_counted_as_scanned() {
    // the start of a gzip stream: the crawler decompresses nothing
    let gzip = || vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3, 0xab, 0x56, 0x01, 0x00];
    let page = format!("<script>var k=\"{}\";</script>", token(61));
    for (case, path, route) in [
        ("gzip JSON", "/a.json", Route::Headed("Content-Type: application/json\r\nContent-Encoding: gzip\r\n", gzip())),
        ("gzip text", "/a.txt", Route::Headed("Content-Type: text/plain\r\nContent-Encoding: GZip\r\n", gzip())),
        ("br on a second line", "/b.txt", Route::Headed("Content-Type: text/plain\r\nContent-Encoding: identity\r\nContent-Encoding: aws-chunked, br\r\n", gzip())),
        ("gzip bundle", "/a.js", Route::Headed("Content-Type: application/javascript\r\nContent-Encoding: gzip\r\n", gzip())),
        ("UTF-16 page with a mark", "/marked", Route::Headed("Content-Type: text/html\r\n", utf16(true, &page))),
        ("UTF-16 page by its label", "/labelled", Route::Headed("Content-Type: text/html; charset=\"UTF-16LE\"\r\n", utf16(false, &page))),
        ("UTF-16 text", "/u.txt", Route::Headed("Content-Type: text/plain\r\n", utf16(true, &page))),
    ] {
        let (_server, report) = run(vec![("/", index(&[path])), (path, route)]).await;
        assert_eq!(coverage(&report), "partial", "{case}");
        assert_eq!(report.secret_scanned_bodies, 1, "{case}: only the index page counts");
    }
}

#[tokio::test]
async fn a_body_the_scan_can_read_stays_complete_whatever_its_headers_say() {
    let line = |n| format!("key: {}\n", token(n)).into_bytes();
    let marked: Vec<u8> = [vec![0xef, 0xbb, 0xbf], line(75)].concat();
    let cases = [
        ("/none.txt", "Content-Type: text/plain\r\n", line(71)),
        ("/identity.txt", "Content-Type: text/plain\r\nContent-Encoding: identity\r\n", line(72)),
        ("/empty.txt", "Content-Type: text/plain\r\nContent-Encoding: \r\n", line(73)),
        ("/chunked.txt", "Content-Type: text/plain\r\nContent-Encoding: aws-chunked, utf-8, none\r\n", line(74)),
        ("/mark.txt", "Content-Type: text/plain; charset=utf-16\r\n", marked),
        ("/label.txt", "Content-Type: text/plain; charset=utf-16\r\n", line(76)),
    ];
    let mut routes = vec![("/", index(&cases.each_ref().map(|c| c.0)))];
    routes.extend(cases.iter().map(|(path, head, body)| (*path, Route::Headed(head, body.clone()))));
    let (server, report) = run(routes).await;
    for (n, (path, ..)) in cases.iter().enumerate() {
        let values: Vec<String> = found(&report, &server, path).into_iter().map(|f| f.2).collect();
        assert!(values == [token(71 + n as u32)], "{path}");
    }
    assert_eq!(coverage(&report), Value::Null);
    assert_eq!(report.secret_scanned_bodies, 7);
}

/// A form login, and a `/p` whose first answer is the logged-out page `first` with `headers`; every
/// later one is `then`. The crawl logs in again and requests `/p` once more.
async fn relogin_crawl(
    headers: &'static [(&'static str, &'static str)],
    first: String,
    then: (u16, Vec<(String, String)>, String),
) -> (String, CrawlReport) {
    let server = common::FixtureServer::new().await;
    let page = |body: &str| {
        let body = body.to_owned();
        Arc::new(move |_: &common::FixtureRequest| (200, "text/html".to_owned(), body.clone()))
    };
    server.register("/", page(r#"<a href="/p">p</a>"#));
    server.register("/elsewhere", page("<p>elsewhere</p>"));
    server.register("/session", page("<p>in</p>"));
    server.register("/login", page(r#"<form method="post" action="/session"><input name="username"><input name="password" type="password"></form>"#));
    let asked = std::sync::atomic::AtomicUsize::new(0);
    server.register_raw(
        "/p",
        Arc::new(move |_| {
            if asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst) > 0 {
                return then.clone();
            }
            let mut all = vec![("Content-Type".to_owned(), "text/html".to_owned())];
            all.extend(headers.iter().map(|(k, v)| (k.to_string(), v.to_string())));
            (200, all, first.clone())
        }),
    );
    let base = server.base_url();
    let mut options = opts(Duration::from_secs(30));
    options.auth = evocrawl::auth::Auth::Form(evocrawl::login::FormLogin {
        login_url: format!("{base}/login"),
        user_field: "username".into(),
        pass_field: "password".into(),
        username: "u".into(),
        password: "p".into(),
    });
    options.relogin_markers = vec!["session expired".into()];
    let report = crawl(&format!("{base}/"), options).await.expect("crawl");
    assert_eq!((report.relogin_attempts, report.relogin_succeeded), (1, 1));
    (format!("{base}/p"), report)
}

fn html(status: u16, body: &str) -> (u16, Vec<(String, String)>, String) {
    (status, vec![("Content-Type".to_owned(), "text/html".to_owned())], body.to_owned())
}

/// The values reported for `url`.
fn reported_at(report: &CrawlReport, url: &str) -> Vec<String> {
    report.secret_findings.iter().filter(|f| f.url == url).map(|f| f.value.expose().to_owned()).collect()
}

#[tokio::test]
async fn the_findings_of_a_page_that_triggers_a_relogin_are_kept() {
    let logged_out = format!("<p>session expired</p><p>{}</p>", token(81));
    let redirect = (302, vec![("Location".to_owned(), "/elsewhere".to_owned())], String::new());
    for (case, then, scanned) in [
        ("a page without the credential", html(200, "<p>welcome</p>"), 2),
        ("a redirect", redirect, 3),
        ("the same page again", html(200, &format!("<p>{}</p>", token(81))), 2),
    ] {
        let (url, report) = relogin_crawl(&[], logged_out.clone(), then).await;
        assert!(reported_at(&report, &url) == [token(81)], "{case}: reported once");
        assert!(report.secret_findings.len() == 1 && report.secret_findings[0].locations.is_empty(), "{case}");
        assert_eq!(coverage(&report), Value::Null, "{case}");
        assert_eq!(report.secret_scanned_bodies, scanned, "{case}: an address counts once");
        assert!(!report.secret_literal_incomplete, "{case}");
    }
}

#[tokio::test]
async fn the_limits_of_a_page_that_triggers_a_relogin_are_kept() {
    let welcome = || html(200, "<p>welcome</p>");
    let (_, report) = relogin_crawl(&[], "<p>session expired</p><script>var a = 1;</script>".into(), welcome()).await;
    assert!(report.secret_literal_incomplete, "no walk read the script of the discarded page");
    assert_eq!(coverage(&report), Value::Null);
    let labelled: &[(&str, &str)] = &[("Content-Encoding", "gzip")];
    let (_, report) = relogin_crawl(labelled, "<p>session expired</p>".into(), welcome()).await;
    assert_eq!(coverage(&report), "partial");
    assert_eq!(report.secret_scanned_bodies, 2, "the index page and the retried page");
}
