//! Request safety: the reported curl line is quoted for POSIX shells (security-v6-19), the blocked
//! words and excludes see through percent-encoding (security-v6-20), credentials go only to the
//! scheme and authority of the seed (security-v6-21), and a Digest failure keeps its source error.
//!
//! Offline: in-process fixtures and a stand-in `curl` function for `sh`.

mod common;

use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use url::Url;

use evocrawl::detect::findings::ReproducibleRequest;

// ── security-v6-19: the curl line ────────────────────────────────────────────────────────────────

/// Run `line` with `sh`, `curl` being a function that writes each argument followed by a NUL byte;
/// returns the arguments `sh` read.
fn run_sh(line: &str) -> Vec<String> {
    let script = format!("curl() {{ for a in \"$@\"; do printf '%s\\0' \"$a\"; done; }}\n{line}\n");
    let out = Command::new("sh").arg("-c").arg(script).output().expect("sh");
    assert!(out.status.success(), "sh failed on: {line:?}: {}", String::from_utf8_lossy(&out.stderr));
    let text = String::from_utf8(out.stdout).expect("utf-8 arguments");
    text.strip_suffix('\0').map(|t| t.split('\0').map(str::to_owned).collect()).unwrap_or_default()
}

/// Values a target may put in an address, header or body.
const NASTY: &[&str] = &[
    "x';touch PWNED;'",
    "a'b",
    "line1\nline2",
    "a$(echo INJECTED)b",
    "a`echo INJECTED`b",
    "@/etc/passwd",
    "[1-3]{a,b}",
    "a&b;c|d>e",
    "back\\slash \"dq\" $HOME ~ *",
    "-leading-dash",
    "tab\there",
    "\u{1b}[31mred\u{1b}[0m",
    "cr\rlf",
    "del\u{7f}x",
    "c1\u{9b}x",
    "ünïcode ✓",
];

fn expected(method: &str, url: &str, headers: &[(String, String)], body: Option<&str>) -> Vec<String> {
    let mut want: Vec<String> = vec!["-X".into(), method.into(), "--globoff".into(), url.into()];
    for (k, v) in headers {
        want.push("-H".into());
        want.push(format!("{k}: {v}"));
    }
    if let Some(b) = body {
        want.push("--data-raw".into());
        want.push(b.into());
    }
    want
}

fn no_raw_control(line: &str) {
    for c in line.chars() {
        assert!(!c.is_control() || c == '\n' || c == '\t', "raw control character {:?} in {line:?}", c);
    }
}

fn check(method: &str, url: &str, headers: Vec<(String, String)>, body: Option<String>) {
    let request = ReproducibleRequest::from_redacted(method, url, headers.clone(), body.clone());
    no_raw_control(&request.curl);
    assert_eq!(run_sh(&request.curl), expected(method, url, &headers, body.as_deref()), "line: {}", request.curl);
}

#[test]
fn a_hostile_address_is_one_argument() {
    for value in NASTY {
        check("GET", &format!("http://t.test/{value}"), Vec::new(), None);
        check("GET", value, Vec::new(), None);
    }
}

#[test]
fn a_hostile_header_is_one_argument() {
    for value in NASTY {
        check("GET", "http://t.test/", vec![("X-Trace".into(), (*value).into())], None);
        check("GET", "http://t.test/", vec![(format!("X-{value}"), "v".into())], None);
    }
}

#[test]
fn a_hostile_form_or_json_body_is_one_argument() {
    for value in NASTY {
        check("POST", "http://t.test/", vec![("Content-Type".into(), "application/x-www-form-urlencoded".into())], Some(format!("a={value}&b=2")));
        check("POST", "http://t.test/", vec![("Content-Type".into(), "application/json".into())], Some(format!("{{\"a\":\"{value}\"}}")));
        check("POST", "http://t.test/", Vec::new(), Some((*value).to_owned()));
    }
}

#[test]
fn a_hostile_method_is_one_argument() {
    for value in NASTY {
        check(value, "http://t.test/", Vec::new(), None);
    }
}

/// An ordinary line looks as before, apart from the two options.
#[test]
fn an_ordinary_line_keeps_its_shape() {
    let request = ReproducibleRequest::from_redacted(
        "POST",
        "http://t.test/a?b=1",
        vec![("X-Trace".into(), "ok".into())],
        Some("a=1&b=2".into()),
    );
    assert_eq!(request.curl, "curl -X POST --globoff 'http://t.test/a?b=1' -H 'X-Trace: ok' --data-raw 'a=1&b=2'");
    let get = ReproducibleRequest::from_redacted("GET", "http://t.test/", Vec::new(), None);
    assert_eq!(get.curl, "curl -X GET --globoff 'http://t.test/'");
}

// ── security-v6-20: percent-encoding and the blocked words ───────────────────────────────────────

use evocrawl::destructive::{default_blocklist, is_destructive};
use evocrawl::scope::Scope;

fn u(s: &str) -> Url {
    Url::parse(s).unwrap()
}

#[test]
fn encoded_blocked_words_are_found() {
    let bl = default_blocklist();
    for blocked in [
        "http://a.test/%6cogout",
        "http://a.test/x?action=%64elete",
        "http://a.test/x?action=%44ELETE",
        "http://a.test/%256cogout",
        "http://a.test/%25256cogout",
        "http://a.test/%ff%6cogout",
        "http://a.test/x?q=%ff&action=%64elete",
        "http://a.test/user/%64%65%6c%65%74%65/5",
    ] {
        assert!(is_destructive(&u(blocked), &bl), "{blocked}");
    }
}

/// A word of the user with `/`, a space or an encoded character matches too; `+` is a space in the
/// query only.
#[test]
fn a_blocked_word_with_a_slash_a_space_or_an_encoded_character_matches() {
    let list = |w: &str| vec![w.to_owned()];
    assert!(is_destructive(&u("http://a.test/admin/reset"), &list("admin/reset")));
    assert!(is_destructive(&u("http://a.test/admin%2Freset"), &list("admin/reset")));
    assert!(is_destructive(&u("http://a.test/x?do=wipe+all"), &list("wipe all")));
    assert!(is_destructive(&u("http://a.test/x?do=wipe%20all"), &list("wipe all")));
    assert!(!is_destructive(&u("http://a.test/wipe+all"), &list("wipe all")), "`+` is a plus in the path");
    assert!(is_destructive(&u("http://a.test/x?do=wipe"), &list("%77ipe")));
    assert!(is_destructive(&u("http://a.test/WIPE"), &list("w%69pe")));
}

#[test]
fn ordinary_addresses_pass() {
    let bl = default_blocklist();
    for ok in [
        "http://a.test/products/%31",
        "http://a.test/about",
        "http://a.test/search?q=hello+world",
        "http://a.test/search?q=100%25",
        "http://a.test/a%20b/c",
        "http://a.test/caf%C3%A9",
        "http://logout.a.test/home",
    ] {
        assert!(!is_destructive(&u(ok), &bl), "{ok}");
    }
}

#[test]
fn encoded_excludes_are_found_and_includes_stay() {
    let seed = u("http://a.test/");
    let scope = Scope::new(&seed, &[], &[], &["/admin".to_owned()]);
    assert!(!scope.in_scope(&u("http://a.test/%61dmin")));
    assert!(!scope.in_scope(&u("http://a.test/x/%2561dmin")));
    assert!(!scope.in_scope(&u("http://a.test/%ff/admin")));
    assert!(scope.in_scope(&u("http://a.test/products/%31")));
    let plus = Scope::new(&seed, &[], &[], &["do=wipe all".to_owned()]);
    assert!(!plus.in_scope(&u("http://a.test/x?do=wipe+all")));
    // the includes are compared as they are: an encoded form of the include does not count
    let include = Scope::new(&seed, &[], &["/app/".to_owned()], &[]);
    assert!(include.in_scope(&u("http://a.test/app/page")));
    assert!(!include.in_scope(&u("http://a.test/%61pp/page")));
}

/// Both encoded addresses are refused by the scan gate: nothing is sent and the budget is unchanged.
#[tokio::test]
async fn the_scan_gate_refuses_encoded_blocked_words_without_sending() {
    use evocrawl::detect::candidate::{Candidate, Locus};
    use evocrawl::detect::harness::{Harness, HarnessError, Identity, ScanConfig};
    use evocrawl::ratelimit::HostRateLimiter;

    let server = common::FixtureServer::new().await;
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    server.register_fallback(Arc::new(move |_| {
        counter.fetch_add(1, Ordering::SeqCst);
        (200, "text/html".to_owned(), "ok".to_owned())
    }));
    let seed = u(&server.base_url());
    let budget = Arc::new(AtomicUsize::new(10));
    let config = Arc::new(ScanConfig {
        scope: Scope::new(&seed, &[], &[], &[]),
        allow_destructive: false,
        destructive_blocklist: default_blocklist(),
        rate_limiter: HostRateLimiter::new(0),
        budget: budget.clone(),
        budget_max: 10,
    });
    let harness = Harness { config, identity: Arc::new(Identity::anonymous().unwrap()) };
    for path in ["/%6cogout?q=1", "/page?action=%64elete", "/page?q=1&action=%256Delete"] {
        let candidate = Candidate {
            method: "GET".to_owned(),
            url: format!("{}{path}", server.base_url()),
            locus: Locus::QueryParam("q".to_owned()),
            endpoint_template: "/page?q".to_owned(),
        };
        let err = harness.inject(&candidate, "probe").await.unwrap_err();
        assert!(matches!(err, HarnessError::DestructiveUrl(_)), "{path}: {err}");
    }
    assert_eq!(hits.load(Ordering::SeqCst), 0, "nothing was sent");
    assert_eq!(budget.load(Ordering::SeqCst), 10, "the budget is unchanged");
}

/// The crawl filter does not follow the encoded links and records them.
#[tokio::test]
async fn the_crawl_filter_skips_encoded_blocked_words() {
    use evocrawl::crawl::{CrawlOptions, crawl};
    use std::time::Duration;

    let server = common::FixtureServer::new().await;
    let seen = Arc::new(parking_lot::Mutex::new(Vec::<String>::new()));
    let log = seen.clone();
    let base = server.base_url();
    server.register_fallback(Arc::new(move |req| {
        log.lock().push(format!("{}?{}", req.path, req.query));
        if req.path == "/" {
            (200, "text/html".to_owned(), "<a href='/%6cogout'>a</a><a href='/x?action=%64elete'>b</a><a href='/products/%31'>c</a>".to_owned())
        } else {
            (200, "text/html".to_owned(), "leaf".to_owned())
        }
    }));
    let opts = CrawlOptions {
        concurrency: 2,
        max_depth: 3,
        max_pages: 50,
        crawl_timeout: None,
        request_timeout: Duration::from_secs(5),
        max_redirects: 5,
        scope_hosts: Vec::new(),
        includes: Vec::new(),
        excludes: vec!["/%61dmin".to_owned()],
        rate_per_sec: 0,
        respect_robots: false,
        destructive_filter: true,
        destructive_blocklist: default_blocklist(),
        user_agent: "evocrawl-test/0.1".to_owned(),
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
    };
    let report = crawl(&base, opts).await.unwrap();
    let seen = seen.lock().clone();
    assert!(!seen.iter().any(|s| s.contains("%6cogout") || s.contains("logout") || s.contains("delete") || s.contains("%64elete")), "sent: {seen:?}");
    assert!(seen.iter().any(|s| s.starts_with("/products/%31")), "an ordinary address is still fetched: {seen:?}");
    assert!(report.skipped_destructive.iter().any(|u| u.contains("%6cogout")), "{:?}", report.skipped_destructive);
    assert!(report.skipped_destructive.iter().any(|u| u.contains("%64elete")), "{:?}", report.skipped_destructive);
}

// ── security-v6-21: credentials and the scheme ───────────────────────────────────────────────────

use evocrawl::auth::{Auth, AuthContext, AuthScope, OriginScopedJar, build_jar};

/// A plain-HTTP server that answers once per connection and keeps the head of each request.
async fn head_server() -> (u16, Arc<parking_lot::Mutex<Vec<String>>>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let heads = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let log = heads.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else { return };
            let log = log.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                log.lock().push(String::from_utf8_lossy(&buf[..n]).to_string());
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await;
            });
        }
    });
    (port, heads)
}

fn headers_file_map() -> reqwest::header::HeaderMap {
    let mut map = reqwest::header::HeaderMap::new();
    let mut v = reqwest::header::HeaderValue::from_static("FILEVALUE");
    v.set_sensitive(true);
    map.insert(reqwest::header::HeaderName::from_static("x-from-file"), v);
    map
}

fn identities(seed: &Url) -> Vec<(&'static str, AuthContext)> {
    let scope = AuthScope::new(seed);
    vec![
        ("basic", AuthContext::new(Auth::Basic { user: "u".into(), pass: "BASICPASS".into() }, scope.clone(), headers_file_map(), None)),
        ("bearer", AuthContext::new(Auth::Bearer("BEARERTOKEN".into()), scope.clone(), headers_file_map(), None)),
        ("api-key", AuthContext::new(Auth::ApiKey { header: "X-Api-Key".into(), value: "APIKEYVALUE".into() }, scope, headers_file_map(), None)),
    ]
}

const SECRETS: &[&str] = &["authorization", "x-api-key", "x-from-file"];

fn carries_credentials(head: &str) -> bool {
    let lower = head.to_ascii_lowercase();
    SECRETS.iter().any(|name| lower.contains(&format!("\r\n{name}:")))
}

async fn send_to(ctx: &AuthContext, url: &str, client: &reqwest::Client) {
    let url = u(url);
    let resp = ctx.send(client.get(url.clone()), &url).await.expect("request");
    assert_eq!(resp.status(), 200);
}

async fn client() -> reqwest::Client {
    evocrawl::detect::harness::Identity::anonymous().unwrap().client
}

/// For the seed `https://host:PORT/` the address `http://host:PORT/` has the same host and port, and
/// still gets no credentials; the seed's own scheme does (checked with ws/wss as the scheme pair).
#[tokio::test]
async fn credentials_are_not_sent_over_the_other_scheme() {
    let (port, heads) = head_server().await;
    let http = format!("http://127.0.0.1:{port}/p");
    let client = client().await;
    // https seed, request over http: nothing
    for (label, ctx) in identities(&u(&format!("https://127.0.0.1:{port}/"))) {
        send_to(&ctx, &http, &client).await;
        let head = heads.lock().last().cloned().unwrap();
        assert!(!carries_credentials(&head), "{label} over the other scheme: {head}");
    }
    // wss seed, request over http (ws counts as http): nothing; ws seed, same scheme class: everything
    for (label, ctx) in identities(&u(&format!("wss://127.0.0.1:{port}/"))) {
        send_to(&ctx, &http, &client).await;
        let head = heads.lock().last().cloned().unwrap();
        assert!(!carries_credentials(&head), "{label} wss seed over http: {head}");
    }
    for (label, ctx) in identities(&u(&format!("ws://127.0.0.1:{port}/"))) {
        send_to(&ctx, &http, &client).await;
        let head = heads.lock().last().cloned().unwrap();
        assert!(carries_credentials(&head), "{label} ws seed over http keeps its credentials: {head}");
    }
    // the seed itself, in any case of the host, and with an explicit port
    for (label, ctx) in identities(&u(&format!("HTTP://127.0.0.1:{port}/"))) {
        send_to(&ctx, &http, &client).await;
        let head = heads.lock().last().cloned().unwrap();
        assert!(carries_credentials(&head), "{label} on the seed: {head}");
    }
}

#[test]
fn the_scope_compares_scheme_and_authority() {
    let s = |seed: &str, url: &str| AuthScope::new(&u(seed)).allows(&u(url));
    assert!(s("https://h.test/", "https://h.test/x"));
    assert!(s("https://h.test/", "https://H.TEST:443/x"));
    assert!(s("https://h.test/", "wss://h.test/x"));
    assert!(s("http://h.test/", "ws://h.test:80/x"));
    assert!(s("ws://h.test/", "http://h.test/x"));
    assert!(!s("https://h.test/", "http://h.test:443/x"));
    assert!(!s("https://h.test/", "ws://h.test:443/x"));
    assert!(!s("http://h.test/", "https://h.test:80/x"));
    assert!(!s("http://h.test:8080/", "https://h.test:8080/x"));
    assert!(!s("https://h.test/", "http://h.test/x"));
    assert!(!s("http://h.test/", "ftp://h.test/x"));
}

/// The cookie stays back on the other scheme too, and is sent on the seed.
#[test]
fn the_cookie_stays_back_on_the_other_scheme() {
    use reqwest::cookie::CookieStore as _;
    let jar = build_jar(None, None).unwrap();
    let on_http = u("http://127.0.0.1:8099/");
    jar.lock().unwrap().parse("sid=SESSION; Path=/", &on_http).unwrap();
    let seed_https = OriginScopedJar::new(jar.clone(), AuthScope::new(&u("https://127.0.0.1:8099/")));
    assert!(seed_https.cookies(&on_http).is_none(), "no cookie over the other scheme");
    let seed_http = OriginScopedJar::new(jar, AuthScope::new(&u("http://127.0.0.1:8099/")));
    assert!(seed_http.cookies(&on_http).is_some(), "the seed gets its cookie");
}

// ── Digest: the source error is kept ────────────────────────────────────────────────────────────

/// A Digest request that times out keeps the `reqwest` error as its source, and the shown text is the
/// one it always had (`digest auth failed: <error>`).
#[tokio::test]
async fn a_digest_timeout_is_recognized_by_its_type() {
    use tokio::io::AsyncReadExt;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        // accepts and never answers
        let mut held = Vec::new();
        while let Ok((mut s, _)) = listener.accept().await {
            let mut b = [0u8; 1024];
            let _ = s.read(&mut b).await;
            held.push(s);
        }
    });
    let seed = u(&format!("http://127.0.0.1:{port}/"));
    let ctx = AuthContext::new(Auth::Digest { user: "u".into(), pass: "p".into() }, AuthScope::new(&seed), Default::default(), None);
    let rb = client().await.get(seed.clone()).timeout(std::time::Duration::from_millis(300));
    let err = ctx.send(rb, &seed).await.unwrap_err();
    assert!(err.to_string().starts_with("digest auth failed: "), "{err}");
    assert!(
        err.chain().any(|c| c.downcast_ref::<reqwest::Error>().is_some_and(reqwest::Error::is_timeout)) || err.downcast_ref::<reqwest::Error>().is_some_and(reqwest::Error::is_timeout),
        "a timeout cannot be recognized by its type: {err:?}"
    );
}

// ── the curl line and the redaction of reported credentials ─────────────────────────────────────

/// A reported credential that is split in the curl line by the quoting (`'`) or by a control
/// character, in the address, a header or the body: `curl` does not hold it, not even in two halves,
/// and a finding without a credential keeps its curl line.
#[cfg(feature = "secretscan")]
#[test]
fn a_credential_split_by_the_quoting_does_not_survive_in_the_curl_line() {
    use serde_json::json;
    let (head, tail) = ("ghp_A1b2C3d4E5f6G7h8", "I9j0K1l2M3n4O5p6");
    for (label, glue) in [("quote", "'"), ("control character", "\u{1}")] {
        let value = format!("{head}{tail}");
        let shown = format!("{head}{glue}{tail}");
        // the reported credential is `value`; the request holds it split by `glue` (a control character
        // is dropped by the comparison, a quote is not part of the credential)
        let secret = if glue == "'" { shown.clone() } else { value.clone() };
        let finding = |request: ReproducibleRequest| {
            json!({ "kind": "xss", "severity": "high", "confidence": "firm", "cwe": 79,
                    "endpoint": "http://fixture.invalid/ordinary/{id}", "param": "q", "payload": "x",
                    "evidence": "x", "request": serde_json::to_value(request).unwrap() })
        };
        let build = |url: &str, header: &str, body: &str| ReproducibleRequest::build("GET", url, vec![("X-Trace".into(), header.into())], Some(body.into()));
        let mut report: evocrawl::detect::ScanReport = serde_json::from_value(json!({
            "seed": "http://fixture.invalid/", "stopped_reason": "completed",
            "pages": [], "forms": [], "endpoints": [], "discovered_endpoints": [],
            "secret_findings": [{ "provider": "github", "source_kind": "inline_script",
                "url": "http://fixture.invalid/app.js", "value": secret }],
            "findings": [
                finding(build(&format!("http://fixture.invalid/api/{shown}/1"), "ok", "a=1")),
                finding(build("http://fixture.invalid/ok", &shown, "a=1")),
                finding(build("http://fixture.invalid/ok", "ok", &format!("a={shown}"))),
                finding(build("http://fixture.invalid/ordinary", "ok", "a=1")),
            ],
            "finding_fidelity": []
        }))
        .expect("report");
        report.redact_secret_locations();
        for (i, f) in report.findings.iter().take(3).enumerate() {
            let curl = &f.request.curl;
            assert!(!curl.contains(head) && !curl.contains(tail), "{label}, place {i}: the curl line holds half of the credential: {curl}");
        }
        let ordinary = &report.findings[3].request.curl;
        assert_eq!(ordinary, "curl -X GET --globoff 'http://fixture.invalid/ordinary' -H 'X-Trace: ok' --data-raw 'a=1'", "{label}: a finding without a credential keeps its line");
    }
}

// ── harness helpers: the word test for form fields, the seed's user info ────────────────────────

#[test]
fn has_blocked_word_looks_at_text_and_decodings() {
    use evocrawl::destructive::has_blocked_word;
    let bl = default_blocklist();
    assert!(has_blocked_word("Delete account", &bl));
    assert!(has_blocked_word("%64elete", &bl));
    assert!(has_blocked_word("%2564elete", &bl));
    assert!(has_blocked_word("log+out now", &["log out".to_owned()]));
    assert!(!has_blocked_word("Save", &bl));
    assert!(!has_blocked_word("", &bl));
}

#[test]
fn the_scope_knows_the_user_info_of_the_seed() {
    let with = Scope::new(&u("https://user:pw@h.test:8443/start"), &[], &[], &[]);
    assert!(with.has_seed_user_info(&u("https://user:pw@h.test:8443/other?x=1")));
    assert!(!with.has_seed_user_info(&u("https://user:other@h.test:8443/")), "another password");
    assert!(!with.has_seed_user_info(&u("https://other:pw@h.test:8443/")), "another user");
    assert!(!with.has_seed_user_info(&u("https://h.test:8443/")), "no user info");
    assert!(!with.has_seed_user_info(&u("https://user:pw@other.test:8443/")), "another host");
    assert!(!with.has_seed_user_info(&u("https://user:pw@h.test:9443/")), "another port");
    assert!(!with.has_seed_user_info(&u("http://user:pw@h.test:8443/")), "another scheme");
    let without = Scope::new(&u("http://h.test/"), &[], &[], &[]);
    assert!(without.has_seed_user_info(&u("http://h.test/a")), "no user info on both sides");
    assert!(without.has_seed_user_info(&u("http://h.test:80/a")));
    assert!(!without.has_seed_user_info(&u("http://user:pw@h.test/a")), "the seed has none");
    assert!(!without.has_seed_user_info(&u("http://other.test/a")));
}

#[test]
fn the_debug_output_of_the_scope_holds_no_login_of_the_seed() {
    let scope = Scope::new(&u("https://someuser:S3cretPw@h.test/start"), &["x.test".to_owned()], &[], &[]);
    let text = format!("{scope:?}");
    assert!(!text.contains("S3cretPw") && !text.contains("someuser"), "{text}");
    assert!(text.contains("h.test"), "the origin is still shown: {text}");
}

/// A server that never answers: the time limit is recognized for a bearer token and for a Digest login.
#[cfg(feature = "oast")]
#[tokio::test]
async fn a_time_limit_is_recognized_with_bearer_and_with_digest() {
    use evocrawl::detect::harness::HarnessError;
    use tokio::io::AsyncReadExt;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((mut s, _)) = listener.accept().await {
            let mut b = [0u8; 1024];
            let _ = s.read(&mut b).await;
            held.push(s);
        }
    });
    let seed = u(&format!("http://127.0.0.1:{port}/"));
    let client = client().await;
    for auth in [Auth::Bearer("T".into()), Auth::Digest { user: "u".into(), pass: "p".into() }] {
        let label = auth.state_label();
        let ctx = AuthContext::new(auth, AuthScope::new(&seed), Default::default(), None);
        let rb = client.get(seed.clone()).timeout(std::time::Duration::from_millis(300));
        let err = HarnessError::Request(ctx.send(rb, &seed).await.unwrap_err());
        assert!(err.is_timeout(), "{label}: {err}");
    }
}
