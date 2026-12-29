//! A feature-enabled crawl of one 10 MiB `application/json` response holds at most one body buffer,
//! one decoded string and the scan state per worker, on the HTML/JS ladder path too (SECRET-07,
//! BUILD-40); so does a crawl of one 10 MiB `text/plain` 404 body that is all candidates (the capture
//! branch, SEC-22). This is the only test in this file, and its two cases run one after the other, so
//! that no other test shares the process and moves its peak memory (precedent:
//! `tests/secretscan_json_memory.rs`). The JSON case runs first: it sets the baseline the candidate
//! case must not raise by more than `LIMIT_MIB`, and the unbounded candidate vector of 10 MiB of JWT
//! shapes (about 100 MiB) shows far above it.
#![cfg(all(feature = "secretscan", target_os = "linux"))]

use std::sync::Arc;
use std::time::Duration;

use evocrawl::crawl::{crawl, CrawlOptions};
use evocrawl::report::AttackSurface;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const MAX: usize = 10 * 1024 * 1024;

/// Peak resident set of this process in MiB (`VmHWM`).
fn peak_mib() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find(|l| l.starts_with("VmHWM")).unwrap();
    line.split_whitespace().nth(1).unwrap().parse::<u64>().unwrap() / 1024
}

/// Serves `/` (a link to `/d.json`), `/d.json` (`json`, `application/json`), `/jwt` (`jwt`, a 404
/// `text/plain` body) and `/linked`.
async fn serve(json: Arc<Vec<u8>>, jwt: Arc<Vec<u8>>) -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let (json, jwt) = (json.clone(), jwt.clone());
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
                let (status, ct, body): (u16, &str, &[u8]) = match head.split_whitespace().nth(1).unwrap_or("/") {
                    "/d.json" => (200, "application/json", &json),
                    "/jwt" => (404, "text/plain", &jwt),
                    "/" => (200, "text/html", b"<html><body><a href=\"/d.json\">x</a></body></html>"),
                    _ => (200, "text/html", b"<html></html>"),
                };
                let head = format!("HTTP/1.1 {status} X\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                let _ = async { stream.write_all(head.as_bytes()).await?; stream.write_all(body).await }.await;
                let _ = stream.shutdown().await;
            });
        }
    });
    port
}

fn opts() -> CrawlOptions {
    CrawlOptions {
        concurrency: 1,
        max_depth: 2,
        max_pages: 10,
        crawl_timeout: None,
        request_timeout: Duration::from_secs(60),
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
        relogin_backoff: Duration::from_millis(1),
        relogin_markers: Vec::new(),
        ladder: evocrawl::ladder::LadderConfig::default(),
        evo: None,
        deployment_id: None,
    }
}

#[tokio::test]
async fn crawled_bodies_do_not_hold_more_than_a_body_a_decoded_string_and_the_scan_state() {
    // JSON case: one string of escapes (the walk's scratch grows to its decoded length) after a link
    // the ladder can extract and a credential only the walk can see
    let token = ["ghp", "_", "Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op", "000001"].concat().replacen('p', "\\u0070", 1);
    let mut body = format!(r#"{{"a":"<a href=\"/linked\">x</a>","t":"{token}","big":""#).into_bytes();
    while body.len() < MAX - 16 {
        body.extend_from_slice(b"line\\n");
    }
    body.extend_from_slice(b"\"}");
    assert!(body.len() <= MAX);
    // candidate case: the smallest JWT shape every 8 bytes, 1.3 million candidates for the providers
    let jwt = "eyJ.a.b,".repeat(MAX / 8).into_bytes();
    let port = serve(Arc::new(body), Arc::new(jwt)).await;
    let seed = format!("http://127.0.0.1:{port}/");

    // warm up the pattern sets, the connection pool and the allocator with a crawl of the small pages
    crawl(&format!("{seed}linked"), opts()).await.expect("warm-up crawl");
    let before = peak_mib();
    let report = crawl(&seed, opts()).await.expect("crawl");
    let after = peak_mib();

    let surface = serde_json::to_value(AttackSurface::from_report(&report)).unwrap();
    let findings = surface["secret_findings"].as_array().cloned().unwrap_or_default();
    assert!(findings.iter().any(|f| f["source_kind"] == "api_json"), "the body is still reported as api_json");
    let pages = serde_json::to_string(&surface).unwrap();
    assert!(pages.contains("/linked"), "the ladder still extracts a link from the same response");
    let raised = after - before;
    assert!(raised < LIMIT_MIB, "crawling the body raised peak memory by {raised} MiB");

    let before = peak_mib();
    let report = crawl(&format!("{seed}jwt"), opts()).await.expect("candidate crawl");
    let raised = peak_mib() - before;
    assert!(raised < LIMIT_MIB, "crawling the candidate-dense body raised peak memory by {raised} MiB");
    assert_eq!(serde_json::to_value(&report).unwrap()["secret_coverage"], "partial", "the candidate cap reads as partial");
}

/// One body (10) plus one decoded string (8) and the scan state, with slack; the base commit raised 28.
const LIMIT_MIB: u64 = 24;
