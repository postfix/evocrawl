//! The harness reads an answer in pieces and stops at the cap (coordinator-4).
//!
//! A raw server writes a chunked answer of 96 MiB. A client that reads in pieces and stops at the
//! 10 MiB cap drops the connection, so the server cannot write much more than the cap plus what
//! the socket buffers hold; a client that collects the whole answer first takes all 96 MiB.
//!
//!   cargo test --test harness_bounds

use std::sync::atomic::AtomicUsize;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;

use evocrawl::detect::candidate::{Candidate, Locus};
use evocrawl::detect::harness::{Harness, Identity, ScanConfig};
use evocrawl::ratelimit::HostRateLimiter;
use evocrawl::scope::Scope;

const TOTAL: usize = 96 * 1024 * 1024;
const PIECE: usize = 64 * 1024;

fn harness_for(base: &str) -> Harness {
    let seed = Url::parse(base).unwrap();
    Harness {
        config: Arc::new(ScanConfig {
            scope: Scope::new(&seed, &[], &[], &[]),
            allow_destructive: false,
            destructive_blocklist: vec![],
            rate_limiter: HostRateLimiter::new(0),
            budget: Arc::new(AtomicUsize::new(100)),
            budget_max: 100,
        }),
        identity: Arc::new(Identity::anonymous().unwrap()),
    }
}

fn candidate(base: &str) -> Candidate {
    Candidate {
        method: "GET".into(),
        url: format!("{base}/x?q=1"),
        locus: Locus::QueryParam("q".into()),
        endpoint_template: format!("{base}/x"),
    }
}

/// Serve one request: `head` as the header block, then `body_pieces` pieces of `PIECE` bytes,
/// chunked when `chunked`. Returns the number of body bytes the server managed to write.
async fn serve_once(listener: TcpListener, head: String, chunked: bool, pieces: usize) -> usize {
    let (mut s, _) = listener.accept().await.unwrap();
    let mut buf = [0u8; 4096];
    let mut seen = Vec::new();
    while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = s.read(&mut buf).await.unwrap_or(0);
        if n == 0 {
            return 0;
        }
        seen.extend_from_slice(&buf[..n]);
    }
    if s.write_all(head.as_bytes()).await.is_err() {
        return 0;
    }
    let piece = vec![b'a'; PIECE];
    let mut written = 0usize;
    for _ in 0..pieces {
        let ok = if chunked {
            let mut out = format!("{PIECE:x}\r\n").into_bytes();
            out.extend_from_slice(&piece);
            out.extend_from_slice(b"\r\n");
            s.write_all(&out).await.is_ok()
        } else {
            s.write_all(&piece).await.is_ok()
        };
        if !ok {
            break;
        }
        written += PIECE;
    }
    let _ = s.shutdown().await;
    written
}

/// An answer far over the cap: the result is the empty body, as before, and the client stops
/// reading at the cap instead of collecting the whole answer.
#[tokio::test]
async fn an_answer_over_the_cap_is_not_collected() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_string();
    let server = tokio::spawn(serve_once(listener, head, true, TOTAL / PIECE));
    let r = harness_for(&base).inject(&candidate(&base), "p").await.unwrap();
    assert_eq!(r.status, 200);
    assert!(r.body.is_empty(), "over the cap: empty body, as before");
    let written = tokio::time::timeout(Duration::from_secs(60), server).await.unwrap().unwrap();
    assert!(written < TOTAL * 2 / 3, "the server wrote {written} of {TOTAL} bytes: the client read to the end");
}

/// An answer under the cap is returned whole.
#[tokio::test]
async fn an_answer_under_the_cap_is_returned() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", PIECE * 4);
    let server = tokio::spawn(serve_once(listener, head, false, 4));
    let r = harness_for(&base).inject(&candidate(&base), "p").await.unwrap();
    assert_eq!(r.body.len(), PIECE * 4);
    let _ = server.await;
}

/// A body that breaks off (fewer bytes than announced): the empty body, as before.
#[tokio::test]
async fn a_body_that_breaks_off_is_empty() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", PIECE * 4);
    let server = tokio::spawn(serve_once(listener, head, false, 1));
    let r = harness_for(&base).inject(&candidate(&base), "p").await.unwrap();
    assert_eq!(r.status, 200);
    assert!(r.body.is_empty(), "broken off: {} bytes", r.body.len());
    let _ = server.await;
}

/// An announced length over the cap: the empty body without reading.
#[tokio::test]
async fn an_announced_length_over_the_cap_is_empty() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", TOTAL);
    let server = tokio::spawn(serve_once(listener, head, false, TOTAL / PIECE));
    let r = harness_for(&base).inject(&candidate(&base), "p").await.unwrap();
    assert!(r.body.is_empty());
    let written = tokio::time::timeout(Duration::from_secs(60), server).await.unwrap().unwrap();
    assert!(written < TOTAL * 2 / 3, "the server wrote {written} bytes");
}
