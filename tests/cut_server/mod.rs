//! A raw HTTP server whose answers can be CUT OFF: the header says 200 and announces a body larger than
//! the cap, then the connection closes, so the harness reports `BodyEnd::TooLarge` and an empty body.
//! Included with `#[path = "cut_server/mod.rs"] mod cut_server;` by the tests of the detectors that
//! read bodies (detector-truth-4, point 5).
#![allow(dead_code)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// One request as the script sees it. `post_idx` counts the non-GET requests so far.
pub struct Req {
    pub method: String,
    pub path: String,
    pub query: String,
    pub body: String,
    pub post_idx: usize,
}

pub enum Resp {
    /// A whole answer.
    Whole(u16, String),
    /// The status, then a body that is announced larger than the cap and never comes.
    Cut(u16),
    /// The connection closes with no answer.
    Silent,
}

pub fn whole(body: &str) -> Resp {
    Resp::Whole(200, body.to_string())
}

/// Serve `script` on a free port; returns the base url (`http://127.0.0.1:port`).
pub async fn spawn(script: impl Fn(&Req) -> Resp + Send + Sync + 'static) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let script = Arc::new(script);
    let posts = Arc::new(AtomicUsize::new(0));
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else { break };
            let (script, posts) = (script.clone(), posts.clone());
            tokio::spawn(async move {
                let mut seen = Vec::new();
                let mut buf = [0u8; 8192];
                let end = loop {
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    seen.extend_from_slice(&buf[..n]);
                    if let Some(p) = seen.windows(4).position(|w| w == b"\r\n\r\n") {
                        break p + 4;
                    }
                };
                let head = String::from_utf8_lossy(&seen[..end]).to_string();
                let want: usize = head
                    .lines()
                    .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse().unwrap_or(0)))
                    .unwrap_or(0);
                while seen.len() < end + want {
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    seen.extend_from_slice(&buf[..n]);
                }
                let line = head.lines().next().unwrap_or("").to_string();
                let mut it = line.split_whitespace();
                let method = it.next().unwrap_or("").to_string();
                let target = it.next().unwrap_or("").to_string();
                let (path, query) = target.split_once('?').map(|(p, q)| (p.to_string(), q.to_string())).unwrap_or((target.clone(), String::new()));
                let post_idx = if method == "GET" { 0 } else { posts.fetch_add(1, Ordering::SeqCst) };
                let req = Req { method, path, query, body: String::from_utf8_lossy(&seen[end.min(seen.len())..]).to_string(), post_idx };
                match script(&req) {
                    Resp::Whole(status, body) => {
                        let head = format!("HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                        let _ = s.write_all(head.as_bytes()).await;
                        let _ = s.write_all(body.as_bytes()).await;
                    }
                    Resp::Cut(status) => {
                        let big = 11 * 1024 * 1024;
                        let head = format!("HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {big}\r\nConnection: close\r\n\r\n");
                        let _ = s.write_all(head.as_bytes()).await;
                    }
                    Resp::Silent => {}
                }
                let _ = s.shutdown().await;
            });
        }
    });
    base
}
