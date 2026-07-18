//! Opt-in self-hosted OAST listener (OAST-03, `oast-listener`, P48).
//!
//! A hand-rolled, **capture-only** collaborator with **no new default-graph crate** (`[RT:M4]`):
//! a DNS responder (tokio UDP — parses the QNAME AND emits a valid A answer) + a minimal HTTP/1.1
//! capture (tokio TCP), modeled on the in-tree fixture-server pattern. It NEVER fetches / forwards /
//! proxies and makes ZERO outbound requests (no HTTP client here — the `src/oast/` carve-out gate
//! confirms it); it records ONLY the tokens the scanner minted. Reads are bounded.
//!
//! In a real deployment the operator delegates `*.<domain>` DNS to the listener's host and points the
//! HTTP capture at port 80; here (net-free tests) callbacks are driven directly at the bound ports.

use std::net::{Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;

use parking_lot::Mutex;
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha8Rng;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::task::JoinHandle;

use super::{Collaborator, Interaction, InteractionProtocol, MintedToken};
use crate::capability::CapabilityStatus;

/// Max bytes read from a single HTTP capture connection (bounded; capture-only).
const MAX_HTTP_BYTES: usize = 8 * 1024;
/// Max bytes read from a single DNS datagram.
const MAX_DNS_BYTES: usize = 512;

/// A self-hosted, capture-only collaborator listening for OOB callbacks on local UDP (DNS) + TCP (HTTP).
pub struct LocalCollaborator {
    domain: String,
    inbox: Arc<Mutex<Vec<Interaction>>>,
    rng: Mutex<ChaCha8Rng>,
    dns_addr: SocketAddr,
    http_addr: SocketAddr,
    tasks: Vec<JoinHandle<()>>,
}

impl LocalCollaborator {
    /// Bind the DNS (UDP) + HTTP (TCP) capture sockets on `bind_ip` (ephemeral ports) for callbacks to
    /// `*.domain`, and spawn the capture tasks. Net-free; the operator wires real DNS delegation.
    pub async fn start(domain: impl Into<String>, bind_ip: Ipv4Addr, seed: u64) -> anyhow::Result<Self> {
        let domain = domain.into();
        let inbox: Arc<Mutex<Vec<Interaction>>> = Arc::new(Mutex::new(Vec::new()));

        let udp = UdpSocket::bind((bind_ip, 0)).await?;
        let dns_addr = udp.local_addr()?;
        let tcp = TcpListener::bind((bind_ip, 0)).await?;
        let http_addr = tcp.local_addr()?;

        let dns_domain = domain.clone();
        let dns_inbox = inbox.clone();
        let dns_task = tokio::spawn(async move {
            let udp = udp;
            let mut buf = [0u8; MAX_DNS_BYTES];
            loop {
                let Ok((n, src)) = udp.recv_from(&mut buf).await else {
                    break;
                };
                let query = &buf[..n];
                if let Some(token) = extract_dns_token(query, &dns_domain) {
                    dns_inbox.lock().push(Interaction {
                        token,
                        protocol: InteractionProtocol::Dns,
                        source: Some(src.to_string()),
                        raw: "dns query".to_string(),
                    });
                }
                // Emit a valid A answer (127.0.0.1) so the resolver completes — capture-only, no fetch.
                if let Some(answer) = build_dns_answer(query, Ipv4Addr::LOCALHOST) {
                    let _ = udp.send_to(&answer, src).await;
                }
            }
        });

        let http_domain = domain.clone();
        let http_inbox = inbox.clone();
        let http_task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, peer)) = tcp.accept().await else {
                    break;
                };
                let domain = http_domain.clone();
                let inbox = http_inbox.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; MAX_HTTP_BYTES];
                    let Ok(n) = stream.read(&mut buf).await else {
                        return;
                    };
                    let raw = String::from_utf8_lossy(&buf[..n]);
                    if let Some(token) = extract_http_token(&raw, &domain) {
                        inbox.lock().push(Interaction {
                            token,
                            protocol: InteractionProtocol::Http,
                            source: Some(peer.to_string()),
                            raw: raw.lines().next().unwrap_or("").chars().take(256).collect(),
                        });
                    }
                    // Respond 200 (capture-only; never fetch/forward/proxy the callback).
                    let _ = stream
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                        .await;
                });
            }
        });

        Ok(Self {
            domain,
            inbox,
            rng: Mutex::new(ChaCha8Rng::seed_from_u64(seed)),
            dns_addr,
            http_addr,
            tasks: vec![dns_task, http_task],
        })
    }

    /// The bound DNS (UDP) capture address (tests send callbacks here).
    pub fn dns_addr(&self) -> SocketAddr {
        self.dns_addr
    }

    /// The bound HTTP (TCP) capture address (tests send callbacks here).
    pub fn http_addr(&self) -> SocketAddr {
        self.http_addr
    }
}

impl Drop for LocalCollaborator {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

/// Extract the correlation token (leftmost label) from a DNS query for `<token>.<domain>`.
fn extract_dns_token(packet: &[u8], domain: &str) -> Option<String> {
    let name = parse_qname(packet)?;
    label_token(&name, domain)
}

/// Parse the QNAME from a DNS query (labels start at offset 12; length-prefixed until a 0 byte).
fn parse_qname(packet: &[u8]) -> Option<String> {
    if packet.len() < 13 {
        return None;
    }
    let mut i = 12;
    let mut labels = Vec::new();
    while i < packet.len() {
        let len = packet[i] as usize;
        if len == 0 {
            break;
        }
        if len >= 0xC0 {
            return None; // compression pointer in a question is unexpected
        }
        i += 1;
        if i + len > packet.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&packet[i..i + len]).to_string());
        i += len;
    }
    if labels.is_empty() {
        None
    } else {
        Some(labels.join("."))
    }
}

/// Build a valid DNS response for `query`: copy it, set QR + RA, ANCOUNT=1, append one A answer.
fn build_dns_answer(query: &[u8], ip: Ipv4Addr) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    let mut resp = query.to_vec();
    resp[2] |= 0x80; // QR = 1 (response)
    resp[3] = (resp[3] & 0x0f) | 0x80; // RA = 1, RCODE = 0
    resp[6] = 0x00; // ANCOUNT high
    resp[7] = 0x01; // ANCOUNT = 1
    // Answer: name pointer to the question (0xC00C), type A, class IN, TTL 60, RDLENGTH 4, RDATA.
    resp.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04]);
    resp.extend_from_slice(&ip.octets());
    Some(resp)
}

/// Extract the token (leftmost Host label) from a raw HTTP/1.1 request for `<token>.<domain>`.
fn extract_http_token(raw: &str, domain: &str) -> Option<String> {
    let host = raw
        .lines()
        .find_map(|l| {
            let l = l.trim();
            let lower = l.to_ascii_lowercase();
            lower
                .strip_prefix("host:")
                .map(|v| v.trim().split(':').next().unwrap_or("").to_string())
        })?;
    label_token(&host, domain)
}

/// The leftmost label of `name` when it is a subdomain of `domain` (or the first label otherwise).
fn label_token(name: &str, domain: &str) -> Option<String> {
    let name = name.trim_end_matches('.');
    let prefix = match name.strip_suffix(domain) {
        Some(p) => p.trim_end_matches('.'),
        None => name,
    };
    let first = prefix.split('.').next()?.trim();
    if first.is_empty() {
        None
    } else {
        Some(first.to_string())
    }
}

impl Collaborator for LocalCollaborator {
    fn domain(&self) -> &str {
        &self.domain
    }

    fn mint(&self) -> MintedToken {
        let nonce: u64 = self.rng.lock().random();
        let token = format!("evo{nonce:016x}");
        let host = format!("{token}.{}", self.domain);
        MintedToken { token, host }
    }

    fn register<'a>(
        &'a self,
    ) -> Pin<Box<dyn std::future::Future<Output = anyhow::Result<()>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }

    fn poll<'a>(
        &'a self,
    ) -> Pin<Box<dyn std::future::Future<Output = anyhow::Result<Vec<Interaction>>> + Send + 'a>>
    {
        Box::pin(async move { Ok(std::mem::take(&mut *self.inbox.lock())) })
    }

    fn deregister<'a>(
        &'a self,
    ) -> Pin<Box<dyn std::future::Future<Output = anyhow::Result<()>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }

    fn status(&self) -> CapabilityStatus {
        CapabilityStatus::Supported
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_qname_and_extracts_token() {
        // A DNS query for "tok123.oast.local": header(12) + labels + 0 + qtype + qclass.
        let mut pkt = vec![0u8; 12];
        for label in ["tok123", "oast", "local"] {
            pkt.push(label.len() as u8);
            pkt.extend_from_slice(label.as_bytes());
        }
        pkt.push(0);
        pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // A, IN
        assert_eq!(parse_qname(&pkt).as_deref(), Some("tok123.oast.local"));
        assert_eq!(extract_dns_token(&pkt, "oast.local").as_deref(), Some("tok123"));
    }

    #[test]
    fn builds_valid_a_answer() {
        let mut query = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        query.extend_from_slice(&[3, b'w', b'w', b'w', 0, 0x00, 0x01, 0x00, 0x01]);
        let ans = build_dns_answer(&query, Ipv4Addr::LOCALHOST).unwrap();
        assert_eq!(ans[2] & 0x80, 0x80, "QR set");
        assert_eq!(&ans[6..8], &[0x00, 0x01], "ANCOUNT = 1");
        assert_eq!(&ans[ans.len() - 4..], &[127, 0, 0, 1], "A RDATA = 127.0.0.1");
    }

    #[test]
    fn extracts_http_host_token() {
        let raw = "GET / HTTP/1.1\r\nHost: abc999.oast.local\r\n\r\n";
        assert_eq!(extract_http_token(raw, "oast.local").as_deref(), Some("abc999"));
    }
}
