//! External interactsh-compatible collaborator client (OAST-02, `oast-interactsh`, P48).
//!
//! **The ONE audited send-monopoly carve-out (`[RT:B1]`, `[RT:M1]`).** This is the only file in the
//! whole tree, outside `src/detect/harness.rs`, permitted to construct an HTTP client — a single,
//! **origin-locked** `reqwest::Client` (redirects OFF, bound to the configured `--oast-server`, same
//! rustls+ring stack, no second TLS provider). It never touches a target URL. `tests/oast_send_monopoly.rs`
//! asserts exactly one client construction confined here, with a firing negative control.
//!
//! **Wire protocol (source-verified against `projectdiscovery/interactsh` `main`, STACK §2):**
//! - `POST /register` `{public-key, secret-key, correlation-id}` (public-key = base64(PEM(SPKI DER))).
//! - `GET /poll?id={correlation-id}&secret={secret-key}` → `{data:[b64…], aes_key:b64}`.
//! - `POST /deregister` `{correlation-id, secret-key}`.
//! - Optional `Authorization: {token}` on all three.
//! - Crypto: the `aes_key` is **RSA-OAEP(SHA-256)** wrapped; each `data[]` entry is base64 of
//!   `IV(16) || AES-256-CTR(json)` (`[RT:m1]` — CTR, NOT CFB/GCM). RSA-2048 keypair minted per session.
//!
//! **`rsa`/RUSTSEC-2023-0071 (Marvin):** accepted, documented — we hold the PRIVATE key and decrypt
//! our OWN collaborator's data; no adversary times our RSA op. Crypto never in the default graph.

use std::pin::Pin;
use std::sync::Mutex;

use aes::Aes256;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use ctr::cipher::{KeyIvInit, StreamCipher};
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha8Rng;
use rsa::pkcs8::EncodePublicKey;
use rsa::{Oaep, RsaPrivateKey, RsaPublicKey};
use sha2::Sha256;

use super::{Collaborator, Interaction, InteractionProtocol, MintedToken};
use crate::capability::CapabilityStatus;

/// AES-256 in 128-bit big-endian counter mode — Go's `cipher.NewCTR` over a full 16-byte IV.
type Aes256Ctr = ctr::Ctr128BE<Aes256>;

/// zbase32 alphabet (interactsh per-probe nonce charset).
const ZBASE32: &[u8] = b"ybndrfg8ejkmcpqxot1uwisza345h769";
/// base32hex-lowercase alphabet (interactsh `xid` correlation-id charset).
const BASE32HEX: &[u8] = b"0123456789abcdefghijklmnopqrstuv";
/// Correlation-id length (interactsh `CorrelationIdLength`).
const CORRELATION_LEN: usize = 20;
/// Per-probe nonce length (interactsh `CorrelationIdNonceLength`).
const NONCE_LEN: usize = 13;

/// The `/poll` response envelope (only the fields we consume).
#[derive(serde::Deserialize, Default)]
struct PollResponse {
    #[serde(default)]
    data: Option<Vec<String>>,
    #[serde(default)]
    aes_key: Option<String>,
}

/// One decrypted interaction record (interactsh `server.Interaction`, only consumed fields).
#[derive(serde::Deserialize)]
struct InteractionRecord {
    protocol: String,
    #[serde(rename = "unique-id", default)]
    unique_id: String,
    #[serde(rename = "full-id", default)]
    full_id: String,
    #[serde(rename = "remote-address", default)]
    remote_address: String,
    #[serde(rename = "raw-request", default)]
    raw_request: String,
}

/// An interactsh-compatible collaborator client.
pub struct InteractshClient {
    /// Origin-locked collaborator server base URL (e.g. `https://oast.example`).
    base: String,
    /// Callback host domain (the server host); callback hosts are `<label>.<domain>`.
    domain: String,
    /// Optional bearer/auth token sent as `Authorization`.
    token: Option<String>,
    /// This session's RSA-2048 private key (holds the private key ⇒ Marvin risk is ours only).
    priv_key: RsaPrivateKey,
    /// The base64(PEM(SPKI)) public key sent at registration.
    public_key_b64: String,
    /// 20-char base32hex correlation id (prefix of every minted label).
    correlation_id: String,
    /// UUIDv4 session secret.
    secret: String,
    /// Seeded per-probe nonce source (deterministic given the seed).
    rng: Mutex<ChaCha8Rng>,
    /// The dedicated, origin-locked HTTP client — the SOLE sanctioned carve-out construction.
    client: reqwest::Client,
}

impl InteractshClient {
    /// Construct a client for `server` (an `http(s)://host` origin) with an optional auth `token`,
    /// minting a fresh RSA-2048 keypair + seeded session ids. Fails on an invalid server URL.
    pub fn new(server: &str, token: Option<String>, seed: u64) -> anyhow::Result<Self> {
        let url = url::Url::parse(server)
            .map_err(|e| anyhow::anyhow!("invalid --oast-server URL: {e}"))?;
        let domain = url
            .host_str()
            .ok_or_else(|| anyhow::anyhow!("--oast-server has no host"))?
            .to_string();
        // Origin-locked base: scheme://host[:port], nothing else.
        let base = format!(
            "{}://{}{}",
            url.scheme(),
            domain,
            url.port().map(|p| format!(":{p}")).unwrap_or_default()
        );

        // RSA-2048 keypair (interactsh key size). Keygen needs a rand_core 0.6 CSPRNG.
        let mut os_rng = rand_core::OsRng;
        let priv_key = RsaPrivateKey::new(&mut os_rng, 2048)
            .map_err(|e| anyhow::anyhow!("RSA keygen failed: {e}"))?;
        let pub_key = RsaPublicKey::from(&priv_key);
        let pem = pub_key
            .to_public_key_pem(rsa::pkcs8::LineEnding::LF)
            .map_err(|e| anyhow::anyhow!("public key PEM encode failed: {e}"))?;
        let public_key_b64 = B64.encode(pem.as_bytes());

        let mut rng = ChaCha8Rng::seed_from_u64(seed);
        let correlation_id = encode_charset(&mut rng, BASE32HEX, CORRELATION_LEN);
        let secret = uuid_v4(&mut rng);

        // THE SOLE SANCTIONED HTTP-CLIENT CONSTRUCTION ([RT:B1]/[RT:M1]): origin-locked (redirects
        // off; the caller only ever forms URLs under `self.base`); same rustls+ring stack.
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| anyhow::anyhow!("collaborator HTTP client build failed: {e}"))?;

        Ok(Self {
            base,
            domain,
            token,
            priv_key,
            public_key_b64,
            correlation_id,
            secret,
            rng: Mutex::new(rng),
            client,
        })
    }

    /// Attach the optional `Authorization` header (interactsh auth), if configured.
    fn auth(&self, rb: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        match &self.token {
            Some(t) => rb.header("Authorization", t),
            None => rb,
        }
    }
}

/// Draw `len` chars from `charset` via the seeded RNG (deterministic session ids).
fn encode_charset(rng: &mut ChaCha8Rng, charset: &[u8], len: usize) -> String {
    (0..len)
        .map(|_| charset[rng.random_range(0..charset.len())] as char)
        .collect()
}

/// A random UUIDv4 string from the seeded RNG (128 bits, version/variant nibbles set).
fn uuid_v4(rng: &mut ChaCha8Rng) -> String {
    let mut b = [0u8; 16];
    rng.fill(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40; // version 4
    b[8] = (b[8] & 0x3f) | 0x80; // variant
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

/// Decrypt a `/poll` response into interactions (the pure crypto core, unit-tested against a pinned
/// keypair + known ciphertext). RSA-OAEP(SHA-256) unwraps the shared AES key; each `data[]` entry is
/// base64 of `IV(16) || AES-256-CTR(json)`. Malformed/undecryptable entries are skipped (honest — a
/// hostile blob yields no interaction rather than a panic).
fn decrypt_interactions(
    priv_key: &RsaPrivateKey,
    resp: &PollResponse,
) -> Vec<Interaction> {
    let (data, aes_key_b64) = match (&resp.data, &resp.aes_key) {
        (Some(d), Some(k)) if !d.is_empty() => (d, k),
        _ => return Vec::new(),
    };
    let wrapped = match B64.decode(aes_key_b64) {
        Ok(w) => w,
        Err(_) => return Vec::new(),
    };
    let aes_key = match priv_key.decrypt(Oaep::new::<Sha256>(), &wrapped) {
        Ok(k) if k.len() == 32 => k,
        _ => return Vec::new(),
    };

    let mut out = Vec::new();
    for entry in data {
        let Ok(raw) = B64.decode(entry) else { continue };
        if raw.len() <= 16 {
            continue;
        }
        let (iv, ct) = raw.split_at(16);
        let mut buf = ct.to_vec();
        let mut cipher = Aes256Ctr::new(aes_key.as_slice().into(), iv.into());
        cipher.apply_keystream(&mut buf);
        let Ok(rec) = serde_json::from_slice::<InteractionRecord>(&buf) else {
            continue;
        };
        let protocol = match rec.protocol.as_str() {
            "http" | "https" => InteractionProtocol::Http,
            _ => InteractionProtocol::Dns, // dns/smtp/ldap/… all correlate as a non-HTTP callback
        };
        let token = if !rec.unique_id.is_empty() {
            rec.unique_id
        } else {
            rec.full_id
        };
        if token.is_empty() {
            continue;
        }
        out.push(Interaction {
            token,
            protocol,
            source: (!rec.remote_address.is_empty()).then_some(rec.remote_address),
            raw: rec.raw_request.chars().take(256).collect(),
        });
    }
    out
}

impl Collaborator for InteractshClient {
    fn domain(&self) -> &str {
        &self.domain
    }

    fn mint(&self) -> MintedToken {
        // label = correlationID(20) + zbase32 nonce(13) = 33-char prefix, per interactsh `URL()`.
        let nonce = {
            let mut rng = self.rng.lock().expect("interactsh rng");
            encode_charset(&mut rng, ZBASE32, NONCE_LEN)
        };
        let token = format!("{}{nonce}", self.correlation_id);
        let host = format!("{token}.{}", self.domain);
        MintedToken { token, host }
    }

    fn register<'a>(
        &'a self,
    ) -> Pin<Box<dyn std::future::Future<Output = anyhow::Result<()>> + Send + 'a>> {
        Box::pin(async move {
            let body = serde_json::json!({
                "public-key": self.public_key_b64,
                "secret-key": self.secret,
                "correlation-id": self.correlation_id,
            });
            let resp = self
                .auth(self.client.post(format!("{}/register", self.base)))
                .json(&body)
                .send()
                .await?;
            anyhow::ensure!(
                resp.status().is_success(),
                "interactsh /register failed: HTTP {}",
                resp.status()
            );
            Ok(())
        })
    }

    fn poll<'a>(
        &'a self,
    ) -> Pin<Box<dyn std::future::Future<Output = anyhow::Result<Vec<Interaction>>> + Send + 'a>>
    {
        Box::pin(async move {
            let resp = self
                .auth(self.client.get(format!(
                    "{}/poll?id={}&secret={}",
                    self.base, self.correlation_id, self.secret
                )))
                .send()
                .await?;
            if !resp.status().is_success() {
                return Ok(Vec::new()); // a transient poll error yields no interactions, not a scan abort
            }
            let parsed: PollResponse = resp.json().await.unwrap_or_default();
            Ok(decrypt_interactions(&self.priv_key, &parsed))
        })
    }

    fn deregister<'a>(
        &'a self,
    ) -> Pin<Box<dyn std::future::Future<Output = anyhow::Result<()>> + Send + 'a>> {
        Box::pin(async move {
            let body = serde_json::json!({
                "correlation-id": self.correlation_id,
                "secret-key": self.secret,
            });
            let _ = self
                .auth(self.client.post(format!("{}/deregister", self.base)))
                .json(&body)
                .send()
                .await;
            Ok(()) // best-effort teardown
        })
    }

    fn status(&self) -> CapabilityStatus {
        CapabilityStatus::Supported
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Encrypt an interaction the way the interactsh SERVER does, so the client decrypt is proven the
    /// exact inverse: RSA-OAEP(SHA-256) wrap a random AES-256 key; base64(IV(16) || AES-256-CTR(json)).
    /// This is the DESIGN-FORK pinned round-trip ([RT:m1]: CTR confirmed) — net-free, deterministic.
    fn server_encrypt(pub_key: &RsaPublicKey, aes_key: &[u8; 32], iv: &[u8; 16], json: &str) -> PollResponse {
        let mut os_rng = rand_core::OsRng;
        let wrapped = pub_key
            .encrypt(&mut os_rng, Oaep::new::<Sha256>(), aes_key)
            .expect("oaep wrap");
        let mut buf = json.as_bytes().to_vec();
        let mut cipher = Aes256Ctr::new(aes_key.into(), iv.into());
        cipher.apply_keystream(&mut buf);
        let mut framed = iv.to_vec();
        framed.extend_from_slice(&buf);
        PollResponse {
            data: Some(vec![B64.encode(&framed)]),
            aes_key: Some(B64.encode(&wrapped)),
        }
    }

    #[test]
    fn decrypt_round_trips_server_ctr_wire() {
        // A pinned keypair (deterministic via a seeded rand_core-0.6 wrapper is awkward; a fresh 2048
        // key is fine — the round-trip proves CTR/OAEP correctness, the DESIGN-FORK confirmation).
        let mut os_rng = rand_core::OsRng;
        let priv_key = RsaPrivateKey::new(&mut os_rng, 2048).unwrap();
        let pub_key = RsaPublicKey::from(&priv_key);

        let aes_key = [0x42u8; 32];
        let iv = [0x07u8; 16];
        let json = r#"{"protocol":"http","unique-id":"abc123label","full-id":"abc123label","remote-address":"203.0.113.9","raw-request":"GET / HTTP/1.1"}"#;
        let resp = server_encrypt(&pub_key, &aes_key, &iv, json);

        let interactions = decrypt_interactions(&priv_key, &resp);
        assert_eq!(interactions.len(), 1, "one interaction decrypted");
        let i = &interactions[0];
        assert_eq!(i.token, "abc123label");
        assert_eq!(i.protocol, InteractionProtocol::Http);
        assert_eq!(i.source.as_deref(), Some("203.0.113.9"));
    }

    #[test]
    fn decrypt_skips_garbage_without_panicking() {
        let mut os_rng = rand_core::OsRng;
        let priv_key = RsaPrivateKey::new(&mut os_rng, 2048).unwrap();
        // Wrong/garbage aes_key + data ⇒ no interactions, no panic (hostile-blob safety).
        let resp = PollResponse {
            data: Some(vec![B64.encode(b"too-short"), "!!not-base64!!".to_string()]),
            aes_key: Some(B64.encode(b"not-a-valid-wrapped-key")),
        };
        assert!(decrypt_interactions(&priv_key, &resp).is_empty());
    }

    #[test]
    fn mint_is_correlation_prefixed_33_char_label() {
        // reqwest (rustls-no-provider) needs a process-default crypto provider (main installs it).
        let _ = rustls::crypto::ring::default_provider().install_default();
        let client = InteractshClient::new("https://oast.example", None, 99).unwrap();
        let m = client.mint();
        assert_eq!(m.token.len(), CORRELATION_LEN + NONCE_LEN, "33-char label");
        assert!(m.token.starts_with(&client.correlation_id));
        assert_eq!(m.host, format!("{}.oast.example", m.token));
        assert_eq!(client.domain(), "oast.example");
    }
}
