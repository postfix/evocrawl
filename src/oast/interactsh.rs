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
use std::sync::atomic::{AtomicUsize, Ordering};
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

/// Limits on one request to the collaborator (register, poll, deregister). `CONNECT_TIMEOUT` ends a
/// connection attempt that takes longer. `REQUEST_TIMEOUT` is the total for the request, from its start
/// until the last byte of the body: it stops a server that never answers, stalls in the body or sends one
/// byte every few seconds. There is no separate limit for silence: reqwest's `read_timeout` also runs from
/// the start of the request until the headers arrive, and a server needs time to prepare its answer; it
/// hands each entry out once, so giving up early would lose them. The cost is that a dead server holds one
/// request for the full 60 s, which the bound below already counts. 60 s still lets a slow but working link
/// deliver an answer near `MAX_POLL_BYTES` (64 MiB needs about 9 Mbit/s).
/// The drain is bounded by them: at most `rounds * (REQUEST_TIMEOUT + interval)`, 3 * (60 s + 2 s) = 186 s
/// with the default settings, and one more `REQUEST_TIMEOUT` for the registration before the scan.
const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
const REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);
/// Largest poll answer that is read. The server hands each interaction out once, so an answer above the
/// limit loses all of them: the limit has to stay far above any real answer. An entry holds the whole
/// request and response of the callback (`raw-request`, `raw-response`), and a target can post a large
/// body to the collaborator, so entries of hundreds of KB and thousands of them are real; 64 MiB is
/// beyond that, and the work it allows (decoding and AES over the answer) is cheap and measured, see
/// `measure_the_largest_answers`.
const MAX_POLL_BYTES: usize = 64 * 1024 * 1024;
/// Most entries of one answer that are kept while it is deserialized; the rest are counted as skipped. An
/// entry that can match is at least 64 bytes (a 16-byte IV and a record with a 33-character token, in
/// base64), so a `MAX_POLL_BYTES` answer holds at most this many; more can only be shorter, unreadable
/// entries. Without it, 64 MiB of one-character entries cost 792 MiB (measured).
const MAX_ENTRIES: usize = 1_048_576;

/// The `/poll` response envelope (only the fields we consume).
#[derive(Default)]
struct PollResponse {
    data: Option<Vec<String>>,
    aes_key: Option<String>,
    /// Entries past `MAX_ENTRIES` that were counted, not kept.
    beyond: usize,
}

/// The same read straight from the answer, telling a field that is missing (`None`) from one that is
/// `null` (`Some(None)`): an answer with neither field is not a poll answer.
#[derive(serde::Deserialize)]
struct RawPollResponse {
    #[serde(default, deserialize_with = "present")]
    data: Option<Option<EntryList>>,
    #[serde(default, deserialize_with = "present")]
    aes_key: Option<Option<String>>,
}

/// The `data` array, kept up to `MAX_ENTRIES` entries; the rest are read without being stored.
struct EntryList {
    entries: Vec<String>,
    beyond: usize,
}

impl<'de> serde::Deserialize<'de> for EntryList {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = EntryList;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an array of strings")
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<EntryList, A::Error> {
                let mut list = EntryList { entries: Vec::new(), beyond: 0 };
                while list.entries.len() < MAX_ENTRIES {
                    match seq.next_element::<String>()? {
                        Some(entry) => list.entries.push(entry),
                        None => return Ok(list),
                    }
                }
                while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {
                    list.beyond += 1;
                }
                Ok(list)
            }
        }
        d.deserialize_seq(Visitor)
    }
}

fn present<'de, D, T>(d: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    <Option<T> as serde::Deserialize>::deserialize(d).map(Some)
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
    /// Entries of poll answers that could not be read (reported through `Collaborator::undecodable`).
    skipped: AtomicUsize,
}

impl InteractshClient {
    /// Construct a client for `server` (an `http(s)://host` origin) with an optional auth `token`,
    /// minting a fresh RSA-2048 keypair + seeded session ids. Fails on an invalid server URL.
    pub fn new(server: &str, token: Option<String>, seed: u64) -> anyhow::Result<Self> {
        Self::with_limits(server, token, seed, CONNECT_TIMEOUT, REQUEST_TIMEOUT)
    }

    /// `new` with the time limits of one request to the collaborator (settable so a test need not wait
    /// for the real ones): `connect` for connecting, `total` for the whole request.
    #[doc(hidden)]
    pub fn with_limits(
        server: &str,
        token: Option<String>,
        seed: u64,
        connect: std::time::Duration,
        total: std::time::Duration,
    ) -> anyhow::Result<Self> {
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
            // a server that never answers, stalls in the body or trickles it is stopped by the total, one
            // that does not accept the connection by `connect`: none can hold the scan or the report
            .connect_timeout(connect)
            .timeout(total)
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
            skipped: AtomicUsize::new(0),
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

/// The error of a failed request. The HTTP client's text names the collaborator URL, which holds the
/// session secret and the operator's address: with `secretscan` on, a fixed text is returned instead.
fn request_failed(what: &str, e: reqwest::Error) -> anyhow::Error {
    #[cfg(feature = "secretscan")]
    {
        let _ = e;
        anyhow::anyhow!("{what} request failed")
    }
    #[cfg(not(feature = "secretscan"))]
    {
        let _ = what;
        // the reason stays, flattened into the text (a log line shows only the top error); the request URL
        // (it holds the session secret) goes
        anyhow::anyhow!("{what} request failed: {:#}", anyhow::Error::from(e.without_url()))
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
) -> anyhow::Result<(Vec<Interaction>, usize)> {
    // nothing to decrypt: an answer that says "no entries" (a quiet scan), with or without a key
    let data = match &resp.data {
        Some(d) if !d.is_empty() => d,
        _ => return Ok((Vec::new(), 0)),
    };
    // entries that cannot be read at all are a failed poll, not a quiet one
    // every one of these entries is lost with the key, and the poll counts them as skipped
    let unusable = |why: &'static str| anyhow::Error::new(UnusableKey { entries: data.len() + resp.beyond, why });
    let aes_key_b64 = resp
        .aes_key
        .as_ref()
        .ok_or_else(|| unusable("answer holds entries but no key"))?;
    let wrapped = B64
        .decode(aes_key_b64)
        .map_err(|_| unusable("key is not base64"))?;
    let aes_key = match priv_key.decrypt(Oaep::new::<Sha256>(), &wrapped) {
        Ok(k) if k.len() == 32 => k,
        _ => return Err(unusable("key could not be decrypted")),
    };

    // every entry that decrypts is kept, whatever its size or number (a real hit may be large)
    let mut out = Vec::new();
    let mut skipped = resp.beyond;
    for entry in data {
        match decrypt_entry(&aes_key, entry) {
            Some(i) => out.push(i),
            None => skipped += 1,
        }
    }
    Ok((out, skipped))
}

/// An answer with entries whose key cannot be used: it is a failed poll, and the entries are lost.
#[derive(Debug)]
struct UnusableKey {
    entries: usize,
    why: &'static str,
}

impl std::fmt::Display for UnusableKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "interactsh /poll {}", self.why)
    }
}

impl std::error::Error for UnusableKey {}

/// One entry: `base64(IV(16) || AES-256-CTR(json))`. `None` for anything that is not one.
fn decrypt_entry(aes_key: &[u8], entry: &str) -> Option<Interaction> {
    let raw = B64.decode(entry).ok()?;
    if raw.len() <= 16 {
        return None;
    }
    let (iv, ct) = raw.split_at(16);
    let mut buf = ct.to_vec();
    let mut cipher = Aes256Ctr::new(aes_key.into(), iv.into());
    cipher.apply_keystream(&mut buf);
    let rec: InteractionRecord = serde_json::from_slice(&buf).ok()?;
    let protocol = match rec.protocol.as_str() {
        "http" | "https" => InteractionProtocol::Http,
        _ => InteractionProtocol::Dns, // dns/smtp/ldap/… all correlate as a non-HTTP callback
    };
    let token = if !rec.unique_id.is_empty() { rec.unique_id } else { rec.full_id };
    if token.is_empty() {
        return None;
    }
    // minted tokens are lowercase; a resolver that randomizes case or a server that writes capitals must
    // not make a hit unmatchable
    let token = token.to_ascii_lowercase();
    Some(Interaction {
        token,
        protocol,
        source: (!rec.remote_address.is_empty()).then_some(rec.remote_address),
        raw: rec.raw_request.chars().take(256).collect(),
    })
}

/// Read the answer of a poll. Only an answer that was understood is `Ok`: a JSON object with a `data`
/// or an `aes_key` field (a real server always sends `data`, `[]` or `null` when nothing happened).
fn read_answer(priv_key: &RsaPrivateKey, body: &[u8]) -> anyhow::Result<(Vec<Interaction>, usize)> {
    let raw: RawPollResponse = serde_json::from_slice(body)
        .map_err(|_| anyhow::anyhow!("interactsh /poll returned an unreadable answer"))?;
    anyhow::ensure!(raw.data.is_some() || raw.aes_key.is_some(), "interactsh /poll answer holds neither data nor a key");
    let (data, beyond) = match raw.data.flatten() {
        Some(list) => (Some(list.entries), list.beyond),
        None => (None, 0),
    };
    decrypt_interactions(priv_key, &PollResponse { data, aes_key: raw.aes_key.flatten(), beyond })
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
                .await
                .map_err(|e| request_failed("interactsh /register", e))?;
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
                .await
                .map_err(|e| request_failed("interactsh /poll", e))?;
            // a poll that did not work is an error, not an empty answer: the drain logs it and goes on to
            // the next round, and "nothing observed" is reported only after a poll that succeeded
            anyhow::ensure!(resp.status().is_success(), "interactsh /poll failed: HTTP {}", resp.status());
            // read in pieces up to the limit (as the crawler does for page bodies), never `json()`
            let mut resp = resp;
            let mut body: Vec<u8> = Vec::new();
            while let Some(chunk) = resp.chunk().await.map_err(|e| request_failed("interactsh /poll", e))? {
                anyhow::ensure!(chunk.len() <= MAX_POLL_BYTES - body.len(), "interactsh /poll answer is larger than the limit");
                body.extend_from_slice(&chunk);
            }
            let (found, skipped) = match read_answer(&self.priv_key, &body) {
                Ok(answer) => answer,
                Err(e) => {
                    if let Some(lost) = e.downcast_ref::<UnusableKey>() {
                        self.skipped.fetch_add(lost.entries, Ordering::Relaxed);
                    }
                    return Err(e);
                }
            };
            self.skipped.fetch_add(skipped, Ordering::Relaxed);
            // entries that none could be read are a failed poll, not a quiet one
            anyhow::ensure!(
                !(found.is_empty() && skipped > 0),
                "none of the {skipped} entries of the interactsh /poll answer could be read \
                 (an older interactsh server, up to v1.2.4, encrypts with another cipher)"
            );
            Ok(found)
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

    fn undecodable(&self) -> usize {
        self.skipped.load(Ordering::Relaxed)
    }

    fn status(&self) -> CapabilityStatus {
        CapabilityStatus::Supported
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A client for a test. reqwest (rustls-no-provider) needs a process-default crypto provider
    /// (`main` installs it); every test that builds a client installs it here, so none depends on another.
    fn new_client_with_timeout(server: &str, seed: u64, timeout: std::time::Duration) -> InteractshClient {
        let _ = rustls::crypto::ring::default_provider().install_default();
        InteractshClient::with_limits(server, None, seed, timeout, timeout).unwrap()
    }

    fn new_client_with_limits(server: &str, seed: u64, connect: std::time::Duration, total: std::time::Duration) -> InteractshClient {
        let _ = rustls::crypto::ring::default_provider().install_default();
        InteractshClient::with_limits(server, None, seed, connect, total).unwrap()
    }

    fn new_client(server: &str, seed: u64) -> InteractshClient {
        new_client_with_timeout(server, seed, REQUEST_TIMEOUT)
    }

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
            beyond: 0,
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

        let (interactions, skipped) = decrypt_interactions(&priv_key, &resp).unwrap();
        assert_eq!(skipped, 0);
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
        // Wrong/garbage aes_key + data ⇒ a failed poll (not a quiet one), no panic (hostile-blob safety).
        let resp = PollResponse {
            data: Some(vec![B64.encode(b"too-short"), "!!not-base64!!".to_string()]),
            aes_key: Some(B64.encode(b"not-a-valid-wrapped-key")),
            beyond: 0,
        };
        assert!(decrypt_interactions(&priv_key, &resp).is_err());
    }

    #[test]
    fn mint_is_correlation_prefixed_33_char_label() {
        // reqwest (rustls-no-provider) needs a process-default crypto provider (main installs it).
        let client = new_client("https://oast.example", 99);
        let m = client.mint();
        assert_eq!(m.token.len(), CORRELATION_LEN + NONCE_LEN, "33-char label");
        assert!(m.token.starts_with(&client.correlation_id));
        assert_eq!(m.host, format!("{}.oast.example", m.token));
        assert_eq!(client.domain(), "oast.example");
    }

    type Answer = std::sync::Arc<Mutex<(&'static str, &'static str)>>;

    /// A server that answers every request with the current answer, which the test can change between
    /// requests (one client, one RSA key), on a free local port.
    async fn answering_as(answer: Answer) -> u16 {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let answer = answer.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let _ = stream.read(&mut buf).await;
                    let (status, body) = *answer.lock().unwrap();
                    let reply = format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                    let _ = stream.write_all(reply.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        port
    }

    /// A poll that did not succeed is an error, not an empty answer: "nothing observed" needs a poll that worked.
    #[tokio::test]
    async fn a_poll_that_fails_or_is_unreadable_is_an_error() {
        let answer: Answer = std::sync::Arc::new(Mutex::new(("200 OK", "")));
        let port = answering_as(answer.clone()).await;
        let client = new_client(&format!("http://127.0.0.1:{port}"), 5);
        for (status, body) in [("500 Internal Server Error", "{}"), ("200 OK", "not json"), ("200 OK", "{}"), ("200 OK", r#"{"error":"x"}"#)] {
            *answer.lock().unwrap() = (status, body);
            assert!(client.poll().await.is_err(), "{status} {body}");
        }
        *answer.lock().unwrap() = ("200 OK", r#"{"data":[],"extra":[],"aes_key":"AAAA"}"#);
        assert!(client.poll().await.unwrap().is_empty(), "a readable empty answer is a successful poll");
    }

    /// Entries that arrive with a key that cannot be used (missing, not base64, wrong) are a failed poll
    /// and are counted as skipped, so that quiet polls afterwards never read "nothing observed".
    #[tokio::test]
    async fn entries_with_an_unusable_key_are_counted_as_skipped() {
        let answer: Answer = std::sync::Arc::new(Mutex::new(("200 OK", "")));
        let port = answering_as(answer.clone()).await;
        let client = new_client(&format!("http://127.0.0.1:{port}"), 7);
        let mut expected = 0;
        for (body, entries) in [
            (r#"{"data":["AAAA","BBBB"],"aes_key":"AAAA"}"#, 2),
            (r#"{"data":["AAAA"]}"#, 1),
            (r#"{"data":["AAAA","BBBB","CCCC"],"aes_key":"!!!"}"#, 3),
        ] {
            *answer.lock().unwrap() = ("200 OK", body);
            assert!(client.poll().await.is_err(), "{body}");
            expected += entries;
            assert_eq!(client.undecodable(), expected, "{body}");
        }
    }

    /// Entries past the limit that were counted, not kept, are lost with an unusable key as well: the
    /// error names them with the entries that were kept.
    #[test]
    fn entries_beyond_the_limit_count_when_the_key_fails() {
        let mut os_rng = rand_core::OsRng;
        let priv_key = RsaPrivateKey::new(&mut os_rng, 2048).unwrap();
        let resp = PollResponse { data: Some(vec!["AAAA".to_string()]), aes_key: None, beyond: 5 };
        let error = decrypt_interactions(&priv_key, &resp).unwrap_err();
        assert_eq!(error.downcast_ref::<UnusableKey>().map(|lost| lost.entries), Some(6));
    }

    /// With `secretscan` the error of a failed poll holds neither the collaborator URL nor the session secret.
    #[cfg(feature = "secretscan")]
    #[tokio::test]
    async fn the_error_of_a_poll_holds_no_url() {
        let port = answering_as(std::sync::Arc::new(Mutex::new(("200 OK", "{}")))).await;
        let client = new_client(&format!("http://127.0.0.1:{port}"), 6);
        let base = client.base.clone();
        drop(client);
        // nothing listens on the port any more for the new client below
        let dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_port = dead.local_addr().unwrap().port();
        drop(dead);
        let client = new_client(&format!("http://127.0.0.1:{dead_port}"), 6);
        let secret = client.secret.clone();
        for error in [client.poll().await.unwrap_err(), client.register().await.unwrap_err()] {
            let text = format!("{error:#}");
            assert!(!text.contains(&dead_port.to_string()) && !text.contains(&secret) && !text.contains(&base), "error: {text}");
        }
    }

    /// In the default build the error keeps its reason (a refused connection) but not the request URL,
    /// which holds the session secret.
    #[cfg(not(feature = "secretscan"))]
    #[tokio::test]
    async fn the_error_of_a_poll_keeps_its_reason_but_not_the_session_secret() {
        let dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_port = dead.local_addr().unwrap().port();
        drop(dead);
        let client = new_client(&format!("http://127.0.0.1:{dead_port}"), 7);
        let secret = client.secret.clone();
        for error in [client.poll().await.unwrap_err(), client.register().await.unwrap_err()] {
            // the top-level text is what `main` logs with `{e}`: it must hold the reason itself
            for text in [format!("{error}"), format!("{error:#}"), format!("{error:?}")] {
                assert!(!text.contains(&secret) && !text.contains("secret="), "error: {text}");
                assert!(text.contains("refused") || text.contains("Connect"), "the reason is kept: {text}");
            }
        }
    }

    /// An answer larger than the limit is a failed poll, and it is not read to its end.
    #[tokio::test]
    async fn an_answer_above_the_size_limit_is_a_failed_poll() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let _ = stream.read(&mut buf).await;
                    // promises far more than the limit; the client must stop reading at the limit
                    let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1000000000\r\n\r\n").await;
                    let block = vec![b' '; 64 * 1024];
                    while stream.write_all(&block).await.is_ok() {}
                });
            }
        });
        let client = new_client(&format!("http://127.0.0.1:{port}"), 8);
        let error = client.poll().await.unwrap_err();
        assert!(format!("{error:#}").contains("larger than the limit"), "error: {error:#}");
    }

    /// One good entry and one that cannot be read: the good one counts and the other is counted as skipped.
    /// Nothing that decrypts is dropped for its size or number: a target that posts a large body to the
    /// collaborator gives a raw request of 200 KB, and a scan can see thousands of DNS callbacks.
    #[test]
    fn unreadable_entries_are_counted_and_no_readable_entry_is_dropped() {
        let mut os_rng = rand_core::OsRng;
        let priv_key = RsaPrivateKey::new(&mut os_rng, 2048).unwrap();
        let pub_key = RsaPublicKey::from(&priv_key);
        let json = r#"{"protocol":"http","unique-id":"abc123label","remote-address":"203.0.113.9","raw-request":"GET / HTTP/1.1"}"#;
        let mut resp = server_encrypt(&pub_key, &[0x42u8; 32], &[0x07u8; 16], json);
        let good = resp.data.as_ref().unwrap()[0].clone();
        resp.data = Some(vec![good.clone(), "AAAA".to_string()]);
        let (found, skipped) = decrypt_interactions(&priv_key, &resp).unwrap();
        assert_eq!((found.len(), skipped), (1, 1));

        // an answer with 5,000 entries: all found
        resp.data = Some(vec![good; 5000]);
        let (found, skipped) = decrypt_interactions(&priv_key, &resp).unwrap();
        assert_eq!((found.len(), skipped), (5000, 0));

        // one entry whose raw request is 200 KB: found (the evidence keeps only its first 256 characters)
        let big = format!(r#"{{"protocol":"http","unique-id":"big123label","raw-request":"{}"}}"#, "A".repeat(200_000));
        let resp = server_encrypt(&pub_key, &[0x42u8; 32], &[0x07u8; 16], &big);
        let (found, skipped) = decrypt_interactions(&priv_key, &resp).unwrap();
        assert_eq!((found.len(), skipped), (1, 0));
        assert_eq!(found[0].token, "big123label");
    }

    /// A resolver that randomizes case, or a server that writes the id in capitals, must not lose a
    /// hit: minted tokens are lowercase, so the token of an entry is compared in lowercase.
    #[test]
    fn the_token_of_an_entry_is_lowercased() {
        let mut os_rng = rand_core::OsRng;
        let priv_key = RsaPrivateKey::new(&mut os_rng, 2048).unwrap();
        let pub_key = RsaPublicKey::from(&priv_key);
        for (field, json) in [
            ("unique-id", r#"{"protocol":"dns","unique-id":"AbC123LaBeL","raw-request":"q"}"#),
            ("full-id", r#"{"protocol":"dns","full-id":"AbC123LaBeL.Oast.Example","raw-request":"q"}"#),
        ] {
            let resp = server_encrypt(&pub_key, &[0x42u8; 32], &[0x07u8; 16], json);
            let (found, _) = decrypt_interactions(&priv_key, &resp).unwrap();
            assert_eq!(found.len(), 1, "{field}");
            assert!(found[0].token.starts_with("abc123label"), "{field}: {}", found[0].token);
        }
    }

    /// More entries than a 64 MiB answer can hold as real ones (an entry that can match is above 64
    /// bytes) are counted, not stored: the list stops at `MAX_ENTRIES`.
    #[test]
    fn entries_beyond_the_most_a_real_answer_holds_are_counted_not_stored() {
        let mut body = br#"{"aes_key":"AAAA","data":["#.to_vec();
        for _ in 0..MAX_ENTRIES + 6 {
            body.extend_from_slice(b"\"A\",");
        }
        body.extend_from_slice(b"\"A\"]}");
        let raw: RawPollResponse = serde_json::from_slice(&body).unwrap();
        let list = raw.data.unwrap().unwrap();
        assert_eq!((list.entries.len(), list.beyond), (MAX_ENTRIES, 7));
    }

    /// What a quiet real server sends is a successful poll with nothing in it; an answer without the
    /// expected fields, or with entries and no key, is not.
    #[test]
    fn only_an_understood_answer_is_a_poll() {
        let mut os_rng = rand_core::OsRng;
        let priv_key = RsaPrivateKey::new(&mut os_rng, 2048).unwrap();
        for quiet in [r#"{"data":[],"extra":[],"aes_key":"AAAA"}"#, r#"{"data":null,"extra":null,"aes_key":""}"#, r#"{"data":[]}"#, r#"{"aes_key":"AAAA"}"#] {
            assert!(read_answer(&priv_key, quiet.as_bytes()).unwrap().0.is_empty(), "{quiet}");
        }
        for bad in ["{}", r#"{"error":"x"}"#, "[]", "null", "", r#"{"data":"x"}"#, r#"{"data":["AAAA"]}"#, r#"{"data":["AAAA"],"aes_key":"AAAA"}"#] {
            assert!(read_answer(&priv_key, bad.as_bytes()).is_err(), "{bad}");
        }
    }

    /// Register, poll and deregister all end at the time limit when the server accepts and never answers.
    #[tokio::test]
    async fn every_request_ends_at_the_time_limit_against_a_silent_server() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream); // never read, never answered
            }
        });
        let client = new_client_with_timeout(&format!("http://127.0.0.1:{port}"), 9, std::time::Duration::from_millis(200));
        let all = async {
            assert!(client.register().await.is_err());
            assert!(client.poll().await.is_err());
            client.deregister().await.unwrap(); // best-effort teardown: ends, error ignored
        };
        assert!(tokio::time::timeout(std::time::Duration::from_secs(30), all).await.is_ok(), "a request did not end");
    }

    /// A server that answers 200 with `body` sent in pieces of `piece` bytes, `gap` apart, and promises
    /// `promised` bytes (more than it sends, so it can stay slow for as long as the test needs).
    async fn slow(body: &'static str, piece: usize, gap: std::time::Duration, promised: usize, first: std::time::Duration) -> u16 {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let _ = stream.read(&mut buf).await;
                    tokio::time::sleep(first).await;
                    let _ = stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {promised}\r\nConnection: close\r\n\r\n").as_bytes()).await;
                    for part in body.as_bytes().chunks(piece).cycle() {
                        if stream.write_all(part).await.is_err() {
                            return;
                        }
                        tokio::time::sleep(gap).await;
                    }
                });
            }
        });
        port
    }

    /// A server that is slow to answer but works gets the whole total time: one that needs a while before
    /// its headers, and one that sends its body in pieces. A trickle without end still stops at the total.
    #[tokio::test]
    async fn a_slow_server_gets_the_total_time_and_a_trickle_ends_at_it() {
        let ms = std::time::Duration::from_millis;
        let body = r#"{"data":[]}"#;
        // pieces of 2 bytes, 100 ms apart, after a first wait of 1.5 s: a total of about 2 s
        let port = slow(body, 2, ms(100), body.len(), ms(1500)).await;
        let slow_ok = new_client_with_limits(&format!("http://127.0.0.1:{port}"), 10, ms(1000), ms(30_000));
        assert!(slow_ok.poll().await.unwrap().is_empty(), "a slow answer that works is a poll");

        let port = slow(" ", 1, ms(100), 100_000, ms(0)).await;
        let trickle = new_client_with_limits(&format!("http://127.0.0.1:{port}"), 11, ms(5000), ms(1500));
        let started = std::time::Instant::now();
        assert!(trickle.poll().await.is_err());
        assert!(started.elapsed() < std::time::Duration::from_secs(20), "ended at the total limit");
    }

    /// An entry in the AES-CFB of interactsh servers up to v1.2.4 (this client reads AES-CTR): its first
    /// block decrypts the same under both, the rest is garbage, so the entry cannot be read.
    #[test]
    fn an_entry_in_the_older_cfb_format_cannot_be_read() {
        let mut os_rng = rand_core::OsRng;
        let priv_key = RsaPrivateKey::new(&mut os_rng, 2048).unwrap();
        let pub_key = RsaPublicKey::from(&priv_key);
        let json = r#"{"protocol":"http","unique-id":"abc123label","remote-address":"203.0.113.9","raw-request":"GET / HTTP/1.1"}"#;
        let (key, iv) = ([0x42u8; 32], [0x07u8; 16]);
        let resp = PollResponse { data: Some(vec![cfb_entry(&key, &iv, json)]), aes_key: server_encrypt(&pub_key, &key, &iv, json).aes_key, beyond: 0 };
        let (found, skipped) = decrypt_interactions(&priv_key, &resp).unwrap();
        assert_eq!((found.len(), skipped), (0, 1));
    }

    /// `base64(IV || AES-256-CFB128(json))`, built from the block cipher alone.
    fn cfb_entry(key: &[u8; 32], iv: &[u8; 16], json: &str) -> String {
        use aes::cipher::{generic_array::GenericArray, BlockEncrypt, KeyInit};
        let cipher = Aes256::new(key.into());
        let mut prev = *iv;
        let mut out = iv.to_vec();
        for chunk in json.as_bytes().chunks(16) {
            let mut block = GenericArray::clone_from_slice(&prev);
            cipher.encrypt_block(&mut block);
            let enc: Vec<u8> = chunk.iter().zip(block.iter()).map(|(p, k)| p ^ k).collect();
            prev = [0u8; 16];
            prev[..enc.len()].copy_from_slice(&enc);
            out.extend_from_slice(&enc);
        }
        B64.encode(&out)
    }

    /// Peak memory (`VmHWM`, reset before each reading) and time of reading answers just below
    /// `MAX_POLL_BYTES`. Run it by hand, in a scope with a memory cap:
    /// `systemd-run --user --scope -p MemoryMax=2G -p MemorySwapMax=0 -- <test binary> --ignored --nocapture measure_the_largest_answers`
    #[test]
    #[ignore = "measurement, not a check"]
    fn measure_the_largest_answers() {
        fn status(field: &str) -> usize {
            let text = std::fs::read_to_string("/proc/self/status").unwrap();
            let line = text.lines().find(|l| l.starts_with(field)).unwrap();
            line.split_whitespace().nth(1).unwrap().parse::<usize>().unwrap() / 1024 // MiB
        }
        let reset_peak = || std::fs::write("/proc/self/clear_refs", "5").unwrap();
        let mut os_rng = rand_core::OsRng;
        let priv_key = RsaPrivateKey::new(&mut os_rng, 2048).unwrap();
        let pub_key = RsaPublicKey::from(&priv_key);
        let (key, iv) = ([0x42u8; 32], [0x07u8; 16]);
        let aes_key = server_encrypt(&pub_key, &key, &iv, "{}").aes_key.unwrap();

        // (a0) the worst case for the entry list: 64 MiB of one-character entries
        let mut body = format!(r#"{{"aes_key":"{aes_key}","data":["#).into_bytes();
        while body.len() + 4 < MAX_POLL_BYTES - 1024 {
            body.extend_from_slice(b"\"A\",");
        }
        body.extend_from_slice(b"\"A\"]}");
        reset_peak();
        let (base, started) = (status("VmRSS:"), std::time::Instant::now());
        let (found, skipped) = read_answer(&priv_key, &body).unwrap();
        println!("one-character entries: body {} MiB, {} found, {skipped} skipped, {:?}, extra peak {} MiB", body.len() >> 20, found.len(), started.elapsed(), status("VmHWM:") - base);
        drop((body, found));

        // (a) many small entries, a DNS-like record of about 400 bytes
        let small = r#"{"protocol":"dns","unique-id":"abc123label","full-id":"abc123label.example","remote-address":"203.0.113.9","raw-request":"example query"}"#;
        let entry = server_encrypt(&pub_key, &key, &iv, small).data.unwrap().remove(0);
        let mut body = format!(r#"{{"aes_key":"{aes_key}","data":["#);
        while body.len() + entry.len() + 4 < MAX_POLL_BYTES - 1024 {
            body.push('"');
            body.push_str(&entry);
            body.push_str("\",");
        }
        body.push_str("\"\"]}");
        let body = body.into_bytes();
        reset_peak();
        let (base, started) = (status("VmRSS:"), std::time::Instant::now());
        let (found, skipped) = read_answer(&priv_key, &body).unwrap();
        println!("many small: body {} MiB, {} found, {skipped} skipped, {:?}, extra peak {} MiB", body.len() >> 20, found.len(), started.elapsed(), status("VmHWM:") - base);
        drop((body, found));

        // (b) one large entry: a raw request of about 47 MiB
        let big = format!(r#"{{"protocol":"http","unique-id":"big123label","raw-request":"{}"}}"#, "A".repeat(47 * 1024 * 1024));
        let resp = server_encrypt(&pub_key, &key, &iv, &big);
        drop(big);
        let body = format!(r#"{{"aes_key":"{}","data":["{}"]}}"#, resp.aes_key.as_ref().unwrap(), resp.data.as_ref().unwrap()[0]).into_bytes();
        drop(resp);
        reset_peak();
        let (base, started) = (status("VmRSS:"), std::time::Instant::now());
        let (found, skipped) = read_answer(&priv_key, &body).unwrap();
        println!("one large: body {} MiB, {} found, {skipped} skipped, {:?}, extra peak {} MiB", body.len() >> 20, found.len(), started.elapsed(), status("VmHWM:") - base);

    }
}
