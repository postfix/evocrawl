//! Stateless authentication + credential-leak safety (AUTH-02, AUTH-03, AUTH-04, SEC-02).
//!
//! Phase 4 adds the *stateless* auth mechanisms — correct per-request credentials, nothing to
//! keep alive — plus the credential-leak guard SEC-02.
//!
//! - **Basic** ([`Auth::Basic`]) — `RequestBuilder::basic_auth` (native, sensitive).
//! - **Digest** ([`Auth::Digest`]) — `diqwest` [`DigestAuthSession`], preemptive after the first
//!   challenge; TLS-agnostic (inherits the crate's rustls client).
//! - **Bearer / API-key** ([`Auth::Bearer`], [`Auth::ApiKey`]) — `Authorization: Bearer …` or a
//!   custom header, injected as a *sensitive* header value.
//! - **Imported session** ([`Auth::ImportedSession`]) — a pre-existing session loaded from a
//!   Netscape `cookies.txt` and/or a JSON cookie export into the shared `cookie_store` jar, and/or
//!   extra headers from a headers file.
//!
//! **SEC-02 (critical).** Credentials are attached **per request, gated on the request URL's origin
//! being within the authenticated origin set** ([`AuthScope`]) — *not* via client `default_headers`
//! (which would attach the header to every host the client touches, including an in-scope but
//! different-origin redirect target). On any request to an origin outside the authenticated set —
//! including a redirect target on a different host/port — no `Authorization`, no API-key header,
//! and no extra header is sent. Cookies are additionally domain-scoped by `cookie_store` itself, so
//! a cookie captured for origin A is never presented to origin B.

use std::io::{BufRead, BufReader};
use std::path::Path;
use std::sync::Arc;

use diqwest::{DigestAuthSession, WithDigestAuth};
use reqwest::RequestBuilder;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest_cookie_store::{CookieStore, CookieStoreMutex};
use serde::Deserialize;
use url::Url;

use crate::error::Result;
use crate::login::FormLogin;
use crate::oauth::OAuth2Settings;
use crate::scope::authority;

/// The configured auth mechanism.
///
/// Covers the Phase-4 *stateless* mechanisms and the Phase-5 *stateful* ones — form login
/// ([`Auth::Form`], AUTH-01) and OAuth2 ([`Auth::OAuth2`], AUTH-05). `Debug` **redacts** every
/// secret (passwords, tokens, key values, credentials) so nothing sensitive reaches a log line.
#[derive(Clone, PartialEq, Eq)]
pub enum Auth {
    /// No authentication.
    None,
    /// HTTP Basic (AUTH-02).
    Basic { user: String, pass: String },
    /// HTTP Digest (AUTH-02).
    Digest { user: String, pass: String },
    /// Bearer token — `Authorization: Bearer <token>` (AUTH-03).
    Bearer(String),
    /// API-key — a custom header name + value (AUTH-03).
    ApiKey { header: String, value: String },
    /// A pre-existing session imported from cookie/headers files (AUTH-04).
    ImportedSession,
    /// Form login — a session established by submitting a login form (AUTH-01). After login the
    /// session lives in the shared cookie jar; requests carry it via the jar, not an extra header.
    Form(FormLogin),
    /// OAuth2 — an access token obtained via a configured grant (AUTH-05), attached as a Bearer
    /// header on-origin (the token itself is resolved during crawl setup, not stored in the enum).
    OAuth2(OAuth2Settings),
}

impl Auth {
    /// The report `auth_state` label for this mechanism.
    pub fn state_label(&self) -> &'static str {
        match self {
            Auth::None => "unauthenticated",
            Auth::Basic { .. } => "basic",
            Auth::Digest { .. } => "digest",
            Auth::Bearer(_) => "bearer",
            Auth::ApiKey { .. } => "api_key",
            Auth::ImportedSession => "imported_session",
            Auth::Form(_) => "form",
            Auth::OAuth2(_) => "oauth2",
        }
    }

    /// Resolve the primary auth mechanism from raw config strings (pure — no I/O), applying a fixed
    /// precedence: Basic → Digest → Bearer → API-key → imported session → none. `basic`/`digest`
    /// are `"user:pass"`; `api_key` is `"Name: Value"`; `has_import` is true when any cookie or
    /// headers file was supplied.
    pub fn resolve(
        basic: Option<&str>,
        digest: Option<&str>,
        bearer: Option<&str>,
        api_key: Option<&str>,
        has_import: bool,
    ) -> Auth {
        if let Some(bp) = basic {
            let (user, pass) = split_user_pass(bp);
            return Auth::Basic { user, pass };
        }
        if let Some(bp) = digest {
            let (user, pass) = split_user_pass(bp);
            return Auth::Digest { user, pass };
        }
        if let Some(token) = bearer {
            return Auth::Bearer(token.to_string());
        }
        if let Some(kv) = api_key
            && let Some((header, value)) = kv.split_once(':')
        {
            return Auth::ApiKey {
                header: header.trim().to_string(),
                value: value.trim().to_string(),
            };
        }
        if has_import {
            return Auth::ImportedSession;
        }
        Auth::None
    }
}

impl std::fmt::Debug for Auth {
    /// Redacted — never prints secret material.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Auth::None => write!(f, "None"),
            Auth::Basic { user, .. } => f
                .debug_struct("Basic")
                .field("user", user)
                .field("pass", &"<redacted>")
                .finish(),
            Auth::Digest { user, .. } => f
                .debug_struct("Digest")
                .field("user", user)
                .field("pass", &"<redacted>")
                .finish(),
            Auth::Bearer(_) => write!(f, "Bearer(<redacted>)"),
            Auth::ApiKey { header, .. } => f
                .debug_struct("ApiKey")
                .field("header", header)
                .field("value", &"<redacted>")
                .finish(),
            Auth::ImportedSession => write!(f, "ImportedSession"),
            // FormLogin / OAuth2Settings Debug are themselves redacted.
            Auth::Form(form) => f.debug_tuple("Form").field(form).finish(),
            Auth::OAuth2(settings) => f.debug_tuple("OAuth2").field(settings).finish(),
        }
    }
}

/// The authenticated origin — the single scheme and `host:port` authority that MAY receive credentials.
///
/// Keyed on **scheme and authority** (host + effective port), matching [`crate::scope`] and adding the
/// scheme: `http://host:443/` has the same authority as `https://host/` and is still another origin
/// (plain text to the TLS port). A different port on the same host is a distinct origin too and gets
/// no credentials — the exact cross-origin boundary SEC-02 must enforce. `ws` counts as `http` and
/// `wss` as `https`. Deliberately the **seed origin only**: a crawl whose scope spans multiple
/// hosts still crawls those extra hosts, but they are *not* authenticated origins, so no
/// Authorization/API-key header or token is ever sent to them (credentials never leak past the
/// origin the user authenticated against). Cookies remain domain-scoped by `cookie_store`.
#[derive(Debug, Clone)]
pub struct AuthScope {
    origin: Option<(bool, String)>,
}

/// Whether the scheme is a secure one (`https`, `wss`), or `None` for a scheme that carries no
/// credentials (anything but `http`, `https`, `ws`, `wss`).
fn secure(url: &Url) -> Option<bool> {
    match url.scheme() {
        "http" | "ws" => Some(false),
        "https" | "wss" => Some(true),
        _ => None,
    }
}

/// The scheme class and lower-cased authority of `url`.
fn origin_of(url: &Url) -> Option<(bool, String)> {
    Some((secure(url)?, authority(url)?.to_ascii_lowercase()))
}

impl AuthScope {
    /// Build the authenticated origin from the seed URL (its scheme and `host:port` authority).
    pub fn new(seed: &Url) -> Self {
        Self { origin: origin_of(seed) }
    }

    /// Build an anonymous scope that never grants credentials to any origin.
    ///
    /// Used by [`crate::detect::harness::Identity::anonymous`] to guarantee that no cookies
    /// or auth headers are ever attached — `allows()` returns `false` for all URLs.
    pub fn none() -> Self {
        Self { origin: None }
    }

    /// Is `url`'s origin the authenticated origin — MAY it receive credentials?
    pub fn allows(&self, url: &Url) -> bool {
        self.origin.is_some() && self.origin == origin_of(url)
    }
}

/// Everything a worker needs to attach credentials to a request under the SEC-02 gate.
///
/// Cheaply clonable (the Digest session is `Arc`-shared so its challenge cache is shared across
/// workers). Carried in the crawl worker context.
#[derive(Clone)]
pub struct AuthContext {
    auth: Auth,
    scope: AuthScope,
    /// Precomputed sensitive headers to inject on in-origin requests (API-key + headers-file).
    origin_headers: HeaderMap,
    /// Shared Digest challenge cache (preemptive auth after the first 401).
    digest: Option<Arc<DigestAuthSession>>,
    /// Shared OAuth2 access token (AUTH-05), re-writable by the re-login guard (AUTH-06). Read on
    /// each on-origin request and attached as a Bearer header.
    oauth_token: Option<Arc<parking_lot::RwLock<String>>>,
}

impl AuthContext {
    /// Build the auth context: resolve the authenticated-origin set, precompute the sensitive
    /// header set (API-key + any headers-file), and create the shared Digest session if needed.
    pub fn new(
        auth: Auth,
        scope: AuthScope,
        extra_headers: HeaderMap,
        oauth_token: Option<Arc<parking_lot::RwLock<String>>>,
    ) -> Self {
        let mut origin_headers = extra_headers;
        if let Auth::ApiKey { header, value } = &auth
            && let (Ok(name), Ok(val)) = (
                HeaderName::from_bytes(header.as_bytes()),
                sensitive_value(value),
            )
        {
            origin_headers.insert(name, val);
        }
        let digest = match &auth {
            Auth::Digest { user, pass } => {
                Some(Arc::new(DigestAuthSession::new(user.clone(), pass.clone())))
            }
            _ => None,
        };
        Self {
            auth,
            scope,
            origin_headers,
            digest,
            oauth_token,
        }
    }

    /// The report `auth_state` label for the active mechanism.
    pub fn state_label(&self) -> &'static str {
        self.auth.state_label()
    }

    /// The `auth_state` label for a page fetched at `url`: the active mechanism when `url` is an
    /// authenticated origin, else `"unauthenticated"` (the page was reached with no credentials).
    pub fn state_for(&self, url: &Url) -> &'static str {
        if matches!(self.auth, Auth::None) || !self.scope.allows(url) {
            "unauthenticated"
        } else {
            self.auth.state_label()
        }
    }

    /// The names (never the values) of the headers that carry this identity's credential on a
    /// request to `url`: `Authorization` for Basic, Digest, Bearer and OAuth2, the API-key header,
    /// every headers-file header, and `Cookie` for a form or imported session. Empty off the
    /// authenticated origin (SEC-02) and for no auth: the request carries no credential there.
    pub fn credential_header_names(&self, url: &Url) -> Vec<String> {
        if matches!(self.auth, Auth::None) || !self.scope.allows(url) {
            return Vec::new();
        }
        let mut names: Vec<String> = Vec::new();
        match &self.auth {
            Auth::Basic { .. } | Auth::Digest { .. } | Auth::Bearer(_) | Auth::OAuth2(_) => names.push("Authorization".to_string()),
            Auth::Form(_) | Auth::ImportedSession => names.push("Cookie".to_string()),
            // as configured: the header map below keeps only the lower-case form
            Auth::ApiKey { header, .. } => names.push(header.clone()),
            Auth::None => {}
        }
        for name in self.origin_headers.keys() {
            names.push(name.as_str().to_string());
        }
        // header names are case-insensitive: `cookie` from a headers file is the `Cookie` above
        let mut seen = std::collections::HashSet::new();
        names.retain(|n| seen.insert(n.to_ascii_lowercase()));
        names
    }

    /// Attach the non-Digest credentials to `rb`, **only** when `url` is an authenticated origin
    /// (SEC-02). Digest is handled in [`AuthContext::send`], cookies by the shared jar.
    fn apply(&self, rb: RequestBuilder, url: &Url) -> RequestBuilder {
        if !self.scope.allows(url) {
            return rb; // SEC-02: off-origin → no credentials.
        }
        let mut rb = match &self.auth {
            Auth::Basic { user, pass } => rb.basic_auth(user, Some(pass)),
            Auth::Bearer(token) => rb.bearer_auth(token),
            // OAuth2: attach the shared (re-auth-updatable) access token as a Bearer header.
            Auth::OAuth2(_) => match &self.oauth_token {
                Some(cell) => {
                    let token = cell.read();
                    if token.is_empty() {
                        rb
                    } else {
                        rb.bearer_auth(token.as_str())
                    }
                }
                None => rb,
            },
            // ApiKey folded into origin_headers; Digest in send(); Form via jar; None/Imported: nothing.
            _ => rb,
        };
        for (name, val) in self.origin_headers.iter() {
            rb = rb.header(name, val);
        }
        rb
    }

    /// Send `rb` (a request to `url`) with the correct credential path.
    ///
    /// For [`Auth::Digest`] on an authenticated origin, runs the diqwest challenge/response
    /// (preemptive after the first 401). Every other case applies [`AuthContext::apply`] and sends
    /// normally. Off-origin requests carry no credentials in either path (SEC-02).
    pub async fn send(&self, rb: RequestBuilder, url: &Url) -> Result<reqwest::Response> {
        match (&self.auth, &self.digest) {
            // the shown text is `digest auth failed: <error>`; the error itself stays the source, so a
            // timeout is still recognized by its type (`downcast_ref::<reqwest::Error>()`)
            (Auth::Digest { .. }, Some(session)) if self.scope.allows(url) => rb
                .send_digest_auth(session.as_ref())
                .await
                .map_err(|e| {
                    let shown = format!("digest auth failed: {e}");
                    match e {
                        diqwest::error::Error::Reqwest(e) => anyhow::Error::new(e).context(shown),
                        e => anyhow::Error::new(e).context(shown),
                    }
                }),
            _ => self
                .apply(rb, url)
                .send()
                .await
                .map_err(anyhow::Error::from),
        }
    }

    /// Apply this identity's SCOPED credentials to a WebSocket-upgrade request builder (P37, SEC-02):
    /// Basic/Bearer/OAuth2/API-key/headers-file are attached ONLY when `url`'s origin is the
    /// authenticated origin — a cross-origin WS upgrade gets NONE (SEC-07 isolation). Cookies ride
    /// the client's `OriginScopedJar` automatically. HTTP Digest is NOT applied here (its
    /// challenge/response needs the HTTP round-trip the WS handshake does not model) — a Digest
    /// identity's WS egress is header-unauthenticated (honestly DEGRADED), never a misscoped credential.
    #[cfg(feature = "proto-ws")]
    pub fn decorate_for_upgrade(&self, rb: RequestBuilder, url: &Url) -> RequestBuilder {
        self.apply(rb, url)
    }
}

/// v9.0 auth/session families ([RT:jwt-token], AUTHVULN-01): the cfg-gated in-process accessor that
/// hands the raw baseline bearer/OAuth token to a v9 JWT oracle. Gated `authvuln` so the default build
/// neither compiles nor exposes it.
#[cfg(feature = "authvuln")]
impl AuthContext {
    /// The raw baseline bearer token this identity would present on an in-origin request, for the v9
    /// JWT oracle to forge from (P57). `Auth::Bearer` ⇒ the token; `Auth::OAuth2` ⇒ the current
    /// (non-empty) access token from the shared re-auth cell; every other mechanism ⇒ `None` (⇒ the
    /// oracle reports `Unavailable`, never a false-clean).
    ///
    /// **SEC-02 (hard, [RT:cred]):** this value is IN-PROCESS ONLY. It MUST NOT appear in any finding,
    /// NDJSON, SARIF, log, or `Debug` output — the JWT oracle forges from it and cites only the
    /// *behavior* (forged-accepted vs garbage-sig-rejected), never the secret. The redacted `Auth`
    /// `Debug` (`Bearer(<redacted>)`) is unchanged; this accessor is the sole intentional read path.
    pub fn baseline_bearer_token(&self) -> Option<String> {
        match &self.auth {
            Auth::Bearer(token) => Some(token.clone()),
            Auth::OAuth2(_) => self
                .oauth_token
                .as_ref()
                .map(|cell| cell.read().clone())
                .filter(|t| !t.is_empty()),
            _ => None,
        }
    }
}

/// Build a `HeaderValue` marked **sensitive** so it is redacted in logs/`Debug` and never cached.
fn sensitive_value(
    value: &str,
) -> std::result::Result<HeaderValue, reqwest::header::InvalidHeaderValue> {
    let mut v = HeaderValue::from_str(value)?;
    v.set_sensitive(true);
    Ok(v)
}

/// Split a `"user:pass"` credential string at the first `:`. A missing `:` yields an empty
/// password; the password itself may contain further `:` characters.
fn split_user_pass(s: &str) -> (String, String) {
    match s.split_once(':') {
        Some((u, p)) => (u.to_string(), p.to_string()),
        None => (s.to_string(), String::new()),
    }
}

/// Parse a headers file (`Name: Value` per non-comment line) into a sensitive [`HeaderMap`]
/// (AUTH-04). Blank lines and `#` comments are skipped; malformed lines are ignored.
pub fn parse_headers_file(path: &Path) -> Result<HeaderMap> {
    let file = std::fs::File::open(path)?;
    let mut map = HeaderMap::new();
    for line in BufReader::new(file).lines() {
        let line = line?;
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let (name, value) = (name.trim(), value.trim());
        if let (Ok(n), Ok(v)) = (
            HeaderName::from_bytes(name.as_bytes()),
            sensitive_value(value),
        ) {
            map.insert(n, v);
        }
    }
    Ok(map)
}

/// One imported cookie, normalized from either the Netscape or JSON source.
struct ImportedCookie {
    /// Cookie domain exactly as given (may carry a leading dot for a domain cookie).
    domain: String,
    path: String,
    secure: bool,
    /// A domain cookie applies to subdomains; a host-only cookie binds to exactly one host.
    domain_cookie: bool,
    name: String,
    value: String,
}

impl ImportedCookie {
    /// Insert this cookie into `store`, applying RFC6265 domain/path rules via a synthesized
    /// request URL whose host is the cookie's host.
    fn insert_into(&self, store: &mut CookieStore) {
        let host = self.domain.trim_start_matches('.');
        if host.is_empty() {
            return;
        }
        let scheme = if self.secure { "https" } else { "http" };
        let path = if self.path.is_empty() {
            "/"
        } else {
            &self.path
        };
        let request_url = match Url::parse(&format!("{scheme}://{host}{path}")) {
            Ok(u) => u,
            Err(_) => return,
        };
        // A domain cookie carries the `Domain=` attribute; a host-only cookie omits it and binds to
        // the request host. IP hosts are always host-only (a `Domain=<ip>` cookie is invalid).
        let is_ip = host.parse::<std::net::IpAddr>().is_ok();
        let mut set_cookie = format!("{}={}; Path={path}", self.name, self.value);
        if self.domain_cookie && !is_ip {
            set_cookie.push_str(&format!("; Domain={host}"));
        }
        if self.secure {
            set_cookie.push_str("; Secure");
        }
        // Ignore individual rejects (e.g. public-suffix / invalid domain) — a bad line must not
        // abort the whole import.
        let _ = store.parse(&set_cookie, &request_url);
    }
}

/// Parse a Netscape `cookies.txt` (curl/wget/browser export): tab-separated
/// `domain \t include_subdomains \t path \t secure \t expiry \t name \t value`. The `#HttpOnly_`
/// line prefix is tolerated; other `#` lines and blanks are comments.
fn parse_netscape<R: BufRead>(reader: R) -> Vec<ImportedCookie> {
    let mut out = Vec::new();
    for line in reader.lines().map_while(std::result::Result::ok) {
        let raw = line.trim_end_matches(['\r', '\n']);
        let stripped = raw.strip_prefix("#HttpOnly_").unwrap_or(raw);
        if stripped.trim().is_empty() || stripped.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = stripped.split('\t').collect();
        if f.len() < 7 {
            continue;
        }
        let domain = f[0].trim().to_string();
        let include_sub = f[1].trim().eq_ignore_ascii_case("TRUE");
        let path = f[2].trim().to_string();
        let secure = f[3].trim().eq_ignore_ascii_case("TRUE");
        let name = f[5].trim().to_string();
        let value = f[6].trim().to_string();
        if domain.is_empty() || name.is_empty() {
            continue;
        }
        out.push(ImportedCookie {
            domain_cookie: include_sub || domain.starts_with('.'),
            domain,
            path,
            secure,
            name,
            value,
        });
    }
    out
}

/// One entry in a JSON cookie export (the common browser-extension array shape, e.g. EditThisCookie
/// / Cookie-Editor). Unknown fields are ignored; only the ones we need are read.
#[derive(Debug, Deserialize)]
struct JsonCookie {
    name: String,
    value: String,
    domain: String,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    secure: Option<bool>,
    #[serde(default, rename = "hostOnly")]
    host_only: Option<bool>,
}

/// Parse a JSON cookie export (a top-level array of cookie objects) into normalized cookies.
fn parse_json_cookies<R: std::io::Read>(reader: R) -> Result<Vec<ImportedCookie>> {
    let raw: Vec<JsonCookie> = serde_json::from_reader(reader)?;
    Ok(raw
        .into_iter()
        .filter(|c| !c.domain.is_empty() && !c.name.is_empty())
        .map(|c| {
            let host_only = c.host_only.unwrap_or_else(|| !c.domain.starts_with('.'));
            ImportedCookie {
                domain_cookie: !host_only || c.domain.starts_with('.'),
                domain: c.domain,
                path: c.path.unwrap_or_else(|| "/".to_string()),
                secure: c.secure.unwrap_or(false),
                name: c.name,
                value: c.value,
            }
        })
        .collect())
}

/// Build the shared cookie jar, pre-seeded from an optional Netscape file and/or JSON export
/// (AUTH-04). A jar is always returned (even with no imports) so crawl-captured cookies are
/// domain-scoped by `cookie_store` (a defense that also serves SEC-02).
pub fn build_jar(
    cookies_txt: Option<&Path>,
    cookies_json: Option<&Path>,
) -> Result<Arc<CookieStoreMutex>> {
    let mut store = CookieStore::new();

    if let Some(path) = cookies_txt {
        let file = std::fs::File::open(path)?;
        for c in parse_netscape(BufReader::new(file)) {
            c.insert_into(&mut store);
        }
    }
    if let Some(path) = cookies_json {
        let file = std::fs::File::open(path)?;
        for c in parse_json_cookies(BufReader::new(file))? {
            c.insert_into(&mut store);
        }
    }

    Ok(Arc::new(CookieStoreMutex::new(store)))
}

/// A [`reqwest::cookie::CookieStore`] wrapper that **gates cookie sending on the authenticated
/// origin** (SEC-02).
///
/// `cookie_store`'s own matching is RFC6265 domain/path — which is **port-blind**, so a host-only
/// cookie for `127.0.0.1` would otherwise be presented to *every* port on that host, leaking across
/// a same-host different-port origin. This wrapper still *captures* every `Set-Cookie` (so the jar
/// stays complete), but only *offers* stored cookies when the request URL is the authenticated
/// origin — so an off-origin request (incl. an in-scope cross-origin redirect target) receives no
/// `Cookie` header.
#[derive(Debug)]
pub struct OriginScopedJar {
    inner: Arc<CookieStoreMutex>,
    scope: AuthScope,
}

impl OriginScopedJar {
    /// Wrap `inner`, gating cookie sending on `scope` (the authenticated origin).
    pub fn new(inner: Arc<CookieStoreMutex>, scope: AuthScope) -> Self {
        Self { inner, scope }
    }
}

impl reqwest::cookie::CookieStore for OriginScopedJar {
    fn set_cookies(&self, headers: &mut dyn Iterator<Item = &HeaderValue>, url: &Url) {
        // Always capture Set-Cookie (jar completeness); domain/path rules still apply on store.
        self.inner.set_cookies(headers, url);
    }

    fn cookies(&self, url: &Url) -> Option<HeaderValue> {
        if self.scope.allows(url) {
            self.inner.cookies(url)
        } else {
            None // SEC-02: no cookies sent off the authenticated origin.
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    #[test]
    fn debug_redacts_secrets() {
        let a = Auth::Basic {
            user: "alice".into(),
            pass: "hunter2".into(),
        };
        let s = format!("{a:?}");
        assert!(s.contains("alice"), "user is not secret");
        assert!(!s.contains("hunter2"), "password must be redacted: {s}");

        assert_eq!(
            format!("{:?}", Auth::Bearer("tok-secret".into())),
            "Bearer(<redacted>)"
        );
        let ak = Auth::ApiKey {
            header: "X-API-Key".into(),
            value: "k-secret".into(),
        };
        assert!(!format!("{ak:?}").contains("k-secret"));
    }

    #[test]
    fn auth_scope_is_seed_origin_only() {
        let seed = url("http://a.test:8080/");
        let scope = AuthScope::new(&seed);
        // the seed origin is authenticated
        assert!(scope.allows(&url("http://a.test:8080/x")));
        // a different port on the same host is a different origin → no creds (SEC-02)
        assert!(!scope.allows(&url("http://a.test:9999/x")));
        // a wholly different host is off-origin
        assert!(!scope.allows(&url("http://evil.test:8080/x")));
        // even an in-scope sibling host is NOT an authenticated origin (creds stay on the seed)
        assert!(!scope.allows(&url("http://b.test:9090/y")));
    }

    #[test]
    fn netscape_parses_tab_lines_and_skips_comments() {
        let txt = "# Netscape HTTP Cookie File\n\
                   127.0.0.1\tFALSE\t/\tFALSE\t0\tsid\tSECRET\n\
                   #HttpOnly_.example.com\tTRUE\t/\tTRUE\t0\ttok\tVAL\n\
                   malformed line without tabs\n";
        let cookies = parse_netscape(txt.as_bytes());
        assert_eq!(cookies.len(), 2);
        assert_eq!(cookies[0].name, "sid");
        assert_eq!(cookies[0].value, "SECRET");
        assert!(!cookies[0].domain_cookie); // host-only IP
        assert!(cookies[1].domain_cookie); // leading-dot + TRUE flag
        assert!(cookies[1].secure);
    }

    #[test]
    fn json_export_parses_array() {
        let json = r#"[
            {"name":"sid","value":"S","domain":"127.0.0.1","path":"/","secure":false,"hostOnly":true},
            {"name":"x","value":"Y","domain":".example.com"}
        ]"#;
        let cookies = parse_json_cookies(json.as_bytes()).unwrap();
        assert_eq!(cookies.len(), 2);
        assert_eq!(cookies[0].name, "sid");
        assert!(!cookies[0].domain_cookie);
        assert!(cookies[1].domain_cookie);
    }

    #[test]
    fn imported_host_only_cookie_is_returned_for_matching_host() {
        let mut store = CookieStore::new();
        ImportedCookie {
            domain: "127.0.0.1".into(),
            path: "/".into(),
            secure: false,
            domain_cookie: false,
            name: "sid".into(),
            value: "SECRET".into(),
        }
        .insert_into(&mut store);
        let got: Vec<_> = store
            .get_request_values(&url("http://127.0.0.1:1234/anything"))
            .map(|(n, v)| (n.to_string(), v.to_string()))
            .collect();
        assert!(
            got.iter().any(|(n, v)| n == "sid" && v == "SECRET"),
            "host-only cookie should match any port on the host: {got:?}"
        );
        // and must NOT be offered to a different host
        let other = store
            .get_request_values(&url("http://other.test/x"))
            .count();
        assert_eq!(other, 0, "cookie must not leak to a different host");
    }
}
