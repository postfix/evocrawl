# STACK — Authentication, Opt-In Headless-Browser Fallback, and Static-musl Build Pipeline

**Scope:** the auth subsystem (5 mechanisms), the opt-in headless-browser fallback, and the `x86_64-unknown-linux-musl` single-static-binary build/packaging pipeline for the new Rust security-testing crawler.
**Non-goal:** crawler core / HTML parsing / frontier (sibling task).
**Date:** 2026-07-14. All versions verified against upstream `Cargo.toml`/`lib.rs` on GitHub + crates.io registry API. Constraints honored: tokio async, **rustls (not OpenSSL)**, single static musl binary as default, browser as opt-in external runtime dep.

> **Headline finding (breaking, verify before you pin anything):** `reqwest` **0.13** flipped its **default TLS backend from `native-tls` to `rustls`**, and rustls now defaults to the **`aws-lc-rs`** crypto provider (needs CMake/NASM/C). For a frictionless pure-static musl build you will override the provider to **`ring`**. See §6.

---

## Version snapshot (source-verified, current stable)

| Crate / tool | Version | Last release | License | Maintenance |
|---|---|---|---|---|
| `reqwest` | **0.13.4** | 2026-05-25 | MIT OR Apache-2.0 | Active (seanmonstar) |
| `cookie_store` | **0.22.1** | 2026-02-16 | MIT OR Apache-2.0 | Active (pfernie) |
| `reqwest_cookie_store` | **0.10.0** | 2026-01-20 | MIT OR Apache-2.0 | Active (pfernie) |
| `diqwest` (digest) | **3.2.0** | 2026-02-03 | MIT | Active (maoertel); edition 2024 |
| `oauth2` | **5.0.0** | 2025-01-21 | MIT OR Apache-2.0 | Active (ramosbugs); 5.1.0 on `main`, unreleased |
| `chromiumoxide` (CDP) | **0.9.1** | 2026-02-25 | MIT OR Apache-2.0 | Active (mattsse); edition 2024 |
| `fantoccini` (WebDriver) | **0.22.1** | 2026-02-28 | MIT OR Apache-2.0 | Active (jonhoo) |
| `thirtyfour` (WebDriver) | **0.37.2** | 2026-07-05 | MIT OR Apache-2.0 | Active (stevepryde) |
| `cargo-zigbuild` | **0.23.0** | 2026-06-16 | MIT | Active (messense) |
| `cross` | **0.2.5** | 2023-02-04 | MIT OR Apache-2.0 | **Stale** (no stable release since 2023; `main` still moves) |
| `mimalloc` | **0.1.52** | 2026-05-22 | MIT | Active (purpleprotocol) |
| `tikv-jemallocator` | **0.7.0** | 2026-05-25 | MIT OR Apache-2.0 | Active |

---

## 1. HTTP auth primitives (Basic, Digest, Bearer / API-key, cookie plumbing)

The base client is **`reqwest` 0.13.4** built with **rustls** (`default-features = false` + explicit rustls/cookies features, see §6). Everything below is a thin layer over one shared `reqwest::Client`.

### 1a. HTTP Basic — built into reqwest (no extra crate)
`RequestBuilder::basic_auth` is native. Verified signature from `src/async_impl/request.rs`:

```rust
pub fn basic_auth<U, P>(self, username: U, password: Option<P>) -> RequestBuilder
where U: fmt::Display, P: fmt::Display;
```

Emits a preemptive `Authorization: Basic base64(user:pass)` header. No round-trip, works over rustls transparently.

### 1b. HTTP Digest — `diqwest` 3.2.0 (recommended) — TLS-agnostic, rustls-compatible
`diqwest` extends reqwest with a `WithDigestAuth` trait. It does **not** bundle TLS — it depends on `reqwest = { version = "0.13", default-features = false }` and `digest_auth = "0.3"`, so it inherits whatever TLS backend *you* configured on the client (i.e. rustls). Confirmed from its `Cargo.toml` (edition 2024).

```rust
// verified from diqwest src/lib.rs
use diqwest::WithDigestAuth;                 // async trait
let resp = client.get(url).send_digest_auth(("user", "pass")).await?;

// caching variant avoids the 401 challenge on subsequent requests:
use diqwest::{WithDigestAuth, DigestAuthSession};
let session = DigestAuthSession::new("user", "pass");
let r1 = client.get(url1).send_digest_auth(&session).await?;  // 401 -> auth -> 200
let r2 = client.get(url2).send_digest_auth(&session).await?;  // preemptive, no 401
```

Behavior (from crate docs): initial request runs; on `401` it parses `WWW-Authenticate`, computes the answer, and replays with `Authorization`. Non-401 responses pass through untouched.

**Alternative — manual `digest_auth` crate:** you *could* drive `digest_auth` (`AuthContext`) yourself. Not worth it — `diqwest` is the maintained, tested wrapper and its `DigestAuthSession` gives you preemptive auth for crawl throughput. Recommend `diqwest`.

### 1c. Bearer token / API-key header injection — built into reqwest + `default_headers`
Bearer is native:
```rust
pub fn bearer_auth<T>(self, token: T) -> RequestBuilder where T: fmt::Display;  // Authorization: Bearer <token>
```
For arbitrary API-key schemes (`X-API-Key`, `Authorization: Token …`, custom header names) and to inject on **every** request without per-call code, bake them into the client:
```rust
let mut h = reqwest::header::HeaderMap::new();
h.insert("X-API-Key", HeaderValue::from_str(key)?);          // mark sensitive: set_sensitive(true)
let client = reqwest::Client::builder().default_headers(h).build()?;
```
No extra crate. Model the crawler's auth config as an enum: `Basic{u,p} | Digest{u,p} | Bearer(token) | ApiKey{header,value} | Cookies(store) | OAuth2(cfg)` and apply the right builder call / default header when constructing requests.

### 1d. Cookie session store — `reqwest_cookie_store` 0.10.0 + `cookie_store` 0.22.1
reqwest's own `cookies` feature enables an in-memory jar, but it is **not directly inspectable/serializable**. For a security tool you want to *capture, persist, import and export* the jar — that is exactly what `reqwest_cookie_store` provides: a `CookieStoreMutex` / `CookieStoreRwLock` implementing `reqwest::cookie::CookieStore` and wrapping `cookie_store::CookieStore`.

```rust
use reqwest_cookie_store::CookieStoreMutex;
use std::sync::Arc;
let jar = Arc::new(CookieStoreMutex::new(cookie_store::CookieStore::default()));
let client = reqwest::Client::builder()
    .cookie_provider(Arc::clone(&jar))   // shared, inspectable jar
    .build()?;
// after a form login, `jar.lock()` exposes every Set-Cookie the server sent.
```
`reqwest_cookie_store` 0.10 depends on `reqwest ^0.13` + `cookie_store ^0.22` — aligned with our stack.

### §1 recommendation table
| Need | Pick | Why | Alternative / why not |
|---|---|---|---|
| Basic | `reqwest::basic_auth` | native, zero-dep, rustls-transparent | — |
| Digest | **`diqwest` 3.2.0** | maintained, TLS-agnostic (rustls), session caching | manual `digest_auth` — more code, no wrapper |
| Bearer | `reqwest::bearer_auth` | native | — |
| API key / custom header | `default_headers` on client | applies globally, no dep | per-request `.header()` — repetitive |
| Session cookies | **`reqwest_cookie_store` 0.10 + `cookie_store` 0.22** | inspectable + serializable jar | reqwest built-in `cookies` — opaque, can't export |

**Confidence: HIGH** (all signatures/manifests read from source).

---

## 2. Session/cookie modeling + import/export (Netscape, JSON, headers/HAR)

`cookie_store` 0.22.1 is the model. Default features: `public_suffix` + `serde_json` (domain-matching + JSON serde). Verified export/import surface from `src/cookie_store.rs`:

```rust
// generic, format-agnostic (canonical API):
pub fn save<W,E,F>(&self, writer: &mut W, cookie_to_string: F) -> StoreResult<()>
    where W: Write, F: Fn(&Cookie<'static>) -> Result<String,E>;
pub fn save_incl_expired_and_nonpersistent<W,E,F>(&self, writer: &mut W, f: F) -> StoreResult<()>;
pub fn load<R,E,F>(reader: R, cookie_from_str: F) -> StoreResult<CookieStore>
    where R: BufRead, F: Fn(&str) -> Result<Cookie<'static>,E>;
pub fn load_all<R,E,F>(reader: R, f: F) -> StoreResult<CookieStore>;   // includes expired
pub fn from_cookies<I,E>(iter: I, include_expired: bool) -> Result<Self,E>
    where I: IntoIterator<Item = Result<Cookie<'static>,E>>;
// JSON convenience wrappers (delegate to save/load with serde_json):
pub fn save_json<W: Write>(&self, w: &mut W) -> StoreResult<()>;
pub fn load_json<R: BufRead>(reader: R) -> StoreResult<CookieStore>;
```

**Import strategies for the four mechanism-(d) sources:**

| Source format | Approach |
|---|---|
| **JSON export** (our own persisted jar, or `EditThisCookie`-style) | `CookieStore::load_json` / `load` with `serde_json` — native. |
| **Netscape `cookies.txt`** (curl/wget/browser export) | `cookie_store` has **no built-in Netscape parser**. Parse the tab-separated lines yourself (`domain \t flag \t path \t secure \t expiry \t name \t value`), build `cookie::Cookie` values, and feed them through `CookieStore::from_cookies(...)`. ~30 lines; no extra crate needed. |
| **Browser dump / `document.cookie`** | Split on `;`, construct `cookie::Cookie::build((name,value)).domain(d).path("/")`, `from_cookies`. |
| **HAR file / headers file** | HAR is JSON (`log.entries[].request.cookies` / `headers`, and `response.headers` `Set-Cookie`). Parse with `serde_json` (no dedicated HAR crate warranted for a targeted extraction), pull `Set-Cookie` / `Cookie` headers, convert to `cookie::Cookie`, `from_cookies`. A raw **headers file** (`Cookie: a=b; c=d`) is even simpler — split and insert. |

Model note: keep the live jar as the `Arc<CookieStoreMutex>` from §1d so imports and crawl-captured cookies share one store; serialize on shutdown, re-hydrate on start.

**Alternative considered:** the `cookie` crate's `CookieJar` alone — rejected; it has no domain/path matching or public-suffix logic, which `cookie_store` provides and reqwest requires.

**Caveats:**
- `save_json`/`load_json` are convenience shims; prefer the generic `save`/`load` if you want RON (`serde_ron` feature) or custom formats.
- `public_suffix` feature bundles a PSL for correct cross-domain rejection — keep it on for a security tool (prevents cookie leakage across registrable domains).

**Confidence: HIGH.**

---

## 3. OAuth2 in Rust — `oauth2` 5.0.0

Verified from `oauth2/src/lib.rs` (5.0.0 tag). It is a strongly-typed, transport-pluggable implementation of **RFC 6749** plus **token introspection (RFC 7662)** and **revocation (RFC 7009)**.

**Flows supported (from the crate's own doc index):**
- **Authorization Code Grant w/ PKCE** (`PkceCodeChallenge::new_random_sha256()` → `authorize_url` → `exchange_code().set_pkce_verifier(...)`) — the primary flow.
- **Client Credentials Grant** (`exchange_client_credentials()`) — machine-to-machine; ideal for the crawler authenticating itself to an API surface.
- **Resource Owner Password Credentials Grant** (`exchange_password()`).
- **Implicit Grant.**
- **Device Authorization Flow** (RFC 8628).
- **Refresh** via `exchange_refresh_token(&RefreshToken)`; token responses expose `access_token()`, `refresh_token()`, `expires_in()`.

**HTTP client / rustls:** default features are `["reqwest", "rustls-tls"]` → it pulls **`reqwest = "0.12"`** and enables `reqwest/rustls-tls`. The async client is auto-implemented: `AsyncHttpClient` is blanket-impl'd for any `Fn(HttpRequest) -> Future<Output=Result<HttpResponse,E>>`, and `reqwest::Client` satisfies it. You call `client.exchange_code(...).request_async(&http_client).await`.

> **Security (from oauth2 docs):** configure the HTTP client to **not follow redirects** (`reqwest::redirect::Policy::none()`) to avoid SSRF during token exchange. Bake this into the dedicated OAuth client.

**⚠ Version-skew caveat (important for our single-tree build):** published `oauth2` **5.0.0 pins `reqwest 0.12`**, while our core uses `reqwest 0.13`. Enabling `oauth2`'s default features would drag a **second copy of reqwest (0.12) and a second rustls/TLS stack** into the binary — bloat + duplicate crypto. Two clean mitigations:

1. **Recommended now:** `oauth2 = { version = "5.0", default-features = false }` and implement the tiny `AsyncHttpClient` closure over your existing **reqwest 0.13** client:
   ```rust
   let http = |req: oauth2::HttpRequest| { let c = client.clone(); async move { /* map http::Request -> reqwest -> http::Response */ } };
   ```
   This reuses the single reqwest 0.13 + rustls stack — no duplication.
2. **Watch:** `oauth2` **5.1** (on `main`) splits out **`oauth2-reqwest`** which targets **`reqwest 0.13`**. When 5.1 ships to crates.io, switch to `oauth2 { default-features=false } + oauth2-reqwest` for a first-class 0.13 integration. (Currently `oauth2-reqwest` is `0.1.0-alpha.3`, unreleased.)

### §3 recommendation table
| Aspect | Verdict |
|---|---|
| Crate | **`oauth2` 5.0.0**, `default-features = false` |
| Flows to wire | Authorization-Code + PKCE, **Client-Credentials**, refresh-token |
| TLS | reuse core reqwest 0.13 **rustls** client via custom `AsyncHttpClient` (avoid the bundled reqwest 0.12) |
| Redirects | `Policy::none()` (SSRF) |
| Alternative | `openidconnect` (built on `oauth2`) — only if you need OIDC ID-token validation; overkill here |

**Confidence: HIGH** on flows/API (read from 5.0.0 source); **HIGH** on the reqwest-0.12-vs-0.13 skew (read both manifests).

---

## 4. Form-login: HTTP-client path vs. browser fallback

Two tiers; try the cheap one first.

### 4a. No-browser form login (default, covers the majority)
Pure HTTP, fully static, fast:
1. GET the login page.
2. Parse the `<form>` with the crawler-core HTML parser (sibling task's `scraper`/`tl`/`lol_html`): capture `action`, `method`, all `<input>` name/value pairs — **including hidden anti-CSRF tokens** (`__RequestVerificationToken`, `authenticity_token`, `csrf`, ViewState, etc.).
3. Merge in the configured username/password field names.
4. `client.post(action).form(&fields).send()` (reqwest `form` feature → `application/x-www-form-urlencoded`).
5. The shared `Arc<CookieStoreMutex>` (§1d) **captures every `Set-Cookie`** automatically; subsequent requests are authenticated.
6. Detect success by redirect target / absence of the login form / presence of a session cookie.

This handles classic server-rendered logins, hidden CSRF tokens, and multi-field forms **without any browser**. Keep redirects **on** here (login flows depend on the post-login 302).

### 4b. Browser-delegated login (fallback, opt-in)
Required only when the login is **JS-driven**: SPA login, client-side token minting, WAF/bot-JS challenges, dynamic field names, reCAPTCHA-style flows, or `Set-Cookie` written by script. Here you drive an external Chrome (§5), let it execute the login, then **export the resulting cookies back into the reqwest jar** (CDP `Network.getAllCookies` / `Storage.getCookies`) so the fast HTTP client resumes the crawl authenticated. This keeps the browser as a narrow, opt-in bootstrap, not the crawl engine.

| Login type | Path |
|---|---|
| Server-rendered form, hidden CSRF | **4a HTTP** (default, static) |
| SPA / JS-minted session / bot-JS | **4b browser** (opt-in) → hand cookies back to reqwest |

**Confidence: HIGH** (mechanism), design-level.

---

## 5. Headless-browser fallback — chromiumoxide vs fantoccini vs thirtyfour

All three drive an **external browser**; **none can be statically linked** (see the explicit statement below).

| Crate | Ver | Protocol | Needs at runtime | Async/tokio | JS render + DOM/links/forms | Notes |
|---|---|---|---|---|---|---|
| **`chromiumoxide`** | 0.9.1 | **CDP** (direct) | External **Chrome/Chromium** binary | **tokio-only** (verified) | Yes — `page.content()`, `find_elements`, `execute(...)` any CDP cmd | No driver process; talks CDP over a localhost WebSocket. `which`-based auto-detect of Chrome. |
| `fantoccini` | 0.22.1 | **WebDriver (W3C)** | External **WebDriver server** (`chromedriver`/`geckodriver`) **+** browser | tokio (hyper) | Yes — `form()`, `find()`, `source()` | Needs a driver on `:4444`; two moving parts. |
| `thirtyfour` | 0.37.2 | **WebDriver (W3C)** + optional CDP/BiDi | External **chromedriver/Selenium** **+** browser | tokio | Yes — richest API, `cdp`/`bidi` opt-in features | Heaviest; Selenium-Grid capable; `rustls-tls` default. |

**Recommendation: `chromiumoxide` 0.9.1.** Rationale for this crawler:
- **CDP-direct** = one external dependency (Chrome), no separate `chromedriver`/Selenium daemon to install, health-check and version-match. fantoccini/thirtyfour add a *second* external process.
- **tokio-native** (README: "only supports the tokio runtime") — matches the core runtime with zero bridging.
- Rich low-level access: `page.content()` for rendered HTML, `find_elements` for links/forms, and `Page::execute(<any CdpCommand>)` (e.g. `Network.getAllCookies` to export cookies back to reqwest per §4b).
- **rustls-clean:** chromiumoxide's CDP transport is a **plaintext localhost WebSocket** (`async-tungstenite`), so it needs **no TLS at all** for control. Its `rustls`/`native-tls` + `zip*` features only gate the optional **`fetcher`** (auto-downloading a Chromium). Leave `fetcher` **off** and it pulls no TLS backend of its own — you supply the Chrome binary.

**Why not fantoccini/thirtyfour:** both are excellent WebDriver clients but impose the WebDriver-server tax (extra process, extra failure mode) with no upside for a headless render-and-scrape fallback. thirtyfour's Selenium/Grid features are irrelevant here.

### Explicit statement — the browser fallback breaks single-binary self-containment
> **Any of these three requires an external Chrome/Chromium (chromiumoxide, via CDP) or an external WebDriver server *plus* browser (fantoccini/thirtyfour). A browser cannot be statically linked into the Rust binary. Enabling the browser fallback therefore *breaks the single-static-binary self-containment guarantee* — the binary becomes a static core that *shells out to* an external, dynamically-provided Chrome.**

**Mitigation (mandatory):**
1. **Cargo feature gate.** Put chromiumoxide behind an **off-by-default** `browser` feature. `cargo build` (default) links **zero** browser code → the artifact stays a fully static, self-contained musl binary. `cargo build --features browser` opts in.
2. **Runtime Chrome detection.** At startup, when `--render`/`browser` is requested, locate Chrome (chromiumoxide uses the `which` crate + honors an explicit path via `BrowserConfig::builder().chrome_executable(path)`; also accept a `--chrome-path` flag / `CHROME`/`CHROMIUM` env). If absent → log a clear warning and **gracefully degrade to HTTP-only** crawling instead of failing.
3. Never enable chromiumoxide's `fetcher` in the shipped build (it would pull a TLS stack + zip and imply downloading binaries at runtime).

**Confidence: HIGH** (Chrome-requirement and tokio-only verified from chromiumoxide README+Cargo.toml; WebDriver requirement verified from fantoccini/thirtyfour READMEs).

---

## 6. Static-musl build pipeline + single-binary packaging

**Target:** `x86_64-unknown-linux-musl`. The build host here is already x86_64 Linux, so this is a **native** musl target build — the simplest case.

### 6a. TLS on musl (the crux)
`reqwest` 0.13's default `rustls` feature selects the **`aws-lc-rs`** provider, which needs a C/C++ toolchain (CMake/NASM) and is the classic source of musl/cross build breakage. Two viable routes:

- **Recommended — rustls + `ring` provider (lowest friction, pure-static):**
  ```toml
  reqwest = { version = "0.13", default-features = false, features = ["rustls-no-provider", "http2", "gzip", "brotli", "json", "cookies", "stream"] }
  rustls  = { version = "0.23", default-features = false, features = ["ring", "std", "tls12"] }
  webpki-roots = "0.26"   # bundled CA roots -> no reliance on /etc/ssl in the static binary
  ```
  Install the provider once at startup and hand reqwest a preconfigured config:
  ```rust
  rustls::crypto::ring::default_provider().install_default().expect("crypto provider");
  // build ClientConfig with webpki_roots, then Client::builder().use_preconfigured_tls(cfg)
  ```
  `ring` builds cleanly on musl with only `cc`; **`webpki-roots`** embeds the trust store so the binary is truly self-contained (the default `rustls-platform-verifier` reads the OS store at runtime, which a bare static deployment may lack).

- **Alternative — keep `aws-lc-rs`, build with `cargo-zigbuild`:** `zig cc` supplies a full C/C++ cross toolchain, so `aws-lc-sys` compiles for musl without hand-installing CMake/NASM. Fewer code changes (keep reqwest defaults) at the cost of the zig dependency. Fine if you prefer aws-lc-rs's performance/FIPS lineage.

- **Avoid `native-tls`/OpenSSL:** violates the rustls constraint and `openssl-sys` brings its own musl static-link pain (`vendored` helps but adds C build). Explicitly rejected.

### 6b. Build tooling — `cargo-zigbuild` recommended
| Tool | Verdict |
|---|---|
| **`cargo-zigbuild` 0.23.0** | **Recommended.** Actively maintained (2026-06); uses `zig` as linker/C-toolchain; handles musl static + glibc-version pinning; excellent with rustls; no Docker. Best for reproducible cross builds and for the aws-lc-rs route. |
| Plain `cargo build --target x86_64-unknown-linux-musl` | **Simplest here** — host is x86_64 Linux; `rustup target add x86_64-unknown-linux-musl` + (for `ring`/mimalloc C bits) `musl-gcc`. Sufficient for the ring route on this workstation. |
| `cross` 0.2.5 | **Fallback only.** Docker-isolated, reproducible, but **no stable release since 2023**; heavier (needs Docker daemon). Use if you want hermetic containerized builds and can't use zig. |

musl static linking is the target default for `*-linux-musl` (fully static CRT); if you hit dynamic-libc surprises, `RUSTFLAGS="-C target-feature=+crt-static"` (musl default) / verify with `ldd target/...` → "not a dynamic executable".

### 6c. Allocator — system vs mimalloc/jemalloc
musl's built-in allocator (mallocng, musl ≥1.2) is **correct but comparatively slow under high-concurrency, many-small-allocation workloads** — exactly a crawler's profile.
| Choice | Verdict |
|---|---|
| **`mimalloc` 0.1.52** | **Recommended (behind a `perf-alloc` feature).** Big throughput win over musl malloc; builds on musl via `cc` (a C dep, but statically linked → single binary preserved). `#[global_allocator] static A: MiMalloc = MiMalloc;` |
| `tikv-jemallocator` 0.7.0 | Viable alternative; historically finickier on musl than mimalloc; slightly larger. Choose if you want jemalloc profiling. |
| system (musl) | Keep as the **pure-Rust, zero-C default** if you value "no C at all" over peak throughput. Make the allocator a feature so both builds exist. |

Tradeoff summary: mimalloc/jemalloc each add a small C dependency (still statically linked). If "no C dependency whatsoever" is a hard requirement, stay on system malloc + `ring` (ring's asm is built via `cc` too — the only truly C-free path is system-malloc + a pure-Rust TLS provider, which rustls does not currently offer for full cipher coverage). Net: accept `cc` for `ring` (+optionally mimalloc); the binary remains a single static file.

### 6d. Size stripping & reproducibility
`[profile.release]`:
```toml
opt-level = "z"        # or "s"; "z" smallest, "s" balances speed
lto = "fat"
codegen-units = 1
panic = "abort"        # drops unwind tables; ensure no code relies on catch_unwind
strip = "symbols"      # cargo built-in strip
```
- Analyze with `cargo bloat --release`; the CDP-generated code in chromiumoxide is ~60k LOC — another reason to feature-gate it out of the default artifact.
- **Skip UPX** for a security tool: compressed binaries trigger AV/EDR heuristics and complicate forensics.
- **Reproducibility:** commit `Cargo.lock`, pin the toolchain (`rust-toolchain.toml`), pass `--remap-path-prefix`, set `SOURCE_DATE_EPOCH`; `cargo-zigbuild` gives the most deterministic cross output.

### 6e. How the optional browser keeps the default build static
The `browser` feature pulls `chromiumoxide` (+ its tokio `process`/`fs` usage) but **not** a browser binary and **not** a TLS backend (fetcher off). With the feature **off**, none of that code compiles in — `cargo build --target x86_64-unknown-linux-musl` yields a **fully static, self-contained** binary. With `--features browser`, the same static binary gains the ability to *spawn/attach to* an external Chrome at runtime; the Chrome remains an external, dynamically-provided dependency. The self-containment property is thus a **build-time toggle**, not a runtime surprise.

**Confidence: HIGH** on the aws-lc-rs/ring/musl mechanics and feature-gating (source + corroborated); **MEDIUM** on exact `profile.release` size numbers (environment-dependent — validate with `cargo bloat`/`ls -l` on your CI).

---

## 7. Recommended dependency + feature-flag layout

```toml
[dependencies]
tokio = { version = "1", features = ["rt-multi-thread", "macros", "net", "time", "sync", "fs", "process"] }
# --- HTTP core: reqwest 0.13 on rustls+ring, no default TLS/provider ---
reqwest = { version = "0.13", default-features = false, features = [
  "rustls-no-provider", "http2", "gzip", "brotli", "json", "cookies", "stream", "charset"
] }
rustls  = { version = "0.23", default-features = false, features = ["ring", "std", "tls12"] }
webpki-roots = "0.26"
# --- auth ---
cookie_store         = "0.22"
reqwest_cookie_store = "0.10"
diqwest              = { version = "3.2", optional = true }   # digest
oauth2               = { version = "5.0", default-features = false, optional = true }
serde = { version = "1", features = ["derive"] }
serde_json = "1"
# --- optional perf allocator ---
mimalloc = { version = "0.1", optional = true }
# --- optional browser fallback (OPT-IN; external Chrome required) ---
chromiumoxide = { version = "0.9", optional = true, default-features = false }  # fetcher OFF
which         = { version = "8", optional = true }             # runtime Chrome detection
futures = { version = "0.3", optional = true }

[features]
default    = ["auth-digest", "auth-oauth2"]     # fully static, no browser, ring TLS
auth-digest = ["dep:diqwest"]
auth-oauth2 = ["dep:oauth2"]
perf-alloc  = ["dep:mimalloc"]                  # mimalloc global allocator
browser     = ["dep:chromiumoxide", "dep:which", "dep:futures"]  # BREAKS single-binary self-containment
# TLS escape hatch: swap ring for aws-lc-rs when building via cargo-zigbuild
tls-awslc   = ["reqwest/rustls"]                # mutually exclusive with the ring setup above
```

**Default build (single static musl binary):**
```bash
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl        # ring + webpki-roots, no browser
# or, for hermetic/cross or the aws-lc-rs route:
cargo zigbuild --release --target x86_64-unknown-linux-musl
```
**With opt-in browser + allocator:**
```bash
cargo build --release --target x86_64-unknown-linux-musl --features "browser,perf-alloc"
# runtime still needs an external Chrome; binary detects it via `which` / --chrome-path
```

---

## 8. Confidence summary
- **HIGH** — every crate version, TLS default flip, feature name, and API signature was read directly from upstream `Cargo.toml`/`lib.rs`/README (reqwest 0.13.4, cookie_store 0.22.1, reqwest_cookie_store 0.10.0, diqwest 3.2.0, oauth2 5.0.0, chromiumoxide 0.9.1, fantoccini 0.22.1, thirtyfour 0.37.2).
- **HIGH** — browser fallback requires an external browser and cannot be static; feature-gate + runtime-detect mitigation.
- **HIGH** — oauth2 5.0.0 pins reqwest 0.12 (version-skew risk) vs core reqwest 0.13; mitigations given.
- **MEDIUM** — precise release-profile size figures and whether aws-lc-rs vs ring is faster for *your* traffic mix (validate empirically on CI).
- **WATCH** — oauth2 5.1 + `oauth2-reqwest` (reqwest 0.13) not yet on crates.io; adopt when released. `cross` has no stable release since 2023 — prefer `cargo-zigbuild`.
