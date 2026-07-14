# Phase 5 — Context: Stateful authentication (session lifecycle)

**Goal (ROADMAP Phase 5):** the *stateful* auth mechanisms — establish and maintain a login
session across a long crawl. Requirements **AUTH-01** (form login), **AUTH-05** (OAuth2), **AUTH-06**
(auth-aware bounded re-login). Builds directly on the Phase-4 stateless-auth foundation.

## Success criteria (from ROADMAP)

1. Form login submits credentials (incl. hidden CSRF fields), captures session cookies, and
   subsequent requests are authenticated.
2. OAuth2 (authorization-code+PKCE and client-credentials) obtains a token (via the reqwest-0.13
   client, **no second TLS stack**) that is attached to requests.
3. On session loss (login redirect / logout marker) the crawler re-authenticates and continues,
   with **bounded retries + backoff** (a permanently-failing login gives up instead of looping).
4. An authenticated crawl reaches pages an unauthenticated crawl cannot (demonstrable surface delta).

## Inherited foundation (Phase 4 — `src/auth.rs`, `src/fetch.rs`, `src/crawl.rs`)

- `enum Auth { None, Basic, Digest, Bearer, ApiKey, ImportedSession }` — `Debug` hand-redacts every
  secret. `Auth::resolve(...)` derives the mechanism from config strings by fixed precedence.
- `AuthScope` — the authenticated origin = the **seed's `host:port` authority only**; `allows(&Url)`
  gates credential attachment (SEC-02).
- `AuthContext { auth, scope, origin_headers, digest }` (Arc-shared in `WorkerCtx`): `apply()` attaches
  Basic/Bearer/API-key + headers **only** on-origin; `send()` routes Digest through diqwest, else
  `apply().send()`. `state_for(url)` → per-page auth label.
- Shared cookie jar: `build_jar()` → `Arc<CookieStoreMutex>`, wrapped in `OriginScopedJar` (port-aware
  SEC-02 gate) and installed as the crawl client's `cookie_provider`. **Every `Set-Cookie` is captured.**
- `build_crawl_client<C>()` — rustls(ring), `redirect::Policy::none()` (manual scope-checked redirects,
  SEC-01), generic over the cookie provider.
- Crawl loop: coordinator + bounded workers; `fetch_one` calls `ctx.auth.send(client.get(url), &url)`.
- `CrawlReport.fetched[].auth_state` records the mechanism label per page.

## Key constraints & landmines

- **CRITICAL build invariant:** integrating `oauth2` must NOT add a second `reqwest` (0.12) or a second
  TLS backend. Use `oauth2 = { default-features = false }` + a custom `AsyncHttpClient` **closure**
  over the existing reqwest 0.13 client. Verified: `oauth2` 5.0 with `default-features=false` pulls
  only pure-Rust deps (base64, chrono, getrandom, http, rand, serde, sha2, thiserror, url) — **no
  reqwest, no TLS**. `Cargo.lock` still shows a single `reqwest 0.13.4` and no
  openssl-sys/native-tls/aws-lc-sys (confirmed before writing code).
- **SSRF:** the OAuth token-exchange client uses `redirect::Policy::none()` (STACK §3).
- **STACK §4a form login (HTTP-first, no browser):** GET login page → parse `<form>` with `scraper` →
  capture ALL inputs incl. hidden anti-CSRF tokens → merge configured user/pass field values → POST
  `application/x-www-form-urlencoded` (reqwest `.form()`) → shared jar captures `Set-Cookie`. Login
  client keeps **redirects ON** (login flows depend on the post-login 302).
- **POC anti-patterns to avoid (`LANDMINES.md`):**
  - D-24/26 silent/unbounded re-login → AUTH-06 uses **bounded** attempts + exponential backoff and
    gives up cleanly (no infinite loop).
  - E-32 `login.js` hardcoded per-app selectors → form detection is **generic** (locate the form by its
    password field / configurable field names), never hardcoded per target.
- **scraper `Html` is not `Send`** — parse the login page into owned `(action, method, fields)` in a
  scope and drop the DOM *before* any `.await`.
- **Standing invariants:** default `cargo build --release --target x86_64-unknown-linux-musl` fully
  static; rustls-only; deterministic network-free tests.

## Out of scope (correctly deferred)

Analysis ladder (Phase 6–7), release engineering (Phase 8), the opt-in headless-browser login
fallback (STACK §4b — only needed for JS-driven SPA logins; not a Phase-5 requirement).
