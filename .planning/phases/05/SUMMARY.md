# Phase 5 — Summary: Stateful authentication (session lifecycle)

**Verdict: PASSED.** All four Phase-5 ROADMAP success criteria hold with real, deterministic,
network-free test evidence (see `VERIFICATION.md`). `evocrawl crawl <URL>` can now establish and
maintain a **login session** across a long crawl via the stateful mechanisms — generic **form login**
with hidden-CSRF capture (AUTH-01), **OAuth2** authorization-code+PKCE and client-credentials
(AUTH-05), and an **auth-aware bounded re-login** guard that re-authenticates on session loss and
gives up cleanly after its bound (AUTH-06). The single-static-musl + rustls-only invariants still
hold — critically, `oauth2` was integrated with **no** second reqwest (0.12) and **no** second TLS
stack. Tests are deterministic and network-free (**75 passed**, up from 60).

## What shipped

Three new modules + wiring through auth/fetch/crawl/config/cli (POC files untouched):

- **`src/login.rs`** (new) — **AUTH-01 generic form login** (STACK §4a, HTTP-first, no browser):
  - `struct FormLogin { login_url, user_field, pass_field, username, password }` — `Debug` redacts
    the password.
  - `submit(login, client)`: GET the login page → parse the form with `scraper` (in a scope that
    drops the `!Send` DOM before the next `.await`) → **generic form detection** (the form carrying
    `input[name=pass_field]`, else any `type=password` input, else the first form — never a hardcoded
    per-app selector, avoiding the POC's `login.js` landmine) → capture **every** input incl. hidden
    anti-CSRF tokens → merge the configured username/password → POST as
    `application/x-www-form-urlencoded` (built with `url::form_urlencoded`, so no extra reqwest
    feature). Success is judged by the **final URL** (not the followed-redirect status), so a login
    that bounces back to the login page is correctly treated as a failure.
  - `is_login_location()` — the shared login-page heuristic (also used by the re-login guard).
- **`src/oauth.rs`** (new) — **AUTH-05 OAuth2** via a custom `AsyncHttpClient` **closure** over the
  existing reqwest 0.13 rustls client (the crux that avoids `oauth2` bundling reqwest 0.12 + a second
  TLS stack): `OAuth2Grant` + `OAuth2Settings` (Debug redacts secret/code/verifier);
  `build_token_client` (rustls-ring, `redirect::Policy::none()` for SSRF, STACK §3); `pkce_pair`,
  `authorize_url`, `exchange_client_credentials`, `exchange_code`, and `obtain_token` (dispatches by
  grant). `OAuthHttpError` (thiserror) satisfies the trait's `std::error::Error` bound.
- **`src/session.rs`** (new) — **AUTH-06 bounded re-login guard** (`ReloginGuard`): `ReAuth`
  (`Form`/`OAuth`/`None`), `ensure(seen_gen) -> Outcome` holding an async mutex across
  backoff+attempt so exactly one re-auth runs at a time (peers get `Refreshed`, no thundering herd);
  **exponential backoff** `base * 2^(n-1)` (shift capped); once `attempts >= max` it sets `gave_up`
  and every later `ensure` returns `GaveUp` — the state that guarantees **no infinite loop**.
  `detects(redirect_location, final_url, body)` flags auth loss (login redirect / configured marker).
- **`src/auth.rs`** — `Auth` gains `Form(FormLogin)` and `OAuth2(OAuth2Settings)` (Debug redacted);
  `state_label` → `"form"`/`"oauth2"`. `AuthContext` gains `oauth_token: Option<Arc<parking_lot::RwLock<String>>>`
  and attaches it as a Bearer header on-origin (the cell is re-writable by the guard on re-auth).
- **`src/fetch.rs`** — `build_login_client` (shared jar, **redirects ON** — login flows depend on the
  post-login 302; distinct from the crawl client's `Policy::none`).
- **`src/crawl.rs`** — `crawl()` setup establishes the session up front (form login / OAuth token
  fetch), builds the `ReloginGuard`, and wires it (Arc) into `WorkerCtx`. `fetch_one` runs the guard's
  detection on the authenticated origin and, on auth loss, re-authenticates (bounded) and re-issues
  the request once with the fresh session; local + global bounds guarantee termination. `CrawlReport`
  gains `relogin_attempts`/`relogin_succeeded`/`auth_gave_up` (read from the guard after the loop,
  surfaced in `summary()`). `build_auth()` selects Form → OAuth2 → the Phase-4 stateless mechanisms.
- **`src/config.rs` / `src/cli.rs`** — new fields/flags: `--form-login-url`, `--form-user-field`,
  `--form-pass-field`, `--form-username`, `--form-password`; `--oauth-flow`, `--oauth-client-id`,
  `--oauth-client-secret`, `--oauth-auth-url`, `--oauth-token-url`, `--oauth-redirect-url`,
  `--oauth-scope`, `--oauth-code`, `--oauth-pkce-verifier`; `--relogin-max-attempts`,
  `--relogin-backoff-ms`, `--relogin-marker`. Secrets use the `Secret` newtype and load from
  `EVOCRAWL_*`; figment-layered like every knob.

Tests: `tests/auth.rs` extended with a stateful in-process fixture (login form + hidden CSRF, mock
OAuth token endpoint, session-expiry logic) — 4 new integration tests (form-login+CSRF, OAuth2 both
flows, bounded re-login recovers, bounded re-login gives up). Plus 11 new unit tests across
login/oauth/session.

## Actual resolved crate versions (from `Cargo.lock`)

| crate | resolved | notes |
|---|---|---|
| oauth2 | 5.0.0 | `default-features = false`; pure-Rust deps only — **no** reqwest/TLS. Closure `AsyncHttpClient` over reqwest 0.13 |
| http | 1.4.2 | construct `http::Response<Vec<u8>>` in the closure (already in-tree via reqwest 0.13) |
| parking_lot | 0.12.5 | sync `RwLock` for the shared OAuth token cell (already transitively present) |

Still a **single** reqwest **0.13.4** and **no** openssl-sys/native-tls/aws-lc (grep in
`VERIFICATION.md`). Form submission uses `url::form_urlencoded` (existing dep) — no extra reqwest
feature added.

## Design decisions (derived; no design fork)

1. **oauth2 via a closure, not its bundled client.** `oauth2 5.0` default features pin reqwest 0.12 +
   rustls-tls (a second TLS stack). `default-features = false` + a custom `AsyncHttpClient` closure
   over the existing reqwest 0.13 client keeps the tree at one reqwest and one TLS backend — verified
   before writing code and re-verified in `VERIFICATION.md`.
2. **Authorization-code + PKCE is a two-step CLI flow.** A headless crawler cannot perform the
   interactive browser consent (that is the opt-in browser fallback, out of Phase-5 scope). The
   crate generates PKCE + the authorize URL; the operator visits it and re-runs with
   `--oauth-code` + `--oauth-pkce-verifier`, which `exchange_code` redeems. The exchange mechanics
   (incl. that the PKCE `code_verifier` is sent) are exercised end-to-end by the mock token endpoint.
   Client-credentials is fully automatic. Re-login for OAuth uses client-credentials re-fetch.
3. **Bounded re-login with a shared, serialized guard.** The async-mutex-guarded attempt counter +
   generation makes re-auth single-flight (no thundering herd) and monotonic; the `max_attempts`
   bound + `gave_up` latch make a permanently-failing login terminate cleanly — the explicit
   opposite of the POC's silent/unbounded retry (LANDMINES §D-24/26).
4. **Login success by final URL, not status.** Because the login client follows redirects, a failed
   login that 302s back to `/login` ends on a 200; judging success by the final URL (login page ⇒
   failure) is what lets the guard correctly count a permanent failure toward its bound.
5. **OAuth token in a shared `parking_lot::RwLock` cell** read per request by `AuthContext` and
   re-written by the guard on re-auth — so a refreshed token takes effect crawl-wide without
   rebuilding the context.

## Standing invariants — status this phase

- Single static musl binary (default build): ✅ `file` → `statically linked, stripped`; `ldd` →
  `not a dynamic executable` (4.8M), built via `cargo zigbuild`.
- rustls only, no OpenSSL/native-tls/aws-lc: ✅ `grep` on `Cargo.lock` empty; single reqwest 0.13.4;
  oauth2 added no TLS backend.
- Deterministic, network-free tests: ✅ all 75 tests use in-process fixtures or pure logic.

## Not done (correctly out of scope)

The analysis ladder (Phase 6–7), release engineering (Phase 8), and the opt-in headless-browser
login fallback (STACK §4b — only for JS-driven SPA logins) are deliberately excluded. The auth
subsystem (stateless + stateful) + SEC-01/02 guards are now the complete foundation the analysis
ladder builds on.
