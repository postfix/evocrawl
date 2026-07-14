# Phase 5 — Plan: Stateful authentication (session lifecycle)

## Dependencies (Cargo.toml)

- `oauth2 = { version = "5.0", default-features = false }` — strongly-typed OAuth2; **no** built-in
  HTTP client (we supply an `AsyncHttpClient` closure). Verified: no reqwest/TLS pulled.
- `http = "1"` — construct `http::Response<Vec<u8>>` in the closure (already transitively present via
  reqwest 0.13; adds no new TLS).
- reqwest `.form()` (urlencoded) is available without an extra feature.

## New modules

### `src/login.rs` — AUTH-01 (generic form login)
- `struct FormLogin { login_url, user_field, pass_field, username, password }` — `Clone`; `Debug`
  redacts the password.
- `pub async fn submit(login, client) -> Result<bool>`:
  1. GET `login_url`; read body (String), then parse in a scope (scraper `Html` is `!Send`).
  2. **Generic form detection:** pick the `<form>` containing `input[name=pass_field]`; else the form
     containing `input[type=password]`; else the first form. Capture `action` (resolved vs `login_url`),
     `method`, and **every** `<input name=…>` value — hidden anti-CSRF tokens included.
  3. Merge configured `user_field=username`, `pass_field=password` (override any parsed value).
  4. Drop the DOM; POST the action with `.form(&fields)` (or GET+query if the form method is GET).
  5. Cookies land in the shared jar automatically. Return success = POST status is 2xx **or** a
     redirect whose `Location` does not point back to a login marker (`login`/`signin`).
- `select_login_form` + `collect_fields` unit-tested (hidden-input capture, password-field detection).

### `src/oauth.rs` — AUTH-05 (OAuth2 via closure over reqwest 0.13)
- `enum OAuth2Grant { ClientCredentials, AuthorizationCode }`.
- `struct OAuth2Settings { grant, client_id, client_secret, auth_url, token_url, redirect_url,
  scopes, auth_code, pkce_verifier }` — `Clone`; `Debug` redacts secret/code/verifier.
- `fn oauth_http_client(reqwest::Client) -> impl AsyncHttpClient` — the closure mapping
  `oauth2::HttpRequest` (`http::Request<Vec<u8>>`) → reqwest send → `http::Response<Vec<u8>>`;
  `OAuthHttpError` (thiserror) is the `std::error::Error` the trait requires.
- `pub fn pkce_pair() -> (String challenge, String verifier)` (wraps `PkceCodeChallenge::new_random_sha256`).
- `pub fn authorize_url(settings, challenge) -> (String url, String csrf)`.
- `pub async fn exchange_client_credentials(settings, &reqwest::Client) -> Result<String token>`.
- `pub async fn exchange_code(settings, code, verifier, &reqwest::Client) -> Result<String token>`.
- `pub async fn obtain_token(settings, &reqwest::Client) -> Result<String>` — dispatches:
  ClientCredentials → `exchange_client_credentials`; AuthorizationCode → requires `auth_code` +
  `pkce_verifier` (obtained from a prior `authorize` step / redirect) → `exchange_code`.
- OAuth client built with `redirect::Policy::none()` (SSRF, STACK §3).

### `src/session.rs` — AUTH-06 (auth-aware bounded re-login guard)
- `enum ReAuth { None, Form { login, client }, OAuth { settings, http, token: Arc<RwLock<String>> } }`.
- `struct ReloginGuard { reauth, max_attempts, backoff_base, markers, login_path, state: Mutex<{ attempts, generation, gave_up }> }`.
- `pub async fn ensure(&self, seen_gen) -> Outcome { Reauthed(gen) | Refreshed(gen) | Failed | GaveUp | Disabled }`
  — holds the async mutex across backoff+perform so only ONE re-auth runs at a time (no thundering
  herd); serialized attempts are monotonic. Exponential backoff `backoff_base * 2^(n-1)` (shift
  capped). Once `attempts >= max` → `gave_up = true` and every later `ensure` returns `GaveUp`
  immediately — **bounded, no infinite loop**.
- `fn detects(&self, final_url, redirect_location, body) -> bool` — auth loss when a redirect
  `Location` (or the page URL / body) matches the login path or a configured re-login marker.
- `attempts()`, `gave_up()`, `generation()` for the report.

## Extend `src/auth.rs`
- `Auth` gains `Form(login::FormLogin)` and `OAuth2(oauth::OAuth2Settings)`.
- `Auth::resolve(...)` extended (form + oauth params) with documented precedence (Form → OAuth2 →
  Basic → Digest → Bearer → ApiKey → import → None). `state_label`: `"form"`, `"oauth2"`.
- `AuthContext` gains `oauth_token: Option<Arc<RwLock<String>>>`; `apply()` attaches `bearer_auth`
  from the (shared, re-auth-updatable) token on-origin for OAuth2. Form attaches nothing (cookies via jar).

## Wire `src/crawl.rs`
- `CrawlOptions` gains form/oauth fields + `relogin_max_attempts`, `relogin_backoff_ms`,
  `relogin_markers`. `from_config` builds `Auth` incl. Form/OAuth2 from config.
- `crawl()` setup (before the loop): if `Auth::Form` → run `login::submit` (dedicated login client:
  shared jar, redirects ON); if `Auth::OAuth2` → build the SSRF-safe oauth client + `obtain_token`,
  store into the shared `Arc<RwLock<String>>` handed to both `AuthContext` and the guard. Build the
  `ReloginGuard`; put it (Arc) in `WorkerCtx` and keep a clone in `crawl()` for final stats.
- `fetch_one`: after the response, if the request was on the authenticated origin and re-login is
  enabled, run the guard's detection; on auth loss call `guard.ensure(seen_gen)` → on `Reauthed`/
  `Refreshed` re-issue the GET **once** (local retry counter capped by `max_attempts`); on `GaveUp`
  stop retrying (return the page). No unbounded loop.
- `CrawlReport` gains `relogin_attempts: usize`, `relogin_succeeded: usize`, `auth_gave_up: bool`
  (read from the guard after the loop). Surfaced in `summary()`.

## CLI / config
- `config.rs`: form fields (`form_login_url`, `form_user_field`, `form_pass_field`, `form_username`(Secret),
  `form_password`(Secret)), oauth fields (`oauth_flow`, `oauth_client_id`, `oauth_client_secret`(Secret),
  `oauth_auth_url`, `oauth_token_url`, `oauth_redirect_url`, `oauth_scopes`, `oauth_code`(Secret),
  `oauth_pkce_verifier`(Secret)), re-login bounds (`relogin_max_attempts`, `relogin_backoff_ms`,
  `relogin_markers`). Secrets are the `Secret` newtype; all load from `EVOCRAWL_*` env.
- `cli.rs`: matching `--form-*`, `--oauth-*`, `--relogin-*` flags on `crawl`, figment-layered.

## Tests (deterministic, no external network) — extend `tests/auth.rs`
Extend the in-process raw-tokio fixture:
- (a) **Form login + CSRF:** `/login` serves a form with a hidden `csrf` token; POST `/login`
  requires the echoed csrf + user/pass and issues `Set-Cookie: sid=…`; `/protected` 200s only with
  the cookie. Assert: no-auth → 401; with `Auth::Form` → 200; the fixture records the **csrf value it
  received** and asserts it equals the hidden token it issued (proves capture+echo).
- (b) **OAuth2 both flows:** a mock `/token` endpoint. Client-credentials → token; auth-code+PKCE →
  `pkce_pair()` + `authorize_url()` (assert challenge present) + `exchange_code()` (fixture asserts
  `grant_type`, `code`, and that `code_verifier` was sent). Assert the token is obtained and, attached
  as Bearer, reaches a `/oauth-protected` 200.
- (c) **Bounded re-login:** `/protected` 200s for the first N requests then 302→`/login`
  (session expiry). Recoverable case: re-login POST re-establishes the session → later requests 200,
  `relogin_attempts >= 1`, `auth_gave_up == false`. Permanent-failure case: login always fails →
  `auth_gave_up == true`, `relogin_attempts == relogin_max_attempts` (no hang / infinite loop).
- Unit tests: `select_login_form`/`collect_fields` (login), `pkce_pair`/`authorize_url` (oauth),
  guard bound + backoff monotonicity (session).

## Build invariant + verification
`grep 'name = "reqwest"' Cargo.lock` → single 0.13.x; no openssl-sys/native-tls/aws-lc. Rebuild
`--release --target x86_64-unknown-linux-musl`, re-verify static (`ldd` / `file`). `cargo test` green.
Write SUMMARY.md + VERIFICATION.md (SC → command + result + PASS/FAIL). Commit via `anvil-cc commit`.
