# Phase 5 — Verification: Stateful authentication (session lifecycle)

**Verdict: PASSED.** All four Phase-5 ROADMAP success criteria hold with real, deterministic,
network-free test evidence; the standing invariants (static musl binary, rustls-only, network-free
tests) hold. `cargo test` is green — **75 tests** (44 lib + 11 auth + 11 crawl + 5 smoke + 4 surface),
up from 60.

Each SC maps to the exact command + observed result + PASS/FAIL.

---

## SC-1 — Form login submits credentials incl. hidden CSRF, captures session cookies, subsequent requests authenticated (AUTH-01)

**Command:** `cargo test --test auth form_login_captures_csrf_and_authenticates`
- The fixture serves `GET /login` = a form with a **hidden** `<input name="csrf" value="csrf-tok-9f3a2b">`
  plus username/password fields; `POST /dologin` requires the **echoed csrf** + correct creds and
  issues `Set-Cookie: sid=S1`; `/protected` returns 200 only with that cookie (else 302→/login).
- Assertions: unauthenticated crawl of `/protected` is **not** a 200 (redirected to login); a crawl
  with `Auth::Form{login_url,user_field,pass_field,username,password}` reaches `/protected` = **200**
  with `auth_state == "form"`; the fixture confirms the POST carried
  `csrf == "csrf-tok-9f3a2b"` (the hidden token was **parsed from the form and echoed back**) and
  `username == user`.
- Unit tests (`src/login.rs`): `captures_hidden_csrf_and_merges_credentials`,
  `selects_form_with_password_when_multiple_forms_present` (generic detection, not positional/hardcoded),
  `empty_action_submits_back_to_login_page`, `login_location_detection`, `debug_redacts_password`.

**Result:** all pass. **PASS.**

## SC-2 — OAuth2 (authorization-code+PKCE and client-credentials) obtains a token via the reqwest-0.13 client (no second TLS stack), attached to requests (AUTH-05)

**Command:** `cargo test --test auth oauth2_client_credentials_and_auth_code_authenticate`
- A mock `POST /token` endpoint issues a token per grant; `/oauth-protected` returns 200 only with a
  valid `Authorization: Bearer <token>`.
- **Client-credentials:** a crawl with `Auth::OAuth2{grant=ClientCredentials,…}` obtains the token
  (via `oauth::exchange_client_credentials` over the shared reqwest 0.13 client) and reaches
  `/oauth-protected` = **200** with `auth_state == "oauth2"`; the token endpoint recorded
  `grant_type == "client_credentials"`.
- **Authorization-code + PKCE:** `oauth::pkce_pair()` + `oauth::authorize_url()` — asserted the
  authorize URL carries `code_challenge=` and `code_challenge_method=S256`; then a crawl with
  `Auth::OAuth2{grant=AuthorizationCode, auth_code, pkce_verifier}` obtains the token via
  `oauth::exchange_code` and reaches `/oauth-protected` = **200**; the token endpoint recorded
  `grant_type == "authorization_code"` **and a non-empty `code_verifier`** (PKCE proof).
- **No second TLS stack (build invariant):**
  ```
  $ grep -c 'name = "reqwest"' Cargo.lock                       → 1   (single reqwest 0.13.4)
  $ grep -inE 'name = "(openssl-sys|native-tls|aws-lc-sys|aws-lc-rs)"' Cargo.lock → (none)
  $ cargo tree -e no-dev | grep -i 'oauth2 v'                   → oauth2 v5.0.0   (single)
  ```
  `oauth2 = { default-features = false }` pulls only pure-Rust deps (base64, chrono, getrandom,
  http, rand, serde, sha2, thiserror, url) — verified before writing code; the token exchange runs
  through a custom `AsyncHttpClient` **closure** over the existing reqwest 0.13 rustls client, with
  `redirect::Policy::none()` (SSRF, STACK §3).
- Unit tests (`src/oauth.rs`): `grant_parse`, `authorize_url_carries_pkce_challenge_and_scope`,
  `debug_redacts_secret_code_and_verifier`.

**Result:** both flows obtain + attach a token; single reqwest 0.13 confirmed. **PASS.**

## SC-3 — On session loss the crawler re-authenticates and continues, with bounded retries + backoff; a permanently-failing login gives up (AUTH-06)

**Command:** `cargo test --test auth bounded_relogin_recovers_after_session_expiry bounded_relogin_gives_up_after_the_bound`
- Fixture: protected pages 200 with a valid session; after the first serve the session **expires**
  (later requests 302→/login). `/hub` links to `/p/1..5`.
- **Recoverable** (`login_works=true`, `relogin_max_attempts=3`, concurrency 1): mid-crawl the
  expired session is detected (redirect to /login) → the guard re-runs the form login (bounded,
  exponential backoff) → the request is re-issued with the fresh session. Asserted:
  `relogin_attempts >= 1`, `relogin_succeeded >= 1`, `auth_gave_up == false`, and ≥4 of `/p/1..5`
  reach **200** (surface reached after re-auth).
- **Permanent failure** (`login_works=false`, `relogin_max_attempts=2`): the login always bounces
  back to `/login`. Asserted: `auth_gave_up == true` and `relogin_attempts == 2` **exactly**
  (attempted the bound, then stopped) with `relogin_succeeded == 0`. The test reaching its asserts
  is itself proof of **no infinite loop / hang** — an unbounded re-login would never return.
- Unit tests (`src/session.rs`): `disabled_when_no_mechanism`,
  `bounded_failure_gives_up_after_max_attempts` (attempts capped at the bound, then `GaveUp`),
  `detects_login_redirect_and_marker`.

**Result:** re-login fires + recovers, and gives up cleanly after the bound. **PASS.**

## SC-4 — An authenticated crawl reaches pages an unauthenticated crawl cannot (surface delta)

**Command:** `cargo test --test auth form_login_captures_csrf_and_authenticates`
- Same test: unauthenticated → `/protected` is never a 200 (redirected to /login, not fetched as a
  page); authenticated (form login) → `/protected` = **200**. The OAuth test shows the same delta on
  `/oauth-protected` (401 unauthenticated → 200 with the token), and the re-login test shows the
  protected `/p/*` surface reached only once the session is (re)established. The authenticated runs
  reach protected pages the unauthenticated run cannot.

**Result:** demonstrable surface delta. **PASS.**

---

## Standing invariants

### Single static musl binary
**Command:** `cargo zigbuild --release --target x86_64-unknown-linux-musl`
```
$ file target/x86_64-unknown-linux-musl/release/evocrawl
… ELF 64-bit LSB executable, x86-64 … statically linked, stripped
$ ldd target/x86_64-unknown-linux-musl/release/evocrawl
	not a dynamic executable
```
Binary size 4.8M; `evocrawl crawl --help` shows the new `--form-*`/`--oauth-*`/`--relogin-*` flags.
**PASS.** (Built with `cargo zigbuild` — the host has no `musl-gcc`, per Phase 1–4.)

### rustls only — no OpenSSL / native-tls / aws-lc
```
$ grep -inE 'openssl-sys|native-tls|aws-lc' Cargo.lock        → (no matches)
$ grep -c 'name = "reqwest"' Cargo.lock                        → 1   (single reqwest 0.13.4)
$ cargo tree -e no-dev | grep -iE 'native-tls|aws-lc|openssl-sys' → (none)
```
New deps added **no** TLS backend: `oauth2 5.0.0` (`default-features=false`, pure-Rust), `http 1.4.2`,
`parking_lot 0.12.5` (already transitively present). (`openssl-probe`, a CA-path locator with no
crypto, was already in the tree since Phase 4 and is not a TLS backend.) **PASS.**

### Deterministic, network-free tests
All 75 tests use in-process raw-tokio fixtures or pure logic. `cargo test`:
```
lib     : 44 passed
auth    : 11 passed
crawl   : 11 passed
smoke   :  5 passed
surface :  4 passed
```
**PASS.**

## Secret hygiene (never log secrets)
- `Auth::Debug` redacts the new variants (`Form`/`OAuth2` delegate to `FormLogin`/`OAuth2Settings`
  Debug, which redact password / client secret / auth code / PKCE verifier).
- New config/CLI secrets (`form_password`, `oauth_client_secret`, `oauth_code`, `oauth_pkce_verifier`)
  use the `Secret` newtype (Debug `<redacted>`); all load from `EVOCRAWL_*` env.
- The OAuth Bearer header attached per request is a normal reqwest `bearer_auth` header.

**PASS.**
