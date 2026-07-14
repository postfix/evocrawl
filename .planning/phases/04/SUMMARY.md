# Phase 4 — Summary: Stateless authentication (credential injection)

**Verdict: PASSED.** All four Phase-4 ROADMAP success criteria hold with real, deterministic,
network-free test evidence (see `VERIFICATION.md`). `evocrawl crawl <URL>` can now authenticate a
crawl via the stateless mechanisms — HTTP **Basic** and **Digest** (AUTH-02), **Bearer** token and
**API-key** header (AUTH-03), and an **imported pre-existing session** from a Netscape/JSON cookie
file and/or a headers file (AUTH-04) — with hard **credential-leak safety** (SEC-02): auth material
is never sent to a host outside the authenticated (seed) origin, including across an in-scope
cross-origin redirect. The single-static-musl + rustls-only invariants still hold; tests are
deterministic and network-free (**60 passed**, up from 46).

## What shipped

One new module + wiring through fetch/crawl/config/cli/report (POC files untouched):

- **`src/auth.rs`** (new) — the auth subsystem:
  - `enum Auth { None, Basic{user,pass}, Digest{user,pass}, Bearer(token), ApiKey{header,value},
    ImportedSession }`. `Debug` is **hand-redacted** (never prints passwords/tokens/key values).
    `Auth::resolve(basic, digest, bearer, api_key, has_import)` derives the mechanism from config
    strings with fixed precedence. `state_label()` → the report `auth_state`.
  - `struct AuthScope` — the **authenticated origin = the seed's `host:port` authority only**.
    `allows(&Url)` gates credential attachment; a different port/host (even if in crawl scope) is not
    an authenticated origin, so it receives no credentials (SEC-02).
  - `struct AuthContext { auth, scope, origin_headers, digest }` (in `WorkerCtx`, `Arc`-shared):
    `apply()` attaches Basic (`basic_auth`) / Bearer (`bearer_auth`) / API-key + headers-file
    (sensitive `HeaderValue`s) **only** when `scope.allows(url)`; `send()` routes Digest through
    diqwest's `DigestAuthSession` (preemptive after the first 401) on-origin, everything else through
    `apply().send()`. `state_for(url)` → per-page auth state.
  - **Session import (AUTH-04):** `build_jar(cookies_txt, cookies_json)` builds the shared
    `Arc<CookieStoreMutex>`; `parse_netscape` (tab-separated, `#HttpOnly_` tolerated) and
    `parse_json_cookies` (browser-extension array shape) normalize cookies inserted via
    `CookieStore::parse(set_cookie, &synth_url)` (RFC6265 domain/path + public-suffix rules; IP hosts
    kept host-only). `parse_headers_file` loads extra sensitive headers.
  - **`struct OriginScopedJar`** — a `reqwest::cookie::CookieStore` wrapper that still *captures*
    every `Set-Cookie` but only *offers* cookies when the request URL is the authenticated origin.
    Needed because `cookie_store` matching is **port-blind**: a host-only `127.0.0.1` cookie would
    otherwise leak to a same-host different-port sink. This closes the cookie half of SEC-02.
- **`src/fetch.rs`** — `build_crawl_client` moved here and made generic over the cookie provider
  (`C: reqwest::cookie::CookieStore`), still rustls(ring) + `redirect::Policy::none()`.
- **`src/crawl.rs`** — `CrawlOptions` gains `auth` + `cookies_txt`/`cookies_json`/`headers_file`;
  `crawl()` builds the `AuthScope`, jar, extra headers, `AuthContext`, and wires the jar through
  `OriginScopedJar` into the client. `fetch_one` sends via `ctx.auth.send(client.get(url), &url)` — so
  every request (incl. each re-fetched in-scope redirect target) passes the SEC-02 gate.
  `FetchedPage` gains a real `auth_state`.
- **`src/report.rs`** — the per-page `auth_state` is now the real mechanism label (replacing the
  Phase-3 constant `"unauthenticated"`).
- **`src/config.rs`** — new fields `auth_basic/auth_digest/auth_bearer/api_key`
  (typed **`Secret`** — a `Deref<Target=str>` newtype whose `Debug` renders `<redacted>`, so
  `main`'s `tracing::debug!(?cfg)` never leaks secrets; serde-transparent for figment layering) plus
  `cookies_txt/cookies_json/headers_file`. Secrets also load from `EVOCRAWL_AUTH_*` env.
- **`src/cli.rs`** — `--auth-basic`, `--auth-digest`, `--auth-bearer`, `--api-key`, `--cookies`,
  `--cookies-json`, `--headers-file` on the `crawl` subcommand (figment-layered like every knob).

Tests: `tests/auth.rs` (new) — an in-process fixture with **header/cookie capture**, protected
endpoints (401 vs 200), **server-side Digest MD5 verification**, and a cross-origin sink; 7
integration tests (Basic, Digest, Bearer, API-key, imported Netscape cookies, imported JSON cookies,
SEC-02 no-leak). Plus 6 unit tests in `auth.rs` and 2 in `config.rs` (secret redaction).

## Actual resolved crate versions (from `Cargo.lock`)

| crate | resolved | notes |
|---|---|---|
| diqwest | 3.2.0 | Digest (`WithDigestAuth`/`DigestAuthSession`); `default-features = false`; TLS-agnostic (inherits rustls) |
| reqwest_cookie_store | 0.10.0 | `CookieStoreMutex` + `cookie_provider` |
| cookie_store | 0.22.1 | jar model + `CookieStore::parse` import; `public_suffix` default on |
| digest_auth | 0.3.1 | pure-Rust digest hashing (transitive via diqwest) |
| md-5 / hex | 0.10 / 0.4 | **dev-dependency only** — server-side Digest verification in the test |

All match STACK-auth-browser-build.md §1–2. reqwest gained the `cookies` feature; still a **single**
reqwest 0.13.4 and **no** second TLS stack (`grep openssl-sys/native-tls/aws-lc Cargo.lock` → empty).

## Design decisions (derived; no design fork)

1. **Per-request, origin-gated credential attachment — not client `default_headers`.**
   `default_headers` attaches the header to *every* host the client touches (incl. an in-scope
   cross-origin redirect target) — the exact SEC-02 leak. Gating per request on the authenticated
   origin is strictly safer and directly sink-testable.
2. **Authenticated origin = the seed origin only.** A multi-host crawl still crawls extra hosts, but
   they are not authenticated origins, so no token/header/cookie is sent to them. This makes SEC-02
   airtight and lets the test add the sink to crawl scope (so it *is* fetched) while proving no leak.
3. **`OriginScopedJar` for cookies.** `cookie_store` is port-blind (RFC6265 ignores port), so
   domain-matching alone leaks across same-host different-port origins; the wrapper gates cookie
   *sending* on the authenticated origin while still capturing every `Set-Cookie`.
4. **`Secret` newtype + sensitive headers.** Secrets never reach a log line (`Config`/`Auth` Debug
   redacted; all credential `HeaderValue`s `set_sensitive(true)`).
5. **Digest via `DigestAuthSession`** (preemptive after the first challenge) for crawl throughput.

## Standing invariants — status this phase

- Single static musl binary (default build): ✅ `file` → `statically linked, stripped`;
  `ldd` → `not a dynamic executable` (4.7M), built via `cargo zigbuild`.
- rustls only, no OpenSSL/native-tls/aws-lc: ✅ `grep` on `Cargo.lock` empty; `cargo tree -e no-dev`
  shows none; single reqwest 0.13.4.
- Deterministic, network-free tests: ✅ all 60 tests use in-process fixtures or pure logic.

## Not done (correctly out of scope)

Form login, OAuth2, and auth-aware bounded re-login are **Phase 5** (AUTH-01/05/06) — deliberately
excluded. The analysis ladder is Phase 6–7. `AuthContext` + the shared jar + the SEC-02 guard are the
foundation Phase 5 builds its session lifecycle on.
