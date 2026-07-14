# Phase 4 — Context: Stateless authentication (credential injection)

**Goal (ROADMAP Phase 4):** authenticate a crawl via the *stateless* mechanisms — correct
per-request credentials, nothing to keep alive — with credential-leak safety.
**Requirements:** AUTH-02 (Basic + Digest), AUTH-03 (Bearer / API-key), AUTH-04 (import a
pre-existing session: cookies from Netscape/JSON + optional headers file), SEC-02 (auth material
never leaks to a host outside the authenticated origin/scope, incl. across a redirect).
**Out of scope (Phase 5):** form login, OAuth2, auth-aware re-login.

## Existing base (Phases 1–3, from disk)

- **Client / TLS (`src/fetch.rs`):** `rustls_config()` builds a shared rustls `ClientConfig`
  (ring provider + bundled `webpki-roots`) reused by every reqwest client. reqwest is
  `0.13, default-features = false, features = ["rustls-no-provider"]`. Ring installed process-wide
  in `main` and per-crawl call.
- **Crawl engine (`src/crawl.rs`):** a coordinator owns the `Frontier`; workers run `fetch_one`.
  The crawl client uses `redirect::Policy::none()` — **redirects are handled manually**: a 3xx
  `Location` is scope-checked in `fetch_one` *before* it is followed. Off-scope → `OffScopeRedirect`
  (recorded, not fetched, SEC-01); in-scope → `InScopeRedirect` re-enqueued through the frontier and
  re-fetched with a **fresh `client.get(target)`**. This is the SEC-02 hinge: every request the
  crawler ever issues passes through `fetch_one`'s `ctx.client.get(url)`, and off-scope targets are
  never fetched at all — so credential attachment gated per-request on the *authenticated origin*
  cleanly enforces SEC-02.
- **Scope (`src/scope.rs`):** `Scope` keyed on **authority** (`host:port`, effective port).
  `authority(&Url) -> Option<String>`; `in_scope(&Url) -> bool`. A same-host different-port listener
  is off-scope → the exact cross-origin boundary SEC-01/SEC-02 tests exercise with a second local
  listener.
- **Config/CLI (`src/config.rs`, `src/cli.rs`, `src/main.rs`):** figment-layered `Config`
  (defaults → TOML → `EVOCRAWL_*` env → CLI overrides). `CrawlOptions::from_config(&Config)` feeds
  the engine. `crawl` subcommand with per-knob flags.
- **Report (`src/report.rs`):** `AttackSurface` with a per-page `auth_state` field currently the
  constant `"unauthenticated"` — Phase 4 populates it with the real mechanism.
- **Tests:** deterministic in-process raw-tokio HTTP/1.1 fixture on ephemeral `127.0.0.1` ports,
  with a second cross-origin listener (`tests/crawl.rs`). 46 tests pass.

## Auth-primitive research (STACK-auth-browser-build.md §1–2, source-verified)

- **Basic:** `RequestBuilder::basic_auth(user, Some(pass))` — native, marks `Authorization`
  sensitive, rustls-transparent.
- **Bearer:** `RequestBuilder::bearer_auth(token)` — native, sensitive.
- **API-key / custom header:** insert a `HeaderValue` with `set_sensitive(true)`.
- **Digest:** `diqwest` 3.2.0 (`WithDigestAuth::send_digest_auth(creds)`), TLS-agnostic — inherits
  our rustls client; edition 2024. `DigestAuthSession::new(u,p)` caches for preemptive auth on
  later requests. `send_digest_auth` runs the request; on 401 parses `WWW-Authenticate`, computes
  the answer, replays with `Authorization`; non-401 passes through untouched.
- **Cookie jar:** `reqwest_cookie_store` 0.10.0 `CookieStoreMutex` wrapping `cookie_store` 0.22.1
  `CookieStore`, wired via `.cookie_provider(Arc::clone(&jar))`. Needs reqwest's `cookies` feature.
  `cookie_store` has `public_suffix` on by default → domain-scoped, cross-registrable-domain-safe.
- **Import:** `cookie_store` has **no Netscape parser**. Parse `cookies.txt` tab lines
  (`domain \t flag \t path \t secure \t expiry \t name \t value`) ourselves; for JSON parse the
  common browser-extension array shape (`[{name,value,domain,path,secure,...}]`) with serde_json.
  Insert each via `CookieStore::parse(set_cookie_str, &request_url)` (RFC6265 domain/path rules,
  public-suffix rejection) — no dependency on the raw `cookie` crate.

## SEC-02 threat model + enforcement decision

`default_headers` on the client would attach the `Authorization`/API-key header to **every**
request the client makes, including any in-scope host that is *not* the authenticated origin
(multi-host scope) and any in-scope redirect target on a different origin. That is the exact leak
SEC-02 forbids. Therefore Phase 4 attaches credentials **per request, gated on the request URL's
origin being within the authenticated origin set** (`AuthScope`), not via client `default_headers`.
Cookies are additionally protected by `cookie_store`'s own domain matching (a cookie for origin A is
never sent to origin B). This is strictly safer than `default_headers` and is directly testable by a
sink server. (Recorded as a derived design decision, not a fork.)
