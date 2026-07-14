# Phase 4 — Plan: Stateless authentication (credential injection)

## Dependencies (Cargo.toml)

- `reqwest`: add `"cookies"` feature (enables `.cookie_provider`).
- `diqwest = { version = "3.2", default-features = false }` — Digest (async `WithDigestAuth`).
- `reqwest_cookie_store = "0.10"` — shared inspectable jar (`CookieStoreMutex`).
- `cookie_store = "0.22"` — the jar model + `CookieStore::parse` import path (`public_suffix` default on).

Let cargo resolve exact versions; verify no second reqwest/TLS stack, no `openssl-sys`/`native-tls`/
`aws-lc` in `Cargo.lock`.

## New module: `src/auth.rs`

- `enum Auth { None, Basic{user,pass}, Digest{user,pass}, Bearer(token), ApiKey{header,value}, ImportedSession }`
  (`Clone`; `Debug` **redacts** secrets).
- `struct AuthScope` — the set of authenticated origins (`scheme://host:port`), derived from the seed
  URL + `scope_hosts` (default: the whole crawl scope is the authenticated origin set). `allows(&Url)`
  = request origin ∈ set. Uses `crate::scope::authority` + scheme.
- `struct AuthContext { auth: Auth, scope: AuthScope, digest: Option<Arc<DigestAuthSession>> }`
  (cheaply clonable; carried in `WorkerCtx`).
  - `apply(&self, rb: RequestBuilder, url: &Url) -> RequestBuilder` — if `scope.allows(url)`: attach
    Basic (`basic_auth`) / Bearer (`bearer_auth`) / ApiKey (sensitive header). Else: **attach
    nothing** (SEC-02). Digest is handled in the send path, not here.
  - `send(&self, rb, url) -> Result<Response>` — for `Digest` + in-scope: `rb.send_digest_auth(&session)`;
    otherwise `apply(rb,url).send()`.
  - `state_label()` → the `auth_state` string for the report.
- Session import (`ImportedSession`) builds the jar:
  - `fn build_jar(cookies_txt: Option<&Path>, cookies_json: Option<&Path>) -> Result<Arc<CookieStoreMutex>>`.
  - `parse_netscape(reader) -> Vec<ImportedCookie>` (tab-separated; skip comments/blank; `#HttpOnly_`
    prefix tolerated).
  - `parse_json(reader) -> Vec<ImportedCookie>` (serde_json array of `{name,value,domain,path,secure,...}`).
  - Insert each via `store.parse("name=value; Path=..; Domain=..[; Secure]", &synth_url)` where
    `synth_url = scheme://host{path}` (scheme https if secure). Public-suffix rules apply.
  - Optional headers file (`Name: Value` per line) → extra `HeaderMap` (each value `set_sensitive`),
    origin-gated the same way as ApiKey (folded into `Auth::ApiKey`-style extra headers on the context).

## Wiring

- **`src/fetch.rs`:** extend the crawl client builder to accept an optional `Arc<CookieStoreMutex>`
  (`cookie_provider`). Keep `rustls_config()` shared.
- **`src/crawl.rs`:**
  - `CrawlOptions` gains `auth: Auth` + `cookies_txt`/`cookies_json`/`headers_file: Option<String>`.
  - `crawl()` builds the `AuthScope` from seed+scope_hosts, the jar (if imported session / any run —
    always attach a jar so captured cookies are domain-scoped), the `DigestAuthSession` if Digest,
    and an `AuthContext`; puts it in `WorkerCtx`.
  - `build_crawl_client` wires `cookie_provider`.
  - `fetch_one` replaces `ctx.client.get(url).send()` with `ctx.auth.send(ctx.client.get(url), &url)`.
    Every re-fetched in-scope redirect target flows through the same gate → SEC-02 holds on redirects.
  - Record real `auth_state` (mechanism label) per fetched page.
- **`src/report.rs`:** thread the auth-state label into `AttackSurface` (replace the constant).
- **`src/config.rs` / `src/cli.rs` / `src/main.rs`:** config fields + CLI flags:
  `--auth-basic user:pass`, `--auth-digest user:pass`, `--auth-bearer <token>`,
  `--auth-header 'Name: Value'` (repeatable / api-key), `--cookies <file>` (Netscape),
  `--cookies-json <file>`, `--headers-file <file>`. Secrets also via env
  (`EVOCRAWL_AUTH_BASIC`, `_AUTH_DIGEST`, `_AUTH_BEARER`) — never logged (Debug redacts).

## Tests (deterministic, no external network) — `tests/auth.rs`

Extend the fixture pattern with header/cookie capture + a protected endpoint returning 401 without
valid creds, 200 with. Cross-origin sink listener records any `Authorization`/`Cookie` it receives.

1. **AUTH-02 Basic:** protected `/basic` → 401 without, 200 with `Auth::Basic`; assert fetched 200.
2. **AUTH-02 Digest:** `/digest` issues `WWW-Authenticate: Digest ...`, validates the replayed
   `Authorization: Digest` → 200; assert diqwest completes the challenge (200 fetched).
3. **AUTH-03 Bearer:** `/bearer` requires `Authorization: Bearer T` → 200; assert.
4. **AUTH-03 API-key:** `/apikey` requires `X-API-Key: K` → 200; assert.
5. **AUTH-04 imported cookies:** write a Netscape `cookies.txt` (+ a JSON export) to a tempfile,
   build the jar, crawl `/session` which requires `Cookie: sid=...` → 200; assert. Assert JSON export
   variant also authenticates.
6. **SEC-02 (critical):** seed page on origin A links/redirects to origin B (sink). With creds
   configured for A, crawl; assert the **sink server received NO `Authorization` header and NO
   `Cookie`** (inspect captured headers). Also assert A's protected endpoint DID receive them.

Run `cargo test`.

## Standing invariants (verify at end)

- `cargo build --release --target x86_64-unknown-linux-musl` (or `cargo zigbuild`); `file` →
  statically linked; `ldd` → not a dynamic executable.
- `grep -iE 'openssl-sys|native-tls|aws-lc' Cargo.lock` → empty.
- All tests deterministic + network-free.

## Artifacts

`.planning/phases/04/{CONTEXT,PLAN,SUMMARY,VERIFICATION}.md`; commit code + artifacts via
`anvil-cc commit`.
