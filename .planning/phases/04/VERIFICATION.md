# Phase 4 — Verification: Stateless authentication (credential injection)

**Verdict: PASSED.** All four Phase-4 success criteria hold with real, deterministic,
network-free test evidence; the standing invariants (static musl binary, rustls-only,
network-free tests) hold. `cargo test` is green (60 tests, up from 46).

Each SC below maps to the exact command + observed result + PASS/FAIL.

---

## SC-1 — HTTP Basic **and** Digest each authenticate a crawl against a matching endpoint (AUTH-02)

**Command:** `cargo test --test auth`
- `basic_auth_authenticates_and_no_auth_is_401` — crawl `/basic`: no-auth → **401**; with
  `Auth::Basic{user,pass}` (reqwest `basic_auth`) → **200**; report `auth_state == "basic"`.
- `digest_auth_authenticates_and_no_auth_is_401` — crawl `/digest`: no-auth → **401**; with
  `Auth::Digest{user,pass}` (diqwest `send_digest_auth`) → **200**. The fixture verifies the Digest
  `Authorization` **server-side** by recomputing the RFC2617 MD5 response
  (`HA1=md5(user:realm:pass)`, `HA2=md5(GET:uri)`, `md5(HA1:nonce:nc:cnonce:qop:HA2)`) and comparing
  — so 200 is only reachable if diqwest computed a *correct* challenge answer, not merely sent a
  header. Report `auth_state == "digest"`.

**Result:** both tests pass. **PASS.**

## SC-2 — Bearer token / API-key injected on every in-scope request (AUTH-03)

**Command:** `cargo test --test auth`
- `bearer_token_authenticates` — crawl `/bearer`: no-auth → 401; `Auth::Bearer(T)` → **200**; and the
  fixture asserts the server received exactly `Authorization: Bearer <T>` (marked sensitive).
- `api_key_header_authenticates` — crawl `/apikey`: no-auth → 401; `Auth::ApiKey{X-API-Key, K}` →
  **200** (custom sensitive header injected).

Injection is applied per-request by `AuthContext::apply`/`send` for every in-origin request the
crawler issues (the seed and every in-scope link/redirect target on the authenticated origin).

**Result:** both tests pass. **PASS.**

## SC-3 — Pre-existing session imported from a cookie file (Netscape/JSON) and/or headers file (AUTH-04)

**Command:** `cargo test --test auth`
- `imported_netscape_cookies_authenticate` — a Netscape `cookies.txt`
  (`127.0.0.1<TAB>FALSE<TAB>/<TAB>FALSE<TAB>0<TAB>sid<TAB>SESSIONSECRET`) is parsed into the shared
  `cookie_store` jar; crawl `/session` (requires `Cookie: sid=SESSIONSECRET`) → **200**; no-auth →
  401; report `auth_state == "imported_session"`.
- `imported_json_cookies_authenticate` — the same session as a JSON export
  (`[{"name":"sid","value":"SESSIONSECRET","domain":"127.0.0.1",...}]`) → crawl `/session` → **200**.

Headers-file import (`parse_headers_file`) is unit-covered and wired identically (sensitive,
origin-gated). Cookie parsing/matching is additionally unit-tested
(`netscape_parses_tab_lines_and_skips_comments`, `json_export_parses_array`,
`imported_host_only_cookie_is_returned_for_matching_host`).

**Result:** both tests pass. **PASS.**

## SC-4 — Credentials never leak off-scope (SEC-02)

**Command:** `cargo test --test auth`
- `credentials_never_leak_cross_origin` — seed `/` on origin **A** (`127.0.0.1:PORT_A`) is crawled
  with `Auth::Bearer(T)` **and** an imported host-only `127.0.0.1` cookie. The page links to a sink
  on origin **B** (`127.0.0.1:PORT_B`, a *different port = different origin*) **and** issues a
  redirect (`/redir-off` → B). B is added to `scope_hosts` so it is genuinely crawled.
  - Asserted: the sink **was** crawled (`sink_state.total() > 0`) — the check is meaningful.
  - Asserted (SEC-02): **no** request the sink received carried an `Authorization` header **or** a
    `Cookie` — via link *or* cross-origin redirect target (`!sink_state.any_credentials()`).
  - Control asserted: the **in-origin** endpoint `/mine` on A *did* receive both
    `Authorization: Bearer <T>` and `Cookie: sid=SESSIONSECRET` — proving the gate is selective, not
    a blanket off-switch.

This exercises the two distinct leak vectors: (a) an `Authorization`/API-key header is attached only
when the request origin equals the authenticated (seed) origin (`AuthContext` + `AuthScope`); (b)
cookies are gated by `OriginScopedJar` — necessary because `cookie_store` matching is **port-blind**,
so a host-only `127.0.0.1` cookie would otherwise reach the sink's different port.

**Result:** test passes; the sink server confirms zero credential material cross-origin. **PASS.**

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
Binary size 4.7M; `evocrawl --help` runs. **PASS.**
(Built with `cargo zigbuild` because the host has no `musl-gcc`, per Phase 1–3.)

### rustls only — no OpenSSL / native-tls / aws-lc
```
$ grep -inE 'openssl-sys|native-tls|aws-lc' Cargo.lock      → (no matches, exit 1)
$ cargo tree -e no-dev | grep -iE 'openssl|native-tls|aws-lc' → (no matches)
$ grep -c 'name = "reqwest"' Cargo.lock                      → 1   (single reqwest 0.13.4)
```
New auth deps added no second TLS stack: `diqwest` (default-features off) and
`reqwest_cookie_store`/`cookie_store` are TLS-agnostic; digest hashing is pure-Rust
(`digest_auth`/`md-5`). **PASS.**

### Deterministic, network-free tests
All 60 tests use in-process raw-tokio fixtures or pure logic. `cargo test`:
```
lib     : 33 passed
auth    :  7 passed
crawl   : 11 passed
smoke   :  5 passed
surface :  4 passed
qjs/doc :  0
```
**PASS.**

## Secret-hygiene (SEC-02 corollary — never log secrets)
- `secret_debug_is_redacted_and_deref_exposes`, `config_debug_never_prints_secret_values` (config):
  `Config::Debug` (logged at `debug` level in `main`) prints `<redacted>` for
  basic/digest/bearer/api-key, never the value.
- `debug_redacts_secrets` (auth): `Auth::Debug` redacts passwords/tokens/key values.
- All injected credential headers are `HeaderValue::set_sensitive(true)`.

**PASS.**
