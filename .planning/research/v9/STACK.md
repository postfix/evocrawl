# Stack Research

**Domain:** Rust DAST (black-box auth & session-integrity vuln detection) — single-static-musl binary, feature-gated oracles
**Milestone:** v9.0 — Auth & session-integrity vulnerability families (JWT / OAuth2 / session-fixation / CSRF / CORS / mass-assignment)
**Researched:** 2026-07-18
**Confidence:** HIGH (in-graph crate facts verified via `cargo tree -e no-dev` + `Cargo.lock`; JWT crate disqualifications verified against crate docs/crates.io)

---

## Headline verdict

**No v9 family requires a new crate.** Every oracle these six families need is buildable
from crates **already resolved in the default graph** (verified below), reused via
**gated, direct, optional dependency edges pinned to the versions already in `Cargo.lock`**
— exactly the v8 `oast-interactsh` precedent (`base64`/`sha2`/`rand_core` are already
declared this way). The single-static-musl default binary can stay **byte-unchanged**
(v5/v8 gold standard: `Cargo.lock` unchanged, no new default-graph edge).

The one non-obvious result: **JWT forging must be hand-rolled** (base64url + `serde_json`
+ `ring::hmac`), because every off-the-shelf Rust JWT crate either (a) refuses to emit
`alg:none` by design (making it useless as an *attack* tool) and/or (b) pulls a banned C
crypto backend or a pile of new elliptic-curve crates. This mirrors v8's decision to
hand-roll the interactsh crypto rather than add a JWT/JOSE dep.

> **Rust nuance that governs all of this:** Rust cannot `use` a *transitive* dependency.
> A crate that is present in the lockfile only because `rustls`/`reqwest`/`oauth2` pulls it
> (e.g. `ring`, `base64`, `sha2`, `cookie`) must be added as a **direct** edge in
> `Cargo.toml` before v9 code can call it. Declaring that edge as `optional = true` under
> the new v9 feature, pinned to the exact version already in `Cargo.lock`, adds **no new
> crate** to the graph (the version is already resolved) and leaves the **default** graph
> (feature off) untouched. This is the mechanism, not a loophole — see the per-family
> verdict table.

---

## Recommended Stack

### Core Technologies (all already in the default graph — reuse, do not add)

| Crate | Version (in `Cargo.lock`) | Purpose for v9 | Why it's the right choice |
| ----- | ------------------------- | -------------- | ------------------------- |
| `base64` | 0.22.1 | base64url encode/decode of JWT header+payload+signature; entropy sampling of CSRF/session/OAuth-`state` tokens | Pure-Rust, musl-clean, RUSTSEC-clean; already a direct **optional** edge under `oast-interactsh` — reuse the same pattern. `URL_SAFE_NO_PAD` engine is exactly JWT's alphabet. |
| `serde_json` | 1.0.150 | parse/tamper JWT claim sets; build & mutate JSON request bodies for mass-assignment | Already a **direct** default dep. `Value` gives arbitrary claim/field injection with no schema. |
| `ring` | 0.17.14 | HMAC-SHA256/384/512 to **forge** HS-signed JWTs (weak-secret guessing + RS→HS key confusion) | Already in the default graph via `rustls` (`ring` provider). `ring::hmac::{Key,sign}` gives constant-time HMAC that links statically on musl. **Zero new crate.** |
| `url` | 2.5.8 | parse & compare OAuth2 `redirect_uri` (host/scheme/path/subdomain-suffix bypass checks); classify open-redirect in token/code leakage | Already a **direct** default dep; the v7 open-redirect oracle already reasons over `Url`. |
| `cookie` | 0.18.1 | parse `Set-Cookie` attributes for session-fixation (id rotation) & CSRF (`SameSite`, `Secure`, `HttpOnly`) analysis | Already in the default graph via `cookie_store`. Provides the `SameSite` enum (`Strict`/`Lax`/`None`) + `secure()`/`http_only()` accessors — no hand-rolled cookie parser needed. |
| `reqwest` (via `Harness`) | 0.13.4 | THE send path. Reflect `Origin` (CORS), replay tampered tokens (JWT), diff pre/post-login cookies (fixation), send state-changing requests without a CSRF token | Already the one gated send chokepoint (`src/detect/harness.rs`). **No parallel client** — every v9 probe goes through `Harness` (gate order scope→method→destructive→budget→rate). Header/redirect access via its `Response`. |

### Supporting Libraries (already in graph; used where noted)

| Crate | Version | Purpose | When to use |
| ----- | ------- | ------- | ----------- |
| `scraper` | 0.27 | extract `<form>`s, hidden CSRF-token inputs, and `action`/`method` for CSRF + mass-assignment candidate discovery | Reuse the v1/v2 form-extraction path; no HTML parser added. |
| `oauth2` | 5.0.0 | reference model for the OAuth2 authorization request (PKCE `code_challenge` = `BASE64URL(SHA256(verifier))`, `state`) — used by the v1 OAuth2 *auth* mechanism | Optional aid: v9 can compute PKCE with `oauth2::PkceCodeChallenge`, or hand-roll `SHA256`+base64url (`sha2`+`base64`, both in graph). Detection is mostly header/redirect analysis; the crate is not required for the oracle. |
| `sha2` | 0.10.9 | SHA-256 for PKCE challenge derivation / any digest-based token check | Already in the default graph (via `oauth2` + `digest_auth`). Reuse if `ring`'s digest API is not preferred; already a direct optional edge under `oast-interactsh`. |
| `regex` | 1.11 | recognize JWT-shaped strings (`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$`) in cookies/headers/bodies; spot reflected `Origin` echoes | Already a direct default dep. |
| `rand` / `rand_chacha` | 0.9 / 0.9 | seeded-RNG determinism for per-probe token minting + net-free tests (v9 negative controls) | Already direct default deps; reuse the existing seeded-RNG discipline (evo/detect canaries). |

### Development / verification tools (no change from v5–v8)

| Tool | Purpose | Notes |
| ---- | ------- | ----- |
| `cargo tree -e no-dev -i <crate>` | prove a crate is (not) in the default graph before/after adding a v9 edge | The banned-dep-class + byte-unchanged gate; run **before == after** on the default feature set. |
| `cargo build`/`test`/`clippy` | authoritative Rust verification (SMTC LSP may be cold — cap cert claims at Structural) | Per-family firing negative controls run under the seeded-RNG, net-free test discipline. |
| local `nm`/cfg-coverage gate | prove every v9-gated edit to an always-compiled file carries **zero un-gated lines** | The v7 `inject` / v8 `oast` precedent (default codegen unchanged). |
| CI: `ldd`/reproducible-musl-release | confirm the static-PIE musl binary + byte-for-byte reproducibility | Deferred to CI (musl C toolchain absent in dev env) — v4 note; banned-dep-**class** verified locally via `cargo tree`. |

---

## Cargo wiring (adapted from the template's `npm install` — this is Rust)

**No `cargo add` of a new crate is expected.** v9 introduces one off-by-default umbrella
feature (working name `authz`, matching the `inject`/`oast` pattern) and reuses existing
crates by promoting the needed transitive ones to **gated optional direct edges** pinned
to the locked versions:

```toml
# Cargo.toml [dependencies] — new OPTIONAL edges (versions already in Cargo.lock ⇒ no lock change)
base64 = { version = "0.22", optional = true }   # already present (oast-interactsh); add to `authz` feature set
sha2   = { version = "0.10", optional = true }   # already present (oast-interactsh)
ring   = { version = "0.17", optional = true }   # NEW direct edge, SAME version rustls already resolves (0.17.14)

# [features]
# v9.0 auth & session-integrity oracle suite — OFF by default so the default single-static-musl
# graph + binary are byte-unchanged (cfg-coverage gate proves it locally). Dep-free umbrella token
# for the JWT/OAuth2/fixation/CSRF/CORS/mass-assignment oracles + their shared substrate.
authz = ["dep:base64", "dep:sha2", "dep:ring"]
```

> If the team prefers to avoid a *direct* `ring` edge, the RustCrypto alternative is
> `hmac = "0.12"` + the already-present `sha2` — that adds **exactly one** new crate
> (`hmac`, pure-Rust, on the same banned-dep-class allowlist as `sha2`/`aes`/`ctr` already
> accepted for `oast-interactsh`), still gated, still default-byte-unchanged. `ring` is
> recommended because it is **zero new crate even under the feature**.

---

## Per-family verdict: new crate needed? default byte-unchanged?

| Family | Oracle mechanism (all through `Harness`) | Crates used (all in graph) | New crate? | Default byte-unchanged? |
| ------ | ---------------------------------------- | -------------------------- | ---------- | ----------------------- |
| **JWT abuse** (alg:none, HS/RS confusion, weak-secret, kid/jku, claim tamper) | **hand-rolled forge**: base64url-decode the app's own JWT, rewrite header/claims, re-emit with `alg:none` (empty sig) or re-sign HS256 with `ring::hmac` (weak-secret dict / public-key-as-secret), replay, observe acceptance | `base64` + `serde_json` + `ring::hmac` | **NO** | **YES** |
| **OAuth2-flow abuse** (redirect_uri validation, missing state/PKCE = OAuth CSRF, token leakage) | craft/replay authorization requests; `url`-compare `redirect_uri` variants; check `state`/PKCE presence + `state` entropy; watch for code/token in `Location`/`Referer`/fragment leakage | `url` + `reqwest`(Harness) + `serde_json`; `oauth2`/`sha2` optional for PKCE | **NO** | **YES** |
| **Session fixation** (id not rotated on login/priv-change) | capture session cookie pre-auth, drive login via `Harness`, diff `Set-Cookie` id value pre/post-login (and pre/post priv-change) | `cookie` + `reqwest`(Harness cookie jar) | **NO** | **YES** |
| **CSRF** (missing/weak anti-CSRF token + SameSite) | discover state-changing forms (`scraper`), replay omitting/rotating the token, check acceptance; parse `SameSite`/`Secure`/`HttpOnly` on the session cookie; entropy-score any token | `scraper` + `cookie` + `reqwest`(Harness); entropy = hand-rolled math | **NO** | **YES** |
| **CORS misconfiguration** (reflected/null/wildcard Origin + credentials) | send probe `Origin` values (reflected value / `null` / evil-suffix) via `Harness`, read `Access-Control-Allow-Origin` + `Access-Control-Allow-Credentials` response headers | `reqwest`(Harness) header access only | **NO** | **YES** |
| **Mass-assignment** (extra-param acceptance mutating protected fields) | reuse v6/v7 `Harness::inject_json` / `Locus::JsonBody`; add attacker-controlled fields (`role`, `is_admin`, `id`) to JSON/form bodies, diff response/state (multi-identity differential via v5 `relation.rs`) | `serde_json` + `reqwest`(Harness) | **NO** | **YES** |

**Every family: no new crate, default byte-unchanged achievable.** All six are true
black-box oracles (request the Harness sends + observable in the response) except where
noted below under coverage honesty.

### Black-box honesty caveats (feed the §9.3 coverage registry)

- **JWT weak-secret / RS→HS key confusion** need material the target may not expose: HS
  key confusion needs the RS **public key** (fetch JWKS/`.well-known` — a `Supported` path
  when reachable, else `Degraded`/`NotObserved`). Weak-secret is a **bounded dictionary**
  guess (never brute-force) → `Degraded` when the dict misses; never a false clean.
- **kid/jku/x5u injection** to a collaborator overlaps v8 OAST; without an OAST collaborator
  configured this ships `PolicyBlocked`/`Unavailable`, not a false-negative.
- **Mutating oracles** (mass-assignment writing protected state; session-fixation requiring
  a real second login) need the method+destructive gate behind `--allow-destructive`; read-safe
  differential is the default, mutating confirmation is gated.

---

## Alternatives Considered

| Recommended | Alternative | When the alternative would win |
| ----------- | ----------- | ------------------------------ |
| **Hand-rolled JWT** (`base64` + `serde_json` + `ring::hmac`) | `jsonwebtoken` 10.4.0 | Never for this tool. It **refuses `alg:none`** (can't forge the #1 JWT attack), and its crypto backend is either `aws-lc-rs` (**banned** native C) or `rust_crypto` (adds `rsa`/`hmac`/EC crates). Fine for *validating* your own tokens, useless for *attacking* others'. |
| **Hand-rolled JWT** | `jwt-simple` (latest) | Never. Its **default** feature pulls `boring` (BoringSSL C bindings — **banned dep class**); the `pure-rust` feature swaps in a pile of new crates (`k256`/`p256`/`p384`/`ed25519-compact`/`hmac-sha256`/`superboring`) and it *also* refuses `alg:none` by design. |
| **`ring::hmac`** for HS forging | `hmac` 0.12 + `sha2` 0.10 (RustCrypto) | If a direct `ring` edge is undesirable. Adds exactly one new (gated, pure-Rust) crate `hmac`; `sha2` already in graph. Acceptable but strictly more than `ring` (which is zero-new-crate). |
| **Hand-rolled OAuth2 request analysis** | `oauth2` 5.0.0 helpers (`PkceCodeChallenge`, `CsrfToken`) | If PKCE challenge derivation gets fiddly — the crate is already in the default graph, so using its helpers adds nothing. Detection is still header/redirect analysis; the crate is a convenience, not a dependency the oracle needs. |
| **`cookie` 0.18 `SameSite`** | hand-rolled `Set-Cookie` attribute parser | Never — `cookie` is already in the graph and parses `SameSite`/`Secure`/`HttpOnly`/`Domain`/`Path` correctly. Hand-rolling invites parser bugs on a security check. |

---

## What NOT to Use

| Avoid | Why (specific problem) | Use instead |
| ----- | ---------------------- | ----------- |
| `jsonwebtoken` (any version) | Refuses to emit `alg:none`; latest needs `aws-lc-rs` (native C / **banned**) or `rust_crypto` backend crates; a *defender's* library, not an attacker's | Hand-rolled `base64` + `serde_json` + `ring::hmac` |
| `jwt-simple` | **Default features pull `boring` (BoringSSL C bindings — banned `*-sys`/native class)**; `pure-rust` adds many EC crates; also refuses `alg:none` | Hand-rolled forge as above |
| **`aws-lc-rs` / `aws-lc-sys`** (any crate pulling it) | Native C / cmake build; breaks single-static-musl reproducibility; a second crypto provider beside `ring` → the C1/H1 pitfall (two providers, two root stores) | `ring` (already the sole `rustls` provider) |
| **`openssl` / `openssl-sys` / `native-tls`** | Requires a system OpenSSL; the exact coupling the product forbids (`rustls`-only, no OpenSSL) — breaks the musl static build | `rustls` + `ring` (already shipped) |
| **`boring` / `boring-sys` / `tokio-boring`** | BoringSSL C bindings pulled transitively by `jwt-simple` default — banned native-C class | Hand-rolled crypto or `ring` |
| `josekit` / other JOSE crates | Depend on `openssl` (native-tls class) | Hand-rolled JWT |
| `serde_yml` (if any OAuth/OIDC metadata YAML tempts) | RUSTSEC-2025-0068 (v6 note) | `oas3`'s `yaml-spec` pure-Rust backend already vetted; but v9 needs no YAML |
| Any **second HTTP client** (`hyper` direct, `ureq`, raw `reqwest::Client`) for CORS/JWT replay | Bypasses the one gated `Harness` send chokepoint — violates the send-monopoly guardrail | `Harness::inject` / `inject_json` only |

---

## Stack Patterns by Variant

**If the target exposes a JWKS / `.well-known/openid-configuration`:**
- Fetch the RSA public key (through `Harness`) and mount the **RS→HS key-confusion** forge
  (`ring::hmac` with the public-key bytes as the HMAC secret) → `Supported` coverage.
- Because if not reachable, key-confusion downgrades to `Degraded`/`NotObserved` (never a
  false clean).

**If no OAST collaborator is configured (v8 `oast` feature off):**
- `kid`/`jku`/`x5u` **injection to a collaborator** ships `PolicyBlocked`/`Unavailable`.
- Because the callback-confirmation oracle needs the v8 collaborator; local `kid` path
  traversal / SQL-in-`kid` still work in-band.

**If `--allow-destructive` is NOT set (default):**
- Mass-assignment and session-fixation run **read-safe differential** only (observe
  reflected/echoed protected fields, id-rotation diff) — mutating confirmation is gated
  behind the method+destructive gate.
- Because the send-monopoly forbids state-changing sends without the destructive gate.

**If the app is JSON-API vs classic form:**
- JSON → mass-assignment via `Locus::JsonBody` + `serde_json` extra keys; CSRF via CORS +
  `SameSite` posture (no hidden form token).
- Form → CSRF via `scraper` hidden-token discovery + token-omission replay.

---

## Version Compatibility

| Crate @ version | Compatible with | Notes |
| --------------- | --------------- | ----- |
| `ring` 0.17.14 | `rustls` 0.23.42 (`ring` provider) | Same version already selected by `rustls`; adding a direct optional edge at `0.17` resolves to `0.17.14` ⇒ **`Cargo.lock` byte-unchanged**. Do **not** enable a second provider (aws-lc-rs) — C1/H1 pitfall. |
| `base64` 0.22.1 | already direct-optional under `oast-interactsh` | Reuse the exact edge; `URL_SAFE_NO_PAD` engine = JWT alphabet. |
| `sha2` 0.10.9 | `oauth2` 5.0, `digest_auth` (via `diqwest`) | Present in default graph; direct-optional edge adds no crate. |
| `cookie` 0.18.1 | `cookie_store` 0.22, `reqwest` 0.13 | `SameSite` enum + `Secure`/`HttpOnly` accessors; no new crate. |
| `oauth2` 5.0.0 | `reqwest` 0.13 (`default-features=false`) | Already default-graph; `rustls`-clean (no native-tls pulled — `default-features=false`). |
| `serde_json` 1.0.150 / `url` 2.5.8 / `regex` 1.11 | shipped v1–v8 | Direct default deps; unchanged. |
| MSRV | rustc ≥ 1.90 (package `rust-version`) | `ring`/`base64`/`sha2`/`serde_json` all build well under 1.96 pinned toolchain. |

---

## Sources

- **RFC 7519 — JSON Web Token (JWT)** — https://www.rfc-editor.org/rfc/rfc7519 — claim set, `alg` header, `none` unsecured JWTs (§6). *HIGH.*
- **RFC 8725 — JWT Best Current Practices** — https://www.rfc-editor.org/rfc/rfc8725 — `alg:none` + key-confusion attack classes + mitigations. *HIGH.*
- **RFC 7636 — PKCE** — https://www.rfc-editor.org/rfc/rfc7636 — `code_challenge = BASE64URL(SHA256(code_verifier))` (OAuth2-flow oracle). *HIGH.*
- **RFC 6749 §10.12 / RFC 6819** — OAuth2 CSRF (`state`), redirect_uri validation, token leakage. https://www.rfc-editor.org/rfc/rfc6749 — *HIGH.*
- **PortSwigger Web Security Academy — JWT attacks** — https://portswigger.net/web-security/jwt — `alg:none`, weak-secret, JWK/`jku`/`kid` injection, algorithm confusion (the oracle catalogue). *HIGH.*
- **OWASP CORS / CSRF / Session Management / Mass Assignment cheat sheets** — https://cheatsheetseries.owasp.org/ — black-box detection semantics (reflected Origin+credentials, SameSite, id rotation, protected-field mutation). *HIGH.*
- **`ring` `hmac` docs** — https://docs.rs/ring/latest/ring/hmac/ — `Key::new(HMAC_SHA256, ..)` / `sign` (HS forging primitive); musl static support. *HIGH.*
- **`jsonwebtoken` crate** — https://docs.rs/jsonwebtoken / https://crates.io/crates/jsonwebtoken (v10.4.0) — refuses `alg:none`; `aws_lc_rs`/`rust_crypto` backend selection. *HIGH (disqualifying).*
- **`jwt-simple` crate** — https://crates.io/crates/jwt-simple / https://docs.rs/jwt-simple — default pulls `boring` (BoringSSL C); `pure-rust` feature + EC crate set; refuses `none`. *HIGH (disqualifying).*
- **`cookie` crate `SameSite`** — https://docs.rs/cookie/0.18.1/cookie/enum.SameSite.html — `Strict`/`Lax`/`None` + `Secure`/`HttpOnly` parsing. *HIGH.*
- **`base64` 0.22 / `serde_json` 1.0 / `url` 2.5 / `oauth2` 5.0 docs.rs** — API surface for base64url, `Value`, `Url`, PKCE helpers. *HIGH.*
- **Local verification** — `cargo tree -e no-dev` + `Cargo.lock` in this repo (2026-07-18): confirmed `base64` 0.22.1, `serde_json` 1.0.150, `url` 2.5.8, `percent-encoding` 2.3.2, `ring` 0.17.14, `sha2` 0.10.9, `subtle` 2.6.1, `cookie` 0.18.1, `oauth2` 5.0.0 all in the default graph; `hmac`/`jsonwebtoken`/`jwt-simple` absent. *HIGH.*

---
*Stack research for: EvoCrawl v9.0 auth & session-integrity families (Rust DAST, single-static-musl, feature-gated oracles)*
*Researched: 2026-07-18*
