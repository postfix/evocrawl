---
author: architect
responsible: architect
kind: research-synthesis
status: current (JS-tier section pending ResearchJsTier)
grounding: HIGH — all versions source-verified against crates.io/upstream on 2026-07-14 by the research subagents
sources:
  - .planning/research/STACK-core.md
  - .planning/research/STACK-auth-browser-build.md
  - .planning/research/STACK-jstier.md (pending)
---

# EvoCrawl (Rust) — Technology Stack (synthesis)

> Single source of truth for the v1.0 crate/tool choices, distilled from the detailed
> research reports (cited above). Every version was verified against the crates.io sparse
> index / upstream manifests on 2026-07-14, not from memory. Re-confirm at implementation
> and pin in `Cargo.lock`.

## Guiding constraints (recap)
Rust + tokio · single **static** `x86_64-unknown-linux-musl` binary · **rustls, never OpenSSL**
· fast/high-concurrency · tiered analysis ladder (Tiers 1–4 in the static binary; Tier 5 deferred).

## Static-musl verdict (headline)
Every core crate is pure-Rust and musl-clean **except** the TLS crypto provider and (opt-in)
the allocator + QuickJS — all of which **link statically (cc at build), needing no runtime
`.so` and no system OpenSSL**. The single-static-binary goal holds for the entire default
(Tiers 1–4) build. Only Tier-5 rendering (Servo/WebKit, deferred) would break it.

## Core engine (from STACK-core.md — HIGH)

| Concern | Crate | Ver | Notes |
|---|---|---|---|
| HTTP client | **reqwest** | 0.13 | `default-features=false`; **rustls** (0.13's default TLS is rustls). See TLS note. |
| HTML DOM + forms | **scraper** | 0.27 | CSS-selector DOM; the form/input introspection a security crawler needs. Run in `spawn_blocking`. |
| Fast link harvest (opt) | lol_html | 3.0 | streaming, low-alloc; BSD-3-Clause (license-audit note). |
| Runtime | **tokio** | 1.52 | multi-thread; `rt-multi-thread,macros,net,time,sync,fs,signal`. |
| Concurrency combinators | futures | 0.3 | `buffer_unordered(N)` bounded fan-out. |
| Rate limiting (politeness) | **governor** | 0.10 | keyed per-host limiter (distinct from the concurrency cap). |
| URL | **url** | 2.5 | WHATWG parse/resolve; build a small normalizer (sort query, drop fragment/default-port) for dedup. |
| Visited-set / shared state | **dashmap** | 6.2 | sharded concurrent set. + optional **fastbloom** 0.17 for huge crawls. |
| Persistent frontier (opt) | redb | 4.1 | pure-Rust, ACID, single-file. **MSRV 1.89** (toolchain gate). NOT sled (stale). |
| robots.txt | texting_robots | 0.2 | lightly maintained but complete; pin + vendor-review. |
| CLI / config | **clap** 4.6 (derive) + **figment** 0.10 | | layered defaults→TOML→env→CLI. |
| Output | **serde** 1 + **serde_json** 1 | | JSON/NDJSON; SARIF hand-modeled as serde structs. |
| Logging / errors | tracing 0.1 + tracing-subscriber 0.3; thiserror 2 + anyhow 1 | | span-aware, `RUST_LOG`. |

## Authentication (from STACK-auth-browser-build.md — HIGH)

One shared `reqwest` 0.13 (rustls) client underlies all five mechanisms.

| Mechanism | Approach | Crate |
|---|---|---|
| **Basic** | `RequestBuilder::basic_auth` | reqwest (native) |
| **Digest** | `WithDigestAuth::send_digest_auth` + `DigestAuthSession` (preemptive) | **diqwest 3.2** (TLS-agnostic → inherits rustls) |
| **Bearer / API key** | `bearer_auth` / client `default_headers` (mark sensitive) | reqwest (native) |
| **Session cookies** | shared `Arc<CookieStoreMutex>` via `cookie_provider` — inspectable + serializable jar | **reqwest_cookie_store 0.10 + cookie_store 0.22** |
| **Cookie/session import** | JSON via `load_json`; Netscape `cookies.txt` / HAR / headers-file → parse → `from_cookies` (no built-in Netscape/HAR parser — ~30 lines) | cookie_store |
| **OAuth2** | auth-code+PKCE, client-credentials, refresh; **reuse the reqwest-0.13 client** via a custom `AsyncHttpClient` closure; `redirect::Policy::none()` (SSRF) | **oauth2 5.0** (`default-features=false`) |
| **Form login** | HTTP-first: GET form → capture hidden CSRF inputs → POST via reqwest `form` → jar captures Set-Cookie | reqwest + scraper |
| **Auth-aware re-login** | detect login-redirect / logout markers → re-run the configured mechanism | our code |

**oauth2 skew caveat:** published `oauth2 5.0` pins reqwest **0.12** — enabling its default
features drags a *second* reqwest+TLS stack in. Use `default-features=false` + a closure over
our reqwest 0.13 client. Watch for `oauth2 5.1` + `oauth2-reqwest` (targets 0.13) and switch when released.

## Rendering ladder — JS tiers (from STACK-jstier.md — PENDING)

> Filled in when `ResearchJsTier` returns. Working assumptions to be confirmed:
> - **Tier 2 (static JS analysis):** a maintained, musl-clean Rust JS parser (candidates: `oxc`,
>   `swc_ecma_parser`, `boa_parser`, tree-sitter-javascript) to walk an AST for `fetch`/XHR/axios
>   calls, URL literals, and route tables — no execution.
> - **Tier 4 (bounded QuickJS):** `rquickjs` (candidate) — must expose memory-limit, max-stack, and
>   an interrupt/timeout handler + ES modules; QuickJS C compiles statically into the musl binary.
> - **Tier 5 (deferred v2):** Servo (embeddable Rust, heavy) vs WebKitGTK (external) for full render +
>   taint — expected to break single-binary; v2 alongside vuln detection.
> The `chromiumoxide 0.9` CDP path (from the auth/browser research) is the *superseded* fallback:
> retained only as a documented alternative if a real browser ever becomes necessary; it needs an
> external Chrome and breaks single-binary, so the ladder prefers QuickJS/Servo instead.

## Build & packaging (from STACK-auth-browser-build.md §6 — HIGH)

- **Target** `x86_64-unknown-linux-musl` (native on this host).
- **TLS on musl (recommended lean path):** reqwest `rustls-no-provider` + `rustls` with the
  **`ring`** provider + **`webpki-roots`** (bundled CA store → truly self-contained). Install the
  provider at startup. Alt: keep default `aws-lc-rs` and build with **cargo-zigbuild** (zig cc
  supplies the C toolchain). **Never** `native-tls`/OpenSSL.
- **Build tool:** plain `cargo build --target …-musl` is simplest here (x64 Linux host);
  **cargo-zigbuild 0.23** for reproducible/cross + the aws-lc-rs route. `cross` is stale (2023) — avoid.
- **Allocator:** `mimalloc` behind a `perf-alloc` feature (throughput win on musl; static C dep).
  Keep system malloc as the pure-Rust default.
- **Release profile:** `opt-level="z"`, `lto="fat"`, `codegen-units=1`, `panic="abort"`,
  `strip="symbols"`. Skip UPX (AV/EDR heuristics). Commit `Cargo.lock` + `rust-toolchain.toml`,
  `--remap-path-prefix`, `SOURCE_DATE_EPOCH` for reproducibility.

## Feature-flag layout (draft)

```
default        = []                      # Tiers 1–2 core, static single binary
perf-alloc     = ["dep:mimalloc"]        # throughput allocator
persist        = ["dep:redb"]            # on-disk resumable frontier
jsexec         = ["dep:rquickjs"]        # Tier 4 bounded QuickJS (still static)
render         = [...servo/webkit...]    # Tier 5 — v2, breaks single-binary (deferred)
```

## Risks to re-confirm before locking
1. reqwest 0.13 default TLS = rustls+aws-lc-rs — validate a real `--target …-musl` build EARLY (the likeliest snag). Ring path is the documented fallback.
2. redb MSRV 1.89 — highest in the set; gate the toolchain.
3. oauth2 reqwest-0.12 skew — use the closure integration.
4. JS-tier crates — pending `ResearchJsTier`; do not lock the ladder crates until it lands.
5. lol_html BSD-3-Clause, texting_robots low-maintenance — license/vendor review.
