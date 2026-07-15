---
author: architect
responsible: architect
kind: research-synthesis
status: current
grounding: HIGH — all versions source-verified against crates.io/upstream on 2026-07-14 by the research subagents
sources:
  - .planning/research/STACK-core.md
  - .planning/research/STACK-auth-browser-build.md
  - .planning/research/STACK-jstier.md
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

## Rendering ladder — JS tiers (from STACK-jstier.md — HIGH)

| Tier | Concern | Crate | Ver | Static-musl | Notes |
|---|---|---|---|---|---|
| 2 | Static JS analysis (parse, don't run) | **oxc_parser** (+ oxc_ast/oxc_allocator/oxc_ast_visit) | 0.140 | ✅ pure Rust | fastest maintained Rust JS/TS parser; arena AST + Visit trait to harvest `fetch`/XHR/axios calls, URL literals+templates, route tables. **MSRV 1.95** (newest in stack — pin 0.139/MSRV 1.94 if the toolchain lags). |
| 2 | Degraded fallback | regex | 1.11 | ✅ | cheap pre-filter on minified one-liners / truncated chunks / when oxc hits fatal syntax errors on obfuscated bundles. |
| 2 | Hostile/partial bundles (opt) | tree-sitter + tree-sitter-javascript | 0.26 / 0.25 | ✅ (static C via cc) | error-tolerant CST for broken JS; feature-gated (`jstier2_ts`). |
| 4 | Bounded QuickJS logic sandbox | **rquickjs** | 0.12.1 | ✅ (static QuickJS C via cc; no runtime `.so`, no libclang) | the ONLY binding exposing all three enforced limits + ES modules + async. `Runtime::set_memory_limit`, `set_max_stack_size` (default 256 KiB), `set_interrupt_handler(FnMut()->bool)` (return `true` → uncatchable unwind), + `set_gc_threshold`/`memory_usage`. **CAVEAT: never enable `rust-alloc`/`allocator` — `set_memory_limit` silently NO-OPs under a custom allocator.** async via `futures` feature; `Runtime: Send` (`parallel`) for `spawn_blocking`. |
| 5 | Real-DOM render + **taint** (DEFERRED v2, **sidecar**) | **Lazy WPE WebKit (JavaScriptCore) worker** *or* Servo | — | ❌ NOT static | The heavy real-DOM tier: real DOM + JS engine + HTML/CSS/event semantics + React/Vue/Angular + one reusable ephemeral page, spun lazily on escalation past Tier-4. **WPE WebKit** = headless/embedded WebKit port (no GTK/desktop deps, lighter than Chromium; system lib, dynamically linked) driven out-of-process; **Servo** = Rust engine (SpiderMonkey/Stylo/WebRender, heavy, often nightly). Both are **out-of-process sidecars**, never in the static binary. Both permit **JS taint instrumentation (source→sink through the live DOM)** → this tier is the substrate for v2 **DOM-based XSS** detection; taint-hook quality is a primary criterion in the engine fork. Rationale: Tier-4 QuickJS is a bounded *logic* engine and cannot provide a real DOM/SPA runtime. |

Rejected: `swc_ecma_parser` (huge dep tree + ceremony; only worth it if also *transforming* JS), `boa_parser` (engine parser sans engine, interner-heavy), `quick-js`/`quickjs-rs` (unmaintained since 2021, no limit surface), `quickjs_runtime` (event-loop/dep-heavy, drags swc under default `typescript`). The `chromiumoxide 0.9` CDP/Chrome path (from the auth/browser research) is **superseded** by this ladder — documented only as a last-resort alternative; it needs an external Chrome and breaks single-binary.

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
default        = ["jstier2"]             # Tier-1 HTML + Tier-2 static JS (oxc+regex) — pure-Rust static binary
jstier2        = ["dep:oxc_parser"]      # static JS analysis (pure Rust)
jstier2_ts     = ["dep:tree-sitter", "dep:tree-sitter-javascript"]  # error-tolerant CST (static C via cc)
jstier4_qjs    = ["dep:rquickjs"]        # Tier-4 bounded QuickJS (static C via cc; still single binary)
perf-alloc     = ["dep:mimalloc"]        # throughput allocator (static C)
persist        = ["dep:redb"]            # on-disk resumable frontier (MSRV 1.89)
# render (Tier 5, Servo/webkit) intentionally ABSENT — v2 sidecar, breaks single-binary
```

## Risks to re-confirm before locking
1. reqwest 0.13 default TLS = rustls+aws-lc-rs — validate a real `--target …-musl` build EARLY (the likeliest snag). Ring path is the documented fallback.
2. redb MSRV 1.89 — highest in the set; gate the toolchain.
3. oauth2 reqwest-0.12 skew — use the closure integration.
4. **oxc MSRV 1.95** (newest in stack) — gate the toolchain or pin oxc 0.139 (MSRV 1.94). **rquickjs:** never enable `rust-alloc`/`allocator` or `set_memory_limit` silently NO-OPs. Smoke-build the musl QuickJS cross-link early (part of Phase 1's risk spike).
5. lol_html BSD-3-Clause, texting_robots low-maintenance — license/vendor review.
