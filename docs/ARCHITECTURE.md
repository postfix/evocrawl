# EvoCrawl — Architecture

EvoCrawl is a Cargo **lib + bin** crate (`evocrawl`, edition 2024). The binary (`src/main.rs`) is a
thin wiring layer over the library, so the crawl engine, auth, extraction, and the analysis ladder are
all testable via the public API (`src/lib.rs`). Everything runs on **tokio** (async) with the
CPU-bound analysis offloaded to `spawn_blocking`.

> The JS/Python at the repo root is the research **POC (reference only)**, not compiled by Cargo.

## Module map (`src/`)

### Scaffold / entry
| Module | Responsibility |
|---|---|
| `main.rs` | Installs the rustls **ring** crypto provider, wires CLI → config → logging → command; optional `#[global_allocator] mimalloc` under `perf-alloc`. |
| `lib.rs` | Public module surface (used by tests + the binary). |
| `cli.rs` | `clap` derive: global `--config/--log-level`; subcommands `fetch <URL>` and `crawl <URL> [flags…]`; maps flags → `ConfigOverrides`. |
| `config.rs` | `figment` layered config (defaults → TOML → `EVOCRAWL_*` env → CLI). `Secret(String)` redacts on `Debug`. |
| `error.rs` | `thiserror` `EvoError` + a defaulted `Result<T, E = anyhow::Error>` alias. |
| `fetch.rs` | The single-URL rustls HTTPS GET (the `fetch` subcommand + connectivity smoke). |

### Crawl engine
| Module | Responsibility |
|---|---|
| `crawl.rs` | The orchestrator: bounded worker pool (semaphore + `JoinSet`), the fetch loop, redirect-scope + credential-leak enforcement, running the ladder per response, assembling the `CrawlReport`. |
| `frontier.rs` | The URL frontier (queue + visited set) with normalized dedup. |
| `normalize.rs` | WHATWG URL normalization: resolve relative, drop fragment/default-port, sort query, strip tracking params → a canonical dedup `key`. |
| `scope.rs` | Scope policy: in-scope host(s) + include/exclude patterns; the redirect-scope check (SEC-01). |
| `robots.rs` | robots.txt fetch + evaluation (`texting_robots`), toggleable. |
| `ratelimit.rs` | Per-host rate limiting (`governor`), distinct from the concurrency cap. |
| `destructive.rs` | Default-deny destructive-action blocklist (logout/delete/…): filters links + forms (CRAWL-06), configurable. |

### Extraction / output
| Module | Responsibility |
|---|---|
| `extract.rs` | Single-pass HTML parse (`scraper`): links, forms (method/action/typed inputs), inline scripts, `<script src>`, and `HtmlMarkers` (SPA / JSON scripts / data-endpoints). |
| `surface.rs` | Attack-surface model: `Form`, normalized `Endpoint`, and `DiscoveredEndpoint{url,method,source}` (tier-synthesized, with provenance). |
| `report.rs` | `AttackSurface` report — `seed`, `stopped_reason`, `pages[]`, `forms[]`, `endpoints[]`, `discovered_endpoints[]`; JSON / NDJSON encoders + the terminal summary (OUT-01/02). |

### Authentication (one shared rustls `reqwest` 0.13 client underlies all of it)
| Module | Responsibility |
|---|---|
| `auth.rs` | Auth config + stateless mechanisms: Basic, Digest (`diqwest`), Bearer / API-key header injection; cookie/session import (Netscape `cookies.txt`, JSON, headers file); the **credential-leak guard** (SEC-02 — no auth material off-scope). |
| `session.rs` | The shared cookie jar (`reqwest_cookie_store`), client construction, and the auth-aware **bounded** re-login guard (`ReloginGuard`: capped attempts + backoff, AUTH-06). |
| `login.rs` | Form login (AUTH-01): GET the login page, capture hidden CSRF inputs, POST credentials, capture Set-Cookie. |
| `oauth.rs` | OAuth2 (AUTH-05): authorization-code + PKCE and client-credentials, via a closure over the shared reqwest-0.13 client (no second TLS stack). |

### Analysis ladder
| Module | Responsibility |
|---|---|
| `ladder.rs` | The ladder framework (RENDER-01): `ResponseCtx`, the `Tier` trait, accumulating `Signals`, `EscalationPolicy`, `Ladder::run` (cheapest-first, escalate-only-when-justified, per-tier toggles). Tier 1 (`HtmlTier`) + shared helpers (`looks_like_url`, `substitute_placeholders`, `record_discovered`). |
| `jsanalyze.rs` | Tier 2 static JS (RENDER-02, `cfg jstier2`): oxc AST walk harvesting `fetch`/axios/XHR URLs + methods, URL literals, templates. Degraded path: regex sweep, or (under `jstier2_ts`) an error-tolerant **tree-sitter** CST scan for broken/minified bundles. |
| `handlers.rs` | Tier 3 deterministic handlers (RENDER-03): JSON route manifests and `data-endpoint`/`data-url`/`data-api` attribute conventions → synthesized endpoints. |
| `qjs.rs` | Tier 4 bounded QuickJS (RENDER-04/05, `cfg jstier4_qjs`): a `rquickjs` runtime under **memory + stack + interrupt** limits with instrumented browser-lite shims that *record* the requests/routes page logic constructs. |

## The analysis ladder

`ladder::Ladder` holds an ordered `Vec<Box<dyn Tier>>` and an `EscalationPolicy`. For each response:

1. Tier 1 always runs (HTML extraction; also stashes inline scripts + `<script src>` links).
2. Each subsequent tier runs **iff** it is enabled **and** the accumulated `Signals` justify it —
   e.g. Tier 2 runs when JS / SPA markers / inline-script bytes ≥ threshold; Tier 3 when a route
   manifest / data-attrs are present; Tier 4 when executable JS is present.
3. Signals **accumulate** across tiers (a route table found in Tier 2 can justify Tier 3).

Every tier records discoveries through the shared `record_discovered`: a `DiscoveredEndpoint` on the
surface (always, with `source` provenance like `jstier2:fetch`, `jstier4:xhr`), and — when the URL is
a concrete, in-scope, http(s) GET — a frontier `Normalized` link. Non-GET / templated URLs are
surface-only (never blindly GET a declared-POST or guessed-`{id}` URL). Linked bundles are enqueued as
frontier links; when fetched, the JS response re-enters the ladder — one code path, no side channel.

Tier 4 is a **logic sandbox, not a browser**: `fetch`/XHR/axios/`history.pushState`/`location` are
shims that record instead of performing, so discovered requests still pass through scope/robots/rate/
dedup. Its three bounds are enforced (memory ceiling via `set_memory_limit` — with `rquickjs`
`rust-alloc`/`allocator` deliberately **off** so the limit isn't NO-OP'd — max JS stack, and a
wall-clock interrupt); a bound firing degrades gracefully (partial captures kept, crawl continues).

## Data / control flow (one crawl)

```mermaid
flowchart TD
  CLI[cli + config] --> C[crawl orchestrator]
  C --> F[frontier pop]
  F --> S{scope + robots + rate + destructive}
  S -->|allowed| G[reqwest rustls GET + auth]
  G -->|redirect| R{redirect in scope?}
  R -->|off-scope| REC[record only, drop creds]
  R -->|in-scope| G
  G --> L[analysis ladder T1..T4 in spawn_blocking]
  L --> D[discovered links + endpoints + forms]
  D -->|in-scope GET links| F
  D --> RPT[AttackSurface report]
  RPT --> OUT[JSON/NDJSON + terminal summary]
```

## Feature flags

| Flag | Default | Adds | Static? |
|---|---|---|---|
| `jstier2` | ✅ | Tier-2 static JS (oxc; pure Rust) | yes |
| `jstier2_ts` | off | tree-sitter error-tolerant CST fallback (static C via cc) | yes |
| `jstier4_qjs` | off | Tier-4 bounded QuickJS (rquickjs; static C via cc) | yes |
| `perf-alloc` | off | mimalloc allocator (static C via cc) | yes |

`persist` (redb resumable frontier) and `render` (Tier-5 Servo/WebKit) are **v2** and intentionally
not declared — the latter would break the single-static-binary invariant.

## Invariants (held every phase, re-verified at release)

- The default **and** `jstier4_qjs` musl builds are **fully static** (`ldd` → not a dynamic executable).
- **rustls only** — no `openssl-sys` / `native-tls` / `aws-lc-*` / `boring*` in `Cargo.lock`; a
  **single** `reqwest` (0.13) in the tree; TLS via rustls + ring + webpki-roots.
- Tests are **deterministic and network-free** (in-process fixtures only).
