# EvoCrawl

A fast, self-contained **security-testing web crawler** in Rust. EvoCrawl authenticates against a
target, walks it within scope under a bounded async worker pool, and emits a structured
**attack-surface inventory** — discovered URLs, forms + inputs, and a normalized
parameter/endpoint map — as JSON plus a human summary.

It ships as a **single statically-linked `x86_64-unknown-linux-musl` binary** (rustls, no OpenSSL, no
runtime `.so`), so you can drop it onto a box and run it with zero dependencies. Instead of bundling a
headless browser, EvoCrawl uses a **cost-graduated analysis ladder** (Tiers 1–4) that escalates from
cheap HTML parsing up to a bounded QuickJS logic engine only when a page justifies it.

> **v1.0 — foundation crawler.** This is the crawler + attack-surface + auth foundation. Evolutionary
> state-exploration search and active vulnerability detection (XSS/IDOR) are the v2 vision built on
> top; see `.planning/REQUIREMENTS.md`.
>
> The JavaScript/Python files at the repository root are a **research POC (reference only)** — not the
> product, not built by Cargo. Its analysis lives under `.planning/reference/evocrawl-poc/`.

## What it does

- **Concurrent crawl engine** — bounded tokio worker pool, normalized-dedup URL frontier, scope
  enforcement (host + include/exclude patterns), depth/page/time limits, per-host rate limiting +
  robots.txt, and **default-deny of destructive actions** (won't follow logout/delete links).
- **Target-safety** — off-scope/cross-origin redirects are recorded, not followed (SSRF-safe), and
  credentials (`Authorization`, cookies, tokens) are **never** sent across a redirect to an
  off-scope host.
- **Full authentication subsystem** over one shared rustls client:
  - HTTP **Basic** & **Digest**
  - **Bearer** token / **API-key** header injection
  - **Session import** — Netscape `cookies.txt`, JSON cookie export, or a headers file
  - **Form login** — captures hidden CSRF fields, POSTs credentials, reuses session cookies
  - **OAuth2** — authorization-code + PKCE, and client-credentials
  - **Auth-aware re-login** — detects auth loss and re-authenticates with **bounded** retries + backoff
- **Attack-surface extraction** — every form (method/action/typed inputs) and a normalized
  parameter/endpoint inventory that collapses dynamic-value duplicates (`?id=1` / `?id=2`).
- **Analysis ladder (Tiers 1–4)** — see [The analysis ladder](#the-analysis-ladder).
- **Structured output** — a machine-readable JSON (or NDJSON) report plus a terminal summary.

## Install / build

EvoCrawl targets a **static musl** binary. The host used here has no `musl-gcc`, so the reproducible
build uses [`cargo-zigbuild`](https://github.com/rust-cross/cargo-zigbuild) (zig supplies the C
cross-toolchain for the statically-linked C deps — ring's crypto, and optionally QuickJS/mimalloc).

```sh
# one-time toolchain setup (pinned by rust-toolchain.toml → 1.96.0)
rustup target add x86_64-unknown-linux-musl
cargo install --locked cargo-zigbuild   # requires `zig` on PATH

# reproducible, size-optimized, stripped static release binary
cargo zigbuild --release --target x86_64-unknown-linux-musl

# → target/x86_64-unknown-linux-musl/release/evocrawl  (fully static, stripped)
file  target/x86_64-unknown-linux-musl/release/evocrawl   # → statically linked, stripped
ldd   target/x86_64-unknown-linux-musl/release/evocrawl   # → not a dynamic executable
```

The default binary is ~5.5 MB. `Cargo.lock` and `rust-toolchain.toml` are committed, so the build is
reproducible. See [`docs/BUILD.md`](docs/BUILD.md) for the full toolchain, feature matrix, and
reproducibility notes.

## Quickstart — an authenticated crawl

Point EvoCrawl at a target, give it credentials, and collect the attack surface. Secrets are read
from environment variables so they never land in your shell history or the process table:

```sh
EVOCRAWL=target/x86_64-unknown-linux-musl/release/evocrawl

# HTTP Basic auth (user:pass via env), crawl up to 50 pages, write the JSON report
EVOCRAWL_AUTH_BASIC="admin:s3cret" \
  "$EVOCRAWL" crawl https://app.example.com/ \
    --max-pages 50 --concurrency 8 \
    --output surface.json --format json
```

The terminal prints a summary; `surface.json` holds the full inventory:

```json
{
  "seed": "https://app.example.com/",
  "stopped_reason": "completed",
  "pages":   [ { "url": "https://app.example.com/dashboard", "status": 200, "auth_state": "basic" } ],
  "forms":   [ { "url": "…", "method": "POST", "action": "…/api/update",
                 "inputs": [ { "name": "id", "type": "hidden" }, { "name": "val", "type": "text" } ] } ],
  "endpoints": [ { "template": "…/api/update", "params": [] } ],
  "discovered_endpoints": [ { "url": "…", "method": "POST", "source": "jstier2:fetch" } ]
}
```

An authenticated crawl reaches pages an anonymous crawl cannot — the surface delta is the point.
Swap the mechanism for any other auth style:

```sh
# Bearer token
EVOCRAWL_AUTH_BEARER="eyJ..."   "$EVOCRAWL" crawl https://app.example.com/ -o surface.json

# API key header
"$EVOCRAWL" crawl https://api.example.com/ --api-key "X-API-Key: $KEY" -o surface.json

# Imported session (Netscape cookies.txt)
"$EVOCRAWL" crawl https://app.example.com/ --cookies ./cookies.txt -o surface.json

# Form login (captures hidden CSRF fields automatically)
EVOCRAWL_FORM_USERNAME=admin EVOCRAWL_FORM_PASSWORD=s3cret \
  "$EVOCRAWL" crawl https://app.example.com/ \
    --form-login-url https://app.example.com/login -o surface.json
```

## CLI overview

```
evocrawl [--config <file>] [--log-level <lvl>] <COMMAND>

  fetch <URL>            One rustls HTTPS GET; prints status + final URL (connectivity smoke test).
  crawl <URL> [OPTIONS]  Crawl within scope and emit the attack-surface report.
```

Selected `crawl` options (run `evocrawl crawl --help` for the full list):

| Area | Flags |
|---|---|
| Scale/limits | `--concurrency`, `--max-depth`, `--max-pages`, `--crawl-timeout` |
| Scope | `--scope-host`, `--include`, `--exclude` |
| Politeness | `--rate`, `--no-rate-limit`, `--no-robots` |
| Safety | `--no-destructive-filter`, `--destructive <token>` |
| Output | `-o/--output`, `--format json|ndjson` |
| Ladder | `--no-tier1|2|3|4`, `--escalate-min-script-bytes` |
| Auth | `--auth-basic`, `--auth-digest`, `--auth-bearer`, `--api-key`, `--cookies`, `--cookies-json`, `--headers-file` |
| Form login | `--form-login-url`, `--form-user-field`, `--form-pass-field`, `--form-username`, `--form-password` |
| OAuth2 | `--oauth-flow`, `--oauth-client-id`, `--oauth-client-secret`, `--oauth-token-url`, `--oauth-auth-url`, `--oauth-redirect-url`, `--oauth-scope`, `--oauth-code`, `--oauth-pkce-verifier` |
| Re-login | `--relogin-max-attempts`, `--relogin-backoff-ms`, `--relogin-marker` |

Config is layered **defaults → TOML (`--config`) → `EVOCRAWL_*` env → CLI flags** (later wins).
Secrets should be supplied via env (`EVOCRAWL_AUTH_BASIC`, `EVOCRAWL_AUTH_BEARER`,
`EVOCRAWL_OAUTH_CLIENT_SECRET`, `EVOCRAWL_FORM_PASSWORD`, …); the `Secret` type redacts on debug.

## The analysis ladder

Every fetched response flows through an ordered set of analysis **tiers**, cheapest first. A higher
tier runs **only when the accumulated signals justify it** (scripts present, SPA markers, unresolved
client routes) — a plain HTML page never pays for JS parsing. Each tier is individually toggleable.

| Tier | What it does | Cost gate | Build |
|---|---|---|---|
| **1 — HTML** | Native link + form extraction; harvests inline `<script>` + `<script src>` | always | always |
| **2 — Static JS** | Parses inline + bundled JS **without executing** (oxc), extracts `fetch`/XHR/axios URLs, route tables, request templates | scripts / SPA markers / unresolved routes | `jstier2` (default) |
| **3 — Handlers** | Deterministic recognizers for known client-side patterns (JSON route manifests, `data-endpoint` attrs) synthesize endpoints | route manifest / data-attrs | always |
| **4 — Bounded QuickJS** | Instrumented JS **logic** engine (not a browser): runs request-construction / routing / handlers under **enforced memory + stack + wall-clock limits**, capturing the requests the logic would make | executable JS present | `jstier4_qjs` (opt-in) |

Tier 4 is a *logic sandbox*, not a renderer: network/navigation calls are instrumented to **record**
(not perform) requests, which then flow through the crawler's normal scope/robots/rate/dedup path.
Tier 5 (full render + taint) is intentionally deferred to v2 — it would break the single-binary build.

## Feature flags

```
default      = ["jstier2"]   # Tier-1 HTML + Tier-2 static JS (oxc) — pure-Rust static binary
jstier2      = …             # Tier-2 static JS analysis (oxc; pure Rust)
jstier2_ts   = …             # + error-tolerant tree-sitter CST fallback for broken/minified bundles
jstier4_qjs  = …             # Tier-4 bounded QuickJS (rquickjs; static C via cc — still one binary)
perf-alloc   = …             # mimalloc throughput allocator (static C via cc)
```

`jstier4_qjs` and `perf-alloc` and `jstier2_ts` all keep the binary fully static (their C deps link
statically via cc; no runtime `.so`). `persist` (on-disk resumable frontier / redb) and `render`
(Tier 5) are **v2** and intentionally absent from the shipped matrix.

## Testing

The test suite is fully **deterministic and network-free** — integration tests stand up an
in-process HTTP fixture server; there are no external calls.

```sh
cargo test                          # default feature set
cargo test --features jstier4_qjs   # + Tier-4 QuickJS bound tests
cargo test --features jstier2_ts    # + tree-sitter CST fallback test
```

## Documentation

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — module map, the ladder & tiers, the auth
  subsystem, data flow, feature flags.
- [`docs/BUILD.md`](docs/BUILD.md) — toolchain, the reproducible static-musl build, the feature
  matrix, and how to run the tests.

## License

See repository metadata.
