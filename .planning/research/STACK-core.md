# STACK-core.md — Crawler Core + I/O + Output Crate Stack

> Scope: async HTTP client, HTML parsing/extraction, tokio + concurrency, URL handling, crawl frontier/dedup, robots.txt, CLI/config, structured output, logging.
> Non-goals (sibling tasks): auth crates, headless-browser crates, build/packaging (musl toolchain, cross, cargo config).
> Constraints driving every choice: **Rust async (tokio)**, **single statically-linked binary on `x86_64-unknown-linux-musl`**, **fast + memory-efficient + high-concurrency**, **rustls (never system OpenSSL)**.
> All versions **source-verified against the crates.io sparse index (`index.crates.io`) on 2026-07-14** — not from memory. MSRV/last-release taken from the same index records.

## TL;DR static-musl verdict

Every recommended crate is **pure Rust and musl-clean** with exactly **one** caveat: TLS needs a crypto provider written partly in C/asm (`aws-lc-rs` **or** `ring`). That provider **links statically into the musl binary and requires NO system libssl/OpenSSL** — so the single-static-binary goal holds. The only build-time cost is a C compiler (and `cmake` for `aws-lc-rs`), which is the packaging sibling's concern. **No recommended crate pulls a runtime system `.so` or forces OpenSSL.**

---

## 1. Async HTTP client

| crate | version | role | fits constraints (static-musl + async) | alternative rejected |
|---|---|---|---|---|
| **reqwest** | **0.13.4** | High-level async HTTP client: pooling, redirects, cookies, compression, HTTP/2 | Built on hyper 1 + tokio; `default-tls` is now **rustls** (no OpenSSL). musl-clean except the TLS crypto provider (static, no system lib). MSRV 1.85. | raw **hyper 1.10.1** + hyper-util — you re-implement pool/redirect/cookies/decompression by hand; only worth it if you need per-connection control reqwest hides |
| hyper (transitive) | 1.10.1 | Underlying HTTP/1+2 engine | Pulled by reqwest; do not depend on directly unless dropping to the connection layer | — |

### Verified feature wiring (reqwest 0.13.4, from the index `features`/`features2` records)
- `default = ["default-tls", "charset", "http2", "system-proxy"]` and **`default-tls = ["rustls"]`** — reqwest 0.13 flipped the default TLS backend from native-tls to **rustls**. (Major change vs the 0.11/0.12 era.)
- `rustls = ["__rustls-aws-lc-rs", "dep:rustls-platform-verifier", "__rustls"]` → pulls **aws-lc-rs** as the crypto provider by default.
- `rustls-no-provider = ["dep:rustls-platform-verifier", "__rustls"]` → same rustls stack **without** a bundled provider, so you install **ring** (or aws-lc-rs) yourself via `rustls::crypto::CryptoProvider`.
- `http2 = ["dep:h2", "hyper/http2", "hyper-util/http2", "hyper-rustls?/http2"]` — HTTP/2 (on by default).
- Compression: `gzip`, `brotli`, `deflate`, `zstd` (each maps to a `tower-http/decompression-*` feature). `brotli`/`flate2`/`zstd` decoders are pure Rust — musl-clean.
- `cookies = ["dep:cookie_crate", "dep:cookie_store"]` — enables the in-client cookie jar (`cookie` 0.18, `cookie_store` 0.22) needed for session-preserving crawls.
- Optional TLS deps confirmed: `rustls ^0.23.4`, `hyper-rustls ^0.27`, `tokio-rustls ^0.26`, `rustls-platform-verifier` `>=0.6,<0.8`. `native-tls-crate`/`hyper-tls` are **optional** and off by default — you never touch OpenSSL unless you opt in.

### Static-musl flag (the one thing to watch)
- The default `rustls` feature pulls **aws-lc-rs** → needs a C compiler **and `cmake`** at build time on musl. It builds statically (no runtime `.so`), but adds toolchain weight.
- **Cleaner musl path:** `default-features = false` + `features = ["rustls-no-provider", ...]` and install **ring** as the process crypto provider. `ring` needs only a C compiler + Perl (no cmake) and is the most battle-tested provider for musl cross-builds. Either way there is **no system OpenSSL** and the binary stays self-contained. (Toolchain setup = packaging sibling.)

### Recommended reqwest declaration
```toml
reqwest = { version = "0.13", default-features = false, features = [
  "rustls",        # or "rustls-no-provider" + ring for the leanest musl build
  "http2",
  "gzip", "brotli", "deflate",
  "cookies",       # session-preserving crawl
  "charset",       # correct text decoding of non-UTF8 pages
  "json", "stream",
] }
```

### Key APIs (reqwest ClientBuilder — stable, documented surface)
- `ClientBuilder::redirect(reqwest::redirect::Policy)` — `Policy::limited(n)` / `Policy::none()` / `Policy::custom(...)` for scoped redirect control (stay in-scope while crawling).
- `ClientBuilder::cookie_store(bool)` — per-client cookie jar (requires `cookies` feature).
- `ClientBuilder::pool_max_idle_per_host(usize)` / `pool_idle_timeout(Duration)` — connection-pool tuning for high concurrency.
- `ClientBuilder::timeout(Duration)` / `connect_timeout(Duration)` — hang protection.
- `ClientBuilder::use_preconfigured_tls(...)` / `crypto_provider(...)` — inject a custom rustls config/provider (ring).

**Confidence: HIGH.** Version, MSRV, and every feature/dep string read directly from the sparse-index record for 0.13.4.

---

## 2. HTML parsing + link/form/input extraction

| crate | version | role | fits constraints | alternative rejected |
|---|---|---|---|---|
| **scraper** | **0.27.0** | DOM parse + CSS-selector query over `html5ever`; the workhorse for form/input introspection | Pure Rust, musl-clean, sync (parse off the async path or in `spawn_blocking`). Gives full element/attribute access → enumerate `<form>`, `<input name/type/value>`, `<select>`, `<textarea>`, `action`/`method`. | **kuchiki 0.8.1** — ABANDONED (last release 2020, depends on ancient html5ever 0.25) |
| **html5ever** | **0.39.0** | Spec-compliant HTML5 tokenizer + tree builder (scraper is built on it) | Pure Rust, musl-clean, MSRV 1.71, actively released (2026-03). Use directly only when you need a custom `TreeSink` / streaming token pass. | writing your own tokenizer — never |
| **lol_html** | **3.0.0** | Streaming, low-allocation HTML **rewriter**/scanner (Cloudflare) | Pure Rust, musl-clean, fastest + lowest-memory for pure link/attribute *extraction* at scale. **BSD-3-Clause** (permissive, not MIT/Apache). | using it for form modeling — it is streaming/CSS-selector-callback, not a queryable DOM, so multi-field form reconstruction is awkward |
| ego-tree | 0.11.0 | Arena tree backing scraper's DOM (transitive) | Pure Rust, maintained (2026-01). Handle only if walking the tree manually. | — |

### Maintenance / speed reality check (2026)
- **scraper 0.27.0** — actively maintained; tracks current `html5ever 0.39`, `cssparser 0.37`, `selectors`. **Best fit for a security crawler** because form/input introspection needs random DOM access + CSS selectors, which scraper gives directly. Cost: full DOM allocation per page.
- **lol_html 3.0.0** — Cloudflare, maintained, **fastest and most memory-efficient**, streaming (no full DOM). Ideal as a *fast-path link/asset extractor* (`href`/`src`/`action` via element-content handlers). Weak for reconstructing a whole form's field set because you never hold the tree. **License is BSD-3-Clause** — note in any license audit (still permissive, GPL-compatible).
- **tl 0.7.8** — very fast, zero-copy, but **last release 2024-01-29** (~2.5 yr stale) and explicitly a lenient/non-spec parser. Usable but **low maintenance** → do not make it the core dependency; acceptable only as an optional speed experiment.
- **kuchiki 0.8.1** — **ABANDONED** (2020). Do not use.
- **kuchikiki** — Brave's maintained fork; **latest normal release is 0.8.2 (2023-05-15)**. The newer `0.8.x-speedreader` tags (up to `0.8.9-speedreader`, 2026-07-13) are **pre-release** versions cargo will not pick by default. It exists mainly for Brave's SpeedReader; scraper is the better-supported general choice.

### Recommendation
**Primary: `scraper` 0.27** for correctness + form/input modeling. **Optional fast path: `lol_html` 3.0** for high-throughput link harvesting where you only need attributes and want minimal allocation. Run both **off the async executor** (parsing is CPU-bound sync → `tokio::task::spawn_blocking`).

**Confidence: HIGH** on versions/maintenance dates; **MEDIUM** on the lol_html BSD-3-Clause label (verify in the license audit pass).

---

## 3. Async runtime + concurrency primitives

| crate | version | role | fits constraints | alternative rejected |
|---|---|---|---|---|
| **tokio** | **1.52.3** | Async runtime, multi-thread scheduler, timers, sync primitives | Pure Rust, musl-clean, MSRV 1.71. The ecosystem default; reqwest/hyper require it. | `async-std` — effectively unmaintained; `smol` — smaller ecosystem, reqwest targets tokio |
| **governor** | **0.10.4** | Token-bucket / GCRA rate limiting (global + per-host/per-key) | Pure Rust, musl-clean, no C. Keyed limiter uses `dashmap` (optional). Purpose-built for polite crawling. | hand-rolled `Semaphore` + sleep — reinvents backpressure/burst math badly |
| futures (util) | 0.3.32 | `StreamExt`/`FuturesUnordered` combinators | Pure Rust, musl-clean. Pairs with `buffer_unordered(n)` for bounded fan-out. | — |

### Concurrency pattern (all in std tokio, no extra crates)
- **Bounded worker pool:** `tokio::sync::mpsc::channel(cap)` (bounded → natural backpressure on the frontier) + a fixed set of `tokio::spawn` workers, or `tokio::task::JoinSet` to own/join a dynamic worker set.
- **Global in-flight cap:** `tokio::sync::Semaphore` (`Arc<Semaphore>` + `acquire_owned()`), or `futures::stream::iter(...).buffer_unordered(N)` for a bounded concurrent map over URLs.
- **Politeness / rate limit:** `governor::RateLimiter` with `Quota::per_second(NonZeroU32)`; keyed variant (`RateLimiter::keyed`) for **per-host** limits — the correct place for crawl politeness, distinct from the concurrency cap.

### Key APIs
- `tokio::sync::Semaphore::new(permits)` → `.acquire_owned().await -> OwnedSemaphorePermit`.
- `tokio::sync::mpsc::channel::<T>(capacity)` → bounded `(Sender, Receiver)`.
- `tokio::task::JoinSet::spawn(fut)` / `.join_next().await`.
- `governor::Quota::per_second(NonZeroU32)`; `RateLimiter::direct(quota)` / `RateLimiter::keyed(quota)`; `.until_ready().await` / `.check_key(&host)`.

**Confidence: HIGH.**

---

## 4. URL handling + normalization

| crate | version | role | fits constraints | alternative rejected |
|---|---|---|---|---|
| **url** | **2.5.8** | WHATWG URL parse, resolve-against-base, host/path/query access | Pure Rust (idna `compiled_data`, percent-encoding), musl-clean, MSRV 1.63. The canonical crate; reqwest re-exports it. | `iref`/`http::Uri` — Uri lacks WHATWG relative-resolution + normalization a crawler needs |
| form_urlencoded (via url) | 1.x | Parse/serialize query pairs for form submission + query canonicalization | Ships with `url`, pure Rust | — |

### Practical dedup/canonicalization approach (no extra crate needed)
There is **no single "canonical URL" crate** worth adopting — build a small normalizer on `url::Url`:
1. `Url::parse(base)?.join(raw)?` — resolve relatives against the page URL.
2. Lowercase scheme + host (url does host already); drop default ports (`:80`/`:443`).
3. Strip the fragment (`url.set_fragment(None)`) — fragments never change server responses.
4. Normalize the path (collapse `//`, resolve `.`/`..` — url does dot-segments on parse).
5. **Query canonicalization:** parse with `form_urlencoded`, sort keys, optionally drop known tracking params (`utm_*`, `fbclid`), re-serialize — so `?b=2&a=1` and `?a=1&b=2` dedupe to one key.
6. Optional trailing-slash policy on directory-like paths.
7. Produce a stable `String` key → feed the dedup set (section 5).

Keep the *normalized* form for dedup but crawl the *original* URL (servers can be path/query-order sensitive) — record both.

**Confidence: HIGH** on the crate; **HIGH** on the approach (this is the standard crawler pattern; url exposes every needed primitive).

---

## 5. Crawl frontier + dedup data structures

| crate | version | role | fits constraints | alternative rejected |
|---|---|---|---|---|
| **dashmap** | **6.2.1** | Sharded concurrent `HashMap`/`HashSet` for the visited-set + per-host state shared across workers | Pure Rust, musl-clean. Lock-sharded → high concurrency without a global mutex. | `Mutex<HashSet>` — global-lock contention at high worker counts |
| **fastbloom** | **0.17.0** | Fast SIMD-friendly Bloom filter for probabilistic "seen?" pre-check on huge crawls | Pure Rust, musl-clean, MSRV 1.70, actively maintained (2026-03). Caps memory when the exact visited-set gets large. | `bloomfilter 3.0.1` — fine but slower/older design; `fastbloom` is the current fast choice |
| **redb** | **4.1.0** | *Optional* embedded persistent KV store for a resumable/on-disk frontier + visited-set | **Pure Rust, musl-clean** (only `libc` dep is gated to `cfg(target_os="wasi")`), single-file, ACID. **MSRV 1.89** (high). | `sled` — stable is **0.34.7 (2021)**; `1.0` stuck at `1.0.0-alpha.124` for years → do not depend on for new work |

### Guidance
- **In-memory (default, fastest):** `dashmap::DashSet<String>` (or `DashSet` of a 64-bit hash of the normalized URL to save memory) as the visited-set; a bounded `mpsc` or a `Mutex<VecDeque>`/priority queue as the frontier. Add **`fastbloom`** as a front-line filter only when the visited-set would blow the memory budget (millions of URLs) — Bloom pre-check, then confirm against the exact set.
- **Optional persistence (resumable crawls):** **`redb` 4.1** — single-file, pure-Rust, musl-clean, ACID transactions; ideal for a durable frontier/visited-set. Note **MSRV 1.89** (newest of the whole stack — confirm your toolchain).
- **Avoid `sled`** for greenfield: its only stable release is 0.34.7 (2021) and 1.0 has been in `alpha` for years. It is pure-Rust/musl-clean but a maintenance risk.

**Confidence: HIGH** on dashmap/fastbloom/redb versions + musl cleanliness; **HIGH** on the sled maintenance caveat (index shows stable 0.34.7 / latest 1.0.0-alpha.124).

---

## 6. robots.txt + politeness / rate-limiting

| crate | version | role | fits constraints | alternative rejected |
|---|---|---|---|---|
| **texting_robots** | **0.2.2** | Parse robots.txt, match paths, honor `Crawl-delay` / `Sitemap` | Pure Rust (`nom`-based), musl-clean. Most complete pure-Rust robots parser. | `robotstxt 0.3.0` (Google C++ port, 2021, unmaintained); `robotparser 0.11.0` (2022, stale, blocking-fetch oriented) |
| **governor** | 0.10.4 | Per-host rate limiting / crawl-delay enforcement (see §3) | Pure Rust, musl-clean | manual sleep loops |

### Notes
- **texting_robots 0.2.2** last published **2023-03-29** → **lightly maintained but functionally complete and dependency-light**; robots.txt syntax is stable so staleness is low-risk. It exposes `Crawl-delay` and sitemap URLs, which feed politeness directly.
- Politeness is two independent knobs: **per-host concurrency** (`Semaphore`) and **per-host request rate** (`governor` keyed limiter seeded from robots `Crawl-delay` or a CLI default). Keep them separate.
- Reject `robotstxt` (Google port) and `robotparser`: both unmaintained and a worse fit than texting_robots.

**Confidence: HIGH** on versions/dates; **MEDIUM** on "best maintained" — texting_robots wins by comparison but none of the robots crates are actively developed, so pin and vendor-review.

---

## 7. CLI + config

| crate | version | role | fits constraints | alternative rejected |
|---|---|---|---|---|
| **clap** | **4.6.1** | Arg parsing via derive; help/validation | Pure Rust, musl-clean. Ecosystem standard. Use `features=["derive"]`. | `argh`/`pico-args` — smaller but lose derive/help ergonomics a real tool needs |
| **figment** | **0.10.19** | Layered config merge (defaults → file(TOML) → env → CLI) | Pure Rust, musl-clean. Serde-native, first-class `clap` integration; clean precedence. | `config 0.15.25` — works but heavier optional deps and looser typing; figment merges layers more cleanly |
| **serde** | **1.0.228** | Derive for config + output structs | Pure Rust, musl-clean, MSRV 1.56. Foundational. | — |

### Notes
- **clap 4.6.1** `derive` feature for a typed CLI struct.
- **figment 0.10.19** is the recommended config layerer (TOML/env/CLI precedence). **config 0.15.25** is the viable alternative but pulls more optional format deps; both are pure-Rust/musl-clean, so the choice is ergonomics, not constraints.
- All three are permissive (MIT/Apache-2.0).

**Confidence: HIGH** on versions; **MEDIUM** on figment-vs-config (both valid; figment preferred for layered precedence).

---

## 8. Structured findings output

| crate | version | role | fits constraints | alternative rejected |
|---|---|---|---|---|
| **serde_json** | **1.0.150** | JSON serialization of findings (XSS/IDOR hits, crawl graph, forms) | Pure Rust, musl-clean. De-facto standard; pairs with `serde` derive. Supports NDJSON (one finding per line) for streaming large runs. | `simd-json` — faster parse but heavier/unsafe and you are mostly *writing*, not parsing |
| serde | 1.0.228 | Derive `Serialize` on finding/report types | Pure Rust, musl-clean | — |

### Report formats
- **JSON / NDJSON** via `serde_json` is the core machine-readable output. Emit NDJSON (`serde_json::to_writer` per finding + newline) so huge crawls stream without buffering the whole report.
- **SARIF** (security tooling standard) is just a JSON schema → model it as serde structs + serde_json; **no dedicated crate required** (the `serde-sarif` crate exists but adds surface for a schema you can hand-model).
- Human-readable summary: build with `std::fmt` / a tiny template; avoid heavy report crates that add deps for little value in a single-binary tool.

**Confidence: HIGH.**

---

## 9. Logging / observability

| crate | version | role | fits constraints | alternative rejected |
|---|---|---|---|---|
| **tracing** | **0.1.44** | Structured, async-aware spans + events (per-URL/per-worker context) | Pure Rust, musl-clean. Async-native (spans follow `.await`) — correct for a concurrent crawler. | `log` — flat, no span context across await points |
| **tracing-subscriber** | **0.3.23** | Collector: env-filter, JSON or pretty console formatting | Pure Rust, musl-clean. `EnvFilter` + `fmt` (or `json`) layer. | `env_logger` — pairs with `log`, no span support |

### Notes
- `tracing` + `tracing-subscriber` (`features=["env-filter","fmt","json"]`) gives leveled logging, `RUST_LOG`-style filtering, and JSON logs that fold into the same observability pipeline as findings output.
- Optional error ergonomics: **`thiserror` 2.0.18** (typed library errors) + **`anyhow` 1.0.103** (top-level `main`/CLI error context). Both pure-Rust/musl-clean.

**Confidence: HIGH.**

---

## Recommended core `Cargo.toml` dependency set

```toml
[dependencies]
# --- async runtime + concurrency ---
tokio       = { version = "1.52", features = ["rt-multi-thread", "macros", "net", "time", "sync", "fs", "signal"] }
futures     = "0.3"
governor    = "0.10"                       # rate limiting (per-host politeness)

# --- HTTP client (rustls, no OpenSSL) ---
reqwest = { version = "0.13", default-features = false, features = [
  "rustls",          # default-tls is rustls in 0.13; pulls aws-lc-rs (see musl note)
                     # leaner musl: swap for "rustls-no-provider" + install ring yourself
  "http2",
  "gzip", "brotli", "deflate",
  "cookies",         # session-preserving crawl
  "charset",         # correct non-UTF8 page decoding
  "json", "stream",
] }

# --- HTML parsing / extraction ---
scraper  = "0.27"                          # DOM + CSS selectors; form/input introspection
lol_html = "3.0"                           # OPTIONAL fast streaming link/attr harvester (BSD-3-Clause)

# --- URL handling ---
url = "2.5"

# --- frontier / dedup ---
dashmap  = "6.2"                           # concurrent visited-set / per-host state
fastbloom = "0.17"                         # OPTIONAL bloom pre-filter for huge crawls
redb     = { version = "4.1", optional = true }  # OPTIONAL persistent frontier (MSRV 1.89)

# --- robots.txt ---
texting_robots = "0.2"

# --- CLI / config ---
clap    = { version = "4.6", features = ["derive"] }
figment = { version = "0.10", features = ["toml", "env"] }
serde   = { version = "1.0", features = ["derive"] }

# --- output ---
serde_json = "1.0"

# --- logging / errors ---
tracing            = "0.1"
tracing-subscriber = { version = "0.3", features = ["env-filter", "fmt", "json"] }
thiserror          = "2.0"
anyhow             = "1.0"

[features]
persist = ["dep:redb"]                      # opt-in on-disk frontier
```

### Exact versions verified (crates.io sparse index, 2026-07-14)
| crate | latest version | MSRV | last publish | license (permissive unless noted) |
|---|---|---|---|---|
| reqwest | 0.13.4 | 1.85 | 2026 | MIT/Apache-2.0 |
| hyper | 1.10.1 | — | 2026 | MIT |
| scraper | 0.27.0 | — | 2026 | MIT/Apache-2.0 |
| html5ever | 0.39.0 | 1.71 | 2026-03-13 | MIT/Apache-2.0 |
| lol_html | 3.0.0 | — | 2026 | **BSD-3-Clause** |
| ego-tree | 0.11.0 | — | 2026-01-23 | MIT |
| tokio | 1.52.3 | 1.71 | 2026 | MIT |
| governor | 0.10.4 | — | 2026 | MIT |
| futures | 0.3.32 | 1.71 | 2026-02-15 | MIT/Apache-2.0 |
| url | 2.5.8 | 1.63 | 2026-01-05 | MIT/Apache-2.0 |
| dashmap | 6.2.1 | — | 2026 | MIT |
| fastbloom | 0.17.0 | 1.70 | 2026-03-01 | MIT/Apache-2.0 |
| redb | 4.1.0 | 1.89 | 2026 | MIT/Apache-2.0 |
| sled (rejected) | 0.34.7 stable / 1.0.0-alpha.124 | — | 2021 (stable) | MIT/Apache-2.0 |
| texting_robots | 0.2.2 | — | 2023-03-29 | Apache-2.0/MIT |
| clap | 4.6.1 | — | 2026 | MIT/Apache-2.0 |
| figment | 0.10.19 | — | 2026 | MIT/Apache-2.0 |
| config (alt) | 0.15.25 | — | 2026 | MIT/Apache-2.0 |
| serde | 1.0.228 | 1.56 | 2025-09-27 | MIT/Apache-2.0 |
| serde_json | 1.0.150 | — | 2026 | MIT/Apache-2.0 |
| tracing | 0.1.44 | — | 2026 | MIT |
| tracing-subscriber | 0.3.23 | — | 2026 | MIT |
| thiserror | 2.0.18 | 1.68 | 2026-01-18 | MIT/Apache-2.0 |
| anyhow | 1.0.103 | 1.68 | 2026-06-25 | MIT/Apache-2.0 |

### Static-musl compatibility — explicit per-crate confirmation
- **musl-clean, zero C (pure Rust):** tokio, futures, governor, scraper, html5ever, lol_html, ego-tree, url, dashmap, fastbloom, redb, texting_robots, clap, figment, config, serde, serde_json, tracing, tracing-subscriber, thiserror, anyhow. None link a system library; all compile to `x86_64-unknown-linux-musl` with no `.so` dependency.
- **reqwest:** musl-clean **except** the TLS crypto provider. `rustls` (default) → **aws-lc-rs** (C/asm, needs `cmake` + CC at build). `rustls-no-provider` + **ring** (C/asm, needs CC + Perl). **Both statically link; neither needs system OpenSSL/libssl.** The single-static-binary goal is met.
- **The one crate to NEVER enable:** reqwest `native-tls` / `default-tls`-via-native — pulls `native-tls` → OpenSSL → breaks clean static musl. It is **off by default in 0.13** (default is rustls), so simply do not add `native-tls*` features.
- **redb MSRV 1.89** is the highest in the set — confirm the pinned toolchain covers it (packaging sibling).

### Highest-risk items to re-confirm before locking
1. **reqwest 0.13 default TLS = rustls + aws-lc-rs** — verified from the index feature graph; still, validate an actual `--target x86_64-unknown-linux-musl` build early (aws-lc-rs+cmake is the likeliest build snag). Fallback path (`rustls-no-provider` + ring) is documented above.
2. **texting_robots (2023) low maintenance** — pin and vendor-review; robots syntax is stable so risk is low.
3. **lol_html BSD-3-Clause** — surface in the license/compliance audit (permissive + GPL-compatible, but not MIT/Apache).
4. **redb MSRV 1.89** — toolchain gate.

## Per-section confidence summary
| section | confidence | note |
|---|---|---|
| 1 HTTP client | HIGH | features/deps read verbatim from index; TLS-provider musl caveat flagged |
| 2 HTML parsing | HIGH (MED on lol_html license) | maintenance dates verified; scraper primary, lol_html optional fast path |
| 3 runtime/concurrency | HIGH | std tokio primitives + governor |
| 4 URL handling | HIGH | url crate + standard normalization recipe |
| 5 frontier/dedup | HIGH | dashmap/fastbloom/redb verified; sled rejected on maintenance |
| 6 robots/politeness | HIGH ver / MED maintenance | texting_robots best of a stale field |
| 7 CLI/config | HIGH ver / MED choice | clap solid; figment vs config is ergonomics |
| 8 output | HIGH | serde_json + NDJSON/SARIF-as-structs |
| 9 logging | HIGH | tracing + tracing-subscriber |
