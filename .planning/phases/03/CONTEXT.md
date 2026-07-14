# Phase 3 — Context: Attack-surface extraction & output

## Goal (from ROADMAP)
Turn crawled pages into a structured attack-surface inventory — forms with inputs, parameters
and endpoints normalized to collapse near-duplicates — emitted as JSON and a human summary.
**Requirements:** EXTRACT-02, EXTRACT-03, OUT-01, OUT-02. **Non-goals:** auth (Phase 4-5),
the analysis ladder (Phase 6-7), form *submission*.

## Success criteria (must be TRUE)
1. Every discovered form is captured with method, action, and each input's name/type. (EXTRACT-02)
2. A normalized parameter/endpoint inventory collapses dynamic-value duplicates
   (`?id=1`/`?id=2`, `/item/1`/`/item/2`). (EXTRACT-03)
3. A run emits a structured JSON report (URLs, forms, params, per-URL status/auth-state)
   consumable downstream. (OUT-01)
4. A concise human-readable summary (counts + notable items) prints to the terminal. (OUT-02)

## Inherited base (Phases 1-2, verified on disk)
- Cargo lib+bin `evocrawl`, edition 2024, static musl via `cargo zigbuild` (no `musl-gcc` on host).
- TLS: rustls 0.23 + ring + webpki-roots (`fetch::rustls_config()`), reused by the crawl client.
- Crawl engine (`crawl.rs`): coordinator-owned `Frontier` (FIFO + `DashSet` dedup on normalized
  key) drained via semaphore-bounded `JoinSet` workers. `fetch_one` does robots → rate-limit →
  GET (manual scope-checked redirect, `Policy::none`) → `extract_links` in `spawn_blocking`.
  Returns `CrawlReport { seed, fetched:[FetchedPage{url,status,depth,discovered}],
  skipped_*, off_scope, off_scope_redirects, errors, stopped_reason }`.
- `extract.rs`: `extract_links(html,&Url) -> Vec<Normalized>` via **scraper** (`a[href],area[href]`).
- `normalize.rs`: `normalize(base,raw) -> Normalized { fetch_url, key }`; `url` crate; sorts query
  pairs + strips tracking params for the dedup key; `form_urlencoded` available.
- CLI (`cli.rs`)/config (`figment`, `config.rs`): `crawl <URL>` subcommand + every knob; `main.rs`
  prints `report.summary()`.
- Tests: `tests/crawl.rs` in-process raw-tokio HTTP/1.1 fixture (`serve_main` matches on path,
  helpers `write_html/redirect/text/404`, `ServerState` per-path counters) + a cross-origin
  listener. 33 deterministic tests. `serde_json` is NOT yet a dependency.

## POC idea to borrow (EXTRACT-03)
- `clusterURL(url)` — normalizes numeric path segments + numeric query values to a sentinel for
  coverage-bucket clustering → we canonicalize dynamic path segments to `{id}`.
- `replaceRandom(url, random_names)` — blanks nonce/random query params before dedup → we drop
  query *values* and keep only the param-name set in the endpoint template so `?id=1`/`?id=2`
  collapse. (POC's per-app `random_names.json` name-map is a v2 refinement, out of scope.)

## Standing invariants (re-verify at end)
- Default `cargo zigbuild --release --target x86_64-unknown-linux-musl` stays fully static
  (`file` → "statically linked", `ldd` → "not a dynamic executable").
- rustls only — no OpenSSL/native-tls/aws-lc in the tree.
- Deterministic, network-free tests.

## Stack decisions for this phase (STACK-core §2, §8)
- **scraper 0.27** for `<form>`/`<input>`/`<select>`/`<textarea>` introspection (random DOM access).
- **serde_json 1.0** for the JSON report + **NDJSON** streaming (one tagged record per line).
- SARIF-style structs are hand-modeled serde (no dedicated crate) — but SARIF itself is out of
  scope this phase; we emit the attack-surface JSON schema described in OUT-01.
