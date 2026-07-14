# Phase 3 — Summary: Attack-surface extraction & output

**Verdict: PASSED.** All four Phase-3 ROADMAP success criteria hold with real test/command
evidence (see `VERIFICATION.md`). `evocrawl crawl <URL>` now turns a crawl into a structured
attack-surface inventory: every form is captured with method/action/typed inputs (EXTRACT-02),
query + path parameters are normalized into a deduplicated endpoint inventory that collapses
dynamic-value duplicates (EXTRACT-03), and the run emits a machine-readable JSON/NDJSON report
(OUT-01) plus a concise human summary (OUT-02). The single-static-musl + rustls-only invariants
still hold; tests are deterministic and network-free (**46 passed**, up from 33).

## What shipped

Two new modules + extensions to extraction, the crawl loop, CLI, and config (POC files untouched):

- **`src/surface.rs`** (new) — attack-surface domain model + normalized inventory (EXTRACT-03):
  - `Input { name, type }`, `Form { method, action, inputs }`, `PageForm { url, #[flatten] form }`,
    `Endpoint { template, params }` — all `Serialize + Deserialize`.
  - `SurfaceInventory` (`BTreeMap<template, BTreeSet<param>>`): `observe(&Url)` canonicalizes each
    URL into an **endpoint template** — `scheme://authority/path` with dynamic path segments
    (numeric ids, UUIDs, long-hex tokens-with-a-digit) collapsed to `{id}` and query *values*
    dropped (sorted key names kept as `?a&b`), tracking observed param names (path-derived +
    query keys). Deterministic `into_endpoints()`. This is the POC `clusterURL`/`replaceRandom`
    idea (numeric-segment + random-value normalization) without its per-app hardcoded name maps.
- **`src/report.rs`** (new) — the output layer (OUT-01/02):
  - `AttackSurface { seed, stopped_reason, pages:[{url,status,auth_state}], forms:[PageForm],
    endpoints:[Endpoint] }` (`Serialize + Deserialize`), built by `from_report(&CrawlReport)`
    (feeds the inventory each fetched page URL + each form action).
  - `to_json_pretty()`, `write_to(path, ReportFormat)` (pretty JSON), `write_ndjson(W)` (one tagged
    `{"kind":…}` record per line — `meta`/`page`/`form`/`endpoint`, streamed independently for large
    runs), `summary()` (counts of pages/forms/inputs/endpoints/params + a few notable items).
  - `ReportFormat { Json, Ndjson }` + `parse()`. `auth_state` = constant `"unauthenticated"` this
    phase — the field exists for OUT-01 downstream consumers; Phase 4/5 populate real states (not faked).
- **`src/extract.rs`** (extended) — `extract_forms(html,&Url)` (scraper: `form` → method uppered/
  default GET, `action` resolved against the page URL, empty action → the page URL; controls from
  `input`/`select`/`textarea`, type = `type` attr (default `text`) or element-derived) +
  `PageExtract { links, forms }` and `extract_page` (one parse pass for both). `extract_links`
  retained.
- **`src/crawl.rs`** (extended) — `WorkerOutput::Fetched` + `CrawlReport` carry `forms`; `fetch_one`
  calls `extract_page`; `absorb` records each form as a `PageForm`. `StopReason` gained
  `Deserialize`. All Phase-2 behaviour (scope/robots/rate/destructive/SEC-01) unchanged.
- **`src/config.rs` + `src/cli.rs` + `src/main.rs`** — new `output`/`output_format` config fields +
  `--output/-o <file>` + `--format <json|ndjson>` CLI flags (figment-layered like every other knob);
  `main` builds the `AttackSurface`, writes the report when `--output` is set, and always prints the
  human summary.

Tests: `tests/surface.rs` (new) — an in-process raw-tokio HTTP fixture serving a form page (varied
input types) + parameterized URLs (`/item/1`,`/item/2`,`/p?id=1`,`/p?id=2`); 4 integration tests
(forms captured; dynamic duplicates collapse; JSON round-trips + NDJSON one-record-per-line;
summary counts). Plus unit tests in `surface.rs` (5), `extract.rs` (form parsing), `report.rs` (3).

## Actual resolved crate versions (from `Cargo.lock`)

| crate | resolved | notes |
|---|---|---|
| serde_json | 1.0.150 | JSON + NDJSON output; matches STACK-core.md exactly. Pulls `zmij 1.0.23` (pure-Rust `itoa`/`ryu`-style helper; musl-clean). |

No other dependency changed. scraper 0.27 (already present) does the form/input introspection.

## Design decisions (derived; no design fork)

1. **Endpoint template includes the origin** (`scheme://authority`) so a multi-host scope never
   merges distinct hosts; the ephemeral test port is irrelevant (tests assert collapse/counts, not
   literal template strings).
2. **Query params: names only in the template, values dropped** — exactly the `?id=1`/`?id=2`
   collapse EXTRACT-03 requires; a *differing key set* stays a distinct endpoint (no over-collapse).
3. **Dynamic path detection** = all-numeric, UUID (8-4-4-4-12), or ≥8-hex-with-a-digit. Requiring a
   digit in the hex case avoids flagging plain words (`deadbeef`, `products`).
4. **Inventory fed from fetched page URLs + form actions** — captures both navigated surface and
   form targets (which are never fetched as links) while excluding off-scope/destructive/skipped URLs.
5. **No module cycle:** `report` → {`crawl`, `surface`}; `crawl` → `surface`; `surface` depends on
   neither.

## Standing invariants — status this phase

- Single static musl binary (default build): ✅ `file` → `statically linked, stripped`;
  `ldd` → `not a dynamic executable` (4.5M). Built with `cargo zigbuild` (host has no `musl-gcc`).
- rustls only, no OpenSSL/native-tls: ✅ `cargo tree -e no-dev | grep -iE 'openssl|native-tls|aws-lc'`
  → only pure-Rust `openssl-probe` (CA-path finder). serde_json is the only new dep, pure Rust.
- Deterministic, network-free tests: ✅ all 46 tests use the in-process fixture or pure logic; the
  live `python -m http.server` crawl is manual CLI evidence, not a test.

## Not done (correctly out of scope)

Auth + per-page real auth states (Phase 4-5), the analysis ladder (Phase 6-7), and form
*submission* — deliberately excluded. `auth_state` is a present-but-constant field, not a stub of
future behaviour.
