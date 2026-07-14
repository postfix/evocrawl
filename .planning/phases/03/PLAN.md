# Phase 3 — Plan: Attack-surface extraction & output

## Approach
Extend crawl-time extraction to also capture forms, thread raw forms through the crawl report,
and add a surface/inventory + report layer that turns a completed crawl into a structured
attack-surface document (JSON/NDJSON to a file, human summary to the terminal). No changes to
the crawl coordination, scope, or safety logic beyond capturing forms + endpoints.

## Module layout (build order)
1. **`Cargo.toml`** — add `serde_json = "1.0"`.
2. **`src/surface.rs`** (new) — attack-surface domain model + normalized inventory:
   - `Input { name, kind }`, `Form { method, action, inputs:Vec<Input> }`,
     `PageForm { url, #[flatten] form }` — all `Serialize + Deserialize`.
   - `endpoint_template(&Url) -> (template:String, path_params:Vec<String>, query_params:Vec<String>)`:
     collapse dynamic path segments (all-numeric, uuid, long-hex) to `{id}`, drop query *values*,
     keep sorted unique query-param names; template = `scheme://authority/path[?name&name]`.
     Path params named after the preceding static segment (`/item/1` → `item`), else `seg{i}`.
   - `Endpoint { template, params:Vec<String> }` (`Serialize + Deserialize`).
   - `SurfaceInventory` (`BTreeMap<template, BTreeSet<param>>`): `observe(&Url)`,
     `into_endpoints() -> Vec<Endpoint>` (sorted, deterministic).
   - Unit tests: dynamic path + query-value collapse, param-name union, uuid/hex segments.
3. **`src/extract.rs`** (extend) — `extract_forms(html,&Url) -> Vec<Form>` (scraper:
   `form`, resolve `action` against page URL — empty action → page URL; method upper, default GET;
   inputs from `input`/`select`/`textarea`, type = `type` attr or element-derived default).
   `PageExtract { links, forms }` + `extract_page(html,&Url)` (one parse pass for both).
   Unit test: method/action/inputs incl. varied input types + empty action.
4. **`src/crawl.rs`** (extend) — `WorkerOutput::Fetched` carries `forms:Vec<Form>`;
   `fetch_one` calls `extract_page`; `FetchedPage` gains `auth_state` (const
   `"unauthenticated"` for now — Phase 4/5 fills it); `CrawlReport` gains `forms:Vec<PageForm>`;
   `absorb` records forms. Keep existing fields/behaviour intact (all Phase-2 tests still pass).
5. **`src/report.rs`** (new) — the OUT layer:
   - `PageEntry { url, status, auth_state }` (`Serialize + Deserialize`).
   - `AttackSurface { seed, stopped_reason, pages:Vec<PageEntry>, forms:Vec<PageForm>,
     endpoints:Vec<Endpoint> }` (`Serialize + Deserialize`).
   - `from_report(&CrawlReport)`: pages from `fetched`, forms from `report.forms`, endpoints from
     a `SurfaceInventory` fed each fetched page URL + each form action URL.
   - `to_json_pretty()`, `write_json(path)`, `write_ndjson(path)` (one `{"kind":"page|form|endpoint"...}`
     record per line — streamed via `serde_json::to_writer`), `summary()` (OUT-02: counts of
     pages/forms/inputs/endpoints/params + a few notable form actions & endpoint templates).
   - `ReportFormat { Json, Ndjson }`.
   - Unit test: round-trips through serde; contains expected pages/forms/endpoints.
6. **`src/config.rs` + `src/cli.rs`** — add `output: Option<PathBuf>` + `format` (`json`/`ndjson`)
   config fields + `--output <file>` / `--format <fmt>` CLI flags + overrides.
7. **`src/main.rs`** — after `crawl`, build `AttackSurface::from_report`; if `--output` set, write
   json/ndjson to the file; always print the human summary to the terminal.
8. **`src/lib.rs`** — `pub mod report; pub mod surface;`.

## Tests (deterministic, no network) — `tests/surface.rs` (new integration file)
Extend the Phase-2 fixture pattern with a dedicated fixture serving:
- `/` linking to a form page, parameterized URLs (`/item/1`,`/item/2`, `/p?id=1`,`/p?id=2`).
- `/form` with a `<form method=post action=/submit>` containing text/email/password/hidden/
  checkbox `<input>`, a `<select>`, a `<textarea>`.
- `/item/{1,2}`, `/p?id={1,2}` leaf pages.
Assert:
- **EXTRACT-02:** the `/submit` form captured with method POST, resolved action, and every
  input name+type.
- **EXTRACT-03:** `/item/1`+`/item/2` collapse to one `/item/{id}` endpoint; `/p?id=1`+`/p?id=2`
  collapse to one endpoint whose params include `id`.
- **OUT-01:** `AttackSurface` serializes to JSON and deserializes back with the expected surface;
  NDJSON has one record per line, all parseable.
- **OUT-02:** `summary()` reports the correct counts.
Plus unit tests in `surface.rs`/`extract.rs`/`report.rs`.

## Verification
- `cargo test` (all green, deterministic).
- `cargo zigbuild --release --target x86_64-unknown-linux-musl` → `file`/`ldd` static.
- `cargo tree -e no-dev | grep -iE 'openssl|native-tls|aws-lc'` → only pure-Rust `openssl-probe`.
- Manual CLI: crawl the fixture-style path with `--output /tmp/surface.json` and show the summary.
- VERIFICATION.md maps each SC → command + result + PASS/FAIL.

## Risks / decisions
- **Endpoint template includes origin** (scheme://authority) so multi-host scopes don't merge
  distinct hosts; the ephemeral test port is fine (tests assert collapse/counts, not literal strings).
- **Query params: names only in the template** (values dropped) is exactly the `?id=1`/`?id=2`
  collapse EXTRACT-03 requires; path dynamic segments → `{id}` handles `/item/1`/`/item/2`.
- **auth_state = "unauthenticated"** constant this phase — the field exists for OUT-01 downstream
  consumers; Phase 4/5 populate it. Not faked as "authenticated".
- No cycle: `report` depends on `crawl` + `surface`; `crawl` depends on `surface` (not `report`).
