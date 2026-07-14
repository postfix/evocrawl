# Phase 6 — Verification: Analysis ladder (framework + static JS, Tiers 1–3)

Every Phase-6 success criterion mapped to a command + observed result + PASS/FAIL. All tests are
deterministic and network-free (in-process tokio HTTP fixture). Evidence gathered 2026-07-15 on
rustc 1.96.0.

## Success criteria (ROADMAP Phase 6)

### SC1 — Cheapest-first, escalate-only-when-justified; tiers individually toggleable (RENDER-01)
- **Command:** `cargo test` → `ladder::tests::*` + `tests/ladder.rs`
- **Evidence:**
  - `ladder::tests::pure_html_page_stays_at_tier1` — a script-free, marker-free HTML `ResponseCtx`
    yields `tiers_run == [Html]` (Tier 2/3 NOT invoked).
  - `ladder::tests::script_heavy_page_escalates_to_tier2` — an inline-`<script>` page → Tier 2 runs.
  - `ladder::tests::json_manifest_escalates_to_tier3_without_tier2` — a JSON manifest (no executable
    JS) → Tier 3 runs, Tier 2 does NOT (independent escalation).
  - `ladder::tests::tier2_toggle_disables_escalation` — `LadderConfig{tier2:false}` → Tier 2 never runs.
  - `tests/ladder.rs::pure_html_page_yields_no_ladder_discoveries` — end-to-end: a pure-HTML crawl
    produces zero `discovered_endpoints`.
  - `tests/ladder.rs::tier3_toggle_disables_synthesis` — `tier3:false` → manifest/data-attr endpoints
    absent; CLI flags `--no-tier1/2/3`, `--escalate-min-script-bytes` present (`crawl --help`).
- **Result:** all pass. **PASS**

### SC2 — Static JS analysis (oxc) extracts endpoints/routes/templates from inline + bundled JS into frontier + surface (RENDER-02)
- **Command:** `cargo test` → `jsanalyze::tests::*` + `tests/ladder.rs::tier2_discovers_js_only_endpoints_reaching_surface`
- **Evidence:**
  - `jsanalyze::tests::extracts_fetch_and_string_literals` — `fetch('/api/ping')` + URL literals extracted.
  - `jsanalyze::tests::extracts_axios_method_and_xhr_open` — `axios.post` → POST method captured;
    `XMLHttpRequest.open('PUT', …)` → PUT captured.
  - `jsanalyze::tests::extracts_template_literal_as_param_endpoint` — `` `/api/users/${id}/profile` `` →
    `/api/users/1/profile` (placeholder substituted, surface-only).
  - `jsanalyze::tests::regex_fallback_handles_broken_js` — deliberately unparseable JS → regex fallback
    still finds `/api/broken`.
  - `tests/ladder.rs::tier2_discovers_js_only_endpoints_reaching_surface` — a crawl of a page whose
    endpoints live only in inline JS (`fetch('/api/ping')`, a route table) + a linked `bundle.js`
    (`axios.get('/api/widgets')`, `fetch('/api/orders')`) reaches the attack surface: the endpoints
    appear in `discovered_endpoints` AND the normalized inventory, and were actually fetched
    (`fx.state.count("/api/ping")>=1`, `/api/orders>=1`, `/bundle.js>=1`) — i.e. they reached the frontier.
- **Result:** all pass. No JavaScript is executed (oxc parse-only). **PASS**

### SC3 — Deterministic handlers synthesize endpoints for ≥1 recognized client-side pattern (RENDER-03)
- **Command:** `cargo test` → `handlers::tests::*` + `tests/ladder.rs::tier3_synthesizes_from_manifest_and_data_attr`
- **Evidence:**
  - `handlers::tests::synthesizes_from_json_route_manifest_array_of_objects` and
    `synthesizes_from_plain_path_array` — a `<script type="application/json">` route manifest
    (array-of-objects, `{routes:[…]}`, and plain path arrays) → GET endpoints synthesized.
  - `handlers::tests::synthesizes_from_data_endpoint_attribute` — `data-endpoint`/`data-url` +
    `data-method` convention → endpoint with the declared method (POST).
  - `tests/ladder.rs::tier3_synthesizes_from_manifest_and_data_attr` — end-to-end crawl of a page with a
    JSON manifest (`/admin`, `/api/list`) + `data-endpoint="/api/status"` → all synthesized with
    provenance (`jstier3:route-manifest`, `jstier3:data-attr`) and the concrete GET ones fetched.
- **Result:** all pass. **PASS**

### SC4 — On a JS-driven page the ladder discovers surface Tier-1 HTML extraction alone misses
- **Command:** `cargo test` → `tests/ladder.rs::tier2_discovers_js_only_endpoints_reaching_surface`
  vs `tests/ladder.rs::tier1_only_misses_js_endpoints`
- **Evidence:** the SAME fixture crawled twice:
  - Full ladder: `/api/ping`, `/api/orders`, `/api/widgets`, `/dashboard` all discovered + crawled.
  - `LadderConfig{tier2:false, tier3:false}` (Tier-1 only): none of `/api/ping`, `/api/orders`,
    `/api/widgets` are discovered, `/api/ping` is never crawled (`count==0`), while the Tier-1-visible
    `<a href>`/`<script src>` (`/plain`, `/bundle.js`) are still found. This is a direct A/B proof that
    Tier-2 discovers surface Tier-1 alone misses.
- **Result:** pass. **PASS**

## Standing invariants

### Single static musl binary (default features)
- **Command:** `cargo zigbuild --release --target x86_64-unknown-linux-musl` then `file` + `ldd`
- **Evidence:**
  - `file …/evocrawl` → `ELF 64-bit LSB executable, x86-64, … statically linked, stripped`
  - `ldd …/evocrawl` → `not a dynamic executable`
  - size 5.3M (Phase 3 was 4.5M; +0.8M for oxc, pure Rust)
- **Result:** **PASS**

### rustls-only, no OpenSSL/native-tls/aws-lc
- **Command:** `grep -iE 'name = "(openssl-sys|native-tls|openssl|aws-lc-sys|aws-lc-rs|boring|boring-sys)"' Cargo.lock`
- **Evidence:** `NONE (clean)`. `rustls`, `ring`, `webpki-roots` present (ring provider). oxc pulled no
  C/TLS dependency (pure Rust). **Result:** **PASS**

### Single reqwest 0.13
- **Command:** `grep -c 'name = "reqwest"' Cargo.lock` → `1`; version `0.13.4`. **Result:** **PASS**

### Deterministic, network-free tests
- **Command:** `cargo test`
- **Evidence:** `TOTAL passed=94 failed=0` across lib (58) + auth (11) + crawl (11) + ladder (5) +
  smoke (5) + surface (4). All use the in-process tokio fixture or pure logic. **Result:** **PASS**

### Feature gating
- **Command:** `cargo check --no-default-features` → `Finished` (Tier 2 `#[cfg]`-compiled out cleanly).
  Default build (`jstier2`) exercises Tier 2. **Result:** **PASS**

### Clippy (new code)
- **Command:** `cargo clippy --all-targets`
- **Evidence:** zero warnings in `ladder.rs`/`jsanalyze.rs`/`handlers.rs`/`extract.rs`/`surface.rs`
  new code. 4 remaining warnings are all pre-existing Phase 1–3 code (cli Command variant size,
  a config secret-redaction test, main `to_string`, smoke `Err` size) — untouched. **Result:** **PASS**

## Summary
All 4 Phase-6 success criteria PASS; all standing invariants hold. `cargo test` green (94 tests).
