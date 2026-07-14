# Phase 3 — Verification: Attack-surface extraction & output

Each Phase-3 success criterion mapped to the exact command + observed result + PASS/FAIL.
All tests are deterministic and network-free (in-process raw-tokio HTTP fixture). Test totals:
**46 passed / 0 failed** (Phase-2 baseline 33 → +13 new). Full suite: `cargo test`.

```
$ cargo test 2>&1 | grep "test result:"
test result: ok. 26 passed; 0 failed;   # unit (src/lib.rs)
test result: ok.  0 passed; 0 failed;   # src/main.rs
test result: ok. 11 passed; 0 failed;   # tests/crawl.rs   (Phase-2 regression: all green)
test result: ok.  0 passed; 0 failed;   # tests/qjs_bound.rs
test result: ok.  5 passed; 0 failed;   # tests/smoke.rs
test result: ok.  4 passed; 0 failed;   # tests/surface.rs (Phase-3 integration)
```

---

## SC1 — Every discovered form captured with method, action, each input's name/type (EXTRACT-02)

- **Command:** `cargo test --test surface forms_captured_with_method_action_and_inputs`
  and unit `cargo test --lib extract::tests::extracts_form_method_action_and_typed_inputs`
- **Result:** Both PASS. The fixture `/form` page's `<form method=POST action=/submit>` is captured
  as `method="POST"`, `action="http://<host>/submit"` (resolved against the page URL), `url` = the
  page it was found on, and its controls in order:
  `[(user,text),(email,email),(pass,password),(csrf,hidden),(agree,checkbox),(plain,text),
  (country,select),(comment,textarea)]` — covering `<input>` (typed + type-defaulting), `<select>`,
  `<textarea>`. The unit test additionally verifies empty `action` → the page URL and missing
  `method` → `GET`.
- **Manual CLI evidence:** the JSON report's `forms[0]` = `POST http://127.0.0.1:8799/submit` with 5
  typed inputs (`text/password/hidden/select/textarea`).
- **PASS**

## SC2 — Normalized inventory collapses dynamic-value duplicates `?id=1`/`?id=2` (EXTRACT-03)

- **Command:** `cargo test --test surface inventory_collapses_dynamic_duplicates`
  and units `surface::tests::{numeric_path_segments_collapse, query_values_collapse_but_names_tracked,
  uuid_and_hex_tokens_are_dynamic, distinct_paths_stay_distinct, root_and_default_port_normalize}`
- **Result:** All PASS. Fixture fetches `/item/1`,`/item/2`,`/p?id=1`,`/p?id=2` (all 4 confirmed
  fetched once each via the fixture request counter). The built `AttackSurface`:
  - `/item/1` + `/item/2` → **one** endpoint `…/item/{id}` with path param `item`.
  - `/p?id=1` + `/p?id=2` → **one** endpoint `…/p?id` with param `id` (values dropped, key tracked).
  - endpoints (`5`) < pages+1, proving collapse. Unit tests also confirm numeric/UUID/long-hex
    segments are treated as dynamic while plain words (`deadbeef`, `products`) are not, and that a
    differing query key-set (`?id&sort`) stays a distinct endpoint (no over-collapsing).
- **Manual CLI evidence:** `/p.html?id=1` + `?id=2` collapsed to one `…/p.html?id [id]` endpoint.
- **PASS**

## SC3 — Structured JSON report (URLs, forms, params, per-URL status/auth) consumable downstream (OUT-01)

- **Command:** `cargo test --test surface json_report_deserializes_with_expected_surface`
  and units `report::tests::{json_round_trips, ndjson_has_one_parseable_record_per_line}`
- **Result:** PASS. The `AttackSurface` serializes to pretty JSON and **deserializes back to an
  identical structure** (`serde_json::from_str::<AttackSurface>` == original). Every `page` carries
  `url` + `status` + `auth_state`; forms carry `url,method,action,inputs[{name,type}]`; endpoints
  carry `template,params`. NDJSON streaming emits one tagged (`kind`) record per line
  (`meta`+pages+forms+endpoints), each independently parseable — line count ==
  `1 + pages + forms + endpoints`.
- **Manual CLI evidence:** `evocrawl crawl … -o /tmp/surface.json` wrote a valid report;
  `-o /tmp/surface.ndjson --format ndjson` wrote 14 NDJSON lines (meta + 6 pages + 1 form + 6
  endpoints), all valid JSON objects with a `kind` tag.
- **PASS**

## SC4 — Concise human-readable summary (counts + notable items) to the terminal (OUT-02)

- **Command:** `cargo test --test surface summary_prints_correct_counts`
  and unit `report::tests::summary_reports_counts`
- **Result:** PASS. `AttackSurface::summary()` prints counts of pages / forms (+inputs) /
  endpoints (+params) and a few notable form actions + endpoint templates. Counts asserted to match
  `pages.len()`, `forms.len()`/`input_count()`, `endpoints.len()`/`param_count()`.
- **Manual CLI evidence:**
  ```
  attack surface of http://127.0.0.1:8799/ — Completed
    pages:      6
    forms:      1 (5 inputs)
    endpoints:  6 (1 params)
    notable forms:
      - POST http://127.0.0.1:8799/submit (5 inputs)
    notable endpoints:
      - http://127.0.0.1:8799/  … (+ 5 more)
  ```
- **PASS**

---

## Standing invariants (re-verified this phase)

### Single static musl binary — PASS
```
$ cargo zigbuild --release --target x86_64-unknown-linux-musl   # Finished in 16.93s
$ file target/x86_64-unknown-linux-musl/release/evocrawl
… ELF 64-bit LSB executable, x86-64, version 1 (SYSV), statically linked, stripped
$ ldd target/x86_64-unknown-linux-musl/release/evocrawl
	not a dynamic executable
```
Size 4.5M (Phase-2 was smaller; +serde_json + report/surface). `cargo zigbuild` still required
(host has no `musl-gcc`; ring's C is cross-compiled by `zig cc`, per Phase-1 deviation).

### rustls only, no OpenSSL/native-tls — PASS
```
$ cargo tree -e no-dev | grep -iE 'openssl|native-tls|aws-lc'
│   │   │   ├── openssl-probe v0.2.1     # pure-Rust CA-path finder — NOT openssl-sys/native-tls
```
No `openssl-sys`, `native-tls`, or `aws-lc*` in the dependency tree. serde_json 1.0.150 is the only
new dependency (pure Rust, musl-clean).

### Deterministic, network-free tests — PASS
All 46 tests use the in-process fixture server or pure logic; the only live network call is the
manual CLI smoke against a local `python -m http.server` (evidence, not a test).
