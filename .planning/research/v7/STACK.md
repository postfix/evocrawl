# v7.0 STACK — injection-oracle payload/signature corpora + pure-Rust dependency analysis

_Author: StackResearch-2 (in-band research lens, `skill://anvil-research`). Crate facts verified against the repo's own `Cargo.toml` + `Cargo.lock` (current 2026-07-17) and crates.io upstream. **Headline verdict: ZERO new crates** — all seven in-band oracles ship on crates already in the tree, mirroring v6 GraphQL (which added no crate). Every corpus is a compiled-in `const` table, so the DEFAULT single-static-musl binary is byte-unchanged by construction._

## 1. Crate-decision table

| Need | Crate | Version (in `Cargo.lock`) | Flags | Verdict |
|---|---|---|---|---|
| DBMS error-fingerprint match; `ORA-\d{5}`, `SQLSTATE\[\d+\]`, version regexes | **regex** | `1.13.0` (direct dep `regex = "1.11"`; automata `0.4.15`, aho-corasick `1.1.4`, regex-syntax `0.8.11`, memchr `2.8.3`) | already `default` | **NONE — reuse `regex`** |
| NoSQL JSON-operator payload synthesis + boolean-differential body parse | **serde_json** | `1.0.150` (direct `serde_json = "1.0"`) | already `default` | **NONE — reuse `serde_json`** (feeds `Harness::inject_json`, v6) |
| Deserialize structured probe results / operator maps | **serde** | `1.0.228` (`features=["derive"]`) | already `default` | **NONE — reuse `serde`** |
| All HTTP/WS sends (every probe) | **reqwest** (via `Harness`) | `0.13` (`default-features=false`, `rustls-no-provider,cookies,form,multipart`) | already `default` | **NONE — reuse the shipped `Harness`** (`build_request`, `inject_json`, `ws_send`) |
| Open-redirect off-origin confirmation: parse `Location` / `href` and compare origin | **url** | `2.5.8` (direct `url = "2.5.8"`) | already `default` | **NONE — reuse `url::Url`** (scheme/host/port compare) |
| Form-value + query encoding of payloads; percent-encode metachars | **url::form_urlencoded** (re-export) + literal encoded `const` strings | `url 2.5.8`; `form_urlencoded 1.2.2`, `percent-encoding 2.3.2`, `idna 1.1.0` all in lock | already `default` | **NONE — reuse `url::form_urlencoded`** (already used in `normalize.rs`, `login.rs`, `surface.rs`) |
| HTML `Location`/meta-refresh/redirect-target extraction; SSTI/traversal body inspection | **scraper** | `0.27` (direct) | already `default` | **NONE — reuse `scraper`** (as `xss.rs` does) |
| Honest per-family coverage labelling | (no crate) `src/detect/relation.rs::CoverageStatus` | — | — | **NONE — reuse enum** (do not invent) |

**No RUSTSEC action needed for v7**: the zero-new-crate path introduces no new advisory surface. The only reused crate carrying historical CVE traffic is `regex` (ReDoS-class); v7 uses **fixed, author-controlled patterns** compiled once — no attacker-controlled regex — so ReDoS is not reachable. `regex` 1.13.0 has no open RUSTSEC advisory as of 2026-07-17.

### Rejected new crates (all unnecessary — reuse path is sufficient)

- `sqlparser` / any SQL AST crate — **rejected**: black-box error-fingerprinting needs substring/regex on the *response*, never SQL parsing. Adds ~200KB + dep class for zero benefit.
- `bson` / mongodb-family crates — **rejected**: NoSQLi payloads are hand-authored JSON/query-string operator objects; `serde_json::json!` + `Harness::inject_json` already emit them. `mongodb`/`bson` pull `*-sys`/BSON machinery — a banned-dep-class hazard.
- `nom`/`combine` custom scanners — **rejected**: `regex` + `str::contains`/`aho-corasick` (transitive via regex) cover every fingerprint.
- Any percent-encoding helper beyond what `url` re-exports — **rejected**: encoded traversal variants (`%2e%2e%2f`, `..%252f`, `..%c0%af`) are *fixed byte sequences* best shipped as literal `const &str`, needing no runtime encoder.

## 2. Embed-corpora plan (all compiled-in `const`, default-binary byte-unchanged)

**Pattern to mirror** (already shipped): `const NAME: &[&str] = &[...]` tables in `src/detect/*.rs` — see `idor.rs::ACCESS_DENIED_KEYWORDS`, `findings.rs::SENSITIVE_HEADERS`, `harness.rs::DESTRUCTIVE_METHODS`, and `xss.rs::breakout_for` (marker-parameterized `format!`). Every v7 family follows this: small curated `const` tables, marker interpolated at probe-build time. **No `include_str!` needed** — the curated sets are small enough to be inline `const` arrays (cleaner diffs, no build.rs, no asset files). Reserve `include_str!` only if a corpus later exceeds ~a few hundred entries (none in v7's in-band scope does).

Per family (one module each under `src/detect/`, e.g. `ssti.rs`, `openredirect.rs`, `traversal.rs`, `sqli.rs`, `nosqli.rs`, `headerinj.rs`, `cmdi.rs`):

1. **SSTI** — arithmetic-evaluation polyglots. `const SSTI_PROBES: &[&str]` of engine-spanning markers using a **randomized coprime pair** `a*b` (not the literal `7*7`; compute `expected = a*b` at runtime, inject `{{a*b}}`/`${a*b}`/`#{a*b}`/`<%= a*b %>`/`{a*b}`). Cover: Jinja2/Twig `{{ }}`, Freemarker `${ }`/`<#...>`, Velocity/Thymeleaf `#{ }`, ERB `<%= %>`, Smarty `{ }`, Handlebars (no eval → negative), Mako `${ }`. Oracle = body contains the arithmetic *product* string but NOT the literal expression → engine evaluated. Determinism: seed `a`,`b` from the run RNG (`rand_chacha`, already a dep) so the marker is grep-unique yet reproducible.
2. **Open redirect** — `const REDIRECT_PAYLOADS: &[&str]` of off-origin forms: `//evil.example`, `https:evil.example`, `https:/evil.example`, `/\evil.example`, `\/\/evil.example`, `https://evil.example`, `%2f%2fevil.example`, whitelisted-host bypasses (`https://TARGET.evil.example`, `https://evil.example/TARGET`, `https://evil.example#@TARGET`, `https://evil.example\@TARGET`). Use a fixed sentinel host (`const REDIRECT_SENTINEL: &str`). Oracle: parse resulting `Location` header / `<meta http-equiv=refresh>` / JS `location=` target with `url::Url` (reuse `Harness` retained `location` header — `harness.rs::retain_headers` already keeps `location`); **confirm the resolved origin ≠ target origin AND == sentinel origin**.
3. **Path traversal / LFI** — two tables. `const TRAVERSAL_SEQ: &[&str]` = depth/encoding variants (`../`, `..%2f`, `..%252f`, `..\\`, `%2e%2e%2f`, `....//`, `..%c0%af`, absolute `/etc/passwd`, `/proc/self/environ`, `C:\\windows\\win.ini`, `\\..\\..\\`) × a small depth ladder (1..8) built with `format!`. `const FILE_SIGNATURES: &[(&str,&str)]` = `(target_file, content_signature)`: `/etc/passwd`→`root:x:0:0:`, `/etc/shadow`→`root:$`, Windows `win.ini`→`[fonts]`/`[extensions]`, `/proc/self/environ`→`PATH=`, `boot.ini`→`[boot loader]`. Oracle = signature substring present in body.
4. **SQLi** — two tables. `const SQL_ERROR_SIGS: &[(&str,&str)]` = `(dbms, signature)` fingerprints (substrings + a few `regex`): MySQL `You have an error in your SQL syntax`/`Warning: mysqli?_`/`MySqlException`; Postgres `PG::`/`PSQLException`/`unterminated quoted string`/`SQLSTATE[` (regex `SQLSTATE\[\d+\]`); MSSQL `Unclosed quotation mark`/`Microsoft OLE DB`/`System.Data.SqlClient`; Oracle regex `ORA-\d{5}`/`Oracle error`; SQLite `SQLiteException`/`unrecognized token`/`SQL logic error`. `const SQL_BOOL_PAIRS: &[(&str,&str)]` = boolean-differential `(true_payload, false_payload)`: `' AND '1'='1`/`' AND '1'='2`, `' OR '1'='1' -- `/`' OR '1'='2' -- `, numeric ` AND 1=1`/` AND 1=2`. **NO time-based** (deferred v8). Oracle: error-sig match → Firm; else stable true≈baseline & false≠baseline body-similarity differential → Tentative (reuse `idor.rs` similarity machinery).
5. **NoSQLi** — `serde_json`-built operator objects + query-string equivalents. `const NOSQL_JSON_OPS` conceptually = `$ne:null`, `$gt:""`, `$regex:".*"`, `$where:"1==1"`, `$exists:true` — synthesized via `serde_json::json!` and sent through `Harness::inject_json` (JSON `Locus::JsonBody`). `const NOSQL_QS_OPS: &[&str]` = query-string bracket forms `param[$ne]=`, `param[$gt]=`, `param[$regex]=.*`, `param[$exists]=true`. Oracle: operator-injection body differs from baseline (auth-bypass row count / error) → response differential.
6. **Header / Host injection** — `const HOST_HEADER_PAYLOADS: &[&str]` sentinel-host values for `Host`, `X-Forwarded-Host`, `X-Forwarded-For`, `X-Host`, `Forwarded`; `const CRLF_PAYLOADS: &[&str]` header-split probes (`%0d%0aX-Evo-Inj: MARKER`, `\r\nSet-Cookie: evo=MARKER`, `%0aX-Evo:MARKER`). Oracle: sentinel host reflected in body/Location, or injected header MARKER appears as a *distinct response header* (reuse `harness.rs` retained headers). **Send-monopoly note:** header injection needs the harness to expose per-probe request-header override — the *only* v7 change that may touch a send door; confirm `build_request` allows a controlled extra-header map (design item, not a dep).
7. **Command injection (reflected only)** — `const CMDI_SEPARATORS: &[&str]` = `;`, `|`, `&&`, `||`, `` ` ` ``, `$( )`, newline `%0a`, wrapped forms (`;id`, `|id`, `&&id`, `` `id` ``, `$(id)`, `%0aid`). `const CMDI_MARKERS: &[(&str,&str)]` = `(cmd, output_signature)`: `id`→`uid=`(regex `uid=\d+`), `echo MARKER`→MARKER, `whoami`→(reflect), Windows `set`→`Path=`. Oracle = command *output signature* in body (e.g. `uid=0(root)`). **Blind cmdi → v8** (needs OAST). Marker seeded from run RNG for grep-uniqueness.

**All tables are inert data** compiled into every build; they change no default codegen path unless an oracle module is invoked. See §3 for whether the modules themselves are gated.

## 3. Feature-gating plan

**Recommendation: gate the whole injection-oracle suite behind ONE off-by-default umbrella feature `inject` (mirroring the `proto` umbrella), with the DEFAULT binary byte-unchanged.**

- The constraint "default binary byte-UNCHANGED" is the binding one. Even zero-crate corpora add new `src/detect/*.rs` modules + registrations; if any of that is reachable in the default build, the release binary's bytes change. Therefore **all seven modules + their `Detector` registration MUST be `#[cfg(feature = "inject")]`-gated**, `inject` OFF by default — exactly the v6 `proto` discipline (`RT:B2`, byte-unchanged by construction).
- **Feature shape** (add to `[features]`, no new `[dependencies]` lines needed):
  ```toml
  # v7 in-band injection oracles (SSTI/redirect/traversal/SQLi/NoSQLi/header/cmdi). OFF by default so
  # the default single-static-musl binary is byte-unchanged. ZERO new crates — reuses regex/serde_json/
  # url/scraper/reqwest already in the tree. Blind/OAST variants deferred to v8.
  inject = []
  ```
  Optional finer grain (only if the architect wants per-family opt-in): `inject-ssti`, `inject-sqli`, … each implying the umbrella `inject`, matching `proto-graphql`/`proto-openapi`/`proto-ws`. Default to the single `inject` flag — seven sub-flags is premature until a size or CI reason appears.
- **No corpus is large enough to warrant its own gate.** The in-band tables total well under a few KB of `const` data; splitting them is needless. Keep them inline in each gated module.
- **Verification the architect MUST run** (same gate discipline as v6):
  - Banned-dep-class CI gate must PASS unchanged (no new crate ⇒ trivially green).
  - `cargo tree -e no-dev` (default) must be **identical before/after** — proves the default graph is untouched.
  - `cargo tree -e no-dev --features inject` must add **no new crate** (only re-uses regex/serde_json/url/scraper/reqwest already present).
  - `cargo build --release` default vs. a pre-v7 checkout → **byte-identical binary** (or identical `cargo tree` + no new module in default codegen), the byte-unchanged invariant.
  - The `send-monopoly` source-scan test + SMTC spec must still PASS for every new `src/detect/**` file (NO `reqwest`/`.send(`/`.execute(` tokens — all sends via `Harness`).

## 4. Encoding / normalization utilities

- **Percent / double / unicode encoding of payloads: covered, no new crate.**
  - `url::form_urlencoded::Serializer` (already used in `normalize.rs:97`, `login.rs:78`, `surface.rs:301`) encodes form-field and query values correctly for x-www-form-urlencoded probes.
  - Raw percent-encoded traversal/CRLF variants (`%2e%2e%2f`, `..%252f`, `..%c0%af`, `%0d%0a`) are **fixed byte sequences shipped as literal `const &str`** — no runtime encoder required, which is also the most deterministic (BUILD-10) choice.
  - `percent-encoding 2.3.2` and `form_urlencoded 1.2.2` are already resolved in `Cargo.lock` (transitively via `url`). If a *runtime* percent-encoder is ever wanted, a direct edge to `percent-encoding` adds **no new dep class** (crate already in the lock — same rationale the tree used to promote `rand`/`rand_chacha` to direct deps). Prefer the literal-`const` path for v7; do not add the edge unless a concrete runtime-encode need appears.
- **Off-origin comparison for open redirect:** `url::Url` scheme/host/port comparison — `normalize.rs` already demonstrates `Url::join` + scheme filtering. Reuse directly.
- **Response-body signature scanning:** `regex 1.13` + `str::contains` (aho-corasick via regex) — no bespoke normalizer. `scraper` for HTML `Location`/meta-refresh extraction (as `xss.rs`).
- **`src/normalize.rs`** is dedup-key normalization (tracking-param strip, query sort) — **not** a payload encoder; v7 oracles do not need to extend it. Encoding lives at probe-build time in each oracle module.
- **Honesty labelling:** reuse `src/detect/relation.rs::CoverageStatus` per constraint. Note for the architect: its current variants (`Assessed`/`AssessedControlAbsent`/`CapabilityUnavailable`/`NotAssessed`/`NotAssessedV5`) are authz-shaped; v7's `NOT_OBSERVED ≠ NOT_PRESENT` maps onto `Assessed` (surface exercised, no signal) vs `CapabilityUnavailable`/`NotAssessed` (not exercised). If the labels read poorly for injection families, that is an **enum-extension design decision (add variants), not a new enum** — but it is out of scope for this STACK dependency analysis.

## Confidence

**HIGH** for the dependency verdict and byte-unchanged mechanics: grounded directly in the repo's `Cargo.toml`/`Cargo.lock` (regex 1.13.0, serde_json 1.0.150, url 2.5.8, scraper 0.27, reqwest 0.13 all present and `default`) and in the shipped `const`-table / feature-gate patterns (`xss.rs`, `idor.rs`, `harness.rs`, v6 `proto` gating). **MEDIUM** on two integration items that are design (not dependency) risks: (a) header-injection may require a controlled extra-header override in `Harness::build_request` (a send-door design change, no dep); (b) whether `CoverageStatus` needs new variants for injection semantics. Both are flagged for the architect and neither affects the zero-new-crate verdict.

## Sources

- Repo `Cargo.toml` (lines 19–91 deps, 93–129 features) and `Cargo.lock` (regex 1.13.0, regex-automata 0.4.15, aho-corasick 1.1.4, regex-syntax 0.8.11, serde 1.0.228, serde_json 1.0.150, url 2.5.8, percent-encoding 2.3.2, form_urlencoded 1.2.2, idna 1.1.0, memchr 2.8.3) — verified 2026-07-17.
- Shipped patterns: `src/detect/xss.rs` (const/marker breakout, `scraper` re-parse), `src/detect/idor.rs` (`ACCESS_DENIED_KEYWORDS` const table, similarity differential), `src/detect/harness.rs` (`DESTRUCTIVE_METHODS`, `retain_headers` keeps `location`), `src/normalize.rs`/`src/login.rs`/`src/surface.rs` (`url::form_urlencoded` usage), `src/detect/relation.rs::CoverageStatus`.
- v6 precedent: `.planning/research/v6/STACK.md` (GraphQL = NONE/zero-new-crate; `proto` umbrella gating; byte-unchanged-by-construction; RUSTSEC discipline).
- Fingerprint corpora domain knowledge (DBMS error strings, SSTI arithmetic polyglots, traversal signatures, open-redirect bypass forms, CRLF/host payloads) — standard black-box DAST references (OWASP WSTG Injection/Client-Side-URL-Redirect chapters; PayloadsAllTheThings taxonomy). LOW-confidence on any single string's coverage breadth: curate a small deterministic set (§2), label unmatched families `NOT_OBSERVED`, never `NOT_PRESENT`.
