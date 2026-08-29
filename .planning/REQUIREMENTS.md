# Requirements: EvoCrawl (Rust) — v21.0 Secret / credential exposure detection

> **STATUS: FOLDED — 2026-07-25 (pending co-driver LOCK).** Scope LOCKED by the co-driver (FORK 0):
> **"a black-box, PASSIVE secret-exposure detection family — scan ALREADY-FETCHED served responses
> (JS bundles via Tier-2 oxc, inline scripts, JSON/config bodies) for exposed provider secrets, cloud
> credentials, private keys, and hardcoded internal endpoints; ZERO new egress; the one gated Harness is
> untouched."** Shaped by a 4-agent intake research pass
> (`.planning/research/v21-{STACK,FEATURES,ARCHITECTURE,PITFALLS,SUMMARY}.md`, all HIGH-confidence) and an
> adversarial **requirements-interrogation** (`.planning/REQUIREMENTS-INTERROGATION-v21.md`; RESHAPE-NEEDED —
> 1 BLOCKER + 6 MAJOR + 4 MINOR; ✎I) — **all folded below.** The roadmap-red-team fold lands at roadmap time.

Milestone type: **brownfield build** on the shipped v1.0–v20.0 foundation. Adds the product's first
**passive, read-safe** detection family — every prior `Detector` re-fetched or injected through the gated
`Harness`; v21 reads bytes the crawler already holds and sends nothing.

## Frame (intake research + interrogation — source-verified, HIGH confidence)

A passive secret scanner is the **cleanest invariant fit the project has seen**: it reads already-fetched
served bodies ⇒ **zero new egress** (the one gated `src/detect/harness.rs` chokepoint is never touched),
and it needs **zero new crates** — `regex` (default, Cargo.toml:96), `base64` (default transitively, usable
via `dep:base64` under the feature at zero graph cost), `serde_json` (default), `ring`/`sha2` (default,
for the one-way fingerprint), and the `jstier2` oxc ladder (default) cover everything; Shannon entropy +
CRC32 + base32/base62 decode are hand-rolled pure-Rust. The DEFAULT dep-graph sha `a7753795…` stays
byte-unchanged **by construction**. *(All four verified by `cargo tree -e no-dev` at HEAD: sha `a7753795b130…`,
`base64 0.22.1` / `ring 0.17.14` / `sha2 0.10.9` all present in the default graph.)*

**The pivot — ✎I-BLOCKER-1 (load-bearing reshape):** `crawl` and `scan` are **separate CLI subcommands**.
`Command::Scan` reads the surface from a JSON **file** and deserializes it (`main.rs:372-374`), so a
secret-bearing body cannot survive crawl→file→scan, and a `#[serde(skip)]` retention field would be **empty
at scan time ⇒ a silent, always-`NotObserved` false clean**. Therefore secretscan is an **IN-CRAWL passive
pass**, exactly mirroring the shipped v19 precedent (`main.rs:361` — undoc-discovery "runs during CRAWL, not
the static-surface Scan pass"): each response body is scanned **while it is live in the crawl worker**, then
**discarded** — no content is retained on `AttackSurface`, accumulated in memory, or written to disk. Only
**redacted findings** persist (serde-visible) into the crawl output. A standalone `Command::Scan` on a
reloaded (body-less) surface reports secretscan **`Unavailable`** — never a false NotObserved/clean. *(This
reshape also dissolves the aggregate-retention OOM hazard ✎I-MAJOR-3: bodies are scanned and dropped
per-worker, never pooled.)*

**The central honesty LOCK (Firm ⟺ self-check):** **Firm** is reserved for a known provider format whose
**structural validator passes** — a per-provider CRC checksum (GitHub CRC32-base62 in the last 6 chars;
GitLab-routable `.<len><crc32>`; npm CRC32-base62 — each a **distinct** validator, ✎I-MINOR-3),
embedded-checksum/base32 decode (AWS access-key-ID), or STRUCT decode (GCP SA-JSON, OpenAI `T3BlbkFJ` infix,
PEM, JWT header→JSON). A distinctive **PREFIX-only** match (Google `AIza`, Stripe, Slack, Twilio, SendGrid,
Azure) caps at **Tentative**. The **entropy** heuristic is **Tentative/Degraded, never Firm**. Validity
("is this key live?") is always **`NotObserved`** — active provider-API validation is a LOCKED anti-feature
(new egress). `NotObserved` ≠ `NotPresent` everywhere.

**SEC-02 is NEVER-CARRY, not scrub-after (✎I-MAJOR-1/5):** the primary mechanism is that a captured secret
VALUE is **never placed into any finding field, log, or output** — evidence is constructed from our-side
facts only (provider class, `source_kind`, serving URL, match offset). The redactor (`race/redact.rs`) is
**defense-in-depth**, not the guarantee (a keyword scrubber cannot catch a novel entropy blob). The
cross-location dedup **fingerprint is a one-way `ring`/`sha2` SHA-256 digest** (NOT the FNV-1a in
`sarif.rs:49`, which is non-cryptographic and brute-forceable given masked ends + length); secrets shorter
than a safe threshold are **fully masked** (no partial emitted). The firing negative control asserts the
secret bytes are absent across **JSON, NDJSON, and SARIF** (the real SARIF vector is the `result_for`
message string, `sarif.rs:92` — there is no SARIF `snippet`).

**Feature carrier:** an off-by-default **`secretscan = []`** dep-free umbrella gates the entire
`src/detect/secretscan/**` tree, the in-crawl pass + its worker hooks, the redacted-findings carrier, the
`ScanReport.secret_coverage`/coverage render, and the oxc literal-harvest arm. `default = ["jstier2"]` is
unchanged. **`.rodata` TRAP (✎I stress-axis-4 PASS, load-bearing):** the provider-signature corpus +
entropy/allowlist tables MUST be `#[cfg(feature="secretscan")] static` (never a default-path `const`) — a
`const` slice inlines into anonymous `.rodata` with no nm symbol and slips past BOTH the graph-sha gate and
nm cfg-coverage while changing the default binary (v20 DOMSINK-01↔BUILD-37 resolution).

---

## v21.0 Requirements

### Detection foundation

- [ ] **SECRET-01**: A `#[cfg(feature="secretscan")]` **in-crawl passive scan pass** runs during `crawl`
  where response bodies are live in the worker (the fetch path where the body is currently moved into
  `spawn_blocking`, `crawl.rs:~1769/1781`; capture points extended under the feature to also read JSON/config
  and — scoped — non-success/error bodies, which the shipped success-only html/js path drops at
  `crawl.rs:1707`, ✎I-MAJOR-2/MINOR-4). Each body (external JS bundle, inline `<script>`, JSON/config,
  scoped others) is scanned **in-worker and then DISCARDED** — NO content is retained on `AttackSurface`,
  pooled across workers, or written to disk (SEC-02 + no self-OOM, ✎I-BLOCKER-1/MAJOR-3). The pass emits
  **redacted** findings persisted serde-visible into the crawl output; a standalone `Command::Scan` on a
  reloaded body-less surface (`main.rs:372-374`) reports secretscan **`Unavailable`** (never a false
  NotObserved). Integration shape (crawl-phase pass à la `run_esm` vs a Detector invoked in-crawl + its
  enable toggle) is a plan-phase decision; the invariant here is: in-crawl, live-body, discard-after,
  redacted-findings-only, reloaded-scan-`Unavailable`. Default build (no `secretscan`) is byte-unchanged.
- [ ] **SECRET-02**: A **SEC-02 NEVER-CARRY redaction + fingerprint spine** lands with the first phase that
  emits any secret finding (v14 MA-5 precedent — not deferred). The secret VALUE is never placed into
  `Finding.evidence`/`payload`/`request.body`/any log or output — evidence is built from our-side facts only
  (`Finding.payload=""`, `request.body=None`). A `Secret`-style redacted-`Debug` newtype prevents
  `Debug`/`Display` spill; a `redact_secret(matched) -> fingerprint` emits **provider-class + length +
  masked ends + a one-way SHA-256 digest** (`ring`/`sha2`, default graph — NOT FNV-1a; ✎I-MAJOR-1), with
  secrets below a safe-length threshold **fully masked**. `race/redact.rs` is reused/extended as
  defense-in-depth (not the guarantee, ✎I-MAJOR-5). A **mandatory FIRING negative control** per provider
  class: a body with a real-shaped secret FIRES a finding, then the serialized **JSON, NDJSON, and SARIF**
  (message string, `sarif.rs:92`) are each asserted to contain the fingerprint but **NOT** the secret bytes
  (never a "no finding" tautology).

### Provider-signature oracle

- [ ] **SECRET-03**: A **Firm** provider oracle over scanned content matches known-provider signatures via a
  single-pass `regex::bytes::RegexSet` (corpus as a gated `static`) and emits **Firm** ONLY when a
  **per-provider structural validator passes** — a **distinct** validator each (✎I-MINOR-3): GitHub
  CRC32-base62 (`ghp_/gho_/ghu_/ghs_/ghr_`, last-6 checksum), GitLab-routable `.<len><crc32>`, npm
  CRC32-base62; AWS `AKIA/ASIA…` base32 + embedded-account-id decode; STRUCT decode (GCP service-account
  JSON, OpenAI `T3BlbkFJ` infix, PEM private-key block, JWT header→JSON). All validators hand-rolled
  pure-Rust (no `crc32fast`/`data-encoding`/`pem`/`jsonwebtoken`). Findings carry `confidence: Firm`,
  CWE-798/312. Firm is a **structural** claim, never "live/valid/active."
- [ ] **SECRET-04**: A **Tentative** provider oracle matches high-value **PREFIX-only** providers with no
  self-check — Google `AIza`, Stripe `(sk|rk|pk)_(live|test|prod)_`, Slack `xox[baprs]-`/`xapp-`, Twilio
  `SK`, SendGrid `SG.`, npm-classic, Azure `Q~` infix, Anthropic `sk-ant-…`. These cap at **Tentative**;
  `_test_`/publishable variants downgrade in severity. Never labelled Firm on a bare prefix.
- [ ] **SECRET-05**: An **entropy heuristic** catches unknown/custom secrets — hand-rolled Shannon entropy
  (no crate) + per-charset floors (base64 ≥4.5, hex ≥3.0) + minimum length, **gated to assignment context**
  (RHS of a `(?i)(api[_-]?key|secret|token|passwd|password|auth|credential)`-named identifier / JSON key,
  extracted via the oxc AST) and filtered by a shipped **benign-shape allowlist** (UUID v4, git SHA-1/256,
  CDN asset-hash shapes) + a **placeholder/stopword/known-example corpus** (AWS `AKIAIOSFODNN7EXAMPLE`,
  `EXAMPLE`, `your-api-key-here`, `<...>`, `changeme`, `dummy`). Entropy hits are **Tentative/Degraded,
  never Firm** (entropy ≠ secrecy), and — like every class — **never-carry** (SECRET-02 governs a novel blob).

### Content sources

- [ ] **SECRET-06**: **AST candidate extraction** over served JS — extend the Tier-2 oxc walk
  (`jsanalyze.rs::UrlVisitor` `:124-232`, an additive/sibling visitor arm, gated `secretscan`) to harvest
  all string literals + assignment RHS from external JS bundles and inline `<script>` bodies as scan
  candidates (structural extraction, NOT regex over raw minified text). The `jstier2_ts` tree-sitter path
  mirrors the harvest for unparseable/minified bundles when that feature is on.
- [ ] **SECRET-07**: **JSON/config body scan** — walk `serde_json::Value` string values of scanned JSON /
  config response bodies (the JSON key is the assignment-context signal); a bounded raw-body `RegexSet`
  fallback covers non-JSON config bodies.
- [ ] **SECRET-08**: **Source-context / location classification** in every finding —
  `source_kind ∈ {ExternalBundle, InlineScript, ApiJson, ConfigBody}` + serving URL — used as a
  **confidence** signal (AST literal > minified byte run; named-key value > floating blob), a **severity**
  signal (first-party inline `<script>` > first-party bundle > third-party vendor bundle), and a **dedup**
  key (the same fingerprint across bundle + API body is ONE finding with N locations).

### Recon (own finding kind — NOT a "secret")

- [ ] **SECRET-09**: **Hardcoded internal-endpoint detection** (in the co-driver goal) — signature-match
  RFC1918 / `*.internal` / `localhost:port` / staging-host URLs in scanned JS/config content, emitted under
  a **distinct finding kind `exposure: internal-endpoint`** (NOT `secret: exposed`, ✎I-MAJOR-6), low
  severity, CWE-200 — an honest structural exposure finding, never conflated with or inflating the
  secret-finding count.

### Output, safety & build

- [ ] **OUT-23**: A new **`secret: exposed`** finding (CWE-798/312/200, `confidence` Firm/Tentative) and the
  distinct **`exposure: internal-endpoint`** finding (CWE-200) render across **JSON / NDJSON / SARIF 2.1.0**
  data-driven (no SARIF code change — `sarif.rs` dedups by `kind`, `cwe_help_uri`/`confidence_str` handle
  it). A **§9.3 coverage table** renders via a dedicated `#[cfg(feature="secretscan")] secret_coverage()`
  hook + `ScanReport.secret_coverage` field (independent of the `inject`-gated `family_coverage`;
  `capability.rs` module gate widened to `any(proto,inject,secretscan)`). **Coverage-status rule (✎I-MAJOR-4,
  capability describes CAPABILITY not hit-count):** a provider class whose detector+validator ran =
  **`Supported`** (we can detect that class) regardless of whether a hit fired; the entropy heuristic =
  **`Degraded`** (structural ceiling); **validity = `NotObserved`** (never attempted — active validation is
  an anti-feature); a class whose precondition is absent (e.g. `jstier2` off ⇒ no JS-literal source, or a
  reloaded body-less `scan`) = **`Unavailable`**. `NotObserved` ≠ `NotPresent`; every status renders.
- [ ] **SEC-22**: **Safety & honesty spine** — SEC-02 NEVER-CARRY is a HARD gate (SECRET-02 firing controls
  per class assert value-absence across JSON/NDJSON/SARIF); the send-monopoly holds **by construction**
  (`src/detect/secretscan/**` + the in-crawl pass have zero egress tokens; `sec_regression` review03 scan
  passes; a `_secretscan_bypass_direct_send` firing control ships under `test-bypass` for non-vacuity); a
  **curated FP-fixture acceptance** (minified bundle, base64 image, UUID, git SHA, AWS example key, docs
  snippet) yields **ZERO** findings; a **non-false-clean test** proves a reloaded body-less `scan` reports
  secretscan `Unavailable` (not a silent NotObserved, ✎I-BLOCKER-1); no finding string claims liveness
  ("valid/live/active" banned).
- [ ] **BUILD-39**: **Default binary byte-unchanged** — `secretscan = []` adds no `dep:` on the default
  graph; DEFAULT `cargo tree -e no-dev` sha stays `a7753795…`; a new `tests/secretscan_cfg_coverage.rs`
  enrolls the family's named symbols (corpus/tables as gated **`static`**, source-diff/`.rodata` guarded per
  the v20 trap) and proves them absent from the default rlib + present under `--features secretscan`;
  `scripts/banned-dep-gate.sh` gains a `secretscan` clause (empty graph-delta over default; no
  C/`*-sys`/OpenSSL); zero new crate in any graph.
- [ ] **BUILD-40**: **Release, determinism & bounds** — the family builds musl static-PIE (default AND
  `--features secretscan`), ldd-clean; a net-free deterministic test suite over every scan path; **bounded
  per-body scan** (byte cap + char-boundary-safe slicing, `chars().take(cap)` — the v7 multibyte-panic
  precedent) + content-hash dedup of shared vendor bundles (no aggregate retention — bodies are scanned
  in-worker and discarded, SECRET-01).

---

## Future Requirements (v21.x / deferred — earned by a finding, not built up front)

- **AWS secret-access-key via proximity corroboration** — a bare 40-char base64 secret-key is un-provable;
  Tentative→Firm ONLY when adjacent to a detected `AKIA…` id / `aws`-named assignment. Deferred until
  AKIA-id detection + AST neighborhood are stable.
- **Sourcemap-reference flag** (`//# sourceMappingURL=…`) — flag the *reference* only (fetching the `.map`
  is new egress ⇒ anti-feature).
- **Custom provider signatures** (`--secret-patterns` user file) — operator-extensible corpus without a rebuild.
- **HTML attribute / comment scan** (`data-*`, `<!-- … -->`).
- **First-party vs third-party severity weighting** by crawl-scope host model.
- **Long-tail provider corpus** (toward secrets-patterns-db breadth) + **cross-body dedup graph**.

## Out of Scope (anti-features — each breaks a LOCKed invariant; honestly `NotObserved`/`Unavailable`)

- **Active provider-API validation** ("is the key live?") — a new egress + third-party contact from a leaked
  secret; violates passive/read-only + zero-new-egress + untouched-Harness. Validity renders `NotObserved`,
  never attempted. (A future, explicitly-scoped, opt-in "active validation" milestone only.)
- **Git-history / source-repo scanning** — gitleaks' domain; a black-box crawler has no repo, only served bytes.
- **Secret rotation / remediation / auto-revoke** — a customer workflow, not detection; needs provider write creds.
- **Emitting the raw secret in evidence** — a direct SEC-02 violation (the report becomes an exfil vector).
- **Fetching referenced sourcemaps / lazy chunks to scan them** — any un-fetched URL is new egress.
- **Firm on a bare distinctive prefix** — no self-check ⇒ a look-alike / placeholder mis-fires as Firm;
  PREFIX-only caps at Tentative.
- **Whole ~1600-entry secrets-patterns-db corpus day one** — FP-prone unmaintained long tail; curated
  high-value ~20–30 + user-extensible instead.

---

## Traceability

*(Filled by the roadmap — each REQ-ID maps to exactly one phase; 100% coverage validated at roadmap time.)*

| REQ-ID | Phase | Status |
|---|---|---|
| SECRET-01 | — | pending |
| SECRET-02 | — | pending |
| SECRET-03 | — | pending |
| SECRET-04 | — | pending |
| SECRET-05 | — | pending |
| SECRET-06 | — | pending |
| SECRET-07 | — | pending |
| SECRET-08 | — | pending |
| SECRET-09 | — | pending |
| OUT-23 | — | pending |
| SEC-22 | — | pending |
| BUILD-39 | — | pending |
| BUILD-40 | — | pending |

---
*Requirements (interrogation-folded) for v21.0 (Secret / credential exposure detection) — 13 requirements
across detection foundation, provider oracle, content sources, recon, and output/safety/build.
Passive/read-only (FORK 0), IN-CRAWL pass (v19 precedent — ✎I-BLOCKER-1); zero new egress; zero new
default-graph crate; Firm ⟺ self-check; SEC-02 never-carry with a SHA-256 fingerprint. Phases number from 119.*
