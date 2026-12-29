- [ ] **SECRET-01**: A `#[cfg(feature="secretscan")]` **in-crawl passive scan pass** runs during `crawl`
  where response bodies are live in the worker (the fetch path where the body is currently moved into
  `spawn_blocking`, `crawl.rs:~1769/1781`; capture points extended under the feature to also read JSON/config
  and — scoped — non-success/error bodies, which the shipped success-only html/js path drops at
  `crawl.rs:1707`, ✎I-MAJOR-2/MINOR-4). Each body (external JS bundle, inline `<script>`, JSON/config,
  scoped others) is scanned **in-worker and then DISCARDED** — NO content is retained on `AttackSurface`,
  pooled across workers, or written to disk (SEC-02 + no self-OOM, ✎I-BLOCKER-1/MAJOR-3). The pass emits
  findings persisted into crawl-surface JSON and NDJSON; a standalone `Command::Scan` on a
  reloaded body-less surface (`main.rs:372-374`) reports secretscan **`Unavailable`** (never a false
  NotObserved). Integration shape (crawl-phase pass à la `run_esm` vs a Detector invoked in-crawl + its
  enable toggle) is a plan-phase decision; the invariant here is: in-crawl, live-body, discard-after,
  findings-only, reloaded-scan-`Unavailable`. Default build (no `secretscan`) is byte-unchanged.
- [ ] **SECRET-02** — Credential values appear verbatim in crawl-surface finding records (JSON and
  NDJSON) and scan finding evidence (JSON, NDJSON, and the SARIF result message). Request snapshots,
  logs, and debug output exclude the matched value. For each provider class, a synthetic credential
  must trigger a finding. Tests assert that the value appears in the expected report fields and is
  absent from the request snapshot and debug output.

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
  never Firm** (entropy ≠ secrecy). SECRET-02 governs where an entropy finding can carry the matched value.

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
- [ ] **SEC-22**: **Safety & honesty spine** — SECRET-02 firing controls per class verify report placement
  and request and debug redaction. The send-monopoly holds **by construction**
  (`src/secretscan/**` + the in-crawl pass have zero egress tokens; `sec_regression` review03 scan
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
