# EvoCrawl — Architecture

EvoCrawl is a Cargo **lib + bin** crate (`evocrawl`, edition 2024). The binary (`src/main.rs`) is a
thin wiring layer over the library, so the crawl engine, auth, extraction, and the analysis ladder are
all testable via the public API (`src/lib.rs`). Everything runs on **tokio** (async) with the
CPU-bound analysis offloaded to `spawn_blocking`.

> The JS/Python at the repo root is the research **POC (reference only)**, not compiled by Cargo.

## Module map (`src/`)

### Scaffold / entry
| Module | Responsibility |
|---|---|
| `main.rs` | Installs the rustls **ring** crypto provider, wires CLI → config → logging → command; optional `#[global_allocator] mimalloc` under `perf-alloc`. |
| `lib.rs` | Public module surface (used by tests + the binary). |
| `cli.rs` | `clap` derive: global `--config/--log-level`; subcommands `fetch <URL>` and `crawl <URL> [flags…]`; maps flags → `ConfigOverrides`. |
| `config.rs` | `figment` layered config (defaults → TOML → `EVOCRAWL_*` env → CLI). `Secret(String)` redacts on `Debug`. |
| `error.rs` | `thiserror` `EvoError` + a defaulted `Result<T, E = anyhow::Error>` alias. |
| `fetch.rs` | The single-URL rustls HTTPS GET (the `fetch` subcommand + connectivity smoke). |

### Crawl engine
| Module | Responsibility |
|---|---|
| `crawl.rs` | The orchestrator: bounded worker pool (semaphore + `JoinSet`), the fetch loop, redirect-scope + credential-leak enforcement, running the ladder per response, assembling the `CrawlReport`. |
| `frontier.rs` | The URL frontier (queue + visited set) with normalized dedup. |
| `normalize.rs` | WHATWG URL normalization: resolve relative, drop fragment/default-port, sort query, strip tracking params → a canonical dedup `key`. |
| `scope.rs` | Scope policy: in-scope host(s) + include/exclude patterns; the redirect-scope check (SEC-01). |
| `robots.rs` | robots.txt fetch + evaluation (`texting_robots`), toggleable. |
| `ratelimit.rs` | Per-host rate limiting (`governor`), distinct from the concurrency cap. |
| `destructive.rs` | Default-deny destructive-action blocklist (logout/delete/…): filters links + forms (CRAWL-06), configurable. |

### Extraction / output
| Module | Responsibility |
|---|---|
| `extract.rs` | Single-pass HTML parse (`scraper`): links, forms (method/action/typed inputs), inline scripts, `<script src>`, and `HtmlMarkers` (SPA / JSON scripts / data-endpoints). |
| `surface.rs` | Attack-surface model: `Form`, normalized `Endpoint`, and `DiscoveredEndpoint{url,method,source}` (tier-synthesized, with provenance). |
| `report.rs` | `AttackSurface` report — `seed`, `stopped_reason`, `pages[]`, `forms[]`, `endpoints[]`, `discovered_endpoints[]`; JSON / NDJSON encoders + the terminal summary (OUT-01/02). With `discover`, also `evo.api` (NDJSON `api_operation`, `meta.api_truncated`) and the learned entries of `rest_operations`. |

### Authentication (one shared rustls `reqwest` 0.13 client underlies all of it)
| Module | Responsibility |
|---|---|
| `auth.rs` | Auth config + stateless mechanisms: Basic, Digest (`diqwest`), Bearer / API-key header injection; cookie/session import (Netscape `cookies.txt`, JSON, headers file); the **credential-leak guard** (SEC-02 — no auth material off-scope). |
| `session.rs` | The shared cookie jar (`reqwest_cookie_store`), client construction, and the auth-aware **bounded** re-login guard (`ReloginGuard`: capped attempts + backoff, AUTH-06). |
| `login.rs` | Form login (AUTH-01): GET the login page, capture hidden CSRF inputs, POST credentials, capture Set-Cookie. |
| `oauth.rs` | OAuth2 (AUTH-05): authorization-code + PKCE and client-credentials, via a closure over the shared reqwest-0.13 client (no second TLS stack). |

### Analysis ladder
| Module | Responsibility |
|---|---|
| `ladder.rs` | The ladder framework (RENDER-01): `ResponseCtx`, the `Tier` trait, accumulating `Signals`, `EscalationPolicy`, `Ladder::run` (cheapest-first, escalate-only-when-justified, per-tier toggles). Tier 1 (`HtmlTier`) + shared helpers (`looks_like_url`, `substitute_placeholders`, `record_discovered`). |
| `jsanalyze.rs` | Tier 2 static JS (RENDER-02, `cfg jstier2`): oxc AST walk harvesting `fetch`/axios/XHR URLs + methods, URL literals, templates. Degraded path: regex sweep, or (under `jstier2_ts`) an error-tolerant **tree-sitter** CST scan for broken/minified bundles. |
| `jsanalyze/calls.rs` | `cfg discover`, run only with `--evo`: one walk over the parsed script that resolves request calls to method, address and body field names and types, within a step budget. The degraded paths learn nothing. |
| `handlers.rs` | Tier 3 deterministic handlers (RENDER-03): JSON route manifests and `data-endpoint`/`data-url`/`data-api` attribute conventions → synthesized endpoints. |
| `qjs.rs` | Tier 4 bounded QuickJS (RENDER-04/05, `cfg jstier4_qjs`): a `rquickjs` runtime under **memory + stack + interrupt** limits with instrumented browser-lite shims that *record* the requests/routes page logic constructs. |

### Detection engine (v2.0 scanner) — `src/detect/`

The active scanner. It consumes a **frozen** `AttackSurface` (produced by `crawl`) and injects
probes to confirm real vulnerabilities. Every outbound request is funnelled through the harness —
the single send chokepoint (send-monopoly, ENGINE-02 / REVIEW-03).

| Module | Responsibility |
|---|---|
| `detect/mod.rs` | The engine core: the `Detector` trait (`name`/`candidates`/`run`, and with defaults `after_candidates`, one pass over the whole surface with a request allowance, and `may_change_account`; boxed-future async without `async-trait`), the ordered toggleable `DetectorRegistry` (`register`, `filter_by_names` for `--scan xss,idor`), the `ScanReport { #[serde(flatten)] surface, findings[] }` (OUT-03), and `run_scan` (ENGINE-01/04a). `run_scan` freezes the surface (no re-crawl), asks each detector for its candidates, and runs them one at a time through a shared `Harness`; the `after_candidates` passes run when all candidates are done, or before the first detector whose `may_change_account` is true (then with half of the remaining budget); **per-candidate fault tolerance** — a request/detector error is logged (`tracing::warn`) and skipped so partial findings still flush. |
| `detect/candidate.rs` | The concrete-request model (MAJOR-6, ENGINE-01): `Candidate{method,url,locus,endpoint_template}`, `Locus` (`QueryParam(name)` / `PathSegment(idx)` / `FormField{field,other_fields}`), and `CandidateExtractor`. **CRITICAL**: candidates come from `pages[]` (concrete URLs with real id values) + `forms[]`, **never** from `endpoints[]` (whose normalized template collapses ids and drops query values), so the injection stays re-issuable. Path segments that look id-shaped (numeric / UUID) become `PathSegment` candidates; dedup key is `(method, url, locus.key())`. |
| `detect/harness.rs` | **The send monopoly** — the ONLY file under `src/detect/` permitted to import `reqwest` or call `.send()`/`.execute()` (ENGINE-02 / REVIEW-03). Holds an immutable `ScanConfig` (scope, `allow_destructive`, destructive blocklist, per-host GCRA rate limiter, atomic budget + `budget_max`) and an `Identity`. **Identity isolation (MAJOR-2)**: each `Identity` (`anonymous` / `authenticated` / `authenticated_with_jar`) owns its own reqwest client (redirects disabled, SEC-01), its own `OriginScopedJar`, and its own `AuthContext` gated on an `AuthScope` (SEC-02) — cookies/creds from one identity can never contaminate another. Every entry point enforces the same **gate order → scope → method → destructive → budget → rate** before a single request is sent (`HarnessError` names each rejection). `inject` delegates to `inject_as(&self.identity, …)` so gate logic lives in one place; `inject_as` substitutes the payload at the candidate's locus under an explicit identity; `replay_as` re-issues the candidate's URL **verbatim GET-only** (cross-identity IDOR replay, IDOR-03); `observe` is the gated read-only GET the stored-XSS pass re-fetches pages through (always GET, so the method gate is not applicable). |
| `detect/findings.rs` | The output model (OUT-03/04): `Finding{kind,severity,confidence,cwe,endpoint,param,payload,evidence,request}`, `Severity` (critical..informational), `Confidence` (firm/tentative), and `ReproducibleRequest{method,url,headers,curl,body}`. **Credential redaction**: sensitive headers (Authorization, Cookie, API-key, …) are replaced with `"REDACTED"` in both the header list and the emitted `curl` command, so a finding is human-reproducible without leaking secrets. |
| `detect/xss.rs` | Reflected + stored XSS (XSS-01..04, ENGINE-04b, CWE-79, High). Reflected `run`: inject a unique canary; if reflected, `classify_context` state-scans the sink (comment / script-string / attribute / text), inject a context-fitted `breakout_for` carrying a fresh marker, then the **structural oracle** re-parses the response with `scraper::Html::parse_document` and demands the `<img data-evo=MARKER>` element *materialize* as a live DOM node → **Firm**; raw-but-unmaterialized → **Tentative**; HTML-encoded metacharacters → **no finding** (this is what beats a naive `body.contains`). Stored `stored_pass`, run by `run_scan` through `Detector::after_candidates` once all candidates are done (or before the first detector whose `may_change_account` is true, with half of the remaining budget): plant persistent markers via `harness.inject` (a plant that got an answer, also a cut one, is looked for), then read every distinct surface page via `harness.observe`, the addresses of planted GET query and path fields last; after the single plants a form with two or more text fields, or one text field that is not the last field planted at its address and method, gets one plant of all text fields at once; apply the same oracle (Firm only in an answer that renders as markup and is no redirect), record both inject- and observe-points in evidence that starts with `stored xss` (its own SARIF fingerprint), one finding per `dedup_key`. With a limit it keeps half of its share (rounded up, at most the number of pages) for reading; without a page address it plants nothing; what it left out is in the `xss` note. Reflected dedup keyed on `(endpoint | param | context-label)`. |
| `detect/idor.rs` | IDOR / BOLA via same-object **cross-identity differential replay** (IDOR-01..04, CWE-639, High). For each id-bearing candidate (`PathSegment`, or an id-like `QueryParam`): replay verbatim as **owner** (need a `2xx` object); replay as **anonymous** — the *distinctness precondition* (owner ≈ anonymous ⇒ public resource ⇒ skip, the primary false-positive guard, IDOR-04); replay as each **other** identity — `401`/`403` or a divergent body is a denied baseline (proper authz), while a `2xx` body ≥ similarity threshold to the owner's means the other identity read the owner's object ⇒ finding. `similarity` normalizes per-response noise (UUIDs, epochs, CSRF/nonce tokens) then does normalized-equality-or-Jaccard (`0.85` "same object", `≥0.98` ⇒ Firm). Replay is GET-only (IDOR-03). |
| `detect/sarif.rs` | `to_sarif(&ScanReport) -> serde_json::Value` — SARIF 2.1.0 export (OUT-05) via `serde_json::json!` only (no new deps, no `reqwest`). One run whose `tool.driver.rules` are deduped by `finding.kind`; one `result` per finding with `level` (Critical/High→`error`, Medium→`warning`, Low/Info→`note`), GitHub `security-severity` score, CWE `helpUri`, and a stable FNV-1a `partialFingerprints` (`kind\|method\|endpoint\|param`, with `\|capped` for a capped idor finding and `\|stored` for a stored-XSS finding) for CI de-dup. |
| `detect/test_detector.rs` | `EchoDetector` — a public **test-only** detector (query-param reflection probe) so integration tests exercise the ENGINE-01..04 substrate without a feature flag. Still send-monopoly-clean (goes through `harness.inject`). |

## The analysis ladder

`ladder::Ladder` holds an ordered `Vec<Box<dyn Tier>>` and an `EscalationPolicy`. For each response:

1. Tier 1 always runs (HTML extraction; also stashes inline scripts + `<script src>` links).
2. Each subsequent tier runs **iff** it is enabled **and** the accumulated `Signals` justify it —
   e.g. Tier 2 runs when JS / SPA markers / inline-script bytes ≥ threshold; Tier 3 when a route
   manifest / data-attrs are present; Tier 4 when executable JS is present.
3. Signals **accumulate** across tiers (a route table found in Tier 2 can justify Tier 3).

Every tier records discoveries through the shared `record_discovered`: a `DiscoveredEndpoint` on the
surface (always, with `source` provenance like `jstier2:fetch`, `jstier4:xhr`), and — when the URL is
a concrete, in-scope, http(s) GET — a frontier `Normalized` link. Non-GET / templated URLs are
surface-only (never blindly GET a declared-POST or guessed-`{id}` URL). Linked bundles are enqueued as
frontier links; when fetched, the JS response re-enters the ladder — one code path, no side channel.

Tier 4 is a **logic sandbox, not a browser**: `fetch`/XHR/axios/`history.pushState`/`location` are
shims that record instead of performing, so discovered requests still pass through scope/robots/rate/
dedup. Its three bounds are enforced (memory ceiling via `set_memory_limit` — with `rquickjs`
`rust-alloc`/`allocator` deliberately **off** so the limit isn't NO-OP'd — max JS stack, and a
wall-clock interrupt); a bound firing degrades gracefully (partial captures kept, crawl continues).

## The scanning pipeline (v2.0)

Scanning is a **second, offline pass** over a report `crawl` already wrote — the surface is frozen
and no re-crawl happens (ENGINE-04a). `evocrawl scan surface.json [flags…]` runs:

1. **Load** the JSON `AttackSurface` and seed a `ScanConfig` (scope from `surface.seed`, default
   destructive blocklist, per-host rate limiter, injection budget) and the owner `Identity`.
2. **Detectors → candidates**: each registered `Detector` extracts its `Candidate`s from the frozen
   surface's concrete `pages[]`/`forms[]` (real ids preserved, MAJOR-6).
3. **Candidates → harness gates**: `run_scan` runs candidates one at a time through the shared
   `Harness`; each `inject`/`replay_as`/`observe` passes the gate chain **scope → method →
   destructive → budget → rate** before any request leaves the process. When the candidates are done,
   each detector's `after_candidates` pass runs (the stored-XSS pass of `xss`), before a detector that
   `may_change_account`.
4. **Findings**: detectors emit `Finding`s (with a fully-redacted `ReproducibleRequest`); a failing
   candidate is logged and skipped so the scan completes.
5. **Output**: the `ScanReport` (surface + findings) is serialized as **JSON** (default),
   **NDJSON** (`--format ndjson`), or **SARIF 2.1.0** (`--format sarif`, scan-only).

```mermaid
flowchart TD
  RPT[crawl AttackSurface JSON] --> SC[scan: load + ScanConfig + owner Identity]
  SC --> DET[detectors extract Candidates from frozen pages/forms]
  DET --> H{harness gates: scope -> method -> destructive -> budget -> rate}
  H -->|rejected| SKIP[skip candidate]
  H -->|allowed| SEND[identity.auth_ctx.send — the ONLY send site]
  SEND --> FIND[Finding + redacted ReproducibleRequest]
  FIND --> OUT[JSON / NDJSON / SARIF 2.1.0]
```

### Standing safety invariants (v2)

- **Send monopoly (ENGINE-02 / REVIEW-03)**: `detect/harness.rs` is the ONLY file under
  `src/detect/` that touches `reqwest` / `.send()` / `.execute()`. Every detector routes through
  `inject`/`inject_as`/`replay_as`/`observe`; the `review03` text scan and the SMTC `send-monopoly`
  spec both enforce this (0 findings). The `test-bypass` feature compiles a deliberate direct-send
  negative control to prove the spec fires.
- **Gate order before every send** — scope (SEC-01/SEC-03) → method (SEC-04) → destructive-URL
  (SEC-04) → budget (ENGINE-03) → rate (CRAWL-05). Non-idempotent methods and destructive URLs are
  default-deny; replay is GET-only.
- **Credential origin scoping (SEC-02)**: each identity attaches creds/cookies only within its
  `AuthScope` (the seed origin), never off-scope or across a redirect.
- **Multi-identity isolation (MAJOR-2)**: every `Identity` has its own client + `OriginScopedJar` +
  `AuthContext`; the anonymous leg provably sends no Cookie/Authorization (`AuthScope::none()`).
- **Single static musl binary**: scanning adds no C/TLS/browser deps (SARIF is pure `serde_json`);
  the release binary stays fully static and rustls-only.

## Evolutionary crawling — ESM (v3.0)

`crawl --evo` runs the **evolutionary search module** as a second `JoinSet` inside the crawl
coordinator (`crawl.rs`): a fetched page with forms spawns a per-page ESM task (`run_esm`) that
evolves `fill → submit → reveal` sequences (`evo::Engine` over `evo::DefaultExecutor`, seeded
`ChaCha`). ESM egress reuses the crawl's **authenticated session** — the evo `Harness` identity is
built via `Identity::from_crawl_session` (shared cookie jar + `Auth` + headers + OAuth cell,
origin-scoped), so it submits forms behind the same login the BFS workers use. Every evo request
still flows through `detect::harness` (send monopoly) and the `scope → method → destructive →
budget → rate` gate chain; form submission is default-deny behind `--evo-submit-forms`, and a
gate-denied submit is a NEUTRAL fitness outcome (never sent, never rewarded).

ESM outputs are folded into the frontier + surface at a **determinism barrier** (buffer → sort by
stable `page_url` → enqueue), so a fixed seed + canned responses ⇒ byte-identical surface. The
enriched surface is **additive** (`report::EvoProvenance`, `#[serde(default, skip_serializing_if)]`)
— evo-off output is byte-identical to pre-v3, and `detect::run_scan`/`CandidateExtractor` consume
the surface **unchanged** (the two-pass seam, ENGINE-04a). The payoff: the shipped XSS/IDOR
detectors find bugs on form/endpoint surface only reachable via an evolved sequence, with no
detector-engine changes.

### API learning (`discover`, with `--evo`)

`evo/api_model.rs` holds what a crawl learns: `ApiModel`, one `ApiOperation` for each origin, path template
and method. A `Shape` holds names, types and counts, with no place for a value. Three inputs reach it:

- **Scripts:** `jsanalyze/calls.rs` → `Discovered.calls` (in the child process too) → the worker's
  `PageLearned`.
- **JSON answers:** `crawl.rs::fetch_one` reads the shape of a 2xx JSON answer before the ladder runs.
- **Forms:** `form_call`, from the forms of each fetched page.

Every fetched page takes part, with or without a form, outside the determinism barrier: `crawl.rs::absorb`
merges on the coordinator, for in-scope addresses only, and merging does not depend on the order of the pages. At the end of the crawl `ApiModel::project` lists operations in
`AttackSurface.rest_operations`. No request is sent for any of this. An address that only writing calls
use is not queued as a read, unless the script may read it in a way that cannot be followed. `scan` reads `rest_operations` in `mass-assignment`, in the `--invariants`
rules and in `--openapi-spec` fusion (`protocol/openapi.rs`). Confirmation, links between calls, steering
by results and use in more detectors are planned. See the README for limits.

### Honest fidelity self-labelling (OUT-06)

Because the tool is **black-box** (no target DB / coverage), every evo run + evo-derived finding
self-labels fidelity at report emission (`report::SignalFidelity` / `EvoRunFidelity` /
`FindingFidelity`; computed in `AttackSurface::from_report` + `detect::run_scan`, the detectors
untouched): `submission: inferred` (proxy, never DB-confirmed), `state`/`surface: observed`, and
default-path `xss: structural` (re-parse injectability, not execution). When the opt-in Tier-5
sidecar (below) confirms real JS execution, the report layer promotes the run + finding to
`xss: execution` (`EvoProvenance::execution_xss` → `EvoRunFidelity`/`FindingFidelity`; detectors
still untouched). A **docs guard** (`tests/docs_guard.rs`) keeps shipped prose from restating the
paper's grey-box headline figures as ours (fireable, mirroring the send-monopoly control).

### Tier-5 browser sidecar — hybrid substrate (v3.0, opt-in)

`crawl --evo --sidecar` swaps the per-page ESM executor for `evo::SidecarExecutor`, which drives an
**out-of-process** `evocrawl-sidecar` worker (a real Chrome over CDP, `chromiumoxide`). The two are
a **physically-disjoint dependency graph** (the hybrid substrate, RT:MAJOR-9): the default
`evocrawl` core is a **musl** binary that links no browser and speaks only JSON-over-stdio to the
sidecar (`proto::` = the dep-free wire crate); the browser and its GNU/OpenSSL-adjacent deps live
**only** in the separate `evocrawl-sidecar` artifact. The sidecar implements the **same `Executor`
trait** as the default no-browser path, so the coordinator, fitness, determinism barrier, and
report plumbing are identical — it just returns faithful DOM-interaction outcomes, real
`MutationObserver` reveal edges, and **execution-confirmed XSS**. Egress crosses the sidecar's own
CDP `Fetch` interception (scope host allowlist → destructive-URL blocklist → POST/destructive
default-deny → per-host rate), built from the crawl scope and mirrored over `proto::WirePolicy`, so
the black-box + gated invariants hold across the wire. Spawn failure degrades gracefully to the
default executor (never a panic). The default binary graph is enforced browser/OpenSSL/`*-sys`-free
by `scripts/isolation-gate.sh` (`cargo tree` + `ldd`) with a fireable negative control.

## v4.0 — Durability & Deep Detection

v4 deepens detection and adds an off-by-default durable frontier, all under the same locked
invariants (single-static-musl default, send monopoly, black-box, deterministic tests).

- **Cross-object BOLA / object enumeration (`detect/idor.rs`)** — the v2 same-object IDOR pass is now
  a first pass; a second `cross_object_pass` enumerates sibling ids in a pure, RNG-free window
  `W(base)=base±1..k ∪ {1,2}` (`enum_window_ids`). Enumeration reads spend a **reserved `EnumBudget`**
  partition (`harness.rs`) distinct from the shared detect budget, so BOLA can never starve XSS /
  same-object IDOR; the new GET-only `Harness::replay_as_metered` is a sixth send entry point behind
  the identical five-gate chain. **Honesty contract**: High/Firm only when a third `--idor-userc-*`
  identity confirms the leak (userC ≉ reader) AND an enforcement witness (401/403 or an access-denied
  keyword) fired; without userC findings cap at Medium/Tentative and self-label the gap.
- **Multipart / file-upload egress** — `Form.enctype` + `Form::is_multipart()` (`surface.rs`),
  `Action::Upload` fill-genes fed by `UploadGen` (deterministic benign `esm_upload{n}.txt`), and
  `Harness::submit_form_multipart` (a new send site: identical gate chain, multipart-always-POST,
  Digest×multipart refused, boundary-free semantic repr for reproducible findings). reqwest gains the
  pure-Rust `multipart`+`mime_guess` deps only. Opt-in reuses `--evo-submit-forms`.
- **DOM-taint sidecar (opt-in Tier-5)** — a client-side source→sink flow surfaces as the **distinct
  `xss: taint` finding** (CWE-79), kept separate from `xss: structural`/`execution` (a marker flow,
  never server-truth execution; detection-only, not fed to fitness). The core mints seed-derived
  high-entropy markers per source (`TaintGen`), ships them over the browser-free `proto` wire
  (`taint_seed`/`taint_markers` → `taint_flows`); the sidecar `INIT_SCRIPT` hooks the DOM sinks
  (innerHTML/eval/setAttribute/script.src/location/…) and records a flow on a FULL marker match.
  `absorb` tiers findings Firm (flow+execution) / Tentative (flow-alone); JSON/NDJSON/SARIF emit the
  distinct label (`fidelity: dom-taint-marker`).
- **Deep DOM-XSS (v20, `dom-xss` + `sidecar`, opt-in)** — deepens the Tier-5 sidecar into a
  first-class client-side DOM-XSS capability across four axes, all behind the off-by-default `dom-xss`
  (core carriers) + `sidecar` (real-Chrome worker) features so the default musl binary + its dep-graph
  stay byte-unchanged (`nm` cfg-coverage over `firm_flow_count`/`gadget_firm_count`/`DOM_XSS_TAINT_SOURCES`;
  dep-graph sha unchanged; zero new crate). (1) A `dom-xss`-gated `w_dom` GA fitness term rewarding
  **Firm** DOM-XSS reveal — a per-run marker-flow delta PLUS a **per-candidate** gadget-execution delta
  (a gadget's Firm is its OWN oracle probe, decoupled from the per-run stamp; ✎RT-B1). (2) SPA/shadow
  reach: hash/history/pushState routes feed the frontier via in-page navigation through the ONE egress
  gate; open shadow/web-component sinks hooked, closed roots honestly `NotObserved`; event-driven
  bounded settle; a fresh incognito browser context per sequence (✎I-M5). (3) Gadget families, each
  with a real oracle + firing negative control: Trusted-Types-aware downgrade, DOM clobbering, and
  prototype pollution (a DISTINCT `dom: prototype-pollution-source` kind + a gadget-chain kind). (4)
  Higher-fidelity taint: char/substring **partial** flows (`WireTaintFlow.partial` ⇒ always Tentative,
  below-threshold NotObserved); sanitizer-bypass witnesses (`sanitizer_bypassed` ⇒ Firm ONLY on
  execution); a **non-leaking anchor** (`WireTaintMarker.anchor` = matched-span offset+length + a
  one-way digest token, NEVER the marker bytes — SEC-21 redaction test). The **two-axis §9.3 output**
  (OUT-22) renders the per-family CAPABILITY axis (`SidecarExecutor::capabilities()` → the P113
  `WireCapability{family,status,reason}` channel → `report::DomCapabilityRow`, e.g. `shadow-dom:
  NotObserved`, `settle: Degraded`) alongside the per-observation FIDELITY axis (`xss: taint`
  Firm/Tentative) across JSON/NDJSON/SARIF. The DOM `§9.3` rows are **feature-gated skip-if-empty
  carriers** — present ONLY when the sidecar observed them, so default output is byte-identical (a
  documented divergence from the always-present detect-family roster); `NotObserved ≠ NotPresent` (no
  enum variant, always rendered with a reason).
- **Resumable frontier — the `persist` feature** — entirely `#[cfg(feature="persist")]`-gated, so the
  default binary neither links redb nor changes its dependency graph. The seam is the `FrontierStore`
  trait (`NoopStore`/`RedbStore`, `persist.rs`); a checkpoint is one JSON blob in one redb
  `Durability::Immediate` write txn (crash-safe, never torn). Fail-open on corrupt file / stale
  `SCHEMA_VERSION` / mismatched `config_hash` (never mis-resumes a different run). The evo ChaCha
  `(seed, stream, word_pos)` is checkpointed so a resumed run continues the identical GA decision
  stream (`--persist`/`--resume`).
- **Banned-dependency-CLASS CI gate** — `scripts/banned-dep-gate.sh` extends `isolation-gate.sh` with
  the redb class: `cargo tree` asserts banned *classes* (redb / browser / OpenSSL-native-tls / any
  `*-sys`) are absent from the default musl graph (`mime`/`mime_guess`/`base64` allowlisted), with a
  `--negative-control` proving the gate fires on redb grafted via `--features persist`. The musl
  static-link/`ldd`/reproducible-artifact leg is CI-only.

## v5.0 — State-aware relational authorization

v5 turns v4's owner/peer/anonymous BOLA differential into a **state-aware relational-authz model**:
identities carry relation attributes, the target is pinned to a revision, control state is separated
from per-actor overlays, and the authorization matrix widens to three new §13.3 relation rows — all
under the **same locked invariants** (single-static-musl default, **no new crate**, send monopoly,
black-box only, deterministic tests). The whole milestone is pure-Rust code on the existing crates.

- **Relation model (`detect/relation.rs`)** — data-only `RelationAttrs { role: Option<RoleClass>,
  tenant: Option<TenantId>, lifecycle: Lifecycle }` attach to a harness `Identity` (defaulted `None`
  in all four constructors ⇒ **byte-identical v4** when absent). A pure, RNG-free
  `RelationClass::derive(subject, owner)` yields the 8 §13.3 rows verbatim + in order — `Owner,
  PeerSameTenant, CrossTenant, LowerRole, Anonymous, Privileged, Delegated, Revoked` — with
  precedence `Revoked > CrossTenant > LowerRole > PeerSameTenant`. **Conservative by construction:**
  no `CrossTenant` unless both tenants are known and differ; `LowerRole` only for the explicit
  `role == "low"` trial tag (never a role hierarchy); `Privileged`/`Delegated` are never auto-derived
  in v5. Serde on `RelationClass` is `#[cfg_attr(feature="persist", …)]`-gated so the default graph
  gains no serde edge. `CoverageStatus` + `RelationCoverage` are the honest per-relation coverage
  data model (below).
- **Target revision (`src/revision.rs`)** — a black-box `TargetRevision { revision_id,
  asset_fingerprints, schema_fingerprint, build_headers, deployment_id, first_seen, last_confirmed }`
  is pinned by a dedicated **seed-only** authenticated GET (`crawl::build_seed_revision`) BEFORE the
  crawl loop, and stamped on `AttackSurface`/`CrawlReport` (`#[serde(default)]`, output back-compat).
  The `revision_id` digest uses the SAME `DefaultHasher` machinery as `persist::config_hash` (no
  hashing crate); `--deployment-id`/`EVOCRAWL_DEPLOYMENT_ID` is **dominant** (digest over the id
  alone ⇒ deterministic regardless of auto signals). The `schema_fingerprint` is computed from the
  seed page's **own** links + form actions via the shipped route templating (NOT the post-crawl
  surface), so it is invariant to crawl depth; asset "fingerprints" are the resolved
  `[contenthash]` **path strings** (asset bodies are NEVER fetched/hashed). The per-request hot path
  (`fetch_one`/`WorkerOutput`/`absorb`/5-gate chain) stays **byte-identical** — the probe is a
  separate observation, not on the detect/evo send plane. **Drift on `--resume`:** `revision_id` is
  folded into `persist::config_hash`, so a drifted target reuses the shipped fail-open mismatch path
  (invalidate frontier/dedup/evo + re-crawl from seed, with the shipped warning) — no new persisted
  field. A redeploy that changes NO black-box signal AND supplies no `--deployment-id` is not detected
  as drift (correct under the black-box constraint; operators pass a fresh `--deployment-id` per
  deploy).
- **Control state vs actor overlay (`src/state.rs`)** — the milestone's **one** new semantic
  primitive. An actor-**independent** `ControlState { state_id, target_revision, route_class,
  structure_signature, client_class, workflow_phase, confidence }` is separated from a per-actor
  `ActorStateOverlay { state_id, principal, relation, role, tenant, visible_actions, visible_fields,
  observation_evidence }` that **layers over a shared `state_id`**. Collapse is **equality-only**:
  `state_id = DefaultHasher(target_revision, route_class, structure_signature, client_class)` keyed
  in a `HashMap` — never τ-fuzzy clustering (τ stays CONTENT-similarity only). `structure_signature`
  (the collapse key) is `idor::normalize → surface::canonical → template|name1,name2` keys,
  sorted/deduped/`\n`-joined. Two invariants are **impossible to violate by construction:**
  (1) `ActorStateOverlay::observe` takes the ControlState's `state_id` directly, so no actor-visible
  input can reach `state_id` ⇒ **over-splitting is structurally impossible**; (2) owner and peer
  observing the same page **share one `state_id`**, which is exactly what keeps the v4 BOLA
  differential sound (the only free variable is the actor). A coordinator-level `HashMap<u64,
  ControlState>` index is assigned at the `apply_esm_batch` barrier **after** the existing
  `sort_by(page_url)` (deterministic order) and round-trips through the persist `Checkpoint`
  (**`SCHEMA_VERSION` 1→2**; a v1 checkpoint fails open both via the load-time schema check and the
  `config_hash` fold). The new state types' serde is persist-gated ⇒ no default-graph serde edge.
- **Widened relational-authz matrix (`detect/idor.rs`)** — v4's `cross_object_pass` gains
  `classify_relations` (AFTER the peer loop), reusing the v4 differential machinery **verbatim**: the
  same owner+anon window reads, the same `reader_absent`/`looks_absent`/`all_mutually_similar`/
  `is_enforcement_signal`/τ guards, and the **same single reserved `EnumBudget` partition** (no new
  send path, no gate-chain change). A `with_relations(RelationTrials{cross_tenant, lower_role,
  revoked})` builder (v4's `with_cross_object` untouched) caps each class at ONE representative trial
  + ONE control. Each trial/control window is enumerated once (`replay_as_metered`) and classified in
  a **fixed** order:
  - **Cross-tenant isolation** (AUTHZ-01, CWE-639, SHIP) — `SECURITY_BOUNDARY_VIOLATION_VALIDATED`
    only on the full conjunction (a ctrlB2 tenant-noise-subtraction control + an enforcement witness
    + ≥2 tenant namespaces via `TENANT_RE` + trialB-sees / ctrlB2-doesn't). ctrlB2 absent ⇒ capped
    Medium/Tentative; globally-shared ⇒ suppressed; else `SUSPICIOUS_ACCESS_DIFFERENTIAL`.
  - **Read-only lower-privilege BFLA** (AUTHZ-02, CWE-285, SHIP) — the role-restriction witness is a
    SEPARATE bool fired **only** by trialLow's OWN in-window enforcement denials (never
    admin-always/same-role-denied, the phpBB dominant FP); no witness ⇒ suppress (open-by-design).
    High only with control + witness; else `SUSPICIOUS_ACCESS_DIFFERENTIAL`.
  - **Lifecycle / revoked** (AUTHZ-03, CWE-613, operator-gated) — **off by default** (default
    coverage `not-assessed`, never "clean"); requires a revoked identity + a revocation-took-effect
    control (revoked denied where anon is also denied), else `INCONCLUSIVE`; stale access ⇒
    `SUSPICIOUS_ACCESS_DIFFERENTIAL`.
  Finding classes ride the existing pipeline via `Finding.kind`
  (`security_boundary_violation_validated` | `suspicious_access_differential`); the relation axis,
  CWE, tenant-namespace count, witness state, and coverage note ride in `evidence` (no new `Finding`
  field).
- **Generalized honesty contract (hard)** — no `High/Firm` relation finding without its **matched
  control + enforcement witness**; absent a satisfied §13.7(3) generic boundary or a declared
  operator policy, the sound verdict is `SUSPICIOUS_ACCESS_DIFFERENTIAL` (a legitimate finding class,
  never a fabricated `POLICY_VIOLATION`); only that satisfied boundary or a declared policy may
  produce `SECURITY_BOUNDARY_VIOLATION_VALIDATED`/`POLICY_VIOLATION_VALIDATED`.
- **Honest 8-row coverage table (OUT-08)** — `IdorDetector::coverage_status()` returns the complete
  §13.3 8-row set in fixed order, threaded onto `ScanReport` via a serde-default `coverage:
  Vec<RelationCoverage>` field and a `Detector::coverage()` trait method (default empty; IdorDetector
  overrides). Rendered in **JSON** (nested array), **NDJSON** (`kind:"coverage"` record per row), and
  **SARIF 2.1.0** (`runs[0].properties["evocrawl/coverage"]`, pure `serde_json`). **Exactly 8 rows**
  appear in every format; `Privileged`+`Delegated` = `v5_not_assessed`; a non-exercised **applicable**
  relation is reported as `capability_unavailable`, **never silently omitted**. `RelationCoverage`
  uses a MANUAL `Serialize`/`Deserialize` to stable snake_case labels, leaving `RelationClass`'s
  persist-gated serde untouched. Default output (no v5 identities / xss-only) stays byte-identical
  (skip-if-empty).
- **New CLI surface** — `scan` gains per-identity relation attrs `--role`/`--tenant`/`--lifecycle`
  (owner, the tenant reference frame), `--idor-role/-tenant/-lifecycle` + `--idor-userc-role/-tenant/
  -lifecycle`, and the widened-matrix trial/control identities `--idor-trialb-*` / `--idor-ctrlb2-*`
  (cross-tenant), `--idor-triallow-*` / `--idor-ctrllow2-*` (BFLA), and `--revoked-*` (lifecycle,
  lifecycle forced `Revoked`) — each carrying the full auth-material family (`-auth-bearer`/
  `-auth-basic`/`-api-key`/`-cookies`/`-cookies-json`/`-headers-file`) plus `-role`/`-tenant`/
  `-lifecycle` where applicable. `crawl` gains `--deployment-id` (+ `EVOCRAWL_DEPLOYMENT_ID`). All
  reuse `build_scan_identity`/`build_relation_attrs`; the reserved `EnumBudget` defaults to 2×
  `budget_max` when relations are configured (byte-identical v4 otherwise).
- **Send-monopoly still holds** — every new relation read funnels through `Harness::replay_as_metered`
  and the unchanged `scope → method → destructive → budget → rate` gate chain; the fireable
  `review03_send_monopoly_no_direct_reqwest_in_detect` source-scan (recursive + control-aware, FIRES
  under `--features test-bypass`) covers the widened matrix. `tests/sec06_isolation.rs` proves each
  new identity is origin-scoped (credentials attach only to the seed origin; the `OriginScopedJar`
  never serves cookies cross-origin). The module-scoped SMTC `send-monopoly` spec runs but its Rust
  sink resolver still yields 0 matches (the carried v4 limitation) — the **cargo source-scan is the
  load-bearing gate**.

**Honest fidelity + limits (v5).** The default no-browser path remains a **black-box approximation**:
relation/state/revision signals are observed externally (never target instrumentation);
operator-supplied tenant/role/revoked credentials + `--deployment-id` are **configuration, not
instrumentation**. Opt-in sidecar fidelity (real execution / DOM taint) is unchanged from v4. The
musl static-**link** + `ldd`-clean + reproducible-artifact release legs remain **CI-only** (the
`x86_64-linux-musl` toolchain is absent on the dev host); the `cargo tree` triple-selection +
banned-dep-class gate + its firing negative control run anywhere. Over-engineering (belief-state IR,
dependency hypergraph, resource lineage, Pareto/QD archive, a `SessionGeneration` struct) stays
**DEFERRED** with explicit earning triggers — one primitive at a time.

## v6.0 — Protocol reconstruction

Protocol-aware reach: recover + (read-only, gated) exercise REST/OpenAPI, GraphQL, and WebSocket
surface behind the SAME one-chokepoint send discipline, with an honest capability registry. Every v6
line is `#[cfg(feature="proto"|"proto-*")]`-gated, so the default single-static-musl binary compiles
and links NONE of it — default dep-graph + codegen + output byte-unchanged (RT:B2; default
`cargo tree -e no-dev` sha256 == the v5 baseline).

- **Uniform adapter seam (`protocol/mod.rs`, §9.2)** — one `ProtocolAdapter` trait (`capability_id`
  + `report_capability` + the 8 §9.2 methods `discover`/`import`/`normalize`/`synthesize`/`execute`/
  `mutate`/`correlate`). Recovery/parse/synthesis are PURE; only `execute` performs I/O, and ONLY by
  calling a sanctioned `Harness` door — no adapter opens its own client. The whole `protocol` tree is
  behind the internal umbrella feature `proto` (enabled iff any `proto-*` adapter is).
- **OpenAPI/REST (`protocol/openapi.rs`, §9.4)** — `import_spec` (oas3, JSON+YAML) + `recover_from_
  surface` (JS-callsite/route-template), §9.1 evidence-fusion, deterministic order (sorted by
  `(path, method)`). Recovered concrete GETs fold into the surface + existing detectors; mutating ops
  are `POLICY_BLOCKED` (never auto-fired). `RestOperation` surface type.
- **GraphQL (`protocol/graphql.rs`, §9.5)** — introspection import (roll-your-own serde, no new
  crate) + a §9.5 fallback ladder (observed/embedded/validation-error) under a RESERVED `EnumBudget`
  that never touches the detect budget. Queries are exercised through the read-classified JSON door;
  mutations/subscriptions are `POLICY_BLOCKED`. Schema-existence and operation-reachability stay
  DISTINCT (never collapsed into an authz verdict). `GraphQlOperation` surface type.
- **WebSocket (`protocol/ws.rs`, WS-01/02/SEND-03)** — the first non-reqwest-shaped egress. Discovery
  happens during the crawl: the always-on jstier2 static pass (`jsanalyze.rs`) recovers
  `new WebSocket(...)` callsites + bare `ws://`/`wss://` literals, and (under `jstier4_qjs`) the qjs
  recorder captures dynamic `new WebSocket(...)` — both into a dedicated `proto`-gated `ws` channel
  (bypassing the http-only `normalize`, which drops non-http schemes) that folds into
  `AttackSurface.ws_endpoints`. `WsAdapter` recovers those (`discover_from_surface`), normalizes
  observed frames (envelope json/socketio/stomp/raw + correlation-id), and exercises via the gated
  door. `WsEndpoint`/`WsMessage` surface types.
- **Gated harness doors (`detect/harness.rs`)** — `inject_json`/`inject_json_read`(+`_metered`) (JSON
  body via `.body()`+header, no reqwest `json` feature; the read door skips ONLY the destructive-
  METHOD gate for caller-classified read POSTs, keeping scope/destructive-URL/budget/rate) and
  `ws_send` (upgrades the EXISTING reqwest client via `reqwest-websocket` `.upgrade()` → inherits the
  process ring TLS provider + the origin-scoped jar; full gate chain scope→destructive→destructive-
  URL→budget→rate; bounded deterministic read window `MAX_WS_MESSAGES × WS_READ_WINDOW` + clean
  close). A WS frame is write-ish egress ⇒ `ws_send` requires `allow_destructive`.
  `AuthContext::decorate_for_upgrade` attaches scoped credentials ONLY same-origin (a cross-origin
  ws/wss upgrade carries no creds, SEC-07).
- **Honest §9.3 capability registry (`protocol/capability.rs`)** — a 7-status lattice
  (`Supported`/`DiscoveryOnly`/`Degraded`/`PolicyBlocked`/`Unavailable`/`NotObserved`/`Unassessed`)
  with deliberately NO `NotPresent` variant: absence-of-evidence is `NotObserved`, a first-class row,
  never a silent omission. `protocol::adapter_capability_table()` returns the COMPLETE table for all
  six adapters (the v6 three + the v10 three, appended in order) regardless of feature combo — a
  feature-disabled adapter reports `Unavailable`
  (present). Rendered like the v5 coverage table: JSON (serde), NDJSON (`kind:"adapter_capability"`),
  SARIF (`runs[0].properties["evocrawl/adapter_capabilities"]`); recovered operations ride
  `kind:"rest_operation"`/`"graphql_operation"`/`"ws_endpoint"` NDJSON records.
- **Send-monopoly extended (§9.2, `tests/sec_regression.rs`)** — the source-scan now covers
  `src/protocol/**` (reqwest + the WS-client tokens `.upgrade(`/`into_websocket`/`tungstenite`/
  `connect_async`), with a per-adapter `#[cfg(feature="test-bypass")]` `_bypass_direct_send` control
  that FIRES the scan on a deliberate bypass. Each `proto-*` graph is banned-dep-class-clean (ring,
  no aws-lc-sys, no `*-sys`).

**Honest fidelity + limits (v6).** WS/GraphQL/REST recovery is behind opt-in features; the default
binary is byte-unchanged. Message-mutation campaigns, subscription fuzzing, and binary/protobuf WS
frames are anti-features (deferred → v7). The musl static-link/ldd/reproducible-byte-hash legs remain
CI-only; the `cargo tree` + banned-dep-class gate runs anywhere.

## v7.0 — Injection oracle suite

Seven in-band, black-box **injection oracles** on the v2 detect engine + v6 protocol surface, behind
ONE off-by-default, **dep-free** feature `inject`. Every v7 line is `#[cfg(feature="inject")]`- (or
`cfg(any(proto,inject))`-) gated with zero un-gated lines, so the default single-static-musl binary
compiles and links NONE of it — default dep-graph + codegen + output byte-unchanged, proven **locally**
by the cfg-coverage gate (default rlib has no `inject`-only symbols) + `cargo tree` (zero new crates).

- **Shared substrate (`detect/inject/`)** — `budget.rs` (per-family reserved `EnumBudget` partitions,
  no cross-family/XSS/IDOR starvation), `coverage.rs` (`FamilyCoverage` — the per-family §9.3 honesty
  row, manual snake_case serde, NEVER the authz `CoverageStatus`), `differential.rs` (the
  stability-baseline + three-way differential wrapping `idor::{normalize,similarity}`), `synth.rs`
  (the `all(inject,proto)` protocol-candidate synthesis + honest per-plane coverage — `Unavailable`
  without `proto`), `reserved.rs` (the reserved family names). The §9.3 `CapabilityStatus` lattice was
  **relocated** `protocol/capability.rs` → `capability.rs` under `cfg(any(proto,inject))` so it
  compiles in an `inject`-only build; `protocol` re-exports it unchanged (wire-byte-identical, golden-
  tested).
- **Seven family Detectors** (`detect/{ssti,cmdi,open_redirect,path_traversal,sqli,nosqli,header_injection}.rs`),
  each a pure additive `Detector` reusing the shipped canary (`xss.rs`) / differential (`idor.rs`)
  disciplines: `ssti` (CWE-1336, arithmetic materialization), `cmdi` (CWE-78, reflected output — ships
  `Degraded`, blind → v8), `open-redirect` (CWE-601, off-origin `Location`/meta-refresh; JS-nav
  `DiscoveryOnly`), `path-traversal` (CWE-22, line-anchored known-file signature; **detector-local**
  candidate widening — `CandidateExtractor` byte-frozen, [RT:B2]), `sqli` (CWE-89, differential
  error-fingerprint + boolean; time-based → v8), `nosqli` (CWE-943, operator-injection differential),
  `host-injection`/`header-injection` (CWE-644/113, host reflection + CRLF split; ships `Degraded`).
- **One new locus, existing doors** — `Locus::Header{name}` + a `build_request` header arm reuse the
  EXISTING `send()` door (no new harness method, zero new send tokens); every probe still funnels
  through the one `scope → method → destructive → budget → rate` chokepoint (send-monopoly holds —
  `review03` recursive scan + SMTC spec, fireable under `test-bypass`). Read-safe only: no destructive/
  mutating payloads, no blind/OOB (SSRF/OOB-XXE/RFI/time-based → v8's opt-in OAST).
- **Honest per-family output (OUT-10, `detect/mod.rs` + `sarif.rs`)** — `run_scan` threads each
  family's honest `FamilyCoverage` row onto the `ScanReport` (default trait impl empty ⇒ XSS/IDOR
  untouched) plus the four protocol injection planes (`Unavailable` without `proto`). Rendered in every
  format: JSON (`family_coverage`), NDJSON (`kind:"family_coverage"`), SARIF
  (`runs[0].properties["evocrawl/family_coverage"]`). A never-fired-but-applicable family is
  `not_observed` (never omitted, never "clean"); the SARIF rule is auto-derived from `kind`+`cwe`
  (`sarif::rule_for`). `--scan ssti,sqli,…` narrows the set; compiling `inject` runs all seven.

**Feature interaction ([RT:M5]).** `inject`-on / `proto`-off reaches only HTTP query/form/path loci;
the JSON-body/REST/GraphQL/WS planes render `Unavailable` (feature absent) — honest, never omitted.
`--features inject,proto` reaches the v6-recovered protocol surface. `--features inject` adds ZERO
crates; banned-dep-class gate clean on both `--features inject` and `--features inject,proto`.

## v8.0 — OAST & blind/out-of-band injection

The blind + out-of-band families the v7 in-band oracles deferred, behind OFF-by-default features
(`oast` ⊃ `inject`; `oast-interactsh`; `oast-listener`). Every v8 line is `#[cfg(feature="oast")]`-
gated with zero un-gated lines, so the default single-static-musl binary compiles/links NONE of it —
dep-graph + codegen + output byte-unchanged, proven **locally** by the cfg-coverage gate + `cargo tree`
(`Cargo.lock` unchanged). Crypto (`rsa`/`aes`/`ctr`) enters ONLY under `oast-interactsh`, never the
default graph.

- **Two confirmation shapes** — **time-based** (`detect/blind_time.rs`: in-loop wall-clock differential
  via the injectable `oast::clock::Clock` + the pinned statistical contract in `oast::timing`; no
  collaborator, no crypto) and **out-of-band callback** (`detect/blind_oob.rs`: the generic
  `OobDetector` mints a token, plants a read-safe token-carrying probe THROUGH the harness, records a
  `PendingProbe`, returns `Ok(vec![])`; after the scan `oast::drain::drain_and_correlate` polls the
  collaborator and correlates by exact token — deferred confirmation, `run_scan` byte-identical).
- **Families** — `sqli-blind-time` (89), `cmdi-blind-time` (78), `sqli-blind-oob` (89),
  `cmdi-blind-oob` (78), `ssrf` (918), `xxe-oob` (611), `rfi` (98). OOB confidence set at correlation
  (`ssrf`, `xxe-oob` and `rfi` use `ConfidenceRule::ByProtocol`: HTTP⇒Firm, DNS-only⇒Tentative; `sqli-blind-oob` and `cmdi-blind-oob` are Firm by a fixed rule). Read-safe corpus only.
- **Collaborator (`src/oast/`)** — `Collaborator` trait + `InteractshClient` (origin-locked outbound
  polling; the ONE audited send-monopoly carve-out — its own `reqwest` is confined to `interactsh.rs`)
  + `LocalCollaborator` (opt-in capture-only DNS/HTTP listener) + `MockCollaborator` (net-free tests).
- **One new locus, existing doors** — `#[cfg(oast)] Locus::XmlBody{base}` + a `build_request` POST-XML
  arm reuse the EXISTING `send()` door (no new harness method/token). `xxe-oob` is a POST ⇒ method-
  gated: fires only under `--allow-destructive` (**no read-classified bypass** — the chokepoint is
  extended, never bypassed); without it the family reports honest `PolicyBlocked`.
- **Send-monopoly** — probe egress unchanged (`detect`/`evo` source-scan + SMTC spec, fireable under
  `test-bypass`); the `src/oast/` carve-out has its own dedicated source-scan gate (`oast_send_monopoly`,
  also `test-bypass`-fireable) confining HTTP-client tokens to `interactsh.rs`.
- **Honest coverage ([RT:M5], `oast::drain`)** — canonical mapping: no reachable collaborator ⇒
  `Unavailable`; planted-no-callback ⇒ `NotObserved`; correlated hit ⇒ `Supported`; policy-disabled
  probe ⇒ `PolicyBlocked`; never omitted, never a false clean. Same `family_coverage` rendering + `kind`
  +`cwe`-derived SARIF rule as v7.

## v9.0 — Auth & session-integrity families

Six in-band, black-box **auth/session oracles** on the v2 detect engine + v6 protocol surface + the
shipped form-login flow + the v5 relational identities, behind ONE off-by-default feature `authvuln`
(`= ["inject","proto","dep:base64","dep:cookie","dep:sha2","dep:ring"]`). Every v9 line is
`#[cfg(feature="authvuln")]`-gated with zero un-gated lines, so the default single-static-musl binary
compiles/links NONE of it — dep-graph + codegen + output byte-unchanged, proven **locally** by the
cfg-coverage gate (`tests/authvuln_cfg_coverage.rs`) + `cargo tree` (the optional crates are ALL already
resolved via the shipped deps ⇒ **zero new crate in any graph**; `Cargo.lock` gains only the direct-edge
records for `cookie`/`ring`).

- **Shared substrate (`detect/authvuln/`)** — `budget.rs` (six per-family reserved `EnumBudget`
  partitions, SEPARATE from the inject/oast sets ⇒ no cross-suite starvation), `coverage.rs` (re-exports
  `FamilyCoverage` + the canonical AUTHVULN-03 `honest_status` mapping), `reserved.rs` (the honest
  `NotObserved` `ReservedAuthvulnDetector` pattern — now empty, all six families implemented), `mod.rs`
  (the `_authvuln_bypass_direct_send` grandchild send-monopoly control). Because `authvuln` pulls
  `proto`+`inject`, `Locus::JsonBody`/`inject_json` + `Locus::Header` are already active — no
  exhaustive-match widening ([RT:locus]).
- **Six family Detectors** (`detect/authvuln/{cors,csrf,session_fixation,oauth,jwt,mass_assignment}.rs`):
  `cors` (CWE-942, reflected-Origin + ACAC-gated severity, random-label FP guard), `csrf` (CWE-352,
  structural missing-token over `surface.forms[]` + observed-cookie SameSite/Secure via the `cookie`
  crate; active replay PolicyBlocked), `session-fixation` (CWE-384, pre/post-auth session-cookie
  rotation diff via the `login::session_fixation_probe` seam), `oauth` (CWE-601/1275, off-origin
  `redirect_uri` under `redirect::Policy::none()` + observational flow-integrity), `jwt` (CWE-347,
  zero-crypto alg:none/unverified-sig differential via an auth-suppressed identity + `ring::hmac`
  offline weak-secret crack; the design-fork default is `ring`, no new crate), `mass-assignment`
  (CWE-915, method-gated extra-field write + persistence-readback effect witness).
- **One plumbing change (`detect/harness.rs::retain_headers`, [RT:hdr])** — a WHOLE-const cfg swap adds
  the CORS response headers (`ACAO`/`ACAC`/`Vary`) to the retained set ONLY under `authvuln`; the default
  retained set is byte-unchanged (behavior-tested both ways). Plus a cfg-gated `baseline_bearer_token()`
  accessor on `AuthContext`/`Identity` handing the JWT oracle the raw baseline token IN-PROCESS ONLY
  ([RT:jwt-token], SEC-02 — never emitted).
- **Send-monopoly** — all six live under `src/detect/authvuln/`, inside the existing `detect::` scope, so
  the recursive `review03` source-scan covers them **by construction** (zero scan edits, [RT:sec-verified]);
  the `_authvuln_bypass_direct_send` control proves grandchild coverage (fires under `test-bypass`).
- **Honest coverage + output ([RT:M5])** — each family reports a `FamilyCoverage` row (Unavailable /
  Degraded / PolicyBlocked / NotObserved / Supported) rendered in every format; the SARIF rule is
  auto-derived from `kind`+`cwe` (`sarif::rule_for`, no edits). **SEC-02 hard**: no baseline/forged token,
  session cookie, or cracked secret ever reaches a finding/log.

## v10.0 — New protocol families

Three new `ProtocolAdapter`s over the v6 §9.2 contract — **SOAP/WSDL**, **gRPC-Web**, **AsyncAPI** —
each behind its own off-by-default feature (`proto-soap` / `proto-grpcweb` / `proto-asyncapi` ⊃ the
internal `proto` umbrella). Every v10 line in an always-compiled file is wholly `#[cfg]`-gated, so the
default single-static-musl binary compiles/links NONE of it — dep-graph + codegen byte-unchanged,
proven locally by the `nm` cfg-coverage gate (`tests/v10_cfg_coverage.rs`) + `cargo tree -e no-dev`
(the default graph carries neither `quick-xml` nor `serde_norway`). The milestone adds exactly two
crates: `quick-xml` (proto-soap) and `serde_norway` (proto-asyncapi); the banned-dep-class matrix
(`tests/banned_dep_gate.rs`) runs over each family graph + the combined graph with a firing negative
control + the explicit `serde_yaml|serde_yml|libxml` name-grep.

- **SOAP/WSDL (`protocol/soap.rs`, SOAP-01/02, SEC-11)** — `import_wsdl` (1.1 + 2.0 shapes, namespace-
  agnostic on local names, deterministic name-sorted) over `quick-xml` configured **XXE-safe by
  construction** (entities/DTDs never resolved — CWE-611/776); `recover_from_surface` for observed
  `?wsdl`/`.asmx`/`.svc` signals (`DiscoveryOnly`); `enrich_surface` fetches the operator
  `--soap-wsdl` doc + observed candidates through the gated `Harness::observe` read door; `exercise`
  synthesizes a SOAP 1.1/1.2 envelope through the shared `Locus::ProtoBody` door (`Harness::
  inject_proto`, destructive-gated POST); SOAP faults (HTTP 500 + `<soap:Fault>`) normalize honestly.
- **gRPC-Web (`protocol/grpcweb.rs`, GRPCWEB-01/02)** — schema-free `/pkg.Service/Method` discovery
  (dotted-service + leading-upper heuristic); a hand-rolled **bounds-checked, panic-free** 5-byte
  frame codec (`encode_text_frame`/`parse_frames`, `-text` FORCED — [RT:grpcweb-binary]); grpc-status
  from the trailer frame OR the retained `grpc-status`/`grpc-message` headers (whole-const
  `retain_headers` cfg combos — [RT:grpcweb-status]). Design fork ([FORK:grpcweb-crate], co-driver):
  **no protobuf crate** — fields never decoded, so descriptor `import`/reflection report honest
  `Degraded`; `exercise` via `inject_proto` (`application/grpc-web-text` + `x-grpc-web`,
  destructive-gated).
- **AsyncAPI (`protocol/asyncapi.rs`, ASYNCAPI-01/02)** — imports 3.0 (`operations`/send-receive +
  `$ref` resolution) AND 2.6 (`publish`/`subscribe`); JSON via `serde_json`, YAML via `serde_norway`
  ([RT:asyncapi-yaml]). `enrich_surface` folds ws/wss channels into `ws_endpoints` (deduped against
  the v6 WS adapter) + http channels into `discovered_endpoints`; `exercise` reuses the shipped
  `Harness::ws_send` door (proto-asyncapi pulls proto-ws). **Honest per-binding coverage**: ws =
  `DiscoveryOnly`, Kafka/MQTT/AMQP/NATS = first-class `Unavailable` (no broker transport in a
  black-box crawler — never a faked reach), HTTP-streaming/SSE = `Degraded`. `correlate` emits a
  producer→consumer `EffectLink` for a both-directions channel (DEPS-01). CLI: `--asyncapi-doc`.
- **Generic `Locus::ProtoBody` door ([RT:door], P60)** — ONE cfg-gated locus arm + `Harness::
  inject_proto` serving BOTH SOAP (`text/xml`|`application/soap+xml`) and gRPC-Web
  (`application/grpc-web-text`), header allowlist enforced at construction (only `SOAPAction` /
  `x-grpc-web`); the full gate chain (scope → method → destructive → budget → rate) is inherited.
- **Honest output (OUT-13, [RT:unassessed], [FLAG:findings])** — `adapter_capability_table()` lists
  ALL SIX families in deterministic order (openapi → graphql → websocket → soap → grpcweb → asyncapi),
  a feature-disabled adapter reporting `Unavailable` (present, never silently omitted); the full
  7-status lattice — including `Unassessed` ("budget/reachability prevented assessment") — renders
  in JSON / NDJSON (`kind:"adapter_capability"`) / SARIF (`runs[0].properties["evocrawl/
  adapter_capabilities"]`). **The adapters emit NO findings** ([FLAG:findings], confirmed at close):
  recovery is never itself an authz finding (the GraphQL stance) — an exposed WSDL / reachable
  gRPC-Web method / discovered broker channel is *surface*, not a vulnerability — so no new finding
  kinds/CWEs ride the SARIF `rule_for` auto-derivation; authz verdicts stay with the shipped
  detectors. Mutation/message-fuzzing stays `PolicyBlocked` in every adapter's `report_capability`.
- **Send-monopoly + parse safety (SEC-12, [RT:scan-token])** — the `src/protocol/**` source-scan
  covers the three new adapters by construction (required-file set) and the token set now ALSO bans
  the bespoke-client shapes (`hyper` / ` h2` / `TcpStream` / `std::net`) a hand-rolled client would
  need; each adapter ships a `#[cfg(feature="test-bypass")]` `_bypass_direct_send` control the scan
  catches per-file (FIRES under `--features test-bypass`). A cross-family parse-safety suite
  (`tests/v10_parse_safety.rs`) feeds hostile target-supplied bytes (entity-bomb/garbage WSDL,
  oversized/truncated/garbage gRPC-Web frames, malformed/deep/huge AsyncAPI docs) to every import/
  parse path: no panic, bounded output, and no egress (the parse paths are pure by construction).

**Honest fidelity + limits (v10).** Body-level injection INTO a SOAP envelope / protobuf field is
NOT wired into detection in v10 ([RT:detect-fold]) — the honest value is new reachable *surface* +
honest coverage, not new deep-injection loci (`mutate` → `PolicyBlocked`, a future family). gRPC-Web
reflection (bidirectional-streaming) is honestly `Degraded`. Broker bindings are unreachable by
construction. The musl static-link/ldd/reproducible-byte-hash legs remain CI-only.

## v11.0 — Typed-invariant business-logic families

Four **black-box** typed-invariant oracles under ONE off-by-default feature —
`bizlogic = ["inject","proto","proto-openapi","proto-soap"]` (feature-composition only, **zero new
crates** — `oas3`/`quick-xml` already optional under proto-openapi/proto-soap). Every v11 line in an
always-compiled file is wholly `#[cfg(feature="bizlogic")]`-gated, so the default single-static-musl
binary compiles/links NONE of it — proven locally by the `nm` cfg-coverage gate
(`tests/bizlogic_cfg_coverage.rs`) + `cargo tree -e no-dev` (the default graph is byte-identical to
v10). The whole `src/detect/bizlogic/**` tree lives inside the `detect::` send-monopoly scope.

- **Shared substrate (`detect/bizlogic/`)** — `budget.rs` (a SEPARATE `FamilyBudgets` struct with
  four per-family `EnumBudget` probe partitions + a reserved `witnesses` partition each, so the v7/v9
  budget lists stay byte-unchanged + bizlogic witness readbacks can never starve the shipped
  XSS/IDOR/injection/authvuln oracles — [RT:observe-budget-free] option-2 call-site rate-limiting
  through the EXISTING `Harness::observe`, no new door); `coverage.rs` (re-exports the shipped
  `FamilyCoverage` row + delegates `honest_status` to the ONE shared impl at `capability.rs`);
  `reserved.rs` (the family-name constants; after P68 `reserved_detectors()` returns EMPTY — all four
  families are real oracles).
- **The probe engine (`probe.rs`, P67)** — `differential_probe`: the 4-way acceptance matrix
  (accepted-both/rejected-both/error-both ⇒ Silence) + the sentinel-asymmetry guard (two DISTINCT
  breach values echoing identically ⇒ coerced/clamped, suppress), composed over the EXISTING
  `Harness::inject` door + the shipped v7 stability discipline. No new `Locus`, no new Harness door.
- **Sourcing (`invariants.rs`, P66, BIZLOGIC-01/02/03/08)** — `--invariants <path>` JSON declarations
  + OpenAPI facet threading (`minimum`/`maximum`/`exclusive_minimum`/`exclusive_maximum`/
  `multiple_of`/`enum_values`/`required`/`pattern` via the `oas3` Rust field names) + SOAP/WSDL XSD
  `xs:restriction` extraction (the 4-level operation→message→part→element join for WSDL 1.1 + 2.0 via
  the XXE-safe `quick-xml` reader). **Anti-inference type-level guard**: trace-inferred/Daikon-style
  constraints are non-constructible as probe targets (a firing test proves it); neither source ⇒
  `Unavailable`, never a false clean.
- **`dec.rs` (P67, BIZLOGIC-05)** — the hand-rolled exact-decimal comparator (sign/digits/scale
  compare+add, ~150–250 lines; never f64; `arbitrary_precision` ABSENT and stays out). Integer
  boundary probes are textual i128-exact.
- **Four real oracles (P67/P68)** — `numeric_bounds.rs` (BIZLOGIC-04, CWE-1284: out-of-bounds value
  accepted); `non_negative.rs` (BIZLOGIC-05, CWE-681: negative accepted where non-negative required —
  sign-conversion; exact-decimal); `enum_role.rs` (BIZLOGIC-06, CWE-20: out-of-enum accepted + the v5
  identity differential for role-gated, single-identity ⇒ Degraded); `cross_field.rs` (BIZLOGIC-07,
  CWE-20: solver-free declaration-driven typed-AST eval over the request body skeleton, i128-exact;
  unparseable ⇒ Unavailable).
- **Honest output (OUT-14)** — the four finding kinds (`numeric-bounds-violation`/
  `non-negative-violation`/`enum-or-role-violation`/`cross-field-violation`) + per-family coverage
  render across JSON/NDJSON/SARIF; CWE-20/1284/681 (**never CWE-840**); acceptance-only ⇒
  Tentative/Degraded (no Firm without the destructive-gated readback — v11.x). The coverage table
  renders every §9.3 status incl. `PolicyBlocked` (money-moving) + `Unassessed` (budget cap), never
  silently omitted. SARIF derives generically from `Finding.kind`+`cwe` (shipped `rule_for`, zero
  edits).
- **Safety + determinism (SEC-13, BUILD-22)** — deterministic self-identifying sentinels (fixed
  exact values + `AtomicUsize` counter; never RNG-derived, never captured secrets/PII); no
  captured token/secret/PII leaks into findings/logs (SEC-02 hygiene tests); money-moving endpoints
  stay `PolicyBlocked` unless user-declared (declaration-as-consent); the path-aware
  `sec_regression.rs` tripwire covers `bizlogic/**` by relative path + the per-module
  `_bizlogic_bypass_direct_send` control FIRES under `--features test-bypass` (dedicated
  `tests/bizlogic_send_monopoly.rs` grandchild proof). Net-free in-process fixture tests throughout.

**Honest fidelity + limits (v11).** Acceptance-only is the shipped default (Tentative/Degraded); the
Firm persistence-readback witness is deferred to v11.x behind `--allow-destructive` + cleanup.
Workflow bypass / source-to-sink chains / race-TOCTOU are explicitly OUT (co-driver scope lock). The
musl static-link/ldd/reproducible-byte-hash legs remain CI-only.

## v12.0 — Multi-step business-logic families

Two **state-aware** black-box families under ONE off-by-default feature —
`multistep = ["bizlogic","authvuln"]` (feature-composition only, **zero new dep declarations** —
the resolved graph is the union of the already-shipped `bizlogic` + `authvuln` graphs, which itself
uses only optional crates already in `Cargo.lock`). Every v12 line in an always-compiled file is
wholly `#[cfg(feature="multistep")]`-gated, so the default single-static-musl binary compiles/links
NONE of it — proven locally by the `nm` cfg-coverage gate (`tests/multistep_cfg_coverage.rs`) +
`cargo tree -e no-dev` (the default graph is byte-identical to v11). The whole
`src/detect/multistep/**` tree lives inside the `detect::` send-monopoly scope.

- **Shared substrate (`detect/multistep/`)** — `budget.rs` (a SEPARATE `FamilyBudgets` struct with
  six per-family `EnumBudget` probe partitions + a reserved `witnesses` partition each, so the v7/v9/v11
  budget lists stay byte-unchanged + multistep witness readbacks can never starve the shipped
  XSS/IDOR/injection/authvuln/bizlogic oracles — call-site rate-limiting through the EXISTING
  `Harness::observe`, no new door); `coverage.rs` (re-exports the shipped `FamilyCoverage` row + delegates
  `honest_status` to the ONE shared impl at `capability.rs`); `reserved.rs` (the family-name constants +
  the `TaintChainRegistry` + `drain_and_correlate_chains`; after P72 `reserved_detectors()` returns
  EMPTY — all six families are real oracles); `flows.rs` (the `--flows <path>` JSON parser, validating
  `sink_class` against the 5 known chain classes and `FlowSource` against Declared|SpecDerived).
- **`Harness::replay_flow` (P70, MULTISTEP-02)** — a NEW ORCHESTRATOR METHOD (auth-transition-only)
  that routes a GET-login-page read followed by a POST-credential submission through the EXISTING
  `inject_as_gated` gate chain (scope → method → destructive → budget → rate). It is NOT a new
  send-class, NOT a widening of `inject_json_read`, and NOT a general privileged-step driver; it
  establishes the pre-probe session state so the workflow-bypass oracle can use the baseline
  authenticated identity through the existing `inject`/`inject_json`/`inject_proto` doors.
- **`TaintChainRegistry` (P70, MULTISTEP-05)** — a SYNCHRONOUS sibling to `oast/pending.rs`:
  `DashMap<String, PendingChain>` + `take`-on-correlate dedup. It does NOT reuse `MintedToken` (which
  carries a callback host for OOB) nor `drain_and_correlate` (which is async + Collaborator-polled).
  The `ChainToken` carries ONLY a marker; the later sink observation is a synchronous
  `Harness::observe` supplied by the caller.
- **Workflow-bypass oracle (`workflow.rs`, P71, MULTISTEP-03/04/07)** — effect-witnessed detection of
  step-SKIP (CWE-841), step-REPLAY (CWE-837 Single Unique Action), and step-REORDER (CWE-841) over
  user-declared `--flows` step orderings. Acceptance-only ⇒ Tentative; readback-without-effect ⇒
  Degraded; readback-with-effect (marker surfaces in the witness URL) ⇒ Firm. Mutating probes are
  method-gated ⇒ `PolicyBlocked` without `--allow-destructive`.
- **Source-to-sink chain oracle (`chain.rs`, P72, MULTISTEP-05/06)** — `ChainDetector` parameterized
  by `ChainClass` (SQLi/cmdi/SSRF/redirect/authz). Plants a run-scoped unguessable `TaintGen` sentinel
  at a source endpoint via the EXISTING `Harness::inject`, records it in the registry, observes the
  sink via `Harness::observe`, and correlates. Reflection-only ⇒ Degraded; per-sink execution witness
  (DBMS error / arithmetic canary / HTTP callback / off-origin Location / privilege boundary) ⇒ Firm.
  Mutating-source plants are method-gated ⇒ `PolicyBlocked` without `--allow-destructive`. `chain-xss`
  is NOT a finding kind — the v2 `xss.rs` detector owns stored-XSS (CWE-79); the chain registry's
  XSS-class correlation is an internal delegation only.
- **Honest output (OUT-15)** — the 8 finding kinds (`workflow-step-skip`/`workflow-step-replay`/
  `workflow-step-reorder` + `chain-sqli`/`chain-cmdi`/`chain-ssrf`/`chain-redirect`/`chain-authz`) +
  per-family coverage render across JSON/NDJSON/SARIF; CWE-841/837/89/78/918/601/639 (**never
  CWE-840**); acceptance-only / reflection-only ⇒ Tentative/Degraded; the coverage table renders
  every §9.3 status incl. `PolicyBlocked` (mutating-source chain plant) + `Unassessed` (budget cap), never
  silently omitted. SARIF derives generically from `Finding.kind`+`cwe` (shipped `rule_for`, zero edits).
- **Safety + determinism (SEC-14, BUILD-24)** — deterministic self-identifying sentinels (`TaintGen`
  seeded `ChaCha8Rng` + `AtomicUsize` per-detector counter; run-scoped unguessable, never captured
  secrets/PII); no captured token/secret/PII leaks into findings/logs (dedicated hygiene tests);
  state-changing probe classes stay `PolicyBlocked` unless user-declared (declaration-as-consent); the
  path-aware `sec_regression.rs` tripwire covers `multistep/**` by relative path + the per-module
  `_multistep_bypass_direct_send` control FIRES under `--features test-bypass` (dedicated
  `tests/multistep_send_monopoly.rs` grandchild proof); `banned-dep-gate.sh` now asserts the
  `--features multistep` graph is also banned-class-clean. Net-free in-process fixture tests throughout.

**Honest fidelity + limits (v12).** The Firm bar requires a destructive-gated effect/sink-execution
witness; the default posture is acceptance-only / reflection-only (Tentative/Degraded). Race/TOCTOU
remains explicitly OUT (co-driver scope lock). SpecDerived workflow sourcing is deferred to v12.x.
The musl static-link/ldd/reproducible-byte-hash legs remain CI-only.

## v13.0 — Evolutionary API/schema operation discovery

**What a crawl runs today:** it registers the OpenAPI/REST and GraphQL adapters and makes `Action::Invoke`
genes only for guesses (`--undoc-discovery`). Without that flag no schema inference, link or confirmation
below runs, and `discovered_operations` stays empty in a scan too. A scan fills `discovery_links` only from
gRPC-Web server reflection (`proto-grpcweb-reflect`). What a crawl learns from scripts,
forms and answers is [API learning](#api-learning-discover-with---evo); applying this loop to it is planned.

The GA ↔ recovery loop: the v3 evolutionary search (interaction-sequence GA) discovers **new
operations + their parameter schemas** by evolving against the v6-recovered protocol surface, and
feeds those discoveries back into the frontier. Behind ONE off-by-default feature —
`discover = ["proto-openapi","proto-graphql","proto-ws"]` (feature-composition only, **zero new
crate** — it activates already-shipped `proto-*` + the evo graph). Every v13 line in an
always-compiled file is wholly `#[cfg(feature="discover")]`-gated, so the default single-static-musl
binary compiles/links NONE of it — proven locally by the `nm` cfg-coverage gate
(`tests/discover_cfg_coverage.rs`) + `cargo tree -e no-dev` (the default graph is byte-identical to
v12; package-set sha256 pinned in `tests/*_cfg_coverage.rs`). The discovery tree lives inside the `src/evo/**` send-monopoly scope.

- **Substrate (`evo/gene.rs`, `evo/execute.rs`, `evo/discover.rs`; P74)** — a new submit-class gene
  `Action::Invoke` (`ElementRef` = `"op:<adapter>:<op-id>"`, `value` = serialized bindings) realized
  by `ProtocolAdapter::synthesize` → `execute` through the **sanctioned Harness doors** (no new
  send-class, no new door). `SequenceOutcome` gains cfg-gated discovery fields (recovered-ops count,
  inferred-schema count, `Vec<EffectLink>`, calibrated-ops), all `#[serde(default,
  skip_serializing_if)]` (RT-03 cross-feature compat). The closed `DiscoveryProvenance` enum has NO
  `TraceInferred` variant (anti-inference type guard, the discovery analog of v12's `FlowSource`).
- **Schema inference + correlation (`evo/discover.rs`; P75)** — `normalize` infers
  `RecoveredOperation`s + parameter schemas via diff/merge (required vs optional/ghost-param
  retained) + hand-rolled type detection (uuid/email/ipv4/int/string — **no grammar crate**), with
  the RT-06 stricter-confidence type-conflict policy (`conflicted: true`). `correlate` infers
  producer-consumer `EffectLink`s using run-scoped unguessable sentinels (a stale marker cannot
  forge an edge). Both pure (no I/O — the §9.2 contract).
- **Active-probe reachability (`evo/discover.rs::discover_active`; P76)** — K=3 discriminator probes
  with a ≥2-of-3 identical unguessable-token echo decision rule (ghost-op prevention; single
  observation never confirms). The reserved `DiscoveryBudget` partition wraps the metered Harness
  door so per-probe spend NEVER draws from the shared detect budget (RT-13). Non-idempotent
  confirmation probes are `PolicyBlocked` (DISCOVER-07 idempotency-FP) unless `crawl --evo-submit-forms`.
- **Op-level loop closure (`evo/discover.rs::ObservedOpRevealMap`, `evo/mod.rs::Engine::run`; P77)** —
  a confirmed `EffectLink` becomes an identifier-scoped reveal edge; the cfg-gated op-level
  dependency-ordered pass emits consumer `Invoke` genes whose bindings flow from the producer's
  observed response. The v3 element-ref-level path stays byte-identical under `default`.
- **Discovery-aware fitness (`evo/fitness.rs`; P78)** — a NEW isolatable `Weights` dimension
  `w_discover` (RT-14) rewards calibrated (canary-witnessed) discovery only; a ghost-op ships
  Degraded (zero reward, no false Firm). A pre-registered ablation proves the loop earns its keep.
- **Honest output (`report.rs`/`detect/mod.rs`/`detect/sarif.rs`; OUT-16, P79)** — discovered
  operations, inferred schemas, and `EffectLink`s render on the `ScanReport` across JSON, NDJSON
  (`kind:"discovered_operation"`/`"discovery_link"`/`"discovery_coverage"`), and SARIF
  (`runs[0].properties["evocrawl/discovered_operations"]` etc.) with the TWO honesty axes rendered
  SEPARATELY — SOURCING (`provenance`) and EVIDENCE-STATUS (`evidence_status`), never conflated.
  Ghost-ops are retained `Unconfirmed` (never dropped); `conflicted: true` rides the schema carrier;
  `evo::discovery_coverage_table()` (attached post-`run_scan` like the adapter table) renders every
  §9.3 status. Discovery recovers *surface*, not vulnerabilities — **no finding kinds/CWEs**.
- **Send-monopoly + determinism** — the path-aware `sec_regression.rs` scan covers `src/evo/**`
  (incl. `discover.rs`) + the `_discover_bypass_direct_send` control FIRES under `--features
  test-bypass`; `banned_dep_gate.rs` asserts the `--features discover` graph is banned-class-clean
  (incl. the parser-generator block pest/lalrpop/peg) and adds zero crate over its proto
  composition. Seeded ChaCha + `AtomicUsize` + order-preserving schema merge ⇒ byte-identical
  discovery state at a fixed seed. Net-free in-process fixture tests throughout.

**Honest fidelity + limits (v13).** Black-box + read-safe by default. Trace-inferred state machines
as probe targets are an explicit anti-feature (operation/schema/dependency inference is allowed;
learning a state machine and probing it is NOT). Race/TOCTOU remains OUT. The musl
static-link/ldd/reproducible-byte-hash legs remain CI-only.

## v14.0 — Race / TOCTOU business-logic detection

The last business-logic oracle: concurrent-request **race / TOCTOU** detection, behind ONE
off-by-default feature — `race = ["inject"]` (feature-composition only, **zero new crates** —
`futures::future::join_all` is already a direct+default dep). Every v14 line in an always-compiled
file is wholly `#[cfg(feature="race")]`-gated, so the default single-static-musl binary
compiles/links NONE of it — proven locally by the `nm` cfg-coverage gate
(`tests/race_cfg_coverage.rs`, default rlib carries no `race_burst`/`RaceLimitOverrunDetector`/
`RaceDuplicateResourceDetector`/`RaceContract`/`RaceBudgets` symbol) + the no-always-compiled-source-diff
guard + `cargo tree -e no-dev` (default graph byte-identical to v13; package-set sha256 pinned in `tests/*_cfg_coverage.rs`;
`Cargo.lock` diff empty). The whole `src/detect/race/**` tree lives inside the `detect::`
send-monopoly scope; the concurrent burst primitive itself lives in `detect/harness.rs`.

- **Concurrent burst (`detect/harness.rs::race_burst`, RACE-01)** — issues **K concurrent** sends by
  driving K borrows of `&self` through the EXISTING private `inject_as_gated` 7-gate chain via
  `futures::future::join_all` — **no new egress door, no new send-class** (the concurrent sibling of
  v12's `replay_flow`). K distribute round-robin over the supplied v5 identities (≥2 ⇒ distinct
  `auth_ctx`/cookie jars; a single identity ⇒ shared-identity burst + `Degraded`). Both the burst AND
  connection-warming meter a **reserved `RaceBudgets`** partition, never the shared detect budget
  (non-starvation). Because HTTP/2 single-packet + last-byte-sync are structurally OUT (no HTTP/2 in
  reqwest, `h2` banned; a byte-withholding egress would bypass the one chokepoint), the timing window
  is that of a naive burst — reliable only for coarse (multi-ms) single-endpoint races.
- **Pure verdict (`detect/race/contract.rs`, RACE-02)** — `RaceContract::verdict` (limit-overrun) +
  `duplicate_verdict` (uniqueness) → the distinct `RaceVerdict {Firm|Tentative|NotObserved}` enum
  (NOT `Confidence`; `NotObserved` = no finding). Firm needs the anomaly (over-limit or duplicate id)
  to recur in ≥2-of-N rounds (`--race-rounds` floor 2); a single anomalous batch is Tentative.
  Deterministic over synthetic outcome vectors (byte-identical — the BUILD-28 determinism spine); the
  net-free **rendezvous fixture** proves concurrency by a LOGICAL arrival count (never wall-clock) —
  a serialized burst deadlocks the barrier to a timeout FAIL, and the spaced-out control reproduces
  the baseline and does not fire (the discriminating negative control).
- **Oracles (`detect/race/{limit_overrun,duplicate_resource}.rs`, RACE-03/04)** —
  `race-limit-overrun` (CWE-367 TOCTOU: coupon reuse / double-spend / rate-limit bypass) and
  `race-duplicate-resource` (CWE-362 uniqueness violation). Both: warm → spaced baseline → N burst
  rounds → the pure verdict; candidates are non-excluded state-changing single-endpoint actions
  (`is_race_candidate` FP spine drops read-only/idempotent/append-only/distinct-record endpoints).
  The redeem/create token rides a `Locus::FormField` (a genuine POST body). Response bodies are
  `redact_evidence`-scrubbed before entering `Finding.evidence`. **NEVER CWE-840, NEVER CWE-841.**
- **Declared-only balance-TOCTOU (`detect/race/duplicate_resource.rs`, `#[cfg(feature="proto")]`)** —
  reuses the v11 `--invariants` carrier verbatim: a Declared numeric-bounds balance ceiling on the
  endpoint + a concurrent over-draw ⇒ a **Tentative** `race-duplicate-resource` finding; WITHOUT a
  Declared source the leg is never emitted (anti-inference, test-enforced). The carrier is
  `proto`-gated and `race` does not pull `proto`, so full behavior runs under `race,proto`; under
  bare `race` the leg is dormant.
- **Honest coverage (OUT-17)** — each family renders a §9.3 `FamilyCoverage` row via the shared
  `honest_status` on the `ScanReport.family_coverage` table across JSON, NDJSON
  (`kind:"family_coverage"`), and SARIF (`runs[0].properties["evocrawl/family_coverage"]`). Every
  applicable status renders (`supported`/`degraded`/`policy_blocked`/`unavailable`/`not_observed`/
  `unassessed`; `discovery_only` is N/A). `Degraded` keys ONLY on the OBSERVABLE proxies (`< K`
  identities, rate-limit); the actual distinct-connection count is declared **non-observable** (MA-2)
  and is never a status trigger. `Unavailable` when no race-able candidate / the feature is off. A
  net-free JSON/NDJSON/SARIF round-trip test (`tests/race_output.rs`) enforces it.
- **Send-monopoly + safety (SEC-16)** — the path-aware `sec_regression.rs` scan covers
  `src/detect/race/**` + the `_race_bypass_direct_send` control FIRES under `--features test-bypass`;
  a NEW `race_burst`-body-scoped assertion guards the `harness.rs`-exempt method (no `reqwest::Client`/
  `TcpStream`/`.connect(`/`.send(`/`.execute(` beyond delegating to `inject_as_gated`).
  `banned-dep-gate.sh` asserts the `--features race` and `--features race,proto` graphs are
  banned-class-clean (no `h2`/`tonic`/`prost`/`protoc`/`libxml`/`serde_yaml`/`aws-lc`; **no
  `race,multistep` leg** — FORK 3) with a race-specific firing control. The burst is method-gated:
  no burst without `--allow-destructive` (`PolicyBlocked`).

**Honest fidelity + limits (v14).** HTTP/1.1-only naive concurrent burst; tight/sub-ms,
multi-endpoint (CWE-841), and deferred/background races are honestly Degraded/Unavailable, never a
false clean. Operators own destructive residue (documented RoE). The `--release --target
x86_64-unknown-linux-musl` build (default AND `--features race`) is a static-PIE binary
(`ldd` → statically linked); the reproducible-hash leg is mandatory in CI. Net-free in-process
fixture tests throughout; scheduler-timed fixtures are `#[ignore]`.

## v15.0 — Discovery-loop closure & new-protocol-family parity

v13 shipped the GA ↔ recovery loop but its production realize path was **dormant** (`calibrated_ops`
structurally 0 for the production adapters). v15 makes the loop real, brings the three v10 families
(SOAP / gRPC-Web / AsyncAPI) to honest discovery parity on it, and re-asserts every gate over the full
composition. A crawl makes `Action::Invoke` genes only with `--undoc-discovery` (see v13.0 above). `discover` is extended to all six families
(`["proto-openapi","proto-graphql","proto-ws","proto-soap","proto-asyncapi","proto-grpcweb"]`); every
v15 line is `#[cfg(feature="discover")]`-gated, so the default single-static-musl binary stays
byte-unchanged (nm cfg-coverage 2/2 + `cargo tree -e no-dev` package-set sha256 pinned in `tests/*_cfg_coverage.rs`).

- **Runtime realize + dispatch (`evo/execute.rs`, `evo/discover.rs`; P84-85)** — `DefaultExecutor`
  realizes an `Action::Invoke` gene through the real gated door → `adapter.synthesize` →
  `execute_for_discovery`; the dispatcher routes each family's op through its adapter. No new
  send-class, no new door.
- **Trio witness (`tests/discover_witness.rs`; P86, DISCOVER-10/11/FIT-02)** — net-free loopback
  proof that the production `OpenApiAdapter` reaches `Confirmed` reachability via an actually-executed
  ≥2-of-3 discriminator probe with `calibrated_ops > 0`; a paired non-reflecting endpoint stays
  `Unconfirmed`. Deterministic (seeded ChaCha; the openapi GET leg is read-classified so it runs in
  the default gate).
- **SOAP parity (`protocol/soap.rs`; P87)** — TRAIT `normalize`/`correlate` over observed envelopes;
  the active leg fires through the NEW `Harness::inject_proto_metered` (reserved-budget sibling of
  `inject_proto`) — a destructive POST ⇒ `policy_blocked` without `--allow-destructive`.
- **AsyncAPI leg-split parity (`protocol/asyncapi.rs`; P88, BLOCKER F2)** — http/https channel leg
  echo-observable but destructive-gated (`policy_blocked`); the ws:// publish leg is fire-and-forget
  (no same-socket echo) ⇒ ≥2-of-3 reachability **structurally unconfirmable** ⇒ NEVER
  `Confirmed`/`Supported`, routed through the NEW `Harness::ws_send_metered`; broker channels
  first-class `unavailable`.
- **gRPC-Web observe-only ceiling (`protocol/grpcweb.rs`; P89, FORK:grpcweb-ceiling)** — no descriptor
  + protobuf crate class banned ⇒ no synthesizable body ⇒ NO `synthesize` override ⇒ the op-loop
  builds/sends nothing; coverage `synthesize`/`active-probe` render `degraded` (never `policy_blocked`,
  never a false `supported`).
- **Honest output + safety + release (`detect/mod.rs`/`detect/sarif.rs`, `tests/{discover_output,
  sec_regression,banned_dep_gate}.rs`; P90, OUT-18/SEC-17/BUILD-29/BUILD-30)** — the full six-family
  two-axis coverage table + discovered-op surface **round-trip** across JSON/NDJSON/SARIF 2.1.0;
  run-level reachability is kept separate from the static build-capability table; both metered doors
  are body-scoped no-new-egress; credential/PII hygiene + per-request gate denial are tested; a
  **positive discover-graph membership gate** pins the extension to exactly `{quick-xml, serde_norway,
  unsafe-libyaml-norway}` over the v13 trio (a silent 4th crate fails); the aggregate per-family
  firing controls + the net-free deterministic suite re-run green.

**Honest fidelity + limits (v15).** Black-box + read-safe by default; net-free tests only. The
`discover` feature graph now pulls `quick-xml`/`serde_norway`/`base64` (all v10-vetted, banned-class-
clean, musl-clean) — **zero new crate DECLARATION**, default binary byte-unchanged. The `--release
--target x86_64-unknown-linux-musl` build (default AND `--features discover`) is a static-PIE binary
(`ldd` → statically linked); the reproducible-hash leg is mandatory in CI (carried v4-v14 caveat when
the musl toolchain is absent locally).

## v16.0 — HTTP/2 transport enablement & honest h2 detection

Real HTTP/2 transport + a **safe, read-only h2 detection family** (`h2desync`) behind ONE
off-by-default feature — `h2probe = ["inject","reqwest/http2"]`. Every v16 line in an
always-compiled file is wholly `#[cfg(feature="h2probe")]`-gated, so the default single-static-musl
binary compiles/links NONE of it — proven locally by the `nm` cfg-coverage gate
(`tests/h2probe_cfg_coverage.rs`, 2/2) + the no-always-compiled-source-diff guard + `cargo tree
-e no-dev` (default graph byte-identical to v15; package-set sha256 pinned in `tests/*_cfg_coverage.rs`). **Honesty distinction (stated,
not hidden):** v16 IS the first milestone to add a new crate — **`h2`** — but ONLY in the `h2probe`
graph (via reqwest's pure-Rust `http2` passthrough); the default `-e no-dev` graph gains no crate and
no `aws-lc` is ever pulled (the ring provider is kept via `rustls-no-provider` + a ring-backed rustls
dep). The whole `src/detect/h2desync/**` tree lives inside the `detect::` send-monopoly scope.

- **Transport (`fetch.rs`, `detect/harness.rs`; H2-01/H2-02)** — ALPN (`h2`,`http/1.1`) advertised
  only under `h2probe` in the shared `rustls_config()`; the DEFAULT ClientHello is byte-identical (no
  ALPN extension). A version-pinned client PAIR (`build_h2_client`/`build_h2_prior_knowledge_client`
  + a separate `http1_only` `build_h1_pinned_client`) routes through the SAME private
  `inject_as_gated` chain — an extension, no new egress door — because a per-request `.version()` does
  NOT downgrade a pooled h2 connection (red-team MAJOR-2). `HarnessResult.version` (an h2probe-gated
  owned field) reads back the honestly-negotiated protocol at all gated-door sites, never the
  requested one.
- **Honest detection ceilings (`detect/h2desync/**`, safe by construction)** — `hidden.rs` (H2-03):
  prior-knowledge h2 GET surfaces an unadvertised-h2 origin ⇒ `DiscoveryOnly`; `downgrade.rs`
  (H2DESYNC-01, CWE-444): a well-formed h2-vs-h1 differential fingerprint ⇒ `DiscoveryOnly`/`Degraded`
  via the pinned-client PAIR (never "smuggleable"); `rapid_reset.rs` (H2DESYNC-03, CWE-400): a
  bounded, destructive-gated resilience OBSERVATION (open+immediate-cancel storm via future-drop
  `RST_STREAM`, single connection, hard cap k≤10, no raw codec/flood) ⇒ `Degraded` ceiling /
  `PolicyBlocked` / `NotObserved`, keyed only on observable proxies (error-rate/latency vs an
  identical completed-burst control), never GOAWAY; `reserved.rs`: the `tunnelling` family
  (H2DESYNC-02) is honest **`Unavailable`** (Branch B — the P91 feasibility spike proved the transmit
  side is walled, so NO oracle code path is built and no smuggling prefix can reach a third party),
  and the malformed suite (h2.CL/h2.TE/header- & pseudo-injection/CONTINUATION-flood/
  rapid-reset-vuln-confirm) is `Unavailable` with raw-frame-control notes (a raw `h2` codec would be a
  banned second egress); the passive DoS version-fingerprint ceiling is `NotObserved`, never an active
  flood. CWE-444/400/113, **NEVER CWE-840**.
- **Honest coverage (OUT-19)** — the four h2 finding classes + the now-complete per-family
  `h2desync` §9.3 table round-trip across JSON, NDJSON (`kind:"family_coverage"`), and SARIF 2.1.0
  (`runs[0].properties["evocrawl/family_coverage"]`, findings as `results` — run-level results kept
  SEPARATE from the static build-capability table). `Supported` is unreachable (the h2 ceiling tops at
  `DiscoveryOnly`/`Degraded`); `DiscoveryOnly` IS the distinguishing status; the surface is absent when
  `h2probe` is off (default output byte-identical — `#[cfg]` + `skip_serializing_if`). Enforced by a
  net-free round-trip test (`tests/h2desync_serialize.rs`).
- **Send-monopoly + banned-dep (SEC-18/BUILD-31)** — the path-aware `sec_regression.rs` scan covers
  `src/detect/h2desync/**` + the version-seam/burst primitives; the `_h2desync_bypass_direct_send` /
  `_h2_bypass_direct_send` / burst-body controls FIRE under `--features h2probe,test-bypass`.
  `banned-dep-gate.sh` gains an h2probe clause: `--features h2probe` PERMITS `h2` but bans
  `aws-lc*`/`native-tls`/OpenSSL/`*-sys`/gRPC(tonic/prost/protoc)/libxml/serde_yaml, with an inverse
  firing control (fires on `aws-lc-sys`, clean on `{h2,fnv,tokio-util}`) + a POSITIVE membership gate
  pinning the graph delta over default to EXACTLY `{fnv, h2, tokio-util}` (a silent extra crate fails).

**Honest fidelity + limits (v16).** Black-box + read-safe by default; net-free tests only (a
server-side `h2` fixture codec is a `dev-dependency`, never in the release binary or the `-e no-dev`
graph). Timing is asserted via a fixed `Clock` seam, never wall-clock. Tunnelling + the malformed
smuggling/DoS families are honestly `Unavailable`; rapid-reset tops out at `Degraded` (vuln-confirm is
`Unavailable`). The `--release --target x86_64-unknown-linux-musl` build (default AND `--features
h2probe`) is a static-PIE binary (`ldd` → statically linked); the reproducible-hash leg is mandatory
in CI (carried v4-v15 caveat when the musl toolchain/linker is absent locally).

## v17.0 — gRPC-Web reflection & schema-aware BOLA/IDOR

Lifts the v10 gRPC-Web adapter above its observe-only `Degraded` ceiling by recovering the protobuf
message **schema** at runtime via gRPC **server reflection**, then decoding response bodies to typed
fields with a pure-Rust `prost-reflect` runtime `DescriptorPool` — **NO** protoc/prost-build/tonic/
codegen. With a real `MessageDescriptor` in hand, a schema-aware cross-tenant BOLA/IDOR oracle turns
the adapter to an honest `Supported`. Everything is behind the off-by-default `proto-grpcweb-reflect =
["proto-grpcweb","dep:prost","dep:prost-reflect"]` feature; the whole `grpcweb_reflect` module + the
`grpcweb_oracle` + every reflect line in an always-compiled file is `#[cfg]`-gated, so the default
single-static-musl binary compiles/links NONE of it (nm cfg-coverage 4/4 + cargo-tree default-graph
package-set sha256 pinned in `tests/*_cfg_coverage.rs` unchanged + no-always-compiled-source-diff guard, `tests/grpcweb_reflect_cfg_coverage.rs`).
**Honesty distinction (stated, not hidden):** this IS a milestone that adds new crates — `prost`/
`prost-reflect`/`prost-types`/`prost-derive`/`itertools` — but ONLY in the reflect graph; the default
`-e no-dev` graph gains no crate, and `protoc`/`tonic`/`prost-build` (runtime) never enter any graph.

**FORK 1 = Option A (co-driver-ratified) — the honest ceiling.** `ServerReflectionInfo` is a
**bidi-streaming** RPC; gRPC-Web structurally supports only unary + server-streaming, so a
spec-compliant grpc-web front-end (Envoy's grpc-web filter, grpcwebproxy/traefik) CANNOT invoke it.
Reflection therefore works ONLY against a **grpc-go-class** permissive wrapper (grpc-go's built-in
grpc-web handler accepting a single-frame client stream + half-close). Consequently: no native-h2
client is built (the `no_smuggle` build-time invariant stays intact), and reflection-off /
non-grpc-go / spec-compliant-grpc-web targets stay `Degraded` **by construction** — an honest
degradation, never a gap. The codec + doors are correct and net-free-provable; whether the transport
carries them is per-server-surface and recorded as a `gate_result` matrix.

- **Reflect codec + runtime decode (`protocol/grpcweb_reflect.rs`; GRPCWEB-05/06/07)** — a
  hand-rolled **bounds-checked, panic-free, skip-unknown** protobuf wire codec for the reflection
  messages (`encode_server_reflection_request` reuses the EXISTING `-text` frame codec, no new frame
  codec) + a NO-codegen `descriptor_pool_from_files`/`decode_message`. It ingests
  **attacker-controlled** reflection responses, so every miss (bad varint, length past the buffer,
  unexpected wire-type, decode failure) returns `None` — a fail-safe `Degraded`, NEVER a panic and
  NEVER a partial-fabricated descriptor. `method_io_schema` serializes recovered method I/O field
  NAMES + protobuf TYPE labels (`message:<fqn>`/`enum:<fqn>`) — never a message body, so no decoded
  value can enter the schema (SEC-02 begins at the schema-derivation layer).
- **The one gated door, extended (`detect/harness.rs`, SEC-18)** — reflection recon rides a NEW
  read-classified door `inject_proto_read`, the reflect sibling of `inject_json_read`: it builds the
  IDENTICAL `Locus::ProtoBody` candidate and routes through the SAME private `inject_as_gated` chain
  with **gate 2 (destructive-method) skipped** — gates 1/3/4/5 (scope/destructive-URL/budget/rate) +
  the sole `send()` ALL kept — because a `ServerReflectionRequest` is a READ the protocol overloads
  onto a POST body. The destructive **exercise** instead rides the EXISTING `inject_proto` (gate 2
  enforced ⇒ `PolicyBlocked` without `--allow-destructive`). NO new client, NO 2nd egress, NO
  `te:trailers`; the send-monopoly is an extension of the door set, never a new egress.
- **Reflection recon + schema-aware exercise (`protocol/grpcweb.rs`; GRPCWEB-08/09/11)** —
  `reflect_service` drives a `file_containing_symbol` query (v1→v1alpha fallback only on
  UNIMPLEMENTED) through the read door and builds a NO-codegen pool; `enrich_surface_reflect` lifts
  each covered endpoint's **runtime** `schema_coverage` `degraded → supported` while the **static**
  `import` capability row stays `Degraded`. `synthesize_frame` is the ONLY message-body builder
  (INPUT descriptor → typed `DynamicMessage`), reused by both the trait `synthesize` and the oracle.
  `correlate` emits NAMES-ONLY producer→consumer `EffectLink`s (a decoded VALUE is read only to test
  field presence, never emitted; `identifier` is the shared field NAME).
- **The schema-aware BOLA/IDOR oracle (`detect/grpcweb_oracle.rs`; GRPCWEB-10) — the honest
  `Supported`** — runs in the `Command::Scan` detect path (where the recovered pools, the operator
  2nd identity `trialB`, and the gated destructive door coexist), reusing the v5 cross-tenant
  METHODOLOGY (`trialB` + `ctrlB2` noise-subtraction). Per covered endpoint: pick a schema-typed ID
  field from the INPUT descriptor → synthesize a peer-identity message over a bounded deterministic
  ID window (RNG-free ⇒ seed-reproducible) → send under owner/`trialB`/`ctrlB2` through the gated
  `inject_proto` → decode against the OUTPUT descriptor → **FIRE ONLY on a decoded cross-tenant
  witness** (schema-typed ID-field match + byte-identical distinct-tenant data + `ctrlB2`
  subtraction). A `PERMISSION_DENIED` / identical-across-all-tenants response does NOT fire (the
  firing negative control). Status: fired hit ⇒ `Supported`; applicable-no-hit ⇒ `NotObserved`;
  gate-denied ⇒ `PolicyBlocked`; uncovered/undecodable ⇒ `Degraded`.
- **SEC-02 (decoded VALUE redaction)** — decoded response field VALUES are read TRANSIENTLY for the
  cross-tenant comparison and are NEVER stored: the emitted `Finding` cites ONLY field NAMES +
  protobuf TYPE labels + `grpc-status` + a boolean cross-tenant verdict. No decoded value reaches a
  `Finding`, a log, correlate output, or any serializer — proven non-vacuously by planting a
  decodable VALUE and asserting it appears in NONE of JSON/NDJSON/SARIF (`grpcweb_reflect_output.rs`).
- **Two capability axes, kept separate (§9.3, OUT-19)** — the STATIC per-adapter
  `adapter_capabilities` table (`import` Degraded, unchanged) renders as
  `runs[0].properties["evocrawl/adapter_capabilities"]`; the RUNTIME per-endpoint `schema_coverage`
  axis (`degraded → supported` after reflection; `PolicyBlocked`/`NotObserved`/`Supported`/`Degraded`)
  renders as its OWN, DISTINCT PropertyBag `evocrawl/grpcweb_runtime_status`. Findings stay `results`.
  Both are added only when non-empty ⇒ byte-identical output for a run with no gRPC-Web surface.

**Honest fidelity + limits (v17).** Black-box + read-safe by default; net-free tests only
(in-process `FixtureServer` transport matrix, canned FDP-byte pools). Reflection lifts capability
ONLY against grpc-go-class servers; everything else stays honestly `Degraded`. The oracle's
destructive exercise is `PolicyBlocked` without `--allow-destructive`. No native-h2 client is
introduced (`no_smuggle` intact); the untrusted-input decoder is panic-free/bounds-checked/fail-safe.
`banned-dep-gate.sh` gains a reflect clause: the reflect graph PERMITS `prost`/`prost-reflect`/
`prost-types`/`prost-derive`/`itertools` but still bans `protoc`/`tonic`/`prost-build`(runtime)/
`aws-lc`/`*-sys`/native-tls/libxml/serde_yaml, while `PROTOBUF_BANNED` keeps prost OUT of the plain
`proto-grpcweb`/`discover` graphs. The `--release --target x86_64-unknown-linux-musl` build (default
AND `--features proto-grpcweb-reflect`) is a static-PIE binary; the reproducible-hash leg is
CI-mandatory (carried caveat when the musl toolchain is absent locally).

## v18.0 — gRPC completion: import, mutation & native-h2 reflection

Finishes the gRPC story with three legs on top of v17 reflection, each behind its own off-by-default
feature and each earning ONLY what its code proves. Every v18 line in an always-compiled file is
wholly `#[cfg(feature="proto-grpcweb-import|-mutate"|"proto-h2-reflect")]`-gated, so the default
single-static-musl binary compiles/links NONE of it — proven locally by the nm cfg-coverage gate
(`tests/v18_cfg_coverage.rs`, SEPARATE per-feature marker sets) + `cargo tree -e no-dev` package-set sha256
pinned in `tests/*_cfg_coverage.rs` + the no-always-compiled-source-diff guard. **Zero new crate in the DEFAULT graph.**

- **Leg 2 — descriptor import (`proto-grpcweb-import = ["proto-grpcweb-reflect","discover"]`;
  IMPORT-01..04).** `protocol/grpcweb_import.rs::descriptor_pool_from_bytes` extracts each
  `FileDescriptorProto` from local `FileDescriptorSet`/`.pb` file(s) via the shipped bounds-checked
  reflect wire readers and hands them to the SINGLE `DescriptorPool::decode` chokepoint (zero new
  crate, zero codegen, NO egress). `--grpc-descriptor <PATH.pb>` (repeatable, Scan) folds the pool
  into the adapter carrier (`enrich_with_imported_descriptors`), lifting the RUNTIME per-endpoint
  `schema_coverage` `degraded`→`supported` for descriptor-covered **reflection-OFF** services; the
  STATIC `import` row stays `Degraded`. `.proto` source-text is a documented deferral.
- **Leg 3 — protobuf-body mutation family (`proto-grpcweb-mutate = ["proto-grpcweb-reflect",
  "discover"]`; MUTATE-01..05).** `detect/grpcweb_mutate.rs` is a ChaCha-seeded, bounded strategy
  engine (TYPED `DynamicMessage`→`try_set_field`→`encode_to_vec`, `SetFieldError` handled, never
  `.unwrap`; RAW-WIRE type-confusion/truncation) whose every send rides the EXISTING reserved-budget
  destructive door `Harness::inject_proto_metered` (same `Locus::ProtoBody`, same 5-gate chain, gate-2
  ENFORCED ⇒ `PolicyBlocked` without `--allow-destructive`). Four oracles with firing controls: SQLi
  (CWE-89) + SSTI (CWE-1336) ⇒ Firm on product/differential + reflection-exclusion + benign control;
  mass-assignment (CWE-915) ⇒ Firm|Tentative on a decoded typed witness vs a without-field control;
  robustness (CWE-20) ⇒ Tentative ceiling (a status code is never Firm). The runtime per-family
  `OracleStatus` verdict is a distinct axis; the STATIC `mutate` row stays `PolicyBlocked`. SEC-02:
  decoded response VALUES are read transiently and NEVER emitted. **CWE mapping never emits CWE-840.**
- **Leg 1 — native-HTTP/2 server-reflection (`proto-h2-reflect = ["proto-grpcweb-reflect",
  "dep:h2", "dep:bytes", "dep:tokio-rustls"]`; H2GRPC-01..04).** A P0 feasibility spike (net-free) first proved `protocol_viable=true`
  (tonic-free `h2 0.4` + rustls(ring) ALPN-`h2`, single-request-then-half-close `ServerReflectionInfo`,
  v1→v1alpha, decodes a `FileDescriptorProto` set with the v17 codec reused byte-for-byte) where the
  grpc-web-text path is bidi-blocked; reachability against a real Envoy stays UNSETTLED-BY-SPIKE (a
  runtime per-target observation, never asserted). `src/transport/h2grpc.rs` (OUTSIDE `src/detect/**`)
  holds the production client; `enrich_surface_reflect_h2` lifts `schema_coverage`→`supported` and
  records `reflect_transport = "native-h2"`, OR-merged with the grpc-web-text lift. grpc-web-only-proxy
  / reflection-off / reflection-behind-auth / unreachable stay `Degraded` by construction. The
  `proto-h2-reflect` graph adds the EXACT disclosed 9-crate delta `{either, fnv, h2, itertools, prost,
  prost-derive, prost-reflect, prost-types, tokio-util}` — never the default graph.

- **The second physical egress socket — machine-enforced (SEC-19 / BLOCKER-1).** Leg 1's raw `h2`
  socket is the ONE egress beyond the shared `reqwest` client, a DISCLOSED locked-constraint delta. It
  is reached ONLY through the gated read door `Harness::inject_h2_reflect` (the `inject_proto_read`
  chain: scope → skip-method → destructive-URL → budget → rate), which returns a NON-transport type
  (a decoded `ServerReflectionResponse`) so `harness.rs` never holds a raw-h2 handle. Anonymous,
  read-only, connects ONLY to the gate-approved authority (no redirect/alt-svc). Three machine gates:
  (1) the `sec_regression` send-monopoly coverage set is EXTENDED to `src/transport/**`; (2) a
  caller-scope scan bans the bare identifier `h2grpc` across `src/**` except {`harness.rs`,
  `src/transport/**`}; (3) the `h2desync_no_smuggle` companion clause bans the abuse primitives
  (arbitrary path / request body / second RPC / client trailers) in `h2grpc.rs`, and `no_smuggle`
  keeps `h2::client`/`SendStream` out of `src/detect/**`. Each ships a `#[cfg(test-bypass)]` firing
  negative control that FIRES.
- **Honest output (OUT-20, `detect/mod.rs`/`detect/sarif.rs`).** The four STATIC gRPC-Web §9.3 rows
  (discover/import/execute/mutate) render in JSON, NDJSON, SARIF, at their honest ceilings; the LIFTS
  ride distinct RUNTIME axes — `evocrawl/grpcweb_runtime_status` (per-endpoint `schema_coverage` +
  `reflect_transport` second-socket auditability) and `evocrawl/grpcweb_mutate_status` (the per-endpoint
  mutation verdict `supported`/`not_observed`/`degraded`/`policy_blocked`). The v18 mutation finding
  classes + CWEs round-trip in all three formats (deterministic field order); never a false clean,
  never a silent omission.

**Honest fidelity + limits (v18).** Black-box + read-safe by default; net-free tests only (in-process
`FixtureServer` / loopback native-h2 fixtures, canned FDP-byte pools — NEVER a live Envoy). Import
lifts ONLY descriptor-covered services; native-h2 lifts ONLY origins that answer native
`application/grpc` AND reflect; mutation is `PolicyBlocked` without `--allow-destructive`. The
`--release --target x86_64-unknown-linux-musl` build (default AND each new feature) is a static-PIE,
ldd-clean binary; the reproducible-hash leg is CI-only (carried caveat).

## v19.0 — GA-driven undocumented-operation discovery

Makes the shipped GA actively **SEARCH for surface that is NOT in the spec/introspection** —
undocumented REST operations, hidden parameters, widened HTTP methods, and undocumented GraphQL
query fields/arguments — on the recovered **OpenAPI/REST + GraphQL** planes (v6's deterministic
evidence-fusion recovery structurally cannot do this; v15's dispatch loop only exercised KNOWN ops).
It REUSES the shipped evolutionary engine (no second search engine): a new quarantined
candidate/gene-source + a `w_novel_ops` fitness dimension + a false-positive-guarded oracle steering
the EXISTING populations. Opt-in behind `--undoc-discovery` (OFF even within a `discover` build); the
GA-driven guessing runs during the crawl's evolutionary pass (`crawl::run_esm`, requires `--evo`), NOT
the static-surface `scan` (which bind-ignores the mirrored flag);
rides the EXISTING off-by-default `discover` feature — **no new cargo feature, zero new
`[dependencies]`**; the default single-static-musl binary stays byte-unchanged (nm cfg-coverage
`tests/discover_cfg_coverage.rs` + `cargo tree -e no-dev` package-set sha256 pinned in `tests/*_cfg_coverage.rs`).

- **Opt-in quarantined gene-source (`evo/discover.rs::seed_undoc_op_genes`; P107, UNDOC-01).** Mints
  REST path-mutation / hidden-param + GraphQL query-field / guessed-argument candidates as
  `Action::Invoke` genes, each carrying the reserved `GUESSED_BINDING_KEY` marker + NON-canary
  bindings so the legacy single-shot `canary_echo`→`calibrated_ops`→`w_discover` path structurally
  CANNOT false-confirm it (✎RT-B1). A guessed candidate is behaviourally INERT until an oracle
  confirms it — zero reward, zero coverage credit, zero surface promotion. Bounded by a
  candidate cap `C` for each page (`--undoc-probe-budget`; in `crawl` the GraphQL candidates have the same
  cap on their own) + the shared reserved `DiscoveryBudget` (no per-root
  sub-reserve). The corpus ships as a NAMED `#[cfg(discover)]` fn in `DISCOVER_MARKERS` (a bare
  const is unsymbolized ⇒ invisible to the nm gate).
- **REST Confirmed-witness oracle (`evo/discover.rs::undoc_oracle_confirm`; P108, UNDOC-03).** A NEW
  runtime CALIBRATED status/body-shape differential (NOT the shipped single-shot `canary_echo`, NOT
  `status!=404`): fingerprint K≥3 known-absent controls, then the candidate must exceed the miss-set
  variance stable across K=3 (op), OR reflect a full token ≥2-of-3 paired with a non-param control
  that must NOT (param), OR a 405-vs-404 STATUS differential (method-widening). On confirm the P107
  quarantine LIFTS (credit `calibrated_ops` + fold as `Guessed` surface). **D108-METHOD:** the method
  witness is the 405-vs-404 STATUS differential, NOT an `Allow`-header enumeration — the shipped
  observation retains no headers (`retain_headers` excludes `Allow`).
- **GraphQL field/arg oracle (`evo/discover.rs::undoc_graphql_oracle_confirm`, `protocol/graphql.rs`;
  P109, UNDOC-04a/04b).** 04a: a guessed query field is `Confirmed` via a suggestion-INDEPENDENT
  type-error differential (guessed field yields NO `Cannot query field`-class error while a bogus
  control field DOES); an engine masking BOTH the suggestion AND the error stays honestly `Degraded`.
  04b: the MISSING argument-rendering is built into `graphql_synthesize` (it embeds a discriminator
  as an argument VALUE) enabling an arg-reflection witness that Confirms or lands `Degraded` when
  thin — a DISTINCT capability, never conflated with field-existence. Mutation/subscription discovery
  is `PolicyBlocked` by construction.
  In `crawl`, a page's GraphQL address is the first of at most 3 in-scope candidates that answers
  `query { __typename }` (`crawl.rs::graphql_candidates`); without `--evo-submit-forms` the path must
  contain `graphql`. A guess counts only on a GraphQL answer (not 401/403/408/429/5xx; `data` or a
  non-empty `errors`), 2 of at most 3 guess/control pairs confirm a field, and likewise its argument
  (the value back inside `data`; the control, an unknown argument name, refused). `DiscoveryBudget` keeps
  each verdict by a keyed digest of the address, for at most 1,000 addresses, so an address and field are
  probed once per crawl; an undecided name check (no answer, 408, 429, 5xx) is repeated up to 3 times.
- **Novel-surface fitness + fold-back (`evo/fitness.rs`, `evo/default_executor.rs`, `evo/discover.rs`;
  P110, UNDOC-02/05).** A `#[cfg(discover)] w_novel_ops` `Weights` dimension rewards
  `confirmed_undoc_ops` (the FP-guarded confirmed subset ONLY — a guessed-but-unconfirmed probe earns
  ZERO reward), appended at the END of the `score()` `let-f` rebind chain (dead-code-eliminated under
  default). Confirmed undocumented ops fold back `Guessed`-tagged (`DiscoveryProvenance::Guessed` +
  the reserved `guessed` evidence-string) into the frontier + v2 detect surface via the intact v15
  `fold_ops_into_surface`, deduped so a guessed op never collides with a spec op at the same method and full address.
  GraphQL fields share one path, so `crawl` lists them by name in `graphql_operations` instead
  (`crawl.rs::fold_graphql_ops`, once for each endpoint and name).
  A Confirmed undoc op additively credits BOTH `w_discover` (calibrated_ops) AND `w_novel_ops`
  (D110-DOUBLE-CREDIT) — the isolatable `w_novel_ops` steering is `confirmed_undoc_ops * w_novel_ops`.
- **Honest output + comprehensive E2E + release (`evo/discover.rs::discovery_coverage_table`,
  `detect/mod.rs`/`detect/sarif.rs`, `tests/{discover_output,discover_undocumented}.rs`; P111,
  OUT-21/BUILD-36).** The discovered undocumented surface + its `Confirmed`/`Unconfirmed`(→`NotObserved`)/
  `Degraded`/`PolicyBlocked` status + `Guessed` provenance round-trip across JSON / NDJSON / SARIF
  2.1.0 (discovered ops are SURFACE facts, never SARIF results). The `discovery_coverage` table carries
  an EXPLICIT per-family ceiling statement (REST op/param via calibration — **calibration-GUARDED, NOT
  FP-immune** vs an adversarial selectively-reflecting WAF, ✎RT-m4; method via 405-vs-404 STATUS not
  Allow-header, D108-METHOD; GraphQL field via 04a; GraphQL arg via 04b, possibly `Degraded`;
  mutation/subscription `PolicyBlocked`). **Zero new lattice variant** (the `Guessed` provenance is a
  VALUE, not a `CapabilityStatus`/`DiscoveryEvidence` variant). `tests/discover_undocumented.rs` is the
  comprehensive net-free E2E witness: a loopback fixture serving spec {A,B} + an undocumented op C + an
  undocumented GraphQL field, driven through the PRODUCTION adapters over the real `*_metered` doors —
  discovery-ON reaches C + the field `Confirmed`, discovery-OFF does not (attributable ablation); the
  full firing negative-control set (soft-404-everything, blanket-echo, known-absent field,
  suggestions-disabled → all `Unconfirmed`/`Degraded`); a reserved-budget-untouched-detect assertion;
  a fixed-seed byte-identical re-run.

**Honest fidelity + limits (v19).** Black-box + read-safe by default (GET / read-classified GraphQL
query POST only); net-free tests only. Undocumented guessing is opt-in (OFF by default even under
`discover`); a discovered mutating op stays `PolicyBlocked` without `crawl --evo-submit-forms`.
`--evo-max-requests` is the reserve all pages share; `0`, the default, is no limit. Send-monopoly
held (the path-aware `sec_regression.rs` scan covers `src/evo/**`+`src/protocol/**`; the
`_discover_bypass_direct_send` control FIRES under `--features test-bypass`); scope/SSRF dual-checked at
the door + frontier. The `--release --target x86_64-unknown-linux-musl` build (default AND `--features
discover`) is a static-PIE, ldd-clean binary; the reproducible-hash leg is CI-only (carried caveat).

## Data / control flow (one crawl)


```mermaid
flowchart TD
  CLI[cli + config] --> C[crawl orchestrator]
  C --> F[frontier pop]
  F --> S{scope + robots + rate + destructive}
  S -->|allowed| G[reqwest rustls GET + auth]
  G -->|redirect| R{redirect in scope?}
  R -->|off-scope| REC[record only, drop creds]
  R -->|in-scope| G
  G --> L[analysis ladder T1..T4 in spawn_blocking]
  L --> D[discovered links + endpoints + forms]
  D -->|in-scope GET links| F
  D --> RPT[AttackSurface report]
  RPT --> OUT[JSON/NDJSON + terminal summary]
```

## Feature flags

| Flag | Default | Adds | Static? |
|---|---|---|---|
| `jstier2` | ✅ | Tier-2 static JS (oxc; pure Rust) | yes |
| `jstier2_ts` | off | tree-sitter error-tolerant CST fallback (static C via cc) | yes |
| `jstier4_qjs` | off | Tier-4 bounded QuickJS (rquickjs; static C via cc) | yes |
| `perf-alloc` | off | mimalloc allocator (static C via cc) | yes |
| `test-bypass` | off | Compiles the `harness.rs` direct-send **negative control** (`_bypass_direct_send`) — proves the SMTC `send-monopoly` spec catches a bypass. Never for production. | yes |
| `persist` | off | redb resumable/durable crawl frontier (`--persist`/`--resume`); adds exactly one crate, `redb` | yes |
| `inject` (v7) | off | Seven in-band injection oracles + shared substrate (`Locus::Header`, per-family coverage, budget model, protocol-synth + differential helpers). **Dep-free** (reuses in-tree crates) — adds no crate. | yes |
| `oast` (v8) | off | OAST suite: time-based blind + OOB SQLi/cmdi/SSRF/XXE/RFI, the `Collaborator`/pending/drain spine, the `oast::clock` seam, `#[cfg(oast)] Locus::XmlBody`, `MockCollaborator`. **Dep-free** umbrella (= `inject`) — adds no crate. | yes |
| `oast-interactsh` (v8) | off | External interactsh/Burp-compatible collaborator client (`--oast-server`/`--oast-token`), origin-locked outbound polling. Adds `rsa`/`aes`/`ctr`/`sha2`/`base64` — gated OFF the default graph. | yes |
| `oast-listener` (v8) | off | Self-hosted capture-only DNS/HTTP listener (`--oast-listen`). Hand-rolled — adds ZERO new default-graph crate. | yes |
| `authvuln` (v9) | off | Six auth/session oracles (CORS/CSRF/session-fixation/OAuth/JWT/mass-assignment) + shared substrate + the `retain_headers` CORS additive + the JWT baseline-token accessor. Activates already-resolved optional crates (`base64`/`cookie`/`sha2`/`ring`) + `inject`+`proto` — **zero new crate in any graph**. | yes |
| `bizlogic` (v11) | off | Four typed-invariant oracles (numeric-bounds/non-negative/enum-role/cross-field) + shared substrate + the probe engine (4-way acceptance matrix + sentinel-asymmetry) + the exact-decimal `dec` module + `--invariants` sourcing. Feature-composition only (= `inject`+`proto`+`proto-openapi`+`proto-soap`) — **zero new crate in any graph**. | yes |
| `multistep` (v12) | off | Two state-aware business-logic families: **workflow bypass** (step skip/replay/reorder via `--flows`) and **source-to-sink chains** (plant→observe→correlate over non-XSS sinks: SQLi/cmdi/SSRF/redirect/authz). Includes the `Harness::replay_flow` orchestrator method (auth-transition-only) and the `TaintChainRegistry` (synchronous sibling to `oast/pending.rs`). Feature-composition only (= `bizlogic`+`authvuln`) — **zero new crate in any graph**. | yes |
| `discover` (v13; extended v15) | off | Evolutionary API/schema operation discovery: `Action::Invoke` gene + `normalize`/`correlate`/`discover` adapter impls (schema inference + producer-consumer `EffectLink`s + K=3 ≥2-of-3 active-probe reachability) + op-level loop closure + the `w_discover` fitness dimension + honest two-axis output (SOURCING + EVIDENCE-STATUS) + the per-family discovery-coverage table. **v15** makes the realize loop real (trio witness) + composes all six families (`+proto-soap`/`+proto-asyncapi`/`+proto-grpcweb`, each at its honest ceiling) + the two reserved-budget metered doors (`inject_proto_metered`/`ws_send_metered`). Zero new crate DECLARATION; the extended `discover` graph pulls the v10-vetted `quick-xml`/`serde_norway`/`base64` (default binary byte-unchanged; positive membership gate). | yes |
| `race` (v14) | off | Concurrent-request race / TOCTOU detection: `Harness::race_burst` (K concurrent sends through the EXISTING `inject_as_gated` via `futures::join_all`, reserved-budget-metered) + the pure `RaceContract::verdict`/`duplicate_verdict` (`RaceVerdict` enum) + two oracles (`race-limit-overrun` CWE-367, `race-duplicate-resource` CWE-362) + the Declared-only balance-TOCTOU leg (`race,proto`) + `--race-k`/`--race-rounds`/`--race-margin` knobs + honest `family_coverage`. Feature-composition only (= `inject`) — **zero new crate in any graph** (`futures` already direct+default). | yes |
| `h2probe` (v16) | off | HTTP/2 transport + a safe read-only h2 detection family (`h2desync`): cfg-gated ALPN in the shared `rustls_config()`, a version-pinned h2/h1 client PAIR through the ONE gated door, `HarnessResult.version` negotiated readback, and the `hidden-h2`/`downgrade`/`rapid-reset` oracles + the `tunnelling`/malformed reserved families (honest `DiscoveryOnly`/`Degraded`/`Unavailable` ceilings). Adds **`h2`** (via `reqwest/http2`) in the `h2probe` graph ONLY — default `-e no-dev` graph byte-unchanged, no `aws-lc`; membership pinned to `{fnv, h2, tokio-util}`. | yes |
| `proto-grpcweb-reflect` (v17) | off | gRPC-Web server-reflection schema recovery: a hand-rolled bounds-checked/panic-free reflection-message wire codec + a NO-codegen `prost-reflect` runtime `DescriptorPool` decode (`protocol/grpcweb_reflect.rs`), the read-classified `Harness::inject_proto_read` door (gate 2 skipped), `reflect_service`/`enrich_surface_reflect` recon lifting the RUNTIME `schema_coverage` `degraded → supported`, `synthesize_frame` + the destructive `execute` (via the EXISTING gated `inject_proto`), the NAMES-ONLY `correlate`, and the schema-aware cross-tenant BOLA/IDOR oracle (`detect/grpcweb_oracle.rs`, the honest `Supported`; SEC-02 value redaction; `PolicyBlocked` without `--allow-destructive`). FORK 1 = Option A: grpc-go-class only; no native-h2; reflection-off/non-grpc-go/spec-compliant stay `Degraded`. Adds **`prost`/`prost-reflect`/`prost-types`/`prost-derive`/`itertools`** in the reflect graph ONLY — default `-e no-dev` graph byte-unchanged; `protoc`/`tonic`/`prost-build`(runtime) never pulled. | yes |
| `proto-grpcweb-import` (v18) | off | Leg 2 — local `FileDescriptorSet`/`.pb` descriptor import (`--grpc-descriptor`, repeatable): `protocol/grpcweb_import.rs::descriptor_pool_from_bytes` reuses the SINGLE `DescriptorPool::decode` chokepoint (local file read only, no egress, zero codegen) and folds into the adapter carrier, lifting the RUNTIME `schema_coverage` `degraded → supported` for descriptor-covered reflection-OFF services (STATIC `import` row stays `Degraded`). Composition (= `proto-grpcweb-reflect`+`discover`) — **zero new crate over that baseline**. | yes |
| `proto-grpcweb-mutate` (v18) | off | Leg 3 — destructive-gated protobuf-body mutation family (`detect/grpcweb_mutate.rs`): ChaCha-seeded bounded engine (TYPED `try_set_field` + RAW-WIRE type-confusion/truncation) through the EXISTING reserved-budget door `Harness::inject_proto_metered` (`PolicyBlocked` without `--allow-destructive`); oracles SQLi CWE-89 / SSTI CWE-1336 (Firm) / mass-assignment CWE-915 (Firm\|Tentative) / robustness CWE-20 (Tentative), each with a firing control; runtime `OracleStatus` axis (`evocrawl/grpcweb_mutate_status`); STATIC `mutate` row stays `PolicyBlocked`; SEC-02 value redaction; never CWE-840. Composition (= `proto-grpcweb-reflect`+`discover`) — **zero new crate over that baseline**. | yes |
| `proto-h2-reflect` (v18) | off | Leg 1 — native-HTTP/2 server-reflection: `src/transport/h2grpc.rs` (OUTSIDE `src/detect/**`) tonic-free `h2 0.4`+rustls(ring) ALPN-`h2` single-request-then-half-close `ServerReflectionInfo` client, reached ONLY via the gated read door `Harness::inject_h2_reflect` (returns a NON-transport `ServerReflectionResponse`); lifts `schema_coverage`→`supported` recording `reflect_transport="native-h2"` for origins that answer native `application/grpc` AND reflect (else `Degraded`). A **disclosed SECOND physical egress socket**, machine-enforced (send-monopoly `src/transport/**` + `h2grpc` caller-scope scan + `no_smuggle` companion, firing controls). Adds the EXACT 9-crate delta `{either,fnv,h2,itertools,prost,prost-derive,prost-reflect,prost-types,tokio-util}` — default graph byte-unchanged. | yes |

The **Tier-5 browser sidecar** ships as a **separate workspace member** (`evocrawl-sidecar`, a
GNU-target binary carrying `chromiumoxide`), NOT a feature of the core — so the default `evocrawl`
graph never links a browser (BUILD-06). The **`persist`** feature (redb resumable frontier) shipped in
v4 as an off-by-default flag (above), gated so the default graph is byte-identical.

## Invariants (held every phase, re-verified at release)

- The default **and** `jstier4_qjs` musl builds are **fully static** (`ldd` → not a dynamic executable).
- **rustls only** — no `openssl-sys` / `native-tls` / `aws-lc-*` / `boring*` in `Cargo.lock`; a
  **single** `reqwest` (0.13) in the tree; TLS via rustls + ring + webpki-roots.
- **Browser isolation (v3)** — the default `evocrawl` graph (`cargo tree -p evocrawl`) carries no
  browser/OpenSSL/native-tls/`*-sys` crate (only pure-Rust `openssl-probe`); the browser lives only
  in the separate `evocrawl-sidecar` artifact. Enforced by `scripts/isolation-gate.sh` + two source
  guards, proven fireable by a negative control.
- Tests are **deterministic and network-free** (in-process fixtures only; the real-Chrome sidecar
  acceptance is out-of-band, `#[ignore]` + `--features sidecar`).
- **Send monopoly (v2/v3)** — no `reqwest` / `.send()` / `.execute()` token appears in any
  `src/detect/` file except `harness.rs`, nor anywhere under `src/evo/**` (incl. `sidecar_executor.rs`,
  which uses `tokio::process` IPC only) except the `test-bypass` control; the `review03` /
  `evo_send_monopoly` tests and SMTC `send-monopoly` spec enforce it at release.
