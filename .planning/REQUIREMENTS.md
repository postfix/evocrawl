# Requirements: EvoCrawl (Rust) — v2.0 Scanner (active detection)

Milestone type: **brownfield build** on the shipped v1.0 foundation. Turn the v1
attack-surface crawler into a scanner that actively finds **reflected + stored XSS** and
**IDOR**, after an independent security review hardens v1. Stays a single static musl binary.

Every requirement is **testable** and user/behavior-centric. Detection design is grounded in
`.planning/research/v2-SUMMARY.md` (+ `v2-XSS.md`, `v2-IDOR.md`, `v2-ENGINE.md`, `v2-STACK.md`).

REQ-ID format: `CATEGORY-NN`. **New** categories: REVIEW, ENGINE, XSS, IDOR. **Extended** from
v1: SEC (target-safety), OUT (output), BUILD (packaging). v1 numbers continue (SEC-03+, OUT-03+,
BUILD-04+).

> **v1.0 requirements (CRAWL / EXTRACT / AUTH×5 / SEC-01/02 / RENDER / OUT-01/02 / BUILD-01/03):
> all 27 VALIDATED and SHIPPED** — see `.planning/MILESTONE-AUDIT.md` and `git` history of this
> file. They are the foundation this milestone builds on and are not re-listed here.

## v2.0 Requirements

### REVIEW — Independent security review of v1 (Phase 1; gates all detection work)
- [ ] **REVIEW-01**: An independent, adversarial threat model + source→sink taint audit of v1 is produced covering, each with a `PASS`/`gaps_found` verdict + evidence tier: the **SEC-02 credential origin gate** (all 5 auth mechanisms), **SEC-01 redirect scope / SSRF**, the **QuickJS Tier-4 sandbox** (resource bounds + host-binding escape surface + `rust-alloc` OFF + rquickjs CVE currency), **secret non-leak to logs/output**, and **parser/resource exhaustion**.
- [ ] **REVIEW-02**: Every Critical/High finding is either remediated (with a regression test proving the fix) or explicitly risk-accepted by the co-driver, **before** detector work proceeds — the review verdict gates the milestone.
- [ ] **REVIEW-03**: The SEC-01 / SEC-02 / QuickJS taint checks from the review are captured as **re-runnable** checks (SMTC analyzer specs and/or tests) so they can be re-run against the new scanner code as a later-phase gate.

### ENGINE — Detection engine + shared injection harness
- [ ] **ENGINE-01**: A pluggable detector framework runs detection over the crawler's attack-surface output **without re-crawling**; detectors are registered and individually toggled from the CLI/config (e.g. `--scan xss,idor`), mirroring the v1 analysis-ladder idiom.
- [ ] **ENGINE-02**: **Every** detector request funnels through one shared injection harness that enforces, by construction, scope (SEC-01), the destructive-action guard (stricter than crawling — see SEC-04), per-host rate limiting, and the SEC-02 credential origin gate — no detector issues its own unguarded request. This send-monopoly is enforced by a **whole-crate architectural/taint check** that fails if any symbol under `detect::` except the harness reaches request-send / imports the HTTP client (see REVIEW-03), proven fireable by a negative control.
- [ ] **ENGINE-03**: A hard injection budget (configurable total + per-endpoint request caps) bounds every scan and stops it **cleanly**, flushing partial findings, when exhausted.
- [ ] **ENGINE-04a**: Detection runs as a separate pass over a **frozen** attack surface (crawl → inject); injection responses never re-enter the crawl frontier.
- [ ] **ENGINE-04b**: A re-observation (re-crawl) pass exists for stored findings — after injection, response bodies are re-scanned for registered markers, tying each observation back to its injection point.

### XSS — Active reflected + stored XSS detection (no live browser)
- [ ] **XSS-01**: Reflected-XSS detection injects a unique high-entropy canary into each candidate input/parameter and, only when the canary reflects, classifies the reflection's HTML context (text / quoted+unquoted attribute / `<script>` / URL / comment / CSS) and issues a context-fitted breakout probe.
- [ ] **XSS-02**: The reflected-XSS oracle reports a finding **only** when breakout metacharacters survive **unencoded** such that a re-parse of the response shows injected live markup (structural oracle, not substring match), labeling the reflection context and a `Firm`/`Tentative` confidence. It asserts injectability, not execution.
- [ ] **XSS-03**: Stored-XSS detection tracks injected markers across pages — a marker injected at one endpoint and later observed (as an unencoded breakout) on a re-crawled page is reported with **both** its injection-point and observation-point.
- [ ] **XSS-04**: XSS probes are inert self-identifying markers (no destructive or persistent live payloads), deduplicated per `(endpoint, param, context)`, and bounded per parameter.

### IDOR — IDOR / broken-object-level-authorization detection
- [ ] **IDOR-01**: IDOR detection accepts a **second identity** (and supports an **anonymous** identity) configured via any existing auth mechanism, and selects object-referencing endpoints (normalized `{id}` templates / id-like params from the v1 surface) as candidates. **Each identity presents an isolated client + cookie jar** so the legs are truly distinct — the anonymous leg provably sends no session cookie (SEC-02 cookie-gating is client-level via `OriginScopedJar`, so a second `AuthContext` alone is not sufficient).
- [ ] **IDOR-02**: For each candidate, the detector replays the **same object request under a different identity** (owner vs other-identity vs anonymous) and classifies by status + response similarity against an owner-baseline and a denied-baseline; it reports a finding when a cross-identity request succeeds and returns the owner's object. *(Cross-object-id probing — requesting identity-B's ids as identity-A — needs a second identity's crawl surface and is deferred to v3.)*
- [ ] **IDOR-03**: IDOR replay is **read-only (GET) by default**; mutating replay (PUT/POST/DELETE) requires explicit `--allow-destructive` and always respects the destructive-action guard.
- [ ] **IDOR-04**: IDOR false positives are controlled — a public-resource guard (via the anonymous leg), a distinctness precondition, and similarity-not-equality comparison with nonce/timestamp normalization.

### SEC — Scanner target-safety (extends v1 SEC-01/02)
- [ ] **SEC-03**: The scanner never sends an injection out of scope and never leaks credentials on an injected request or in output — SEC-01 and SEC-02 hold for detection exactly as for crawling — verified by test (including a same-host-different-port and a redirect case).
- [ ] **SEC-04**: The scanner default-denies destructive/state-changing injection: any **non-idempotent method** (POST/PUT/PATCH/DELETE) is denied independent of the URL, `destructive::is_destructive` is applied as an *additional* URL-token filter (it is method-blind on its own), and destructive forms are never auto-submitted; any such action requires an explicit `--allow-destructive` opt-in.

### OUT — Findings output (extends v1 OUT-01/02)
- [ ] **OUT-03**: Findings are emitted as structured records (detector type, severity, confidence, CWE, endpoint/param, payload, evidence) alongside the existing attack-surface report (JSON + NDJSON), and summarized by severity in the human-readable summary.
- [ ] **OUT-04**: Each finding carries a reproducible request record + `curl`-equivalent with credentials **redacted by default** (reusing v1's secret-redaction discipline).
- [ ] **OUT-05**: Findings can be exported as **SARIF 2.1.0** for CI ingestion (GitHub code-scanning / GitLab / DefectDojo).

### BUILD — Packaging & quality (extends v1 BUILD)
- [ ] **BUILD-04**: The scanner ships in the **same single statically-linked musl binary** — no new C/OpenSSL/second-TLS/HTTP or browser dependency; the single-binary invariant is preserved (verified on the release build).
- [ ] **BUILD-05**: Detection has a deterministic, network-free test suite (unit oracles with canned responses + integration against the bundled local test server extended with intentionally-vulnerable endpoints for XSS and IDOR).

## v3.0+ (Deferred — the product vision beyond this milestone)
- **DOM-based / blind XSS** — needs a real DOM + JS engine + live-DOM taint; pairs with the Tier-5 render tier. Requires an out-of-band collaborator server for blind XSS.
- **Tier-5 real-DOM rendering** (WPE-WebKit / Servo out-of-process sidecar) + live-DOM taint — the only self-containment-breaker.
- **Evolutionary/genetic state-exploration search** + **coverage-feedback fitness** (needs target instrumentation).
- WAF-evasion payload mutation; automated account provisioning; sequential-id brute-forcing at volume; cross-object-id IDOR probing (needs a second identity's crawl surface).
- redb/persist resumable frontier; non-Linux release targets; distributed/multi-node crawling.

## Out of Scope (v2.0, with reasoning)
- **DOM/blind XSS & any real-DOM rendering** — no browser this milestone; detection is limited to server-observable (reflected/stored) contexts. This is what keeps v2.0 a single static binary. Deferred to v3 with Tier-5.
- **Evolutionary search / coverage feedback** — needs instrumentation; orthogonal to active detection; v3.
- **Execution confirmation of XSS** — impossible black-box without a DOM; we assert injectability (unencoded breakout), honestly labeled, and defer execution-proof to v3.
- **Mutating/write attacks by default** — an active scanner must not damage the target; write-IDOR and destructive injection are opt-in only.

## Traceability
*(Phase mapping filled in by ROADMAP.md.)*

| REQ-ID | Phase |
|---|---|
| REVIEW-01, REVIEW-02, REVIEW-03 | 9 |
| ENGINE-01, ENGINE-02, ENGINE-03, ENGINE-04a, SEC-03, SEC-04, OUT-03, OUT-04 | 10 |
| XSS-01, XSS-02, XSS-03, XSS-04, ENGINE-04b | 11 |
| IDOR-01, IDOR-02, IDOR-03, IDOR-04 | 12 |
| OUT-05, BUILD-04, BUILD-05 | 13 |

_All 23 v2.0 requirements mapped (REVIEW 3, ENGINE 5, XSS 4, IDOR 4, SEC 2, OUT 3, BUILD 2). Coverage: 100%._
