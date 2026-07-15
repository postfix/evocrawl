---
author: architect
responsible: architect
kind: research-summary
milestone: v2.0 — Scanner (active detection)
grounding: MEDIUM-HIGH — synthesized from 4 parallel research candidates, each grounded in v1 source (by file:symbol) + cited prior art; crate/version claims verified against Cargo.toml/Cargo.lock. Not yet code-verified against a running build.
parent_artifacts: [v2-XSS.md, v2-IDOR.md, v2-ENGINE.md, v2-STACK.md]
---

# v2.0 Research Summary — Scanner (active detection)

Synthesis of the four detection-domain research candidates for the v2.0 milestone:
turning the v1 attack-surface crawler into a scanner that actively finds **reflected +
stored XSS** and **IDOR**, after an independent security review hardens v1. Detailed
candidates: `v2-XSS.md`, `v2-IDOR.md`, `v2-ENGINE.md`, `v2-STACK.md`.

## Headline findings

1. **Reuse-first: almost no new dependencies.** The detection engine is a *consumer* of v1
   output and reuses v1's HTTP/credential/politeness machinery verbatim. `reqwest 0.13`
   (rustls-ring), `scraper 0.27` (re-exports `html5ever`, pure-Rust/musl-clean), `regex`,
   `serde_json` — all already in the tree — cover the injector, the HTML-context oracle, and
   SARIF output. The **only** candidate new dep is `similar 3.1.1` (pure-Rust text diff) for
   IDOR response comparison, and it's **optional** (a std-only shingle/Jaccard similarity
   avoids it). **No new C/OpenSSL/2nd-TLS dep — the single-static-musl invariant holds.**
   Rejected: isahc/curl, any 2nd HTTP client, headless-browser drivers (that's v3 Tier-5).

2. **Safety is inherited by construction, not re-derived.** An active scanner is more
   dangerous than a crawler (it *fabricates* requests, mutates state, amplifies volume, can
   be redirected). The design rule: **a detector never builds its own client or calls
   `.send()`** — every request funnels through one shared harness that applies the v1 gates
   `scope::in_scope` (SEC-01) → `destructive::is_destructive` (CRAWL-06, *stricter* for
   injection) → new `RequestBudget` → `ratelimit` (CRAWL-05) → `AuthContext::send` (SEC-02
   origin gate). Target-safety cannot be gotten wrong per-detector.

3. **Detection is a separate pass over a frozen surface.** Default flow is
   **crawl → inject → (re-crawl for stored)**. Injection responses never re-enter the
   frontier. A frozen `AttackSurface` makes IDOR reasoning complete and the run reproducible.

4. **Architectural flag (for plan time): v1 discards response bodies.** `crawl::FetchedPage`
   stores only `{url,status,depth,discovered,auth_state}` and drops the body. The injector
   must own its own fetch path (reusing the client + all gates) and retain response bodies
   *transiently* for the oracle. This is the one real structural change to accommodate.

## Detection capabilities (features)

**Table-stakes (this milestone):**
- **Reflected XSS** — black-box oracle (DalFox/Wapiti pattern, no browser): high-entropy
  canary probe → if reflected, classify HTML context with `scraper` (text / quoted+unquoted
  attr / `<script>` / URL / comment / CSS) → context-fitted breakout probe → **oracle =
  structural re-parse**: did the breakout metacharacters survive **unencoded** so the parser
  now sees injected live markup? Reports "reflection with unencoded breakout in <context>",
  `confidence: Firm|Tentative`. **Asserts injectability, not execution** (honest black-box claim).
- **Stored XSS** — inject markers everywhere, then re-crawl and sweep every response body for
  any registered marker's unencoded breakout; finding records both injection-point and
  observation-point (entry→exit mapping).
- **IDOR/BOLA** — two-identity (+ anonymous) differential replay over the already-normalized
  `{id}` endpoints (`surface::is_dynamic`/`is_uuid` give object positions *for free*). Oracle
  = response differential (status + robust similarity vs owner-baseline and denied-baseline).
  **Read-only (GET) by default**; mutating replay is behind `--allow-destructive` + the
  destructive guard. FP control via anon-public guard, distinctness precondition, nonce
  normalization, similarity-not-equality.
- **Findings output** — structured `report::Finding` (detector, severity, confidence, CWE,
  endpoint/param, payload, reflection_context/diff evidence, **reproducible redacted request +
  curl**) alongside the existing `AttackSurface`; NDJSON `kind:finding`; human-summary block.

**Differentiators (cheap, worth taking):**
- **SARIF 2.1.0 export** (`serde_json` already present) — findings ingestible by GitHub
  code-scanning / GitLab / DefectDojo for a CI-deployable single binary.
- Leveraging the pre-normalized `{id}` surface for IDOR candidate selection (most tools
  re-derive object positions; we get them from EXTRACT-03).

**Anti-features (explicitly NOT this milestone):**
- DOM-based / blind XSS, browser callbacks, out-of-band collaborator server → v3 (Tier-5).
- WAF-evasion payload mutation (noisy against prod, scope creep).
- Automated account provisioning / sequential-id brute force at volume (destructive, noisy).
- Any real-DOM rendering, evolutionary search, coverage-feedback fitness → v3.

## Engine architecture (design shape for planning)

- New `src/detect/` module: `Detector` trait (`id` / `candidates(&surface)→Vec<Candidate>` /
  `judge(&ProbeResult)→Vec<Finding>` — pure, no I/O), mirroring the proven
  `ladder::Tier`/`Ladder`/`LadderConfig` idiom (ordered registry, per-detector `--detect xss,idor` toggles).
- `src/detect/harness.rs` `InjectCtx` holds `Arc`-shared v1 primitives (client, scope, rate,
  auth, optional `alt_auth` 2nd identity, destructive blocklist, relogin, `RequestBudget`).
- Findings extend `src/report.rs`; reproduction record **redacts credentials by default**
  (reuse `auth::sensitive_value` discipline — SEC-02's spirit extended to output).
- CLI/config (`src/cli.rs`, `src/config.rs`): a `--scan xss,idor` toggle (off by default) with
  `--scan-rate`/`--scan-max-requests`/`--scan-dry-run`/`--idor-identity`/`--idor-baseline`, or
  a `Scan` subcommand over a saved `AttackSurface` (matches "no re-crawl"). Second IDOR
  identity reuses `src/auth.rs`/`session.rs` per-identity clients; secrets via `config::Secret`.

## Security review of v1 (Phase 1 — gates everything)

Independent, adversarial (falsify SEC-01/SEC-02, don't assume). Method: STRIDE threat model of
the *tool-as-target* (a crawler ingests fully attacker-controlled input) + source→sink taint
audit; verdict `PASS` (gate provably dominates every source→sink path) vs `gaps_found` (≥1
bypassable path, each with severity + repro + fix). **Audit targets + severity ceilings:**

| Target | What to check | Ceiling |
|---|---|---|
| **SEC-02 credential origin gate** (`auth.rs`/`oauth.rs`/`session.rs`) — the crown jewel | every credential-attach site (Basic/Bearer/OAuth/API-key/Digest/extra-headers) routes through `AuthContext::{apply,send}` behind `AuthScope::allows`; authority = host+**port**; no `default_headers`/stray `.bearer_auth`; `OriginScopedJar` offers cookies only to auth origin | **Critical** (cred exfil) |
| **SEC-01 redirect scope / SSRF** (`scope.rs`/`crawl.rs`) | redirect target scope-checked before follow; chain can't escape; hop-bounded; `in_scope`/`authority` resists userinfo `@` / IDN / decimal-IP / scheme / DNS-rebinding; internal-range (169.254.169.254 / RFC1918) reachability | **High** (Critical if creds also leak) |
| **QuickJS Tier-4 sandbox** (`qjs.rs`) — only place v1 executes hostile code | 3 bounds fire → `Bounded` (mem/stack/interrupt); `rquickjs` `rust-alloc`/`allocator` **OFF** (else `set_memory_limit` NO-OPs); every host binding (`__ev_req`/`__ev_route`/`HARNESS`) is **record-only, no I/O**; rquickjs pinned + CVE-tracked (C engine shares host address space) | **Critical** (guest-JS→host RCE) |
| **Secret non-leak to logs/output** | `Debug` redaction on `Auth`/`OAuth2Settings`/`FormLogin` + the new `RequestRecord` | **High** |
| **Parser/resource exhaustion** (`extract`/`jsanalyze`/`scraper`/oxc/tree-sitter) | no panic/OOM/quadratic blowup on hostile HTML/JS; worker panic ≠ run abort | **Medium** |

Tooling: `smtc analyze entry-points | sinks | taint | security` (Rust first-classed) as the
*evidence*; reviewer checklist + adversarial repro as the *confirmation*; grade by evidence
tier. Severity = CVSS v3.1/v4.0 → Critical/High/Medium/Low/Info (SARIF-exportable).
**Gate carry-forward:** re-run the P1 taint specs against the new scanner code (P2+) — the
scanner reuses and stresses exactly the reviewed surfaces and multiplies blast radius via
multi-identity replay.

## Watch out for (pitfalls → prevention → owning phase)

- **Runaway injection volume / target damage** → hard `RequestBudget` (total + per-endpoint),
  shared per-host rate limiter, crawl-then-inject phasing, mutating methods default-denied. *(engine phase)*
- **Detector bypasses a safety gate** → detectors are pure `candidates`/`judge`; only the
  harness sends; enforce with a review rule (no `reqwest` import in `detect::` except harness). *(engine phase)*
- **Credential leak via findings output** → redact `RequestRecord` by default; reuse `sensitive_value`. *(engine phase)*
- **False positives** (XSS reflection ≠ execution; IDOR nonce/shared-data noise) → structural
  re-parse oracle (not substring); similarity-not-equality diff + anon-public guard; honest
  `Firm|Tentative` confidence; DOM/blind XSS deferred (no fake fallback). *(XSS/IDOR phases)*
- **musl/static regressions** → no new C/OpenSSL dep; verify at plan time; `async-trait` is
  pure-Rust (or hand-roll `BoxFuture`). *(engine phase)*
- **Destructive injection** (POST/PUT/DELETE to state-changing endpoints) → stricter-than-crawl
  destructive guard; `--allow-destructive` opt-in; no auto-submit destructive forms. *(engine phase)*

## Prior art (borrow ideas, not code)
DalFox (canary→context→breakout reflected XSS) · Wapiti (mod_xss reflected + mod_permanentxss
stored — closest no-browser architectural match) · ZAP Alert 40012 + Access-Control add-on ·
nuclei (declarative fuzz placeholders/matchers; non-headless tokenizer context analyzer) ·
Burp **Autorize** / AuthMatrix (differential multi-identity replay — the IDOR reference design) ·
Arachni (detect→verify meta-analysis). Full citations in the per-dimension files.
