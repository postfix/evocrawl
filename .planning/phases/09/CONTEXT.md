---
author: architect
responsible: architect
phase: 9
phase_type: documentation
hard_bar: true
security_relevant: true
design_fork: false
status: ready_for_planning
parent_artifacts:
  - .planning/ROADMAP.md
  - .planning/REQUIREMENTS.md
---

# Phase 9: Independent Security Review of v1 & Remediation — Context

**Gathered:** 2026-07-15
**Status:** Ready for planning

<domain>
## Phase Boundary

An adversarial, independent security review of the shipped v1.0 Rust binary.
The deliverable is a **threat model + source→sink taint audit** covering five target areas, a
remediation tail for every Critical/High finding, and two whole-crate SMTC re-runnable specs that
will be re-checked every detection phase.

This phase produces NO scanner code — it hardens the substrate the scanner will reuse. It is the
**gate** for phases 10–13: no detection work begins until this phase passes verification.

What is NOT in scope: any new feature, any phase-10+ code, any architecture redesign. If the audit
surfaces a structural weakness that needs a phase-level redesign, that is escalated to the co-driver
as a scope decision, not absorbed silently (MINOR-5 / ROADMAP §Phase 9 success criterion 2).

</domain>

<decisions>
## Implementation Decisions

### Audit targets (fixed by ROADMAP.md / REQUIREMENTS.md)

Five target areas; each must receive a `PASS`/`gaps_found` verdict + evidence tier:

- **D-01 SEC-02 credential-origin gate** — `AuthContext::send()` (src/auth.rs:277) is the Rust
  send gate; `AuthScope` (src/auth.rs:156) holds the origin whitelist; `OriginScopedJar`
  (src/auth.rs:487) gates cookies at the `CookieStore` level. The audit must trace ALL five
  auth mechanisms (Basic, Digest, Bearer/API-key, ImportedSession, Form-login + OAuth2) through
  their send paths and verify that none attach credentials to an off-origin request. That includes
  the OAuth2 token-exchange client (redirect-none confirmed, src/oauth.rs line 1–10) and the
  form-login client (redirects ON — the redirect target must not receive credentials).
  The send-site inventory: `fetch.rs::build_crawl_client`, `fetch.rs::build_login_client`,
  `auth.rs::AuthContext::send`, `login.rs` (form POST), `oauth.rs` (token exchange closure).

- **D-02 SEC-01 / SSRF — redirect scope** — `scope.rs::in_scope()` / `scope.rs::authority()` are
  the scope gate. The audit must verify: (a) the crawl loop enforces scope before following a
  redirect (not after); (b) the scope is authority-keyed (host:port), so a same-host different-port
  redirect target is out of scope; (c) whether IPv6/decimal/octal/URL-trick encoding of internal
  ranges can bypass `url::Url` host parsing; (d) DNS-rebinding: the current check is at parse-time,
  not pre-send — is this the design intent (flag as risk if so).

- **D-03 QuickJS Tier-4 sandbox** — The three bounds MUST fire:
  (1) memory: `set_memory_limit` (default 16 MB, src/qjs.rs:93),
  (2) stack: `set_max_stack_size` (default 512 KB, src/qjs.rs:94),
  (3) wall-clock: `set_interrupt_handler` (interrupt-after-budget, src/qjs.rs:50/69).
  The audit must verify: `rust-alloc`/`allocator` feature NOT enabled in Cargo.toml (the module
  doc warns this makes `set_memory_limit` a no-op); every host binding (`__ev_req`/`__ev_route`)
  is record-only and performs NO I/O; `rquickjs` version is current and CVE-checked; the HARNESS
  constant stubs all DOM/timer/storage surface and emits nothing to the network.

- **D-04 Secret non-leak** — Credentials must never reach logs or structured output. The audit
  checks: `Auth::Debug` impl redacts all secrets (src/auth.rs:118–145); `FormLogin::Debug` redacts
  password (src/login.rs); `sensitive_value()` marks auth headers as sensitive in reqwest; `Config`
  debug/serialization doesn't emit raw credentials; `report.rs` and `handlers.rs` structured output
  redact secrets.

- **D-05 Parser / resource exhaustion** — HTML parse, JS parse, link extraction on a hostile page:
  `scraper` has no built-in memory ceiling (audit required); reqwest body size limit (check
  `content_length` / `bytes()` usage in `fetch.rs`/`crawl.rs`); JS script size fed to QuickJS
  (Tier-4 engine imposes a memory bound but not an input-size check pre-parse); robots.txt parser
  large-input behavior.

### Evidence tooling and tier (critical decision given session state)

- **D-06 Evidence tier cap: Structural** — The SMTC LSP semantic layer is cold (gopls
  `initialize` returned `lsp_init_failed` at session start; `smtc inspect type --name ReloginGuard`
  returned `lsp_available: false`). SMTC structural analysis IS available (families: structural,
  security, lifecycle, protocol; 33 sinks detected; analysis freshness: cached 2026-07-14).
  **Every verdict in this phase's audit must be annotated with its evidence tier (Structural /
  Manual-read / Test) — no Decision-tier claims this session.** If a claim cannot be evidenced at
  Structural or better, it is flagged as a gap requiring human review, not asserted as PASS.

- **D-07 SMTC Rust taint limitation** — SMTC's 33 sinks are all JavaScript files (legacy
  `crawl/` scripts). SMTC structural taint analysis does NOT reach the Rust HTTP send sites for
  this project index. Rust taint tracing will use: `smtc callers --name AuthContext::send` (or
  equivalent), `smtc review blast-radius`, and direct code-read + `grep` to enumerate all send
  call sites. This is sufficient for Structural-tier evidence but must not be labeled Decision-tier.

### SMTC spec authoring (REVIEW-03)

- **D-08 Whole-crate spec requirement** — The two required specs must be SMTC analyzer specs
  (`.smtc/analyzers/*.yaml`), written to scan the **full source tree** (not fixed to v1 symbol
  paths), so re-running them in Phase 13 against the scanner code actually detects a new un-gated
  send-site or stray credential attach:

  **Spec A: `sec02-credential-origin`** — Verifies that every call site that attaches
  Authorization headers, API-key headers, or passes an `AuthContext` into a send call is gated
  through `AuthContext::send()` (which enforces `AuthScope`). A direct `reqwest::Client::get()` or
  `RequestBuilder::header(AUTHORIZATION, …)` outside `AuthContext::send()` fails the spec.

  **Spec B: `send-monopoly`** — Once detect:: module exists (Phase 10+), verifies no symbol under
  `detect::` except the harness reaches `reqwest::Client::{get,post,put,delete,execute,request}`
  or imports `reqwest`. Phase 9's job is to **author the spec** and prove it fireable with a
  negative control (a deliberate one-line bypass must make it fail). The spec will produce `PASS`
  on the v1 codebase (no detect:: module yet) — that is the expected baseline.

  Specs live in `.smtc/analyzers/`. They use the SMTC YAML spec format (see
  `smtc spec list --root .` for examples once authored).

### Findings disposition

- **D-09 Critical/High gate** — A Critical finding must be remediated (with a regression test
  proving the fix) or explicitly risk-accepted by the co-driver **before phase verification**.
  No open Critical/High at close. A Critical requiring >1 phase of rework is surfaced as a
  co-driver scope decision immediately, not silently absorbed.

- **D-10 Medium/Low treatment** — Documented in the audit artifact; tracked as tech debt or
  risk-accepted by the architect. Do not block the phase.

- **D-11 Regression test shape** — Fix tests live in `tests/auth.rs` (existing) or a new
  `tests/sec_regression.rs`. They must be: deterministic, network-free (no live server), and
  cover the exact behavior the finding proved was missing.

### the agent's Discretion

- Ordering of the five audit areas within the phase plan: architect/security-engineer may choose
  the safest-risk-first ordering (SEC-02 first is recommended given it's the most complex).
- Format of the threat model artifact (prose + typed records vs SMTC spec output): choose the
  format that produces the most grounded evidence. Typed `finding` records are recommended.
- Whether to use `smtc analyze security` / `smtc analyze taint` for initial surface enumeration
  (recommended) before diving into code-read: yes, use it — it provides a fast Structural-tier
  overview even if Rust sinks don't appear.

</decisions>

<disciplines>
## Lenses surfaced for this phase

~~~yaml
disciplines:
  - section: "inline"
    name: "evidence-first"
    scope: ["audit artifact", "all verdict claims", "CONTEXT.md findings"]
    guidance: >
      Every verdict (PASS / gaps_found) must cite a source file + line range.
      Prose assertions without a code citation are not verdicts — they are hypotheses.
      If you cannot cite, you cannot conclude.
    rationale: >
      A security review that cites nothing is indistinguishable from a rubber stamp.
      This phase's value is in grounded claims that can be re-checked by the next engineer.
    override_signals:
      - >
        Well-known language-level properties (e.g. "Rust does not allow data races in safe code")
        that have no useful per-line citation — cite the property class, not a line.
      - >
        Properties where the evidence IS the absence of a pattern (e.g. "no call site reaches X")
        — the evidence is the enumeration of call sites checked, not a single line.

  - section: "inline"
    name: "tier-honest"
    scope: ["every audit verdict", "SMTC query results", "REVIEW-03 specs"]
    guidance: >
      Every claim is labeled with its evidence tier: Structural (SMTC structural/grep),
      Manual-read (read + reason over code), or Test (test passes). No claim is labeled
      Decision-tier (LSP-grounded) this session — the LSP is cold.
      A claim that cannot be grounded at Structural or better is a gap, not a PASS.
    rationale: >
      The SMTC LSP failed to initialize. Overclaiming evidence tier corrupts the audit
      and makes re-runs in Phase 13 unreliable (they'd compare against an inflated baseline).
    override_signals:
      - >
        If the LSP warms during this session (smtc inspect type returns lsp_available: true
        on retry), upgrade relevant claims to Decision-tier and annotate with the retry evidence.
~~~

</disciplines>

<canonical_refs>
## Canonical References

**Downstream agents MUST read these before planning or implementing.**

### Phase requirements
- `.planning/REQUIREMENTS.md §REVIEW` — REVIEW-01, REVIEW-02, REVIEW-03 (the three reqs this phase satisfies)
- `.planning/ROADMAP.md §Phase 9` — success criteria + standing invariants

### v1.0 baseline
- `.planning/MILESTONE-AUDIT.md` — v1 shipped state; what was deferred (security review deferred to Phase 9)
- `tests/auth.rs` — existing auth regression tests (the regression baseline to preserve and extend)
- `tests/qjs_tier4.rs` — QuickJS Tier-4 standing evidence (bound tests)

### Audit target source files (read before planning audit steps)
- `src/auth.rs` — SEC-02 implementation: `AuthContext::send()`, `AuthScope`, `OriginScopedJar`; `Auth::Debug` redaction
- `src/fetch.rs` — HTTP client builders: `build_crawl_client` (no redirects), `build_login_client` (redirects ON)
- `src/oauth.rs` — OAuth2 token exchange: custom `AsyncHttpClient` closure, `redirect::Policy::none()`
- `src/login.rs` — Form-login: GET login page → parse form → POST credentials; `FormLogin::Debug` redaction
- `src/scope.rs` — SEC-01: `Scope::in_scope()`, `authority()` (host:port keyed)
- `src/crawl.rs` — Redirect handling in the crawl loop; where scope check is called relative to redirect follow
- `src/qjs.rs` — Tier-4 QuickJS: three bounds, `HARNESS` const, `__ev_req`/`__ev_route` host sinks
- `Cargo.toml` — feature flags (must verify `rquickjs` has no `rust-alloc`/`allocator` feature enabled)

### SMTC spec authoring reference
- `smtc spec list --root .` — lists existing specs once authored (empty initially)
- `smtc spec run --root . --name <spec>` — re-runs a spec

</canonical_refs>

<code_context>
## Existing Code Insights

### Reusable assets
- `AuthContext::send()` (auth.rs:277) — the send gate; this is the chokepoint for SEC-02.
  Any future detection send must funnel through this or its successor. Its callers define the
  full send-site inventory.
- `OriginScopedJar` (auth.rs:487) — port-aware cookie gate; this is the correct model for
  Phase-10 multi-identity isolation (IDOR precondition).
- `Scope::in_scope()` / `authority()` (scope.rs) — the SEC-01 scope gate; detection must
  enforce this same check.
- `QjsBounds::default()` (qjs.rs:90) — 16 MB / 512 KB / wall-clock; these defaults are the
  baseline for the QuickJS audit.

### Established patterns
- **Credential redaction in Debug**: `Auth::Debug` and `FormLogin::Debug` both elide secrets;
  `sensitive_value()` marks reqwest headers sensitive. The audit must verify coverage is complete.
- **No `default_headers`**: per SEC-02 doc, credentials are per-request, not via client default
  headers. The audit must confirm this is true for all five auth mechanisms.
- **Two distinct reqwest clients**: `build_crawl_client` (no redirects) vs `build_login_client`
  (redirects ON). The redirect behavior difference is intentional and must be audited for SEC-01
  implications (login-flow redirect targets receive cookies from the shared jar — is that correct?).

### Integration points
- SMTC structural: `smtc callers --root . --name "AuthContext::send"` → enumerate send callers.
- SMTC taint: `smtc analyze security --root .` → entry-points + sinks (structural tier; Rust sinks
  currently 0 in the index — this is expected given the JS-heavy crawl/ directory dominates; Rust
  sources must be traced manually).
- `smtc freshness --root .` → confirm analysis is not stale before running taint queries.

</code_context>

<specifics>
## Specific Requirements

- **Send-monopoly spec baseline**: In Phase 9 there is no `detect::` module, so the
  `send-monopoly` spec MUST return PASS on the v1 codebase. The negative control is: introduce a
  deliberate one-line bypass in a scratch file (or a `#[cfg(test)]` block), confirm the spec fails,
  then remove it. This proves the spec is fireable before any detection code exists.

- **Whole-crate scope for specs**: The REVIEW-03 requirement explicitly says "whole-crate" and
  "NOT fixed to v1 symbols". The specs must use a file-glob or module pattern that will still cover
  `src/detect/` when it's created in Phase 10, not a hardcoded symbol list.

- **No new HTTP deps during remediation**: If a finding requires a fix, the fix must not introduce
  a new HTTP/TLS/browser dependency. The single-static-binary invariant holds even during
  remediation.

</specifics>

<deferred>
## Deferred Ideas

None — discussion stayed within phase scope.

All v3+ deferred items remain in REQUIREMENTS.md §v3.0+ (DOM-XSS, Tier-5, evo-search, etc.).

</deferred>

---

*Phase: 09-independent-security-review*
*Context gathered: 2026-07-15*
