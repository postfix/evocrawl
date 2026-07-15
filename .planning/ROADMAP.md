# Roadmap: EvoCrawl (Rust) — v2.0 Scanner (active detection)

## Overview

Turn the shipped v1.0 attack-surface crawler into a scanner that actively finds **reflected +
stored XSS** and **IDOR**, staying a single static musl binary. **Risk-first, gate-first:**
Phase 9 retires the deferred-security-review debt *before* any active-scanning code exists — an
active scanner reuses and multiplies the blast radius of exactly the surfaces (SEC-02 credential
gate, SEC-01/SSRF, the QuickJS sandbox) that were shipped un-reviewed, so those must be proven
safe first. Phase 10 builds the safe substrate (a shared injection harness that inherits every v1
target-safety gate by construction) plus the findings model. Phases 11–12 add one detector each
on that substrate. Phase 13 ships it (SARIF, release, full suite, and a re-run of the Phase-9
architectural safety checks against the new scanner code).

> Grounded in `.planning/research/v2-SUMMARY.md` (+ per-dimension `v2-XSS/IDOR/ENGINE/STACK.md`).
> Reuse-first (no new C/OpenSSL/2nd-TLS/browser dep — single binary holds); safety inherited by
> construction (detectors are pure `candidates`/`judge`, only the harness sends); detection is a
> separate pass over a *frozen* surface; v1 `FetchedPage` discards bodies (injector owns its fetch).
>
> **Incorporates the independent roadmap red-team** (`.planning/ROADMAP-REDTEAM.md`, verdict
> SHIP-WITH-CHANGES). Folded: the send-monopoly safety check promoted to a **standing invariant**
> with a negative control (was only verified at ship — BLOCKER-1); Phase-9 SEC-02/send-monopoly
> checks required to be **whole-crate** specs, not v1 unit tests (MAJOR-1); IDOR identities need
> **isolated clients+jars**, not one shared `AuthContext` (MAJOR-2); ENGINE-04 split into 04a
> (frozen surface, Phase 10) / 04b (stored re-observation, verified Phase 11) (MAJOR-3); SEC-04's
> **method-gate** made explicit — `is_destructive` is method-blind (MAJOR-4); a **shared
> vulnerable-fixture harness** given an owner (Phase 10) so 11∥12 truly parallelize (MAJOR-5); the
> `Candidate` must bind a **concrete re-issuable request** since the normalized surface drops
> ids/query values (MAJOR-6); plus per-context XSS and distinct-per-owner IDOR criteria (MINORs).

## Standing invariants (verified EVERY phase)

- **Single static binary:** the default-feature build for `x86_64-unknown-linux-musl` stays
  fully static — every phase's verification includes `ldd target/…/evocrawl` → "not a dynamic
  executable". No new C/OpenSSL/second-TLS/HTTP or browser dependency enters the tree.
- **rustls only:** no `native-tls`/OpenSSL in the dependency tree (checked each phase).
- **Deterministic tests:** no phase introduces a network-dependent or flaky test.
- **Safety by construction (new for v2):** every detection request goes through the shared
  injection harness (scope → destructive+method → budget → rate → SEC-02 credential gate);
  credentials are never emitted unredacted; injection responses never re-enter the crawl frontier.
- **Send-monopoly (new for v2; from Phase 10 onward):** a whole-crate architectural/taint check
  (authored in Phase 9, REVIEW-03) **fails** if any symbol under `detect::` except the harness
  reaches request-send / imports the HTTP client. It is re-run **every** detection phase, and is
  proven fireable by a negative control (a deliberate one-line bypass makes it fail). This is the
  milestone's #1 safety property; it is not deferred to ship.

## Phases

- [ ] **Phase 9: Independent security review of v1 & remediation** - adversarial threat model + source→sink taint audit (SEC-02, SEC-01/SSRF, QuickJS sandbox, secret non-leak, parser exhaustion); Critical/High findings fixed-with-test or risk-accepted; SEC-02 + send-monopoly captured as re-runnable **whole-crate** specs. **Gates all detection work.**
- [ ] **Phase 10: Detection engine, injection harness & findings** - pluggable `Detector` framework over the frozen surface (no re-crawl); shared harness enforcing scope/destructive+method/rate/budget/SEC-02 by construction; per-identity isolated clients+jars; concrete-request `Candidate` model; shared vulnerable-fixture harness; findings model (JSON/NDJSON) with redacted reproducible request; `--scan` CLI
- [ ] **Phase 11: Reflected + stored XSS detector** - canary → context-classify → context-fitted breakout; structural re-parse oracle (unencoded breakout only, per-context); stored marker tracking across the re-observation pass (ENGINE-04b)
- [ ] **Phase 12: IDOR detector** - second + anonymous identity (isolated jars); `{id}`-endpoint candidate selection; same-object cross-identity differential replay with a similarity oracle vs owner/denied baselines; read-only by default
- [ ] **Phase 13: SARIF export, release & hardening** - SARIF 2.1.0 output; reproducible static musl release; full deterministic test suite; re-run Phase-9 whole-crate safety specs against the scanner code

## Phase Details

### Phase 9: Independent security review of v1 & remediation
**Goal**: Close the deferred-security-review debt before any active-scanning code exists. An
independent, adversarial threat model + source→sink taint audit of v1, remediation of the
serious findings, and re-runnable capture of the key safety checks as whole-crate specs.
**Depends on**: Nothing (first v2 phase) — gates Phases 10–13.
**Requirements**: REVIEW-01, REVIEW-02, REVIEW-03
**Success Criteria** (what must be TRUE):
  1. A threat model + taint audit exists covering each target with a `PASS`/`gaps_found` verdict + evidence tier: **SEC-02** credential origin gate across all 5 auth mechanisms (host+port keyed; no `default_headers`/stray attach); **SEC-01** redirect scope / SSRF (chain can't escape; URL-trick/rebinding resistance; internal-range reachability); **QuickJS Tier-4 sandbox** (3 bounds fire → `Bounded`; `rquickjs` `rust-alloc`/`allocator` OFF; every host binding record-only/no-I/O; rquickjs pinned + CVE-checked); **secret non-leak** to logs/output; **parser/resource exhaustion**
  2. Every Critical/High finding is remediated with a regression test proving the fix, or explicitly risk-accepted by the co-driver — recorded as a typed verdict; the phase does not pass with an open Critical/High. **Any Critical requiring more than one phase of rework is surfaced to the co-driver as a scope decision, not absorbed silently into this phase** (MINOR-5)
  3. SMTC taint tooling is used as the evidence (`analyze entry-points | sinks | taint | security`) and graded by evidence tier; verdicts are reproducible
  4. The **SEC-02 credential-origin** check and the **send-monopoly** check (no `detect::` symbol except the harness reaches request-send) are captured as re-runnable **whole-crate SMTC specs** — scanning the full source tree, NOT fixed to v1 symbols and NOT "and/or a unit test" — so re-running them in a later phase actually detects a new un-gated send-site or stray credential attach. The SEC-01 / QuickJS-binding checks may be specs and/or tests (REVIEW-03)
**Plans**: TBD

### Phase 10: Detection engine, injection harness & findings output
**Goal**: The safe substrate every detector plugs into — a pluggable detector framework driven
by a shared injection/replay harness that inherits all v1 target-safety gates, plus the findings
data model, the concrete-request candidate model, the shared vulnerable-fixture harness, and the
`--scan` CLI. No real vulnerability detector yet; proven end-to-end with a test detector + safety
tests (incl. a negative control).
**Depends on**: Phase 9 (the reused primitives must be proven safe; fixes landed).
**Requirements**: ENGINE-01, ENGINE-02, ENGINE-03, ENGINE-04a, SEC-03, SEC-04, OUT-03, OUT-04
**Plan note**: the plan MUST split into two verifiable slices — (a) engine+harness+SEC-03/04 driven
by a stub-finding test detector, (b) findings model + OUT-03/04 serialization/redaction/curl — so
sign-off is not a single 8-way rubber-stamp (MINOR-1).
**Success Criteria**:
  1. A `Detector` trait + ordered registry (`--scan a,b`, each toggleable) runs over a frozen `AttackSurface` with no re-crawl (ENGINE-01, ENGINE-04a); a test detector drives `candidates → harness → judge → Finding` end-to-end (unit + integration); injection responses do not appear in the crawl frontier
  2. A `Candidate` binds a **concrete, re-issuable request** — method + concrete URL + the injectable param/segment locus — reconstructed from `pages[]`/`discovered_endpoints[]` (NOT from the lossy normalized `endpoints[]`, which drops ids/query values); a unit test shows a `{id}` endpoint and a query-param endpoint each yield a concrete candidate (MAJOR-6)
  3. The shared harness enforces, **by construction**: scope (an off-scope injection is refused — SEC-03); the SEC-02 credential gate (a same-host-different-port / redirect probe carries no credentials — SEC-03); per-host rate limiting; the injection budget (ENGINE-03, stops cleanly flushing partial findings); and the **send-monopoly** — the Phase-9 whole-crate spec passes AND is shown to **fail on a deliberately introduced bypass** (negative control) (ENGINE-02, BLOCKER-1)
  4. SEC-04 method-gate: any **non-idempotent method** (POST/PUT/PATCH/DELETE) is default-denied *independent of the URL*, with `destructive::is_destructive` applied as an additional URL-token filter; destructive forms are never auto-submitted; `--allow-destructive` is required to override — tested with both a token-URL GET denial and a non-token `POST` denial (SEC-04, MAJOR-4)
  5. **Multi-identity isolation:** the harness holds N identities each with its **own client + `OriginScopedJar`**; the anonymous leg provably sends no `Cookie` header (test) — SEC-02 cookie-gating being client-level, a second `AuthContext` alone is insufficient (MAJOR-2, precondition for Phase 12)
  6. A **shared vulnerable-fixture harness** (`tests/common` or a test-only feature) exists with a stable endpoint-registration API and the *safe* baseline endpoints, driven by the test detector — so Phases 11/12 only *register* their vuln endpoints against a frozen interface and can run in parallel without shared-file churn (MAJOR-5)
  7. Findings serialize alongside the existing surface as JSON + NDJSON `kind:finding` with severity summary, each carrying a reproducible request record + `curl` with credentials **redacted by default** (OUT-03/04)
  8. Standing invariants hold: `ldd` clean, no new C/TLS dep, deterministic tests, send-monopoly spec green
**Plans**: TBD

### Phase 11: Reflected + stored XSS detector
**Goal**: The first real detector — reflected and stored XSS via a no-browser structural oracle
on the Phase-10 substrate; also the phase that exercises and verifies the stored re-observation pass.
**Depends on**: Phase 10 (engine + harness + findings + fixture harness). Independent of Phase 12.
**Requirements**: XSS-01, XSS-02, XSS-03, XSS-04, ENGINE-04b
**Success Criteria**:
  1. Reflected-XSS: a unique canary is injected per candidate param; only on reflection is the HTML context classified (`scraper`) and a context-fitted breakout probe issued (XSS-01); dedup per `(endpoint,param,context)` and per-param bound hold (XSS-04)
  2. The oracle reports a finding **only** when breakout metacharacters survive unencoded (structural re-parse shows injected live markup), with context + `Firm`/`Tentative` confidence. The "no false positive" claim is proven **per context**: at least an HTML-text, a **quoted-attribute** (`"`-escape), and a **`<script>`-string** breakout each fire, and each has a matching **encoded/escaped negative control** that yields no finding (XSS-02, MINOR-2)
  3. Stored-XSS: a marker injected at one endpoint and later observed as an unencoded breakout on a re-crawled page is reported with both injection-point and observation-point — this exercises and verifies the **re-observation pass** end-to-end (XSS-03, ENGINE-04b)
  4. Verified against intentionally-vulnerable endpoints (reflected + stored + an HTML-encoding echo for the FP control) **registered against the Phase-10 fixture harness**; probes are inert markers, never destructive
**Plans**: TBD

### Phase 12: IDOR detector
**Goal**: IDOR/BOLA detection via same-object cross-identity differential replay over the
pre-normalized `{id}` surface, on the Phase-10 substrate.
**Depends on**: Phase 10 (engine + harness + findings + multi-identity isolation + fixture harness). Independent of Phase 11.
**Requirements**: IDOR-01, IDOR-02, IDOR-03, IDOR-04
**Success Criteria**:
  1. A second identity (any existing auth mechanism) and an anonymous identity are configurable, **each with an isolated client+jar** (the anon leg carries no session cookie — reuses the Phase-10 isolation); object-referencing endpoints (`{id}` templates / id-like params) are selected as candidates (IDOR-01)
  2. **Same-object** cross-identity replay (owner vs other-identity vs anonymous) classifies by status + response similarity against owner-baseline and denied-baseline and reports a finding when a cross-identity request returns the owner's object — verified against a **distinct-per-owner** vulnerable fixture (owner-A sees object-A, owner-B sees object-B), asserting **both** directions: fires when A reads B's object, silent when the distinctness precondition fails (A and B see identical content) (IDOR-02, MINOR-3). *Cross-object-id probing is v3 (MINOR-4).*
  3. Replay is read-only (GET) by default; mutating replay requires `--allow-destructive` and respects the SEC-04 method-gate (IDOR-03)
  4. False positives are controlled: a public resource (served identically to the anonymous leg) produces no finding; a distinctness precondition + similarity-not-equality with nonce normalization are applied (IDOR-04)
  5. Vulnerable endpoints registered against the Phase-10 fixture harness; standing invariants incl. send-monopoly hold
**Plans**: TBD

### Phase 13: SARIF export, release & hardening
**Goal**: Ship it — SARIF interop, a reproducible static release, the full deterministic suite,
and a carry-forward re-run of the Phase-9 whole-crate safety specs against the new scanner code.
**Depends on**: Phases 11 + 12 (detectors + output complete).
**Requirements**: OUT-05, BUILD-04, BUILD-05
**Success Criteria**:
  1. `--format sarif` emits valid SARIF 2.1.0 (findings → `result` with ruleId/level/locations/security-severity/fingerprints) ingestible by a standard consumer (OUT-05)
  2. The release build produces a stripped **single static musl binary** with the scanner included and **no new C/OpenSSL/2nd-TLS/browser dependency** (`ldd` clean, `Cargo.lock` audited) — BUILD-04
  3. A deterministic, network-free test suite (unit oracles with canned responses + integration against the shared fixture harness with the XSS/IDOR vulnerable endpoints) passes end to end (BUILD-05)
  4. The Phase-9 **whole-crate** SEC-02 + send-monopoly specs (REVIEW-03) are re-run against the final scanner code and pass — the scanner added no un-gated send-site, no stray credential attach, and did not reintroduce a reviewed-away risk
  5. User + contributor docs updated for scanning (`--scan`, identities, budget, SARIF)
**Plans**: TBD

## Progress

**Execution Order:** 9 → 10 → (11 ∥ 12) → 13  (11 and 12 both depend only on 10 and may be parallelized once the Phase-10 fixture harness + multi-identity isolation exist)

| Phase | Plans Complete | Status | Completed |
|-------|----------------|--------|-----------|
| 9. Independent security review of v1 & remediation | 0/TBD | Not started | - |
| 10. Detection engine, injection harness & findings | 0/TBD | Not started | - |
| 11. Reflected + stored XSS detector | 0/TBD | Not started | - |
| 12. IDOR detector | 0/TBD | Not started | - |
| 13. SARIF export, release & hardening | 0/TBD | Not started | - |

## Requirement → Phase traceability

| Phase | Requirements |
|---|---|
| 9 | REVIEW-01, REVIEW-02, REVIEW-03 |
| 10 | ENGINE-01, ENGINE-02, ENGINE-03, ENGINE-04a, SEC-03, SEC-04, OUT-03, OUT-04 |
| 11 | XSS-01, XSS-02, XSS-03, XSS-04, ENGINE-04b |
| 12 | IDOR-01, IDOR-02, IDOR-03, IDOR-04 |
| 13 | OUT-05, BUILD-04, BUILD-05 |

_All 23 v2.0 requirements mapped (REVIEW 3, ENGINE 5, XSS 4, IDOR 4, SEC 2, OUT 3, BUILD 2). Coverage: 100%._
