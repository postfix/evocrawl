---
author: architect
responsible: architect
kind: milestone-audit
milestone: v1.0 — Foundation Crawler
verdict: PASS — v1.0 SHIPPED (independent security review deferred to v2 per co-driver)
date: 2026-07-14
grounding: HIGH — architect re-verified the built system from HEAD (build + full test suite + live E2E), not from phase summaries
---

# Milestone Audit — EvoCrawl (Rust) v1.0 "Foundation Crawler"

## Milestone intent (from PROJECT.md / REQUIREMENTS.md)
An authenticated, single-static-binary Rust security-testing crawler with a cost-graduated
content-analysis ladder, producing a structured attack-surface inventory. Evolutionary
search + active vuln detection deliberately deferred to v2.

## Refinement check — does the concrete system satisfy the abstract intent?
**Yes.** Verified by independent re-read from HEAD (commit `6a0a398`), not by trusting SUMMARYs:

| Evidence | Result |
|---|---|
| Full test suite (all features, native) | **106 passed / 0 failed** (59 lib + 47 across integration bins) |
| Static release binary `file` | `ELF 64-bit … statically linked, stripped` (5.46 MB) |
| Feature matrix (default/jstier2_ts/jstier4_qjs/perf-alloc/all-on) | all build static+stripped (5.46–6.85 MB); default fully static |
| TLS invariant | `Cargo.lock`: no openssl-sys / native-tls / aws-lc-sys; single reqwest 0.13.4; rustls-ring |
| **Live E2E** (static binary vs local server) | crawled 4 pages, extracted 2 forms + typed inputs, 5 endpoints, valid JSON report; **`/logout` correctly NOT crawled** (CRAWL-06 verified live) |

## Requirement coverage (27/27, per-phase VERIFICATION.md + audit)
- **CRAWL-01..06** (P2): concurrency, normalized-dedup frontier, scope, limits, politeness (robots+rate), destructive-action avoidance — PASS (E2E-confirmed for scope + destructive).
- **EXTRACT-01..03** (P2/P3): links→frontier, forms+typed inputs, normalized param/endpoint inventory — PASS (E2E-confirmed forms+endpoints).
- **AUTH-01..06** (P4/P5): form login (CSRF capture), Basic/Digest, Bearer/API-key, session import, OAuth2 (PKCE+client-creds via closure — no second TLS stack), bounded re-login — PASS (tests).
- **SEC-01/02** (P2/P4): redirect scope-check; no credential/cookie leakage cross-origin (sink-verified, incl. OriginScopedJar closing a port-blind leak) — PASS.
- **RENDER-01..05** (P6/P7): tiered ladder (escalate-only-when-justified), Tier-2 static JS (oxc), Tier-3 handlers, Tier-4 bounded QuickJS (memory/stack/interrupt limits functionally enforced; hostile scripts killed, crawl survives), single-binary invariant across tiers — PASS.
- **OUT-01/02** (P3): structured JSON/NDJSON report + human summary — PASS (E2E-confirmed).
- **BUILD-01..03** (P1/P8): reproducible stripped static musl binary; CLI+config; deterministic network-free test suite — PASS.

## Measurability
- `anvil debt query`: raw_debt=0, normalized=0 (no open coordination debt).
- `anvil roadmap analyze`: all 8 phases disk=complete.
- Ledger validate: clean (warnings only on informational research/reference docs, not typed-record artifacts).
- Every phase produced CONTEXT/PLAN/SUMMARY/VERIFICATION with real command evidence; the roadmap red-team (SHIP-WITH-CHANGES) findings were all folded pre-build.

## Honest grade & notes
- **Grade: HIGH.** The audit rests on an actual build + the full test suite + a live E2E crawl, not on summaries. SMTC LSP-tier deep analysis was not separately run this session; correctness grounding is the compiler + the deterministic test suite + the E2E smoke (strong, but not a formal proof).
- The friction on this milestone was low (all phases passed first-time). Per the refusal-rate signal's intent, that warrants a note: the verification spine here is the compiler + tests + a live E2E + the pre-build red-team — exercised, not rubber-stamped. A dedicated independent security review (below) is the next real adversarial gate.

## Residual v2 debt (tracked, not blocking)
- Evolutionary/genetic state-exploration search; active XSS/IDOR detection; coverage-feedback fitness (POC ideas, deferred by design).
- **Independent security review of v1.0** — deferred to v2 per co-driver decision at close; do it before relying on the tool against untrusted targets (auth/credential taint, SEC-01/02, QuickJS sandbox, redirect/SSRF).
- Tier-5 full rendering (Servo/WebKit) + taint — the only self-containment-breaker; v2 sidecar.
- `persist`/redb resumable frontier — declared v2-optional, not implemented.
- Non-Linux release targets.

## Verdict
**v1.0 foundation is COMPLETE, matches milestone intent, and is SHIPPED** (commit `6a0a398`; audit
grounded in build + 106 tests + live E2E). Per co-driver decision the independent **security review
is deferred to v2** (tracked in v2 debt above and MILESTONES.md) — recommended before the tool is
run against untrusted targets. Docs (README + `docs/`) shipped in Phase 8 and are current to HEAD.
