---
author: architect
responsible: architect
kind: milestone-audit
milestone: v2.0 — Scanner (active detection)
verdict: PASS — v2.0 SHIPPED (independent security review DONE this milestone; 1 High remediated with test)
date: 2026-07-15
grounding: HIGH — architect re-verified the built system from HEAD (build + full test suite both feature sets + static musl binary + specs + live scan), not from phase summaries. v1.0 audit retained below.
---

# Milestone Audit — EvoCrawl (Rust) v2.0 "Scanner (active detection)"

## Milestone intent (from PROJECT.md / REQUIREMENTS.md / ROADMAP.md)
Turn the shipped v1.0 attack-surface crawler into a scanner that actively finds **reflected +
stored XSS** and **IDOR**, after an independent security review hardens v1 — staying a single
static musl binary. Risk-first: retire the deferred v1 security-review debt before any
active-scanning code exists; build a safe shared injection substrate (safety inherited by
construction); add one detector each on it; ship with SARIF + a re-run of the safety specs.

## Refinement check — does the concrete system satisfy the abstract intent?
**Yes.** Verified by independent re-read + re-run from HEAD (not by trusting SUMMARYs):

| Evidence | Result |
|---|---|
| Default test suite (native) | **137 passed / 0 failed** |
| `--features jstier4_qjs` suite | **148 passed / 0 failed** |
| Static release binary | `x86_64-unknown-linux-musl` release: `ldd` → **"not a dynamic executable"**, `file` → statically linked, stripped (~5.4 MB) |
| TLS/dep invariant (BUILD-04) | no `native-tls`/`openssl-sys`/`aws-lc` in tree; only pre-existing pure-Rust `openssl-probe` transitive; one new dep all milestone = pure-Rust `serde_urlencoded` (reqwest `form`) |
| Send-monopoly (ENGINE-02) | `.smtc/analyzers/send-monopoly.yaml` → 0 findings; `review03` cargo test green; **negative control empirically proven** (a bypass in a non-harness detect file makes review03 FAIL; reverted → PASS) |
| SEC-02 spec | `.smtc/analyzers/sec02-credential-origin.yaml` → 0 findings |
| Live scan (real binary) | `evocrawl scan surface.json --format sarif` emits valid SARIF 2.1.0 and completes cleanly even against an unreachable candidate host (fault tolerance) |

## Requirement coverage (23/23, per-phase VERIFICATION.md + independent re-verify)
- **REVIEW-01..03** (P9): independent adversarial review of v1 (SEC-02, SEC-01/SSRF, QuickJS sandbox, secret non-leak, parser exhaustion); the one High (F09-01 unbounded body) remediated with tests; SEC-02 + send-monopoly captured as whole-crate SMTC specs — PASS.
- **ENGINE-01..04a** (P10): `Detector` trait + toggleable registry over a **frozen** surface (no re-crawl); concrete re-issuable `Candidate` (MAJOR-6, from `pages[]`/`forms[]` not the lossy `endpoints[]`); shared harness send-monopoly (ENGINE-02, negative-control proven); atomic injection budget (ENGINE-03) — PASS (test detector drives end-to-end).
- **ENGINE-04b** (P11): stored re-observation pass via `Harness::observe` (gated read-only GET) — PASS (stored-XSS test observes marker on a different page than injection).
- **SEC-03/04** (P10): scope + credential gate on every injection; non-idempotent-method default-deny + `is_destructive` URL filter + `--allow-destructive` — PASS (tests incl. same-host-different-port no-creds, POST denial).
- **XSS-01..04** (P11): per-candidate canary → context-classify → context-fitted breakout; **structural** scraper re-parse oracle (Firm/Tentative); 3 contexts (HTML-text, quoted-attr, script-string) each FIRE with a matching **encoded negative control** yielding no finding; dedup per (endpoint,param,context) — PASS.
- **IDOR-01..04** (P12 + gap-closure): second + anonymous identity, each isolated client+jar (MAJOR-2, anon sends no cookie); same-object cross-identity differential replay with Jaccard similarity + distinctness precondition + denied-baseline; fires both directions on distinct-per-owner fixture; public + proper-authz controls silent; read-only default; **identities CLI-configurable** (`--auth-*` owner + `--idor-*` second) proven by an end-to-end `idor_cli` test — PASS.
- **OUT-03/04/05** (P10/P13): findings as JSON + NDJSON `kind:finding` with severity summary; reproducible request + `curl` with credentials **redacted**; **SARIF 2.1.0** export (deduped rules, level/security-severity mapping, CWE, stable fingerprints) — PASS.
- **BUILD-04/05** (P13): single static musl binary, no new C/TLS/browser dep; deterministic network-free suite (in-process fixtures) — PASS.

## Findings routed & closed this milestone
- **IDOR-01 CLI-configurability gap** (found by architect at P12 verify): the detector was proven but unreachable from the CLI (no second-identity flags). Routed as a gap-closure pass → owner `--auth-*` + `--idor-*` flags + jar-accepting identity + end-to-end `idor_cli` test. **Closed.**
- **Scan fault-tolerance bug** (found by architect at P13 verify via real CLI smoke): one unreachable candidate aborted the whole scan. Fixed centrally in `run_scan` (log-and-continue, flush partials) + regression test. **Closed.**
- **F13-01 (High): unbounded injection-response body read** (found by the independent security review — an F09-01 regression in the new harness). Remediated: 10 MiB cap (`read_capped_body`) on all three harness read sites + regression test. **Closed.**
- **F13-02 / F13-03 (Info):** argv-cred parity with v1 (env-var alt = tracked debt); SMTC-Rust-index limitation (real enforcement is cargo tests). **Accepted as tracked tech-debt.**

## Honest grade & notes
- **Grade: HIGH.** Rests on an actual build + both full test suites (137 / 148) + the static musl binary + the SMTC specs + a live SARIF scan — re-run first-hand at close, not trusted from summaries. Correctness grounding is the compiler + deterministic tests + the structural XSS oracle's per-context negative controls + the empirically-fired send-monopoly negative control (strong, not a formal proof).
- **Refusal-rate note:** this milestone did NOT pass frictionlessly — the independent security review caught a real High (F13-01), and architect verification caught two further gaps (IDOR CLI, scan fault-tolerance). All three were routed and closed with tests. The verification spine was exercised, not rubber-stamped.

## Residual v3 debt (tracked, not blocking)
- DOM/blind XSS + Tier-5 real-DOM rendering + live-DOM taint (the self-containment-breaker).
- Cross-object-id IDOR probing (needs a second identity's crawl surface); evolutionary/coverage-feedback search.
- Env-var alternatives for scan/IDOR credential flags (F13-02); Rust-level SMTC taint coverage once the daemon matures (F13-03).
- redb/persist resumable frontier; non-Linux release targets.

## Verdict
**v2.0 Scanner is COMPLETE, matches milestone intent, and is SHIPPABLE** — all 23 requirements
satisfied and independently re-verified from HEAD (137 + 148 tests, static musl binary, safety specs
clean, live SARIF scan). The independent v1 security review (deferred from v1.0) was **done this
milestone**; the one High it surfaced in the new scanner (F13-01) is remediated with a test. Docs
(README + `docs/ARCHITECTURE.md`/`BUILD.md` + `.planning/codebase/MAP.md`) refreshed to HEAD.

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
