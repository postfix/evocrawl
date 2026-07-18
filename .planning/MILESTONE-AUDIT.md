---
author: architect
responsible: architect
kind: milestone-audit
milestone: v7.0 — Injection oracle suite
verdict: PASS — v7.0 SHIPPED (phases 40-45; all 17 requirements met; independent security review PASSED, no High/Critical; the one Medium found (char-boundary panic on hostile bodies) was FIXED + regression-tested at close; default binary byte-unchanged, driver-verified). Milestone-close gate presented to the co-driver.
date: 2026-07-17
grounding: HIGH — system re-read from HEAD (all 7 oracle files + registration + send-monopoly grep), NOT the phase SUMMARYs. Driver-verified: default `cargo test` == 346/0 (unchanged by v7); `--features inject` == 424/0 (incl. 2 new panic-regression tests); `--features inject,proto` == 437/0. Send-monopoly: zero `reqwest`/`.send(`/`.execute(` tokens in any of the 7 `src/detect/*.rs` oracle files (the only matches are doc-comments declaring the discipline); `review03_send_monopoly` PASS under `--features inject`, FIRES under `--features inject,test-bypass`. Byte-unchanged default: `nm` cfg-coverage gate green (default rlib has no `inject`-only symbols) + default test count unchanged; absolute `cargo tree` md5 is toolchain/env-dependent (verified before==after in-env, zero new crates). Independent read-only security review (SecurityReviewV7) returned PASSED (0 High/0 Critical); its one Medium fixed at close (commit 9ea96ed).
---

# Milestone Audit — EvoCrawl (Rust) v7.0 "Injection oracle suite"

## Milestone intent (from PROJECT.md / REQUIREMENTS.md / ROADMAP.md)
Add server-side **injection detection breadth** on the shipped v1-v6 product: a per-class **black-box
in-band injection oracle** for SEVEN families — SSTI, reflected command injection, open redirect, path
traversal/LFI, SQLi (error + boolean-differential), NoSQLi, and header/host injection — run over the
already-shipped attack surface (HTTP + v6-recovered OpenAPI/REST/GraphQL/WS), reusing the shipped v2
detect engine + the one gated `Harness`. Under the three locked constraints (single-static-musl default
byte-unchanged, ONE gated send chokepoint, black-box) + the 8 guardrails, with every oracle behind one
off-by-default `inject` feature. Blind/out-of-band variants deferred to v8. Risk-first order: foundation +
honesty spine (P40) → reflection oracles SSTI+cmdi (P41) → open-redirect + path-traversal (P42) →
differential SQLi+NoSQLi (P43) → header/host DEGRADED (P44) → honest output + determinism + close (P45).

## Refinement check — does the concrete system satisfy the abstract intent?
**Yes.** Verified by a re-read of the shipped code from HEAD + driver-run suites + an independent security
review (not by trusting the phase SUMMARYs):

- **The foundation is real + byte-neutral (P40).** One off-by-default `inject` feature gates all seven
  oracle modules + the shared `src/detect/inject/{budget,coverage,differential,synth,reserved,mod}.rs`. The
  §9.3 `CapabilityStatus` honesty enum was relocated `src/protocol/capability.rs` → `src/capability.rs`
  under `cfg(any(proto,inject))` (re-exported from `protocol`, golden-wire-label tested) so it compiles in an
  inject-only build. One new `Locus::Header{name}` + a `build_request` header arm — which REUSES the
  existing `send()` door (no new harness send method, confirmed at `harness.rs`). Per-family reserved
  `EnumBudget` partitions prevent cross-family + XSS/IDOR starvation. The local `nm` cfg-coverage gate is the
  load-bearing byte-unchanged proof (the CI-only binary-hash is honestly marked, not faked).
- **All seven oracles are sound in-band, materialization/differential — not substring (P41-44).** Reflection
  families (SSTI arithmetic `{{a*b}}`→product; reflected-cmdi command-output `uid=` shape; open-redirect
  off-origin `Location`/meta compare) reuse the `xss.rs` canary discipline — a substring is never a finding,
  each with a firing negative control. Differential families (SQLi boolean; NoSQLi operator) reuse
  `idor::{normalize,similarity}` via the P40 stability-baselined three-way helper; SQLi error-fingerprints
  are differential (absent from benign baseline) AND not-a-substring-of-payload [RT:M3]; NoSQLi synthesizes a
  bracket-operator key with a round-trip-validated percent-encode [RT:M4]. Path-traversal uses line-anchored
  known-file signatures + benign-baseline diff, widening path-segment candidates ONLY in its own
  `inject`-gated `candidates()` (the shared `CandidateExtractor` is byte-frozen [RT:B2], verified). Time-based
  and blind variants are excluded (→ v8).
- **The one send chokepoint held (send-monopoly, load-bearing).** Every probe rides `Harness::inject` /
  `inject_json`; NO oracle file contains a `reqwest`/`.send(`/`.execute(`/socket token (grep-confirmed — the
  only matches are the doc-comments declaring the rule). `review03_send_monopoly` PASSES under `--features
  inject` and FIRES under `--features inject,test-bypass`. The `Locus::Header` value injection stays inside
  `harness.rs::build_request`.
- **Honesty is enforced (§9.3, P40/P44/P45).** Every applicable family reports a `CapabilityStatus`;
  reflected-cmdi and header/host ship `Degraded` (not `Supported`) — reflected/Set-Cookie/body-split
  confirmable, blind/CRLF/reset-poisoning honestly not-assessed (→ v8). `NotObserved` is never `NotPresent`
  (test-enforced); a never-fired-but-applicable family + (in a no-`proto` build) the JSON/REST/GraphQL/WS
  planes render `Unavailable`, never omitted. The per-family coverage table renders across JSON/NDJSON/SARIF;
  each finding's SARIF rule auto-derives from `kind`+`cwe`.
- **Determinism + byte-unchanged default hold (P45).** Seeded ChaCha canaries, fixed probe sets, bounded
  windows, net-free in-process fixtures; the default dep-graph + `cargo test` (346/0) are unchanged; the
  banned-dep-class gate is green in BOTH `--features inject` and `--features inject,proto`.

## Per-requirement verdict (met — code + test + review grounded)
- **INJ-01..05 (feature gate / `Locus::Header` / `CapabilityStatus` relocate / coverage hook / protocol reuse):** MET — P40; cfg-coverage gate, golden wire-label test, budget no-starvation test, `all(inject,proto)` synth helper.
- **SSTI-01 / CMDI-01 (reflection oracles):** MET — P41; arithmetic-materialization + command-output canaries, negative controls; cmdi ships `Degraded` [RT:m1].
- **REDIR-01 / TRAV-01 (open-redirect / path-traversal):** MET — P42; off-origin FIRM + JS-nav DiscoveryOnly; line-anchored signatures + baseline diff; shared extractor byte-frozen [RT:B2].
- **SQLI-01 / NOSQLI-01 (differential oracles):** MET — P43; error-differential+not-substring [RT:M3] + boolean three-way; operator differential + bracket-key round-trip [RT:M4]; C2/H2 negative controls.
- **HDR-01 (header/host, DEGRADED):** MET — P44; host-reflection + Set-Cookie/body-split; `retain_headers` kept bounded (recorded decision D44-1); ships `Degraded`.
- **OUT-10 (honest output all formats):** MET — P45; family coverage table in JSON/NDJSON/SARIF; both host-injection/644 + header-injection/113 rules; no-`proto` planes `Unavailable`.
- **SEC-08 (safe + scoped egress):** MET — P45; read-safe, origin-scoped, send-monopoly-gated + firing negative control; security review area (a)(b)(d) PASS.
- **BUILD-13 / BUILD-14 (byte-unchanged + banned-dep matrix + net-free determinism):** MET (local half) — cfg-coverage gate + cargo-tree unchanged + no new crate + matrix green both feature sets; binary-hash/ldd/reproducible CI-only.

## Independent security review (SecurityReviewV7) — PASSED
0 High / 0 Critical (close gate satisfied). All 7 security claims (send-monopoly, read-safe, origin-scoped
credentials, honest coverage, bounded/deterministic, byte-unchanged default) CONFIRMED against HEAD.
- **1 Medium — FIXED at close (commit 9ea96ed):** three sites byte-sliced attacker-controlled response
  bodies after char-based scanning (`open_redirect.rs` meta/js, `header_injection.rs` scheme-word),
  panicking on multibyte input; since `run_scan` catches `Err` but not panics, a hostile target aborted the
  whole scan. Now char-boundary-safe (`len_utf8` / `is_char_boundary` floor / `char_indices`) with two firing
  regression tests. Did not breach targets, leak credentials, or bypass send-monopoly.
- **1 Info — inherited, not v7:** `read_capped_body` enforces the 10 MiB cap on declared Content-Length only;
  a chunked/no-CL hostile body is bounded only by the 30 s timeout (shipped F13-01 behavior, shared by all
  detectors; v7 adds no new read path). Routed as inherited hardening (future).

## Guardrails (8) — held
Single-static-musl default byte-unchanged (cfg-coverage gate); ONE gated send chokepoint (grep + firing
control); black-box only; no un-earned abstraction (7 additive detectors, blind/OOB + other families
deferred); honesty contract (§9.3, cmdi+header/host Degraded, no NotPresent); origin-scoping (SEC-08); no new
banned dep class (ZERO new crates); determinism (seeded canaries, reserved budgets, bounded windows).

## Honest limits (v7)
Blind/out-of-band (time-based SQLi/cmdi, SSRF, OOB XXE, RFI) deferred to v8 (OAST). Header/host ships
`Degraded` (CRLF bounded by `retain_headers`; reset/cache-poisoning → v8). Other injection families (LDAP,
XPath, SSI, EL, XML, in-band XXE) explicitly out of scope (stated in REQUIREMENTS Out-of-Scope; in-band XXE
noted as a cheap future candidate reusing the TRAV oracle). The musl static-LINK / ldd / reproducible-byte-
hash legs are CI-ONLY (toolchain absent locally) — marked, not faked; the dependency-CLASS gate is the
runnable local release leg and is green. **Process caveats (this run):** (1) v6.0's implementation was never
git-committed before this milestone — v6 code + v7 phase-40 share the baseline commit `549ff02` (v6 per-phase
granularity unrecoverable; disclosed, not hidden); (2) the `./anvil` ledger sidecar is absent in this env
(`anvil` on PATH is Foundry) so typed records were authored to the RECORDS.md schema but not machine-
validated — `anvil-cc` itself works and was used for the docs commits.

## Close decision
v7.0 SHIPPED: all 17 requirements met, independent security review PASSED (0 High/Critical; the one Medium
fixed + regression-tested at close), MILESTONE-AUDIT PASS (HIGH grounding, system re-read). Presented to the
co-driver at the close gate.
