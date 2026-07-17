# Requirements: EvoCrawl (Rust) — v7.0 Injection oracle suite

Milestone type: **brownfield build** on the shipped v1.0–v6.0 foundation. Add server-side injection
**detection breadth**: a per-class **black-box injection oracle** for each of SEVEN families —
**SSTI, open redirect, path traversal/LFI, SQLi (error + boolean-differential), NoSQLi, header/host
injection, and reflected command injection** — run over the already-shipped attack surface (HTTP
params/forms + v6-recovered OpenAPI/REST + GraphQL + WebSocket operations), reusing the shipped v2
pluggable **detect engine** and the one gated send **`Harness`**. First detection-breadth increment
since v2's XSS/IDOR. North-star §v7; governed by the **8 adoption guardrails**
(`docs/ideal_modern_dast_architecture_REVIEW.md`).

Grounded in `.planning/research/v7/` (SUMMARY + ORACLES + STACK + ARCHITECTURE + PITFALLS, all
source-cited + confidence-graded, seams read at HEAD).

## Locked constraints (verified EVERY phase)

1. **Single-static-musl default holds — byte-unchanged default binary.** All seven oracle families sit
   behind ONE `dep:`-free, OFF-by-default cargo feature **`inject`** (mirroring `persist`/`proto`). The
   default `x86_64-unknown-linux-musl` graph gains **no crate, no C/OpenSSL/native-tls/`aws-lc-sys`/
   `*-sys`** — v7 adds **zero new crates** (all oracles reuse `regex`/`serde_json`/`url`/`scraper`/
   `reqwest`-via-`Harness`, already in the tree). `cargo tree -e no-dev` default graph unchanged; the
   banned-dep-class gate + firing negative control stay green and are **extended** to run the class
   detector against `--features inject`. `[RT:B1]` Because `cargo tree` catches only crate drift (blind to
   un-gated intra-crate codegen — the v6-B2 failure mode) and the binary-hash/`ldd`/reproducible legs are
   **CI-only** (no local musl toolchain, carried v4/v6 caveat), the **local** load-bearing proof is a
   cfg-coverage gate: the default rlib contains no `inject`-only symbols. Every v7 edit to an
   always-compiled file is wholly `#[cfg]`-gated with zero un-gated lines.
2. **Send-monopoly: ONE gated chokepoint.** Every probe funnels through the harness
   `scope → method → destructive → budget → rate` gate chain in `src/detect/harness.rs`. Oracles reuse
   the **existing** send doors (`inject` / `inject_json` / `ws_send`) and introduce **zero** new
   `reqwest`/`.send(`/`.execute(` tokens outside `harness.rs` → the `review03_send_monopoly` source-scan
   (recursive over `src/detect/**`) + `.smtc` spec (`sources:[detect]`) hold **with no extension**. No
   oracle opens a parallel client.
3. **Black-box only.** No target instrumentation. Every oracle uses only externally observable signals
   (reflected/materialized canaries, response differentials, error fingerprints, known-file signatures).
   All **blind / out-of-band** variants (time-based inference, blind SQLi/cmdi, SSRF, OOB XXE, RFI) are
   **deferred to v8.0** with the opt-in OAST collaborator — v7 ships deterministic/differential/reflection
   oracles only.
4. **One increment; honesty first.** No probe is destructive — synthesis stays read-safe (GET/idempotent);
   any write/delete stays blocked by the send-monopoly method+destructive gate (`src/destructive.rs`,
   `allow_destructive`). Every applicable family reports an honest **`CapabilityStatus`**
   (`src/protocol/capability.rs`, the 7-status §9.3 lattice: `Supported / DiscoveryOnly / Degraded /
   PolicyBlocked / Unavailable / NotObserved / Unassessed`); **`NotObserved` is never `NotPresent`** and a
   never-exercised family is never rendered "clean". Each family ships a **firing negative control** (a
   known-safe target where the oracle MUST NOT fire).

Every requirement is **testable** and behavior-centric.

REQ-ID format: `CATEGORY-NN`. **New** categories: INJ (shared foundation), SSTI, CMDI, REDIR, TRAV, SQLI,
NOSQLI, HDR. **Extended** from v1–v6: OUT, SEC, BUILD (numbering continues).

> **v1.0 (27) + v2.0 (23) + v3.0 (16) + v4.0 (22) + v5.0 (19) + v6.0 (20) reqs — all VALIDATED and
> SHIPPED.** See `.planning/MILESTONES.md` / `MILESTONE-AUDIT.md`. Not re-listed here.

## v7.0 Requirements

### INJ — shared oracle foundation + honesty spine

- [ ] **INJ-01**: All seven oracle families + their `Detector` registration sit behind one OFF-by-default
  cargo feature `inject`; the default build compiles and links none of them, and the default musl binary
  is byte-unchanged (BUILD-13 proves it locally via the cfg-coverage gate). `[RT:M1]` A v7 **budget model**
  (a reserved `EnumBudget`-style per-family partition or a documented per-family probe cap + sized default)
  ensures the 7 detectors neither starve each other nor the shipped XSS/same-object-IDOR; a net-free test
  asserts deterministic, bounded probe counts with no cross-family starvation. `[RT:m3]` The 7 detector
  `name()`s register `inject`-gated and are `--scan`-selectable, with a documented default-on-`inject` vs
  explicit-opt-in policy.
- [ ] **INJ-02**: A new `Locus::Header{name}` variant + a request-header arm in `Harness::build_request`
  let a probe be injected into a named request header through the gated send path. Back-compat: extending
  `Locus` does not break cross-version surface JSON (candidates are not serialized into the surface). Used
  only by the header/host family (HDR-01); the other six families reuse existing loci.
- [ ] **INJ-03**: The §9.3 `CapabilityStatus` 7-status lattice (currently transitively `proto`-gated) is
  **relocated to a module gated `#[cfg(any(feature="proto",feature="inject"))]`** and re-exported from
  `protocol` unchanged, so it compiles in an `inject`-only build, and is reused **verbatim** as the v7
  per-family honesty vocabulary (no new enum, no invented wire label). `NotObserved` is never conflated with
  `NotPresent` (test-enforced string discipline); a feature-disabled/absent or never-exercised family is
  present in the table, never omitted. `[RT:M2]` The move is proven neutral: an unchanged neither-feature
  default build + a `proto`-build **golden-output** test asserting the manual snake_case wire labels are
  byte-identical post-move (v6 capability-table output does not drift).
- [ ] **INJ-04**: A default-empty `inject`-gated `Detector` coverage hook threads each family's per-family
  `CapabilityStatus` row onto the `ScanReport`, so every applicable family's honest status is reported even
  when the oracle did not fire (mirrors the shipped `ScanReport.coverage` threading; shipped detectors
  untouched). `[RT:m6]` The family-coverage **row type + its snake_case wire label** are defined here (reuse
  `AdapterCapability` with an injection-appropriate relabel or a small v7 row struct) — never an
  authz-specific label on an injection family.
- [ ] **INJ-05**: Recovered protocol operations are exercised as injection candidates: OpenAPI/REST GETs
  folded into `surface.pages` are covered for free by the family detectors, and a
  `cfg(all(feature="inject",feature="proto"))`-gated helper synthesizes GraphQL/WS candidates (JSON body via
  `inject_json`, WS via `ws_send`, `PolicyBlocked` by default). `[RT:M5]` The `inject`-only (no-`proto`)
  build compiles (no missing symbol) and, per OUT-10, reports the JSON-body/REST/GraphQL/WS planes as
  `Unavailable` (feature absent) — never `NotObserved`, never omitted.

### SSTI — server-side template injection oracle

- [ ] **SSTI-01**: A `Detector` confirms SSTI only by **arithmetic materialization** — a random seeded
  operand pair injected as an engine polyglot (`{{a*b}}` etc.) renders to its product in the response
  (never the literal payload); the template engine is fingerprinted where possible; a logicless engine is
  reported `Unavailable`. Emits `kind:"ssti"` (CWE-1336) with a firing negative control (an app that
  echoes `{{a*b}}` unrendered MUST NOT fire).

### CMDI — reflected command-injection oracle

- [ ] **CMDI-01**: A `Detector` confirms OS command injection only when injected command **output** is
  reflected (a structured seeded canary producing e.g. a `uid=…` shape), never the echoed payload string.
  Blind command injection is out of scope (→ v8). `[RT:m1]` The family ships top-line status **`Degraded`**
  (reflected covered; blind reported `Unassessed`), not bare `Supported`. Emits `kind:"cmdi"` (CWE-78) with
  a firing negative control.

### REDIR — open-redirect oracle

- [ ] **REDIR-01**: A `Detector` confirms open redirect when an injected attacker-controlled URL resolves
  to an **off-origin** target in the `Location` header or a meta-refresh (server-side, `redirect(none())`
  + `url` origin compare) — FIRM; JS-navigation confirmation (needs the opt-in Tier-5 browser) is reported
  `DiscoveryOnly`, never a fabricated finding. Same-origin/relative redirects MUST NOT fire. Emits
  `kind:"open-redirect"` (CWE-601).

### TRAV — path-traversal / LFI oracle

- [ ] **TRAV-01**: A `Detector` confirms path traversal by injecting `../` sequences (+ encoded variants,
  depth ladder) at `QueryParam`/`PathSegment` loci and matching a **line-anchored known-file signature**
  (`^root:.*:0:0:`, `win.ini` `[fonts]/[extensions]`, `/proc/self/environ`) absent from a benign baseline.
  An error page quoting the path MUST NOT fire. `[RT:B2]` The path-segment widening (past `is_id_like`)
  lives **only in the traversal detector's own `inject`-gated `candidates()`**; `CandidateExtractor::{extract,
  is_id_like}` is **not** edited (a shared byte-frozen extractor whose change would regress shipped
  XSS/IDOR + the default binary) — verified by an unchanged-XSS/IDOR-candidate-set test. Emits
  `kind:"path-traversal"` (CWE-22).

### SQLI — SQL-injection oracle (in-band)

- [ ] **SQLI-01**: A `Detector` confirms SQLi in-band by (a) a DBMS **error-fingerprint** — a curated
  per-engine regex corpus (MySQL/Postgres/MSSQL/Oracle/SQLite) that `[RT:M3]` is **differential** (absent
  from the same-locus benign baseline) AND **not a substring of the injected payload** — or (b) a **boolean
  differential** — a stability baseline (same request twice ≥ threshold) then `sim(TRUE,FALSE)<θ ∧
  sim(TRUE,baseline)≥θ` reusing `idor::{normalize,similarity}`. Time-based/blind excluded (→ v8). Firing
  negative controls: a non-deterministic endpoint yields no finding (boolean/C2), AND an endpoint whose
  baseline already contains a DBMS-error-shaped string does NOT fire the error oracle (H2). Emits
  `kind:"sqli"` (CWE-89).

### NOSQLI — NoSQL-injection oracle

- [ ] **NOSQLI-01**: A `Detector` confirms NoSQL injection by an **operator-injection response
  differential** using the same stability-baselined differential as SQLI-01: JSON bodies via `inject_json`
  (`{"$ne":null}`/`{"$gt":""}`) under `proto`; query strings by `[RT:M4]` **synthesizing a bracketed-key
  candidate** (`QueryParam("param[$ne]")`) and validating the percent-encode round-trip through a fixture
  `qs`-style parser. Where the JSON door / bracket round-trip cannot be established, the arm honestly caps to
  `Unavailable`/`Degraded` — never a silent claim of query-string coverage. Emits `kind:"nosqli"` (CWE-943).

### HDR — header / host injection oracle (honestly DEGRADED)

- [ ] **HDR-01**: A `Detector` (consuming `Locus::Header`, INJ-02) confirms header/host injection by
  host-header reflection in absolute links or a `Set-Cookie`/body split, and ships an honest **`Degraded`**
  status — CRLF confirmation is bounded by the harness `retain_headers` allow-list (`harness.rs:1216`), and
  reset-poisoning + cache-poisoning are OOB (→ v8), reported as such, never as a clean pass. Whether to
  widen `retain_headers` to strengthen CRLF confirmation is a phase-level design decision (resolved at the
  phase, `anvil-design-options` if forked). Emits `kind:"host-injection"`/`"header-injection"`
  (CWE-644/113).

### OUT — Honest v7 output (extends v1–v6 OUT)

- [ ] **OUT-10**: v7 findings + per-family honest coverage serialize across JSON / NDJSON / SARIF 2.1.0:
  each family emits its `kind` + severity + CWE (`sarif.rs::rule_for` auto-derives the rule), and the
  per-family `CapabilityStatus` table renders in every format (a never-fired-but-applicable family present
  with its honest status, `NotObserved`/`Unavailable` rows never silently omitted — test-enforced). `[RT:M5]`
  In a no-`proto` build the table renders the JSON-body/REST/GraphQL/WS injection planes as `Unavailable`
  (feature absent), test-enforced.

### SEC — Injection egress stays safe & scoped (extends v1–v6 SEC)

- [ ] **SEC-08**: All oracle egress obeys the shipped safety + scoping model: probes are read-safe (no
  destructive/stacked/mutating payloads; write methods stay destructive-gated), reuse the origin-scoped
  credential model (no cross-origin credential leak), and pass through the send-monopoly chain. Verified by
  the (unextended) send-monopoly source-scan + a firing negative control that fires on a destructive or
  direct-send oracle probe.

### BUILD — Packaging, determinism & release (extends v1–v6 BUILD)

- [ ] **BUILD-13**: The default musl static binary is byte-unchanged by v7 — the `inject` feature is OFF by
  default; `cargo tree -e no-dev` default graph unchanged and adds **no crate**; the banned-dep-class gate
  + firing negative control stay green **and** are extended to assert `aws-lc-sys` / `native-tls` / `*-sys`
  absent in **both** the `--features inject` and `--features inject,proto` graphs. `[RT:B1]` The **local**
  byte-unchanged proof is the cfg-coverage gate (default rlib has no `inject`-only symbols) + an
  unchanged-default behavior test; binary-hash / `ldd` / reproducible-release are CI-only (carried caveat).
- [ ] **BUILD-14**: A deterministic, network-free test suite covers every oracle path (seeded canaries from
  the shipped `rand_chacha` RNG, fixed probe sets, bounded windows) against in-process fixture servers, with
  a **firing negative control per family**; `[RT:M5]` both `--features inject` and `--features inject,proto`
  build + test green (feature unification differs); the release (default binary + `inject` artifact) is
  reproducible (CI). `[RT:m4]` Docs are refreshed for the `inject` feature, the 7 `--scan` family names, and
  the new finding kinds/CWEs.

## Future Requirements (deferred to later milestones)

- **Blind / out-of-band injection** — time-based inference (SLEEP/`sleep` timing), blind SQLi/cmdi, SSRF,
  OOB XXE, RFI — v8.0 with the opt-in OAST collaborator.
- **Auth / session vuln families** (JWT alg/none + OAuth-flow abuse, session fixation, CSRF, CORS,
  mass-assignment) — v9.0.
- **Business-logic / workflow families** (typed invariants, workflow bypass, source-to-sink chains) — v10.0.
- **Mutating / destructive injection** (stacked queries, write-oracle payloads) — needs `allow_destructive`
  + a §7 capsule with cleanup obligations.
- **WAF/encoding-evasion payload expansion** — v7 keeps to canonical high-signal probes to preserve the FP
  contract; evasion corpora deferred.

## Out of Scope (v7.0, with reasoning)

- **Blind/OOB detection** — needs an OAST collaborator (v8); v7 ships only soundly in-band oracles to keep
  the false-positive contract honest.
- **Time-based SQLi/cmdi inference** — noisy black-box; grouped with the blind/OOB family in v8.
- **Mutating/destructive payloads** — blocked by the send-monopoly method/destructive gate; read-safe only.
- **New protocol families** (gRPC/AsyncAPI/WSDL) — additive later; v7 reuses the v6 protocol surface.
- **Grey-box target instrumentation** (DB-binlog / coverage fitness) — still black-box only.
- **Windows/macOS / non-Linux release engineering** — Linux musl static default remains the target.
- **Other injection families `[RT:M6]`** — LDAP, XPath, SSI, expression-language (OGNL/SpEL non-template),
  XML injection, and **in-band XXE** are consciously **not** in v7's co-driver-confirmed 7-family scope.
  Reason: each needs its own oracle nuance outside the seven; in-band XXE (`<!ENTITY … SYSTEM
  "file:///etc/passwd">` reflected) is in-band + read-safe and would reuse the TRAV signature oracle, so it
  is a cheap early candidate for a later milestone — deferred, not swept into "OOB XXE → v8", and stated
  here for honesty rather than left implicit.

## Traceability

| REQ-ID | Phase |
|---|---|
| INJ-01, INJ-02, INJ-03, INJ-04, INJ-05 | 40 |
| BUILD-13 | 40 |
| SSTI-01, CMDI-01 | 41 |
| REDIR-01, TRAV-01 | 42 |
| SQLI-01, NOSQLI-01 | 43 |
| HDR-01 | 44 |
| OUT-10, SEC-08, BUILD-14 | 45 |

_v7.0 requirement count: 17 (INJ 5, SSTI 1, CMDI 1, REDIR 1, TRAV 1, SQLI 1, NOSQLI 1, HDR 1, OUT 1, SEC 1, BUILD 2)._
