# Roadmap: EvoCrawl (Rust) — v7.0 Injection oracle suite

## Overview

Add server-side injection **detection breadth** on the shipped v1–v6 crawler/scanner: a per-class
**black-box injection oracle** for each of SEVEN families — **SSTI, reflected command injection, open
redirect, path traversal/LFI, SQLi (error + boolean-differential), NoSQLi, and header/host injection** —
run over the already-shipped attack surface (HTTP params/forms + v6-recovered OpenAPI/REST + GraphQL + WS),
reusing the shipped v2 **detect engine** and the one gated send **`Harness`**. First detection-breadth
increment since v2's XSS/IDOR; north-star §v7. Under the three locked constraints (single-static-musl
default byte-unchanged, one gated send chokepoint, black-box) and the 8 adoption guardrails.

**Why this is tractable to build.** v7 adds **zero new crates** and every family sits behind ONE
OFF-by-default cargo feature **`inject`**, so the default single-static-musl binary is **byte-unchanged by
construction**. All oracles reuse in-tree crates (`regex`/`serde_json`/`url`/`scraper`/`reqwest`-via-`Harness`)
and shipped disciplines: **reflection families** (SSTI/cmdi/open-redirect) reuse the `xss.rs`
`PROBE_COUNTER` canary+materialization pattern (a substring is never a finding); **differential families**
(SQLi-boolean/NoSQLi) reuse the `idor.rs` `normalize`+`similarity`+confidence-cap machinery. Every probe
rides an **existing** gated harness door (`inject`/`inject_json`/`ws_send`); the sole send-plane touch is a
`Locus::Header{name}` arm in `build_request` — **which reuses the existing `send()` door, needing no new
harness method** `[RT:right]`. Corpora embed as compiled-in `const &[&str]` tables (shipped
`idor.rs::ACCESS_DENIED_KEYWORDS` pattern) — no `include_str!`, no `build.rs`.

**Feature-interaction (`[RT:M5]`, load-bearing).** The v6 protocol surface (JSON bodies, OpenAPI/REST
fold-in, GraphQL/WS synthesis) is **all `proto`-gated**. An `inject`-on / `proto`-off build therefore
reaches **only HTTP query/form/path loci** — the milestone headline "over the v6-recovered protocol
surface" holds only with `proto` **also** on. This is handled honestly, not hidden: the family detectors'
calls into the `proto`-gated synthesis helper are gated `cfg(all(feature="inject",feature="proto"))`, and in
a no-`proto` build the coverage table renders the JSON/REST/GraphQL/WS planes as `Unavailable` (feature
absent) — never `NotObserved`, never omitted.

**Dependency-forced, risk-first ordering.** Phase 40 front-loads **all the shared risk**: the top
integration risk (the §9.3 `CapabilityStatus` honesty enum is transitively `proto`-gated — `lib.rs:48-49`
gates the whole `protocol` module — and must be **relocated under `cfg(any(proto,inject))`** to compile in
an `inject`-only build), the one new `Locus::Header` variant + `build_request` arm, the per-family
coverage-threading hook, the **v7 budget model** (so 7 new detectors don't starve each other or the shipped
XSS/IDOR — `[RT:M1]`), the `proto`-gated GraphQL/WS candidate-synthesis helper + cross-feature gating, the
shared **stability-baselined three-way differential helper** (`[RT:m5]`, de-risks the FP contract before
P43), the net-free fixture scaffold, and the **local cfg-coverage gate** (`[RT:B1]`). After P40, families
41–44 are **pure additive `Detector` impls** — independent and parallelizable. Ordered to validate the
simplest pattern first and isolate the weakest family last: **41 reflection** (strongest oracles,
establishes the additive-Detector + canary pattern), **42 open-redirect + path-traversal** (traversal = the
strongest signature oracle), **43 differential SQLi + NoSQLi** (highest FP-risk — composes the P40
differential helper), **44 header/host** (weakest in-band, ships `Degraded`, consumes the new `Locus`;
isolated late so its honest degradation blocks nothing). Phase 45 renders the honest per-family coverage
table across all formats, proves the guardrails at the locally-provable bar, runs the net-free determinism
suite, and closes (security review + audit).

> Grounded in `.planning/research/v7/SUMMARY.md` (+ ORACLES / STACK / ARCHITECTURE / PITFALLS, all
> source-cited; seams read at HEAD) and the north-star spec §v7.
> **`[RT:m7]` Executors follow this ROADMAP + SUMMARY + REQUIREMENTS for the honesty enum
> (`protocol/capability.rs::CapabilityStatus`, 7-status) — NOT the `ORACLES.md`/`PITFALLS.md` dimension
> files, which stalely name the 5-variant authz `relation.rs::CoverageStatus`. Never wire the authz enum
> into an injection family.**
>
> **Red-team folds:** the independent pre-mortem (`.planning/ROADMAP-REDTEAM-v7.md`, verdict
> **SHIP-WITH-CHANGES**, coverage **PASS** — 2 blockers / 7 majors / 7 minors) is folded in full; see the
> `[RT:…]` tags below. Key folds: local cfg-coverage gate replaces the CI-only binary-hash as the local
> byte-unchanged proof (B1/M7); traversal widening confined to the detector, shared `CandidateExtractor`
> forbidden (B2); v7 budget model (M1); `CapabilityStatus` relocate `cfg(any(proto,inject))` + wire-label
> golden test (M2); SQLi-error differential negative control (M3); NoSQLi bracket-key synthesis (M4);
> inject-on/proto-off plane honesty + dual-feature test (M5); excluded injection families stated (M6);
> cmdi ships `Degraded` (m1); detector-name registration + docs (m3/m4); family-coverage row type (m6).

## Standing invariants (verified EVERY phase)

- **Single static binary, banned dependency CLASSES, byte-unchanged default — with a LOCAL gate
  `[RT:B1][RT:M7]`.** The default-feature `x86_64-unknown-linux-musl` build stays fully static; the
  `inject` feature is OFF by default so the default `cargo tree -e no-dev` graph is **unchanged and adds no
  crate**. No C / OpenSSL / native-tls / `aws-lc-sys` / `*-sys` in any graph. **Every v7 edit to an
  always-compiled file** (`Locus` in `candidate.rs`, the new coverage hook + its collection loop in
  `mod.rs`, the `build_request` header arm + `ScanReport` field, `sarif.rs`, the relocated
  `CapabilityStatus` module) is wholly `#[cfg(feature="inject")]`- (or `cfg(any(proto,inject))`-) gated with
  **zero un-gated lines** — the v6-B2 failure mode. Because `cargo tree` catches only *crate* drift (blind
  to un-gated intra-crate codegen) and the binary-hash/`ldd`/reproducible legs are **CI-only** (no local
  musl toolchain — carried v4/v6 caveat), the **local, load-bearing** proof is a **cfg-coverage gate**: a
  test/lint asserting the default rlib contains no `inject`-only symbols (`nm`/symbol diff) + an
  unchanged-default behavior test. Binary-hash + reproducible-release remain CI-only.
- **No shared byte-frozen extractor edits `[RT:B2]`.** `CandidateExtractor::{extract, is_id_like}`
  (`candidate.rs`) is called verbatim by the shipped XSS (`xss.rs:224`) and IDOR (`idor.rs:1241`) detectors
  — editing it silently changes their candidate sets AND the default binary. No v7 phase edits it; families
  needing wider candidates (traversal path-segments) roll/post-filter their own `inject`-gated `candidates()`.
- **Bounded, non-starving budget `[RT:M1]`.** The 7 new detectors do not exhaust the shared detect budget
  or starve the shipped XSS/same-object-IDOR. v7 adopts the shipped reserved-partition discipline
  (`EnumBudget`, `harness.rs:251-275`) or a documented per-family probe cap with a sized default; a net-free
  test asserts a large surface yields deterministic, bounded probe counts with no cross-family starvation.
- **Send-monopoly holds — ONE chokepoint:** every probe funnels through `src/detect/harness.rs` and the
  shared `scope → method → destructive → budget → rate` gate chain. Oracles reuse the **existing** send
  doors (`inject`/`inject_json`/`ws_send`; the `Locus::Header` arm reuses `inject`→`build_request`→`send()`,
  `harness.rs:399-407`) and introduce **zero** new `reqwest`/`.send(`/`.execute(` tokens outside
  `harness.rs`, so `review03_send_monopoly` (recursive over `src/detect/**`) + the `.smtc` spec hold **with
  no extension**. A firing negative control (SEC-08) fires on a direct-send or destructive oracle probe.
- **Black-box only; no blind / out-of-band:** no target instrumentation; only externally observable signals.
  Time-based inference, blind SQLi/cmdi, SSRF, OOB XXE, RFI are **deferred to v8** (OAST). Where a family's
  full confirmation needs OOB or the opt-in browser, it reports an honest status
  (`Degraded`/`DiscoveryOnly`/`Unassessed`), never a fabricated finding.
- **Read-safe & honest:** no destructive/stacked/mutating payloads (write methods stay destructive-gated; WS
  oracle exercise `PolicyBlocked` by default). Every applicable family reports a `CapabilityStatus` (§9.3
  7-status lattice); **`NotObserved` is never `NotPresent`**; a never-exercised applicable family (or a
  feature-absent plane) is present in the table, never omitted or rendered "clean". Each family ships a
  **firing negative control**.

## Phases

| # | Phase | Goal | Requirements | Success criteria |
|---|---|---|---|---|
| 40 | Injection foundation & honesty spine | The `inject` feature + `Locus::Header` + honesty-enum relocate + coverage hook + **budget model** + differential helper + protocol-synthesis helper + net-free scaffold + **local cfg-coverage gate** — families 41–44 become pure additive Detectors, byte-neutral to default | INJ-01, INJ-02, INJ-03, INJ-04, INJ-05, BUILD-13 | 9 |
| 41 | Reflection oracles: SSTI + reflected cmdi | Two materialization-canary Detectors reusing the `xss.rs` canary discipline; cmdi ships `Degraded` (reflected only); per-family negative controls | SSTI-01, CMDI-01 | 5 |
| 42 | Open redirect + path traversal | Off-origin redirect confirmation (FIRM server-side; JS-nav `DiscoveryOnly`) + line-anchored known-file traversal (detector-local candidate widening; shared extractor untouched) | REDIR-01, TRAV-01 | 6 |
| 43 | Differential oracles: SQLi + NoSQLi | Error-fingerprint (differential + not-substring-of-payload) + stability-baselined boolean/operator differential; NoSQLi bracket-key synthesis; time-based excluded | SQLI-01, NOSQLI-01 | 6 |
| 44 | Header / host injection (honestly DEGRADED) | Host-header reflection + `Set-Cookie`/body-split CRLF via the new `Locus::Header`; ships `Degraded`; `retain_headers`-widening decision | HDR-01 | 4 |
| 45 | Honest output, determinism & close | Per-family coverage table across JSON/NDJSON/SARIF (incl. feature-absent planes `Unavailable`) + local byte-unchanged proof + banned-dep matrix (both feature sets) + net-free determinism suite + docs; security review + milestone audit | OUT-10, SEC-08, BUILD-14 | 7 |

### Phase 40 — Injection foundation & honesty spine

**Goal:** Land all shared oracle substrate so families 41–44 are pure additive `Detector` impls and the
default binary is provably (locally) byte-unchanged.

**Requirements:** INJ-01, INJ-02, INJ-03, INJ-04, INJ-05, BUILD-13.

**Success criteria (observable):**
1. An OFF-by-default `inject` cargo feature exists; `cargo build` (default) compiles/links none of the
   oracle modules; `cargo build --features inject` and `cargo build --features inject,proto` both compile
   `[RT:M5]`. The default `cargo tree -e no-dev` graph is identical to v6 HEAD and adds no crate.
2. `Locus::Header{name}` exists with a `build_request` request-header arm that reuses the existing
   `send()` door (no new harness send method, no new send tokens); a test injects a probe into a named
   request header through the gated path. Back-compat: the default (no-`inject`) build + its surface JSON
   are unchanged.
3. `[RT:M2]` `CapabilityStatus` + `AdapterCapability` are relocated to a module gated
   `#[cfg(any(feature="proto",feature="inject"))]` and re-exported from `protocol` unchanged; they compile
   in an `inject`-only build. Tests: (a) the **neither-feature** default build is byte/behavior-unchanged by
   the move; (b) a `proto`-build **golden-output** test asserts the manual snake_case wire labels
   (`capability.rs:102-136`) are byte-identical post-move (v6 SARIF/JSON capability table does not drift);
   (c) `NotObserved` renders distinctly from any "not present".
4. `[RT:M1]` A v7 **budget model** is defined (reserved `EnumBudget`-style per-family partition or a
   documented per-family probe cap + sized default) so no family starves another or the shipped XSS/IDOR; a
   net-free test asserts a large surface yields deterministic, bounded probe counts with no cross-family
   starvation.
5. `[RT:m6]` A default-empty `inject`-gated `Detector` coverage hook threads a per-family `CapabilityStatus`
   row onto the `ScanReport` (the family-coverage **row type + its snake_case wire label** are decided here —
   reuse `AdapterCapability` with an injection-appropriate relabel or a small v7 row struct; **never** emit
   an authz-specific label); shipped detectors return empty and are behaviorally untouched (unchanged-default
   test).
6. `[RT:M5]` A `cfg(all(feature="inject",feature="proto"))`-gated helper synthesizes GraphQL/WS injection
   candidates (JSON body via `inject_json`; WS via `ws_send`, `PolicyBlocked` by default); OpenAPI recovered
   GETs (already in `surface.pages` under `proto`) are shown reachable by a family detector's `candidates()`.
   The inject-only (no-proto) build compiles (no missing-symbol) and treats those planes as `Unavailable`.
7. `[RT:m5]` A shared **stability-baseline + three-way differential** helper (wrapping
   `idor::{normalize,similarity}`) exists and is fixture-tested in isolation, ready for P43 to compose.
8. `[RT:B1]` A **local cfg-coverage gate** exists and passes: it fails if any v7 hunk in an always-compiled
   file is not `#[cfg]`-gated (default rlib contains no `inject`-only symbols — `nm`/symbol diff) — the
   load-bearing local proof of byte-unchanged-default, plus a net-free fixture scaffold for 41–44.
9. `[RT:m3]` The 7 detector `name()`s are reserved/registered under `inject` (`ssti`, `cmdi`,
   `open-redirect`, `path-traversal`, `sqli`, `nosqli`, `host-injection`), `--scan`-selectable
   (`main.rs:678-681`); the default-on-`inject` vs explicit-`--scan` policy is decided + documented (ties to
   the SC4 budget model). BUILD-13: banned-dep-class gate + firing negative control extended to assert
   `*-sys`/`native-tls`/`aws-lc-sys` absent in the `--features inject` graph, and PASS.

**Notes / risk:** high — the milestone's risk peak (all shared/foundational edits + the honesty-enum
relocate + budget model + the local byte-unchanged gate). Plan as **multiple sub-plans**. No family oracle
logic yet.

### Phase 41 — Reflection oracles: SSTI + reflected command injection

**Goal:** Two materialization-canary `Detector` impls proving the additive-Detector + canary pattern on the
strongest reflection families.

**Requirements:** SSTI-01, CMDI-01.

**Success criteria (observable):**
1. An SSTI `Detector` injects an engine-polyglot arithmetic canary (seeded operands) and fires **only** when
   the response contains the computed product (not the literal `{{a*b}}`); fingerprints the engine where
   possible; reports `Unavailable` for a logicless engine. `kind:"ssti"`, CWE-1336.
2. `[RT:m1]` A reflected-cmdi `Detector` fires **only** on injected command **output** shape (structured
   seeded canary, e.g. `uid=…`), never the echoed payload; it ships top-line status **`Degraded`** (reflected
   covered; blind cmdi reported `Unassessed` → v8), not bare `Supported`. `kind:"cmdi"`, CWE-78.
3. Each family ships a **firing negative control**: an app echoing the unrendered payload MUST NOT fire.
4. Both run over HTTP query/form loci and (via the P40 `all(inject,proto)` helper) the protocol surface when
   `proto` is on; every probe goes through the harness (send-monopoly source-scan green, no new tokens).
5. Default binary byte-unchanged (local cfg-coverage gate green); `--features inject` builds; family tests
   net-free + deterministic (seeded canaries).

### Phase 42 — Open redirect + path traversal

**Goal:** The strongest-signal families — off-origin redirect confirmation and line-anchored known-file
traversal. `[RT:m2]` each oracle is verified independently (they share no machinery).

**Requirements:** REDIR-01, TRAV-01.

**Success criteria (observable):**
1. An open-redirect `Detector` confirms an off-origin target in `Location`/meta-refresh (server-side, via
   `redirect(none())` raw 3xx + `url` origin compare) = FIRM; same-origin/relative redirects MUST NOT fire;
   JS-navigation confirmation is reported `DiscoveryOnly` (needs the opt-in browser), never fabricated.
   `kind:"open-redirect"`, CWE-601.
2. A path-traversal `Detector` injects `../` sequences (+ encoded variants, depth ladder) at
   `QueryParam`/`PathSegment` and fires on a **line-anchored** known-file signature (`^root:.*:0:0:`,
   `win.ini` `[fonts]/[extensions]`, `/proc/self/environ`) absent from a benign baseline.
   `kind:"path-traversal"`, CWE-22.
3. `[RT:B2]` The path-segment widening lives **only in the traversal detector's own `inject`-gated
   `candidates()`** (rolls/post-filters its own path-segment enumeration); `CandidateExtractor::{extract,
   is_id_like}` is **not** edited. Criterion: the shipped XSS/IDOR candidate sets are unchanged (behavior
   test) and `candidate.rs` shared logic is untouched.
4. Firing negative controls: an error page quoting the path, and a same-origin redirect, MUST NOT fire.
5. Both reuse existing loci/doors (no new `Locus` beyond P40, no new send tokens); send-monopoly green.
6. Default binary byte-unchanged (cfg-coverage gate green); family tests net-free + deterministic.

### Phase 43 — Differential oracles: SQLi + NoSQLi

**Goal:** The highest-FP-risk families, composing the P40 stability-baselined differential helper.

**Requirements:** SQLI-01, NOSQLI-01.

**Success criteria (observable):**
1. A SQLi `Detector` fires on (a) a DBMS **error-fingerprint** — a curated per-engine `regex` corpus
   (MySQL/Postgres/MSSQL/Oracle/SQLite) that is **differential** (absent from the same-locus benign
   baseline) AND **not a substring of the injected payload** `[RT:M3]` — or (b) a **boolean differential**
   via the P40 helper (stability baseline, then `sim(TRUE,FALSE)<θ ∧ sim(TRUE,baseline)≥θ`). Time-based/blind
   excluded. `kind:"sqli"`, CWE-89.
2. `[RT:M4]` A NoSQLi `Detector` fires on an operator-injection differential: JSON bodies via `inject_json`
   (`{"$ne":null}`/`{"$gt":""}`) under `proto`; query strings by **synthesizing a bracketed-key candidate**
   (`QueryParam("param[$ne]")`) and validating the percent-encode round-trip through a fixture `qs`-style
   parser. Where the JSON door / bracket round-trip can't be established, the arm honestly caps to
   `Unavailable`/`Degraded` — never a silent claim of query-string coverage. `kind:"nosqli"`, CWE-943.
3. Firing negative controls: (a) a non-deterministic endpoint (CSRF/nonce/timestamp noise) yields **no**
   finding for either family (C2); (b) `[RT:M3]` an endpoint whose baseline already contains a
   DBMS-error-shaped string MUST NOT fire the SQLi error oracle (H2).
4. Both reuse existing loci/doors (`inject`/`inject_json`); send-monopoly green.
5. Default binary byte-unchanged (cfg-coverage gate green).
6. Family tests net-free + deterministic (fixed fixtures + seeded; `qs`-parser fixture for the bracket key).

### Phase 44 — Header / host injection (honestly DEGRADED)

**Goal:** The weakest in-band family — consumes the new `Locus::Header`, ships an honest `Degraded` status.

**Requirements:** HDR-01.

**Success criteria (observable):**
1. A header/host `Detector` (using `Locus::Header`, P40) fires on host-header reflection in an absolute link
   or a `Set-Cookie`/body split; reset-poisoning + cache-poisoning are OOB and reported not-assessed (→ v8),
   never a clean pass. `kind:"host-injection"`/`"header-injection"`, CWE-644/113.
2. The family ships `CapabilityStatus::Degraded` honestly (CRLF confirmation bounded by the harness
   `retain_headers` allow-list, `harness.rs:1216`); the honest status renders in output.
3. The `retain_headers`-widening decision (strengthen CRLF vs keep bounded) is made at plan/discuss with
   evidence (`anvil-design-options` **only if** genuinely forked); whichever way, the family stays honest
   about what it can/cannot confirm, and any widening is `inject`-gated + default-neutral (cfg-coverage gate).
4. Firing negative control: an app reflecting a benign header without splitting MUST NOT fire; default
   binary byte-unchanged; send-monopoly green.

### Phase 45 — Honest output, determinism & close

**Goal:** Render the honest per-family coverage across all formats, prove the guardrails at the
locally-provable bar, and close.

**Requirements:** OUT-10, SEC-08, BUILD-14.

**Success criteria (observable):**
1. v7 findings + per-family coverage serialize across JSON / NDJSON / SARIF 2.1.0: each family emits its
   `kind` + severity + CWE (`sarif.rs::rule_for` auto-derives the rule); the per-family `CapabilityStatus`
   table renders in every format, with a never-fired-but-applicable family present with its honest status and
   `NotObserved`/`Unavailable` rows never silently omitted (test-enforced string discipline).
2. `[RT:M5]` In a no-`proto` build, the coverage table renders the JSON-body / REST / GraphQL / WS injection
   planes as `Unavailable` (feature absent), test-enforced — never `NotObserved`, never omitted.
3. SEC-08: oracle egress is read-safe + origin-scoped + send-monopoly-gated; a firing negative control fires
   on a destructive or direct-send oracle probe.
4. `[RT:B1][RT:M7]` **Local** byte-unchanged proof: default `cargo tree -e no-dev` graph unchanged + adds no
   crate + unchanged-default behavior test + the P40 cfg-coverage gate green. **CI-only (carried caveat):**
   binary-hash / `ldd` / reproducible-release.
5. `[RT:M5]` BUILD-14: the banned-dep matrix asserts `*-sys` absent in **both** `--features inject` and
   `--features inject,proto` graphs; the net-free deterministic suite (seeded canaries, in-process fixtures,
   per-family firing negative control) is green.
6. `[RT:m4]` Docs refreshed: the `inject` feature flag, the 7 `--scan` family names, and the new finding
   kinds/CWEs are documented (project docs-refresh discipline; archaeologist at close).
7. Independent **security review** (security-engineer) PASSES with no High/Critical (findings routed up), and
   the **MILESTONE-AUDIT** (architect, system re-read) = PASS: the built system matches the v7 intent (seven
   honest in-band oracles, byte-unchanged default, no blind/OOB, no destructive payloads).

## Post-v6 trajectory toward the DAST platform (north-star)

Honestly-scoped sketch of how the shipped product grows into
`docs/ideal_modern_dast_architecture_unified_evolutionary_v3.md`, governed by the eight adoption guardrails.

| Milestone | Theme | Increment | Builds on | Opt-in / gated |
|---|---|---|---|---|
| **v6.0** (SHIPPED) | Protocol reconstruction | uniform `ProtocolAdapter` + OpenAPI/REST + GraphQL + WS + honest capability registry | v3 evo + v5 model | proto-* adapters (feature-gated) |
| **v7.0** (in flight) | Injection oracle suite | 7 in-band black-box oracles (SSTI / cmdi-reflected / open-redirect / path-traversal / SQLi error+boolean / NoSQLi / header-host) over the v6 protocol surface; blind/OOB deferred | v2 detect engine + v6 protocol | `inject` feature (one, off-by-default) |
| **v8.0** | Out-of-band + opt-in collaborator | An OAST collaborator (opt-in, out-of-process) unlocking time-based/blind SQLi/cmdi, SSRF, OOB XXE, RFI | v7 oracles | OAST (always opt-in) |
| **v9.0** | Auth & session depth | JWT (alg/none) + OAuth-flow abuse, session fixation, CSRF, CORS, mass-assignment, secret-in-JS | v1 auth + v5 actors | — |
| **v10.0** | Business logic & workflow | Typed invariants + stateful scenarios, workflow/state-machine bypass, source-to-sink chains; races/smuggling explicit opt-in | v5 model + v6 protocol | dangerous families |
| **Planned** (evolutionary protocol reconstruction) | Evolutionary API/schema reconstruction | GA-driven discovery + mutation of candidate operations/fields + schema shapes, cooperatively with the evo state engine (north-star §8 loop), feeding ↔ protocol recovery — beyond v6's deterministic evidence-fusion | v3 evo engine + v6 protocol recovery | evo-protocol (feature-gated) |

_Candidate future injection families not in v7's 7-family scope (stated for honesty, `[RT:M6]`): LDAP,
XPath, SSI, expression-language (OGNL/SpEL), XML injection, and **in-band XXE** — see REQUIREMENTS
Out-of-Scope. In-band XXE reuses the TRAV signature oracle and is a cheap early candidate for a later
milestone, deliberately deferred to keep v7 at the co-driver-confirmed 7 families._

_**Planned — evolutionary protocol reconstruction** (co-driver decision 2026-07-17): v6 built spec-free / introspection-free API recovery via **deterministic evidence-fusion + bounded probing** (`openapi.rs::recover_from_surface`; `graphql.rs::recover_from_surface` + `probe_fallback`), NOT the evolutionary search algorithm — consistent with v6's OPENAPI-02/GRAPHQL-02 requirements and the north-star's evidence-fusion framing for API recovery (the evolutionary engine reconstructs application STATE/sequences, shipped in v3.0; §3.6/§8). Wiring the GA into API/schema **operation discovery** — the north-star §8 cooperative loop where evolved candidate operations/fields feed ↔ protocol recovery — is a genuine deferred capability, now scoped as the planned milestone above (not part of the v7 injection suite)._
