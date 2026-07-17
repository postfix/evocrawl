# v7.0 Roadmap — Independent Adversarial Pre-Mortem (Red Team)

_Author: RoadmapRedTeamV7 (independent; did NOT author the roadmap). Seams spot-checked at HEAD
2026-07-17 against `src/protocol/capability.rs`, `src/lib.rs`, `src/protocol/mod.rs`,
`src/detect/{candidate,harness,mod,sarif,xss,idor}.rs`. Every load-bearing code claim below is
grounded with a line cite._

## VERDICT

**SHIP-WITH-CHANGES** — architecture is sound, seams are real, coverage is clean; but 2 BLOCKERs
(byte-unchanged-default has no *local* gate that catches the v6-B2 failure mode; the traversal
path-segment widening will silently regress shipped XSS+IDOR because both delegate to the shared
extractor) and 7 MAJORs must fold before the affected phases execute.

## COVERAGE: **PASS**

All 17 requirements map to exactly one phase; every phase carries ≥1 requirement; the traceability
table matches the phase table. Verified 1:1:

| Phase | Requirements | Count |
|---|---|---|
| 40 | INJ-01, INJ-02, INJ-03, INJ-04, INJ-05, BUILD-13 | 6 |
| 41 | SSTI-01, CMDI-01 | 2 |
| 42 | REDIR-01, TRAV-01 | 2 |
| 43 | SQLI-01, NOSQLI-01 | 2 |
| 44 | HDR-01 | 1 |
| 45 | OUT-10, SEC-08, BUILD-14 | 4 (3 reqs) |

Total 17. No orphan requirement, no requirement-less phase. **Caveat (see MAJOR-7):** the coverage of
*requirements* is clean, but the milestone's headline claim ("injection detection breadth") silently
excludes several injection families with no stated Out-of-Scope entry — a coverage-*honesty* gap, not
a requirement-mapping gap.

## Spot-check results (load-bearing claims — verified at HEAD)

- ✅ **`CapabilityStatus` is transitively `proto`-gated.** `src/lib.rs:48-49` gates the *entire*
  `protocol` module `#[cfg(feature="proto")]`; `capability.rs` itself carries no cfg but lives under
  it (`protocol/mod.rs:31`). So INJ-03's premise ("compiles only with `proto`, must be decoupled")
  is **CONFIRMED**. It is a clean self-contained module (enum + `AdapterCapability` + manual serde)
  → a genuine relocate, not a redesign. Research/roadmap assessment holds.
- ✅ **`build_request` has NO request-header arm.** Arms are `QueryParam`/`PathSegment`/`FormField`
  and `#[cfg(feature="proto")] JsonBody` only (`harness.rs:1014-1093`). INJ-02 is a real need.
- ✅ **The `Locus::Header` send path stays inside `harness.rs` with ZERO new tokens.**
  `inject`/`inject_as` build the request via `build_request(...)` then the sole
  `identity.auth_ctx.send(rb, &url)` (`harness.rs:399-407`). A new `build_request` arm that calls
  `.header(name, payload)` on the `RequestBuilder` reuses that door. **The roadmap is MORE correct
  than the research here:** `ORACLES.md:337-342` wrongly demanded a *new* `Harness::inject_header`
  door; the architect correctly reduced it to a `build_request` arm. Send-monopoly claim #2 holds.
- ✅ **`retain_headers` blinds CRLF.** `harness.rs:1216-1217` keeps ONLY
  `location|set-cookie|content-type|content-length`; a novel injected header is dropped before the
  oracle sees it. The DEGRADED framing for header/host (CRLF confirmable only via `Set-Cookie`/body
  split) is **honest and grounded**.
- ✅ **`is_id_like` gates path-segment candidates** (`candidate.rs:106`, `is_id_like` at 170-184) —
  and **both shipped detectors delegate to the shared extractor** (`xss.rs:224`, `idor.rs:1241` both
  call `CandidateExtractor::extract`). This makes the traversal-widening a **regression risk** (see
  BLOCKER-2), not the isolated detector-local change the roadmap implies.
- ✅ **SARIF rule auto-derives from `kind`+`cwe`** (`sarif.rs:64-77`: `id`/`name` = `f.kind`,
  `helpUri` from `f.cwe`). Output plumbing per family = emit `kind`+`severity`+`cwe`. Holds.
- ✅ **`--scan` filter exists** (`main.rs:678-681` → `filter_by_names`); detectors selected by
  `name()`. The mechanism is present but the roadmap never mentions registering the 7 new names
  (MINOR-3).
- ✅ **Reserved-budget-partition pattern exists** (`EnumBudget`, `harness.rs:251-275`,
  `idor.rs:116-118,165-168`) built by a PRIOR red team (RT:MAJOR-1) to stop one pass starving
  another. The 7 new families ignore it (MAJOR-1).

---

## FINDINGS

### BLOCKER-1 — "Byte-unchanged default" has no *local* gate that catches the v6-B2 failure mode. (Phase 40 standing invariant; asserted every phase; proven only in P45/CI)

The locked constraint is that every v7 edit to an **always-compiled** shared file (`Locus` in
`candidate.rs`, the new `Detector` trait method + collection loop in `mod.rs`, the `build_request`
arm and `ScanReport` field in `harness.rs`/`mod.rs`, `sarif.rs`, and the relocated `CapabilityStatus`
module) is wholly `#[cfg]`-gated with **zero un-gated lines**. The roadmap's verification for this is
(a) `cargo tree -e no-dev` diff and (b) a byte-identical binary hash. **Both are insufficient
locally:** `cargo tree` catches *crate* drift only — an un-gated `Locus::Header` variant or an
un-gated trait method adds intra-crate codegen to the default build while leaving the dep tree
byte-identical, so cargo-tree is blind to exactly the v6-B2 regression. The binary-hash is the only
check that would catch it, and per the carried v4/v6 caveat (`PITFALLS.md:105`,
`PROJECT.md` v4.0 note) **there is no local musl toolchain — the hash/`ldd`/reproducible legs are
CI-only.** The unchanged-*behavior* test (P40 SC4) also misses it: an unused extra enum variant or a
never-called trait method changes no shipped-detector behavior. Net: phases 40–44 assert a locked
constraint they cannot locally prove, and a leaked un-gated line would surface only at P45-in-CI (if
CI runs it — v4 deferred it).

**Fix:** Add a *local, load-bearing* mechanical gate to P40 (and re-run every phase): a
cfg-coverage check that fails if any v7 hunk in a shared/always-compiled file sits outside a
`#[cfg(feature="inject")]` / `cfg(any(feature="proto",feature="inject"))` block — e.g. a small test
that compiles the default rlib and asserts no `inject`-only symbols are present (`nm`/symbol diff),
or a source-lint over the v7 diff. Explicitly re-label P45 SC3's binary-hash + reproducible-release
as **CI-only** (carried caveat), and make the *local* close bar the cargo-tree-diff **plus** the new
cfg-coverage gate — not a hash the environment can't compute.

### BLOCKER-2 — Traversal path-segment widening will silently regress shipped XSS + IDOR and change the default binary. (Phase 42, TRAV-01)

P42 SC2 / TRAV-01 say to "widen `candidates()` past `is_id_like` for path segments." But
`is_id_like` gates path segments *inside the shared* `CandidateExtractor::extract`
(`candidate.rs:106`), and **both shipped detectors call `CandidateExtractor::extract` verbatim**
(`xss.rs:224`, `idor.rs:1241`). Therefore widening `is_id_like` or `extract` would (a) silently
expand XSS's and IDOR's `PathSegment` candidate sets → behavior change to *shipped, byte-frozen*
detectors, and (b) edit an always-compiled default file → byte-changed default binary. The roadmap
phrasing is ambiguous about *where* the widening lives and does not forbid touching the shared
extractor — a plan-executor reading "widen `candidates()` past `is_id_like`" is one grep away from
editing `is_id_like`.

**Fix:** P42/TRAV-01 must mandate that the path-segment widening lives **only in the traversal
detector's own `inject`-gated `candidates()`** (which rolls its own path-segment enumeration or
post-filters an unfiltered pass), and must **explicitly forbid** any edit to
`CandidateExtractor::{extract, is_id_like}`. Add a P42 success criterion: the shipped XSS/IDOR
candidate sets are unchanged (behavior test) and `candidate.rs` shared logic is untouched.

### MAJOR-1 — Seven new detectors share ONE detect budget → mutual + XSS/IDOR starvation; the established reserved-partition discipline is ignored. (Phase 40; INJ foundation)

Every family probes via `inject`/`inject_as`, which spend the **shared** detect budget
(`harness.rs:389-390`, `try_spend(&self.config.budget, ...)`). Seven families with multi-probe
corpora (SSTI ~8 engine polyglots × loci; traversal depth-ladder × ~7 encodings × OS × loci; SQLi
boolean 3-way × stability-repeat × loci; NoSQLi operator sets; etc.) can be **hundreds of probes per
candidate**, all drawing from the same pool that XSS + same-object IDOR use. The budget gate is
neutral-deny, so nothing crashes — instead the pool exhausts and later families/detectors report
`NotObserved`/`Unassessed` honestly but the scan becomes low-value (whatever runs first wins). The
codebase already solved this exact class (`EnumBudget` reserved partitions, `harness.rs:251-275`,
built for RT:MAJOR-1 so BOLA enumeration "can never starve XSS / same-object IDOR",
`idor.rs:116-118`). The v7 roadmap applies none of it.

**Fix:** P40 must define the v7 budget model: either a reserved `EnumBudget`-style partition per
family (mirroring RT:MAJOR-1) or a documented per-family probe cap with a sized default budget, plus
a net-free bounded-probe test asserting a large surface yields a deterministic, bounded probe count
and no family starves another. Without it the milestone can't demonstrate the 7 families actually
running within bounds.

### MAJOR-2 — The `CapabilityStatus` decouple must relocate under `cfg(any(proto, inject))`, never un-gated; mechanism + wire-label stability unstated. (Phase 40, INJ-03)

Confirmed `CapabilityStatus`/`AdapterCapability` are default-*absent* today (only compiled under the
`proto`-gated `protocol` module, `lib.rs:49`). P40 SC3 states the GOAL ("byte-unchanged by the
move") but not the MECHANISM. If the relocated module is un-gated (e.g. a top-level
`pub mod capability;`), the **default binary gains the enum + its manual serde impls** → byte-CHANGED
default → BUILD-13 fails. It cannot be gated on `proto` alone (inject-only builds need it) nor
`inject` alone (proto builds need it).

**Fix:** P40 SC3 must specify the relocated module is gated `#[cfg(any(feature="proto",
feature="inject"))]` and re-exported from `protocol` unchanged; the unchanged-default test must cover
the **neither-feature** default build; and a proto-build golden-output test must assert the
snake_case wire labels (`capability.rs:102-136` manual serde) are byte-identical post-move so v6's
SARIF/JSON capability-table output does not drift.

### MAJOR-3 — SQLi-error oracle has no negative control; P43's only negative control guards the boolean/C2 case. (Phase 43, SQLI-01)

P43 SC3's negative control is "a non-deterministic endpoint yields no finding" — that defeats the
boolean-differential C2 FP but does **nothing** for the *error-fingerprint* sub-oracle (H2). A benign
page that prints "SQL syntax" prose, a WAF block-page quoting a DBMS error, or a page that reflects
the injected quote will match the error regex and FP. The research (`PITFALLS.md` H2,
`ORACLES.md:234-236`) requires the fingerprint to be **absent from the benign baseline** AND **not a
substring of the injected payload**. The roadmap's SQLI-01 lists the regex corpus but not these two
guards, and no firing negative control exercises them.

**Fix:** P43 SQLI-01 must (a) require the error-fingerprint to be differential (absent from the
same-locus benign baseline) and not-a-substring-of-payload, and (b) add a firing negative control:
an endpoint whose baseline already contains a DBMS-error-shaped string MUST NOT fire.

### MAJOR-4 — NoSQLi query-string operator injection can't be expressed by the existing `QueryParam` locus (value substitution, not key synthesis). (Phase 43, NOSQLI-01)

`Locus::QueryParam(name)` substitutes the *value* of an existing key (or appends `name=payload`,
`harness.rs:1027-1037`). The bracket-operator attack needs a *key* shaped `param[$ne]=x` — the
locus cannot turn `param=x` into `param[$ne]=x`. So the query-string NoSQLi arm is only reachable if
the detector synthesizes a `QueryParam("param[$ne]")` candidate and the server percent-decodes
`param%5B$ne%5D` back to a nested operator (Express `qs` / PHP arrays) — target- and
parser-dependent, unverified. The roadmap attributes the limitation only to the *server*
("nested-param parsing unavailable → Unavailable"); the real limitation is also the harness's
value-vs-key substitution model.

**Fix:** P43 NOSQLI-01 must specify how the bracket-operator key is synthesized (a
`QueryParam(bracketed-name)` candidate) and validate the percent-encode round-trip through a fixture
`qs`-style parser; where it cannot be established, honestly cap the query-string arm to
`Unavailable`/`Degraded` and lean on the `proto` JSON door — do not silently claim query-string
coverage.

### MAJOR-5 — `inject`-on / `proto`-off build: the entire "v6 protocol surface" value prop is absent, and the coverage table must say so. (Phases 40 & 45, INJ-05 / OUT-10)

In a no-`proto` build, `openapi.rs` (REST fold-in), the `JsonBody` locus + `inject_json` doors
(`candidate.rs`, `harness.rs:434,466`, all `#[cfg(feature="proto")]`), and GraphQL/WS synthesis are
**all compiled out**. So an `inject`-only build reaches ONLY HTTP query/form/path loci — no JSON
bodies, no OpenAPI/REST, no GraphQL, no WS. The milestone headline ("over the v6-recovered protocol
surface") is only true with `proto` ON. Two problems: (1) the honest coverage table must report the
JSON-body/REST/GraphQL/WS planes as `Unavailable` (feature absent) in a no-proto build, never
`NotObserved` and never omitted — no criterion requires this; (2) any family-detector call into the
`proto`-gated synthesis helper must itself be cfg-gated `all(inject, proto)`, or the inject-only
build fails to compile (missing symbol).

**Fix:** (a) P45/OUT-10 add a criterion: in a no-proto build the coverage table renders
JSON/REST/GraphQL/WS injection planes as `Unavailable`, test-enforced. (b) BUILD-14 must test BOTH
`--features inject` and `--features inject,proto` (feature unification differs). (c) P40 must specify
the cross-feature `cfg(all(feature="inject",feature="proto"))` gating for the synthesis call sites.

### MAJOR-6 — Excluded injection families are unstated; in-band XXE is conflated with OOB-XXE. (Phase 45 / REQUIREMENTS Out-of-Scope; honesty contract)

The milestone claims "server-side injection detection breadth" but the Out-of-Scope list names only
blind/OOB, time-based, destructive, new-protocol, grey-box, non-Linux. It never states that **LDAP,
XPath, SSI, expression-language (OGNL/SpEL non-template), XML injection, and in-band XXE** are
consciously excluded. Worse, in-band XXE file disclosure (`<!ENTITY … SYSTEM "file:///etc/passwd">`
reflected) is **in-band, read-safe, and shares the exact line-anchored known-file signature oracle
that TRAV-01 already builds** — yet it is implicitly swept into "OOB XXE → v8." For a milestone whose
entire value proposition is the §9.3 honesty contract, an unstated exclusion list of injection
families is the sharpest self-inflicted honesty wound.

**Fix:** Add a REQUIREMENTS Out-of-Scope entry naming the excluded injection families with reasons
("no sound in-band black-box oracle within the 7-family scope / deferred"), and explicitly decide
in-band XXE: either scope it (it reuses the TRAV signature oracle) or state why it is deferred
separately from OOB-XXE. P45's coverage-honesty criterion should reference the stated exclusion set.

### MAJOR-7 — P45 SC3's "byte-identical binary (hash check)" over-reaches the locally provable bar. (Phase 45, BUILD-13/14)

Prior milestones proved **graph** byte-unchanged (cargo-tree) and deferred `ldd`/binary-hash/
reproducible-release to CI (v4 note, `PITFALLS.md:105`). P45 SC3 escalates to a local
"byte-identical binary (hash check)" the environment cannot compute (no musl toolchain). A phase
criterion that can't be verified locally either blocks close or gets hand-waved — a dishonest close
in a milestone built on honesty.

**Fix:** (folds with BLOCKER-1) Downgrade the *local* P45 bar to the proven set (default cargo-tree
diff unchanged + adds-no-crate + unchanged-default behavior + the new BLOCKER-1 cfg-coverage gate);
mark binary-hash + reproducible-release as CI-only, carried caveat. Keep the *intent* (byte-identical)
but assign its proof to CI, not the local phase gate.

---

### MINOR-1 — Reflected-cmdi should ship `Degraded`, not `Supported`. (Phase 41, CMDI-01)
Reflected-output cmdi covers the *minority* of real command injection (most is blind → v8). ORACLES
ranks it "Supported," but §9.3 `Supported` = "full … oracle path implemented" while `Degraded` =
"limited features." A family that can only confirm the reflected slice is more honestly `Degraded`
with an explicit `NotAssessed` row for blind. **Fix:** P41 sets the cmdi top-line status `Degraded`
(reflected covered, blind not-assessed), not bare `Supported`.

### MINOR-2 — P42's pairing (open-redirect + path-traversal) shares no oracle machinery. (Phase 42)
41 (both reflection/canary) and 43 (both differential) cluster on *real* shared machinery; 42 pairs
a `Location`-origin-compare oracle with a body-signature-differential oracle — orthogonal. The
clustering is defensible for review size (both small, both FIRM) but the pairing rationale
("strongest-signal") is post-hoc. **Fix:** none required; ensure P42 verifies each oracle
independently (separate negative controls, already implied). Argues *for* the researcher's
1-family-per-phase cut here specifically — but not enough to reject the 6-phase clustering overall.

### MINOR-3 — `--scan` registration of the 7 new detector names is unspecified. (Phase 40/45)
`--scan` filtering exists (`main.rs:678-681`); the roadmap never states the 7 detectors register
names, nor whether an `inject` build runs all 7 by default (ties to MAJOR-1 budget). **Fix:** P40
registers the 7 names (`ssti`,`cmdi`,`open-redirect`,`path-traversal`,`sqli`,`nosqli`,
`host-injection`/`header-injection`); decide + document default-on-inject vs explicit `--scan`
opt-in.

### MINOR-4 — P45 omits user-facing docs. (Phase 45)
"Output + determinism + close" lists no doc update for the `inject` feature, the new `--scan` family
names, or the new finding kinds/CWEs. **Fix:** add a P45 doc task (feature flag, family selection,
new kinds) — matches the project's docs-refresh discipline.

### MINOR-5 — Consider pulling the shared stability-baseline+3-way differential *helper* into P40. (Phases 40/43)
The FP-defining logic (C2) is the milestone's highest soundness risk yet lands 4th (P43). It reuses
shipped `idor::{normalize,similarity}`, so the wrapper is small. **Fix (optional):** land the
stability-baseline + three-way differential *helper* in P40's scaffold so P43 only composes+tunes it,
de-risking the FP contract earlier. (Not a blocker — P43 placement is acceptable because the
primitives are proven and fixture-testable in isolation.)

### MINOR-6 — The per-family coverage *row* struct (not the enum) is unspecified. (Phase 40, INJ-04)
INJ-04 reuses `CapabilityStatus` (the enum) correctly, but `AdapterCapability` is adapter-semantic
(fields `adapter`/`capability`). A per-*family* row either reuses it with a relabel or needs a small
v7 row struct + wire label. ORACLES also flagged the `NotAssessedV5`/wire-label question. **Fix:**
P40 decides the family-coverage row type + its snake_case wire label (reuse-with-relabel vs new
struct); do not emit an authz-specific label for an injection family.

### MINOR-7 — Two research dimension files point implementers at the WRONG honesty enum. (docs hygiene)
`PITFALLS.md` (H4, C2) and `ORACLES.md` name the honesty enum as `relation.rs::CoverageStatus`
(5-variant, authz vocabulary); the SUMMARY/ROADMAP/REQUIREMENTS correctly use
`protocol/capability.rs::CapabilityStatus` (7-status). I verified `CapabilityStatus` is the correct
7-status, `proto`-gated type. The authoritative planning docs are right; the dimension files are
stale on this load-bearing point. **Fix:** a one-line note in the roadmap/plan that executors follow
the SUMMARY/ROADMAP (`CapabilityStatus`), not the dimension files, so nobody wires the 5-variant
authz enum into an injection family.

---

## What the roadmap gets RIGHT (so it isn't weakened by over-correction)

- The `Locus::Header` → `build_request` arm → existing `send()` design is correct and **beats the
  research** (no new door needed) — send-monopoly claim #2 is real (`harness.rs:399-407`).
- `CapabilityStatus` decouple is correctly diagnosed as a clean *move* (verified self-contained
  module), not a redesign — the "top integration risk" framing is accurate and the fix is bounded.
- The DEGRADED header/host framing is honest and grounded in the real `retain_headers` limit
  (`harness.rs:1216`).
- Every oracle's *core* signal is soundly in-band (materialization not reflection; stability-baselined
  differential not naive diff) and each ships a firing negative control — the FP contract is
  structurally right, subject to MAJOR-3 (SQLi-error control) and MAJOR-4 (NoSQLi reachability).
- Coverage is a strict PASS; the honesty enum choice (`CapabilityStatus`) is the right one.
