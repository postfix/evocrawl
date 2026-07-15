---
author: red-team
responsible: architect
kind: roadmap-redteam
milestone: v2.0 — Scanner (active detection)
reviews: .planning/ROADMAP.md (phases 9–13)
verdict: SHIP-WITH-CHANGES
grounding: roadmap + REQUIREMENTS + v2-SUMMARY cross-checked against real v1 src/ symbols (cited file:symbol)
summary: >
  The skeleton is right — gate-first, prove-v1-safe → build the safe substrate → one detector
  each → ship. No re-cut needed. But the milestone's central promise ("safety by construction,
  bypass caught") has NO enforcing gate until Phase 13, *after* the detectors that could bypass it
  are built (BLOCKER-1). Three MAJORs re-scope Phase 10/12 against real code: the harness is
  single-client but SEC-02 cookie-gating lives in the client's jar, so a second/anon identity is
  NOT a drop-in second AuthContext; the frozen surface drops the concrete ids/query values a
  detector must inject into; and ENGINE-04's stored re-observation half can't be verified in
  Phase 10. Fix these in-plan and it ships.
---

# Adversarial pre-mortem — v2.0 Scanner roadmap (phases 9–13)

## Coverage verdict: CONFIRMED 100%, one mis-placement

All 22 v2.0 requirements appear exactly once in the traceability table (REVIEW 3 · ENGINE 4 ·
XSS 4 · IDOR 4 · SEC 2 · OUT 3 · BUILD 2 = 22). Numeric coverage holds. **Exception:** `ENGINE-04`
is really two requirements sharing one id (see MAJOR-3) and is only half-verifiable in its
assigned phase. Everything else is in a defensible phase.

## Load-bearing assumptions checked against real `src/`

| Roadmap assumption | Reality | Verdict |
|---|---|---|
| `crawl::FetchedPage` discards bodies → injector must own its fetch | `src/crawl.rs` `FetchedPage` (l.194–207) = `{url,status,depth,discovered,auth_state}`, no body; `report::PageEntry` (l.20–28) too. Roadmap overview l.19 + research #4 already scope "injector owns fetch, retains bodies transiently". | **CONFIRMED & adequately scoped** — not a finding. |
| `ladder::Tier`/`Ladder` generalizes to a `Detector` trait | `ladder::Tier` (l.246–250): `analyze(&self,&ResponseCtx,&mut Discovered)->Signals` is **pure/sync**. Roadmap's `candidates`/`judge` are also pure/sync; async `send` lives in the harness, not the trait. Ordered registry + toggles map cleanly to `LadderConfig`/`TierId`. | **HOLDS.** |
| Reuse `AuthContext::send` for injection | `auth::AuthContext::send` (l.277–289) takes any `RequestBuilder` (method-agnostic) and gates creds on `scope.allows(url)` (`apply`, l.244–270). POST/PUT with bodies work. | **HOLDS** — SEC-02 rides along for injection. |
| Reuse `scope::in_scope` / `destructive::is_destructive` / `ratelimit` | `scope::authority` host:port (l.32); `ratelimit::HostRateLimiter::wait` async, keyed on authority — both drop-in. `destructive::is_destructive` (l.38–47) inspects **path+query only, method-blind**. | **PARTIAL** — see MAJOR-4. |
| A second `AuthContext` (alt identity for IDOR) is drop-in | `AuthContext` (l.182–192) holds **no cookie jar**; SEC-02 cookie-gating is the **client-level** `OriginScopedJar` (`auth.rs` l.487–512, wired in `fetch::build_crawl_client` l.53). | **REFUTED for cookie/form/OAuth identities** — see MAJOR-2. |
| No-re-crawl scan over a frozen surface | `report::AttackSurface` derives `Deserialize` (l.31) → a saved surface reloads for a `Scan` subcommand. | **HOLDS.** |
| "the bundled test server" that 11/12 extend with vuln endpoints | There is **no shared test server**. Each `tests/*.rs` spins its own ad-hoc fixture (`tests/ladder.rs::spawn_fixture`, `tests/crawl.rs`, `tests/auth.rs::spawn_sfixture`); no `tests/common`. | **REFUTED** — see MAJOR-5. |

---

## BLOCKER

### BLOCKER-1 — the "bypass caught by construction" safety claim has no gate until Phase 13, after the detectors exist
**Problem.** The milestone's headline invariant (roadmap l.28–31; research #2) is "no detector
builds its own client or calls `.send()`; the harness monopolizes sending." Nothing *structurally*
enforces this — `detect::` code can freely `client.get(url).send()`, and a unit test on
`AuthContext` will never notice, because the bypassing call never touches `AuthContext`. The only
thing that could catch it is REVIEW-03's re-run — which the roadmap fires **once, in Phase 13**
(SC4), *after* Phases 11 and 12 have already written the detector code that could contain the
bypass. So the risk-first milestone verifies its #1 safety property last.

**Why it bites.** A stray `reqwest` call in the XSS or IDOR detector — the exact mistake the
design exists to prevent — sends un-gated, un-rate-limited, credential-leaking requests to the
target and is not detected until the ship phase, when it's expensive to unwind. This directly
defeats the roadmap's stated reason for existing (l.7–10: "an active scanner multiplies the blast
radius… those must be proven safe first").

**Recommended change.**
1. Promote the send-monopoly check to a **standing invariant verified EVERY phase** (roadmap
   l.21–31), alongside `ldd`. Concretely: Phase 9 (REVIEW-03) must author it as a whole-crate
   architectural/taint spec that FAILS if any symbol under `detect::` (except the harness) imports
   `reqwest` or reaches `RequestBuilder::send` — not "and/or a test" (see MAJOR-1).
2. Add a **negative-control** success criterion: the spec is proven to fail on a deliberately
   introduced bypass (a one-line `client.get().send()` in a test detector), so we know the gate can
   actually fire. Without the negative control the green check is unfalsifiable.

*(Graded BLOCKER because it holes the milestone's load-bearing premise; the fix is scoped —
promote one check — not a roadmap re-cut, hence the overall SHIP-WITH-CHANGES.)*

---

## MAJOR

### MAJOR-1 — REVIEW-03 carry-forward is theater unless the checks are whole-tree architectural specs
**Problem.** Phase 9 SC4 permits capture as "SMTC analyzer specs **and/or tests**" (roadmap l.53).
If REVIEW-03 degrades to unit tests of v1 functions (`AuthContext::apply`, `scope::in_scope`,
`qjs` bounds), re-running them in Phase 13 (SC4) proves nothing new: those functions are reused
**unchanged**, so the tests pass trivially and tell you zero about whether the *new* scanner code
routes through them.

**Why it bites.** The real Phase-13 risk is architectural — a detector that *skips* the gate, or a
new credential-attach site the scanner adds. A v1-scoped unit test is structurally blind to that.
"Re-run the P1 taint specs against the scanner" is only meaningful if the specs scan the whole
tree for un-gated send-sites / stray credential attaches (`default_headers`, direct `.bearer_auth`,
raw `.send()`).

**Recommended change.** Rewrite Phase 9 SC4: at least the SEC-02 credential-origin and the
send-monopoly checks MUST be re-runnable **whole-crate** SMTC specs (entry-points/sinks/taint over
the full source, not fixed to v1 symbols). Drop the "and/or tests" escape for those two. This is
the mechanism BLOCKER-1 depends on.

### MAJOR-2 — a second/anonymous IDOR identity is NOT a drop-in second `AuthContext`; it needs its own client+jar
**Problem.** The harness design (research §engine: "`InjectCtx` holds Arc-shared… client… optional
`alt_auth` 2nd identity") implies **one shared client** + a second `AuthContext`. But SEC-02 cookie
isolation is enforced at the **client** layer by `OriginScopedJar` wrapping the jar passed to
`fetch::build_crawl_client` (`auth.rs` l.487–512, `fetch.rs` l.53) — `AuthContext` (l.182–192)
holds no cookies. Consequences on a shared client:
- A form-login / OAuth / imported-session identity-2 shares identity-1's jar → their `Set-Cookie`s
  collide/overwrite; you cannot hold two authenticated sessions at once.
- The "anonymous identity" (roadmap Phase 12 SC1) is **not anonymous**: `OriginScopedJar` offers
  the stored session cookies to the auth origin regardless of which `AuthContext` sends, so the
  "anon" leg still carries identity-1's session. IDOR-02's denied/anon baseline is corrupted.

**Why it bites.** IDOR-02/IDOR-04 differential replay is meaningless if the three legs (owner /
other-identity / anonymous) can't actually present three distinct credential states. The oracle
would compare identity-1 against identity-1.

**Recommended change.** Re-scope Phase 12 (and the Phase-10 harness contract): each identity
carries its **own `reqwest::Client` with its own `OriginScopedJar`** (stateless header/bearer/basic
identities MAY share a client since they add no cookies, but the anon leg needs an empty-jar
client). Add a Phase-10 harness success criterion: "N identities ⇒ N isolated cookie jars; the anon
leg provably sends no `Cookie` header (test)." Note this in ENGINE-02's by-construction set.

### MAJOR-3 — ENGINE-04 is two requirements; its stored-re-observation half is unverifiable in Phase 10
**Problem.** ENGINE-04 bundles (a) "frozen surface, injection responses never re-enter the
frontier" and (b) "a re-observation (re-crawl) pass for stored findings." It's mapped wholly to
Phase 10 (roadmap l.62,66), but Phase 10 has **no stored detector** to drive (b). Phase 10 SC only
tests (a) ("injection responses do not appear in the crawl frontier"). Half the requirement rides
into Phase 11 (XSS-03 stored) unverified.

**Why it bites.** "Phase 10 done" can be signed off with the re-observation pass never exercised;
the first time it runs is inside Phase 11, where a defect in the shared re-crawl pass looks like an
XSS bug and muddies which phase owns the fix.

**Recommended change.** Either (i) split ENGINE-04 into ENGINE-04a (frozen/no-refrontier, Phase 10)
and ENGINE-04b (stored re-observation pass, verified in Phase 11), moving 04b to Phase 11's
requirement set; or (ii) add a Phase-10 success criterion that the *test detector* drives a stub
stored marker through a re-observation pass end-to-end. Prefer (i) — it keeps the re-observation
pass verified by the detector that actually needs it.

### MAJOR-4 — the destructive guard the harness reuses is method-blind; "stricter than crawling" is new code, not stated as a criterion
**Problem.** `destructive::is_destructive` (l.38–47) matches blocklist tokens against **path+query
only** — it has no notion of HTTP method (v1 only ever GETs and never submits forms, so it never
needed one). SEC-04 / ENGINE-02 require the harness to default-deny **mutating methods** on
destructive targets, "stricter than crawling." That stricter half (deny POST/PUT/DELETE/auto-submit
regardless of URL token) is **entirely new logic**; reusing `is_destructive` covers only the
URL-token half.

**Why it bites.** If a planner reads "reuse `destructive::is_destructive`" literally, the harness
inherits a GET-shaped guard and a mutating probe to a non-token URL (e.g. `POST /api/orders`)
sails through — a state-changing request the scanner must default-deny.

**Recommended change.** Make SEC-04's method-gate an explicit Phase-10 success criterion: "any
non-idempotent method (POST/PUT/PATCH/DELETE) is default-denied unless `--allow-destructive`,
independent of the URL blocklist; `is_destructive` is the *additional* token filter, not the whole
guard." Test both a token-URL GET denial and a non-token POST denial.

### MAJOR-5 — no owning phase for the vulnerable-app test fixture; it's a real new harness, not "extend the bundled server," and it blocks 11∥12 parallelism
**Problem.** Phases 11/12/13 success criteria repeatedly reference "the bundled test server"
extended with vulnerable endpoints — but no such shared server exists. Every integration test today
stands up its **own** inline fixture (`tests/ladder.rs::spawn_fixture`, `tests/crawl.rs`,
`tests/auth.rs::spawn_sfixture`); there is no `tests/common`. Building a reusable
intentionally-vulnerable fixture app (reflected-XSS echo, HTML-encoding echo for the FP control,
stored-XSS store, an IDOR object store with per-owner objects + a public resource) is a substantial
shared concern with **no phase that owns it**. It gets implicitly created inside whichever of 11/12
runs first, and both phases then edit the same fixture module.

**Why it bites.** (1) The roadmap claims 11 and 12 "may be parallelized" (l.110) — but they'd
collide on the shared fixture module and the shared harness surface, so real parallelism needs the
fixture pre-built. (2) BUILD-05 determinism has no owner until 13, yet its correctness is
established piecemeal in 11/12. (3) Underscopes 11/12 (each secretly includes "invent a test-server
framework").

**Recommended change.** Add fixture scaffolding to **Phase 10**: a `tests/common` (or a
`--features vuln-fixtures` test-only server) with a stable endpoint-registration API and the
*safe* baseline endpoints, driven by the Phase-10 test detector. Phases 11/12 then only *register*
their vuln endpoints against a frozen interface — genuinely parallel, no shared-file churn. This is
the missing phase the structure implies.

### MAJOR-6 — candidate → concrete injectable request is under-scoped; the normalized surface has thrown the ids away
**Problem.** The research says IDOR gets object positions "for free" from
`surface::is_dynamic`/`is_uuid`, and XSS injects into `Endpoint.params`. But the normalized
`surface::Endpoint` (l.52–58) is a **template** (`/api/u/{id}`) with a **param-name set** and
`canonical` (l.118–169) explicitly **drops query values**. It retains neither a concrete id nor a
concrete query value — i.e. nothing you can actually issue a request against. The concrete strings
survive only in `report::PageEntry.url` (fetched GETs) and `DiscoveredEndpoint.url` (l.65–72). So a
detector cannot inject from `endpoints[]`; it must reconstruct concrete requests by joining the
template back to `pages[]`/`discovered_endpoints[]`, and there is **no method** on POST-only
`Endpoint`s at all.

**Why it bites.** Both detectors need a concrete injectable request (URL + method + a real
param value to mutate). "Select `{id}` endpoints as candidates" doesn't yield one. Left implicit,
Phase 10's `Candidate` model ships too thin and 11/12 each re-derive the join ad hoc.

**Recommended change.** Give Phase 10's `Candidate`/engine an explicit success criterion: a
`Candidate` binds a **concrete example request** (method + concrete URL + the injectable
param/segment locus), reconstructed from `pages[]`/`discovered_endpoints[]`, not from the
lossy normalized `endpoints[]`. Add a unit test that a `{id}` endpoint and a query-param endpoint
each yield a concrete, re-issuable candidate.

---

## MINOR

### MINOR-1 — Phase 10 is at the upper bound of one-phase verifiability (8 reqs), but cohesive
Bundling ENGINE-01..04 + SEC-03/04 + OUT-03/04 is defensible: SEC-03/04 are *properties of* the
harness (ENGINE-02) and OUT-03/04 are what the mandatory end-to-end test detector must emit — you
cannot verify the safety substrate without also having the findings model. Keep it as one phase,
but require the **plan** to split into two verifiable slices — (a) engine+harness+SEC-03/04 driven
by a stub-finding test detector, (b) findings model + OUT-03/04 serialization/redaction/curl — so
the sign-off isn't a single 8-way rubber stamp. *Recommendation: add a note to Phase 10, no re-cut.*

### MINOR-2 — XSS-02 FP claim needs per-context controls, not one text-context test
Phase 11 SC2 has the right negative control (HTML-encoding echo ⇒ no finding). But context
classification (text / quoted-attr / unquoted-attr / `<script>` / URL / comment / CSS) is the hard,
bug-prone part: a text-context test can pass while attribute or script-context breakout is broken.
*Recommendation:* add success criteria for at least a quoted-attribute breakout (`"`-escape) and a
`<script>`-string breakout, each with a matching encoded negative control — the structural-oracle
"no FP" claim must be per-context, not global.

### MINOR-3 — IDOR similarity oracle has an FP control but no defined positive/threshold
Phase 12 SC4 gives the public-resource FP control, but SC2's "response similarity" has no stated
distinctness fixture or threshold, so "done" could be claimed with an arbitrary cutoff that happens
to pass two fixtures. *Recommendation:* require a **distinct-per-owner** fixture (owner-A sees
object-A, owner-B sees object-B) and assert both directions: the oracle fires when A's identity
reads B's object *and* stays silent when the distinctness precondition fails (A and B see identical
content). That pins the similarity-not-equality behavior, not just the anon-public guard.

### MINOR-4 — "another identity's object id" (IDOR-02 mode-2) needs a second surface the roadmap doesn't scope
IDOR-02 says "…and/or with another identity's object id." The Autorize-style leg (same URL replayed
under a different identity) works off identity-1's single surface + alt credentials — good. But
requesting *identity-2's own object id* as identity-1 requires identity-2's ids, which a
single-identity crawl never observed (and sequential-id brute is deferred to v3). *Recommendation:*
scope IDOR-02 explicitly to the **replay-same-object-as-other-identity** oracle (which the one
frozen surface fully supports) and mark cross-object-id probing as out-of-scope/v3, so the phase
isn't silently signed off against an unverifiable mode.

### MINOR-5 — Phase 9 remediation is unbounded; a Critical could demand a v1 redesign
Phase 9 SC2 rightly gates on "no open Critical/High" with a co-driver risk-accept escape — good.
But nothing bounds *effort*: a Critical in the QuickJS host-binding surface could force real v1
rework, stalling all detection. This is inherent to gate-first (acceptable), but *recommendation:*
add a criterion that any Critical requiring >1 phase of rework is surfaced as a scope decision to
the co-driver rather than silently expanding Phase 9.

---

## What NOT to change (guarding locked scope)
SARIF (OUT-05) and the injection budget (ENGINE-03) are sometimes read as over-engineering — they
are not: OUT-05 is a locked requirement and the budget is a **safety control** (runaway-volume /
target-damage), correctly seated in the safety substrate (Phase 10). Reflected+stored-only,
no-browser, single-musl, and security-review-first are the milestone's locked constraints and are
not relitigated here — every finding above lives strictly inside them.
