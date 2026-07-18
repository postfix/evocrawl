# Roadmap: EvoCrawl (Rust) — v9.0 Auth & session-integrity vulnerability families

## Overview

Add the **authentication / session-integrity** vulnerability family v8 deferred BY NAME — **JWT abuse**,
**OAuth2-flow abuse**, **session fixation**, **CSRF**, **CORS misconfiguration**, and **mass-assignment** —
as black-box `Detector`s over the shipped HTTP + v6-recovered OpenAPI/REST/GraphQL/WS surface, reusing the v2
**detect engine**, the one gated send **`Harness`**, the **v5 relational identity model**, the shipped
**login** flows, and the `capability.rs` honesty lattice. First auth/session detection family; north-star §v9.
Under the locked constraints (single-static-musl default byte-unchanged, one gated send chokepoint
extended-never-bypassed, black-box, read-safe, honest coverage, credential-clean) and the 8 adoption
guardrails.

**Why this is tractable to build — and simpler than v8.** The default single-static-musl binary is
**byte-unchanged by construction**: `default = ["jstier2"]` is untouched and all v9 code sits behind a new
OFF-by-default feature **`authvuln`** (`= ["inject", "proto", "dep:base64", "dep:cookie", "dep:sha2"]` — see
the folds: activates already-LOCKED optional crates + `proto`, **no NEW crate in any graph**; hosts the six oracles + the shared
substrate + the test doubles). Research confirmed **zero new crates are needed in the default graph** — every
oracle builds from crates already resolved (base64/serde_json/cookie/url/oauth2/scraper/regex + `ring::hmac`
for JWT signing). The oracles reuse the shipped disciplines: `Locus::Header` (CORS `Origin`, JWT
`Authorization`), `inject_json`/`Locus::JsonBody` (mass-assignment), the v5 multi-identity differential
(mass-assignment witness, CSRF token-binding), and a new pre/post-auth session-cookie **observation seam** over
the shipped `src/login.rs` login (`[RT:sessfix]` — `login::submit` returns only a bool + a shared jar)
(session fixation). Output needs **no `sarif.rs` change** — `rule_for` auto-derives SARIF rules from
`kind`+`cwe`; coverage reuses `FamilyCoverage` + `CapabilityStatus` verbatim.

**The key difference from v8 (`[RT:arch]`, load-bearing): v9 is SYNCHRONOUS.** Every v9 family confirms
in-band — a Harness send plus a response/header/cookie observation, or pure surface analysis. There is **no
out-of-band callback, no `PendingRegistry`, no `drain_and_correlate()`, and NO new top-level egress module**
(v8's `src/oast/`). All six oracles live under `src/detect/authvuln/`, inside the existing `detect::`
send-monopoly scope, so the shipped `detect`/`evo` source-scan covers them (extended to the new subdir, no new
carve-out). This makes v9 architecturally lighter than v8; the risk is concentrated in **false-positive
honesty** and the **one real plumbing change**, not in a new confirmation architecture.

**The one real plumbing change (`[RT:hdr]`).** CORS needs the `Access-Control-Allow-Origin` /
`-Allow-Credentials` / `Vary` response headers, but `harness.rs::retain_headers` currently keeps only
location / set-cookie / content-type / content-length. v9 adds a **feature-gated additive** to the RETAINED
set (under `authvuln`) so those headers survive — the **default** retained set is byte-unchanged (test both
ways). Set-Cookie is already retained, so SameSite / session-fixation cookie analysis needs no harness change.

**Risk-first, dependency-forced ordering.** Phase 53 front-loads **all shared substrate + the one plumbing
change** (the `authvuln` feature, `src/detect/authvuln/`, the `retain_headers` additive, the per-family budget
partitions, the canonical honest-coverage mapping, the negative-control/determinism scaffolding, and the local
byte-unchanged + send-monopoly gates) — families 54–58 become additive `Detector` impls. Then oracles land by
**ascending FP cost**: **54 CORS + CSRF** (pure header/cookie, non-destructive, near-zero FP) validate the
honesty + negative-control contract first; **55 session fixation** (non-destructive login-differential); **56
OAuth** (request/response analysis, redirects off); **57 JWT** (the crypto-bearing family — lands after the
honesty spine is proven, carries the one design fork); **58 mass-assignment** (the effect-witnessed,
destructive-gated differentiator). **59** renders honest coverage across all formats, proves the guardrails at
the locally-provable bar, runs the net-free determinism suite + scope/consent docs, and closes (security
review + milestone audit).

> Grounded in `.planning/research/v9/SUMMARY.md` (+ STACK / FEATURES / ARCHITECTURE / PITFALLS, all
> source-cited; seams verified at HEAD against `harness.rs` / `capability.rs` / `relation.rs` / `auth.rs` /
> `login.rs` / `sarif.rs` / `Cargo.toml`) and the north-star spec §v9.
>
> **DESIGN-FORK (phase 57) — JWT HMAC crate.** `ring::hmac` (already in-graph via rustls ⇒ **zero new crate,
> Cargo.lock byte-unchanged**, the v5/v8 gold standard) is the **default answer**; RustCrypto `hmac` (one new
> pure-Rust crate under `authvuln-jwt`, off the default graph, more idiomatic/auditable) is the analyzed
> alternative. Resolved at the P57 plan (candidate `anvil-design-options` if the co-driver wants the tradeoff
> formally analyzed), recorded as a typed `gate_result`. Either way the default graph is untouched. Note: the
> `alg:none` + unverified-sig claim-tamper sub-oracle needs **zero** crypto (base64url + serde_json); only the
> weak-secret + alg-confusion sub-oracles touch HMAC, so the crypto crate guards only those.
>
> **Executors follow THIS ROADMAP + SUMMARY + REQUIREMENTS where the dimension files diverge `[RT:dep]`:**
> `research/v9/ARCHITECTURE.md` proposes a RustCrypto `hmac` dep by default; the authoritative call is the
> design fork above (`ring::hmac` default). All oracles live under `src/detect/` (NOT a top-level
> `src/authz/`/`src/session/` — v9 has no egress outside send-monopoly, unlike v8's `src/oast/`).
>
> **Red-team fold — `.planning/ROADMAP-REDTEAM-v9.md` (independent `anvil-roadmap-red-team` pass): verdict
> SHIP-WITH-CHANGES, coverage PASS (15/15 mapped) — 0 blockers / 4 majors / 3 minors, ALL folded here as
> AUTHORITATIVE amendments (they override any diverging inline wording below).** Both headline claims verified
> SOUND at HEAD: send-monopoly *no-carve-out* (the `review03` scan walks `src/detect` recursively via
> `collect_rs_files`, sec_regression.rs:384-395, so `authvuln/**` is covered **by construction**, zero scan
> edits) and the `retain_headers` byte-unchanged additive (fn-local `const RETAINED`, harness.rs:1253;
> set-cookie already retained). Folds:
>
> - **[RT:dep-graph] (MAJOR-A · P53):** `authvuln` is **NOT `dep:`-free**. Define
>   `authvuln = ["inject", "proto", "dep:base64", "dep:cookie", "dep:sha2"]` and add
>   `cookie = { version = "0.18.1", optional = true }` to Cargo.toml (pinned to the locked version). base64
>   0.22.1 / cookie 0.18.1 / sha2 0.10.9 / ring 0.17.14 are **already in Cargo.lock**, so the default
>   `-e no-dev` graph + Cargo.lock stay byte-unchanged and banned-class-clean (BUILD-17 survives). Everywhere
>   the docs say "dep:-free umbrella", read "no NEW crate in any graph (all pre-locked); optional edges
>   activated under `authvuln`; default byte-unchanged".
> - **[RT:locus] (MAJOR-B · P53/P58):** including **`proto`** in `authvuln` (bare `proto=[]` is dep-free) means
>   `Locus::JsonBody` + `inject_json` are already present → **no exhaustive-match widening** (the ~9-arm change
>   across 7 files that broke v8's in-flight P51). Mass-assignment routes through `inject_json` (method-gated,
>   harness.rs:443), **never** `inject_json_read*` (those skip gate-2). BUILD-18 CI still builds the `authvuln`
>   feature set.
> - **[RT:sessfix] (MAJOR-C · P55):** SESSFIX-01's table-stakes rotation check **REQUIRES a new observation
>   seam** — `login::submit` returns only `bool` and merges Set-Cookie into the shared jar (login.rs:6-7,
>   65-97), exposing neither pre- nor post-auth session-cookie value. P55 delivers a cfg-gated seam (read the
>   session cookie from the identity's `OriginScopedJar`, or a login variant returning the ordered Set-Cookie
>   sequence) BEFORE and AFTER auth, then diff; any request it issues goes through `harness.rs`. This gates the
>   **Firm** case — NOT a Degraded-only variant.
> - **[RT:jwt-inject] (MAJOR-D · P57):** the JWT differential MUST inject baseline/forged/garbage tokens via an
>   **auth-suppressed identity** (`Identity::anonymous()` + `inject_as`, harness.rs:340) so `auth_ctx.send()`
>   does not append the identity's real bearer (auth.rs:258) and shadow the injected `Authorization`
>   (harness.rs:1111) — else the garbage-sig control could be accepted and the core FP guard collapses. Verify
>   at plan that exactly one Authorization header leaves.
> - **[RT:jwt-token] (MAJOR-D · P53/P57):** no phase delivers a way to READ the baseline token the oracle forges
>   from (private, redacted `Auth::Bearer(String)`/`oauth_token`, auth.rs:53,199). **P53** adds a cfg-gated
>   (`authvuln`) in-process accessor on `Identity`/`AuthContext` handing the raw baseline token to the oracle
>   ONLY (never to any finding/log — SEC-02). `Locus::Header` forces a GET (harness.rs:1104-1111): a POST-only
>   protected endpoint ⇒ honest `Unavailable`/`NotObserved`, never false-clean.
> - **[RT:sec-verified] (P59):** send-monopoly needs ZERO scan edits — `authvuln/**` is covered by the
>   recursive `collect_rs_files`; the SEC-10 firing control belongs IN an `authvuln/` file (a
>   `#[cfg(test-bypass)] _authvuln_bypass_direct_send`) to prove grandchild coverage empirically. `.smtc/
>   send-monopoly.yaml` sources stay `[detect,evo]` (2-entry cap; `detect` is a recursive module scope).
> - **[RT:hdr] (P53):** gate the WHOLE `RETAINED` const (`#[cfg(not(authvuln))]` 4-name vs `#[cfg(authvuln)]`
>   7-name), never element-cfg; the `nm` gate can't see a fn-local const, so the AUTHVULN-02 **behavior test is
>   load-bearing** — assert default keeps EXACTLY {location,set-cookie,content-type,content-length} AND the
>   `authvuln` build additionally keeps EXACTLY {access-control-allow-origin,access-control-allow-credentials,
>   vary}, both directions.
> - **[RT:path] (MINOR-1):** `rule_for` is `src/detect/sarif.rs:64` (not `src/sarif.rs`); the honest-coverage
>   HOOK is `src/detect/inject/coverage.rs::FamilyCoverage` (not a `capability.rs` type). **[MINOR-3]:**
>   `oauth2` is a non-optional default dep (Cargo.toml:45) — no dep change for OAuth; confirm at P56 that
>   `default-features=false` exposes `redirect_uri` parsing.

## Standing invariants (verified EVERY phase)

- **Single static binary, banned dependency CLASSES, byte-unchanged default — with a LOCAL gate `[RT:B1]`.**
  The default-feature `x86_64-unknown-linux-musl` build stays fully static; `authvuln` (and, if the fork lands
  RustCrypto, `authvuln-jwt`) are OFF by default, so the default `cargo tree -e no-dev` graph is **unchanged
  and adds no crate**. No C / OpenSSL / native-tls / `aws-lc*` / `*-sys` in any graph; TLS stays rustls+ring.
  **Every v9 edit to an always-compiled file** (the `retain_headers` additive, any `inject_json`/`Locus` cfg
  widening, any `ScanReport`/coverage field) is wholly `#[cfg(feature="authvuln")]`-gated with **zero un-gated
  lines**. Because the binary-hash/`ldd`/reproducible legs are **CI-only** (no local musl toolchain — carried
  v4/v6/v7/v8 caveat), the **local, load-bearing** proof is the **`nm` cfg-coverage gate** (default rlib
  contains no `authvuln`-only symbols) + an unchanged-default behavior test.
- **v9 is synchronous — no OOB, no new egress module `[RT:arch]`.** Every family confirms in-band (Harness
  send + observation, or pure surface analysis). There is **no** `PendingRegistry` / `drain_and_correlate()` /
  `src/oast/`-style module; `run_scan` gains only `#[cfg]`-gated `authvuln` detector registrations.
- **Send-monopoly holds — ONE probe chokepoint, no new carve-out `[RT:sec]`.** Every probe-carrying request
  funnels through `src/detect/harness.rs` and the `scope → method → destructive → budget → rate` chain;
  oracles reuse the existing send doors (`inject` / `inject_json[_read]` / `replay_as_metered`) and introduce
  **zero** new `reqwest` / `.send(` / `.execute(` tokens in `src/detect/**` or `src/evo/**`. Because all v9
  code lives under `src/detect/authvuln/`, the shipped `review03` / `send-monopoly.yaml` source-scan
  (`sources=[detect,evo]`) already covers it **by construction** (the `review03` scan walks `src/detect`
  recursively via `collect_rs_files`) — no scan edit; a firing negative control placed IN an `authvuln/` file
  proves grandchild coverage (a rogue `reqwest` / direct-send there MUST fire). `[RT:sec-verified]`
- **Black-box only; read-safe; deterministic.** No target instrumentation; only externally observable signals
  (status / retained headers / Set-Cookie / body-form structure / redirect `Location` under
  `redirect::Policy::none()` / cross-identity + pre-post-auth differentials). No destructive/mutating probe —
  state-changing confirmations (CSRF mutation, mass-assignment write, completed OAuth grant,
  attacker-set-session) stay blocked by the method+destructive gate / `--allow-destructive` / out of scope.
  Seeded `ChaCha` for any minted labels + `AtomicUsize` counters; **net-free** tests via in-process fixture
  servers + injectable auth/login seams; per-family `EnumBudget` partitions so no family starves the shipped
  XSS/IDOR/v7/v8 oracles.
- **Credential hygiene — SEC-02, hard `[RT:cred]`.** No captured baseline token, forged token, session cookie,
  or OAuth secret ever appears in a finding, NDJSON, SARIF, or debug output (redacted `Debug`, per `auth.rs`).
  A finding cites the *behavior*, never the secret.
- **Honest coverage — one canonical status mapping `[RT:M5]`.** Every applicable family reports a
  `CapabilityStatus`; **`NotObserved` is never `NotPresent`**. Canonical, test-enforced mapping (identical
  across AUTHVULN-03 + OUT-12): **feature/precondition absent** (no configured auth flow; no reachable baseline
  token; no JWKS) ⇒ `Unavailable`; **observational/partial** (OAuth state/PKCE; reflection-only
  mass-assignment; privilege-elevation session-fixation) ⇒ `Degraded`; **destructive confirm gated off** ⇒
  `PolicyBlocked`; **fired-but-no-hit** ⇒ `NotObserved`; **confirmed** ⇒ `Supported`; never omitted, never a
  false-clean. Each family ships a **firing negative control**.
- **Severity follows evidence `[RT:sev]`.** No High without a real enforcement witness: mass-assignment needs
  a readback/privilege-effect witness (v5 userC-triad); JWT forged-accepted must be distinguished from a
  public/no-auth endpoint (garbage-sig control); CORS reflected-Origin **without** `ACAC:true` is report-only
  LOW; wildcard-with-credentials is browser-rejected ⇒ report-only LOW.

## Phases

| # | Phase | Goal | Requirements | Success criteria |
|---|---|---|---|---|
| 53 | Foundation & honesty spine | The `authvuln` feature (`["inject","proto","dep:base64","dep:cookie","dep:sha2"]` — no NEW crate; `[RT:dep-graph]`/`[RT:locus]`) + `src/detect/authvuln/` + the `retain_headers` CORS additive (default byte-unchanged, `[RT:hdr]`) + a cfg-gated JWT baseline-token accessor (`[RT:jwt-token]`) + per-family budget partitions + canonical honest-coverage mapping + negative-control/determinism scaffolding + local byte-unchanged & send-monopoly gates — families 54–58 become additive | AUTHVULN-01, AUTHVULN-02, AUTHVULN-03, BUILD-17 | 5 |
| 54 | CORS + CSRF (header/cookie oracles) | The two lowest-FP, non-destructive oracles: CORS reflection (ACAC-gated severity) + CSRF passive missing-token/SameSite (active confirm PolicyBlocked) — validating the honesty + negative-control contract first | CORS-01, CSRF-01 | 5 |
| 55 | Session fixation | Pre/post-auth session-cookie rotation differential reusing the shipped login; `Unavailable` w/o auth; privilege-elevation/attacker-set-id `Degraded` | SESSFIX-01 | 4 |
| 56 | OAuth2-flow abuse | `redirect_uri` off-origin (redirects off) FIRM + implicit-token/state/PKCE observational `Degraded`; never completes a grant | OAUTH-01, OAUTH-02 | 4 |
| 57 | JWT abuse | 3-way differential sig-not-verified cluster (alg:none/claim-tamper zero-crypto + weak-secret) + alg-confusion (`Supported`-when-JWKS); the HMAC-crate design fork; SEC-02 no-leak | JWT-01, JWT-02 | 5 |
| 58 | Mass-assignment | Effect-confirmed extra-field injection via `inject_json` + v5 userC-triad enforcement witness; reflection-only `Degraded`; destructive-gated | MASSASGN-01 | 4 |
| 59 | Honest output, safety, determinism & close | Per-family coverage across JSON/NDJSON/SARIF (new kinds) + send-monopoly `authvuln/` gate proof + local byte-unchanged + banned-dep matrix + net-free determinism suite + scope/consent docs; security review + milestone audit | OUT-12, SEC-10, BUILD-18 | 5 |

### Phase 53 — Foundation & honesty spine

**Goal:** Land all shared `authvuln` substrate + the one harness plumbing change so families 54–58 are
additive `Detector` impls and the default binary is provably (locally) byte-unchanged. No family oracle logic
yet (skeleton detectors + the test scaffolding carry the phase).

**Requirements:** AUTHVULN-01, AUTHVULN-02, AUTHVULN-03, BUILD-17.

**Success criteria (observable):**
1. An OFF-by-default `authvuln = ["inject", "proto", "dep:base64", "dep:cookie", "dep:sha2"]` feature exists (`[RT:dep-graph]`/`[RT:locus]` — activates already-LOCKED optional crates + `proto` for `Locus::JsonBody`; **no NEW crate in any graph**); default `cargo build`
   compiles/links none of the `authvuln` code; `cargo build --features authvuln` compiles; the default
   `cargo tree -e no-dev` graph is identical to v8 HEAD and adds **no crate**. `[RT:dep]` The authoritative
   feature/layout is this ROADMAP's (all code under `src/detect/authvuln/`; no default RustCrypto dep — see the
   P57 design fork), NOT `research/v9/ARCHITECTURE.md` §4.
2. `src/detect/authvuln/` module (`#[cfg(feature="authvuln")]`, mirroring `src/detect/inject/`) exists; the six
   detectors are **registered always** into the `Detector` registry and are `--scan`-selectable by `name()`
   (`jwt`, `oauth`, `session-fixation`, `csrf`, `cors`, `mass-assignment`); reserved per-family `EnumBudget`
   partitions are added **only under `authvuln`** (the `inject`/`oast` family sets stay byte-unchanged); a
   net-free test asserts deterministic, bounded probe counts with no cross-family starvation (incl. shipped
   XSS/IDOR + v7 + v8 oracles). (AUTHVULN-01)
3. The `retain_headers` **feature-gated additive** (AUTHVULN-02): the **default** RETAINED set is byte-unchanged
   (net-free test asserts default keeps exactly location/set-cookie/content-type/content-length); under
   `authvuln` it additionally retains `Access-Control-Allow-Origin`/`-Allow-Credentials`/`Vary`. `Locus::Header`
   reuse is confirmed for CORS `Origin` + JWT `Authorization`; `inject_json`/`Locus::JsonBody` cfg is widened
   from `proto` to `any(proto, authvuln)` — all wholly `#[cfg]`-gated, zero un-gated lines.
4. The canonical honest-coverage mapping is implemented + test-enforced via the shipped `FamilyCoverage` hook
   (no new enum): precondition-absent ⇒ `Unavailable`; observational ⇒ `Degraded`; destructive-gated-off ⇒
   `PolicyBlocked`; fired-no-hit ⇒ `NotObserved` (≠ `NotPresent`); never omitted/clean. String discipline
   test-enforced. (AUTHVULN-03)
5. BUILD-17: the local **`nm` cfg-coverage gate** passes (default rlib has no `authvuln`-only symbols) + an
   unchanged-default behavior test; the banned-dep-class gate + firing negative control are extended to assert
   `openssl`/`aws-lc*`/`native-tls`/`*-sys` absent in the `authvuln` graph and PASS; the shipped `detect`/`evo`
   send-monopoly source-scan **already covers `src/detect/authvuln/**` by construction** (recursive
   `collect_rs_files`); a firing negative control placed in an `authvuln/` file fires `[RT:sec-verified]`.

**Notes / risk:** high — the milestone's risk peak (all shared substrate + the one harness plumbing change +
the byte-unchanged proof). Plan as **multiple sub-plans** if the harness additive + registry + coverage split
cleanly.

### Phase 54 — CORS + CSRF (header/cookie oracles)

**Goal:** The two lowest-FP, non-destructive oracles, over the P53 `retain_headers` + cookie substrate —
validating the honest-coverage + firing-negative-control contract on the cheapest families first.

**Requirements:** CORS-01, CSRF-01.

**Success criteria (observable):**
1. A CORS `Detector` runs an active reflection probe (a random-label / `null` / trusted-variant `Origin` via
   `Locus::Header{origin}`) and reads the retained `ACAO`/`ACAC`: ACAO reflects the injected Origin (or `null`)
   **AND** `ACAC:true` ⇒ Firm; reflected-without-credentials ⇒ report-only LOW; wildcard-with-credentials ⇒
   report-only LOW. `kind:"cors"`, CWE-942. FP guard: random unguessable label + baseline diff (a static/echo
   header MUST NOT fire).
2. A CSRF `Detector` runs a passive, non-destructive oracle: a state-changing form/request lacking an
   anti-CSRF token (via shipped `scraper` extraction), or a session cookie without `SameSite`(Lax/Strict) /
   `Secure` (via `cookie`); token-not-bound-to-session confirmed via the v5 relational identities.
   `kind:"csrf"`, CWE-352.
3. The **active** CSRF confirmation (replaying the state change without the token) is destructive ⇒
   `PolicyBlocked` by default / behind `--allow-destructive`, never fired implicitly; a SameSite-defended or
   custom-header-guarded request ceilings at `Degraded` (not Firm).
4. Each family threads honest coverage (`Unavailable` when no state-changing surface / no CORS-reflecting
   endpoint) and ships a **firing negative control** (strict same-origin CORS + token-protected SameSite=Strict
   form MUST NOT fire). Net-free determinism via in-process fixture servers.

**Notes / risk:** low–medium — pure header/cookie analysis; the FP contract (ACAC-gated severity, defended-CSRF
ceiling) is the main care.

### Phase 55 — Session fixation

**Goal:** A non-destructive pre/post-auth session-cookie rotation differential reusing the shipped login flow.

**Requirements:** SESSFIX-01.

**Success criteria (observable):**
1. A session-fixation `Detector` reuses `src/login.rs`'s pre-auth and post-auth `Set-Cookie` capture: if the
   session identifier is **not rotated** across authentication ⇒ Firm finding. `kind:"session-fixation"`,
   CWE-384.
2. Requires a configured auth flow ⇒ `Unavailable` (honest, never clean) when none is configured; the
   privilege-elevation variant + the attacker-set-id variant ship `Degraded` (the latter needs a login-replay
   door, deferred).
3. Non-destructive (reuses the existing login, injects nothing); a **firing negative control** (an app that
   rotates the id MUST NOT fire). Net-free via an in-process login fixture.
4. `[RT:plan]` The P55 plan grounds `src/login.rs`'s pre/post cookie capture is reusable for the rotation
   check without a new login-replay door (SUMMARY research flag); if a door is needed, the table-stakes check
   still ships and the door is scoped for the `Degraded` variants.

**Notes / risk:** medium — the login-reuse seam is the plan-time unknown; the rotation-vs-fixation distinction
must be exact.

### Phase 56 — OAuth2-flow abuse

**Goal:** Authorize-endpoint request/response analysis (no crypto, redirects off, no grant completion).

**Requirements:** OAUTH-01, OAUTH-02.

**Success criteria (observable):**
1. An OAuth `redirect_uri` `Detector` probes a crawled authorize endpoint (recognized via the linked `oauth2`
   crate) with an off-origin / path-variant `redirect_uri` (`QueryParam`) and observes the response `Location`
   under `redirect::Policy::none()`: the final redirect authority is off-origin ⇒ Firm (High only on off-origin
   final authority; an intended registered variant MUST NOT fire). The grant is **never completed**.
   `kind:"oauth-redirect"`, CWE-601.
2. An OAuth flow-integrity `Detector` reports observable-without-grant weaknesses: implicit-flow token exposure
   in the URL fragment, and missing/replayable `state` or absent PKCE (`code_challenge`) ⇒ `Degraded`
   (config-observational, not end-to-end harness-confirmable). Never completes a grant; never leaks a token
   (SEC-02). `kind:"oauth-flow"`, CWE-1275.
3. Honest coverage: `Unavailable` when no OAuth authorize endpoint is discovered; a **firing negative control**
   per sub-oracle (strict `redirect_uri` endpoint MUST NOT fire). Net-free via an in-process authorize fixture.
4. `[RT:plan]` The P56 plan confirms the `state`/PKCE observational signal (SUMMARY research flag); if not
   black-box observable, it ships `Degraded`/`Unavailable` honestly rather than guessing.

**Notes / risk:** medium — OAuth flows are multi-step; staying read-safe (never exchanging a code) and the
intended-vs-vulnerable redirect distinction are the care points.

### Phase 57 — JWT abuse

**Goal:** The crypto-bearing family — a 3-way differential over `Locus::Header{authorization}` for the
signature-not-verified cluster + algorithm-confusion — landing after the honesty spine is proven, carrying the
one design fork.

**Requirements:** JWT-01, JWT-02.

**Success criteria (observable):**
1. A JWT `Detector` runs a 3-way differential (valid captured **baseline** vs **forged** vs **garbage-sig
   control**): `alg:none` accepted **and** unverified-signature claim tampering accepted — both **zero crypto**
   (base64url + `serde_json`). The forged token is **accepted** while the garbage-sig control is **rejected**,
   distinguishing forged-accepted from a public/no-auth endpoint (the core FP guard). `kind:"jwt"`, CWE-347.
2. The **HMAC-crate design fork** is resolved (recorded as a typed `gate_result`; candidate
   `anvil-design-options`): `ring::hmac` default (zero new crate) vs RustCrypto `hmac` under `authvuln-jwt`
   (off default). The **weak-HMAC-secret** sub-oracle (bounded dictionary sign ⇒ `Degraded` on miss) uses the
   chosen crate; the default graph is byte-unchanged either way (BUILD-17 re-verified).
3. An algorithm-confusion (RS→HS) sub-oracle ⇒ `Supported` only when a JWKS / public key is reachable, else
   `NotObserved`; the `jku`/`jwk`/`x5u` OOB sub-family reuses the v8 `oast` collaborator/listener when built
   `--features oast`, else ships `Degraded`/`Unavailable`; `kid`-traversal deferred. `kind:"jwt-alg-confusion"`,
   CWE-347.
4. Requires a reachable baseline token ⇒ `Unavailable` when none; **SEC-02** holds (no baseline/forged token in
   any output/log — redacted); a **firing negative control** (a properly signature-verifying endpoint MUST NOT
   fire). Net-free via an in-process JWT-accepting fixture with a pinned keypair.
5. `[RT:plan]` The P57 plan confirms the `alg:none`/claim-tamper sub-oracle compiles with **zero** crypto
   (so it works even under `authvuln` without `authvuln-jwt`), and the crypto sub-feature guards only
   weak-secret + alg-confusion.

**Notes / risk:** high — the one design fork + crypto quarantine + the forged-accepted-vs-public-endpoint FP
distinction. Plan carefully; ground the fork before locking a crate.

### Phase 58 — Mass-assignment

**Goal:** The effect-witnessed, destructive-gated differentiator — extra protected-field injection confirmed
*effective* via the v5 relational identities.

**Requirements:** MASSASGN-01.

**Success criteria (observable):**
1. A mass-assignment `Detector` injects an extra protected field (role / isAdmin / price / owner-id) into a
   JSON (or form) body via `inject_json` / `Locus::JsonBody` (P53 cfg widening) and confirms it is **effective**
   via a readback / privilege-effect witness using the **v5 relational identities** (a lower-privilege identity
   setting a protected field, the change observable ⇒ Firm; userC-triad honesty — **no High without an
   enforcement witness**). `kind:"mass-assignment"`, CWE-915.
2. Reflection-only (the field echoes but has no privilege effect) is downgraded to `Degraded` (kills the classic
   FP); an intrinsically write-bearing confirmation stays behind the method+destructive gate.
3. A **firing negative control** (an endpoint that ignores unknown fields MUST NOT fire); honest coverage
   (`Unavailable` when no JSON-body surface / no relational identities configured). Net-free via an in-process
   fixture + the shipped v5 identity CLI.
4. `[RT:plan]` The P58 plan grounds the v5 `relation.rs` differential + userC-triad witness reuse (the
   enforcement-witness pattern), so the mass-assignment High bar matches the shipped IDOR/BOLA honesty contract.

**Notes / risk:** medium — the accepted-vs-effective distinction (the FP-killer) and the destructive-write
boundary are the care points; reuses well-understood v5 machinery.

### Phase 59 — Honest output, safety, determinism & close

**Goal:** The shipped close pattern (v7 P45 / v8 P52) — render honest coverage, prove the guardrails at the
locally-provable bar, run the net-free determinism suite + scope/consent docs, and close.

**Requirements:** OUT-12, SEC-10, BUILD-18.

**Success criteria (observable):**
1. OUT-12: v9 findings + the per-family `CapabilityStatus` table serialize across JSON / NDJSON / SARIF 2.1.0
   relying only on the shipped `rule_for` auto-derivation (kinds `cors` 942 / `csrf` 352 / `session-fixation`
   384 / `oauth-redirect` 601 / `oauth-flow` 1275 / `jwt` 347 / `jwt-alg-confusion` 347 / `mass-assignment`
   915); `Unavailable`/`Degraded`/`PolicyBlocked`/`NotObserved` rows never silently omitted (test-enforced);
   **no secret material** in any output (SEC-02).
2. SEC-10: the `detect`/`evo` send-monopoly source-scan (covers `src/detect/authvuln/**` **by construction** — recursive `collect_rs_files`, `[RT:sec-verified]`) stays green,
   with a **firing negative control** (a rogue `reqwest`/direct-send in `src/detect/authvuln/` MUST fire) + a
   destructive-oracle-probe negative control; a credential-hygiene test asserts no token/cookie/secret reaches
   any finding/log.
3. BUILD-17 re-verified: the default musl static binary is byte-unchanged (`nm` cfg-coverage gate +
   unchanged-default behavior test; `cargo tree -e no-dev` default graph unchanged); the banned-dep-class
   matrix over the `authvuln` (+`authvuln-jwt` if used) graphs PASSes with a firing negative control; the
   JWT-HMAC fork resolution keeps the default graph untouched.
4. BUILD-18: a deterministic, network-free test suite covers every oracle path (seeded RNG, in-process fixture
   servers, injectable auth/login seams) with a **firing negative control per family**; the `authvuln`
   (+`authvuln-jwt`) feature sets build + test green; docs (README + ARCHITECTURE) are refreshed for the six
   families, the new `--scan` names, the new finding kinds/CWEs, the honest-coverage semantics, and a **scope /
   consent / RoE** note; the release is reproducible (CI).
5. Independent **security review** (`security-engineer`) + **MILESTONE-AUDIT** (architect, system re-read) both
   PASS; MILESTONES.md updated; `docs/` refreshed by the archaeologist.

**Notes / risk:** medium — the close aggregates the honesty + safety + determinism gates; the security review
of the credential-hygiene + destructive-boundary surface is the load-bearing check.

## Coverage validation

All 15 v9.0 requirements are mapped to exactly one phase; 100% coverage:

| REQ-ID | Phase |
|---|---|
| AUTHVULN-01, AUTHVULN-02, AUTHVULN-03, BUILD-17 | 53 |
| CORS-01, CSRF-01 | 54 |
| SESSFIX-01 | 55 |
| OAUTH-01, OAUTH-02 | 56 |
| JWT-01, JWT-02 | 57 |
| MASSASGN-01 | 58 |
| OUT-12, SEC-10, BUILD-18 | 59 |

_(BUILD-17 is established in P53 and re-verified at close (P59); AUTHVULN-03 honest-coverage is the P53 spine
each family threads.)_
