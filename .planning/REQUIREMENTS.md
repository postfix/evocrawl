# Requirements: EvoCrawl (Rust) — v9.0 Auth & session-integrity vulnerability families

Milestone type: **brownfield build** on the shipped v1.0–v8.0 foundation. Add the **authentication /
session-integrity** vulnerability family v8 deferred BY NAME: **JWT abuse**, **OAuth2-flow abuse**,
**session fixation**, **CSRF**, **CORS misconfiguration**, and **mass-assignment**. Every family confirms
**synchronously** (a Harness send + a response/header/cookie observation, or pure surface analysis) — **no**
out-of-band callback, pending registry, or drain phase (unlike v8). All oracles live under `src/detect/`,
inside the existing `detect::` send-monopoly scope, reusing the shipped v2 pluggable **detect engine**, the
one gated send **`Harness`**, the **v5 relational identity model** (`src/detect/relation.rs`), the shipped
**login** flows (`src/login.rs`), and the `capability.rs` honesty lattice. North-star §v9; governed by the
**8 adoption guardrails** (`docs/ideal_modern_dast_architecture_REVIEW.md`).

Grounded in `.planning/research/v9/` (SUMMARY + STACK + FEATURES + ARCHITECTURE + PITFALLS, all source-cited,
code-verified, seams read at HEAD).

## Milestone scope (co-driver, LOCKED at kickoff)

- **Six families:** JWT abuse, OAuth2-flow abuse, session fixation, CSRF, CORS misconfiguration, mass-assignment.
- **Black-box, synchronous, read-safe.** No target instrumentation; no OOB machinery; no destructive probe
  (state-changing confirmations stay behind the method+destructive gate / `--allow-destructive`).
- **Secret-in-JS-bundle static scan** was offered as a 7th family and **deferred** by the co-driver.

## Locked constraints (verified EVERY phase)

1. **Single-static-musl default holds — byte-unchanged default binary.** All v9 code sits behind a new
   OFF-by-default cargo feature **`authvuln`** (`= ["inject", "proto", "dep:base64", "dep:cookie", "dep:sha2"]` — activates already-LOCKED optional crates + `proto`; **no NEW crate in any graph**; `ROADMAP-REDTEAM-v9.md` `[RT:dep-graph]`/`[RT:locus]`): the six oracles + the
   shared substrate + the test doubles) plus, ONLY if the JWT-crypto design fork lands on a RustCrypto crate,
   a **`authvuln-jwt`** sub-feature (the sole place any new crate could enter — OFF by default). `default =
   ["jstier2"]` is untouched; the default `x86_64-unknown-linux-musl` graph gains **no crate, no
   C/OpenSSL/native-tls/`aws-lc`/`*-sys`**. `cargo tree -e no-dev` default graph byte-unchanged. Every v9 edit
   to an always-compiled file is wholly `#[cfg]`-gated with zero un-gated lines. The **local** load-bearing
   byte-unchanged proof is the `nm` cfg-coverage gate (default rlib contains no `authvuln`-only symbols) + an
   unchanged-default behavior test; binary-hash / `ldd` / reproducible-release legs are **CI-only** (carried
   v4/v6/v7/v8 caveat). **JWT-HMAC design fork (BUILD-17 / JWT-01):** `ring::hmac` (zero new crate, Cargo.lock
   byte-unchanged — the v5/v8 gold standard) is the default answer; RustCrypto `hmac` (one new pure-Rust crate,
   gated `authvuln-jwt`, off default) is the analyzed alternative — resolved at the JWT phase plan.
2. **Send-monopoly: ONE gated chokepoint — extended, never bypassed.** Every probe-carrying request funnels
   through the harness `scope → method → destructive → budget → rate` chain in `src/detect/harness.rs`.
   Oracles reuse the existing send doors (`inject` / `inject_json[_read]` / `replay_as_metered`); v9 introduces
   **zero** new `reqwest` / `.send(` / `.execute(` tokens in `src/detect/**` or `src/evo/**`. There is **no
   new egress module** (unlike v8's `src/oast/`) — all v9 traffic is a Harness send or pure surface/header
   analysis, so the shipped `detect`/`evo` source-scan (`review03`/`send-monopoly.yaml`) covers it; it is
   extended to `src/detect/authvuln/**` and kept fireable by a firing negative control.
3. **Black-box only.** No target instrumentation. Every oracle uses only externally observable signals:
   response status / headers (retained set), Set-Cookie, body/form structure, redirect `Location` (under
   `redirect::Policy::none()`), and cross-identity / pre-post-auth **differentials**.
4. **One increment; honesty first.** No probe is destructive — synthesis stays read-safe. State-changing
   confirmations (CSRF mutation replay, mass-assignment write, completed OAuth grant, session-fixation
   attacker-set-id) stay blocked by the method+destructive gate / `--allow-destructive` / out of scope. Every
   applicable family reports an honest **`CapabilityStatus`** (`src/capability.rs`); **`NotObserved` is never
   `NotPresent`**; a precondition-unmet family (no auth flow / no baseline token / feature absent) reports
   `Unavailable` (never a false-clean); a partial/observational-only oracle reports `Degraded`; a
   destructive-confirm blocked by policy reports `PolicyBlocked`. Each family ships a **firing negative
   control** (a known-safe target where the oracle MUST NOT fire).
5. **Determinism.** Seeded `ChaCha` for any randomized token/label minting + `AtomicUsize` counters;
   **net-free** tests via in-process fixture servers and injectable auth/login seams; per-family `EnumBudget`
   partitions so no family starves the shipped XSS / IDOR / v7 / v8 oracles.
6. **Credential hygiene (SEC-02, hard).** The scanner never emits or logs a captured baseline token, a forged
   token, a session cookie, or an OAuth secret into findings, NDJSON, SARIF, or debug output (redacted `Debug`,
   per `src/auth.rs` precedent). A finding cites the *behavior* (forged-accepted, missing rotation), never the
   secret material.
7. **Severity follows evidence.** No High without a real enforcement witness: mass-assignment needs a
   readback / privilege-effect witness (v5 userC-triad); JWT forged-accepted must be distinguished from a
   public/no-auth endpoint; CORS reflected-Origin **without** `Access-Control-Allow-Credentials: true` is
   low/report-only (browser-blocked); wildcard-with-credentials is browser-rejected ⇒ report-only LOW.

Every requirement is **testable** and behavior-centric.

> **Red-team folds (v9.0):** `.planning/ROADMAP-REDTEAM-v9.md` (verdict SHIP-WITH-CHANGES, 0 blockers / 4 majors / 3 minors) is folded into `ROADMAP.md` as AUTHORITATIVE amendments and amends the requirement text below where it diverges: `[RT:dep-graph]` (feature is NOT dep:-free — adds `proto` + pre-locked optional edges base64/cookie/sha2), `[RT:locus]` (mass-assignment via the `proto`-gated `inject_json`, method-gated, no exhaustive-match widening), `[RT:sessfix]` (SESSFIX-01 requires a NEW pre/post session-cookie observation seam over `login.rs` — it exposes neither), `[RT:jwt-inject]`/`[RT:jwt-token]` (JWT injects via an auth-suppressed identity + a cfg-gated in-process baseline-token accessor; `Locus::Header` is GET-only ⇒ POST-only endpoints report honest `Unavailable`/`NotObserved`), `[RT:hdr]` (retain_headers whole-const gating; behavior test both directions), `[RT:sec-verified]` (send-monopoly covers `authvuln/**` by construction, zero scan edits), `[RT:path]` (`rule_for` is `src/detect/sarif.rs`).

REQ-ID format: `CATEGORY-NN`. **New** categories: AUTHVULN (feature/substrate/honesty spine), JWT, OAUTH,
SESSFIX, CSRF, CORS, MASSASGN. **Extended** from v1–v8: OUT, SEC, BUILD (numbering continues).

> **v1.0 (27) + v2.0 (23) + v3.0 (16) + v4.0 (22) + v5.0 (19) + v6.0 (20) + v7.0 (17) + v8.0 (16) reqs — all
> VALIDATED and SHIPPED.** See `.planning/MILESTONES.md` / `MILESTONE-AUDIT.md`. Not re-listed here.

## v9.0 Requirements

### AUTHVULN — feature, substrate & honesty spine

- [ ] **AUTHVULN-01**: A new OFF-by-default cargo feature **`authvuln`** (`= ["inject", "proto", "dep:base64", "dep:cookie", "dep:sha2"]` — activates already-LOCKED optional crates (base64/cookie/sha2 all in Cargo.lock) + `proto` for `Locus::JsonBody`, **no NEW crate in any graph**; add `cookie = {version = "0.18.1", optional = true}` to Cargo.toml; `[RT:dep-graph]`/`[RT:locus]`) and a new `src/detect/authvuln/` module (mirroring `src/detect/inject/`) host
  the six oracle detectors, registered into the v2 `Detector` registry (`src/detect/mod.rs`) and
  `--scan`-selectable by their `name()`s (`jwt`, `oauth`, `session-fixation`, `csrf`, `cors`,
  `mass-assignment`). Reserved per-family `EnumBudget` partitions are added **only under `authvuln`** (the
  `inject`/`oast` builds' family sets stay byte-unchanged); a net-free test asserts deterministic, bounded
  probe counts with no cross-family starvation (incl. shipped XSS/IDOR + v7 + v8 oracles). `default =
  ["jstier2"]` unchanged ⇒ the default musl binary is **byte-unchanged** (BUILD-17 proves it locally).
- [ ] **AUTHVULN-02**: The one real harness plumbing change — a **feature-gated additive** to
  `harness.rs::retain_headers` (the RETAINED const currently keeps location / set-cookie / content-type /
  content-length) so that under `authvuln` the CORS response headers `Access-Control-Allow-Origin` /
  `-Allow-Credentials` / `Vary` are also retained. The **default** retained set is byte-unchanged (a net-free
  test asserts the default keeps exactly the shipped set and the `authvuln` build additionally keeps the CORS
  headers). Set-Cookie is already retained, so SameSite / session-fixation cookie analysis needs no harness
  change. `Locus::Header` (shipped `inject`-gated) is reused for CORS `Origin` + JWT `Authorization` injection;
  `inject_json` / `Locus::JsonBody` cfg is widened from `proto` to `any(proto, authvuln)` for mass-assignment.
- [ ] **AUTHVULN-03**: A single canonical honest-coverage mapping threads every family's `CapabilityStatus`
  onto the `ScanReport` via the shipped `FamilyCoverage` hook (reused verbatim, no new enum): **feature/
  precondition absent** (no configured auth flow for session-fixation; no reachable baseline token for JWT
  forge; no JWKS for alg-confusion) ⇒ `Unavailable`; **observational/partial** (OAuth state/PKCE;
  reflection-only mass-assignment; privilege-elevation session-fixation) ⇒ `Degraded`; **destructive confirm
  gated off** (CSRF mutation / mass-assignment write without `--allow-destructive`) ⇒ `PolicyBlocked`;
  **fired-but-no-hit** ⇒ `NotObserved` (≠ `NotPresent`); never omitted, never a false-clean. Test-enforced
  string discipline.

### CORS — cross-origin resource-sharing misconfiguration

- [ ] **CORS-01**: A `Detector` confirms CORS misconfiguration by an active reflection probe — inject a
  random-label / `null` / trusted-variant `Origin` header (via `Locus::Header{origin}`) and read the retained
  `Access-Control-Allow-Origin` / `-Allow-Credentials` (AUTHVULN-02). Positive oracle: ACAO reflects the
  injected Origin (or `null`) **AND** `ACAC: true` ⇒ Firm (credential-exposing). Reflected-Origin **without**
  credentials ⇒ report-only LOW; wildcard-with-credentials ⇒ report-only LOW (browser-rejected). FP guard: a
  random unguessable label + a baseline (un-injected) request diff — a static/echoing header MUST NOT fire.
  Firing negative control: a strict same-origin CORS endpoint MUST NOT fire. Emits `kind:"cors"` (CWE-942).

### CSRF — cross-site request forgery & cookie SameSite

- [ ] **CSRF-01**: A `Detector` confirms CSRF exposure by a **passive, non-destructive** oracle: a
  state-changing form/request that lacks an anti-CSRF token (parsed via the shipped `scraper` form extraction),
  or whose session cookie is set without `SameSite`(=`Lax`/`Strict`) / `Secure` (parsed via `cookie`). Token-
  not-bound-to-session is confirmed via the v5 relational identities (a token accepted across identities).
  The **active** confirmation (replaying the state change without the token) is destructive ⇒ `PolicyBlocked`
  by default / behind `--allow-destructive`, never fired implicitly. FP guard: only state-changing methods /
  forms; a SameSite-defended or custom-header-guarded request is not flagged Firm (ceiling `Degraded`). Firing
  negative control: a properly token-protected + SameSite=Strict form MUST NOT fire. Emits `kind:"csrf"`
  (CWE-352).

### SESSFIX — session fixation

- [ ] **SESSFIX-01**: A `Detector` confirms session fixation by a **pre/post-auth session-cookie rotation
  differential** reusing the shipped login flow (`src/login.rs` captures pre-auth and post-auth `Set-Cookie`):
  if the session identifier is **not rotated** across authentication, the app is vulnerable. Requires a
  configured auth flow ⇒ `Unavailable` (honest, never clean) when none is configured. The privilege-elevation
  variant (no rotation on privilege transition) and the attacker-set-id variant ship `Degraded` (the latter
  needs a login-replay door, deferred). FP guard: an app that rotates the id MUST NOT fire (firing negative
  control). Non-destructive (reuses the existing login, injects nothing). Emits `kind:"session-fixation"`
  (CWE-384).

### OAUTH — OAuth2-flow abuse

- [ ] **OAUTH-01**: A `Detector` confirms `redirect_uri` validation weakness by probing a crawled OAuth
  authorize endpoint — inject an off-origin / path-variant `redirect_uri` (via `QueryParam`, reusing the
  linked `oauth2` crate for endpoint recognition) and observe the authorize response `Location` under
  `redirect::Policy::none()`. Positive oracle: the final redirect authority is off-origin (open redirect on the
  OAuth flow ⇒ token/code leakage). The grant is **never completed** (no token exchange — read-safe). FP guard:
  an intended registered variant / same-origin redirect MUST NOT fire (High only on off-origin final
  authority). Firing negative control: a strict-`redirect_uri` endpoint MUST NOT fire. Emits
  `kind:"oauth-redirect"` (CWE-601).
- [ ] **OAUTH-02**: A `Detector` reports OAuth flow-integrity weaknesses observable from the authorize
  request/response without completing a grant: implicit-flow token exposure in the URL fragment
  (`response_type=token`), and missing / replayable `state` or absent PKCE (`code_challenge`). These are
  config-observational ⇒ ship `Degraded` (not harness-confirmable end-to-end black-box). Never completes a
  grant; never leaks a real token (SEC-02). Emits `kind:"oauth-flow"` (CWE-1275 / CWE-352).

### JWT — JSON Web Token abuse

- [ ] **JWT-01**: A `Detector` confirms the **signature-not-verified cluster** by a 3-way differential over
  `Locus::Header{authorization}` (a valid captured **baseline** token vs a **forged** token vs a **garbage-sig
  control**): (a) `alg:none` accepted, (b) unverified-signature claim tampering accepted (both **zero crypto**
  — base64url + `serde_json` only), (c) weak-HMAC-secret (a bounded dictionary sign ⇒ `Degraded` on miss;
  HMAC via the design-fork crate — `ring::hmac` default, `authvuln-jwt`-gated if RustCrypto). Positive oracle:
  the forged token is **accepted** (authenticated response) while the garbage-sig control is **rejected** —
  distinguishing forged-accepted from a public / no-auth endpoint (the core FP guard). Requires a reachable
  baseline token ⇒ `Unavailable` when none. Never leaks the baseline or forged token (SEC-02). Firing negative
  control: a properly signature-verifying endpoint MUST NOT fire. Emits `kind:"jwt"` (CWE-347).
- [ ] **JWT-02**: A `Detector` confirms **algorithm-confusion** (RS→HS: sign with the RSA public key as an
  HMAC secret) ⇒ `Supported` only when a JWKS / public key is reachable, else `NotObserved`. The
  `jku`/`jwk`/`x5u` header-injection sub-family is fundamentally out-of-band (the server fetches an
  attacker-controlled JWKS) ⇒ reuse the v8 `oast` collaborator/listener when built `--features oast`, else
  ship `Degraded` / `Unavailable`. `kid` path-traversal / `kid` SQLi are deferred (anti-features). Emits
  `kind:"jwt-alg-confusion"` (CWE-347).

### MASSASGN — mass-assignment / auto-binding

- [ ] **MASSASGN-01**: A `Detector` confirms mass-assignment by injecting an **extra protected field**
  (role / isAdmin / price / owner-id) into a JSON (or form) body via `inject_json` / `Locus::JsonBody` (method-gated; NOT `inject_json_read*`, `[RT:locus]`)
  (AUTHVULN-02) and confirming it is **effective**, not merely accepted — a readback / privilege-effect witness
  using the **v5 relational identities** (a lower-privilege identity setting a protected field and the change
  being observable ⇒ Firm; the userC-triad honesty applies: **no High without an enforcement witness**).
  Reflection-only (the field echoes but has no privilege effect) is downgraded to `Degraded` (kills the classic
  FP). An intrinsically write-bearing confirmation stays behind the method+destructive gate. Firing negative
  control: an endpoint that ignores unknown fields MUST NOT fire. Emits `kind:"mass-assignment"` (CWE-915).

### OUT — Honest v9 output (extends v1–v8 OUT)

- [ ] **OUT-12**: v9 findings + per-family honest coverage serialize across JSON / NDJSON / SARIF 2.1.0 relying
  only on the shipped `src/detect/sarif.rs::rule_for` auto-derivation: each family emits its `kind` + severity + CWE and
  the rule is auto-derived; the new kinds are `cors` (942), `csrf` (352), `session-fixation` (384),
  `oauth-redirect` (601), `oauth-flow` (1275), `jwt` (347), `jwt-alg-confusion` (347), `mass-assignment` (915).
  The per-family `CapabilityStatus` table renders in every format — a never-fired-but-applicable family present
  with its honest status; `Unavailable` / `Degraded` / `PolicyBlocked` / `NotObserved` rows never silently
  omitted (test-enforced). No secret material appears in any output (SEC-02).

### SEC — v9 egress stays safe, scoped & credential-clean (extends v1–v8 SEC)

- [ ] **SEC-10**: All v9 probes obey the shipped safety + scoping model: every probe-carrying request goes
  through the one harness chokepoint (**zero** new `reqwest` / `.send(` / `.execute(` tokens in
  `src/detect/authvuln/**`); probes are read-safe (state-changing confirms blocked by the method+destructive
  gate, deferred behind `--allow-destructive`); credential hygiene holds (no baseline/forged token, session
  cookie, or OAuth secret in any finding/log — redacted `Debug`, SEC-02). The shipped `detect`/`evo`
  send-monopoly source-scan (`review03` / `send-monopoly.yaml`) is **extended to `src/detect/authvuln/**`** and
  stays fireable, verified by (a) the scan staying green, (b) a firing negative control (a rogue `reqwest` /
  direct-send in `src/detect/authvuln/` MUST fire), and (c) a firing negative control on a destructive-oracle
  probe.

### BUILD — Packaging, determinism & release (extends v1–v8 BUILD)

- [ ] **BUILD-17**: The default musl static binary is **byte-unchanged** by v9 — `authvuln` (and, if used,
  `authvuln-jwt`) are OFF by default; `cargo tree -e no-dev` default graph unchanged and adds **no crate**; the
  banned-dep-class gate + firing negative control stay green **and** are extended to assert
  `openssl` / `aws-lc*` / `native-tls` / `*-sys` absent in the `authvuln` (and `authvuln-jwt`) graphs. The
  **JWT-HMAC design fork** is resolved so the default graph is untouched either way (`ring::hmac` = zero new
  crate; RustCrypto `hmac` = one pure-Rust crate under `authvuln-jwt` only, off default). The **local**
  byte-unchanged proof is the `nm` cfg-coverage gate (default rlib has no `authvuln`-only symbols) + an
  unchanged-default behavior test; binary-hash / `ldd` / reproducible-release are CI-only (carried caveat).
- [ ] **BUILD-18**: A deterministic, network-free test suite covers every oracle path (seeded RNG for any
  minted labels, in-process fixture servers, injectable auth/login seams, bounded flows) with a **firing
  negative control per family**; the `authvuln` (and `authvuln-jwt`) feature sets build + test green (feature
  unification differs). Docs (README + ARCHITECTURE) are refreshed for the six families, the new `--scan`
  names, the new finding kinds/CWEs, the honest-coverage semantics, and a **scope / consent / RoE** note. The
  release (default binary + the feature-gated artifacts) is reproducible (CI).

## Future Requirements (deferred to later milestones)

- **Business-logic / workflow families** (typed invariants, workflow bypass, source-to-sink chains) — v10.0.
- **Mutating / destructive auth probes** (completed OAuth token grant, executed CSRF/mass-assignment mutation,
  attacker-set-id session fixation, full JWT-`jku`→SSRF exploitation) — needs `allow_destructive` + a capsule
  with cleanup obligations.
- **JWT `kid` path-traversal / `kid` SQLi**, standalone `exp`/`nbf` tampering — anti-features / later.
- **SAML / OIDC-specific flows and assertion attacks** — ship only when a target demands it.
- **Secret-in-JS-bundle static scan** — offered 7th family, deferred by the co-driver at kickoff.
- **Evolutionary API/schema operation discovery** (GA ↔ protocol-recovery cooperative loop) — planned future milestone.

## Out of Scope (v9.0, with reasoning)

- **Destructive / state-mutating confirmations** — blocked by the send-monopoly method/destructive gate;
  read-safe/observational only (CSRF, mass-assignment, OAuth confirm are passive/observational unless
  `--allow-destructive`).
- **JWT crypto in the default graph** — any HMAC/RSA crate is `ring::hmac` (in-graph) or `authvuln-jwt`-gated
  (RustCrypto, off default); `jsonwebtoken` / `jwt-simple` rejected (refuse `alg:none`, pull banned C crypto).
- **Full OAuth grant completion / token exchange** — side-effecting; v9 decides from the authorize
  request/response only.
- **Second TLS stack / OpenSSL / aws-lc / `*-sys`** — TLS stays rustls+ring (banned-dep-class invariant).
- **New protocol families** (gRPC/AsyncAPI/WSDL) — v9 reuses the v6 protocol surface.
- **Grey-box target instrumentation** (DB-binlog / coverage fitness) — still black-box only.
- **Windows/macOS / non-Linux release engineering** — Linux musl static default remains the target.

## Traceability

| REQ-ID | Phase |
|---|---|
| AUTHVULN-01, AUTHVULN-02, AUTHVULN-03, BUILD-17 | 53 |
| CORS-01, CSRF-01 | 54 |
| SESSFIX-01 | 55 |
| OAUTH-01, OAUTH-02 | 56 |
| JWT-01, JWT-02 | 57 |
| MASSASGN-01 | 58 |
| OUT-12, SEC-10, BUILD-18 | 59 |

_v9.0 requirement count: 15 (AUTHVULN 3, CORS 1, CSRF 1, SESSFIX 1, OAUTH 2, JWT 2, MASSASGN 1, OUT 1, SEC 1, BUILD 2)._
