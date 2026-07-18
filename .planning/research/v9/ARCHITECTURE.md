# v9.0 — Auth & session-integrity families: ARCHITECTURE / integration design

**Domain:** Rust black-box DAST scanner (EvoCrawl), single-static-musl binary
**Researched:** 2026-07-18
**Confidence:** HIGH for the shipped-code integration facts (every claim quotes a real
`src/…:line` read on `main` on 2026-07-18); MEDIUM for the recommended module layout / feature
name (design proposals, grounded in the v7 `inject` + v8 `oast` precedent); HIGH for each family's
black-box oracle shape (OWASP/PortSwigger/RFC-grounded).

**Scope of this doc:** the *architecture/integration* dimension of v9.0 — how the six new
auth/session families (JWT abuse, OAuth2-flow abuse, session fixation, CSRF, CORS misconfig,
mass-assignment) bolt onto the SHIPPED v2 `Detector` spine, the ONE gated `Harness` send
chokepoint, the v5 relational-identity model, and the honest capability registry — **without
touching the default single-static-musl binary**. It is NOT a per-family payload catalogue (that is
`FAMILIES.md`) nor a crate-selection doc (that is `STACK.md`); it references both where they own a
decision.

---

## 0. The load-bearing shipped facts the design must respect (grounded)

| Fact | Evidence |
|---|---|
| `run_scan` is a **synchronous single pass** over a frozen surface: each `Detector` extracts candidates then `detector.run(candidate,&harness).await` → findings appended; coverage collected after. **No drain/poll phase.** | `src/detect/mod.rs:1-8` (module doc), `:304-313` (`run_scan` sig), `:101-105` (`run` boxed-future) |
| `Detector::run` returns findings **synchronously**: `fn run<'a>(&'a self, candidate:&'a Candidate, harness:&'a Harness) -> Pin<Box<dyn Future<Output=anyhow::Result<Vec<Finding>>> + Send + 'a>>` (boxed-future, no `async-trait`). | `src/detect/mod.rs:101-105` |
| `Detector` already carries TWO gated honest-coverage hooks: `fn coverage()->Vec<RelationCoverage>` (v5, always-on) and `#[cfg(feature="inject")] fn family_coverage()->Vec<FamilyCoverage>` (v7). Both default empty; `run_scan` threads them onto the report. | `src/detect/mod.rs:107-123` |
| The registry is an **ordered, name-filterable `Vec<Box<dyn Detector>>`**; `--scan a,b` narrows via `filter_by_names`. | `src/detect/mod.rs:128-160`; `src/main.rs:790-793` |
| The **one** send chokepoint is `Harness::inject_as_gated`, enforcing `scope(1) → method(2) → destructive-URL(3) → budget(4) → rate(5)` then the sole `identity.auth_ctx.send()`. Every public door funnels through it: `inject`/`inject_as` (`:326-348`), `inject_json`/`inject_json_read` (proto, `:443-495`), `ws_send` (proto-ws, `:544`), `replay_as_metered` (`:903`), `observe` (`:969`). | `src/detect/harness.rs:307-432` |
| `Locus` is `#[cfg]`-extensible; the payload lands wherever `build_request` puts it — **no per-locus send method**: `QueryParam / PathSegment / FormField / #[cfg(proto)] JsonBody / #[cfg(inject)] Header{name} / #[cfg(oast)] XmlBody`. | `src/detect/candidate.rs:16-64` |
| `#[cfg(inject)] Locus::Header{name}` already injects a payload as an arbitrary request-header VALUE on a GET, "reus[ing] the existing `send()` door via the `build_request` header arm — no new harness send method." | `src/detect/candidate.rs:33-39` |
| **Response headers are aggressively pruned:** `retain_headers` keeps ONLY `location, set-cookie, content-type, content-length` (lowercased; all `set-cookie` occurrences kept in order). This is an **always-compiled `const RETAINED`**. | `src/detect/harness.rs:1246-1266` |
| Multi-identity differential replay is `inject_as(identity,…)` / `replay_as_metered(identity,…,&EnumBudget)` with an explicit `Arc<Identity>`; IDOR replays the SAME concrete request under owner + `others` + `anonymous`, each an isolated client/jar/scope. `Harness::owner()` returns the primary identity. | `src/detect/harness.rs:334-348,903,824-826`; `src/detect/idor.rs:12-17,99-124` |
| Identity carries data-only v5 `RelationAttrs` (`role`/`tenant`/`lifecycle`) + a derived `RelationClass`; `None` == byte-identical-v4, attrs NEVER touch the send path (post-response classification only). Trials are `RelationTrials{cross_tenant,lower_role,revoked}`. | `src/detect/relation.rs:40-79`; `src/detect/idor.rs:74-95,189-192` |
| Identities can be built authenticated (`authenticated`, `authenticated_with_jar`, `from_crawl_session`) — carrying `Auth` (Bearer/Basic/Digest/API-key/cookie), an origin-scoped jar, extra headers, and an OAuth token cell. A **form-login / OAuth2 `Set-Cookie` captured during crawl authenticates the scan**. | `src/detect/harness.rs:68-155,124-131` |
| Honest status vocabulary = `CapabilityStatus` 7-lattice `Supported/DiscoveryOnly/Degraded/PolicyBlocked/Unavailable/NotObserved/Unassessed` + `as_str`/`from_wire`; **no `NotPresent`** — absence-of-evidence is `NotObserved`, always a row, never a silent omission. Gated `any(proto,inject)`. | `src/capability.rs:19-75` |
| `FamilyCoverage{family,status,note}` (owned Strings, manual snake_case serde). SARIF rules **auto-derive from `finding.kind`+`f.cwe`** via `rule_for` (deduped first-seen); `to_sarif` renders `runs[0].properties["evocrawl/family_coverage"]` when non-empty. **New `kind`s ⇒ new rules for free; new family rows ⇒ appended for free.** | `src/detect/inject/coverage.rs` (per v8 MAP); `src/detect/sarif.rs:63-77,166-178,217-226` |
| `Finding{kind,severity,confidence,cwe:Option<u32>,endpoint,param,payload,evidence,request}`; `ReproducibleRequest` redacts `authorization/cookie/x-api-key/x-auth-token/proxy-authorization/www-authenticate`. | `src/detect/findings.rs:36-44,118-137` |
| Seeded determinism precedent: a detector holds `Mutex<ChaCha8Rng>` seeded from a fixed `u64` + a `static PROBE_COUNTER: AtomicUsize` for grep-unique canaries; tests are net-free (in-process fixture server via dev-only tokio). | `src/detect/sqli.rs:43-47,97,111-123` |
| Per-family budget = one reserved `EnumBudget` partition per family drawn from `FamilyBudgets::for_family(name).try_spend_one()`; `EnumBudget` mirrors `ScanConfig`'s `(budget,budget_max)` as a SEPARATE atomic so a family can never starve the shared detect budget. | `src/detect/harness.rs:251-302`; `src/detect/sqli.rs:99,126-131` |
| Feature discipline: `inject=[]` / `oast=["inject"]` / `proto=[]` are **dep-free umbrellas**; deps land only in leaf features (`oast-interactsh=[…,"dep:rsa","dep:sha2","dep:base64",…]`, `persist=["dep:redb"]`). Default `= ["jstier2"]`. `oauth2` (`:45`), `dashmap`, `regex`, `serde_json`, `url` are already in the **default** graph. | `Cargo.toml:19-104,106-159` |
| Send-monopoly is enforced by a source-scan + `.smtc/analyzers/send-monopoly.yaml`; `test-bypass` compiles a firing negative control (`_bypass_direct_send`). | `src/detect/harness.rs:1293-1304`; `Cargo.toml:118-120` |

**Design consequence — the good news vs v8:** unlike v8's OOB families, **every v9 family confirms
synchronously** (send a probe → inspect the response headers/body, or analyse the frozen surface →
emit). There is **no out-of-band callback, no pending registry, no drain phase, no new top-level
egress module**. That means v9 needs NOTHING like `src/oast/` sitting outside the detect
send-monopoly — every v9 probe is either a `Harness` send or pure response/surface analysis. The
single real *plumbing* gap is that the harness throws away the response headers three of these
families need to read (§2, CORS/CSRF).

---

## 1. System overview — where the six families sit in the shipped stack

```
┌──────────────────────────────────────────────────────────────────────────────┐
│  CRAWL (frozen before scan, ENGINE-04a)  →  AttackSurface {pages, forms, …}    │
│  (auth captured here: form-login / OAuth2 Set-Cookie → shared jar)             │
└───────────────────────────────┬──────────────────────────────────────────────┘
                                 │ surface (immutable)
┌───────────────────────────────▼──────────────────────────────────────────────┐
│  detect::run_scan  — synchronous single pass, ordered DetectorRegistry         │
│  src/detect/mod.rs:304                                                          │
│                                                                                │
│  shipped detectors        v7 inject (gated)      v8 oast (gated)   ┌── v9 ──┐  │
│  xss · idor(+v5 relation) sqli·cmdi·ssti·…       blind_time·        authvuln  │
│                                                   blind_oob         (gated)   │
│   each Detector: candidates(surface) → run(candidate,&harness) → Vec<Finding> │
│   + coverage()/family_coverage() honest rows                                  │
└───────────────────────────────┬──────────────────────────────────────────────┘
                                 │ every probe (NO exceptions)
┌───────────────────────────────▼──────────────────────────────────────────────┐
│  Harness  (the ONE send chokepoint)   src/detect/harness.rs:307                │
│  gate 1 scope → 2 method → 3 destructive-URL → 4 budget → 5 rate → send()      │
│  build_request(identity, base_url, candidate, payload)  ← Locus decides WHERE  │
│  retain_headers(resp) → [location, set-cookie, content-type, content-length]   │
│                          ▲ v9 GAP: CORS/Vary headers not retained (§2)         │
└───────────────────────────────┬──────────────────────────────────────────────┘
                                 │ HarnessResult{status,body,headers,request,final_url}
┌───────────────────────────────▼──────────────────────────────────────────────┐
│  ScanReport → JSON / NDJSON / SARIF   (rule_for auto-derives from kind+cwe)    │
│  + FamilyCoverage rows (honest status per family)   src/detect/sarif.rs:63     │
└────────────────────────────────────────────────────────────────────────────────┘
```

The six families are **six new `Detector` impls** (plus a shared substrate submodule), registered in
an `#[cfg(feature="authvuln")]` block in `src/main.rs` exactly where the `inject` and `oast` blocks
already sit (`src/main.rs:740-789`). No new orchestration, no `run_scan` signature change.

### Component responsibilities

| Component | Responsibility | v9 reuse vs new |
|---|---|---|
| `detect::run_scan` | drive detectors over the frozen surface | **reused byte-identical** |
| `Harness` | the sole gated send; build request at any `Locus`; retain response headers | reused; **one gated additive** to `retain_headers` (§2) + possibly one gated body-door (§3 mass-assign) |
| `Identity` (+ `RelationAttrs`) | isolated client/jar/auth; multi-identity differential | reused (mass-assign & JWT lean on it hard) |
| `Detector` trait + registry | pluggable, ordered, name-filterable, honest-coverage hooks | reused; six new impls |
| `CapabilityStatus`/`FamilyCoverage` | honest per-family coverage | reused verbatim |
| `EnumBudget`/`FamilyBudgets` | per-family non-starving probe budget | reused; add `AUTHVULN_FAMILIES` names |
| SARIF/JSON/NDJSON output | render findings + coverage | reused; new `kind`/`cwe` ⇒ rules for free |

---

## 2. The one real plumbing gap: response-header retention (CORS/CSRF)

CORS misconfiguration and SameSite analysis are decided **entirely by response headers**
(`Access-Control-Allow-Origin`, `Access-Control-Allow-Credentials`, `Vary`, and the `SameSite`
attribute inside `Set-Cookie`) [CORS-PS][CSRF-OWASP]. But `retain_headers` keeps only
`location, set-cookie, content-type, content-length` (`src/detect/harness.rs:1253`).

- **`Set-Cookie` is already retained** (all occurrences, in order — `:1251`) ⇒ SameSite/Secure/HttpOnly
  analysis (CSRF, session-fixation) needs **no harness change**: parse the retained `set-cookie` values.
- **CORS response headers are NOT retained** ⇒ the CORS oracle cannot see `ACAO`/`ACAC`/`Vary`.

`RETAINED` is an always-compiled `const`. Adding names unconditionally would change the **default
binary's codegen** — forbidden. The byte-unchanged fix is a **feature-gated additive**:

```rust
// src/detect/harness.rs  (retain_headers)
const RETAINED: &[&str] = &["location", "set-cookie", "content-type", "content-length"];
#[cfg(feature = "authvuln")]
const RETAINED_AUTHVULN: &[&str] =
    &["access-control-allow-origin", "access-control-allow-credentials",
      "access-control-allow-methods", "access-control-allow-headers", "vary"];
// iterate RETAINED, then (only under authvuln) also RETAINED_AUTHVULN
```

Under the default build the extra branch is `#[cfg]`-elided ⇒ identical codegen, identical
`Cargo.lock`. This is the exact discipline v7/v8 used to widen `Locus` (`candidate.rs:38,45`).
**This is the single most important integration finding in this doc** — flag it as a P-early task
so CORS/CSRF are unblocked. (Confidence: HIGH — grounded in the const list + the family requirement.)

---

## 3. Per-family wiring table

For each family: the harness door it uses, the `Locus`/request-mutation path, what machinery it
reuses vs needs new, whether it emits **active probe traffic** or is **pure analysis**, and the
feature gate. All confirm synchronously inside `run()`. CWE ids feed `rule_for` for free.

| Family (kind, CWE) | Harness door | Locus / mutation | Probe? | Reuses | New machinery | Gate |
|---|---|---|---|---|---|---|
| **CORS misconfig** (`cors-misconfig`, CWE-942) | `inject` (GET) | `#[cfg(inject)] Locus::Header{name:"origin"}` = crafted attacker origin / `null` | **Active** (1–3 GETs/endpoint) | Header locus; `owner()` (credentialed) + `anonymous` diff; retained headers | **gated `retain_headers` additive (§2)**; ACAO-reflection analyser | `authvuln` |
| **CSRF** (`csrf-token-missing` CWE-352; `cookie-samesite-weak` CWE-1275) | none (passive) / `replay_as_metered` (active confirm) | surface `forms[]` + retained `set-cookie`; active = replay POST minus token | **Mostly passive**; active confirm is destructive | frozen `forms[]`; retained set-cookie; multi-identity replay | anti-CSRF-token heuristic; SameSite parser | `authvuln` |
| **JWT abuse** (`jwt-alg-none` CWE-347; `jwt-key-confusion`/`jwt-weak-secret`/`jwt-claim-tamper` CWE-347; `jwt-kid-injection` CWE-347/22) | `inject` (GET) or `inject_as` | `Locus::Header{name:"authorization"}` = `Bearer <forged>` | **Active** (K forged replays/endpoint) | Header locus; differential (valid vs forged vs garbage baseline); `Auth::Bearer` token from identity | JWT decode/re-sign codec (base64url+serde_json; +HMAC-SHA256 for HS/confusion/weak-secret) | `authvuln` (alg:none/claim) + **`authvuln-jwt`** leaf (HMAC) |
| **OAuth2-flow abuse** (`oauth-missing-state` CWE-352; `oauth-no-pkce` CWE-1275; `oauth-open-redirect_uri` CWE-601) | none (passive) / `inject`+`observe` (active) | crawled authorize URLs (`state`/`code_challenge`/`redirect_uri` params); active = `Locus::QueryParam("redirect_uri")` tamper + read `location` | **Mixed** | crawled surface; `QueryParam` locus; retained `location`; **`oauth2` crate (already default dep)** | authorize-URL parser; redirect_uri-honored analyser | `authvuln` |
| **Mass-assignment** (`mass-assignment`, CWE-915) | `inject_json` (JSON) / `inject_as` (form) + read-back GET | JSON: `Locus::JsonBody{base,path}` adds a NEW protected key (path auto-creates keys, `harness.rs:1135`); form: extra field | **Active, destructive** (needs `--allow-destructive`) | v5 identities (low-priv sets protected field); JSON body door; read-back diff | widen `Locus::JsonBody`/`inject_json` cfg to `any(proto,authvuln)`; protected-field dictionary | `authvuln` |
| **Session fixation** (`session-fixation`, CWE-384) | `observe` (pre) + login-replay + `observe`/retained set-cookie (post) | GET (pre-login sid) → login POST carrying sid → observe post-login `set-cookie` | **Active** (needs re-drivable login) | Identity jar; retained set-cookie; `anonymous` pre-state | **login-replay door** (configured login endpoint+creds through the harness) | `authvuln` |

### 3.1 Notes that don't fit the table

**JWT — the differential is the oracle, and the negative control is mandatory.** A forged token
"working" is only a finding if a *valid* token authorises AND a *garbage/random-signature* token is
**rejected** — otherwise the endpoint ignores the token entirely (no JWT validation ⇒ not a JWT
vuln, or an authz gap belonging to IDOR/v5). So each JWT probe is a **3-way differential**
(valid-baseline vs forged vs garbage-control), the direct analogue of `sqli.rs`'s
`three_way_differential` (`sqli.rs:13-17`) but over auth outcomes [JWT-PS]. The token source is the
authenticated identity's `Auth::Bearer` (or a JWT-shaped cookie value). `alg:none` and claim-tamper
need only base64url + `serde_json` (in default graph, but compiled only under the gate); HS/RS
**key confusion** and **weak-secret** need HMAC-SHA256 = one new pure-Rust crate (`hmac`) + `sha2`
(already an optional dep from `oast-interactsh`) [JWT-PS]. `jku`/`jwk` injection is the one
JWT sub-family that is fundamentally **out-of-band** (the server fetches attacker-hosted JWKS) — it
**cannot confirm black-box without a collaborator**; recommend it reuse the v8 `oast` collaborator/
listener (host a JWKS, correlate a fetch) when built `--features oast`, else ship `Degraded`/
`NotObserved` [JWT-PS]. **JWT-in-cookie** is a wiring nuance: `Locus::Header{name:"cookie"}` would
have to override the whole Cookie header while the origin-scoped jar also attaches cookies — prefer
the clean `Authorization` path; mark cookie-borne JWT `Degraded` unless a cookie-override door is
added.

**CORS — reflection, not wildcard, is the finding.** `ACAO: *` **without** credentials is not a
credentialed-theft primitive (browsers block `*` + `ACAC:true`). The oracle sends an *arbitrary
attacker* `Origin` and fires ONLY when the response **reflects that exact origin** (or `null`) **with
`ACAC:true`** [CORS-PS]. Negative control: a benign/random origin that is NOT reflected proves the
reflection is arbitrary rather than a static allowlist.

**CSRF — default is passive analysis of the frozen surface.** Detect state-changing `forms[]`
(POST/PUT/PATCH/DELETE) lacking a hidden anti-CSRF token field (name ~ `csrf|xsrf|token|authenticity|
_token`) or a request-header token, plus SameSite analysis on the session `set-cookie` (missing/`None`
without `Secure` = weak) [CSRF-OWASP]. **Active** forged-request confirmation (replay the state-change
minus the token, observe acceptance) is a destructive send ⇒ `PolicyBlocked` without
`--allow-destructive`; the honest-coverage row says so.

**OAuth2 — mostly analysis; the shipped `oauth2` crate is already linked.** Missing `state` /
missing `code_challenge` (PKCE) are read directly off crawled authorize URLs; `redirect_uri`
validation is the one active probe (substitute an attacker host, read the retained `location` to see
if honoured) [OAUTH-BB][RFC6749-1012][RFC7636]. Because `oauth2` is a **default dep** (`Cargo.toml:45`)
it is already in the linked graph, so referencing it under the `authvuln` cfg adds no crate and no
default-codegen change (the default build never compiles the `authvuln` module).

**Mass-assignment — reuse `inject_json`'s key-creating path, but widen its gate.** `inject_json_at_path`
already "walks `path` creating intermediate objects when a key is absent" (`harness.rs:1135`) — i.e. it
can **add** a protected field (`"role":"admin"`, `"isAdmin":true`) not present in the base body
[MASSASSIGN-OWASP]. But `inject_json`/`Locus::JsonBody` are `proto`-gated. To use them under
`authvuln` without pulling `proto`, **widen the cfg to `any(feature="proto", feature="authvuln")`**
(still off by default ⇒ byte-unchanged). Confirmation is a read-back GET differential: the protected
field must actually **change** on read-back, and a control request without the extra field must leave
it **unchanged** — a 200 acceptance alone is never a finding (servers silently drop unknown fields).
Multi-identity: have a **low-priv v5 identity** set a privileged field and verify escalation
(`RelationTrials.lower_role`, `idor.rs:91`). It is a destructive write ⇒ `--allow-destructive`.

**Session fixation — the hardest black-box family; ships Degraded honestly.** The strong oracle needs
a **re-drivable login**: (1) `observe` an endpoint as `anonymous`, capture pre-login sid from
`set-cookie`; (2) POST the login carrying that sid; (3) observe whether a **new** sid is issued
[SESSFIX-OWASP]. EvoCrawl captures the login during crawl into the shared jar (`harness.rs:124-131`)
but does not currently expose a **login-replay door** the detector can invoke twice. Recommendation:
add a small `Harness::login_replay(pre_sid, creds)` (through the same gate chain — a POST, so
destructive-gated), fed by a configured login endpoint+credentials. When that is unavailable, the
family ships `Degraded` (can compare anonymous-vs-authenticated cookie names — weaker) or
`NotObserved`, **never a false clean**.

### 3.2 No-probe vs active-probe, and crawl-pipeline hook

| Sends no new HTTP (pure surface/header analysis) | Sends active probes through the harness |
|---|---|
| CSRF token-absence + SameSite (frozen `forms[]` + retained `set-cookie`) | CORS Origin-reflection (crafted `Origin` GET) |
| OAuth2 `state`/PKCE presence (crawled authorize URLs) | JWT forged-token replay (3-way differential) |
| CORS *if* an `ACAO` was already emitted on a crawled response (opportunistic) | OAuth2 `redirect_uri` tamper (+read `location`) |
| | Mass-assignment body-inject + read-back (destructive) |
| | Session-fixation login-replay (destructive) |

All six hook the pipeline the same way: as `Detector`s in the `run_scan` synchronous loop against the
**frozen** surface (ENGINE-04a). Passive families implement `candidates()` to select relevant
surface elements (forms, authorize URLs) and do their analysis in `run()` (possibly emitting without
any `harness.inject`); active families additionally send through the harness. **No post-loop drain,
no re-crawl.**

---

## 4. Recommended module layout

Mirror the shipped `src/detect/inject/` pattern: a **shared substrate submodule** plus one file per
family detector. **Everything lives under `src/detect/`** — do NOT create a top-level `src/authz/` or
`src/session/`. (v8 put `src/oast/` at top level *only because* the collaborator egresses outside the
detect send-monopoly; v9 has no such egress — all probes are `Harness` sends, so keeping the families
inside `detect::` keeps them inside the send-monopoly scope the SMTC spec enforces.)

```
src/detect/
  authvuln/                 # NEW shared substrate (gated `authvuln`), mirrors src/detect/inject/
    mod.rs                  #   AUTHVULN_FAMILIES list; param/label helpers; re-exports
    budget.rs               #   per-family EnumBudget partitions (or extend inject::budget)
    jwt.rs                  #   JWT decode / re-encode / (authvuln-jwt) HMAC-SHA256 re-sign codec
    cookies.rs              #   Set-Cookie / SameSite / session-id parsing + cookie-diff
    cors.rs                 #   ACAO/ACAC reflection analyser (pure fn, unit-tested net-free)
    oauth.rs                #   authorize-URL model (state/PKCE/redirect_uri) atop the `oauth2` crate
    fields.rs               #   protected-field dictionary (role/isAdmin/approved/price/status/…)
  cors_detector.rs          # NEW Detector: cors-misconfig
  csrf.rs                   # NEW Detector: csrf-token-missing + cookie-samesite-weak
  jwt_detector.rs           # NEW Detector: jwt-* (alg-none/key-confusion/weak-secret/claim/kid)
  oauth_detector.rs         # NEW Detector: oauth-missing-state/no-pkce/open-redirect_uri
  mass_assignment.rs        # NEW Detector: mass-assignment
  session_fixation.rs       # NEW Detector: session-fixation
```

Register them in `src/detect/mod.rs` with the same gating idiom the v7/v8 modules use
(`mod.rs:30-69`):

```rust
#[cfg(feature = "authvuln")] pub mod authvuln;
#[cfg(feature = "authvuln")] pub mod cors_detector;
#[cfg(feature = "authvuln")] pub mod csrf;
// … jwt_detector, oauth_detector, mass_assignment, session_fixation
```

### 4.1 Feature-name recommendation (preserves default-byte-unchanged)

Reuse the single dep-free-umbrella pattern of `inject`/`oast`:

```toml
# v9.0 auth & session-integrity suite — ONE off-by-default dep-free umbrella.
# Reuses the v7 inject substrate (Locus::Header, FamilyCoverage hook, EnumBudget, param_name),
# so authvuln implies inject. Covers CORS, CSRF, OAuth2, mass-assignment, session-fixation,
# and JWT alg:none/claim-tamper (base64url+serde_json only — both already in the default graph,
# compiled ONLY under this gate). Zero new default-graph crates.
authvuln     = ["inject"]
# JWT signing families (HS/RS key confusion, weak-secret brute) need HMAC-SHA256. `sha2`+`base64`
# are already optional (from oast-interactsh); `hmac` is the ONE new optional crate — pure-Rust
# RustCrypto, musl-clean, banned-class-clean. All OFF by default ⇒ default graph byte-unchanged.
authvuln-jwt = ["authvuln", "dep:hmac", "dep:sha2", "dep:base64"]
```

Rationale, grounded in `Cargo.toml:138-159`:
- `authvuln = ["inject"]` mirrors `oast = ["inject"]` — inherits `Locus::Header`, the
  `family_coverage()` hook (which is `#[cfg(feature="inject")]`, so available), `EnumBudget`,
  `param_name`, and the differential helper, with **zero new crates**.
- **Default binary + `Cargo.lock` stay byte-identical** (the v8 gold standard): `authvuln`/`authvuln-jwt`
  are off by default; the crypto crate lands only in the leaf, exactly as `rsa/aes/ctr` land only in
  `oast-interactsh` (`Cargo.toml:153`).
- **No OpenSSL/native-tls/aws-lc/*-sys.** `hmac`/`sha2` are pure-Rust RustCrypto. Do **not** pull
  `jsonwebtoken` (it defaults to `ring`/heavier deps and duplicates crypto already present) — hand-roll
  the JWT codec from `base64` + `serde_json` + `hmac` + `sha2` (STACK.md owns the final crate call).
- MSRV: unaffected (no crate raises the 1.90 floor).

---

## 5. The patterns to follow (registration, coverage, negative control, determinism)

### 5.1 Detector registration

Copy the v7/v8 registration block idiom into `src/main.rs` after the `oast` block
(`src/main.rs:763-789`):

```rust
#[cfg(feature = "authvuln")]
{
    registry.register(Box::new(crate::detect::cors_detector::CorsDetector::new()));
    registry.register(Box::new(crate::detect::csrf::CsrfDetector::new()));
    registry.register(Box::new(crate::detect::oauth_detector::OAuthDetector::new()));
    registry.register(Box::new(crate::detect::mass_assignment::MassAssignmentDetector::new(
        /* low-priv trial identity from RelationTrials, owner from harness */)));
    registry.register(Box::new(crate::detect::session_fixation::SessionFixationDetector::new()));
    registry.register(Box::new(crate::detect::jwt_detector::JwtDetector::new()));
}
```

Every `name()` is then `--scan cors-misconfig,jwt,…`-selectable via the existing
`filter_by_names` (`mod.rs:148`, `main.rs:790-793`). Registration order = a stable
`AUTHVULN_FAMILIES` list (mirrors `INJECT_FAMILIES`).

### 5.2 Honest coverage (the anti-false-clean contract)

Each detector overrides `family_coverage()` (the v7 hook, available because `authvuln ⇒ inject`) to
return exactly one `FamilyCoverage{family,status,note}` row **whether or not it fired** — so an
applicable-but-unexercised family is a visible row, never a silent omission (`capability.rs:19-24`):

```rust
#[cfg(feature = "inject")]
fn family_coverage(&self) -> Vec<FamilyCoverage> {
    let obs = self.obs.lock();
    let status = if obs.fired { CapabilityStatus::Supported }
        else if obs.probed { CapabilityStatus::NotObserved }         // probed, nothing seen
        else if self.blocked_by_policy { CapabilityStatus::PolicyBlocked } // e.g. destructive off
        else { CapabilityStatus::Unavailable };                       // e.g. no JWT / no login
    vec![FamilyCoverage::new(self.name(), status, self.coverage_note())]
}
```

Family-specific honest statuses to ship:
- **JWT** → `Unavailable` when no JWT is present in the identity; `NotObserved` when probed but no
  forgery accepted; `Degraded` for cookie-borne JWT / `jku` without a collaborator.
- **Session-fixation** → `Degraded`/`Unavailable` when no login-replay door is configured.
- **CSRF active confirm**, **mass-assignment** → `PolicyBlocked` without `--allow-destructive`
  (passive CSRF row can still be `Supported`).
- **CORS/OAuth passive** → `Supported`/`NotObserved`.

`NotObserved` ≠ `NotPresent` — the family may exist on the target; nothing was observed
(`capability.rs:40-42`). SARIF (`to_sarif`, `sarif.rs:217-226`) and NDJSON render these rows for free;
new `finding.kind`+`cwe` values mint SARIF rules for free via `rule_for` (`sarif.rs:63-77`).

### 5.3 Firing negative controls (per-family, mandatory)

Each family MUST fire a negative control proving the oracle discriminates:

| Family | Negative control (must behave as expected, else suppress the finding) |
|---|---|
| JWT | a **garbage-signature** token is REJECTED (proves the endpoint validates the JWT at all) |
| CORS | a **random benign origin** is NOT reflected with `ACAC:true` (proves reflection is arbitrary) |
| CSRF | a request **with** a valid token succeeds (proves the token is actually enforced) |
| mass-assignment | a control body **without** the extra field leaves the protected field unchanged on read-back |
| OAuth2 | the **legitimate** `redirect_uri` is honoured while the tampered one is also honoured (isolates the flaw) |
| session-fixation | the pre-login value is a genuine session cookie (not a static/CSRF cookie) |

This mirrors the shipped SQLi differential discipline (a fingerprint absent from a benign baseline,
`sqli.rs:11-12`) and the `test-bypass` send-monopoly negative control (`harness.rs:1295-1300`).

### 5.4 Determinism (tests net-free, seeded)

Follow `sqli.rs:43-47,111-123`: each detector holds `Mutex<ChaCha8Rng>` seeded from a fixed family
`u64` (e.g. `"CORS"`, `"JWT0"`) for any randomised material — CORS attacker-origin nonce,
mass-assign canary values, JWT claim canaries — plus a `static PROBE_COUNTER: AtomicUsize` for
grep-unique tokens. Tests stand up the in-process fixture server (dev-only tokio,
`Cargo.toml:170-176`) and assert exact findings for a fixed seed; **no network in `cargo test`**.

---

## 6. Suggested build order (risk-first + dependency-first)

1. **`authvuln` substrate + feature wiring + gated `retain_headers` extension (§2).** Foundation:
   unblocks every family that reads CORS headers; no family value yet but the cheapest way to prove
   the default binary + `Cargo.lock` stay byte-identical (run the cfg-coverage gate here). Add
   `AUTHVULN_FAMILIES` + budget partitions.
2. **CORS + CSRF.** Pure/passive + simplest active (header analysis), zero crypto, highest
   signal-to-effort, independently shippable; exercises the retain_headers additive and the
   Set-Cookie/SameSite parser. CSRF's passive form/cookie analysis needs no probe traffic at all.
3. **Mass-assignment.** Establishes the JSON-body key-add door (widen `Locus::JsonBody`/`inject_json`
   cfg to `any(proto,authvuln)`) and the read-back differential + low-priv v5 identity reuse;
   destructive-gated.
4. **OAuth2.** Reuses the already-linked `oauth2` crate; state/PKCE passive analysis + one
   `redirect_uri` active probe. Low crypto risk.
5. **JWT.** The most machinery: `authvuln-jwt` leaf (one new crate `hmac`). Ship
   `alg:none` + claim-tamper first (base64+serde_json only), then HS/RS key-confusion + weak-secret
   (HMAC). `jku`/`jwk` injection last, reusing the v8 `oast` collaborator when available.
6. **Session-fixation.** Last, because it needs the new login-replay door and is the hardest to
   confirm black-box; ships `Degraded` honestly until a login endpoint+creds are configured.

Rationale: (1) is a hard prerequisite (retain_headers + feature scaffold) with nothing to run beside
it, so it goes first and inline. (2)–(6) are then largely independent Detector impls; risk and crypto
weight increase down the list, and the two destructive families (mass-assign, session-fixation) are
sequenced so the read-back / login-replay doors are built once and reused.

---

## 7. Data flow (an active-probe family, e.g. JWT)

```
[frozen surface + authenticated Identity (Auth::Bearer <jwt>)]
        │  JwtDetector::candidates(surface) → protected endpoints
        ▼
[decode jwt (base64url+serde_json)] → forge {alg:none | HS-confusion | weak-secret | claim} (+HMAC under authvuln-jwt)
        │  per forged token, spend one authvuln EnumBudget unit
        ▼
Harness.inject(candidate=Locus::Header{authorization}, "Bearer <forged>")   ← THE chokepoint
        │  gate scope→method(GET, ok)→destructive→budget→rate→send()
        ▼
HarnessResult{status, body, headers, request(redacted)}
        │  3-way differential: valid-baseline vs forged vs garbage-control
        ▼
Finding{kind:"jwt-alg-none", cwe:347, confidence:Firm iff forged==authorized ∧ garbage==rejected}
        │
        ▼
ScanReport → SARIF rule auto-derived from kind+cwe; family_coverage row (Supported/NotObserved/Unavailable)
```

Passive families (CSRF/OAuth/CORS-opportunistic) collapse the middle: `candidates()` selects
surface elements, `run()` analyses them (+ retained headers) and emits, with **no** `harness.inject`.

---

## 8. Anti-patterns (v9-specific)

### Anti-Pattern 1 — bypassing the harness / a parallel HTTP client
**Mistake:** a JWT or CORS detector building its own `reqwest::Client` to "just send a quick probe,"
or reaching for a second client to sign/verify.
**Why wrong:** it escapes `scope→method→destructive→budget→rate` and the send-monopoly the SMTC spec
enforces (`harness.rs:1-5,1293-1304`) — the exact firing negative control `_bypass_direct_send`
exists to catch this.
**Instead:** every probe goes through `Harness::inject`/`inject_as`/`inject_json`. JWT/HMAC crypto is
**local computation, not network** — no client needed. `jku` fetching is the target's egress to our
**v8 collaborator**, not our own send.

### Anti-Pattern 2 — dishonest / silent coverage
**Mistake:** emitting nothing (or a "clean" implication) when a family was not exercised — no JWT
present, login not replayable, destructive off.
**Why wrong:** violates the `NotObserved ≠ NotPresent` contract (`capability.rs:40-42`) and produces a
false clean.
**Instead:** always return a `FamilyCoverage` row with the honest status
(`Unavailable`/`PolicyBlocked`/`Degraded`/`NotObserved`).

### Anti-Pattern 3 — acceptance-as-finding (mass-assignment / JWT)
**Mistake:** treating a `200` on the mutating request, or a JWT the server "didn't error on," as the
vuln.
**Why wrong:** servers silently drop unknown fields; endpoints may ignore the token entirely — both
yield 200 with no vulnerability. This is the SQLi "generic 500 is never a finding" trap
(`sqli.rs:7`).
**Instead:** require the **read-back differential** (mass-assign: protected field actually changed vs a
control that left it unchanged) and the **3-way JWT differential** (forged accepted ∧ garbage
rejected).

### Anti-Pattern 4 — CORS on wildcard without credentials
**Mistake:** flagging `ACAO: *`.
**Why wrong:** `*` alone is not a credentialed-data-theft primitive; browsers reject `*`+`ACAC:true`
[CORS-PS].
**Instead:** fire only on **arbitrary-origin reflection (or `null`) WITH `ACAC:true`**, proven by the
random-origin negative control.

### Anti-Pattern 5 — unconditionally widening `retain_headers` / adding default-graph crates
**Mistake:** adding CORS names to the always-compiled `RETAINED` const, or pulling `jsonwebtoken`/a
crypto crate into the default graph.
**Why wrong:** breaks the byte-unchanged-default + `Cargo.lock` invariant (the v8 gold standard).
**Instead:** gate the extra retained names `#[cfg(feature="authvuln")]` (§2); land crypto only in the
`authvuln-jwt` leaf (§4.1).

### Anti-Pattern 6 — a top-level `src/authz/` or a v8-style drain
**Mistake:** copying v8's `src/oast/` top-level module or its pending-registry/drain for v9.
**Why wrong:** v9 has no out-of-band callback — every family confirms synchronously; a top-level
module would also pull the families **out** of the `detect::` send-monopoly scope the spec checks.
**Instead:** keep all six under `src/detect/` (§4); confirm in `run()`.

---

## 9. Integration points summary

| Boundary | Communication | v9 consideration |
|---|---|---|
| Detector ↔ Harness | `harness.inject*` (the sole send) | reused; JWT/CORS via `Locus::Header`; mass-assign via widened `inject_json`; **no new send method** |
| Harness ↔ response | `retain_headers` allowlist | **gated additive** for CORS/ACAC/Vary (§2); Set-Cookie already retained |
| Detector ↔ Identity | `Arc<Identity>` (own client/jar/auth) | mass-assign uses low-priv v5 identity; JWT reads `Auth::Bearer`; session-fixation needs login-replay |
| Detector ↔ report | `Finding` + `FamilyCoverage` | new `kind`/`cwe` ⇒ SARIF rules for free; honest rows for free |
| authvuln ↔ oast (optional) | v8 collaborator | JWT `jku`/`jwk` injection confirmation when built `--features oast` |
| feature graph | `authvuln`/`authvuln-jwt` (off by default) | default binary + `Cargo.lock` byte-unchanged; one new leaf crate (`hmac`) |

---

## Sources

### Shipped code (read 2026-07-18 on `main`)
- `src/detect/mod.rs` — Detector trait, registry, `run_scan`, coverage hooks (`:90-166,304-313`)
- `src/detect/harness.rs` — gate chain / send monopoly (`:307-432`), doors (`:326-495,903,969`),
  `Identity` (`:30-155`), `EnumBudget` (`:251-302`), `retain_headers` (`:1246-1266`), `owner()`
  (`:824`), negative control (`:1293-1304`)
- `src/detect/candidate.rs` — `Locus` variants incl. `#[cfg(inject)] Header` (`:16-64`)
- `src/detect/relation.rs` — `RelationAttrs`/`RelationClass`/`CoverageStatus` (v5 identity model)
- `src/capability.rs` — `CapabilityStatus` 7-lattice + honesty contract (`:19-75`)
- `src/detect/findings.rs` — `Finding`/`ReproducibleRequest` + redaction (`:36-44,118-137`)
- `src/detect/sarif.rs` — `rule_for` auto-derivation + family_coverage rendering (`:63-77,217-226`)
- `src/detect/sqli.rs` — differential + seeded-determinism + budget pattern (`:1-131`)
- `src/detect/idor.rs` — multi-identity replay + `RelationTrials` (`:12-124,189-192`)
- `src/main.rs` — registration blocks + `filter_by_names` (`:675-793`)
- `Cargo.toml` — feature graph + dep discipline (`:19-159`)

### External (black-box oracle grounding)
- [SESSFIX-OWASP] OWASP WSTG — Testing for Session Fixation (observe sid before/after login):
  https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/06-Session_Management_Testing/03-Testing_for_Session_Fixation — HIGH
- [CORS-PS] PortSwigger — CORS misconfiguration (arbitrary-origin reflection / `null` + credentials):
  https://portswigger.net/web-security/cors — HIGH; CWE-942
- [JWT-PS] PortSwigger — JWT attacks (alg:none, key confusion, weak secret, `kid`/`jku` injection,
  JWT Editor): https://portswigger.net/web-security/jwt — HIGH; CWE-347
- [JWT-BCP] RFC 8725 — JSON Web Token Best Current Practices (alg confusion / `none`):
  https://www.rfc-editor.org/rfc/rfc8725 — HIGH
- [RFC7519] RFC 7519 — JSON Web Token: https://www.rfc-editor.org/rfc/rfc7519 — HIGH
- [OAUTH-BB] PortSwigger — OAuth 2.0 authentication vulnerabilities (state/PKCE/redirect_uri,
  black-box flow): https://portswigger.net/web-security/oauth — HIGH; CWE-352/601
- [RFC6749-1012] RFC 6749 §10.12 — OAuth 2.0 CSRF / `state` requirement:
  https://www.rfc-editor.org/rfc/rfc6749#section-10.12 — HIGH
- [RFC7636] RFC 7636 — PKCE (code_challenge/code_verifier): https://www.rfc-editor.org/rfc/rfc7636 — HIGH
- [CSRF-OWASP] OWASP CSRF Prevention Cheat Sheet (synchronizer token, SameSite, state-changing
  requests): https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html — HIGH; CWE-352
- [SAMESITE] web.dev — SameSite cookies (Strict/Lax/None+Secure): https://web.dev/articles/samesite-cookies-explained — HIGH; CWE-1275
- [MASSASSIGN-OWASP] OWASP API Security Top 10 — API6:2023 (mass assignment; extra-param injection;
  black-box detection): https://owasp.org/API-Security/editions/2023/en/0xa6-mass-assignment/ — HIGH; CWE-915
- [MASSASSIGN-CS] OWASP Mass Assignment Cheat Sheet:
  https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html — HIGH

---
*Architecture research for: EvoCrawl v9.0 auth & session-integrity families*
*Researched: 2026-07-18*
