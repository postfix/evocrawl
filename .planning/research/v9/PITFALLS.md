# v9.0 PITFALLS — Auth & session-integrity vulnerability families

**Domain:** Black-box DAST oracles for auth/session vulns (JWT, OAuth2-flow, session fixation, CSRF, CORS, mass-assignment) in a single-static-musl Rust scanner
**Researched:** 2026-07-18
**Confidence:** HIGH (every external claim cited to OWASP/PortSwigger/RFC/CVE/vendor; every integration/seam claim VERIFIED against shipped code)

_Author: PitfallsResearch-3 (verify-don't-recall per `skill://anvil-research`). Every external claim is cited to a URL. Integration/seam claims are VERIFIED against shipped code, read 2026-07-18: `src/detect/harness.rs` (gate chain `scope→method→destructive→budget→rate`, `redirect::Policy::none()`, `DESTRUCTIVE_METHODS`, `MAX_INJECTION_BODY_BYTES=10 MiB`, per-family `EnumBudget`), `src/capability.rs` (7-status `CapabilityStatus`, no `NotPresent`), `src/detect/relation.rs` (v5 `CoverageStatus`, `RelationClass::derive`, userC-triad honesty), `src/auth.rs` (`OriginScopedJar` captures every `Set-Cookie` but offers only on the authenticated origin; redacted `Debug`), `src/login.rs` (`submit`: GET login page → parse hidden anti-CSRF inputs → POST creds; login client follows redirects), `src/fetch.rs` (`build_login_client` redirects ON vs harness redirects OFF)._

> **Reading key.** Every pitfall is prevention-first and tied to a LOCKED v9 constraint (single-static-musl DEFAULT byte-unchanged; ZERO new default-graph crates preferred; ONE gated `Harness` send chokepoint; black-box + read-safe/non-destructive; deterministic net-free seeded tests; §9.3 honesty via `CapabilityStatus`; SEC-02 credential-leak discipline). **Three disciplines dominate v9 and recur below:** (a) **acceptance ≠ effect** — an app returning 200/redirecting to a forged token/extra field is NOT proof the app *trusted* it; every oracle needs a positive **effect witness** (behavioral delta), never a bare "not rejected"; (b) **the scanner cannot see the browser-side defense** — SameSite, custom-header/CORS-preflight, and `SameSite=Lax`-by-default all block the real attack but are invisible to a server-side HTTP client, so "no CSRF token" ≠ "CSRF vulnerable"; (c) **the tokens we forge/replay ARE live credentials** — a JWT baseline, a session id, an OAuth code must never leak into findings/logs (SEC-02), and forging them must stay read-safe (no state change).

---

## CRITICAL PITFALLS

### Pitfall 1 — JWT `alg:none` "accepted": app ignores the token entirely (false positive) / public endpoint (false positive)

**What goes wrong.** The oracle forges an `alg:none` token (or tampers a claim), sends it, gets a 200, and fires "signature not verified / auth bypass". But the 200 has two innocent explanations: (i) the endpoint is **public** and never looked at the token at all, or (ii) the app **discards** the presented token and issues its own session, so the response is identical for any garbage token. Both are false positives; the "signature not verified" state is only a *symptom*, not the vuln ([PortSwigger JWT](https://portswigger.net/web-security/jwt), [Invicti alg:none](https://www.invicti.com/learn/json-web-token-jwt-none-algorithm/)).

**Why it happens.** A naive oracle checks "was the forged token *rejected*?" instead of "did the app *trust* the forged claim?". Absence of a 401 is not presence of trust. Distinguishing the three worlds (public / token-ignored / signature-not-verified) requires a **differential** against a valid baseline and a **negative control**, not a single response ([Datadog JWT](https://securitylabs.datadoghq.com/articles/jwt-signature-verification/); the "public endpoint detection" / success-string vs failure-string discipline surfaced this turn).

**How to avoid.**
- **Require a real baseline token** (the v1 `Auth::Bearer` / OAuth2 identity already supplies one). Forge FROM that token: keep the same claims, flip `alg`→`none`, strip the signature. The oracle fires ONLY when the **authenticated-looking** response reproduces under the forged token AND the **negative control** (a token with a *deliberately wrong* signature under the *original* alg, i.e. HS256 with a random key) is **rejected**. Signature-not-verified = forged-accepted ∧ garbage-sig-rejected. If BOTH the forged-none and the garbage-sig are accepted → the app ignores tokens → **`NotObserved`/`Degraded`**, not a finding.
- **Prove trust with a claim delta, not a status code.** Tamper an *observable* claim (e.g. `sub`/`role`/`name` echoed in a `/me`-style body the crawler already reached) and require the response to reflect the forged value. A 200 whose body is byte-identical to the anonymous response is a public endpoint → no finding. This is the black-box "behavioral change / success-string" oracle ([GitHub jwt_tool discussion; PortSwigger JWT]).
- **Three-way, seeded.** Reuse the v7 three-way differential helper (`inject/differential.rs`): {valid baseline} vs {forged} vs {garbage-sig control}. Fire only on {forged ≈ valid} ∧ {garbage ≠ valid}.

**Warning signs.** Oracle fires on any 200; no baseline token configured yet a JWT finding is emitted; the negative control (garbage signature) also "passes"; finding text quotes a real user's token.

**Phase to address.** P-JWT (proposed). Verify: a fixture where the endpoint is public produces `NotObserved` and the garbage-sig control fires (rejected). _(Confidence: HIGH.)_

---

### Pitfall 2 — JWT crypto (HS/RS confusion, weak-secret) drags a banned dep into the default graph; and the forged/cracked token leaks

**What goes wrong.** HS/RS key confusion (sign with the public key as an HMAC secret) and weak-secret brute force need real HMAC/RSA; the lazy crate pulls OpenSSL / `aws-lc(-rs)` / a second TLS stack / a `*-sys` C dep — byte-changing the DEFAULT binary and tripping the banned-dep-class gate. Separately, a cracked secret or a forged admin token gets written verbatim into a finding/log (SEC-02 violation). `alg:none` and claim-tampering need **zero crypto** (base64url + JSON only); only HS/RS confusion + weak-secret need HMAC/RSA.

**Why it happens.** JWT libraries commonly wrap native crypto. The v8 precedent (`oast-interactsh` RSA+AES) already hit this exact trap and resolved it with pure-Rust RustCrypto behind a gated feature; the LOCKED constraint forbids OpenSSL/native-tls/`*-sys`/aws-lc in the default graph ([RustCrypto RSA](https://github.com/RustCrypto/RSA), [RustCrypto hashes/hmac](https://github.com/RustCrypto/hashes); MILESTONES v8 P48 close note).

**How to avoid.**
- **Split by crypto need.** Ship `alg:none` + kid/jku-injection + claim-tampering in the base `authz`/`auth` feature (no crypto — just string/base64 templating). Put HS-weak-secret (needs `hmac`+`sha2`) and HS/RS confusion (needs `hmac`+`rsa`) behind a *further* opt-in sub-feature, exactly as v8 split `oast` from `oast-interactsh`.
- **Pure-Rust RustCrypto only, `dep:`-optional, off default.** `hmac`+`sha2`+`rsa` are pure-Rust, portable, no-OpenSSL, musl-static-clean. Assert `cargo tree -e no-dev` default graph sha256 == v8 baseline; grep resolved graph for `openssl*`/`aws-lc*`/`*-sys`. **Strongly prefer zero new default crates.**
- **Weak-secret wordlist is bounded + deterministic**, drawn from the family `EnumBudget` partition (see Pitfall 12); seed the RNG for any randomized order.
- **SEC-02 for the tokens themselves.** A forged/cracked token, its signing key, and the baseline it was forged from are **credentials** — redact in findings (fingerprint/hash, never the raw JWT), mirror the redacted `Debug` on `FormLogin`/`OAuth2Settings` (VERIFIED `auth.rs:139-142`). Emit "HS256 secret crackable" as a *fact*, not the secret value.

**Warning signs.** `cargo tree` default graph hash changes; `openssl-sys`/`aws-lc` appears; a finding body contains three base64 segments separated by dots; the weak-secret pass is unbounded.

**Phase to address.** P-JWT (dep gating + `alg:none`/claim families) → weak-secret/confamily behind sub-feature. Verify: default binary byte-unchanged (`nm` cfg-coverage gate + cargo-tree before==after); grep findings for raw JWT shape in the determinism suite. _(Confidence: HIGH.)_

---

### Pitfall 3 — OAuth2: completing the token grant (destructive/side-effecting) instead of testing the authorization *request*

**What goes wrong.** To "prove" a redirect_uri / missing-state / PKCE-downgrade finding, the oracle follows the flow through to the token endpoint — exchanging a code, minting a real access token, possibly linking accounts or consuming a one-time code. That is a **state-changing / side-effecting** operation (account link, consent record, code burn), and following the redirect can send the code/token to an attacker-shaped `redirect_uri` — both violate read-safe + the method/destructive gate ([PortSwigger OAuth](https://portswigger.net/web-security/oauth), [OWASP WSTG OAuth]).

**Why it happens.** The vuln *feels* like it needs the token to confirm. It does not: every OAuth2 flaw in v9 scope is decidable at the **authorization request → immediate response/redirect** boundary, WITHOUT completing the grant ([WorkOS PKCE](https://workos.com/blog/pkce), the black-box "manipulate the initial request, observe the redirect" discipline surfaced this turn).

**How to avoid.**
- **Test the request, read the redirect — never follow it.** The harness client already uses `redirect::Policy::none()` (VERIFIED `harness.rs:55,81,110,144`), so the oracle sees the `Location`/`3xx` (or `error=` / `code=` / `state=` params) WITHOUT the browser navigating and WITHOUT the code reaching any callback. This is the same "inspect `Location`, don't follow" pattern v7 open-redirect uses.
- **redirect_uri verdicts from the redirect only:** send a tampered `redirect_uri` (off-origin host, subdomain, path-suffix, `@`-host, `//` bypass, extra param), fire ONLY if the `Location` host/authority is the attacker-controlled value. A rejection (`error=invalid_request`, or a redirect back to the *legitimate* host) → no finding. Distinguish intended-vs-vulnerable by requiring the authority to differ from the registered one (Pitfall 4).
- **state/PKCE from parameter presence, not a completed exchange:** omit `state` → fire if the server still issues a redirect with `code=` and no `state`; omit `code_challenge` (or force `plain`) → fire if a code is still issued. Never exchange the code.
- **Never mint/store a token.** The token endpoint is a `POST` (destructive-method-gated); do not add a "read-classified" bypass for it (the anti-pattern v8 C4 warned against). If a family genuinely needs the exchange, it ships `PolicyBlocked` by default.
- **The `code` in a redirect is a credential** — redact it (SEC-02); the finding is "code issued without state", not the code value.

**Warning signs.** The oracle issues a `POST` to a `/token` endpoint; a real access token appears in scan state; `redirect::Policy` is changed from `none()`; a code/token string appears in a finding.

**Phase to address.** P-OAuth (proposed). Verify: source-scan confirms no token-endpoint POST in the OAuth oracle; a fixture proves verdicts are read from `Location` under `Policy::none()`. _(Confidence: HIGH.)_

---

### Pitfall 4 — OAuth2 redirect_uri: intended registered variance flagged as an open-redirect vuln (false positive)

**What goes wrong.** Many providers legitimately accept multiple registered redirect URIs, sub-paths, or `localhost` for native apps. An oracle that fires whenever the `redirect_uri` "changed and was accepted" flags intended behavior. Conversely, prefix-matching bypass (`https://host/a` validating `https://host/abc`) or `@`/`//`/backslash host confusion IS the vuln — telling them apart needs care ([PortSwigger redirect_uri]; the subdomain/prefix/host-manipulation catalog surfaced this turn).

**Why it happens.** "Accepted a modified value" conflates a legitimately-registered alternate with an attacker-controlled destination. Black-box has no registration list; the only sound signal is **does the final redirect authority land somewhere the tester controls / off the app's origin?**

**How to avoid.**
- **Baseline the app's own redirect first** (the crawler already observed the real OAuth redirect during v1 auth). Fire only when a tampered `redirect_uri` sends the code to an **authority outside the seed scope** (a host the scope config marks off-origin) — reuse the v7 open-redirect "off-origin `Location`" oracle verbatim. Same-origin path variance → `NotObserved`, not a finding.
- **Confidence by evidence tier:** a redirect to a scanner-scoped external host = Firm; a redirect to a *different registered-looking* host on the same eTLD+1 = Tentative (could be intended). Never High without off-origin landing.
- **Host-confusion payloads are read-safe strings**, evaluated by parsing the resulting `Location` authority, not by fetching it.

**Warning signs.** Finding fires on a same-origin path change; High severity with the redirect still on the app's own host; no scope check on the final authority.

**Phase to address.** P-OAuth. Verify: fixture with two legitimate registered URIs yields no finding; an off-origin `@`-host payload yields Firm. _(Confidence: HIGH.)_

---

### Pitfall 5 — Session fixation: needs the shipped login to run TWICE (pre/post-auth); rotation confused with fixation; unconfigured auth → false clean

**What goes wrong.** The only sound black-box test is: observe the session id **before** login, drive the shipped login with that id fixed, observe the id **after** login; vuln iff the id is **unchanged** ([OWASP session fixation testing](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/06-Session_Management_Testing/03-Testing_for_Session_Fixation), [Imperva](https://www.imperva.com/learn/application-security/session-fixation/)). Three failure modes: (i) the oracle can't run because form-login isn't configured, yet emits a clean/no-finding (false clean); (ii) it flags a change that is *partial* rotation (app rotates a different cookie) as safe when the *fixated* cookie persists, or vice-versa; (iii) it mistakes normal rotation for fixation because it compared the wrong cookie.

**Why it happens.** Session fixation is a **stateful, login-dependent** oracle — structurally different from the stateless request/response oracles v7/v8 shipped. It requires the v1 `login::submit` path (GET login page captures the pre-auth `Set-Cookie`; POST creds captures the post-auth `Set-Cookie` — VERIFIED `login.rs:2-12,65`). Without configured form-login (or OAuth), there is no "after login" to compare.

**How to avoid.**
- **Gate on configured authenticated flow; else `Unavailable` (honest), never clean.** If no `Auth::Form`/`Auth::OAuth2` is configured, session-fixation reports `CapabilityUnavailable`/`Unavailable` — mirrors the v5 relation "no principal supplied ⇒ `CapabilityUnavailable`" (VERIFIED `relation.rs:127-128`). `NotObserved` ≠ `NotPresent`.
- **Compare the right cookie across the login boundary.** Identify the *session* cookie (the one the app requires post-login for authenticated requests), fix its value pre-login, run login, then check whether the SAME cookie name now carries a NEW value. Vuln = the fixated session cookie value is honored post-auth AND unchanged. Use the `OriginScopedJar` which captures every `Set-Cookie` (VERIFIED `auth.rs:500-522`) to see rotation.
- **Distinguish rotation from fixation precisely.** Rotation (safe) = post-login `Set-Cookie` issues a *new* value for the session cookie (id changed). Fixation (vuln) = no new `Set-Cookie` for the session cookie AND the pre-set value still authenticates. A CSRF-token cookie rotating while the session cookie stays fixed is STILL fixation — pick the session cookie, not any cookie.
- **The login must be idempotent-safe to run twice.** Re-running login is a read-ish auth op (the v1 re-login guard already re-submits login — `session.rs:197-198`), but note it POSTs creds; keep it within the existing login path, do not add a parallel login client. Determinism: the pre-set id is a fixed seeded value in tests; the fixture login server scripts both `Set-Cookie` behaviors.
- **Privilege-change rotation** (STATE change without full login) is a weaker, often un-observable variant black-box — mark it `Degraded`/`NotObserved` unless a privilege transition is actually reachable.

**Warning signs.** A session-fixation "clean" result with no login configured; the oracle compares a non-session cookie; it fires when a new `Set-Cookie` clearly rotated the id; login is driven through a new client instead of `login::submit`.

**Phase to address.** P-SessionFix (proposed). Verify: fixture A (id unchanged post-login) → Firm; fixture B (id rotated) → no finding; no-login-configured → `Unavailable`. _(Confidence: HIGH.)_

---

### Pitfall 6 — CSRF: false positive when the app uses SameSite / custom-header / non-simple-request defenses the scanner can't see; "no token" ≠ "state-changing & exploitable"

**What goes wrong.** The classic scanner CSRF check — "state-changing request has no anti-CSRF token" — is a **false-positive factory** in 2026: (i) `SameSite=Lax` is the browser default since 2021 and blocks cross-site cookie-bearing POSTs even with no token; (ii) an explicit `SameSite=Strict`/`Lax` on the session cookie blocks the attack; (iii) a required custom header (e.g. `X-Requested-With`, or any non-`simple` header) forces a CORS preflight the attacker's origin can't satisfy; (iv) the flagged request may not actually change state ([PortSwigger CSRF/SameSite](https://portswigger.net/web-security/csrf/bypassing-samesite-restrictions), [OWASP CSRF Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html), [MDN SameSite](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie/SameSite)).

**Why it happens.** The real CSRF exploit lives in the **browser's** cookie/preflight behavior, which a server-side HTTP client never exercises. The scanner sees "POST, session cookie, no `csrf_token` field" and can't see that the browser would refuse to attach the cookie cross-site. This is the single biggest honesty trap in v9.

**How to avoid.**
- **Read and weight the defenses the scanner CAN see.** Parse `Set-Cookie` `SameSite` attribute on the session cookie (the `OriginScopedJar` already captures every `Set-Cookie`): `SameSite=Strict` ⇒ effectively not CSRF-able (no finding / Info); `SameSite=Lax` ⇒ POST/state-changing is protected by default (downgrade to Low/Tentative, note GET-state-change caveat); missing attribute ⇒ browser applies Lax-by-default (still note it). This turns a blind "no token" into an evidence-weighted verdict.
- **Detect custom-header / preflight defenses.** If the state-changing endpoint requires a non-simple header (observable: the app's own JS sends `X-Requested-With`/`Content-Type: application/json`, and the server rejects the request without it), that is a CSRF defense — report accordingly, not a raw finding.
- **Confirm the request is genuinely state-changing WITHOUT executing it.** The method+destructive gate means the oracle must NOT actually perform the state change to "prove" CSRF (that would need `--allow-destructive` and is side-effecting). Instead: classify state-changing by method (POST/PUT/PATCH/DELETE) + form semantics; the finding is "state-changing endpoint lacks anti-CSRF token AND session cookie is not SameSite-protected", an *inference from observable surface*, never a fired mutation. High requires: state-changing method ∧ token absent ∧ SameSite absent/None ∧ no custom-header defense. Missing any ⇒ downgrade, honest status.
- **Honest ceiling.** Because the browser-side defense is only partially observable, CSRF ships **`Degraded`** by default (like v7 cmdi/header-host): the oracle reports "no token-based defense observed" with the SameSite evidence, and NEVER claims exploitability it can't prove. `NotObserved` ≠ `NotPresent`.

**Warning signs.** High CSRF finding on a `SameSite=Strict` cookie; a finding that required actually submitting the state-changing request; no SameSite parsing in the oracle; "no CSRF token" fired on a GET or a read endpoint.

**Phase to address.** P-CSRF (proposed). Verify: fixture with `SameSite=Strict` → no High; fixture with custom-header requirement → downgraded; the oracle never issues the destructive request (source-scan). _(Confidence: HIGH.)_

---

### Pitfall 7 — CORS: reflected/`null` Origin WITHOUT `Access-Control-Allow-Credentials: true` flagged High (false severity); regex-bypass subtleties

**What goes wrong.** The oracle reflects an evil `Origin`, sees it echoed in `Access-Control-Allow-Origin`, and fires **High**. But without `Access-Control-Allow-Credentials: true`, the browser refuses to send cookies/auth, so the attacker only reaches **unauthenticated** content they could fetch directly anyway — genuinely **Low/Info** ([PortSwigger CORS](https://portswigger.net/web-security/cors), [PortSwigger CORS with basic origin reflection](https://portswigger.net/web-security/cors/access-control-allow-origin)). Flagging it High is a false-severity FP that erodes trust in the whole report.

**Why it happens.** The oracle keys on origin reflection alone and ignores the credentials flag, which is THE severity determinant. Also: `*` wildcard *cannot* be combined with credentials by spec, so `ACAO: *` is usually the safe case, while `ACAO: <reflected evil origin>` + `ACAC: true` is the dangerous one — easy to invert.

**How to avoid.**
- **Two-signal oracle, credentials gates severity.** Send a probe with `Origin: https://evil.<scanner-controlled>`. Fire **High** ONLY when the response reflects that exact evil origin in `ACAO` **AND** `Access-Control-Allow-Credentials: true`. Reflected-without-credentials ⇒ **Low/Info** (report it, don't inflate). `ACAO: *` (no credentials possible) ⇒ Info at most. `ACAO: null` reflected + credentials ⇒ High (the `null`-origin sandbox trick).
- **Regex-bypass payloads, but severity still gated by credentials.** Probe the known bypass shapes — trusted-domain as subdomain (`evil.trusted.com`), trusted-domain as prefix/suffix (`trusted.com.evil.com`), underscore/special-char domains, and `://`-confusion — but a bypass that reflects without credentials is still Low. A bypass that reflects WITH credentials is the real High.
- **Intranet caveat, honestly noted:** reflected-without-credentials CAN matter if the target is internal-only (CORS-as-proxy); note it in the finding text, do not silently upgrade severity without evidence the target is intranet.
- **Read-safe, one shot.** A CORS probe is a GET/OPTIONS with a crafted `Origin` header (`Locus::Header` already exists — VERIFIED v7 `harness.rs`); no state change, rides the gate chain.

**Warning signs.** High CORS finding with no `ACAC: true` in the evidence; `ACAO: *` flagged High; the oracle records reflection but not the credentials flag.

**Phase to address.** P-CORS (proposed). Verify: fixture reflecting evil origin WITHOUT credentials → Low; WITH credentials → High; `ACAO:*` → Info. _(Confidence: HIGH.)_

---

### Pitfall 8 — Mass-assignment: proving the extra field was EFFECTIVE (privilege actually changed) vs merely accepted-and-silently-ignored

**What goes wrong.** The oracle POSTs `{"isAdmin": true}` (or `role`, `status`, `accountBalance`), gets 200, fires "mass assignment". But allowlists (`$fillable`), DTOs, denylists, and API-gateway field-stripping all **silently discard** the extra field and STILL return 200 — the attack *failed* but looks accepted. A finding here is a false positive with no security impact ([OWASP Mass Assignment Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html), [OWASP API6:2023](https://owasp.org/API-Security/editions/2023/en/0xa6-mass-assignment/); the "accepted-but-ignored vs effective readback" distinction and the "requires an oracle that confirms a read-only field was actually overwritten" conclusion surfaced this turn).

**Why it happens.** "Not rejected" is mistaken for "took effect". A 200 proves the request parsed, nothing more. Effectiveness requires an **enforcement/effect witness**: read the field back, or exercise the new privilege — the exact v5 userC-triad discipline ("no High without an enforcement witness"; VERIFIED MILESTONES v4 P21 / `relation.rs` honesty contract).

**How to avoid — REUSE the v5 userC-triad honesty pattern.**
- **Readback witness (primary).** After the write, issue a GET (read-only, gated) for the same object and confirm the protected field now carries the injected value. Field reflected back = **effective** (Firm/High). Field absent or unchanged = accepted-but-ignored ⇒ **`NotObserved`/`Degraded`**, NEVER High. This is the mass-assignment analogue of the v5 differential replay.
- **Enforcement/privilege witness (stronger).** Where the field is a privilege (`role`/`isAdmin`), confirm via the relational identity model: does the mutated principal now pass an authz check it previously failed? Reuse `RelationClass::derive` + the cross-identity differential (VERIFIED `relation.rs`). No privilege delta ⇒ no High.
- **No High without a witness (LOCKED honesty contract).** Bare acceptance (200, no readback confirmation) tops out at Low/`NotObserved`. This is the generalized v5 contract: no High without the enforcement witness.
- **Discovering candidate fields black-box** = observe existing response bodies (the crawler's captured JSON), OpenAPI/GraphQL surface (v6-recovered), and a bounded fuzz list (`isAdmin`,`role`,`is_admin`,`admin`,`status`,`verified`,…) — from the family `EnumBudget` partition.
- **Read-safe caveat.** The WRITE itself is a POST/PUT/PATCH — **destructive-method-gated**. Mass-assignment inherently needs a write, so by default the family runs only where the write endpoint is already in the crawl's safe surface, and the effect probe is a GET. A write that would mutate real state needs `--allow-destructive`; without it the family is `PolicyBlocked` (honest), not silently skipped. Prefer targeting the tester's OWN object (self-registration/profile) so the mutation is self-scoped, mirroring v5's owned-identity discipline.

**Warning signs.** Mass-assignment High with no readback in the evidence; fires on 200 alone; mutates another principal's object; write issued without `allow_destructive` or without a `PolicyBlocked` note.

**Phase to address.** P-MassAssign (proposed). Verify: allowlist fixture (field ignored) → `NotObserved`; effective fixture (field reflected on readback) → High; no-destructive run → `PolicyBlocked`. _(Confidence: HIGH.)_

---

### Pitfall 9 — Destructive / state-mutating probes smuggled past the method+destructive gate

**What goes wrong.** Several v9 families *want* to write: OAuth token exchange (Pitfall 3), CSRF "proof" (Pitfall 6), mass-assignment (Pitfall 8), session fixation (login POST). The temptation is to add a "read-classified" bypass (as `inject_json_read` legitimately does for GraphQL queries) or to send outside the harness "just to confirm" — either bypasses gate 2/3 and can mutate/destroy target state.

**Why it happens.** The confirming evidence sits behind a write. The LOCKED rule: ALL probe traffic rides the ONE `Harness` chokepoint (gate order `scope→method→destructive→budget→rate`, VERIFIED `harness.rs:307,372-405`); non-idempotent methods are denied without `--allow-destructive` (`DESTRUCTIVE_METHODS`, VERIFIED `harness.rs:305,381-385`); even a GET like `?action=delete` is blocked by the destructive-URL gate.

**How to avoid.**
- **Design every oracle to decide from the request/immediate-response, not from a completed mutation** (Pitfalls 3/6). Where a write is *intrinsic* (mass-assignment, session-fixation login), route it through the EXISTING gated path (`inject_as`/`submit_form_multi`/`login::submit`), never a new client, and let gate 2 enforce `allow_destructive`.
- **Do NOT add a read-classified bypass for any v9 write.** A mass-assignment POST is not a proven read (unlike a GraphQL query); v8 C4 flagged exactly this. If the write is required and destructive, ship `PolicyBlocked` by default (the variant exists for "implemented but policy-disabled" — VERIFIED `capability.rs`).
- **Prefer self-scoped mutations** (tester's own object/session) so that even under `--allow-destructive` the blast radius is the tester's own state, with cleanup obligations documented (the v8-deferred destructive-OOB discipline).
- **Send-monopoly stays fireable.** Extend the source-scan / `test-bypass` negative control to the new `src/detect/{jwt,oauth,session,csrf,cors,massassign}.rs` files so a stray egress fires the guard (v7/v8 precedent: `sec_regression` + carve-out both fire under `test-bypass`).

**Warning signs.** A new reqwest client anywhere in the v9 oracle files; a `read`-classified path added for a POST; `allow_destructive` referenced to *enable* rather than gate; the send-monopoly scan doesn't cover the new files.

**Phase to address.** P-Foundation (gate/monopoly extension) + each family phase. Verify: send-monopoly source-scan covers all v9 files and FIRES under `test-bypass`; a destructive family with no `--allow-destructive` reports `PolicyBlocked`. _(Confidence: HIGH.)_

---

### Pitfall 10 — Single-static-musl regression: a v9 crate leaks into the default graph

**What goes wrong.** A JWT crate (Pitfall 2), a JSON-pointer/JWK parser, a cookie/SameSite parser, or a URL-canonicalizer pulls OpenSSL / aws-lc / `*-sys` / a second TLS stack into the DEFAULT graph, byte-changing the binary and breaking the headline deployability guarantee.

**Why it happens.** Auth families feel crypto-heavy, so a "batteries-included" crate is tempting. But `alg:none`/claim-tamper (base64+JSON), CSRF (parse `Set-Cookie`), CORS (compare headers), OAuth (URL param manipulation + `Location` read), session-fixation (cookie diff), mass-assignment (JSON field add + readback) all need only string/serde work already in-tree. Only HS/RS-confusion + weak-secret need crypto, and that goes behind a sub-feature (Pitfall 2).

**How to avoid.**
- **ZERO new default-graph crates is the target** (v5/v7 achieved it; v8 kept Cargo.lock unchanged for default). Reuse `serde_json`, `base64`/manual base64url, `url`, and the existing header/cookie machinery.
- **Everything behind an off-by-default feature** (`authz` or per-family), `dep:`-optional, following the shipped `inject`/`oast`/`proto`/`persist` precedent (VERIFIED `Cargo.toml` feature block).
- **Assert byte-unchanged:** local `nm` cfg-coverage gate + `cargo tree -e no-dev` default sha256 == baseline (before==after); banned-dep-class grep for `openssl*`/`aws-lc*`/`*-sys`/second TLS provider.

**Warning signs.** `Cargo.lock` default diff; `cargo tree` default hash change; a new TLS/crypto/`*-sys` crate outside a feature gate.

**Phase to address.** P-Foundation. Verify: `nm` cfg-coverage gate + cargo-tree triple-selection before==after; banned-dep matrix across the new feature(s). _(Confidence: HIGH.)_

---

### Pitfall 11 — Dishonest coverage: claiming `Supported` when the oracle needs config the run lacks (false clean)

**What goes wrong.** JWT needs a baseline token; session-fixation needs configured login; mass-assignment/CSRF effect-witness needs a writable owned object; OAuth needs an observed auth flow. If those are absent and the family reports "clean / no findings" (an implicit `NotPresent`), that is a false negative dressed as safety — the worst honesty failure for a security tool.

**Why it happens.** The 5/7-status honesty vocabulary is easy to collapse into a boolean "found/not-found". The LOCKED contract: the §9.3 lattice has **no `NotPresent`**; absence-of-evidence is `NotObserved`, a first-class table row; feature-off ⇒ `Unavailable`; missing prerequisite ⇒ `CapabilityUnavailable`/`Unavailable`; partial ⇒ `Degraded`; policy-disabled destructive ⇒ `PolicyBlocked` (VERIFIED `capability.rs:19-45`, `relation.rs:121-131`).

**How to avoid.**
- **Map every family × precondition onto a status, render it, never omit.** No baseline JWT ⇒ `Unavailable`; login not configured ⇒ session-fixation `Unavailable`; effect-witness impossible (read-only surface) ⇒ mass-assignment `Degraded`; browser-only CSRF/CORS defense unobservable ⇒ `Degraded`; budget exhausted ⇒ `Unassessed`. Reuse the existing per-family coverage-table render across JSON/NDJSON/SARIF (the v6/v7/v8 path).
- **`NotObserved` ≠ `NotPresent`** stated in every family's docstring, mirroring v7/v8.
- **Firing negative control per family** (LOCKED): each family has a fixture where its oracle MUST fire (true positive) and one where it MUST NOT (negative control), both net-free/seeded — so a silently-broken oracle is caught.

**Warning signs.** A family emits "clean"/`not_present`/`clean` in output; a coverage row is missing rather than `Unavailable`; a family has no firing negative control; High emitted with a precondition unmet.

**Phase to address.** P-Honesty/Output (proposed) + every family. Verify: golden coverage-table test shows the correct status per unmet precondition; each family's negative control fires. _(Confidence: HIGH.)_

---

### Pitfall 12 — Determinism & budget: multi-step/stateful auth oracles introduce net dependence, non-termination, and cross-family starvation

**What goes wrong.** Session-fixation (two logins), OAuth (multi-request flow), weak-secret brute (wordlist), and mass-assignment (write+readback) all multiply requests and add wall-clock/state; a test that touches the network is flaky and forbidden; an unbudgeted family starves XSS/IDOR/injection or hammers the target.

**Why it happens.** These families are the most stateful the scanner has shipped, and the LOCKED test contract is net-free/seeded/deterministic. The repo already solved starvation with reserved per-family `EnumBudget` partitions (each family draws its own atomic; VERIFIED `harness.rs` `EnumBudget`/`try_spend`, gate 4).

**How to avoid.**
- **Add each v9 family to the reserved-partition model** with a bounded cap (the `DEFAULT_PER_FAMILY_PROBES` precedent); budget-exhausted ⇒ `Unassessed`, neutral, no send.
- **Net-free tests via fixture servers + injected seams**, exactly as v6/v7/v8: a scripted login server for fixation, a scripted auth endpoint for OAuth, a canned `/me` for JWT/mass-assignment readback. Seed all RNG (wordlist order, id generation) with the fixed ChaCha stream.
- **Bounded multi-step flows.** OAuth/session-fixation sequences have a hard step cap; no unbounded retry.
- **Weak-secret wordlist is small + fixed** (top-N common secrets), not a live crack; it proves "crackable with a common secret", not exhaustive.

**Warning signs.** A test opens a socket; a family has no `EnumBudget` partition; a brute pass is unbounded; RNG unseeded in an id/wordlist path.

**Phase to address.** P-Foundation (budget wiring) + each family + P-Close (determinism suite). Verify: full suite runs net-free; each family bounded by its partition; determinism suite covers every new stochastic path. _(Confidence: HIGH.)_

---

## Technical Debt Patterns

| Shortcut | Immediate Benefit | Long-term Cost | When Acceptable |
| --- | --- | --- | --- |
| Fire JWT/mass-assignment on "not rejected" (skip effect witness) | Simpler oracle, more "findings" | FP flood; erodes trust in the whole report; violates v5 honesty contract | **Never** — witness is the contract |
| Follow the OAuth redirect / complete the grant to "confirm" | Definitive-feeling proof | Side-effecting (code burn, account link), can leak code off-origin, breaks read-safe | **Never** |
| Ship CSRF/CORS as High without SameSite/credentials weighting | Louder findings | False-severity FPs; the #1 auth-scanner credibility killer | **Never** for High; Low/Info with evidence is fine |
| Pull a batteries-included JWT/JWK crate into default | Fast HS/RS/JWK support | musl-static break; banned-dep-class leak | **Never** in default; pure-Rust RustCrypto behind a sub-feature only |
| Emit "clean" when a precondition is unmet | Compact output | False negative dressed as safety | **Never** — use `Unavailable`/`NotObserved` |
| Log the raw forged/baseline token / OAuth code / cracked secret | Easy debugging | SEC-02 credential leak; the scanner becomes a leak vector | **Never** — fingerprint/redact |
| Run session-fixation login through a fresh client | Isolates the probe | Duplicates auth logic, risks send-monopoly bypass, drifts from `login::submit` | **Never** — reuse the gated login path |

## Security Mistakes

Domain-specific issues beyond generic web security.

| Mistake | Risk | Prevention |
| --- | --- | --- |
| Leaking a forged/baseline JWT, OAuth `code`, session id, or cracked HMAC secret into a finding/log | Credential disclosure; the DAST report itself becomes an attack asset (SEC-02) | Redact/fingerprint every token/secret/id; reuse the redacted `Debug` pattern on `FormLogin`/`OAuth2Settings` |
| Completing an OAuth grant or firing a CSRF/mass-assignment write against real state | Target state mutation, account linking, code consumption | Decide from request/immediate response; route intrinsic writes through the gated path; `PolicyBlocked` without `--allow-destructive` |
| Reflecting an attacker `Origin` back with credentials while testing CORS from the scanner | If mishandled, scanner traffic could be logged/replayed; the probe must stay read-safe | One-shot GET/OPTIONS via the gate chain; `Origin` is a crafted header value, never a followed URL |
| A cracked/forged token accidentally re-used as a live auth credential in later crawl requests | Privilege escalation *by the scanner*, scope creep | Keep forged tokens in the oracle's local scope; never seed the shared jar/`AuthContext` with a forged credential |
| Session-fixation oracle sending the fixated id off-origin | Credential exposure across origins | `OriginScopedJar` already confines cookies to the authenticated origin (VERIFIED); do not widen it |
| Emitting a High that a browser-side control (SameSite/preflight) actually neutralizes | Misleads remediation, wastes eng time, credibility loss | Weight by observable defenses; ceiling at `Degraded`/Low when the defense is unobservable |

## "Looks Done But Isn't" Checklist

- [ ] **JWT oracle:** often missing the three-way discrimination — verify it distinguishes **forged-accepted** from **public-endpoint** from **app-ignores-all-tokens** (garbage-sig negative control MUST be rejected; public endpoint → `NotObserved`).
- [ ] **JWT crypto:** often leaks a dep — verify HS/RS/weak-secret live behind a sub-feature and the DEFAULT `cargo tree` graph is byte-unchanged; grep findings for raw `xxx.yyy.zzz` JWT shape.
- [ ] **OAuth oracle:** often completes the grant — verify NO token-endpoint POST, verdicts read from `Location` under `redirect::Policy::none()`, and the `code`/token is redacted.
- [ ] **OAuth redirect_uri:** often flags intended registered variance — verify High requires an **off-origin** final authority, not just "value changed".
- [ ] **Session fixation:** often can't actually run — verify it reports `Unavailable` when no login is configured (not clean), compares the **session** cookie, and treats a rotated id as safe.
- [ ] **CSRF oracle:** often ignores browser defenses — verify it parses `SameSite`, detects custom-header/preflight defenses, never fires the state-changing request, and ceilings at `Degraded`.
- [ ] **CORS oracle:** often over-severe — verify reflected-Origin **without** `Access-Control-Allow-Credentials: true` is Low/Info, `ACAO:*` is Info, and only reflected-evil-origin **with** credentials is High.
- [ ] **Mass-assignment:** often fires on 200 — verify it requires a **readback/privilege witness** (no High without enforcement witness, v5 contract) and reports accepted-but-ignored as `NotObserved`.
- [ ] **Every family:** has a **firing negative control** (net-free, seeded) that MUST NOT fire on the safe fixture and MUST fire on the vulnerable one.
- [ ] **Coverage table:** every family × unmet-precondition renders an honest status (`Unavailable`/`NotObserved`/`Degraded`/`PolicyBlocked`), never omitted, never `NotPresent`/"clean".
- [ ] **Send-monopoly:** the source-scan/`test-bypass` control covers ALL new v9 oracle files and fires when a stray egress is added.
- [ ] **Determinism:** the whole v9 suite is net-free; every new stochastic path (id gen, wordlist order, flow steps) is seeded and bounded by an `EnumBudget` partition.

## Honesty & Coverage Pitfalls (cross-cutting)

The v9 families are, black-box, the **least fully-confirmable** the product has shipped — CSRF and CORS depend on browser-side behavior the scanner cannot exercise, and JWT/OAuth/mass-assignment/session-fixation depend on preconditions (baseline token, configured login, writable owned object) a given run may lack. The honesty contract therefore does more work here than in v7/v8:

- **State the ceiling per family, up front.** CSRF and CORS-without-credentials and mass-assignment-without-readback are structurally **`Degraded`-capable** families — say so in the docstring and coverage note, the way v7 declared cmdi/header-host `Degraded`. A family that can ever return High must document the exact witness that earns it.
- **`NotObserved` is not `NotPresent`** (LOCKED, `capability.rs` has no `NotPresent`): a JWT run with no baseline, a session-fixation run with no login, an OAuth family on an app with no observed flow all report `Unavailable`/`NotObserved` in the rendered table — never a silent "clean".
- **Effect witness or downgrade** (generalized v5 userC-triad): mass-assignment and privilege-oriented JWT claim-tampering need an enforcement witness (readback / cross-identity authz delta) for High; without it, top out at Low/`NotObserved`.
- **Negative controls are the anti-self-deception mechanism:** each family ships a safe fixture (SameSite=Strict, credentials-off CORS, rotated session id, allowlisted field, rejected garbage-sig) that MUST NOT fire — this is what catches an oracle that "passes" everything.

## Recovery Strategies

| Pitfall | Recovery Cost | Recovery Steps |
| --- | --- | --- |
| FP flood from acceptance≠effect (JWT/mass-assign) | MEDIUM | Add the effect witness (readback/claim-delta/garbage-sig control); re-classify prior findings; add the failing fixture as a regression |
| CSRF/CORS over-severity shipped | MEDIUM | Add SameSite/credentials weighting; downgrade High→Degraded/Low; regression fixtures for the safe cases |
| A crate leaked into default | LOW–MEDIUM | Move behind a sub-feature or drop it for in-tree serde/base64; restore `cargo tree` baseline; re-run cfg-coverage gate |
| Token/secret/code leaked into output | HIGH (disclosure) | Redact at source; audit all output paths + logs; add a determinism-suite grep asserting no raw token/secret/code shape |
| Dishonest "clean" shipped | HIGH (false safety) | Wire the precondition→status map; render `Unavailable`/`NotObserved`; add a golden coverage-table test |
| Destructive probe reached real state | HIGH | Confine to gated path + `PolicyBlocked` default; add owned-object scoping + cleanup; verify send-monopoly control fires |

## Pitfall-to-Phase Mapping

Proposed v9 phase tokens (reconcile with the ROADMAP when cut): **P-Foundation** (feature gate + capability wiring + `EnumBudget` partitions + send-monopoly/banned-dep extension), **P-JWT**, **P-OAuth**, **P-SessionFix**, **P-CSRF**, **P-CORS**, **P-MassAssign**, **P-Honesty/Output**, **P-Close** (determinism, safety spec, release).

| Pitfall | Prevention Phase | Verification |
| --- | --- | --- |
| 1 JWT alg:none FP (public/token-ignored) | P-JWT | Public-endpoint fixture → `NotObserved`; garbage-sig control rejected; three-way differential test |
| 2 JWT crypto dep leak + token leak | P-Foundation + P-JWT | Default `cargo tree` byte-unchanged; `nm` cfg-coverage gate; findings grepped for raw JWT shape |
| 3 OAuth completes grant (destructive) | P-OAuth | Source-scan: no `/token` POST; verdicts read from `Location` under `Policy::none()`; code redacted |
| 4 OAuth redirect_uri intended-variance FP | P-OAuth | Two-registered-URI fixture → no finding; off-origin `@`-host → Firm |
| 5 Session fixation (login twice / rotation confusion / unconfigured) | P-SessionFix | id-unchanged → Firm; id-rotated → no finding; no-login → `Unavailable` |
| 6 CSRF FP (SameSite/custom-header/not-state-changing) | P-CSRF | SameSite=Strict → no High; custom-header fixture → downgraded; no destructive request issued (source-scan) |
| 7 CORS over-severity + regex bypass | P-CORS | Reflected-no-credentials → Low; `ACAO:*` → Info; reflected-evil+credentials → High |
| 8 Mass-assignment accepted-vs-effective | P-MassAssign | Allowlist fixture → `NotObserved`; readback-confirmed → High; no-destructive → `PolicyBlocked` |
| 9 Destructive probe past the gate | P-Foundation + families | Send-monopoly scan covers all v9 files, fires under `test-bypass`; destructive family without flag → `PolicyBlocked` |
| 10 musl-static regression | P-Foundation | `nm` cfg-coverage + cargo-tree before==after; banned-dep matrix per feature |
| 11 Dishonest coverage (false clean) | P-Honesty/Output + families | Golden coverage-table test per unmet precondition; each family's negative control fires |
| 12 Determinism/budget/starvation | P-Foundation + families + P-Close | Net-free full suite; per-family `EnumBudget` partition; determinism suite over every stochastic path |

## Sources

- **JWT alg:none / key confusion / weak-secret / FP-vs-public-endpoint:** [PortSwigger JWT](https://portswigger.net/web-security/jwt), [PortSwigger JWT algorithm confusion](https://portswigger.net/web-security/jwt/algorithm-confusion), [Invicti alg:none](https://www.invicti.com/learn/json-web-token-jwt-none-algorithm/), [Datadog JWT signature verification](https://securitylabs.datadoghq.com/articles/jwt-signature-verification/), [RFC 7519 (JWT)](https://datatracker.ietf.org/doc/html/rfc7519), [RFC 8725 (JWT BCP)](https://datatracker.ietf.org/doc/html/rfc8725)
- **Pure-Rust crypto (no OpenSSL/C, musl-clean) for gated JWT crypto:** [RustCrypto RSA](https://github.com/RustCrypto/RSA), [RustCrypto hashes/hmac](https://github.com/RustCrypto/hashes), advisory [RUSTSEC-2023-0071 (RSA Marvin)](https://rustsec.org/advisories/RUSTSEC-2023-0071.html)
- **OAuth2 redirect_uri / state / PKCE / CSRF, black-box without completing grant:** [PortSwigger OAuth](https://portswigger.net/web-security/oauth), [OWASP WSTG OAuth testing](https://owasp.org/www-project-web-security-testing-guide/), [RFC 6749 (OAuth2)](https://datatracker.ietf.org/doc/html/rfc6749), [RFC 7636 (PKCE)](https://datatracker.ietf.org/doc/html/rfc7636), [WorkOS PKCE](https://workos.com/blog/pkce)
- **Session fixation detection / rotation vs fixation / FP:** [OWASP WSTG session fixation](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/06-Session_Management_Testing/03-Testing_for_Session_Fixation), [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html), [Imperva session fixation](https://www.imperva.com/learn/application-security/session-fixation/)
- **CSRF / SameSite / custom-header defenses / scanner FP:** [PortSwigger CSRF](https://portswigger.net/web-security/csrf), [PortSwigger bypassing SameSite](https://portswigger.net/web-security/csrf/bypassing-samesite-restrictions), [OWASP CSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html), [MDN SameSite](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie/SameSite)
- **CORS reflected/null/wildcard + credentials severity + regex bypass:** [PortSwigger CORS](https://portswigger.net/web-security/cors), [PortSwigger CORS ACAO reflection](https://portswigger.net/web-security/cors/access-control-allow-origin), [OWASP CORS testing (WSTG)](https://owasp.org/www-project-web-security-testing-guide/), [MDN CORS](https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS)
- **Mass-assignment accepted-vs-effective + readback witness:** [OWASP Mass Assignment Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html), [OWASP API6:2023 Mass Assignment](https://owasp.org/API-Security/editions/2023/en/0xa6-mass-assignment/), [Snyk mass assignment](https://snyk.io/blog/mass-assignment-vulnerabilities/)
- **Shipped code (read 2026-07-18):** `src/detect/harness.rs`, `src/capability.rs`, `src/detect/relation.rs`, `src/auth.rs`, `src/login.rs`, `src/fetch.rs`, `src/session.rs`; `.planning/PROJECT.md`, `.planning/MILESTONES.md` (v4 P21 userC-triad; v7/v8 close notes on `Degraded`/`NotObserved`/`PolicyBlocked`/negative-control/byte-unchanged discipline)

---
*Pitfalls research for: black-box auth/session vuln oracles (EvoCrawl v9.0)*
*Researched: 2026-07-18*
