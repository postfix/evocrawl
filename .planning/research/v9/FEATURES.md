# Feature Research — v9.0 Auth & Session-Integrity Detection Families

**Domain:** Black-box DAST detection oracles for 6 auth/session vulnerability families (Rust single-static-musl scanner, EvoCrawl)
**Researched:** 2026-07-18
**Confidence:** HIGH for the black-box oracle shapes and their FP guards (grounded in OWASP WSTG / PortSwigger / RFC / CWE); MEDIUM for the exact crypto-crate feature partitioning (crate versions verified in-lock, but the JWT-forge dep surface is decided at phase-plan time).

> **Scope note.** The template's generic "feature landscape / users expect these" framing is adapted to this DAST domain: a **feature = a detection capability** (a family variant + its black-box oracle). "Users" = the security engineer running the scanner and the CI that consumes SARIF/JSON/NDJSON findings. "Table stakes" = variants a serious auth scanner MUST ship or it under-reports; "differentiators" = variants that set EvoCrawl apart (multi-identity differential, OAST-backed confirmation); "anti-features" = variants that look valuable but are FP-prone, need a collaborator/instrumentation we can't get black-box, or are destructive. Every shippable variant lists the **black-box oracle** (request the harness sends → observable positive signal → FP guard). Variants that CANNOT be confirmed black-box are flagged with the honest `CapabilityStatus` they would ship (`src/capability.rs`: `Supported`/`Degraded`/`NotObserved`/`Unavailable`/`PolicyBlocked` — never a false clean; `NotObserved` ≠ `NotPresent`).

---

## 0. Cross-cutting oracle grammar (how every family plugs into the shipped spine)

All six families are `Detector` implementations (v2 trait + toggleable registry, `src/detect/`) sending exclusively through the single `Harness` (`src/detect/harness.rs`, gate order scope→method→destructive→budget→rate). The recurring black-box patterns:

- **Differential replay (v5).** Send a request as identity A, send a mutated/forged request, compare the two response observables (`RelationClass` from `src/detect/relation.rs`). Used by JWT claim-tamper, mass-assignment privilege check, CSRF token-not-bound.
- **Header/cookie observation.** Inspect response `Set-Cookie` / `Access-Control-Allow-*` / redirect `Location` — a pure post-response classification, non-destructive, zero-network-cost beyond the one probe. Used by CORS, SameSite, OAuth redirect_uri, session-fixation.
- **Forged-credential replay + authenticated-vs-rejected differential.** Mint a forged token/altered cookie, replay through the harness, decide vuln from an **authenticated (200/resource) vs rejected (401/redirect-to-login)** differential **against a firing negative control** (a deliberately-garbage forgery that MUST be rejected). Used by all JWT sig-bypass variants and session-fixation take-over confirmation.
- **Honest coverage.** Every family emits a `FamilyCoverage` row per target. No token present ⇒ JWT `Unavailable`; no OAuth flow observed ⇒ OAuth `NotObserved`; collaborator absent ⇒ jku-SSRF `Unavailable`; `--allow-destructive` off ⇒ destructive variants `PolicyBlocked`. Silence is never "clean".
- **Determinism.** Forge/mint uses the seeded `ChaCha8Rng` + `AtomicUsize` counter convention (sqli.rs / v8 pattern); tests are net-free with scripted responses.

---

## 1. JWT abuse (CWE-347 improper signature verification / CWE-345 / RFC 7519 / RFC 8725)

**References:** PortSwigger *JWT attacks* https://portswigger.net/web-security/jwt · *Algorithm confusion* https://portswigger.net/web-security/jwt/algorithm-confusion · OWASP WSTG-SESS-10 *Testing JSON Web Tokens* https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/06-Session_Management_Testing/10-Testing_JSON_Web_Tokens/ · RFC 7519 https://www.rfc-editor.org/rfc/rfc7519 · RFC 8725 *JWT BCP* https://www.rfc-editor.org/rfc/rfc8725 · CWE-347 https://cwe.mitre.org/data/definitions/347.html

**Precondition for ALL JWT variants:** the scan must hold a *valid* JWT for an authenticated identity (EvoCrawl's shipped auth spine supplies this via the owner `Identity`). No token observed on any request ⇒ family `Unavailable` (not a clean). The token is located by inspecting `Authorization: Bearer` headers and cookies for a `xxx.yyy.zzz` base64url triple.

| Variant | Class | Black-box oracle (request → positive signal → FP guard) | Ships as |
|---|---|---|---|
| **Unverified-signature / claim-tamper** | **Table-stakes** | Decode the valid token, flip one claim to a benign-but-observable value (e.g. `sub`→another known identity, or a boolean like `admin`), keep the **original signature bytes**, replay through harness. **Positive:** still authenticated (200 / same resource) — proves the signature isn't validated. **FP guard:** a firing negative control (random-garbage signature, same tampered header/claim) MUST be rejected (401/redirect); require the valid token to be accepted in the same pass (baseline). Escalate to ATO severity only when the tampered claim yields a *different* principal's data (v5 differential). | `Supported` |
| **alg:none (and `None`/`NONE`/`nOnE` case variants)** | **Table-stakes** | Re-encode header `{"alg":"none"}`, drop the signature segment (keep trailing dot), keep claims (optionally tamper one), replay. **Positive:** authenticated response. **FP guard:** garbage-alg control rejected; also send an `alg:none` token with a *bogus* claim set that should fail authz to avoid crediting a coincidental public endpoint. | `Supported` |
| **Weak HMAC secret (HS256 brute)** | **Table-stakes*** | Offline: brute-force the HS secret against the captured token over a bounded wordlist (needs `hmac`+`sha2`, already in-lock; feature-gated). On crack: re-sign a tampered token with the found secret, replay. **Positive:** re-signed *identical* token accepted (secret confirmed) AND tampered-claim token accepted (exploit). **FP guard:** confirm the cracked secret verifies the ORIGINAL token before trusting; bound wordlist size (record `Degraded` when budget exhausted without a crack — "not cracked" ≠ "strong"). | `Supported` if cracked; else `Degraded` |
| **Algorithm confusion RS256→HS256** | **Differentiator** | Recover the RSA **public** key (JWKS at `/.well-known/jwks.json`, `/jwks(.json)`, or embedded `jwk`/`x5c`), HMAC-sign a tampered token using the public key (in PEM/DER form) as the HMAC secret, replay. **Positive:** authenticated. **FP guard:** garbage-key control rejected; only run when a public key is actually recoverable — else the variant is `NotObserved`. Needs `rsa`/`base64` (in-lock, gated). | `Supported` when pubkey recoverable; else `NotObserved` |
| **jku / x5u header injection (→ SSRF or key-swap ATO)** | **Differentiator (OAST-dependent)** | Set `jku` (or `x5u`) to a v8 OAST collaborator URL hosting an attacker JWKS, sign with the attacker key, replay. **Positive:** collaborator receives the JWKS fetch (SSRF signal, `Firm` on HTTP hit) and/or the token is accepted (full ATO). **FP guard:** unique per-probe token correlation (v8 `PendingRegistry`); DNS-only hit ⇒ `Tentative`. **No collaborator configured ⇒ `Unavailable`.** | `Supported` w/ OAST; else `Unavailable` |
| **kid path-traversal (`kid: ../../dev/null`, `/proc/…`)** | **Anti-feature** | Sign with the *predictable* content of the traversed file (e.g. empty key for `/dev/null`), replay. Confirmable in principle but the key-content guess space is large and app-specific ⇒ high FP / low hit-rate. Prefer to **defer**; if attempted, ship `Degraded` and require the empty-key `/dev/null` case only (the one deterministic guess). | `Degraded` (defer) |
| **kid SQLi / command injection in `kid`** | **Anti-feature** | The `kid` becomes an injection sink returning an attacker-controlled key — confirmation collapses into blind SQLi/OOB, i.e. it overlaps the v8 blind-injection engine, not a self-contained JWT oracle. Route to the injection/OAST engine, don't reimplement. | `NotObserved` (route to inject/oast) |
| **exp / nbf tampering (standalone expiry-not-checked)** | **Anti-feature** | To *change* `exp` you must re-sign → this only fires when the signature is already unverified (subsumed by row 1). A pure "accepts an already-expired token" test needs a naturally-expired token the scan rarely holds. **Report expiry-not-enforced only as a rider on a confirmed sig-bypass**, never standalone. | folded into sig-bypass |

**JWT MVP core = the "signature-not-verified" cluster** (unverified-sig + alg:none + weak-secret): one forge→replay→differential oracle, one firing negative control, highest value (account takeover), lowest FP. Everything else is an additive differentiator or a defer.

---

## 2. OAuth2-flow abuse (RFC 6749 / RFC 9700 BCP / RFC 7636 PKCE)

**References:** PortSwigger *OAuth 2.0 authentication vulnerabilities* https://portswigger.net/web-security/oauth · *Preventing* https://portswigger.net/web-security/oauth/preventing · RFC 6749 https://www.rfc-editor.org/rfc/rfc6749 · RFC 9700 *OAuth 2.0 Security Best Current Practice* https://www.rfc-editor.org/rfc/rfc9700 · RFC 7636 *PKCE* https://www.rfc-editor.org/rfc/rfc7636 · RFC 6819 *Threat Model* https://www.rfc-editor.org/rfc/rfc6819 · CWE-601 (open redirect) https://cwe.mitre.org/data/definitions/601.html

**Precondition:** an OAuth authorize endpoint / flow must be observed (a request to `/authorize`, `/oauth/authorize`, or a redirect carrying `client_id`+`redirect_uri`+`response_type`). None observed ⇒ family `NotObserved`.

| Variant | Class | Black-box oracle (request → positive signal → FP guard) | Ships as |
|---|---|---|---|
| **redirect_uri validation bypass / open redirect** | **Table-stakes** | Replay the authorize request mutating `redirect_uri`: (a) unrelated host `https://evil.example`, (b) registered-host + path append `/legit/../evil`, (c) subdomain `legit.evil.example`, (d) `@`-confusion `legit@evil.example`, (e) `//evil.example`. **Positive:** AS issues a 302 `Location` (or delivers `code`/`token`) to the **non-registered** URI. **FP guard:** baseline the exact registered `redirect_uri` (must be honored) and an obviously-bogus one (must be rejected with `invalid_redirect_uri`/error); flag ONLY when an untrusted URI is honored. Non-destructive (no code redeemed). Overlaps a generic open-redirect check. | `Supported` |
| **Implicit-flow token exposure (response_type=token)** | **Differentiator** | Replay authorize with `response_type=token` (or `token id_token`). **Positive:** AS returns an `access_token` in the redirect **fragment** (`#access_token=`) — implicit grant enabled, token exposed to browser history/referrer. **FP guard:** confirm a real token shape in the fragment, not an error redirect. Non-destructive observation. | `Supported` |
| **Missing / non-enforced `state` (OAuth CSRF)** | **Differentiator (observational)** | (a) Inspect the client's authorize request — is `state` present? (b) Replay authorize omitting `state`; does the AS proceed without error? (c) Replay the callback with a *foreign*/replayed `state`. **Positive:** flow completes without a bound, unpredictable, single-use `state`. **FP guard:** `state` present + high-entropy + rejected-on-replay ⇒ not vulnerable. Full end-to-end CSRF confirmation needs a victim browser we don't drive ⇒ ships **`Degraded`** (config-observation, honest). Overlaps the CSRF engine's token-presence/entropy logic. | `Degraded` |
| **Missing PKCE (public client, no code_challenge)** | **Differentiator (observational)** | Inspect authorize for `code_challenge`; replay token exchange (if a code is obtainable in-scope) without `code_verifier`. **Positive:** no `code_challenge` required / token endpoint accepts code without verifier. **FP guard:** presence of `code_challenge`+`S256` ⇒ not flagged; downgrade `plain` challenge to a lower-severity note. Full exchange often needs a client secret we lack ⇒ **`Degraded`** observational. | `Degraded` |
| **Token leakage via Referer / third-party resource** | **Anti-feature** | Requires rendering the redirect landing page and observing outbound `Referer` to a third party (needs a browser + external host) — not confirmable through the header/replay harness. | `NotObserved` |

**OAuth MVP core = redirect_uri validation + implicit-token exposure** (both pure authorize-endpoint replay oracles, non-destructive, clean signal). `state`/PKCE ship honestly as `Degraded` config-observations that reuse the CSRF engine — do NOT overclaim a fired CSRF.

---

## 3. Session fixation (CWE-384 / OWASP WSTG-SESS-03)

**References:** OWASP WSTG-SESS-03 *Testing for Session Fixation* https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/06-Session_Management_Testing/03-Testing_for_Session_Fixation/ · CWE-384 https://cwe.mitre.org/data/definitions/384.html · OWASP Session Management Cheat Sheet https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html

**Precondition:** the shipped auth flow must (a) obtain a pre-auth session cookie and (b) perform a credentialed login — EvoCrawl's auth spine supplies both. No session cookie observed pre-auth ⇒ `NotObserved`.

| Variant | Class | Black-box oracle (request → positive signal → FP guard) | Ships as |
|---|---|---|---|
| **Session-id not rotated on login** | **Table-stakes** | Capture the pre-auth session cookie value (`Set-Cookie` on any pre-login page). Run the login through the auth spine using that same jar. Compare the post-login session cookie. **Positive:** the session-id value is **unchanged across the login boundary** (no rotating `Set-Cookie`). **FP guard:** a session cookie MUST be identified both pre- and post-auth (heuristic: name matches `sess|sid|jsessionid|phpsessid|asp.net_sessionid|connect.sid` OR is `HttpOnly`+opaque and changes across identities); the login MUST have actually succeeded (auth differential); ignore CSRF/analytics cookies. WSTG confirms: unchanged pre/post id ⇒ vulnerable. Non-destructive. | `Supported` |
| **Session-id not rotated on privilege elevation** | **Differentiator** | Same comparison across a privilege-change action (e.g. step-up auth, role switch) if such an action is reachable in-scope. **Positive:** id unchanged across elevation. **FP guard:** requires a discoverable elevation transition; absent one ⇒ `Degraded`/`NotObserved` (don't claim clean). | `Degraded` |
| **Attacker-set session accepted (URL/cookie injection take-over)** | **Differentiator** | Set a *known* attacker-chosen session id (via cookie or `;jsessionid=` URL param if the app reads it), log in, then reuse the known id in a second isolated `Identity` to reach an authenticated resource. **Positive:** the pre-set id is honored + grants post-auth access. **FP guard:** requires the app to accept an externally-supplied id (many won't) ⇒ often `NotObserved`; the second-identity access differential is the confirmation. | `Degraded` |

**Session-fixation MVP = login-rotation check.** It is the cleanest non-destructive differential in the whole milestone and directly reuses the shipped credentialed-login automation.

---

## 4. CSRF (CWE-352 / CWE-1275 SameSite / OWASP WSTG-SESS-05)

**References:** PortSwigger *CSRF* https://portswigger.net/web-security/csrf · *Bypassing SameSite* https://portswigger.net/web-security/csrf/bypassing-samesite-restrictions · OWASP WSTG-SESS-05 https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/06-Session_Management_Testing/05-Testing_for_Cross_Site_Request_Forgery/ · CWE-352 https://cwe.mitre.org/data/definitions/352.html · CWE-1275 https://cwe.mitre.org/data/definitions/1275.html · OWASP CSRF Prevention Cheat Sheet https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html

| Variant | Class | Black-box oracle (request → positive signal → FP guard) | Ships as |
|---|---|---|---|
| **Cookie SameSite / Secure analysis** | **Table-stakes** | Inspect every `Set-Cookie` on session cookies. **Positive (weakness):** `SameSite=None` (esp. without `Secure`) or **no `SameSite` attribute** on a session cookie. **FP guard:** modern browsers default absent→`Lax`, so report absent-`SameSite` as a *weakness/precondition* (LOW-MED), `SameSite=None`-without-`Secure` as MED; never assert exploitability from this alone. Pure header observation, non-destructive, zero FP for the *observation*. Feeds the CSRF-token verdict. | `Supported` |
| **Missing / absent anti-CSRF token on state-changing request** | **Table-stakes (destructive-gated)** | Identify a state-changing endpoint (POST/PUT/PATCH/DELETE). Fetch its form/precursor and check for an unpredictable token field/header. Replay the state-changing request **without** the token (and with a foreign-session token). **Positive:** the request **succeeds without a valid token** (same success differential as the tokened baseline). **FP guard:** confirm the tokened baseline succeeds and the request is genuinely state-changing; a stray non-security param must not be mistaken for a token. **State-changing ⇒ destructive ⇒ requires `--allow-destructive` (method+destructive gate); off ⇒ `PolicyBlocked`.** | `Supported` w/ `--allow-destructive`; else `PolicyBlocked` |
| **Token not bound to session (token reuse across identities)** | **Differentiator** | Reuse identity A's CSRF token inside identity B's state-changing request (v5 multi-identity). **Positive:** accepted ⇒ token global, not session-bound. **FP guard:** both identities authenticated; A's token confirmed valid for A first. Destructive-gated. | `Supported` (v5) |
| **Origin/Referer not validated** | **Differentiator** | Replay a state-changing request with a foreign `Origin`/`Referer` header. **Positive:** accepted despite cross-origin header. **FP guard:** baseline same-origin must succeed; only flag when the app has NO token AND ignores Origin/Referer. Destructive-gated. | `Supported` |
| **Full CSRF PoC execution in a victim browser** | **Anti-feature** | Actually firing a forged cross-site request in a live authenticated victim browser needs a driven browser + a second origin; the harness confirms *acceptance of an unauthenticated-token request* instead (the same root evidence) without simulating a victim. | folded into rows above |

**CSRF MVP = SameSite/Secure analysis** (free, non-destructive, always-on) **+ missing-token replay** (destructive, gated). The two together give an honest verdict: SameSite alone = weakness, token-absent-and-accepted = confirmed.

---

## 5. CORS misconfiguration (CWE-942 / OWASP WSTG-CLNT-07)

**References:** PortSwigger *CORS* https://portswigger.net/web-security/cors · OWASP WSTG-CLNT-07 *Testing Cross Origin Resource Sharing* https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/11-Client-side_Testing/07-Testing_Cross_Origin_Resource_Sharing/ · Fetch/CORS spec https://fetch.spec.whatwg.org/ · CWE-942 https://cwe.mitre.org/data/definitions/942.html

**The cheapest, lowest-FP, fully-black-box family — pure header oracle, non-destructive, one probe per variant.** Baseline first: a request with **no** `Origin` header, and one with a known-legit `Origin`, to establish the app's normal ACAO behavior.

| Variant | Class | Black-box oracle (request → positive signal → FP guard) | Ships as |
|---|---|---|---|
| **Reflected arbitrary Origin + credentials** | **Table-stakes** | Send `Origin: https://evil.<rand>.example`. **Positive:** response `Access-Control-Allow-Origin` **equals the arbitrary Origin** AND `Access-Control-Allow-Credentials: true` ⇒ **critical** (attacker origin can read credentialed responses). **FP guard:** the random label defeats accidental allowlist matches; require exact reflection of OUR value (not `*`); baseline no-Origin request must NOT already emit that ACAO. | `Supported` |
| **`null` Origin trusted + credentials** | **Table-stakes** | Send `Origin: null`. **Positive:** `ACAO: null` + `ACAC: true` (exploitable via sandboxed iframe). **FP guard:** confirm `null` specifically reflected, not a coincidental static value. | `Supported` |
| **Reflected arbitrary Origin WITHOUT credentials** | **Differentiator** | Same as row 1 but `ACAC` absent/false. **Positive:** arbitrary reflection ⇒ MED (reads only non-credentialed/public or token-in-body responses). **FP guard:** severity downgrade vs row 1; still flag, honestly lower. | `Supported` |
| **Trusted-subdomain / prefix / suffix / regex bypass** | **Differentiator** | Probe `Origin: legit.example.evil.<rand>` (suffix), `Origin: evil<rand>legit.example` (prefix), `Origin: https://sub.legit.example` (subdomain trust). **Positive:** any of these reflected + credentials. **FP guard:** derive the legit apex from scope authority; only flag reflection of a value that is NOT the real origin. | `Supported` |
| **Wildcard `ACAO: *` with credentials** | **Anti-feature (report-only)** | `ACAO: *` + `ACAC: true` is spec-invalid and **browser-blocked**, so it is not directly exploitable — but it signals a broken config. Report as a **low-severity hygiene note**, never as an exploitable finding. | `Supported` (LOW note) |

**CORS is the #1 MVP pick:** highest detection-value-per-cost ratio, zero destructive risk, near-zero FP with the random-label + baseline guard.

---

## 6. Mass assignment / BOPLA (CWE-915 / OWASP API3:2023)

**References:** OWASP API Security Top 10 API3:2023 *Broken Object Property Level Authorization* https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/ · OWASP *Mass Assignment Cheat Sheet* https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html · CWE-915 https://cwe.mitre.org/data/definitions/915.html

**Reuses the v5 relational identity model** (`relation.rs`: `LowerRole` trial identity vs `Owner`) for the privilege differential — this is the family's differentiator. State-mutating ⇒ **destructive ⇒ `--allow-destructive`-gated**; off ⇒ `PolicyBlocked`.

| Variant | Class | Black-box oracle (request → positive signal → FP guard) | Ships as |
|---|---|---|---|
| **Privilege-field injection, EFFECT confirmed (isAdmin/role/is_admin/admin/permissions)** | **Differentiator** | As a `LowerRole` identity, replay a create/update (registration, profile) adding an extra protected field (`{"isAdmin":true}`, `role:"admin"`, `is_admin`, `isAdministrator`, `permissions`, `status`, `approved`). Then **GET the object / attempt a privileged action** as that identity. **Positive:** the protected field **took effect and persists** (privilege escalation differential vs a control run without the field). **FP guard:** the control (no extra field) must NOT show the field/effect; the effect must persist on re-fetch, not merely echo; the field must not be a documented-accepted param. Strong signal (`Firm`). | `Supported` w/ `--allow-destructive`; else `PolicyBlocked` |
| **Value-field injection (price/balance/quantity/discount)** | **Differentiator** | Inject an economic field into an order/cart update; re-fetch to confirm the effective value changed to the injected one. **Positive:** persisted altered value. **FP guard:** persistence on GET; baseline control. Destructive. | `Supported` w/ gate |
| **Reflection-only acceptance (echoed, effect unconfirmed)** | **Anti-feature (downgrade)** | The response *echoes* the injected field but effectiveness can't be re-verified (no readback, no privileged action reachable). **Positive-ish:** field reflected. **FP guard:** reflection ≠ effective (server may echo-then-ignore) ⇒ ship **`Degraded`/Tentative**, never a confirmed finding, to avoid the classic mass-assignment FP. | `Degraded` |
| **Blind field-guessing with error-oracle** | **Anti-feature** | Sending wrong-typed unknown keys to infer bindable fields (type-error oracle) is noisy, app-framework-specific, and easily FP ⇒ defer; prefer response-shape-derived field names (fields the API already returns) over blind wordlist spraying. | defer |

**Mass-assignment MVP = effect-confirmed privilege-field injection**, but it lands *after* CORS/JWT/session-fixation because it is destructive and the FP surface (reflection≠effect) demands the persistence guard + v5 differential to be safe.

---

## Feature Dependencies

```
[Harness send chokepoint (shipped)] ──required by──> ALL 6 families

[v5 relational identities (relation.rs, shipped)]
    ├──required by──> [Mass-assignment privilege differential]
    ├──required by──> [CSRF token-not-bound-to-session]
    └──enhances─────> [JWT claim-tamper → ATO severity]

[Shipped credentialed auth flow]
    ├──required by──> [Session fixation (pre/post-login cookie compare)]
    └──required by──> [JWT family (need a valid token to forge from)]

[Cookie SameSite/Secure analysis] ──feeds──> [CSRF verdict]

[JWT crypto forge (hmac/sha2 in-lock; rsa/base64 gated)]
    ├──required by──> [alg:none, unverified-sig, weak-secret, alg-confusion]
    └──alg-confusion also requires──> [JWKS/public-key recovery]

[v8 OAST collaborator (shipped, gated)]
    └──required by──> [JWT jku/x5u SSRF]   (absent ⇒ Unavailable)

[OAuth state/PKCE observation] ──overlaps/shares──> [CSRF token-presence+entropy logic]
[OAuth redirect_uri] ──overlaps──> [generic open-redirect check]

[method+destructive gate + --allow-destructive]
    ├──required by──> [CSRF missing-token replay]
    └──required by──> [Mass-assignment mutation]
```

### Dependency Notes
- **JWT requires a valid token:** every JWT oracle forges *from* a captured token; the auth spine must present one, else the whole family is honestly `Unavailable`.
- **Mass-assignment requires v5 identities:** the privilege differential (low-role sets a protected field, effect confirmed) is exactly the relational replay v5 already models; without a second identity it degrades to reflection-only.
- **JWT-jku-SSRF requires v8 OAST:** it is a plant→harvest→correlate oracle, identical in shape to v8 SSRF; reuse the `PendingRegistry`/collaborator rather than building a new egress path. No collaborator ⇒ `Unavailable`.
- **OAuth-state ↔ CSRF overlap:** "is there an unpredictable, session-bound, single-use token/state on this state-changing transition" is one engine used by both; build it once (CSRF) and let OAuth-state consume it.
- **Destructive gate governs CSRF-token & mass-assignment:** both mutate server state; they MUST route through method→destructive and stay `PolicyBlocked` unless `--allow-destructive`. CORS, SameSite, session-fixation, JWT-replay (read-safe resource GET), OAuth-authorize (no code redeemed) are all non-destructive.

---

## MVP Definition (risk-first)

### Launch With (v9.0 core — must-ship, black-box-clean, lowest FP)
- [ ] **CORS reflected/null/credentials oracle** — cheapest, non-destructive, near-zero FP, highest value-per-cost. The anchor family.
- [ ] **JWT signature-not-verified cluster** (unverified-sig claim-tamper + alg:none + weak-HMAC-secret) — one forge→replay→differential oracle, one firing negative control; account-takeover severity.
- [ ] **Session fixation on login** — reuses shipped auth, non-destructive, clean pre/post-login cookie differential.
- [ ] **Cookie SameSite/Secure analysis** — trivial header inspection; feeds the CSRF verdict; always-on.
- [ ] **OAuth redirect_uri validation + implicit-token exposure** — authorize-endpoint replay oracles, non-destructive (only when an OAuth flow is observed; else `NotObserved`).

### Add After Core Validates (v9.x)
- [ ] **Mass-assignment (effect-confirmed privilege field)** — high value via v5 identities, but destructive + FP-prone; add once the persistence guard + differential are proven. Trigger: destructive gate + v5 replay validated on core families.
- [ ] **CSRF missing-token replay** (destructive) + **token-not-bound (v5)** — trigger: `--allow-destructive` path exercised by mass-assignment.
- [ ] **JWT algorithm-confusion RS256→HS256** — trigger: JWKS/public-key recovery helper lands.
- [ ] **OAuth `state`/PKCE observational (`Degraded`)** — trigger: CSRF token-presence/entropy engine exists to share.

### Future Consideration (v10+ / defer)
- [ ] **JWT jku/x5u SSRF** — defer to when OAST wiring for auth-header loci is added; ships `Unavailable` until then.
- [ ] **JWT kid path-traversal / kid-SQLi** — FP-prone / routes to injection engine; defer.
- [ ] **Session-fixation privilege-elevation + attacker-set-id** — needs discoverable elevation/id-injection transition.
- [ ] **OAuth token-Referer leakage** — needs a driven browser + external host; not harness-confirmable.

---

## Feature Prioritization Matrix

| Feature (family/variant) | Detection Value | Impl. Cost | FP Risk | Black-box? | Priority |
|---|---|---|---|---|---|
| CORS reflected/null + credentials | HIGH | LOW | LOW | YES | **P1** |
| Cookie SameSite/Secure analysis | MEDIUM | LOW | LOW | YES | **P1** |
| JWT unverified-sig + alg:none | HIGH | MEDIUM | LOW | YES | **P1** |
| JWT weak-HMAC-secret | HIGH | MEDIUM | LOW | YES (offline crack) | **P1** |
| Session fixation (login rotation) | HIGH | LOW-MED | LOW | YES | **P1** |
| OAuth redirect_uri validation | HIGH | MEDIUM | LOW-MED | YES | **P1** |
| OAuth implicit-token exposure | MEDIUM | LOW | LOW | YES | **P1/P2** |
| Mass-assignment (effect-confirmed) | HIGH | HIGH | MED (needs persistence guard) | YES (v5, destructive) | **P2** |
| CSRF missing-token replay | HIGH | MEDIUM | MED | YES (destructive) | **P2** |
| CSRF token-not-bound (v5) | MEDIUM | MEDIUM | LOW | YES | **P2** |
| JWT alg-confusion RS256→HS256 | HIGH | MED-HIGH | LOW | YES iff pubkey recoverable | **P2** |
| OAuth state/PKCE (observational) | MEDIUM | LOW | LOW (as `Degraded`) | PARTIAL → `Degraded` | **P2/P3** |
| CORS wildcard+credentials note | LOW | LOW | LOW | YES (report-only) | **P3** |
| Mass-assignment reflection-only | LOW | LOW | HIGH → `Degraded` | PARTIAL → `Degraded` | **P3** |
| JWT jku/x5u SSRF | HIGH | MEDIUM | LOW | YES iff OAST; else `Unavailable` | **P3** |
| JWT kid traversal / kid-SQLi | LOW-MED | HIGH | HIGH | NO (routes to inject) | **P3/defer** |
| OAuth token-Referer leakage | LOW | HIGH | — | NO (needs browser) | **defer** |

**Priority key:** P1 = must-ship v9.0 core · P2 = add after core validates · P3 = nice-to-have / gated / honest-degraded.

---

## Variants that CANNOT be confirmed black-box (honest coverage they'd ship)

| Variant | Why not black-box | Honest status shipped |
|---|---|---|
| JWT jku/x5u SSRF, **no collaborator** | Needs an out-of-band listener to observe the fetch | `Unavailable` (or `Supported` once OAST configured) |
| JWT kid-SQLi / kid-cmdi | Confirmation is a blind injection oracle, not self-contained | `NotObserved` (route to inject/oast engine) |
| JWT alg-confusion, **no recoverable pubkey** | Can't HMAC-sign without the RSA public key | `NotObserved` |
| JWT weak-secret, **wordlist exhausted** | "Not cracked" ≠ "strong secret" | `Degraded` |
| OAuth full `state`-CSRF exploit | Needs a driven victim browser + attacker origin | `Degraded` (config-observation only) |
| OAuth PKCE exchange bypass | Token exchange often needs a client secret we lack | `Degraded` |
| OAuth token-Referer leakage | Needs rendering + third-party outbound observation | `NotObserved` |
| Session-fixation privilege-elevation | Needs a discoverable elevation transition | `Degraded`/`NotObserved` |
| Mass-assignment reflection-only | Echoed field ≠ effective mutation | `Degraded`/Tentative |
| CSRF-token & mass-assignment, `--allow-destructive` **off** | Confirming needs a state-changing request | `PolicyBlocked` |
| Any family: **no relevant artifact observed** (no JWT / no OAuth flow / no session cookie) | Nothing to probe | `Unavailable`/`NotObserved` (never a clean) |

---

## Sources

- OWASP WSTG-SESS-10 *Testing JSON Web Tokens* — https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/06-Session_Management_Testing/10-Testing_JSON_Web_Tokens/
- OWASP WSTG-SESS-03 *Testing for Session Fixation* — https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/06-Session_Management_Testing/03-Testing_for_Session_Fixation/
- OWASP WSTG-SESS-05 *Testing for CSRF* — https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/06-Session_Management_Testing/05-Testing_for_Cross_Site_Request_Forgery/
- OWASP WSTG-CLNT-07 *Testing Cross Origin Resource Sharing* — https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/11-Client-side_Testing/07-Testing_Cross_Origin_Resource_Sharing/
- OWASP API Security Top 10 API3:2023 *BOPLA* — https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/
- OWASP Cheat Sheets: Mass Assignment, CSRF Prevention, Session Management — https://cheatsheetseries.owasp.org/
- PortSwigger Web Security Academy: JWT (https://portswigger.net/web-security/jwt), Algorithm confusion (https://portswigger.net/web-security/jwt/algorithm-confusion), OAuth (https://portswigger.net/web-security/oauth), CSRF (https://portswigger.net/web-security/csrf), Bypassing SameSite (https://portswigger.net/web-security/csrf/bypassing-samesite-restrictions), CORS (https://portswigger.net/web-security/cors)
- RFCs: 7519 JWT (https://www.rfc-editor.org/rfc/rfc7519), 8725 JWT BCP (https://www.rfc-editor.org/rfc/rfc8725), 6749 OAuth 2.0 (https://www.rfc-editor.org/rfc/rfc6749), 9700 OAuth 2.0 Security BCP (https://www.rfc-editor.org/rfc/rfc9700), 7636 PKCE (https://www.rfc-editor.org/rfc/rfc7636), 6819 OAuth Threat Model (https://www.rfc-editor.org/rfc/rfc6819)
- CWE: 347 (https://cwe.mitre.org/data/definitions/347.html), 384 (https://cwe.mitre.org/data/definitions/384.html), 352 (https://cwe.mitre.org/data/definitions/352.html), 1275 (https://cwe.mitre.org/data/definitions/1275.html), 942 (https://cwe.mitre.org/data/definitions/942.html), 915 (https://cwe.mitre.org/data/definitions/915.html), 601 (https://cwe.mitre.org/data/definitions/601.html)
- EvoCrawl shipped spine (code-verified at HEAD): `src/detect/harness.rs` (send chokepoint + `Identity`), `src/detect/relation.rs` (v5 relational identities), `src/capability.rs` (`CapabilityStatus` 7-status lattice), `.planning/research/v8/SUMMARY.md` (OAST collaborator reuse for jku-SSRF)

---
*Feature research for: EvoCrawl v9.0 auth/session-integrity detection families*
*Researched: 2026-07-18*
