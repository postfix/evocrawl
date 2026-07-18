# Project Research Summary — v9.0 Auth & session-integrity vulnerability families

**Project:** EvoCrawl (Rust DAST security web crawler/scanner)
**Domain:** Black-box authentication / session-integrity vulnerability detection (JWT, OAuth2-flow, session fixation, CSRF, CORS, mass-assignment)
**Researched:** 2026-07-18
**Confidence:** HIGH (integration facts + oracle shapes code-grounded); MEDIUM (JWT crypto crate partitioning — decided at phase-plan)

## Executive Summary

v9.0 adds a sixth detection family to the shipped scanner: black-box oracles for the auth/session
vulnerabilities v8 deferred by name. Research across four dimensions (stack / features / architecture /
pitfalls) converges on a single strong shape: **every v9 family confirms *synchronously*** — a Harness
send plus a response/header/cookie observation, or pure surface analysis — with **no** out-of-band
callback, pending-registry, or drain phase (the v8 OAST machinery). That means, unlike v8, there is **no
new top-level egress module**: all six oracles live under `src/detect/` and stay inside the existing
`detect::` send-monopoly scope, reusing the v2 `Detector` registry, the one gated `Harness`, the v5
relational identities, and the `capability.rs` honesty lattice.

The recommended approach is **risk-first by false-positive cost**: land the near-zero-FP, non-destructive
header/cookie oracles first (CORS, then CSRF/SameSite), then the login-differential (session fixation),
then the request-analysis families (OAuth2), then the crypto-bearing JWT family, and finally the
destructive-gated, effectiveness-witnessed mass-assignment family — closing with honest output + safety +
determinism + release. This ordering front-loads confidence and defers the FP-prone and crypto-bearing work
until the honesty spine and negative-control discipline are proven.

The two risks that dominate are **false-positive honesty** (a JWT `alg:none`/unverified-sig oracle that
can't tell "signature not checked" from "public endpoint"; a CORS reflected-Origin flagged High without
`credentials`; a mass-assignment field "accepted" but not "effective") and the **single-static-musl
byte-unchanged guarantee** (any crate leaking into the default graph). Both are solvable with the shipped
discipline: forge→replay→differential oracles with firing negative controls, the v5 userC-triad
enforcement-witness pattern, credential-hygiene (SEC-02), honest per-family `CapabilityStatus`, and a new
off-by-default feature (`authvuln`) with the `nm` cfg-coverage + cargo-tree byte-unchanged gates.

## Key Findings

### Recommended Stack

**No v9 family requires a new crate in the default graph** — the single-static-musl default binary stays
byte-unchanged (the v5/v8 gold standard). Every oracle builds from crates already resolved in the graph,
reused via *direct optional* Cargo edges pinned to the locked version and gated behind the new feature.

**Core building blocks (all in-graph, verified):**
- `base64` 0.22.1 + `serde_json` 1.0.150 — JWT base64url decode/encode + claim manipulation + JSON-body key-add (mass-assignment).
- `ring` 0.17.14 (`ring::hmac`) — HS256 signing for JWT forge/weak-secret, **zero new crate** (already in via rustls). *(Design fork vs RustCrypto `hmac` — see Research Flags.)*
- `cookie` 0.18.1 — `SameSite`/`Secure`/`HttpOnly` parsing (CSRF, session-fixation).
- `url` 2.5.8 + `oauth2` 5.0.0 (rustls-clean, already linked) — OAuth authorize-URL + `redirect_uri` analysis; `sha2` 0.10.9 optional for PKCE.
- `scraper` 0.27 + `regex` 1.11 — form / anti-CSRF-token extraction.
- Harness `inject_json` / `Locus::JsonBody` (v6/v7 substrate) — mass-assignment key-add.

**What NOT to use:** `jsonwebtoken` (refuses `alg:none`; pulls `aws-lc-rs`/banned C or RustCrypto backend),
`jwt-simple` (default pulls BoringSSL C; even pure-rust adds k256/p256/p384/ed25519-compact and *also*
refuses `alg:none`). A DAST scanner must **forge** invalid tokens, which validation libraries deliberately
prevent — hand-rolling is required, not a shortcut.

### Expected Features (detection-capability landscape)

**Must have (table stakes — risk-first MVP):**
- **CORS** — reflected / `null` / wildcard `Origin` with credentials; pure-header oracle, non-destructive, near-zero FP with a random-label + baseline guard. The #1 MVP pick.
- **JWT signature-not-verified cluster** — unverified-sig claim-tamper + `alg:none` + weak-HMAC-secret, one forge→replay→3-way-differential oracle (valid vs forged vs garbage-control), ATO severity, low FP with a baseline token.
- **Session fixation** — pre/post-auth session-cookie rotation differential reusing the shipped login (`src/login.rs` already captures pre/post-auth Set-Cookie); cleanest non-destructive check.
- **OAuth2 `redirect_uri` validation + implicit-token URL exposure** — clean authorize-endpoint replay oracles (redirects off, High only on off-origin final authority).
- **CSRF SameSite/Secure header analysis** — free, non-destructive passive oracle; missing-token active confirm is destructive → `--allow-destructive`/PolicyBlocked-gated.

**Should have (competitive / differentiators):**
- **Mass-assignment** — effect-confirmed protected-field injection via the v5 relational identities (no High without a readback/privilege enforcement witness); reflection-only is downgraded to `Degraded` to kill the classic FP.
- JWT **alg-confusion** (HS/RS) — `Supported` when a JWKS public key is reachable, else `NotObserved`.
- CSRF **token-not-bound-to-session** via v5 identities.

**Defer (honest coverage / later):**
- JWT `jku`/`jwk`/`x5u` SSRF — fundamentally OOB (server fetches attacker JWKS): reuse the v8 OAST collaborator/listener when built `--features oast`, else `Degraded`/`Unavailable`.
- JWT `kid` path-traversal / `kid` SQLi, standalone `exp`/`nbf` tampering — anti-features / defer.
- OAuth full CSRF + Referer-leakage, `state`/PKCE full confirmation — `Degraded` config-observational.
- Session-fixation privilege-elevation / attacker-set-id variants — `Degraded` (needs a login-replay door).
- Mutating auth probes (completed OAuth grant, executed CSRF mutation) — `--allow-destructive` + cleanup, deferred.

### Architecture Approach

All six oracles integrate into the shipped spine — **no greenfield module**:

**Major components:**
1. **`src/detect/authvuln/`** — new shared substrate mirroring `src/detect/inject/`: the six oracle detectors register into the v2 `Detector` registry (`src/detect/mod.rs`), gated by a new `authvuln` feature.
2. **`Harness` (`src/detect/harness.rs`)** — the one gated chokepoint (order scope→method→destructive→budget→rate). CORS uses `Locus::Header{origin}` active reflection; JWT uses `Locus::Header{authorization}` 3-way differential; mass-assignment widens `inject_json`/`Locus::JsonBody`'s cfg from `proto` to `any(proto, authvuln)`; OAuth reuses `QueryParam` `redirect_uri` probes.
3. **`retain_headers` additive (the one real plumbing change)** — CORS needs `Access-Control-Allow-Origin`/`-Credentials`/`Vary`, which the current RETAINED const (location/set-cookie/content-type/content-length) drops. Fix = a **feature-gated additive** to the retained set (default byte-unchanged). Set-Cookie is already retained, so SameSite/session-fixation cookie analysis needs *no* harness change.
4. **v5 relational identities (`src/detect/relation.rs`)** — mass-assignment's privilege-effect witness (userC-triad honesty) + CSRF token-not-bound; session-fixation reuses `src/login.rs` login flows.
5. **`capability.rs` `CapabilityStatus`/`FamilyCoverage` + per-family `EnumBudget`** — honest coverage; SARIF `rule_for` auto-derives rule IDs from kind+CWE.

**Suggested build order:** foundation+`retain_headers` → CORS/CSRF → session-fixation → OAuth → JWT → mass-assignment → close.

### Critical Pitfalls (top 5 of 12)

1. **JWT `alg:none` false positive** (public endpoint / app ignores the token) — need a baseline token + a garbage-sig negative control + a claim-delta witness (three-way differential); distinguish forged-accepted from no-auth-required.
2. **JWT crypto dep leak + token/secret leak** — pure-Rust HMAC behind a sub-feature (`alg:none`/claim need zero crypto); never log/emit forged or captured tokens (SEC-02).
3. **Destructive probe past the gate** — OAuth must decide from the authorization request + `Location` under `redirect::Policy::none()`, never complete a grant; CSRF/mass-assignment mutations stay behind the method+destructive gate (PolicyBlocked default).
4. **CORS reflected-Origin without `ACAC:true` flagged High** (false severity) — the credentials flag gates severity; wildcard+creds is browser-blocked → report-only LOW.
5. **Mass-assignment accepted-but-ignored vs effective** — reuse the v5 userC-triad: no High without a readback/privilege enforcement witness.

(Full set: single-static-musl regression, dishonest coverage/false-clean, unconfigured-auth false-clean, CSRF FP from unseen SameSite/custom-header defenses, OAuth intended-redirect-variance FP, determinism/budget for stateful oracles.)

## Implications for Roadmap

Suggested phase structure (phases continue from 52 → **v9.0 starts at phase 53**), risk-first:

### Phase 53: Foundation & honesty spine
**Rationale:** every family needs the shared substrate + the one plumbing change before any oracle. Mirrors v7 P40 / v8 P46.
**Delivers:** `authvuln` off-by-default feature; `src/detect/authvuln/` module; the feature-gated `retain_headers` additive (CORS response headers) with default byte-unchanged; `Locus::Header` reuse + `inject_json`/`Locus::JsonBody` cfg widening to `any(proto,authvuln)`; per-family `EnumBudget` partitions; `FamilyCoverage` hook + negative-control + net-free-determinism scaffolding; `nm` cfg-coverage gate carve-out.
**Avoids:** single-static-musl regression; dishonest-coverage plumbing gaps.

### Phase 54: CORS + CSRF (header/cookie oracles)
**Rationale:** lowest FP, non-destructive, share the retain_headers + cookie substrate → confidence first.
**Delivers:** CORS reflected/`null`/wildcard-Origin × credentials oracle (random-label+baseline FP guard, severity gated by `ACAC`); CSRF passive anti-CSRF-token + `SameSite`/`Secure` analysis (FIRM passive; active confirm PolicyBlocked/`--allow-destructive`); token-not-bound via v5 identities.
**Avoids:** CORS false-severity; CSRF FP from unseen defenses; destructive mutation.

### Phase 55: Session fixation
**Rationale:** non-destructive, reuses the shipped login pre/post-auth cookie capture.
**Delivers:** login-rotation pre/post cookie differential (table-stakes); `Unavailable` when no auth configured; privilege-elevation/attacker-set-id `Degraded`.
**Avoids:** rotation-vs-fixation confusion; unconfigured-auth false-clean.

### Phase 56: OAuth2-flow abuse
**Rationale:** request/response analysis (no crypto), redirects off.
**Delivers:** `redirect_uri` validation (off-origin final authority, `redirect::Policy::none()`) + implicit-token URL exposure oracles; `state`/PKCE `Degraded` config-observational; reuse the linked `oauth2` crate.
**Avoids:** completing the grant (destructive); intended-redirect-variance FP.

### Phase 57: JWT abuse
**Rationale:** highest complexity (crypto sub-feature); lands after the honesty spine + negative-control discipline are proven.
**Delivers:** `Locus::Header{authorization}` 3-way differential (valid/forged/garbage-control); sig-not-verified cluster (unverified-sig + `alg:none` + weak-HMAC-secret) under `authvuln-jwt` sub-feature (hand-rolled forge; HMAC crate per Research Flag); alg-confusion `Supported`-when-JWKS-reachable; `jku`/`jwk` OOB → reuse v8 `oast` else `Degraded`; SEC-02 no-token-leak.
**Avoids:** `alg:none` public-endpoint FP; crypto dep leak; token leak.

### Phase 58: Mass-assignment
**Rationale:** differentiator; destructive-gated + v5-identity effect witness → its own phase.
**Delivers:** effect-confirmed extra protected-field injection via `inject_json`/`Locus::JsonBody` + the v5 relational identities (no High without an enforcement witness); reflection-only `Degraded`; method+destructive gated.
**Avoids:** accepted-but-ignored FP; destructive bypass.

### Phase 59: Honest output, safety, determinism & close
**Rationale:** the shipped close pattern (v7 P45 / v8 P52).
**Delivers:** per-family coverage table across JSON/NDJSON/SARIF; send-monopoly source-scan over `src/detect/authvuln/` + firing negative control; banned-dep-class matrix over the new feature sets; net-free determinism suite over every new stochastic path; docs (README + ARCHITECTURE) refresh; release verification; independent security review + MILESTONE-AUDIT.
**Avoids:** dishonest coverage; determinism/net-in-tests; send-monopoly regression.

### Research Flags

- **Phase 57 (JWT):** the **HMAC-crate design fork** — `ring::hmac` (zero new crate, Cargo.lock byte-unchanged, matches v5/v8 gold standard) vs RustCrypto `hmac` (one new pure-Rust crate under `authvuln-jwt`, more idiomatic/auditable). The byte-unchanged constraint tilts to `ring::hmac`; resolve at the JWT phase plan (candidate `anvil-design-options` if the co-driver wants the tradeoff analyzed). Also confirm the `alg:none`/claim-tamper sub-oracle needs **zero** crypto (pure base64+serde_json), so the crypto sub-feature only guards weak-secret/confusion.
- **Phase 55 (session fixation):** confirm `src/login.rs` exposes the pre/post-auth cookie capture cleanly enough to avoid a new login-replay door for the table-stakes rotation check (grounded as present in login.rs; the attacker-set-id variant is `Degraded`).
- **Phase 56 (OAuth):** `state`/PKCE full confirmation may not be harness-confirmable black-box; ship `Degraded` — verify the observational signal at plan time.

Phases with standard patterns (skip deep research-phase): 53, 54, 58, 59 (mirror shipped v7/v8 patterns). Deeper plan-time grounding: 55 (login reuse), 56 (OAuth observational signal), 57 (JWT crypto partitioning).

## Confidence Assessment

| Area         | Confidence | Notes                                                                 |
| ------------ | ---------- | --------------------------------------------------------------------- |
| Stack        | HIGH       | Zero-new-crate verdict; crates + versions verified in the graph.      |
| Features     | HIGH       | Oracle shapes + FP guards grounded in OWASP/PortSwigger/RFC/CWE.      |
| Architecture | HIGH       | Integration facts verified against shipped harness/capability/relation code; MEDIUM on layout/feature-name proposals. |
| Pitfalls     | HIGH       | Seams verified vs harness.rs/capability.rs/relation.rs/auth.rs/login.rs. |

**Overall confidence:** HIGH.

### Gaps to Address

- **JWT crypto crate partitioning** — the ring-vs-RustCrypto HMAC fork; resolve at the JWT phase plan under the byte-unchanged constraint.
- **OAuth `state`/PKCE observability** — confirm the black-box signal at plan time; ship `Degraded` if not confirmable.
- **Session-fixation login door** — confirm `login.rs` reuse suffices for the rotation check without a new door.

## Sources

### Primary (HIGH confidence)
- RFC 7519 (JWT), RFC 8725 (JWT BCP), RFC 6749 (OAuth2), RFC 9700 (OAuth2 Security BCP), RFC 7636 (PKCE), RFC 6819 — protocol + attack semantics.
- OWASP WSTG + Cheat Sheets + API Security Top 10 (API6:2023 mass-assignment); PortSwigger Web Security Academy (JWT/OAuth/CSRF/SameSite/CORS).
- CWE 347/384/352/1275/942/915/601; RUSTSEC-2023-0071.
- Shipped-code seams verified: `src/detect/harness.rs`, `src/detect/mod.rs`, `src/detect/candidate.rs`, `src/capability.rs`, `src/detect/relation.rs`, `src/auth.rs`, `src/login.rs`, `src/fetch.rs`, `src/sarif.rs`, `Cargo.toml`.
- Crate docs + versions: `base64`, `serde_json`, `ring`, `cookie`, `oauth2`, `sha2`, `scraper`, `regex`, `url` (all in-graph).

### Secondary (MEDIUM confidence)
- RustCrypto (`hmac`/`sha2`) docs; MDN (CORS/SameSite); Invicti/Datadog/Snyk scanner writeups (FP patterns).

---
*Research completed: 2026-07-18*
*Ready for roadmap: yes*
