# Roadmap Red-Team — EvoCrawl v9.0 (Auth & session-integrity families)

**Reviewer:** `anvil-roadmap-red-team` (independent pre-mortem; did NOT author the roadmap)
**Date:** 2026-07-18 · **Against:** `.planning/ROADMAP.md` + `REQUIREMENTS.md` + `research/v9/SUMMARY.md`, grounded at HEAD.

---

## VERDICT: **SHIP-WITH-CHANGES**

No true BLOCKER. The two load-bearing headline claims — the send-monopoly *no-carve-out* and the
`retain_headers` *byte-unchanged additive* — both **VERIFY SOUND** against HEAD (stronger than the roadmap
states). But **four MAJOR** items will break the `authvuln` build *mid-milestone* (two of them have a direct
v8 precedent that already bit an in-flight phase) unless folded into P53/P55/P57 before execution. Fold the
four `[RT:*]` blocks below and this ships.

## COVERAGE: **PASS (mapping) / PASS-WITH-GAPS (capability)**

- **Mapping:** all 15 v9 reqs map to exactly one phase (ROADMAP.md:332-338, REQUIREMENTS.md:250-256); each is
  behavior-centric and testable. ✅
- **Capability gaps (reqs assume a seam HEAD does not expose, and NO phase builds it):**
  1. **SESSFIX-01** assumes `src/login.rs` already exposes pre/post-auth session-cookie *values* for a
     rotation diff — it does not (MAJOR-C). No phase delivers the observation seam.
  2. **JWT-01** assumes "a valid captured **baseline** token" is *available to the oracle* — but the
     configured token lives in a private, redacted `Auth::Bearer(String)` and no phase delivers an in-process
     accessor (MAJOR-D).
  These are capabilities the reqs *depend on* but the phase set does not *build*, so coverage is PASS only if
  MAJOR-C/D add the seams to P55/P53-P57 scope.

## Verified-clean (checked, no finding — recorded so the architect sees the grounding)

- **AUTHVULN-03 honest-coverage hook** reused *verbatim* — `FamilyCoverage` (src/detect/inject/coverage.rs:21),
  `Detector::family_coverage()` (src/detect/mod.rs:121, `inject`-gated → present under `authvuln=[inject]`),
  `ScanReport.family_coverage` (mod.rs:206), threaded by `run_scan` (mod.rs:363). No new enum needed. ✅
- **CapabilityStatus lattice** — `Supported / DiscoveryOnly / Degraded / PolicyBlocked / Unavailable /
  NotObserved / Unassessed` all exist (src/capability.rs:28-45); **no `NotPresent` variant** by design
  (capability.rs:21-24). Every status the roadmap's mapping uses is real. ✅
- **OUT-12 SARIF auto-derivation** — `rule_for` derives `id`/`name`/`helpUri` from `f.kind`+`f.cwe`
  (src/detect/sarif.rs:64-77); family_coverage renders in JSON (flatten), NDJSON (mod.rs:288, `kind:
  "family_coverage"`), SARIF (sarif.rs:218). New kinds auto-map with **no sarif change**. ✅ *(path nit →
  MINOR-1.)*
- **Deps already locked** — `ring 0.17.14`, `cookie 0.18.1`, `base64 0.22.1`, `oauth2 5.0.0`, `scraper 0.27.0`,
  `sha2 0.10.9` all present in Cargo.lock, so activating optional edges pinned to these versions keeps the
  default `-e no-dev` graph and Cargo.lock byte-unchanged. The BUILD-17 *default-graph* story is sound. ✅
  *(But the feature DEFINITION is wrong → MAJOR-A.)*

---

## FOCUS-AREA VERDICTS

### ✅ (1) Send-monopoly "no new carve-out" — **VERIFIED SOUND** (stronger than claimed)

**Claim (ROADMAP.md:85-91, REQUIREMENTS.md:37-43):** because all v9 code lives under `src/detect/authvuln/`,
the shipped `review03`/`send-monopoly.yaml` source-scan (`sources=[detect,evo]`) already covers it, "extended
to `src/detect/authvuln/**`", no new carve-out (unlike v8's `src/oast/`).

**HEAD evidence — the enforcement is a recursive text scan, and it already covers grandchildren:**
- The real enforcement is `tests/sec_regression.rs::review03_send_monopoly_no_direct_reqwest_in_detect`
  (sec_regression.rs:271), which walks `src/detect` via `collect_rs_files` — **explicitly recursive**:
  "Recursively collect every `.rs` file under `dir` … including any future subdirectory, not just the top
  level" (sec_regression.rs:384-395, `if path.is_dir() { collect_rs_files(...) }`). Its own coverage assertion
  uses a `src/detect/**/{file}` glob (sec_regression.rs:290-294).
- `scan_detect_file` (sec_regression.rs:214-258) extracts a `#[cfg(feature="test-bypass")]` control fn into
  the `control` bucket **regardless of `is_harness`** (lines 228-251) — so a firing negative control placed
  *inside* `src/detect/authvuln/` is correctly treated as a control (PASS on normal builds, FIRES under
  `--features test-bypass`), with **no scan edit**.
- The SMTC `send-monopoly.yaml` `sources` are the **module scopes** `detect`/`evo` (`.smtc/analyzers/send-
  monopoly.yaml:6-8`, described as a "whole-crate spec"); `detect::authvuln::*` is under `detect::` by module
  path. The spec caps at **2 source entries** (yaml description) — so a 3rd source could not be added anyway;
  recursion under `detect` is the only mechanism, and it is exactly what the shipped `src/detect/inject/**` and
  `src/detect/idor.rs` already rely on.
- Contrast v8: `src/oast/` is a NEW **top-level** module (outside `detect`/`evo`), which is *why* v8 needed a
  dedicated `tests/oast_send_monopoly.rs` (oast_send_monopoly.rs:82). v9's subdir is under `detect`, so the
  precedent **supports** the claim.

**Risk:** essentially none — but the roadmap's word "**extended**" overstates the work (nothing is extended;
`authvuln/**` is covered *by construction*), and the SEC-10 firing control should be proven on a **grandchild**
(a file under `authvuln/`), not on the existing top-level `harness.rs::_bypass_direct_send`.

**Fold:**
```
[RT:sec-verified] Send-monopoly needs ZERO scan changes for v9. `tests/sec_regression.rs::review03…`
walks `src/detect` via the recursive `collect_rs_files` (sec_regression.rs:384-395), so
`src/detect/authvuln/**` is covered automatically; `scan_detect_file` (sec_regression.rs:214-258)
control-extraction is not `is_harness`-gated, so the SEC-10 firing control belongs IN an `authvuln/`
file (a `#[cfg(test-bypass)] _authvuln_bypass_direct_send`) to prove grandchild coverage empirically.
The `.smtc/send-monopoly.yaml` `sources` stay `[detect,evo]` (2-entry cap; `detect` is a recursive
module scope). Reword REQUIREMENTS.md:42/SEC-10 from "extended to …" → "already covered by the
recursive detect scan; add an `authvuln/` firing control to prove it".
```

### ✅ (2) `retain_headers` additive is default-byte-unchanged — **VERIFIED SOUND / ACHIEVABLE**

**Claim (ROADMAP.md:33-37, AUTHVULN-02):** a feature-gated additive to `retain_headers` keeps `ACAO`/`ACAC`/
`Vary` under `authvuln`; the **default** RETAINED set is byte-unchanged; Set-Cookie already retained.

**HEAD evidence:** `fn retain_headers` (src/detect/harness.rs:1252-1266) holds a *function-local* `const
RETAINED: &[&str] = &["location","set-cookie","content-type","content-length"]` (line 1253). `set-cookie` is
indeed already retained (line 1253) → session-fixation/SameSite need no harness change. The fn is always-
compiled and is reused by every observation path incl. `replay_as_metered` (harness.rs:948), so the CORS
additive lands on all paths under `authvuln` (correct/intended).

**Risk (small, but the *proof* is subtle):** the additive must be `#[cfg]` on **the whole const** (two const
defs, `not(authvuln)` vs `authvuln`), not element-level, to keep default codegen identical. Critically, the
`nm` cfg-coverage gate (BUILD-17) will **NOT** catch a regression here — a function-local const is not a
distinct symbol — so the *behavior test* is the only real guard and must assert BOTH directions exactly.

**Fold:**
```
[RT:hdr] P53 `retain_headers` additive: gate the WHOLE const (`#[cfg(not(feature="authvuln"))]` 4-name
vs `#[cfg(feature="authvuln")]` 7-name), never element-cfg. The `nm` gate can't see a fn-local const,
so the AUTHVULN-02 behavior test is load-bearing: it MUST assert default keeps EXACTLY
{location,set-cookie,content-type,content-length} AND the `authvuln` build additionally keeps EXACTLY
{access-control-allow-origin,access-control-allow-credentials,vary} — both counted, both directions.
```

---

## MAJOR FINDINGS (fold before/at the named phase — else the build breaks mid-milestone)

### 🟠 MAJOR-A — `authvuln = ["inject"]` "dep:-free umbrella" **contradicts the oracle stack** (P53)

**Claim attacked:** AUTHVULN-01 / ROADMAP.md:16 / Standing-invariants call `authvuln` "a `dep:`-free umbrella
`= ["inject"]`". Yet ROADMAP.md:18-19 and SUMMARY.md:42-48 build the oracles from the **`base64`**, **`cookie`**,
and **`sha2`** crates.

**HEAD evidence:** In Cargo.toml, `base64` is `optional=true` and today activated *only* by `oast-interactsh`
(Cargo.toml:94,153); `sha2` is `optional=true` (Cargo.toml:93); **`cookie` is not a direct dependency at all**
— only `cookie_store 0.22`/`reqwest_cookie_store` pull it transitively (Cargo.toml:22,54). Under resolver-2 /
edition-2024 an optional crate is unusable (`use base64` / `use cookie` won't compile) unless a selected
feature carries its `dep:` activation. `inject = []` is genuinely dep-free (Cargo.toml:144) because v7 reused
only always-on crates — v9 does **not** (JWT needs `base64`; CSRF/session SameSite parsing wants `cookie`;
OAuth PKCE wants `sha2`). So `authvuln = ["inject"]` **cannot compile the oracles**, and the "dep:-free"
label is false. The zero-crypto `alg:none`/claim-tamper sub-oracle (P57 SC#5, ROADMAP.md:263-265) is *crypto*-
free but still needs `base64` → not dep-free.

**Risk:** executor writes `authvuln=["inject"]` at P53 per the spec, then P54 (`use cookie`) and P57
(`use base64`) fail to compile — a mid-milestone feature redefinition. (Default binary is unaffected: all four
crates are already in Cargo.lock, verified — so byte-unchanged/banned-class survive.)

**Fold:**
```
[RT:dep-graph] `authvuln` is NOT dep:-free — it activates already-LOCKED optional crates. Define
`authvuln = ["inject", "dep:base64", "dep:cookie", "dep:sha2"]` and ADD to Cargo.toml
`cookie = { version = "0.18.1", optional = true }` pinned to the locked version. All four (base64
0.22.1 / cookie 0.18.1 / sha2 0.10.9 / ring 0.17.14) are already in Cargo.lock, so the default
`-e no-dev` graph + Cargo.lock stay byte-unchanged and banned-class-clean (BUILD-17 survives).
Correct AUTHVULN-01/Overview wording: "no NEW crate in any graph (all pre-locked); optional edges
activated; default byte-unchanged" — drop "dep:-free umbrella". (If crate-free is truly desired,
hand-roll base64url + SameSite string-match and delete the crate names from SUMMARY §Stack — but
`ring` for weak-secret/alg-confusion is unavoidable, so `authvuln-jwt` still carries a `dep:ring`.)
```

### 🟠 MAJOR-B — `Locus::JsonBody` cfg-widening is a multi-file exhaustive-match change, not a one-liner (P53)

**Claim attacked:** ROADMAP.md:150-151 / AUTHVULN-02: "`inject_json`/`Locus::JsonBody` cfg is widened from
`proto` to `any(proto, authvuln)` — all wholly `#[cfg]`-gated, zero un-gated lines." Framed as a small edit.

**HEAD evidence:** `Locus::JsonBody` is `#[cfg(feature="proto")]` (candidate.rs:31). Widening the *variant* to
`any(proto,authvuln)` makes it present in an `authvuln`-but-not-`proto` build (`authvuln=[inject]`, proto OFF),
which forces **every `#[cfg(feature="proto")]` match arm** on it to widen too, or the match goes non-
exhaustive → compile error. The arms:
- candidate.rs:57 (`key()`), harness.rs:1090 (`build_request` — load-bearing), harness.rs inject_json family
  (443/474/502) + `inject_json_at_path` (1139), inject/mod.rs:35 (`param_name`, `inject`-gated → compiled in
  authvuln), xss.rs:96, idor.rs:326 + locus_value:1374 + rebuild_sibling_url:1418, test_detector.rs:73.
- Catch-all-safe (no change needed): nosqli.rs:210 (`_ =>`), header_injection.rs:402-403
  (`#[allow(unreachable_patterns)] _ =>`).
This is ~9 arms across 7 files. **Direct precedent:** v8 shipped-memory records the in-flight P51 build broke
on exactly this shape — "6 missing `Locus::XmlBody` match arms in idor/xss/test_detector/detect_integration".

**Risk:** an incomplete widening compiles the *default* and *proto* builds fine but fails the `authvuln`-only
build — caught only if CI actually builds the `authvuln`-alone feature set (BUILD-18 must, feature-unification
differs).

**Fold:**
```
[RT:locus] Simplest fix: define `authvuln = ["inject", "proto", …]` (bare `proto=[]` is dep-free,
Cargo.toml:134) so `Locus::JsonBody` is already present and NO match arm changes — sidestepping the
whole exhaustive-match blast radius. If instead widening to `any(proto,authvuln)` (leaner authvuln
graph), P53 MUST widen EVERY proto-gated JsonBody arm together: candidate.rs:57, harness.rs:1090 +
443/474/502 + 1139, inject/mod.rs:35, xss.rs:96, idor.rs:326/1374/1418, test_detector.rs:73 (nosqli/
header_injection are catch-all-safe), and CI MUST build the `authvuln`-ONLY (no-proto) feature set to
catch a missing arm. Either way `Locus::JsonBody` write-injection stays behind the destructive-method
gate via `inject_json` (harness.rs:443, method-gated) — do NOT route mass-assignment through
`inject_json_read*` (those skip gate-2, harness.rs:467).
```

### 🟠 MAJOR-C — Session-fixation login-reuse: `src/login.rs` does NOT expose pre/post session cookies (P55)

**Claim attacked:** ROADMAP.md:21-22 & Phase-55 SC#1 (ROADMAP.md:200-201) / SESSFIX-01: "reuses `src/login.rs`'s
pre-auth and post-auth `Set-Cookie` capture: if the session identifier is not rotated across authentication ⇒
Firm." Stated as fact in the Overview; only hedged as a plan-time `[RT:plan]` at SC#4 (ROADMAP.md:208-210).

**HEAD evidence:** `login::submit` (src/login.rs:65-97) returns **only `Ok(bool)`**. Captured `Set-Cookie`s are
merged into the **shared cookie jar** (login.rs:6-7, "Every `Set-Cookie` … is captured by the shared cookie
jar") — the function neither returns them nor separates the pre-auth cookie (from the login-page GET at
login.rs:68) from the post-auth cookie (from the POST at login.rs:93). There is no seam to read the session-id
*value* before vs after auth. A rotation oracle needs exactly that: `V0` (unauth) vs `V1` (post-login), compare.
The internal contradiction: SC#1/Overview assert the reuse as done, while SC#4 says "if a door is needed … the
table-stakes check still ships" — but the door is needed **for the table-stakes check itself**, so SC#4's
fallback is self-defeating.

**Risk:** P55 starts assuming a working reuse, discovers none, and either ships nothing (false-clean risk if it
degrades to `Unavailable` when the app IS vulnerable) or scrambles a seam mid-phase. Any new egress the seam
needs MUST live in `harness.rs` (the sanctioned sender) — a new send in `authvuln/` fails review03
(sec_regression.rs:255).

**Fold:**
```
[RT:sessfix] SESSFIX-01 table-stakes REQUIRES a new observation seam — `login.rs::submit` returns only
a bool and merges Set-Cookie into the shared jar (login.rs:6-7,65-97); it exposes neither pre- nor
post-auth session-cookie value. P55 delivers a cfg-gated seam: capture the session cookie value from
the identity's `OriginScopedJar` (or a login variant that returns the ordered Set-Cookie sequence)
BEFORE and AFTER auth, then diff. Any request the seam issues goes through `harness.rs` (login.rs is
outside the send-monopoly scope, but a new authvuln-side send would fail review03). Downgrade the
Overview/SC#1 wording from "reuses the shipped pre/post capture" to "adds a pre/post session-cookie
observation seam over the shipped login". This is NOT a Degraded-only variant — it gates the Firm case.
```

### 🟠 MAJOR-D — JWT `Locus::Header{authorization}` collides with the identity's own bearer; baseline-token access seam undelivered (P57)

**Claim attacked:** ROADMAP.md:241/247-251 / JWT-01: a "3-way differential over `Locus::Header{authorization}`
(valid baseline vs forged vs garbage-sig control)", with the forged-accepted-vs-garbage-rejected distinction
as "the core FP guard".

**HEAD evidence (two problems):**
1. **Injected header is shadowed by auto-auth.** `Locus::Header` builds `identity.client.get(url).header(name,
   payload)` (harness.rs:1104-1111) and then sends through `identity.auth_ctx.send()` (gate 7), which for a
   Bearer/OAuth2 identity in scope calls `rb.bearer_auth(token)` (src/auth.rs:258-267) — reqwest appends a
   *second* `Authorization` header (the real token). So the "forged" and "garbage-sig" probes may both carry
   the identity's *real* token → the garbage-sig control could be accepted → the core FP guard collapses
   (false negative or corrupted differential). Escape hatch exists: `Identity::anonymous()` /
   `AuthScope::none()` attaches nothing (auth.rs:170-174), and `inject_as` takes an explicit identity
   (harness.rs:340) — but the roadmap never specifies using it.
2. **No baseline-token accessor.** JWT-01 needs "a valid captured **baseline** token" to decode/tamper/re-sign,
   but the configured token is a private `Auth::Bearer(String)` / `oauth_token: Arc<RwLock<String>>`
   (auth.rs:53,199) with redacted `Debug` (SEC-02) and no getter. No phase delivers an in-process accessor for
   the oracle.

**Risk:** silent correctness failure of the flagship JWT family — the differential either never fires (real
token everywhere) or fires spuriously; and P57 cannot even obtain the baseline token to forge from.

**Fold:**
```
[RT:jwt-inject] P57 JWT differential MUST inject the baseline/forged/garbage tokens via an
auth-SUPPRESSED identity (`Identity::anonymous()` + `inject_as`, harness.rs:340) so `auth_ctx.send()`
does not append the identity's real bearer (auth.rs:258) and duplicate/shadow the injected
`Authorization` (harness.rs:1111). Verify at plan time that exactly one Authorization header leaves.
[RT:jwt-token] No phase delivers a way to READ the baseline token the oracle forges from — it is a
private, redacted `Auth::Bearer(String)`/`oauth_token` (auth.rs:53,199). P53/P57 add a cfg-gated
(`authvuln`) in-process accessor on `Identity`/`AuthContext` that hands the raw baseline token to the
oracle ONLY (never to any finding/log — SEC-02). Also note `Locus::Header` forces a GET
(harness.rs:1104-1111): a POST-only protected endpoint is untestable via this locus → honest
`Unavailable`/`NotObserved`, never false-clean.
```

---

## MINOR FINDINGS

### 🟡 MINOR-1 — `rule_for` lives at `src/detect/sarif.rs`, not `src/sarif.rs`
ROADMAP.md:22 and OUT-12/REQUIREMENTS.md:184-190 and SUMMARY.md:169 cite `sarif.rs::rule_for`; the file is
**`src/detect/sarif.rs`** (`fn rule_for` at src/detect/sarif.rs:64). The substantive claim (auto-derive rule
from `kind`+`cwe`, no sarif change) is **correct** (sarif.rs:64-77). Path-reference only.
```
[RT:path] Fix the file reference: `rule_for` is `src/detect/sarif.rs:64`, not `src/sarif.rs`. Same for
capability.rs (`src/capability.rs`, correct) — but note the honest-coverage HOOK the families use is
`src/detect/inject/coverage.rs::FamilyCoverage`, not a `capability.rs` type.
```

### 🟡 MINOR-2 — `Locus::Header` is GET-only (already folded into RT:jwt-token)
`Locus::Header` injects on "an otherwise-unmodified GET" (harness.rs:1104-1111). CORS is method-agnostic (fine
for a GET reflection probe); JWT against POST/PUT-only protected endpoints is out of reach → the family MUST
ceiling to honest `Unavailable`/`NotObserved`, never assume GET reachability. (Fold text carried in RT:jwt-token.)

### 🟡 MINOR-3 — `oauth2` is a non-optional default dep already
`oauth2 = { version="5.0", default-features=false }` is **non-optional** (Cargo.toml:45) — already in the
default graph. OAuth endpoint recognition (OAUTH-01) can use it without any feature/dep change; but confirm at
P56 that the `default-features=false` surface actually exposes the authorize-URL/`redirect_uri` parsing the
oracle needs (a client-only build may gate the types the roadmap wants). Low risk; verify at plan.

---

## Phase-ordering / dependency note
Risk-first ordering (P53 substrate → 54 CORS/CSRF → 55 sessfix → 56 OAuth → 57 JWT → 58 mass-assign → 59 close)
is sound. The real dependency hazard is **P53 under-delivering the substrate** the later phases assume:
MAJOR-A (feature def), MAJOR-B (`Locus::JsonBody` widening for P58), and the MAJOR-D baseline-token accessor
(for P57) are all P53-anchored. Land those in P53 and the additive-family plan holds; discover them at P54/P57/
P58 compile time and the milestone stalls. P55's login seam (MAJOR-C) is the one genuinely new door and should
be scoped explicitly, not left as a "reuse" assumption.

---
*Gate result: SHIP-WITH-CHANGES — fold RT:dep-graph, RT:locus, RT:sessfix, RT:jwt-inject, RT:jwt-token (+ the
verified RT:sec-verified, RT:hdr precision folds) into the roadmap, then execute.*
