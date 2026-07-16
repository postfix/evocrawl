# v5.0 Research — Sound black-box oracles for the widened relational-authz matrix (§13.3)

Researcher: AuthzOracleResearch · 2026-07-16 · scope: extend v4's owner/peer/anonymous BOLA
(`src/detect/idor.rs`) to the three new §13.3 relation classes — **cross-tenant isolation**,
**lower-privilege role (BFLA)**, and **stale/revoked/suspended lifecycle** — with per-relation
noise-subtraction controls, a generalized honesty contract, and a coverage-status label per
relation. Grounded in `docs/ideal_modern_dast_architecture_unified_evolutionary_v3.md`
§6.1/§6.2/§6.3, §13.2–13.8, §22.2, and the existing v4 code. No code changes — research only.

## Summary

v4 already ships the decisive machinery: **differential replay + noise-subtraction control +
enforcement witness + confidence-capping honesty contract**. Its `IdorDetector` runs owner
(positive control + fingerprint) → anonymous (public guard) → peer `others` (trial) with an
optional co-equal **userC** noise oracle, and — per the honesty contract at `idor.rs:411-422` —
emits `High/Firm` **only** when userC subtracted per-user noise *and* an `enforcement_witness`
proved object-level authz exists somewhere in the window; otherwise it caps at `Medium/Tentative`.

The v5 widening is **not a new engine**. Each new §13.3 row is the same experiment with (a) a
richer principal that carries `role_attributes` / `tenant_attributes` / `declared_relations`
(§6.2), (b) a **relation-specific matched control** that plays userC's noise-subtraction role for
that axis, and (c) an explicit **per-relation coverage-status** (§22.2) when its control is
absent. The invariant to preserve: *the relation being tested is the ONLY variable changed
between the trial actor and its control; everything else (resource, operation, per-user
personalization) is held constant or subtracted.* That is exactly what userC does for the peer
axis, generalized.

Two hard, spec-mandated constraints shape every oracle below:
1. **No baked-in policy** (§13.3, §13.7). "Admin can always access" and "same role must be
   denied" are FORBIDDEN assumptions. Absent an operator policy or a *strong generic boundary*
   (§13.7 item 3, e.g. private cross-tenant isolation), findings are
   `SUSPICIOUS_ACCESS_DIFFERENTIAL`, never a fabricated `POLICY_VIOLATION`.
2. **Honesty over coverage** (§3.7, §13.7 final para, §22.2). When the matched control cannot be
   sourced, the correct output is a capped-confidence differential **and** a coverage status like
   *"applicable but capability unavailable"* — NEVER "clean" / no-finding. This is the v4 userC
   rule, promoted to a per-relation requirement.

Recommended v5 ship set: **cross-tenant isolation (SHIP)** and **read-only lower-privilege BFLA
(SHIP, differential-only)**. **Lifecycle/revoked (DEFER-behind-operator-credential)** ships the
oracle but defaults to *not assessed* because forcing a genuine server-side revocation is not
reliably black-box. Delegated/shared, parent-member, resource-transfer, and a dedicated
admin-actor trial are **DEFERRED** (need operator-configured relations). All new reads draw from
the **same reserved `EnumBudget` partition** — no budget blowout, no new send plane.

---

## Findings (with sources)

### F1 — OWASP's relation taxonomy maps 1:1 onto the §13.3 rows
- **API1:2023 Broken Object Level Authorization (BOLA)** — the object axis (v4's peer/cross-object
  case); ID manipulation, CWE-639/CWE-285, detectability *Easy*, prevalence *Widespread*. [HIGH —
  OWASP API Security Top 10 2023, API1:2023]
- **API5:2023 Broken Function Level Authorization (BFLA)** — the role/function axis. "BFLA, often
  seen as a higher-level counterpart to BOLA… targets general API functions (e.g. deleting an
  account, changing system settings)" while BOLA targets specific data objects. Key black-box
  indicator: *"a lower-privilege user successfully executes a high-privilege function"* and the API
  returns `200 OK` where it should return `403/401`; note **inconsistent enforcement across
  endpoints** is itself the signal. CWE-285. [HIGH — OWASP API Security Top 10 2023, API5:2023]
- **API3:2023 Broken Object Property Level Authorization (BOPLA)** — a *field-level* refinement
  (mass assignment + excessive data exposure). Relevant to the oracle's "fields and nested objects
  disclosed" dimension (§13.6) but **out of scope** for v5's relation widening; noted so v5 does
  not accidentally conflate object access with property access. [HIGH — OWASP API3:2023]
- **OWASP Authorization Testing Automation Cheat Sheet** — authz testing = an *authorization
  matrix* of (Feature × Role [× Data]); each role is a **"Point Of View" (POV)** and the automated
  test replays each service under each POV, flagging responses whose allow/deny disagrees with the
  matrix. Black-box we lack the matrix and must *infer* it — the differential+control approach.
  [HIGH — OWASP cheat-sheet; carried from v4 F1]

### F2 — Cross-tenant is a "force multiplier"; the FP mode is the SAME as peer, plus global content
- Cross-tenant IDOR is "the most damaging class… a single authorization failure can expose data
  across all tenants"; unlike a horizontal (peer) IDOR that exposes one user, a multi-tenant IDOR
  can expose an entire organization "with a single malicious request." Root cause: the route
  validates authentication and the object id but **omits the tenant-ownership check**; the fix is
  "include the tenant ID from the authenticated user's session in all resource queries and validate
  it against the requested resource's tenant ID." [MEDIUM — multi-tenant SaaS security write-ups,
  2023–2024; corroborated across several sources]
- **Detection is known-hard for automated tools** precisely because it "requires understanding what
  data belongs to each tenant and actively attempting to cross those boundaries, which typically
  necessitates manual testing with multiple provisioned tenant accounts." → v5 MUST be given ≥2
  provisioned tenant principals; it cannot synthesize the tenant boundary itself. [MEDIUM — same]
- **Real CVE:** CVE-2024-38874 (TYPO3 `events2` ext, <8.3.8 / 9.x <9.0.6) — *missing access checks*
  in the management plugin yield an IDOR letting even unauthenticated users activate/delete events;
  the generic shape "missing tenant/ownership check on an object reference" is exactly the
  cross-tenant leak in a scoped app. [MEDIUM — NVD/secondary summary; CVE id verified via search,
  primary NVD page not read]
- **Dominant FP (carried, decisive):** the EvoCrawl paper §V-C — public/shared-resource
  misclassification is the #1 false positive (phpBB **374/385**, HotCRP **35/39** FPs). For
  cross-tenant this generalizes to **globally-shared content**: a shared product catalog,
  platform-wide announcements, or a template served identically to every tenant. So the public
  guard must be per-id AND the tenant-noise control must subtract per-tenant personalization. [HIGH
  — EvoCrawl NDSS-2025 §V-C, read verbatim in v4 `bola-enum.md`]
- **§13.7(3) exception:** "a strong generic security boundary, such as **private cross-tenant
  resource isolation**, when the application context supports it" is an accepted expected-*denial*
  source. → cross-tenant is the ONE new relation that MAY reach
  `SECURITY_BOUNDARY_VIOLATION_VALIDATED` without an operator policy (context permitting); peer and
  role generally cannot. [HIGH — spec §13.7]

### F3 — BFLA black-box oracle: `200` vs `403` under low-priv, with two mandatory guards
- Manual method (OWASP API5): log in as a lower-privilege user and send requests to endpoints /
  functions reserved for higher privilege (`POST /api/admin/deleteUser`, `/api/v1/users/export_all`),
  plus **HTTP-method tampering** (`PUT/DELETE/PATCH` on a `GET`/`POST`-only route) and endpoint
  guessing (`/admin`, `/api/v1/system`). Watch for unexpected `200 OK`. [HIGH — OWASP API5:2023]
- Automated method: **multi-role replay** — navigate as high-priv while a tool repeats each request
  with low-priv credentials, flagging where low-priv is NOT denied. This is **Autorize** (Burp):
  replays each request with low-privileged + unauthenticated contexts and classifies
  **Bypassed! / Enforced! / Is enforced???** via Enforcement Detectors (body regex, headers,
  content-length), supporting multiple low-priv users for role-diffing; explicitly warns
  "false positives/negatives are possible." **AuthMatrix** is the multi-role matrix variant.
  [HIGH — Autorize README + OWASP API5 tooling; carried from v4 F4]
- **PortSwigger Web Security Academy — Access control:** distinguishes *vertical* (low→high
  privilege, BFLA) from *horizontal* (peer) escalation; labs "Unprotected admin functionality",
  "User role controlled by request parameter", "URL-based / method-based access control can be
  circumvented". Confirmation = the restricted function's response is *retrieved/performed* under
  the wrong identity. [HIGH — PortSwigger Web Security Academy, Access control vulnerabilities]
- **AuthScope** (Zuo et al., CCS'17) — differential traffic analysis identifies the object/role
  field, then substitutes it across accounts to check authorization: the field-substitution model.
  [HIGH — carried from v4 F5]

### F4 — Lifecycle/revoked: a well-known, under-tested class; forcing revocation is the hard part
- The defining weakness is **CWE-613 Insufficient/Improper Session Expiration** (and improper
  invalidation): a formerly-valid credential still grants access after logout / password change /
  account disable. OWASP Session Management guidance: sessions MUST be invalidated *server-side* on
  logout, password change, and other security-critical account events — "simply deleting the token
  client-side is insufficient." [HIGH — MITRE CWE-613; OWASP Session Management Cheat Sheet]
- **The JWT statelessness trap makes this common:** a stateless JWT "cannot be directly invalidated
  by the server before its embedded `exp`"; if not backed by a denylist / `jti` / token-versioning
  / short-lived-access+revocable-refresh design, a token "remains cryptographically valid… until
  its natural expiration" regardless of logout or account disable. [HIGH — OWASP + multiple 2024
  JWT-revocation write-ups]
- **Real CVE:** CVE-2024-2260 (`zenml-io/zenml`) — JWT auth tokens **not invalidated on logout**;
  an attacker reusing a victim's token bypasses authentication. Generic pattern for the oracle:
  re-use of a should-be-dead credential still returns the protected object. [MEDIUM — NVD entry;
  primary page not read]. A second widely-reported pattern (JWT issued with no `jti`, valid its
  full lifetime regardless of logout/password/disable) matches the Grav-API-plugin advisory
  reported by search as CVE-2026-61452 — **id unverified against NVD; treat as illustrative**.
  [LOW — search-reported, not independently confirmed]
- **Black-box limit:** to test revocation you need a credential that the server *actually* considers
  dead. A scanner can *log out* (or drop the client cookie), but that only proves anything if the
  server enforces invalidation — and "logout that only clears the client cookie" is itself the bug
  class, so the scanner cannot assume its own logout took effect. **Password-change / admin-disable
  are operator effects.** → genuinely-revoked credentials are largely **operator-supplied**, not
  scanner-synthesizable. This drives the DEFER-behind-operator-credential recommendation (§Minimal
  matrix). [HIGH — reasoning from OWASP session semantics; the "logout may be a no-op" case is the
  vulnerability itself]

### F5 — Why "admin always allowed" / "same role must be denied" are UNSOUND (§13.3, reasoned)
- **"Admin can always access" → false negatives + fabricated policy.** (a) Some apps *deny* admins
  access to private user content by design (separation of duties / privacy — a billing admin cannot
  read message bodies). (b) "Admin" is often **tenant-scoped**: a tenant admin is not a platform
  admin, so assuming admin-access masks a real *cross-tenant admin* leak. (c) It asserts an
  expected-*access* policy with zero evidence, so a genuinely over-reaching admin is never flagged.
  §13.7 requires expected behavior to come from a normative source; assuming admin-always fabricates
  one. → v5 treats a supplied admin identity as *just another role principal*; admin access is a
  finding candidate, not an auto-pass.
- **"Same role must be denied" → false positives (the phpBB FP).** (a) Legitimately **shared**
  resources exist (collaboration docs, shared workspaces, public objects); a same-role peer SHOULD
  reach a shared doc — flagging it is exactly the paper's dominant FP. (b) Role is not the only
  authz axis: object-level ownership and explicit grants override role. (c) It asserts an
  expected-*denial* policy with no evidence → FPs. → the boundary is *inferred* from the
  differential + controls, and when normative intent is unknown the scanner emits a
  `SUSPICIOUS_ACCESS_DIFFERENTIAL` with full evidence and "MUST NOT fabricate an intended policy"
  (§13.7 final para). [HIGH — spec §13.3/§13.7, reasoned; consistent with OWASP "deny by default is
  a *design* rule, not a *test* oracle"]

### F6 — The v4 substrate already generalizes; only the identity model and control-selection change
- `Identity {label, client, auth_ctx}` (`harness.rs:29`) carries **no** role/tenant/relation attrs
  today. §6.2 `Principal {role_attributes, tenant_attributes, declared_relations}` and §6.3
  `ActorStateOverlay {tenant_relation, resource_relations}` are the shape v5 needs. Minimal add: a
  small `RelationAttrs { role: Option<RoleClass>, tenant: Option<TenantId>, lifecycle: Lifecycle }`
  tag on `Identity` (or a parallel `Vec<(Arc<Identity>, RelationAttrs)>` in the detector) —
  **data only, no new send path.** [HIGH — code read + spec §6.2/§6.3]
- Every read still flows through `Harness::replay_as_metered(identity, cand, &enum_budget)`
  (`harness.rs:623`) — the same five gates (scope→method→destructive→budget→rate) and the same
  reserved `EnumBudget` partition (`harness.rs:227`, RT:MAJOR-1). Send-monopoly is untouched. [HIGH
  — code read]
- Reusable analytic pieces: `similarity`/`normalize`/`SIMILARITY_THRESHOLD`/`FIRM_THRESHOLD`,
  `is_enforcement_signal` (401/403/deny-keyword), the `reader_absent` sentinel + `looks_absent`
  soft-404 template, `all_mutually_similar` generic-template guard, the per-id anonymous public
  guard, and the `seen` dedup — all apply unchanged to the new relations. [HIGH — `idor.rs`]

---

## Per-relation oracle logic

Shared skeleton (mirrors §13.5 `execute_authorization_experiment` and v4 `cross_object_pass`):
`owner` creates/binds a fresh resource → `owner_fingerprint` (positive control; assert 2xx) →
per-id **anonymous** read (public guard) + `reader_absent` **sentinel** (soft-404 template) +
**generic-template** guard → for each trial actor: read the object, then apply the
**relation-specific matched control**, then the enforcement-witness + honesty gate.

### 1. Cross-tenant isolation (same role, different tenant)

Principals: `owner` in tenant **A** (positive control + fingerprint); `trialB` = same-role user in
tenant **B** (trial); `ctrlB2` = a *second* same-role tenant-B (or tenant-C) user = the
**tenant-noise control** (userC generalized to the tenant axis); `anonymous` (public guard).

Oracle (per bound/enumerated resource that provably belongs to tenant A):
1. `owner` reads it → 2xx + `f_A = normalize(body)` (positive control). Skip if not 2xx.
2. **Public guard (per id):** `anonymous` (and, if desired, `trialB` anon-of-tenant) ≈ owner ⇒
   PUBLIC → skip. (`similarity(f_A, anon) ≥ τ`.)
3. **Soft-404 / generic-template guards:** `trialB`'s read must be a *present, distinct* 2xx
   (`!looks_absent`, and not part of an `all_mutually_similar` template block). Otherwise ABSENT /
   template → skip.
4. **Leak signal:** `trialB` reads it and `similarity(f_A, f_B_read) ≥ τ` — tenant B obtained
   tenant A's object.
5. **Tenant noise-subtraction (the matched control):** `ctrlB2` reads the SAME resource. If
   `similarity(f_A, f_ctrl) ≥ τ` too, the object is **globally shared / per-tenant-identical
   content** (shared catalog, template), NOT a tenant-A private leak → suppress (the §V-C FP,
   tenant-generalized). A real leak requires `ctrlB2` to NOT see A's object
   (`similarity(f_A, f_ctrl) < τ`) — i.e. isolation IS enforced against a co-positioned non-owner
   but bypassed for `trialB`, OR (stronger) `trialB` sees A-specific identifying content that
   `ctrlB2`'s own tenant-B object does not.
6. **Enforcement witness:** ≥1 `is_enforcement_signal` (401/403/deny-keyword) somewhere in the
   window proves tenant/object authz exists and is *inconsistently* applied.

Finding class (§13.7): cross-tenant is the one new relation eligible for
`SECURITY_BOUNDARY_VIOLATION_VALIDATED` **without** an operator policy, via §13.7(3) "private
cross-tenant resource isolation… when the application context supports it" — gated on the honesty
contract below. Otherwise `SUSPICIOUS_ACCESS_DIFFERENTIAL`.

**FP-avoidance / noise-subtraction:** (a) per-id anonymous public guard; (b) `ctrlB2` tenant-noise
control subtracts per-tenant personalization AND catches globally-shared content — the tenant
analog of userC; (c) generic-template + soft-404 guards; (d) fingerprint-distinctness (owner's
object must differ from `trialB`'s own tenant-B object, else the endpoint is id-ignored /
session-scoped → skip, v4 guard); (e) enforcement witness.

### 2. Lower-privilege role / BFLA (read-only, differential-only in v5)

Principals: `owner`/high-context creator (positive control + fingerprint); `trialLow` = a
lower-privilege same-tenant user (trial); `ctrlLow2` = a *second* low-priv user = role-noise
control; `anonymous`.

Oracle (per higher-privilege object or GET-function):
1. `owner`/high-priv reads it → 2xx + fingerprint (positive control that the resource/function
   exists and is meaningful).
2. Public + soft-404 + generic-template guards as above.
3. **Access signal:** `trialLow` gets a `2xx` (not `403/401`, not soft-404, not template) whose
   content matches the higher-priv view (`similarity ≥ τ`) — the low-priv role performed/retrieved
   a higher-priv read.
4. **Role-restriction witness (mandatory — the FP guard):** the low-priv role must be **denied
   somewhere** — ≥1 `is_enforcement_signal` for `trialLow` on a sibling function/object in the
   window. This proves the app *does* restrict this role, so an access on the target is
   *inconsistent enforcement*, not an open-by-design endpoint. Without it, the endpoint is likely
   legitimately open to the role → downgrade/suppress.
5. **Role-noise control:** `ctrlLow2` confirms the access is *role-general* (both low-priv users
   get it) vs a per-user grant; and its content diff subtracts per-user personalization exactly as
   userC does.

Finding class: **no generic boundary exists for role** (unlike cross-tenant), so absent operator
policy the result is `SUSPICIOUS_ACCESS_DIFFERENTIAL`, never `POLICY_VIOLATION`. With an
operator-declared role policy it can reach `POLICY_VIOLATION_VALIDATED`.

**What distinguishes a real gap from a legitimately-open endpoint:** the **role-restriction
witness** (step 4) — an endpoint open to everyone is not a BFLA; a role that is denied elsewhere
but allowed here is. This is the direct analog of v4's `enforcement_witness`, applied to the role
axis. **Do NOT assume** admin-always or same-role-denied (F5).

**Scope note (v5):** ship the **read-only / GET-function** BFLA variant only. Mutating BFLA
(`POST/PUT/DELETE` admin actions, HTTP-method-tampering) is blocked by the send-monopoly method
gate unless `allow_destructive` and needs a cleanup obligation → **operator-approved destructive
mode, DEFERRED** (see Minimal matrix).

### 3. Lifecycle (stale / revoked / suspended)

Principals: same `principal_id` in two `SessionGeneration`s (§6.2): **G1** = a freshly-validated
session (positive control — proves the account *can* access); **G2** = the revoked/stale session
(trial). `anonymous` and a known-protected endpoint as the **revocation-took-effect control**.

Oracle:
1. **Establish G1** (valid session) → read the protected object → 2xx + fingerprint (positive
   control). If G1 cannot even access, the trial is moot → `INCONCLUSIVE`.
2. **Obtain the revoked G2.** Black-box options, in order of soundness:
   - *Operator-supplied revoked token/cookie* (password-changed / admin-disabled / server-side
     logged-out account). **Most sound; the recommended path.**
   - *Scanner logout then reuse the pre-logout credential* — ONLY valid if step 3's control proves
     the logout actually took server-side effect.
3. **Revocation-took-effect control (mandatory).** After revocation, G2 hits a *known-protected,
   auth-required* endpoint (e.g. the account/profile endpoint that denied `anonymous`). If G2 is
   NOT denied there, revocation **did not take effect / was never applied** → the whole trial is
   `INCONCLUSIVE` (or "capability unavailable"), NOT a finding. This is the matched control that
   isolates the lifecycle variable: it separates "server ignores revocation" (the target signal)
   from "we never actually revoked anything."
4. **Stale-access signal:** G2 still reads the protected object with `similarity(G1, G2) ≥ τ`
   after the control confirms other protections now deny G2 → **revocation-not-enforced**
   (CWE-613). Compare against G1's fingerprint (same principal, so per-user noise is already
   controlled — G1 *is* the noise control here).

Finding class: `POLICY_VIOLATION_VALIDATED` / `SECURITY_BOUNDARY_VIOLATION_VALIDATED` only with the
took-effect control satisfied; else `INCONCLUSIVE`.

**Honesty (hard):** if a genuinely-revoked credential cannot be sourced, the lifecycle relation is
reported **"requires revoked-actor credential / not assessed"** (coverage: *applicable but
capability unavailable*), **never** "clean" or "no finding." Absence of test ≠ absence of bug.

---

## Honesty contract — generalized (HARD requirement)

v4's rule (`idor.rs:411-422`): `High/Firm` requires `high_qualified` (userC noise-subtraction
confirmed) **AND** `enforcement_witness`; otherwise cap `Medium/Tentative`, and the evidence string
records *"no userC — personalization NOT excluded (capped Medium/Tentative)"*.

**Generalization:** every relation trial declares a **required control set**; confidence is capped
and a **per-relation coverage status (§22.2)** is emitted whenever a required control is absent.

| Relation | Positive control | Matched noise/isolation control | Enforcement/took-effect witness | If control ABSENT → |
|---|---|---|---|---|
| Peer (v4) | owner 2xx + fingerprint | `userC` (co-equal 3rd user) | per-object 401/403/deny-kw in window | cap Medium/Tentative; note "personalization not excluded" |
| Cross-tenant | owner (tenant A) 2xx + fingerprint | `ctrlB2` (2nd same-role tenant B/C) | per-object enforcement witness | cap Medium/Tentative; coverage *"tested but inconclusive"*; **no tenant-B principal** → *"applicable but capability unavailable"* |
| Role / BFLA | high-context 2xx + fingerprint | `ctrlLow2` (2nd low-priv user) | **role-restriction witness** (low-priv denied elsewhere) | no witness → downgrade/suppress (likely open-by-design); **no low-priv principal** → *"capability unavailable"* |
| Lifecycle | G1 (valid session) 2xx + fingerprint | G1 itself (same principal) | **revocation-took-effect** control | no revoked credential → *"requires revoked-actor credential / not assessed"* — NEVER clean |

**Confidence-capping rule (uniform):**
- `High` + (`Firm` iff `similarity ≥ FIRM_THRESHOLD`) ⟺ matched control confirmed the relation is
  isolated for the control **AND** the enforcement/took-effect witness fired.
- Any required control missing ⟹ cap at `Medium/Tentative` and attach the coverage status; for
  lifecycle without a revoked credential the trial is not run and is reported *not assessed*.
- No operator policy and no generic boundary (role, peer) ⟹ `SUSPICIOUS_ACCESS_DIFFERENTIAL`, never
  a fabricated `POLICY_VIOLATION` (§13.7).

Every finding and every *non-finding* MUST carry its per-relation coverage label (§22.2 spirit,
§22 requirement) — this is the "§22 spirit" hard requirement: silence about a relation is a bug.

---

## Preconditions table (§13.2 / §13.5)

| Precondition | Peer (v4) | Cross-tenant | Role/BFLA (read) | Lifecycle |
|---|---|---|---|---|
| Verified principals | owner + 1 peer (+ anon) | owner(A) + trial(B) same role **+ ctrl(B/C)** | high-ctx + low-priv **+ 2nd low-priv** | same principal, 2 session generations |
| Anonymous control | yes | yes | yes | yes (+ known-protected endpoint) |
| Replayable operation | GET (v4) | GET | GET / GET-function | GET |
| Validated resource binding / factory | bind existing (default) | bind existing tenant-A resource; **fresh via factory preferred** | bind existing higher-priv object | bind existing protected object |
| Stable resource fingerprint | `normalize`+`similarity` | same | same | same |
| Positive control | owner 2xx | owner(A) 2xx | high-ctx 2xx | **G1 valid session** 2xx |
| Relation classification | peer | tenant relation | role rank | lifecycle state |
| Expected-policy source | operator or none | operator OR **§13.7(3) generic boundary** | operator or none | operator or none |
| Cleanup / non-mutating | GET-only (no cleanup) | GET-only; factory create ⇒ cleanup obligation | GET-only | GET-only |
| **Negative control** | nonexistent/random id sentinel | sentinel (`SENTINEL_OFFSET`) | sentinel | sentinel + revocation-took-effect |
| **Black-box automatable?** | yes (given identities) | yes (given ≥2 tenant principals) | yes (given low-priv principal) | **partial** — needs operator-revoked credential |
| **Operator-configured?** | credentials only | ≥2 tenant accounts | ≥1 low-priv account | **revoked credential (required)** |

**Fresh vs existing resources (§13.2):** scanner-created fresh resources are preferred (ownership,
tenant, lifecycle, cleanup, contamination all known), but creation is a `POST` → blocked by the
method gate unless `allow_destructive` + a cleanup obligation. So **v5 default = bind-existing,
GET-only** (v4 behavior, reuses owner's legitimate 2xx as the positive control); the resource
factory is an **operator-approved destructive mode**. This is the realistic
automatable-vs-configured line.

---

## Recommended MINIMAL v5 relation set (ship vs defer)

**SHIP:**
- **Cross-tenant isolation** — highest value ("force multiplier", F2) and *cheapest sound*
  extension: it is v4's peer oracle with the trial actor tagged `tenant=B` and the userC control
  re-cast as a same-role tenant-B/C noise control. Reuses `similarity`/`normalize`, the public /
  soft-404 / generic-template guards, `enforcement_witness`, the `EnumBudget`, and the honesty gate
  verbatim. Only additions: tenant tags on `Identity`, a resource→tenant-A binding check, and the
  §13.7(3) generic-boundary finding path. **Sound, cheap, high-impact.**
- **Read-only lower-privilege BFLA (differential-only)** — the peer oracle with the trial tagged
  `role=low` and the enforcement witness re-cast as a **role-restriction witness**. GET / GET-only
  functions, so it inherits the read-only default and the method gate; no cleanup. Emits
  `SUSPICIOUS_ACCESS_DIFFERENTIAL` (no baked policy). Reuses everything. **Sound within the
  GET-only scope.**

**DEFER (with reasons):**
- **Lifecycle / revoked** — ship the *oracle* but **default to "not assessed"**: forcing a genuine
  server-side revocation is not reliably black-box (logout may be a client-only no-op — itself the
  bug; password-change/disable are operator effects). Enable only with an **operator-supplied
  revoked credential**, guarded by the revocation-took-effect control. Honest default coverage:
  *"applicable but capability unavailable — requires revoked-actor credential."*
- **Mutating BFLA (function-level, `POST/PUT/DELETE`, method-tampering)** — blocked by the
  send-monopoly method gate without `allow_destructive`; needs cleanup + side-effect validation
  (§13.6/§13.8). Operator-approved destructive mode only.
- **Delegated/shared, parent-member vs outsider, resource-lifecycle transfer/publication** — need
  operator-configured sharing relations / lifecycle transitions the scanner cannot synthesize
  black-box. Defer.
- **Dedicated admin/privileged-actor trial** — §13.3 forbids "admin always access", so a supplied
  admin is just another role principal handled by the BFLA path; a *separate* admin oracle adds no
  sound signal in v5. Defer.

## Budget fit (v4 reserved `EnumBudget`, no blowout)

- **One partition for all relations.** Every new read draws from the **same** reserved `EnumBudget`
  (`harness.rs:227`) via `replay_as_metered` — the RT:MAJOR-1 non-starving guarantee holds and no
  new send plane is introduced. Cross-tenant and BFLA reads never deduct from the shared detect
  budget.
- **Fetch-once, classify-against-all-relations.** Enumerate the sibling window **once** per
  identity and reuse those `HarnessResult`s across every relation classifier — do NOT re-enumerate
  per relation. Reads scale as `|identities| × |W|`, where `|identities|` grows by a *small
  constant* per shipped relation (cross-tenant: +trialB +ctrlB2; BFLA: +trialLow +ctrlLow2), not
  multiplicatively.
- **Cap the trial-actor set.** One representative identity per relation class (plus its one
  control) — refuse a cartesian tenant×role explosion. With v4 defaults (`window=5`, `max=10`) and
  ~4 extra identities, worst case ≈ `(3+4) × 10 = 70` gated GETs/candidate, all budget-metered and
  rate-paced (CRAWL-05), vs v4's ~30. Keep `reserved_budget` sized for it; a small default increase
  (e.g. 1.5–2×) absorbs the new identities without touching the shared pool.
- Lifecycle adds only a handful of reads per candidate (G1 + G2 + 1 took-effect control) and is off
  by default, so it contributes ~0 to the steady-state budget.

---

## Integration points (real files/symbols)

- **`src/detect/harness.rs`** — add a `RelationAttrs { role, tenant, lifecycle }` field to
  `Identity` (or carry it alongside in the detector) per §6.2/§6.3. **No** change to
  `replay_as_metered`, the gate chain, or `EnumBudget` — send-monopoly untouched.
- **`src/detect/idor.rs`** — extend `IdorDetector`:
  - generalize `with_cross_object`'s `user_c` into a per-relation control map (or add
    `with_relations(trials: Vec<(Arc<Identity>, RelationAttrs, Option<Arc<Identity>>/*control*/)>)`);
  - in `cross_object_pass`, after the per-id reads, run the relation classifiers (cross-tenant,
    BFLA) reusing `reads`, `reader_absent`, `looks_absent`, `all_mutually_similar`,
    `is_enforcement_signal`, `similarity`, the `seen` dedup, and the honesty gate at 411-422 —
    generalized so the "matched control confirmed + witness fired" test is per relation;
  - emit a per-relation coverage status alongside each `Finding` / non-finding.
  - lifecycle is a separate small pass (two session generations of one principal) gated on an
    operator-supplied revoked credential.
- **`src/main.rs` / `src/cli.rs`** — thread new principals: `--idor-auth-*-tenant-b`,
  `--idor-auth-*-low`, optional control identities, and `--idor-revoked-token/-cookie`;
  tag each with `RelationAttrs`. Reuse `build_scan_identity`.

## Pitfalls & risks

- **Tenant-noise control is as essential as userC.** Without `ctrlB2`, globally-shared content
  (catalogs, templates) reads as a cross-tenant leak — the §V-C FP, tenant-scaled. Cap
  Medium/Tentative and label coverage when it is absent.
- **BFLA open-by-design FP.** An endpoint open to everyone is not a gap. The role-restriction
  witness is mandatory; without it, suppress. Never bake "same role denied."
- **Lifecycle logout-is-a-no-op trap.** The scanner's own logout may not take server-side effect —
  that IS the bug class. The took-effect control is what prevents reporting "revocation broken" when
  in fact nothing was revoked; without a verified revoked credential, report *not assessed*.
- **Identity explosion vs budget.** Keep one trial + one control per relation; fetch-once /
  classify-against-all; single `EnumBudget`. A cartesian tenant×role×lifecycle matrix would blow
  the partition.
- **Determinism (EVO-03).** Iterate identities and the sibling window in sorted order (v4 already
  does); the new relation classifiers must not let HashMap iteration order leak into finding order.
- **CVE id hygiene.** CVE-2024-38874 and CVE-2024-2260 are search-surfaced; the Grav/`CVE-2026-…`
  id is unverified. Cite the *pattern* (missing-tenant-check; token-valid-after-logout) with
  confidence, the specific ids at MEDIUM/LOW until NVD-confirmed.

## Open questions

1. **Tenant control provisioning:** require a 2nd tenant-B (or a tenant-C) co-role identity as a
   first-class CLI concept, or accept capped confidence + coverage label when only one tenant-B
   principal is supplied? (Recommend: control optional but strongly encouraged; honesty rule
   handles its absence.)
2. **§13.7(3) generic-boundary gate:** what "application context supports it" test justifies
   auto-`SECURITY_BOUNDARY_VIOLATION_VALIDATED` for cross-tenant without operator policy? (Suggest:
   evidence the app is multi-tenant — distinct tenant namespaces/subdomains/ids observed — plus the
   full control set satisfied.)
3. **Lifecycle sourcing:** is an operator-supplied revoked token the only sound path, or is
   "re-login → obtain fresh session → operator invalidates the old one out-of-band" worth a guided
   workflow? (Recommend operator-supplied credential for v5; guided flow later.)
4. **Role ranking black-box:** how does v5 learn which role is "lower" without a policy? (Suggest:
   operator-declared role order; absent that, treat any inter-role differential symmetrically as a
   suspicious differential and let the enforcement witness decide direction.)
5. **BFLA object vs function:** v5 ships object/GET-function BFLA; is method-tampering
   (GET→PUT/DELETE) worth a read-only *probe* (send the method, expect a denial) under
   `allow_destructive` only? (Defer; destructive.)
