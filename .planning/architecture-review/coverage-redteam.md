# Coverage & Detection-Semantics Red-Team

**Target:** `docs/ideal_modern_dast_architecture_unified_evolutionary_v3.md` (v3, 2385 lines)
**Reviewer:** CoverageRedTeam (independent, second pass — not the authors' internal REV-01..28)
**Scope of attack:** COMPLETENESS + correctness of vuln-class coverage (§17/§13/§14/§16), oracle soundness black-box, the fresh-resource IDOR contradiction, and coverage/reporting honesty (§22/§18).
**Method:** Enumerated the standard DAST surface (OWASP Top 10 2021 + OWASP API Top 10 2023 + WSTG active classes), mapped each to a §17 family, then stress-tested the oracle and the locked EvoCrawl constraints (single-static-musl default, black-box, send-monopoly, non-destructive default). Grounded against real code: `src/detect/idor.rs`, `src/detect/harness.rs`.

---

## Verdict

**CONDITIONAL — adopt the reconstruction + reporting spine; DO NOT adopt the "all DAST vulns" framing or §17 as written.**

The architecture's coverage claim ("cover ALL vulnerability classes findable by DAST") is **structurally unearned**. Three independent facts converge:

1. **§17 is non-normative** — it opens *"The runtime **may** implement campaign families for:"* (line 1872). It is a wishlist, not a contract.
2. **§24 (acceptance criteria, 32 items) mandates ZERO injection/XSS/SSRF/traversal/smuggling family.** Only #11/#12 touch IDOR/BOLA. An implementation with **no injection detector, no XSS detector, no SSRF detector** is fully architecture-conformant. So "conformant" and "covers all DAST vulns" are disjoint.
3. **The whole out-of-band surface (SSRF, blind SQLi/cmd, OOB XXE, RFI) depends on OAST, which has no architectural specification** — OAST appears only as a box in the §4 diagram (line 243) and as feedback/oracle *tokens* (§14.8, §15.1). No section defines the collaborator server, its scope model, its ownership, or its deployment — and an OAST collaborator is an **external network service** that contradicts the locked single-static self-contained deployment.

The reporting model (§22.2 statuses, REV-18) is honest and is the doc's best coverage feature — but it is **not wired to vuln classes** (§22.1 dimensions are reconstruction-centric; only one bullet, "campaign applicability and execution," covers all of active testing). A report can therefore show rich reconstruction coverage while saying almost nothing per CWE, and never trip an over-claim.

The strongest, most-buildable, most-shipped-consistent part is **§13 authorization/BOLA** — but even it carries a real contradiction: its **preferred** path (scanner-created fresh resource, §13.2/§13.5) is a `Reversible write` effect (§19.1, default *Controlled*), i.e. **off by default** under the non-destructive-default constraint, and is often **unreachable black-box** (no self-service create op for the actor/tenant). The shipped detector (`idor.rs`) is GET-only verbatim differential replay and does **not** create resources — adopting §13.5's create-centric core experiment would regress the actual product toward a write-dependent design.

---

## Gap titles (BLOCKER / MAJOR)

- **BLOCKER-1** — OAST is load-bearing for ~5 vuln families but architecturally unspecified, and contradicts the single-static self-contained deployment constraint.
- **BLOCKER-2** — "Covers all DAST vulns" is unearned: §17 is `may`-permissive and §24 conformance mandates no injection/XSS/SSRF family. Nothing in the architecture forces coverage of the classes the claim promises.
- **BLOCKER-3** — Injection is one undifferentiated §17 bullet with no per-class oracle. SQLi/NoSQLi/cmd/LDAP/**SSTI** collapsed into "server-side injection and interpreter boundaries"; SSTI is not even named; blind variants have only a down-weighted timing oracle.
- **MAJOR-4** — §13 fresh-resource preference contradicts non-destructive-default (create = `Reversible write`, off by default) and overstates black-box reachability of a create/factory op; diverges from the shipped GET-only `idor.rs`.
- **MAJOR-5** — Deserialization / XXE oracle is "safe canaries," which proves *parser-reached*, not *exploitable*. Reporting these as "tested" is an over-claim; both real oracles (OOB, gadget) are OAST- or destructive-gated and off by default.
- **MAJOR-6** — §22 has no vuln-class → coverage-status matrix. Reporting cannot honestly answer "which CWEs did you actually test?"; the coverage model under-specifies exactly where the "all vulns" claim would mislead.
- **MAJOR-7** — Whole families are default-disabled (§17 line 1899, §19.1): request smuggling/desync, races, resource-intensive (GraphQL depth/batching DoS, rate-limit/anti-automation). The *default* scan covers a much smaller set than "all DAST," and no single place states default-on vs default-off per family.
- **MAJOR-8** — CSRF oracle is self-contradictory with the engine's own rebinding rule (§13.4 preserves anti-CSRF tokens; CSRF testing requires *dropping* them) and black-box CSRF has no sound oracle defined (token-absence ≠ vuln).
- **MAJOR-9** — Absent/implied-only classes: open redirect, JWT alg/none & OAuth-flow abuse, mass-assignment write-oracle, component/version→CVE inventory (A06), API10 unsafe-upstream-consumption, secret-in-JS exposure. Each is either unnamed or folded into a vague bullet with no oracle.

---

## Coverage matrix

Status key: **COVERED** = named as a first-class family *and* a sound black-box oracle is identifiable *and* buildable under the locked constraints. **PARTIAL** = named but bundled/vague, or oracle weak/OAST-dependent, or default-disabled. **MISSING** = absent or only implied.

### OWASP Top 10 2021

| Class | §-mapping | Status | Evidence / gap |
|---|---|---|---|
| A01 Broken Access Control | §13 (whole), §17 "authorization, field-level, IDOR/BOLA, tenant" (1881); oracle §15.1 "authorization differential" | **COVERED** | Strongest area. Relational matrix §13.3, oracle §13.6 sound (status alone rejected, §24#12). Caveat: fresh-resource core (MAJOR-4). |
| A02 Cryptographic Failures | §17 "information exposure … passive checks" (1885) | **PARTIAL** | Mostly out of black-box DAST scope; only sensitive-data-in-response is reachable, and it is one vague passive bullet. Weak TLS/cipher, secret-in-JS not enumerated (MAJOR-9). |
| A03 Injection | §17 "server-side injection and interpreter boundaries" (1874); XSS (1875) | **PARTIAL** | XSS first-class (COVERED). SQLi/NoSQLi/cmd/LDAP/**SSTI** are ONE bullet, no per-class oracle; SSTI unnamed; blind = timing only (BLOCKER-3). |
| A04 Insecure Design | §14 invariants, §17 "business workflows and state-machine" (1883) | **PARTIAL** | Requires operator-declared invariants; §14.2 makes observed behavior *descriptive only*, so with no operator input there is no oracle. |
| A05 Security Misconfiguration | §17 "platform configuration … passive"; CORS (1880) | **PARTIAL** | CORS named; clickjacking/security-headers/verbose-errors folded into "passive checks," no explicit header-policy oracle. |
| A06 Vulnerable & Outdated Components | — | **MISSING** | No component/version fingerprint → CVE. Not in §22.1 coverage dimensions. Standard scanners do this passively. |
| A07 Identification & Auth Failures | §17 "authentication, session, CSRF" (1880) | **PARTIAL** | Named but not decomposed: weak-creds/brute (anti-automation is availability-impacting → disabled §17 1899), session fixation, JWT alg/none, OAuth flow abuse — none has an oracle (MAJOR-9). |
| A08 Software & Data Integrity (deser) | §17 "XML/parser/deserialization … safe canaries" (1877) | **PARTIAL** | Oracle = "safe canaries" = parser-reached, not exploitable; real oracle OAST/gadget, disabled by default (MAJOR-5). |
| A09 Logging & Monitoring | — | **N/A** | Correctly out of black-box scope. Not a gap. |
| A10 SSRF | §17 "SSRF and outbound destination control" (1876); OAST tokens §14.8/§15.1 | **PARTIAL** | Named first-class BUT the only sound oracle (OAST callback) is architecturally unspecified + contradicts deployment constraint (BLOCKER-1). Timing/response-diff fallback is unreliable for blind SSRF. |

### OWASP API Security Top 10 2023

| Class | §-mapping | Status | Evidence / gap |
|---|---|---|---|
| API1 BOLA | §13 | **COVERED** | See A01. |
| API2 Broken Authentication | §17 auth/session (1880) | **PARTIAL** | Same as A07 — named, no oracle decomposition. |
| API3 Broken Object Property Level Auth (mass-assign + excessive data) | §13.6 "fields and nested objects disclosed"; §15.1 "protected-field mutation" | **PARTIAL** | Excessive-data-exposure COVERED via §13.6 read oracle. **Mass-assignment** needs a WRITE + protected-field oracle → `Reversible write`, off by default; not called out as its own family (MAJOR-9). |
| API4 Unrestricted Resource Consumption | §17 "unbounded complexity" (1899) | **PARTIAL/MISSING** | Explicitly disabled by default (resource-intensive §19.1). Rate-limit/anti-automation testing is availability-impacting → effectively untestable in default mode (MAJOR-7). |
| API5 BFLA | §13.3 "lower vs higher privilege"; §17 "field-level access" | **COVERED** | Function-level authz covered by the relation matrix. |
| API6 Unrestricted Access to Sensitive Business Flows | §17 workflows; §14 | **PARTIAL** | Depends on operator invariants (same limit as A04). |
| API7 SSRF | — | **PARTIAL** | Same as A10 (BLOCKER-1). |
| API8 Security Misconfiguration | §17 passive | **PARTIAL** | Same as A05. |
| API9 Improper Inventory Management | §8/§9 recon, §22.1 surface dims | **PARTIAL** | Surface reconstruction covers endpoint discovery, but no explicit stale/deprecated/version-diff or shadow-API family. |
| API10 Unsafe Consumption of APIs | — | **MISSING** | Black-box can't see the server's upstream calls except via SSRF/OAST; not named as a family. |

### WSTG / assignment explicit checklist

| Class | §-mapping | Status | Evidence / gap |
|---|---|---|---|
| SQLi / NoSQLi | §17 injection bullet | **PARTIAL** | Bundled; error/boolean oracle implied via §15.1 "parser disagreement"/schema-violation but not stated per-class; blind = timing (down-weighted §13.6/§14.8). |
| Command injection | §17 injection bullet | **PARTIAL** | Blind by nature → needs OAST/time (BLOCKER-1/3). No canary scheme named. |
| LDAP injection | §17 injection bullet | **MISSING (implied)** | Not named; no oracle. |
| SSTI | — | **MISSING** | Not named anywhere; folded into "interpreter boundaries." Classic arithmetic-canary oracle (`{{7*7}}`→49) never specified (BLOCKER-3). |
| Reflected XSS | §17 (1875); §15.1 "browser execution canary" | **COVERED** | First-class; shipped (v2). |
| Stored XSS | §16 source-to-sink; §17 | **COVERED** | §16 chain model is sound (names consumer, unique marker, "immediate source error does not prove second-order," 1857). Depends on crawler having found the producer→consumer edge. |
| DOM XSS | §17; browser canary §15.1; v4 marker-taint | **COVERED (partial fidelity)** | Sidecar-only; marker/substring taint, not byte-precise (v4 SUMMARY honest label `xss: taint`). |
| SSRF | §17 (1876) | **PARTIAL** | BLOCKER-1. |
| XXE | §17 "XML/parser … safe canaries" | **PARTIAL** | In-band DTD-echo maybe; OOB XXE needs OAST; "safe canary" = parser-reached only (MAJOR-5). |
| Insecure deserialization | §17 "deserialization … safe canaries"; disabled §17 1899 | **PARTIAL** | Oracle proves format processed, not exploitable; real exploit path off by default (MAJOR-5). |
| Path traversal / LFI | §17 "path traversal, inclusion" (1878); §15.1 "path-containment canary" | **COVERED** | Path-containment canary is a sound black-box oracle. |
| RFI | §17 "inclusion" | **PARTIAL** | Requires OAST to confirm outbound fetch (BLOCKER-1). |
| File upload | §17 "upload, and archive handling" | **COVERED** | v4 building `submit_form_multipart` through the 5 gates; reveal-canary oracle. |
| Request smuggling / desync | §17 "raw-transport differentials" (1879); §19.1 "Raw protocol ambiguity — dedicated approval" | **PARTIAL** | Default-disabled; needs raw-socket transport that `reqwest`/`hyper` over rustls does not cleanly expose — real tension with single-static-musl (MAJOR-7). |
| Host-header / header injection | §17 "header injection" (1879) | **COVERED (partial)** | Named; oracle = reflected-host/cache poisoning, overlaps below. |
| Web cache poisoning / deception | §17 "cache behavior"; §15.1 "cache persistence to a clean actor"; §15.2 cache-victim controls | **COVERED (partial)** | Good: cache-victim control is a genuine oracle. Default rate/effect gates may limit it. |
| Open redirect | — | **MISSING** | Not named as a vuln class. §19.2 "redirect scope" is a *safety control*, not a detector. "request routing" (1879) is too vague to claim it. |
| CSRF | §17 "CSRF" (1880) | **PARTIAL (self-contradictory)** | §13.4 *preserves* anti-CSRF tokens by design; CSRF testing requires *dropping* them. No black-box CSRF oracle defined (token-absence ≠ exploitable) (MAJOR-8). |
| CORS misconfig | §17 "CORS" | **COVERED (partial)** | Reflected-origin ACAO + credentials oracle is buildable; not spelled out but sound. |
| Clickjacking / security headers | §17 "platform configuration, passive" | **PARTIAL** | Folded into passive checks; no explicit header-policy family. |
| Auth/session (weak creds, fixation, JWT alg/none, OAuth) | §17 auth/session | **PARTIAL/MISSING** | See A07: no JWT oracle, no fixation oracle, no OAuth flow model; brute is anti-automation → disabled (MAJOR-9). |
| IDOR / BOLA / BFLA | §13 | **COVERED** | See A01/API1/API5. |
| Mass-assignment | §15.1 protected-field mutation | **PARTIAL** | Needs write; off by default; not a named family (MAJOR-9). |
| GraphQL (introspection/batching/depth) | §9.5 GraphQL recovery; §17 protocol-specific | **PARTIAL** | Introspection/recovery covered. Batching/depth/alias DoS = resource-intensive → disabled by default (MAJOR-7). |
| Rate-limit / anti-automation | §17 (implied) | **MISSING/PARTIAL** | Availability-impacting → disabled §17 1899. Effectively untested in default mode. |
| Secrets / sensitive-data in responses/JS | §17 "information exposure" | **PARTIAL** | One vague bullet; no secret/entropy scanner in §22.1 dims (MAJOR-9). |
| Verbose errors / info disclosure | §17 "information exposure … passive" | **COVERED (partial)** | Passive check, sound. |
| Business-logic / workflow abuse | §14 invariants; §17 workflows | **PARTIAL** | No oracle without operator-declared invariants (§14.2 observed = descriptive). |
| Race conditions | §17 "race and concurrency" (1884); §15.1 "concurrency outcome outside allowed serial results" | **PARTIAL** | Oracle is sound in principle BUT "uncontrolled races" disabled by default §17 1899 (MAJOR-7). |

**Tally (excluding N/A A09):** COVERED ≈ 11, PARTIAL ≈ 19, MISSING ≈ 6. The "all DAST vulns" claim rests on a body of families that are majority PARTIAL-or-worse, and the strongest partials (SSRF, blind injection, XXE, RFI, deser) all bottleneck on the single unspecified OAST capability.

---

## Oracle-soundness findings

**O-1 (BLOCKER-1) OAST is the load-bearing oracle for an entire vuln cluster and is unspecified + deployment-contradictory.**
SSRF (§17 1876), blind SQLi/cmd (BLOCKER-3), OOB XXE, RFI all need out-of-band confirmation. OAST appears only as: a box in §4 (line 243), "new OAST interaction" feedback (§14.8 1731), "OAST callback" oracle (§15.1 1779), "same OAST interaction class" failure identity (§15.1 1830), and "callback-approved" scope status (§5.2 298). **No section defines the collaborator server, its DNS/HTTP domain, correlation-token scheme, ownership (control plane? execution service?), or deployment.** Worse: an OAST collaborator is an internet-reachable service the target must be able to call back — this directly contradicts the locked *single static self-contained binary* deployment (PROJECT.md line 50; §3.1 "fast native protocol client"). *Resolution:* add a first-class §7.x OAST service spec (collaborator identity, per-interaction correlation token, in-scope-callback approval tied to §5.2, evidence linkage) AND explicitly declare it an **external optional dependency** like the browser sidecar — never in the default binary. Until then, mark every OAST-dependent family capability-unavailable in default deployment (§22.2).

**O-2 (BLOCKER-3) Injection has no per-class oracle; timing is self-down-weighted.**
§17 line 1874 is one bullet for all server-side injection. The only injection-relevant oracles in §15.1 are "parser disagreement," "schema violation," "explicit exception/crash," and "statistical timing difference." §13.6 (1536) and §14.8 (1733) both say timing is *supplementary/needs a dedicated statistical oracle*. So for blind SQLi/cmd/SSTI the doc simultaneously (a) needs a time/OAST oracle and (b) down-weights timing and (c) leaves OAST unspecified. SSTI has **no** oracle at all (not even the standard arithmetic canary). *Resolution:* split §17 injection into named sub-families each with a declared oracle (boolean/error/UNION for SQLi; arithmetic-canary for SSTI; OAST/time for blind); make the statistical-timing oracle a concrete spec, not a token.

**O-3 (MAJOR-5) Deser/XXE "safe canary" proves reachability, not vulnerability.**
§17 line 1877 uses "safe canaries" as the deser/XML oracle, and §17 1899 disables dangerous deserialization by default. A safe canary confirms the endpoint parses the format — that is a fingerprint, not an exploit. Reporting such a probe as "tested and validated" (§22.2) for A08/XXE would be a false coverage signal. *Resolution:* require a distinct status for reachability-probed-not-exploited, or bind these to OAST (O-1) before any "tested" claim.

**O-4 (MAJOR-8) CSRF oracle absent and contradicts §13.4.**
§13.4 (1486) mandates *preserving* anti-CSRF values during rebinding; a CSRF campaign must do the opposite (strip/replay the token cross-origin and confirm the state change was accepted). No CSRF oracle is defined; absence of a token is not a finding. *Resolution:* define a CSRF campaign that (a) is exempt from §13.4 token-preservation, (b) requires a confirmed accepted state-change with a stripped/foreign token as its oracle, (c) is `Reversible write`/destructive-gated accordingly.

**O-5 (sound, keep) §16 source-to-sink and §15 controls are correct.**
The chain model (§16.1), "immediate source error does not prove a second-order vulnerability" (1857), family-specific oracles (§15.1) with "generic 2xx/4xx/5xx … insufficient on its own" (1791), and the cache-victim/clean-actor controls (§15.2) are genuinely strong and should be preserved verbatim. Second-order/stored flows are the best-modeled non-authz area.

---

## §13 fresh-resource contradiction (assignment item 3)

**Grounded facts:**
- §13.2 (1452): *"scanner-created fresh resources are preferred because ownership, tenant, lifecycle, cleanup, and contamination are known."*
- §13.5 (1495): core experiment calls `create_or_bind_fresh_resource(plan.creator, plan.resource_factory)` — creation is the first step of the flagship experiment.
- §19.1: creating a scanner-tagged temporary resource is the `Reversible write` class, default **Controlled** (not Enabled).
- `harness.rs:264` — gate 2 denies POST/PUT/PATCH/DELETE unless `allow_destructive`. A create is a POST → **destructive-gated → off by default.**
- Locked constraint (PROJECT.md): *non-destructive by default; destructive/write actions opt-in.*
- Shipped `idor.rs:29-32` — replay is **GET-only, verbatim, no payload substitution, no creation**; a non-GET candidate is skipped.

**Findings:**
1. **MAJOR-4a — the flagship path is off by default.** §13's *preferred* and *core* experiment requires a write that is disabled unless the operator opts into destructive mode. The doc never reconciles this: it presents fresh-resource creation as the high-confidence default while the constraint framework makes it opt-in. In the default (non-destructive) profile, §13 must fall back to the *less-preferred* existing-resource path — reintroducing exactly the ownership/lifecycle/cleanup uncertainty §13.2 claimed to eliminate. This must be stated, and BOLA coverage in default mode must be reported at the lower-confidence tier.
2. **MAJOR-4b — black-box reachability is overstated.** `resource_factory`/`create_or_bind_fresh_resource` presupposes a discovered, replayable **self-service create operation for the trial actor/tenant**, plus confirmation it created the object, plus a stable fingerprint. For a large fraction of real resources (admin-provisioned, side-effect-created, workflow-gated) there is no black-box create op for a low-privilege actor. §13.2's "preferred" framing understates how often the engine simply cannot create, forcing the existing-resource path. Recommend re-labeling fresh-resource as *"used when a validated create factory exists AND reversible-write is enabled,"* not the default preference.
3. **MAJOR-4c — divergence from the shipped, constraint-correct design.** The actual product (`idor.rs`) is a GET-only differential-replay detector that is black-box-realistic and non-destructive by construction; v4 extends it to cross-object enumeration (still GET reads). Adopting §13.5's create-centric core experiment verbatim would **regress** the product toward a write-dependent flow. Recommend: keep differential replay as the default oracle, treat scanner-created resources as an *optional* higher-confidence mode gated by `allow_destructive` + a validated factory + cleanup obligation, and align §13.5 pseudocode with `bind_existing OR (create if factory+destructive)`.

---

## Coverage/reporting honesty (assignment item 4)

**H-1 (BLOCKER-2) — the "all vulns" claim has no normative anchor.** §17 is `may` (1872); §24's 32 acceptance criteria require none of the injection/XSS/SSRF/traversal families. So a conformant scanner can cover essentially only reconstruction + IDOR/BOLA + invariant plumbing and still pass. The document's coverage ambition is therefore aspirational and must be presented as such in the ROADMAP; do not let §17 read as a coverage guarantee.

**H-2 (MAJOR-6) — no vuln-class coverage matrix in §22.** §22.1's 16 dimensions are reconstruction-centric (states, transitions, operations, resources, dependencies, recipes); active testing is a single dimension: *"campaign applicability and execution"* (2059). There is no requirement to report status **per family/CWE**. This is precisely where "tested" would mislead: a scan can report high reconstruction coverage and "campaigns executed" without disclosing that, e.g., SSRF was capability-unavailable (no OAST) and deser was only reachability-probed. *Resolution:* add a required per-family coverage table keyed to §17 families × §22.2 statuses, with OAST-dependent and default-disabled families marked capability-unavailable / policy-blocked by default.

**H-3 (positive) — §22.2 statuses + REV-18 are the right honesty primitives.** The eight statuses (tested-validated / tested-inconclusive / discovered-not-tested / policy-blocked / capability-unavailable / not-reached / not-observed / drifted) and REV-18 ("never claim complete black-box coverage," §2.3 non-goal) are exactly what prevents over-claim — *if* they are applied per family (H-2). Preserve them; wire them to §17.

**H-4 (MAJOR-7) — default-disabled families make the default scan much narrower than advertised.** §17 1899 + §19.1 disable by default: request smuggling/desync, uncontrolled races, resource-intensive (GraphQL depth/batching, rate-limit/anti-automation), dangerous deser. No single section states the default-on vs default-off family set. A reader of §17 sees ~12 families; the *default* profile fires a substantially smaller subset. *Resolution:* publish a family-default table (on/off + gating effect class) alongside §17.

---

## Recommended disposition for the ROADMAP

- **Adopt:** the reconstruction spine (§6/§8/§10), the execution envelope + effect classes (§7/§19), §13 authorization/BOLA *as a differential-replay-default engine* (align §13.5 with the shipped GET-only design), §16 source-to-sink, §15 oracles/controls, and §22.2 statuses.
- **Re-scope before adopting:** rewrite §17 as a normative family registry with per-family oracle + default effect-class + OAST/browser capability dependency, and add the §22 per-family coverage matrix (H-2).
- **Specify or fence:** OAST (BLOCKER-1) — either a full §7.x spec declaring it an external optional dependency, or fence all OAST-dependent families as capability-unavailable in the single-static default and stop implying SSRF/blind-injection coverage.
- **Do not adopt the framing:** "covers ALL vulnerability classes findable by DAST." Downgrade to "extensible family registry; default profile covers authz/XSS/traversal/upload/passive; injection/SSRF/OOB classes require OAST and/or destructive opt-in and are reported per §22.2."
