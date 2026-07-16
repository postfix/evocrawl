# v4.0 Research — Cross-object IDOR / object-enumeration BOLA detection

Researcher: BolaEnum · 2026-07-16 · scope: extend the v2 same-object IDOR detector
(`src/detect/idor.rs`) to enumerate + differentially replay **sibling** objects and detect
"identity A can read identity B's *different* object."

## Summary

The v2 detector is **same-object** only: `replay_as` fetches the *verbatim* observed URL under
each identity and Jaccard-compares bodies (0.85 / 0.98). v4 must (a) **mutate** the id at a
`Locus` to reach siblings the owner never referenced, and (b) decide ownership without ground
truth. The decisive prior art is EvoCrawl's own paper (§III-D2, the **"triad test"** userA /
userB / **userC**) and Autorize's two-context replay: the reliable black-box signal is not
"A got a 2xx" but "A obtained an object that a co-equal identity proves is *private and someone
else's*", after subtracting per-user noise and excluding public/soft-404/generic-template
responses. The single biggest lesson from the paper's own eval: **public-resource
misclassification is the dominant false positive** (phpBB 374/385, HotCRP 35/39 FPs — §V-C), so
the public-object guard must be per-enumerated-id, not just per-endpoint.

The substrate already supports id mutation: `Harness::inject_as(identity, candidate, payload)`
substitutes `payload` at the locus and issues a **gated GET** for `PathSegment`/`QueryParam`
candidates (`build_request`). So enumeration needs **no new send path** — it reuses `inject_as`
as the id-mutation primitive, inheriting all five monopoly gates (scope→method→destructive→
budget→rate) and GET-only read-only default. New pieces are purely analytic: an id parser +
deterministic delta-window generator, per-identity object-set collection, and cross-set
ownership inference.

## Findings (with sources)

### F1 — What "BOLA" is and how it's enumerated (OWASP)
- **API1:2023 Broken Object Level Authorization** — "the violation happens at the object level,
  by manipulating the ID… Object IDs can be anything from sequential integers, UUIDs, or generic
  strings." Detectability is rated **Easy**, prevalence **Widespread**; CWE-639 (the v2 detector's
  CWE) + CWE-285. Prevention explicitly: *"Prefer the use of random and unpredictable values as
  GUIDs for records' IDs."* → **UUIDs are non-enumerable by design; only guessable spaces
  (sequential ints, short hashids) are enumerable.** [HIGH — OWASP API Security 2023, API1:2023
  page]
- Scenario #1 (`/shops/{shopName}/revenue_data.json` + a list endpoint to harvest names) is the
  canonical enumeration pattern: harvest sibling ids, substitute, read. [HIGH — same page]
- OWASP **Authorization Testing Automation Cheat Sheet**: authz testing = an *authorization
  matrix* of (Feature × Role [× Data]); each role is a **"Point Of View" (POV)**; the automated
  test replays every service under each POV and flags responses whose allowed/denied code
  disagrees with the matrix. Black-box we lack the matrix, so we must *infer* it — which is what
  the triad does. [HIGH — OWASP cheat-sheet]

### F2 — The ground-truth trick: the EvoCrawl paper's **triad test** (userA/userB/**userC**)
The NDSS-2025 paper designed its own IVD (§III-D2 "IDOR Vulnerability Detector"; results §V-C /
Table VI) because no reusable IDOR tool existed. Mechanism, black-box:
1. **Collect + filter public.** userA (crawler/owner) collects resources; a *replayer* (userB,
   unprivileged) marks every sitemap edge it can also reach via UI as **public**; resources only
   in the admin UI are **private**. (This is the sibling-discovery step; our crawl surface +
   enumeration substitutes for the sitemap.)
2. **Triad test.** For each private resource, send **three** forged requests as three users:
   *userA* (crawler), *userB* (replayer, unprivileged), *userC* (**same privilege level as
   userB**). Decision in two steps: (i) **access-denied-sentence keyword match** (~5 canned
   "access denied" sentences per app catch proper authz); (ii) **response comparison** — and
   *"simply comparing userA's and userB's response is insufficient, because we would not know if
   the difference comes from page contents or just user-specific data such as username/email.
   This is where userC is needed. Since userB and userC are the same privilege and neither must
   have access, their responses must differ only in user-specific content"* → subtract the
   userB↔userC diff (per-user noise) before comparing userA↔userB. [HIGH — paper §III-D2, read
   verbatim]
- **Insight:** userC is a *noise oracle*. Our v2 `normalize()` (strip UUID/epoch/CSRF) is a crude
  static approximation of what userC does dynamically. The triad is strictly more robust to
  per-user content (usernames/emails) that `normalize()` does not strip.

### F3 — The dominant false positive is public-resource misclassification (paper §V-C)
*"some public resources may also lack paths in the unprivileged UI… leading the IVD to
misclassify these public resources as private… when the IVD later finds they are accessible to
unprivileged users and reports them, [they] result in false positives. This is particularly
evident in phpBB (374/385) and HotCRP (35/39)."* [HIGH — paper §V-C]
- **Takeaway:** "private" inferred from *absence of a UI path* is fragile; the public guard must
  be an **active per-id anonymous/low-priv read**, not "owner-surface-only ⇒ private." Vul-Type1
  in the paper is even just world-readable static assets (`/path/sample.png`) reachable
  unauthenticated. [HIGH — §V-C]

### F4 — Industry tools: two-/multi-context replay + enforcement detectors (Autorize)
- **Autorize** (Burp, Barak Tawily): passively captures a **high-privileged** user's traffic,
  automatically **replays each request** with **low-privileged** and **unauthenticated** contexts,
  and classifies each endpoint **Bypassed! / Enforced! / Is enforced???**. Enforcement is decided
  by **Enforcement Detectors**: response-body literal/regex (e.g. "You are not authorized"),
  headers, or **content length**. Supports **multiple low-priv users side-by-side** for
  role-diffing. Explicitly notes: *"relies on response-comparison heuristics and fingerprints —
  false positives/negatives are possible."* [HIGH — Autorize README]
- **PortSwigger IDOR method:** enumerate identifiers (Intruder "Enumerating identifiers"),
  reissue, and *"if the responses show the page was retrieved then the IDOR is confirmed"* — i.e.
  the decision is retrieval-of-a-distinct-object under the wrong identity. [HIGH — PortSwigger
  "Testing for IDORs"]

### F5 — Academic / automated
- **AuthScope** (Zuo et al., CCS'17), cited by the paper [24] as closest to IVD: **differential
  traffic analysis** identifies which request field is the object-reference, then **substitutes**
  it across accounts to check authorization — the field-substitution-across-identities model we
  are implementing. [HIGH — paper related-work + citation]
- **Fuzz-lightyear** (Yelp) / **RESTler** [22][23]: stateful Swagger/OpenAPI fuzzing for IDOR;
  RESTler only catches HTTP-500 bugs and *"cannot detect if a purposely formed malicious request
  succeeded"* — motivating our object-comparison oracle over status-only. Requires a spec we
  don't have (black-box). [HIGH — paper related-work]
- **BOLABuster** (Palo Alto Unit 42): LLM-driven, needs an **OpenAPI spec**; builds a
  producer→consumer **API dependency graph** to reach a PVE, then substitutes object ids
  (`visit_id=XXXX`) across freshly-registered users; found CVE-2024-1313 (Grafana), CVE-2024-22278
  (Harbor), 15 in Easy!Appointments. Its **producer/consumer dependency** idea maps onto our
  need to *source* sibling ids (a list/index endpoint that yields other users' ids). Spec
  dependency makes the full method out of scope for a black-box crawler. [MEDIUM — secondary
  summaries of Unit-42 posts; no primary source read]

### F6 — POC reference (the paper's shipped implementation, SMTC-grounded)
The POC's `replay/analyze.js` writes 3-way response triads `{admin, userA, userB}` per URL and
classifies each URL `public` (reachable via an edge visible to the low-priv user) vs `private`;
`getstatus.js` re-validates private URLs by raw-HTTP re-request per user (`misclassified: N`).
Per-app config carries `crawler`/`filter`/`userB` roles + `40X_sentences.json` (the access-denied
keyword list) + `random_names.json` (dynamic params to normalize away). Landmine: the
similarity-ratio path was **disabled** and the live path uses only keyword/404-sentence
classification — the response-comparison second step is fragile in practice. [HIGH — POC
`subsystems/02-replay-analysis.md`, `03-utils-login.md`; LANDMINES]

## Recommended approach

A concrete **cross-object BOLA decision procedure** that extends `IdorDetector` as a second pass
after the existing same-object legs. It reuses `normalize()`, `similarity()`, the thresholds, and
`inject_as`; it adds an id parser, a deterministic window, per-identity object-set collection, and
cross-set ownership inference. The v2 `others` + `anonymous` identities become the triad; if a
second co-equal identity is configured it plays the paper's **userC** noise oracle.

### Step 0 — enumerability & candidate gating
- Only `Locus::PathSegment` / id-like `Locus::QueryParam` (already the v2 candidate filter). Skip
  `FormField` (POST → method-gate-denied; not read-only). Read-only default is preserved:
  enumeration goes through `inject_as`, whose method gate denies non-GET unless
  `allow_destructive` (mirrors `replay_as`/IDOR-03).
- **Parse the observed id** at the locus from `candidate.url` (path segment `idx`, or query param
  value). Classify its shape: `Numeric(u64)` (or numeric-suffixed like `id_0042`), `Uuid`,
  `Opaque`. **Enumerate only `Numeric`.** UUID/opaque/base64/hashid → record
  "non-enumerable id space" and stop (OWASP F1: GUIDs are the mitigation — enumerating them is
  wasted budget + noise).

### Step 1 — deterministic delta window (bounds)
- `W(base) = { base-k .. base+k } \ {base}`, clamped to `>= 0`, plus fixed low anchors `{1,2}` if
  not already in range (owners are often high ids; ids 1–2 are common admin/seed objects).
  Order **ascending** (total order → determinism). Cap `|W| ≤ enum_max` (default ~10; keep the
  window tight per OWASP "delta window, not the full space").
- **Determinism (EVO-03):** `W` is a *pure function* of `(base, k, anchors)` — **no RNG**, so it
  is trivially seed-reproducible. If a future variant samples within a large window, draw from
  `rand_chacha::ChaCha8Rng::seed_from_u64(seed)` exactly as `src/evo/mod.rs` does — **never
  `StdRng`** (documented non-portable). Iterate identities and `W` in sorted order.

### Step 2 — per-identity object-set collection (via gated GET)
For each identity `X ∈ {owner} ∪ others ∪ {anonymous}` and each `i ∈ W`, call
`harness.inject_as(X, candidate, &i.to_string())` and **classify** `(status, body)`:
- `401 | 403` → **DENIED** (proper authz — the enforcement signal).
- not `2xx` → **ABSENT**.
- `2xx` but `similarity(body, not_found_template_X) ≥ τ` → **ABSENT** (soft-404). Capture
  `not_found_template_X` once per identity via one out-of-window miss (e.g. `base + LARGE_OFFSET`).
- `2xx` but `similarity(body, anon@i) ≥ τ` → **PUBLIC** (F3 guard, per-id).
- else → **PRIVATE**, fingerprint `f = normalize(body)`.
Record `O_X[i] = (class, f)`.

### Step 3 — cross-set ownership inference (the decision)
For the owner `A` and each other identity `B`, for each `i ∈ W`:
- **Ownership evidence (is `i` B's private object, not A's, not public?):** `O_B[i] = PRIVATE`
  with fingerprint `f_B`, `O_anon[i] ≠ PUBLIC-match`, and `i` was **not** in A's originally
  observed surface (A never legitimately referenced `i`).
- **Leak signal:** `O_A[i] = PRIVATE` with `f_A` **and** `similarity(f_A, f_B) ≥ threshold`
  → A obtained the *same* object B privately owns ⇒ **cross-object BOLA finding** (High, CWE-639).
  (Symmetric: test B reading A's private ids too.)
- **userC noise subtraction (if a co-equal identity C is configured):** before comparing, compute
  the per-user noise mask from `similarity(f_B, f_C)` on B's own object; require A↔B similarity to
  exceed B↔C similarity (A matches B's object *more than* two co-equal users match each other) so
  username/email deltas alone don't sink the score. Absent C, fall back to `normalize()` only
  (v2 behavior) and lower confidence.
- **Confidence:** `Firm` iff `similarity ≥ FIRM_THRESHOLD` **and** the app demonstrated
  enforcement somewhere in `W` (≥1 `DENIED` or a properly divergent id) — proving object-level
  authz *exists* and is *inconsistently* applied; else `Tentative`.
- **Dedup:** reuse the `seen` set keyed `(endpoint_template, owner.label, other.label)` (one
  finding per identity-pair per endpoint even if several siblings leak); include the leaking `i`
  and score in `evidence` (truncated to 200 chars as today).

### FP-guard list (enumeration-specific, beyond v2's single anon precondition)
1. **Public / shared object** — per-id anonymous read matches → PUBLIC → skip. (F3: the #1 FP.)
2. **Soft-404 / not-found template** — per-identity `not_found_template` from an out-of-window
   miss; bodies similar to it are ABSENT, not "an object."
3. **Generic template (error/login/redirect/paywall)** — a 2xx body ~identical across *many*
   distinct ids is a template, not a distinct object. Require **object distinctness across `W`**
   (fingerprints must vary) before any id counts as PRIVATE.
4. **A's own adjacent object** — require A's object at `i` to match **B's PRIVATE fingerprint**
   (ground truth it is B's), not merely "A got 2xx." If `f_A(i)` differs from `f_B(i)`, A just
   read its own adjacent object → no finding.
5. **Enforcement-exists precondition** — escalate to Firm only if authz was enforced on ≥1 id in
   `W`; a uniformly-open endpoint is likely public-by-design (downgrade/suppress).
6. **Id-ignored / session-scoped endpoint** — if A@i and B@i are each PRIVATE but *different*
   objects for every `i` (the endpoint resolves to the caller's own resource, id ignored), it is
   not enumerable BOLA → skip.
7. **Non-enumerable id space** (UUID/hashid/base64/opaque) — skip enumeration (Step 0).
8. **Redirect-to-login** (302 → `/login`) — non-2xx → ABSENT/DENIED via status; already handled.

### Safety / bounds (READ-ONLY, bounded, scope-gated)
- Every enumerated read is `inject_as` → **all five monopoly gates** (scope→method→destructive→
  budget→rate); GET-only for path/query loci; `MAX_INJECTION_BODY_BYTES` (10 MiB) caps each read.
- **Bounded id range:** delta window `±k`, never the full space; per-locus `enum_max` cap; the
  global `budget_max` (ENGINE-03) already ceilings total sends and per-host GCRA (CRAWL-05) paces
  them. Add a dedicated `--idor-enum-window` (k) + `--idor-enum-max` (|W| cap) and consider a
  sub-budget so enumeration can't starve other detectors.
- No writes, ever: enumeration is `N` reads per (locus × identity); with |identities|=3, |W|=10 →
  ≤30 gated GETs/candidate, all budget-decremented.

## Integration points (real files/symbols)

- **`src/detect/idor.rs`** — extend `IdorDetector`:
  - add fields `enum_window: usize`, `enum_max: usize` (+ optional `userc: Option<Arc<Identity>>`).
  - add the Step 1–3 pass in `Detector::run` (after the existing same-object legs) or a private
    `async fn enumerate(&self, cand, harness)`; **reuse** `normalize()`, `similarity()`,
    `SIMILARITY_THRESHOLD`, `FIRM_THRESHOLD`, `is_id_like_param`, `Self::param_name`, the `seen`
    dedup, and the `Finding{ kind:"idor", cwe:639, severity:High, .. }` shape.
  - new helper `fn observed_id(cand: &Candidate) -> Option<IdShape>` (Numeric/Uuid/Opaque) reading
    the path-seg value / query-param value from `cand.url`; reuse `candidate::is_uuid`.
  - new helper `fn window(base:u64, k:usize, max:usize) -> Vec<u64>` (pure, sorted, deterministic).
- **`src/detect/harness.rs`** — **reuse `Harness::inject_as(identity, candidate, payload)`** as the
  id-mutation primitive (it already substitutes at the locus and GETs for path/query via
  `build_request`); reuse `owner()`. No new send path or gate change required — send-monopoly
  (ENGINE-02/REVIEW-03) holds unchanged. `HarnessResult{status, body, request, headers}` already
  carries everything the classifier needs.
- **`src/detect/candidate.rs`** — reuse `Locus::{PathSegment,QueryParam}`, `Candidate.{url,locus,
  endpoint_template}`, `is_id_like`, `is_uuid`. The enumeration candidate set == the v2 candidate
  set (no extractor change).
- **`src/main.rs`** (~L237: builds owner + "other" identities from `idor_auth_basic`/`_bearer`) —
  thread new flags into `IdorDetector::new(...)`; optionally build a userC identity from a
  co-equal credential bundle via existing `build_scan_identity`.
- **`src/cli.rs`** — add `--idor-enum-window`, `--idor-enum-max` (+ optional `--idor-auth-*-c`)
  near the existing `--idor-auth-*` / `--evo-seed` flags (direct-flag convention, not figment).
- **`src/evo/mod.rs`** — reference implementation for the ChaCha8Rng determinism pattern *iff*
  window sampling is ever added; the default deterministic window needs no RNG.

## Pitfalls & risks

- **Public-resource FP is the killer** (paper: phpBB 374/385). Static per-endpoint "private"
  inference is unsafe; the anon guard MUST run **per enumerated id**, and generic-template
  detection (guard #3) MUST fire, or the detector will be noise.
- **`normalize()` under-strips per-user content** (usernames, emails, avatars) that the paper's
  userC oracle handles dynamically. Without a userC identity, expect FPs on
  personalized-but-not-leaked pages; with one, subtract B↔C noise. Consider extending `normalize`
  or the comparison, but reuse (P16 contract: one normalizer).
- **Budget amplification:** enumeration multiplies sends by `|identities|×|W|`. Without a
  sub-budget, IDOR enumeration can exhaust the shared `budget_max` and starve XSS/other detectors.
- **Sitemap-vs-enumeration gap:** the paper *discovers* private ids from an admin sitemap; we
  *guess* siblings in a delta window. A tight window misses far-apart ids (low recall); a wide
  window is budget-expensive + noisy. The delta window is a recall/cost tradeoff, not complete.
- **Direction semantics:** "A reads B's object" needs care — the finding is that *some* identity
  reads another's private object; report the (reader, owner-evidence, id) triple precisely so the
  finding is actionable and not ambiguous about who leaked to whom.
- **Determinism trap:** if any HashSet/HashMap iteration influences finding order or id order,
  results become non-reproducible. Sort identities and `W` before every pass (mirror the evo
  "sorted-generation barrier").

## Open questions

1. **userC provisioning:** does v4 want a third co-equal identity (paper's noise oracle) as a
   first-class CLI concept, or accept degraded FP rates with owner+other+anon only? (Recommend
   optional userC; big FP win when present.)
2. **Sibling-id sourcing beyond ±k:** should we harvest ids from list/index endpoints in the
   crawl surface (BOLABuster's producer→consumer idea) to seed the window with *real* other-user
   ids, instead of blind delta guessing? Higher recall, more design.
3. **Access-denied keyword oracle:** the paper's step-1 (`40X_sentences`) is per-app manual. Worth
   a small built-in default set (e.g. "access denied", "forbidden", "not authorized", "permission")
   as a cheap DENIED signal complementing status 401/403, or is status-only enough black-box?
4. **Finding cardinality:** one finding per (endpoint, reader, owner) via the existing `seen` key,
   or per leaked id? (Recommend per identity-pair per endpoint; list leaked ids in evidence.)
5. **Numeric-suffix / composite ids** (`order-1042`, `1042.json`): parse the numeric component and
   enumerate the numeric part only? (Recommend yes for a common real-world shape; scope creep risk.)
