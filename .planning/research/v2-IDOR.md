# v2 Research — IDOR / BOLA Detection via Differential-Access Replay

**Scope:** how EvoCrawl v2's scanner detects **Insecure Direct Object Reference (IDOR)** /
**Broken Object-Level Authorization (BOLA)** by replaying the *same* request as two or more
identities and diffing the outcomes. Builds **on top of** the v1 attack-surface output
(`src/surface.rs`, `src/report.rs`) — it does **not** re-crawl. HTTP-observable only (no browser).

**Framing (OWASP):** IDOR is OWASP WSTG **4.5.4** and, at the object level, **API1:2023 Broken
Object-Level Authorization** — "the most critical and easily exploitable API vulnerability."
The canonical test is *differential authorization*: create ≥2 accounts, have User A own an object,
then request A's object **as User B** (and unauthenticated); a `200 OK` returning A's object is the
vulnerability, a `401/403/404` is correct denial. This is exactly the shape the POC's `replay/`
subsystem automates.
Sources: OWASP WSTG 4.5.4 (owasp.org) · OWASP API Security Top 10 API1:2023 BOLA (owasp.org) ·
PortSwigger/StackHawk/SentinelOne BOLA testing writeups.

---

## 0. Table-stakes vs differentiator vs anti-feature

| Tier | Item |
|---|---|
| **Table-stakes** | Multi-identity request replay (A / B / anon); status-code oracle (200-as-B on an A-owned object = suspicious, 401/403/404 = denial); candidate selection from endpoints carrying object IDs; scope + rate-limit containment; GET-only (no state change). |
| **Differentiator** | Response-**similarity** oracle (body diff ratio, not just status) to catch soft-denial 200s (login page / empty shell served with 200); auto-derived per-target denial/login fingerprint (no per-app hardcoded phrase list — the POC's central sin); the A/B/anon **triad** diff to separate "A-only object" from "public resource"; ID-substitution (swap B's own id → A's id) in addition to verbatim replay. |
| **Anti-feature (defer/avoid)** | State-changing replay (POST/PUT/PATCH/DELETE) — deferred to a later, gated milestone; DOM-based confirmation (v3 Tier-5); brute-forcing/enumerating unseen IDs at scale (rate-limit + scope risk); the POC's per-app hardcoded `40X_sentences.json` / `random_names.json` / `login_information.json` maps; silent-failure I/O. |

---

## 1. Identity / role modeling — driving the same request as N identities

### 1.1 What v1 gives us (and what it lacks)
v1 resolves **one** identity per run: `Auth::resolve(...)` → an `Auth` (`src/auth.rs:45-115`,
5 stateless mechanisms + `Form` + `OAuth2`), wrapped in **one** `AuthContext`
(`src/auth.rs:182-290`) bound to **one** `AuthScope` (the single seed origin, `src/auth.rs:147-175`)
and **one** `OriginScopedJar` cookie jar, feeding **one** `reqwest::Client`
(`src/crawl.rs:415-430`, `build_crawl_client` in `src/fetch.rs:53`). The whole worker pool shares
that single `WorkerCtx { client, auth, ... }` (`src/crawl.rs:304-312`).

IDOR needs the opposite: **the identical HTTP request issued under several credential sets.** So the
core v2 addition is an **`Identity` bundle** repeated N times, not a change to the request logic.

### 1.2 Proposed `Identity` model
```
struct Identity {
    label: String,          // "userA" | "userB" | "anon"  (report + verdict keys)
    auth:  Arc<AuthContext>,// one per identity — reuses src/auth.rs unchanged
    jar:   Arc<OriginScopedJar>,
    client: reqwest::Client,// build_crawl_client(...) once per identity (own jar)
    owner: bool,            // true = the identity the surface was crawled as (owns the objects)
}
```
Key properties, each grounded in an existing v1 invariant:

- **Isolated cookie jars.** Give each identity its **own** `OriginScopedJar`
  (`src/auth.rs:487-512`) + own `reqwest::Client`. Cookie jars are per-client; sharing one jar
  would cross-contaminate sessions (B's `Set-Cookie` overwriting A's). One `build_crawl_client`
  call per identity (`src/fetch.rs:53-70`) — cheap, and keeps rustls/`redirect::none` behaviour.
- **Same `AuthScope` for all.** Every identity authenticates against the **same seed origin**, so
  the SEC-02 gate (`AuthContext::apply`/`send`, `src/auth.rs:242-289`) still attaches each
  identity's own credentials only on-origin and never leaks them cross-origin. `AuthScope`
  (`src/auth.rs:147-175`) is origin-keyed, identity-agnostic — reuse verbatim.
- **The anon identity** = `Auth::None` + a fresh empty jar. Its `state_for()` already returns
  `"unauthenticated"` (`src/auth.rs:234-240`), which becomes the verdict label directly.
- **Stateful auth per identity.** `Auth::Form` / `Auth::OAuth2` each get their own login/token
  bootstrap (`src/login::submit`, `src/oauth::obtain_token`, driven today at `src/crawl.rs:377-403`)
  and their own `ReloginGuard` (`src/session.rs:73-223`) so a mid-scan session expiry for B
  re-auths B only, bounded, without touching A.

### 1.3 Config the scanner needs
v1 config is single-valued (`--basic user:pass`, one cookies file, etc.). v2 adds a **list of
credential sets**, each mapping to the existing per-mechanism knobs:
- `--identity` repeated, or a small TOML/JSON identities block: `[[identity]] label=… ` with the
  same fields `Auth::resolve` already consumes (basic/digest/bearer/api_key) **plus** the
  stateful ones (`cookies_txt` / `cookies_json` / `headers_file` for `ImportedSession`; form-login
  URL+fields for `Auth::Form`; OAuth settings for `Auth::OAuth2`).
- Exactly **one** identity flagged `owner=true` (the surface was crawled as this identity in v1);
  the anon identity is synthesized automatically unless suppressed.
- This mirrors the POC's `login_information.json` triad (`crawler`/`filter`/`userB`) — **but
  data-driven per run, not a checked-in per-app map** (POC LANDMINE §7.7, §C-17).

**Musl note:** nothing new on the TLS/link path — all identities reuse the existing rustls
`reqwest` client (`Cargo.toml:25,28`); no new C deps.

---

## 2. Candidate selection — which surface elements are IDOR candidates

The v1 surface is the candidate pool. Two concerns: **which endpoints are IDOR-shaped**
(classifier) and **which concrete requests to actually replay** (corpus).

### 2.1 Classifier — IDOR-shaped endpoints (from `src/surface.rs`)
An `Endpoint { template, params }` (`src/surface.rs:52-58`) is a candidate when **either**:
- **Its template carries a collapsed dynamic segment** — `canonical()` already replaced numeric
  ids / UUIDs / long hex tokens with `{id}` via `is_dynamic()` (`src/surface.rs:171-189`) and
  `is_uuid()` (`src/surface.rs:192-212`). Every `{id}` in a template **is** an object reference.
  The preceding-static-segment naming (`/item/1` → param `item`, `src/surface.rs:118-169`) tells us
  the object *kind*.
- **Its `params` contain an id-like name.** Match the observed param-name set against an
  ownership-reference lexicon: `id`, `uid`, `*_id` (`user_id`, `order_id`, `account_id`, …),
  `uuid`, `guid`, `ref`, `key`, `no`, `num`, `pid`, `oid`, `doc`, `file`, `invoice`, `ticket`,
  `msg`, `account`, `owner`, `email`, `user`. (Reference types per OWASP WSTG: numeric IDs,
  UUIDs/GUIDs, usernames/emails, file paths.)

`DiscoveredEndpoint { url, method, source }` (`src/surface.rs:65-72`) is a candidate when its
`url` still holds a `{param}` placeholder or an id-like path/query segment — but **only when
`method == "GET"`** this milestone (see §5). Its `source` (`jstier2:*` / `jstier3:*`) is carried
into the finding as provenance.

`PageForm`/`Form`/`Input` (`src/surface.rs:19-48`): a **GET** form whose `Input.name` is id-like
is a candidate (the submitted query is a direct object reference). **POST** forms are excluded by
the safety gate (§5).

### 2.2 Corpus — concrete requests to replay
The classifier tells us *which shape*; replay needs *concrete IDs with values*. Critical gotcha:
`SurfaceInventory` **drops query values** and collapses path values (`src/surface.rs:118-169`), so
`Endpoint.template` alone cannot be replayed. The concrete corpus is the **observed URL list**:
`AttackSurface.pages[*].url` (`src/report.rs:20-28,38`) — the actual fetched URLs, values intact,
with the `status`/`auth_state` they returned when v1 crawled them as the owner. Each observed
concrete URL whose endpoint template matched the classifier is one replay candidate; the owner's
crawl-time `status` (200) and body are the reference "A owns this object" datum.

### 2.3 Which to replay first (prioritization, keep volume bounded)
1. Owner-authenticated `200` responses on id-bearing endpoints (highest-value: A demonstrably owns
   the object).
2. Distinct object **kinds** before many instances of the same kind (dedup by `Endpoint.template`;
   sample K concrete IDs per template rather than every observed value) — bounds request volume and
   respects rate limits.
3. **ID-substitution variant** (BOLA-proper): for a template with two+ observed concrete IDs, take
   identity B's *own* request and swap the id to an id A owns — catches endpoints B never naturally
   visited. Gate by scope + safety identically.

---

## 3. Differential oracle — signal → verdict

For each candidate concrete request R (owner-authenticated, GET), issue R **verbatim** under each
identity: `A` (owner, baseline/re-fetch), `B` (other authenticated identity), `anon`. Follow the v1
manual-redirect path (`redirect::Policy::none`, `src/fetch.rs:64`; scope-checked hop logic
`src/crawl.rs:713-765`) so a redirect is a *signal*, not silently followed.

Collect per identity: **status**, **final redirect target** (esp. login-page match), **body
length**, **body-similarity ratio to A's body**, **denial-marker hit**.

### 3.1 Classification table

| A (owner) | B (other auth) | anon | Verdict |
|---|---|---|---|
| 200, object body | **200, sim(A,B) ≥ τ_hi** | 401/403/404/redirect-login | **IDOR (horizontal)** — B reads A-only object |
| 200, object body | 401/403/404/redirect-login | 401/403/404/redirect-login | **Correct authz** — object properly A-scoped |
| 200, object body | any | **200, sim(A,anon) ≥ τ_hi** | **Public resource** — NOT IDOR (anon sees it too; FP guard) |
| 200 | 200, **sim(A,B) ≤ τ_lo** | — | **Inconclusive / per-user view** — same endpoint, different data (B's own object rendered); not A's object → not IDOR |
| 200 | 200, denial-marker hit in B body | — | **Correct authz (soft-deny)** — 200 status but "access denied" body |
| 200 | 500 / timeout / 429 | — | **Inconclusive** — server error/rate-limit; re-try later, don't flag |
| 200 | 200, **τ_lo < sim < τ_hi** | denial/403 | **Suspicious — needs review** (partial leak: header/nav shared, data maybe leaked) |
| 3xx→login | 3xx→login | 3xx→login | **Not applicable** — owner itself wasn't authenticated for R (skip) |

Thresholds: `τ_hi ≈ 0.90`, `τ_lo ≈ 0.50` are starting points (the POC used a single margin factor
`MF`/`MARGIN=0.1`; keep them **config-exposed and calibrated**, not hardcoded — POC §7.3/§7.4 shows
what happens when the threshold pipeline drifts from the consumers).

### 3.2 False-positive controls (the hard part — where naive IDOR scanners fail)
- **Anon triad leg is the public-resource guard.** If `anon` also gets `200` with a body highly
  similar to A's, the resource is public → suppress. (OWASP: "unauthenticated requests" leg.) This
  is the single most important FP control and is why the design is a **triad**, not a pair.
- **Owner-distinctness precondition.** Only flag if A's body is *distinct from anon's* (the object
  is genuinely gated). `sim(A, anon) ≥ τ_hi` ⇒ public ⇒ never flag regardless of B.
- **Auto-derived denial/login fingerprint (no hardcoded phrase list).** Before replay, per target +
  per identity, fetch two calibration probes: (a) a known-in-scope public page, (b) a deliberately
  bogus in-scope object id (e.g. `…/99999999`) → captures the app's *denial* body + status and its
  *login-redirect* shape. Any B response whose `sim` to the denial/login fingerprint is high is a
  **denial**, not a leak — even when served with `200`. This replaces the POC's checked-in
  `40X_sentences.json` (POC §5, LANDMINE §7.8) with a per-run, per-app-agnostic oracle.
- **Idempotent-GET only** (§5) → replay can't create the object it then "finds."
- **Shared-data / list endpoints:** collection endpoints (`/items`, `/feed`) legitimately return
  overlapping data to many users → treat high sim across *all three* identities as public/shared,
  not IDOR. The distinctness precondition handles this.
- **Nonce/CSRF/timestamp noise:** normalize volatile tokens out of the body before similarity
  (the POC's `random_names.json` idea, `utils.replaceRandom`) — but derive them from response
  diffs (fields that change between two A-fetches of the same URL), not a static list.
- **Re-fetch A live** at replay time (not the crawl-time body) so A and B are compared at the same
  moment — avoids stale-body FPs from data that changed between crawl and scan.

### 3.3 Similarity implementation (crates — all musl-clean, pure Rust)
- **`similar` (latest 2.x, dependency-free pure Rust)** — `TextDiff::from_lines(a,b).ratio()`
  returns 0.0–1.0, the direct Rust equivalent of the POC's Python `difflib.SequenceMatcher`
  (Gestalt) ratio. Preferred for the body-similarity oracle; no C, links cleanly on musl.
  Source: docs.rs/similar, github.com/mitsuhiko/similar.
- **`strsim = 0.11.1` (Apr 2024, pure Rust)** — normalized Levenshtein / Jaro-Winkler for short
  strings (URLs, headers, denial phrases). Musl-clean. Source: crates.io/crates/strsim.
- Both are pure-Rust with no `openssl`/`native-tls`/C linkage → compatible with the locked
  `x86_64-unknown-linux-musl` + rustls static build (`Cargo.toml`). Prefer comparing **extracted
  visible text** (reuse `scraper`, already a dep, `Cargo.toml:30`) over raw HTML to cut markup
  noise — mirrors the POC's `extractTextFromHTML`/`generateReponsePair` DOM-text diff.

---

## 4. Mining the POC `replay/` triad — what's reusable, what to drop

POC = `.planning/reference/evocrawl-poc/subsystems/02-replay-analysis.md` (the `replay/` IDOR stage)
+ `03-utils-login.md` (`utils-evo/`).

### 4.1 The A1/A2/unauth triad (reuse the *idea*)
The POC's core IDOR signal is a **3-way response triad `{admin, userA, userB}`** captured per URL
(`utils.generateReponsePair`, written to `sim_responses/`/`ev_responses/*.json`; POC §5). `admin` =
the privileged crawler (`crawler`/`USER_MODE='a'`), `userA` = a low-priv replayer
(`filter`/`USER_MODE='b'`), `userB` = a third account fetched via raw HTTP cookies. `analyze.js`
then classifies each URL `public` vs `private` and, for private URLs, checks whether the low-priv
response looks like a real denial. **This is precisely our A(owner)/B(other)/anon triad** — v2's
contribution is doing it at the HTTP layer without a browser, with an auto-derived denial oracle.

### 4.2 Reusable ideas (cite → adopt)
- **Triad differential** (`{admin,userA,userB}`, POC §5) → our A/B/anon replay (§3). **Adopt.**
- **Two-oracle design:** (1) keyword denial oracle `check_404_sentences()` vs `40X_sentences.json`
  (the *active* oracle) and (2) similarity-ratio oracle `calculate_similarity*` w/ margin `MF`
  (POC §7.3). → We keep both but **auto-derive** the denial fingerprint (§3.2) instead of a
  checked-in phrase file, and expose the similarity threshold as config.
- **`public` vs `private` classification** (reachable-to-low-priv ⇒ public; POC §3, `analyze.js`)
  → our **anon-leg + distinctness** public-resource guard (§3.2). Same insight (public if the
  low/no-priv identity legitimately reaches it), simpler substrate.
- **Two-stage confirm:** flag candidates, then **`getstatus.js`** re-requests each candidate-private
  URL raw-HTTP as each user and counts `status < 300` ("misclassified") (POC §3). → Our raw re-fetch
  A-live confirmation pass (§3.2) is the same de-FP idea. **Adopt.**
- **URL clustering / dynamic-value normalization** (`clusterURL`/`replaceRandom`, `random_names.json`)
  → **already in v1** as `surface::canonical`/`is_dynamic`/`is_uuid` (`src/surface.rs`), which the
  v1 model borrowed from the POC *without* the per-app name map. Reuse v1's version.

### 4.3 POC anti-patterns to avoid (from its LANDMINES)
- **Per-app hardcoded config maps** — `login_information.json`, `40X_sentences.json`,
  `random_names.json`, `path.json` are all checked-in per-app (POC §5, LANDMINE §7.7, §C-17,
  hardcoded `/Users/xiangyuguo/…` in `detect.sh` §7.8). v2: **all data-driven per run / auto-derived.**
- **Dead code masquerading as the feature** — `replayer.js`'s `detection()`/`ExecuteMultipleRequests`
  triad-request block is never called; the similarity pipeline is commented out; `graph-drawer.py`
  reads output the live pipeline no longer produces (POC LANDMINE §7.1-7.4). v2: one live path, no
  parallel disabled copies, tested end-to-end.
- **Silent-failure I/O** — every `loadfile` swallows `ENOENT`→`false` (POC §7.8). v2: fail loud
  (v1's `Result`/`EvoError` discipline, `src/error.rs`).
- **Incompatible on-disk shapes sharing a filename** (POC §7.1) → v2 emits one typed finding shape
  via serde (§6).
- **Browser/testcafe + rrweb locator replay** (POC's `pathoptimizer.js`, live lock-step replay,
  `crawler_cache.json` spin-wait that hangs forever, §7.6) — v2 replay is pure HTTP against the v1
  surface; **no DOM replay, no live-crawler coupling.**

---

## 5. Safety — an active scanner is more dangerous than a crawler

IDOR replay is **read-only by construction this milestone**, enforced by layered gates:

- **GET-only.** Replay **only** GET requests. Exclude every state-changing method
  (POST/PUT/PATCH/DELETE) — that means excluding POST `Form`s and non-GET `DiscoveredEndpoint`s
  (`method != "GET"`, `src/surface.rs:65-72`). State-changing IDOR is a later, explicitly-gated
  milestone. Idempotent GET ⇒ replay cannot create/modify/delete → **B's data cannot be corrupted**.
- **Destructive-action guard (reuse `src/destructive.rs`).** Run `is_destructive(url, blocklist)`
  (`src/destructive.rs:38-47`, `DEFAULT_BLOCKLIST` covers `delete`/`remove`/`destroy`/`logout`/…)
  on every candidate URL **and** on every redirect `Location` before following — skip if flagged.
  A GET to `/item/5/delete` is still destructive; the method filter alone is insufficient.
- **Scope containment (reuse `src/scope.rs`).** Every replayed URL and every redirect hop must pass
  `Scope::in_scope` (`src/scope.rs:64-91`); the ID-substitution variant must not synthesize an
  off-scope URL. Redirects handled manually (`redirect::none`) so a chain cannot escape scope
  (SEC-01, `src/crawl.rs:9-12`).
- **Credential containment (reuse SEC-02).** Each identity's `AuthContext` only attaches its own
  creds on the authenticated origin (`src/auth.rs:242-289`); off-origin ⇒ no `Authorization`/no
  cookie. No new leak surface.
- **Politeness (reuse `src/ratelimit.rs` `HostRateLimiter`).** Replay multiplies request volume by
  N identities × K ids — throttle through the existing per-host limiter and cap ids-per-template
  (§2.3) so the scan stays polite and doesn't look like an enumeration attack.
- **No form submission / no auto-mutation** — consistent with v1 CRAWL-06 ("forms never
  auto-submitted", `src/destructive.rs:6-7`). GET-form replay only appends query params.
- **Bounded re-auth per identity** — `ReloginGuard` (`src/session.rs`) prevents an expired B session
  from spinning; gives up cleanly (`Outcome::GaveUp`).

---

## 6. Integration points (named symbols)

**Identifiers / candidate pool:**
- `surface::Endpoint { template, params }` (`src/surface.rs:52-58`) — `{id}` templates + observed
  param names = the IDOR classifier input.
- `surface::is_dynamic` / `is_uuid` (`src/surface.rs:171-212`) — reuse to recognize object-id path
  segments (and to classify substituted ids in the ID-swap variant).
- `surface::DiscoveredEndpoint { url, method, source }` (`src/surface.rs:65-72`) — JS-discovered
  candidates; `method` drives the GET-only gate; `source` becomes finding provenance.
- `surface::PageForm`/`Form`/`Input` (`src/surface.rs:19-48`) — GET-form candidates.
- `report::AttackSurface.pages[*]` (`PageEntry { url, status, auth_state }`,
  `src/report.rs:20-28,32-46`) — the **concrete observed-URL corpus** (values intact) + owner-time
  status; the replay input set.

**Identity / auth (multiple sessions):**
- `auth::Auth` (`src/auth.rs:45-64`) + `Auth::resolve` (`:85-115`) — per-identity mechanism, reused
  N times.
- `auth::AuthContext` (`:182-290`) — one per identity; `send()`/`apply()` keep SEC-02 per identity.
- `auth::AuthScope` (`:147-175`) — shared origin across identities.
- `auth::OriginScopedJar` (`:487-512`) + `auth::build_jar` (`:455-475`) — **one jar per identity**
  (isolation).
- `session::ReloginGuard` (`src/session.rs:73-223`) — one per stateful identity; bounded re-auth.
- `login::submit` / `oauth::obtain_token` (driven at `src/crawl.rs:377-403`) — per-identity bootstrap.

**Request execution / safety:**
- `fetch::build_crawl_client` (`src/fetch.rs:53-70`) — one client per identity (rustls,
  `redirect::none`).
- `scope::Scope::in_scope` (`src/scope.rs:64-91`), `scope::authority` (`:32-36`) — containment.
- `destructive::is_destructive` + `DEFAULT_BLOCKLIST` (`src/destructive.rs:12-47`) — read-only gate.
- `ratelimit::HostRateLimiter` — politeness across the multiplied request volume.
- Manual redirect logic (`src/crawl.rs:713-765`) — reuse for scope-/denial-aware redirect handling.

**Output (extend, don't fork):**
- Add an `idor_findings: Vec<IdorFinding>` field to `report::AttackSurface`
  (`src/report.rs:32-46`), serialized via the existing serde JSON/NDJSON + human-summary path
  (`report::AttackSurface` impl `src/report.rs:68-228`). Suggested shape:
  `IdorFinding { endpoint_template, request_url, method, owner_identity, accessed_by,
  owner_status, replay_status, similarity, verdict (Idor|CorrectAuthz|Public|Inconclusive|Review),
  evidence (statuses + sim + denial-marker + redirect target), source }`. Keep it a distinct field
  (like `discovered_endpoints`) so v1 consumers are unaffected.

---

## 7. Risks & prevention

| Risk | Prevention |
|---|---|
| **FP: public resource flagged as IDOR** | Triad anon-leg + A-vs-anon distinctness precondition (§3.2) — the primary guard; never flag if anon sees the same body. |
| **FP: soft-deny 200 (login page / empty shell)** | Auto-derived denial/login fingerprint + similarity to it, not status alone (§3.2). |
| **FP: per-user views on shared endpoints** | `sim(A,B) ≤ τ_lo` ⇒ B sees *its own* data, not A's ⇒ not IDOR; collection endpoints treated as shared. |
| **FN: threshold miscalibration** | Expose `τ_hi/τ_lo` as config; calibrate against probes; don't hardcode (POC MF-drift, §7.3). |
| **Session cross-contamination** | Per-identity `OriginScopedJar` + client; never share a jar. |
| **Data corruption / destructive action** | GET-only + `is_destructive` on URL & redirects + no form submission (§5). |
| **Scope escape via substituted id or redirect** | `Scope::in_scope` on every candidate + hop; manual redirect (SEC-01). |
| **Request-volume blowup / looks like an attack** | Dedup by template, cap ids/template, per-host rate limit (§2.3, §5). |
| **Re-importing POC hygiene debt** | Data-driven config, one live code path, fail-loud I/O, typed serde output (§4.3). |
| **Stale-body FP (data changed since crawl)** | Re-fetch A live at replay time; compare A/B/anon at the same instant (§3.2). |

---

## 8. Sources
- OWASP WSTG 4.5.4 — Testing for Insecure Direct Object References — owasp.org
- OWASP API Security Top 10 — API1:2023 Broken Object Level Authorization — owasp.org
- BOLA/IDOR differential-authorization methodology — StackHawk, SentinelOne, PortSwigger, Zuplo, Barracuda writeups (2023–2024)
- `similar` crate (pure Rust, dependency-free, `TextDiff::ratio()`) — docs.rs/similar, github.com/mitsuhiko/similar
- `strsim` 0.11.1 (Apr 2024, pure Rust normalized edit-distance) — crates.io/crates/strsim
- EvoCrawl POC map — `.planning/reference/evocrawl-poc/subsystems/02-replay-analysis.md` (replay/IDOR triad, oracles, landmines), `03-utils-login.md` (`generateReponsePair`, IDOR roles), `ARCHITECTURE.md`, `LANDMINES.md`
- v1 source — `src/surface.rs`, `src/report.rs`, `src/auth.rs`, `src/session.rs`, `src/scope.rs`, `src/destructive.rs`, `src/fetch.rs`, `src/crawl.rs`; `Cargo.toml` (musl/rustls constraints)
