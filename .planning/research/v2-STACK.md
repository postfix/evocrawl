---
author: StackSafetyResearch (librarian subagent)
responsible: architect
kind: research-candidate
milestone: v2.0 — Scanner (active detection)
status: draft-for-synthesis
grounding: HIGH — crate versions verified against the crates.io sparse index (index.crates.io) AND
  the repo's own Cargo.lock on 2026-07-15; prior-art + safety claims cited to primary/vendor docs.
scope: (A) Rust crates + prior-art architecture for a musl-static active injection/replay scanner;
  (B) active-scanner target-safety pitfalls + prevention mapped to owning phase.
non-goals: XSS-detector internals (see v2-XSS candidate), IDOR-detector internals (see v2-IDOR),
  engine/search internals (see v2-ENGINE), Tier-5 real-DOM / DOM-XSS (deferred to v3).
sources:
  - Cargo.toml / Cargo.lock / rust-toolchain.toml (this repo)
  - src/{cli,config,surface,report,scope,ratelimit,destructive,session,auth}.rs (v1 integration points)
  - crates.io sparse index (index.crates.io) — every version below
  - OWASP ZAP docs (Alert 40012 reflected-XSS; Access Control Testing add-on)
  - ProjectDiscovery nuclei docs (fuzzing/placeholders/extractors/matchers)
  - PortSwigger Burp Autorize; OWASP WSTG (access-control / two-session)
  - Jeremiah Grossman "the dangers of automated web app scanning"; ZenGRC / Attaxion (scanner risk)
---

# EvoCrawl v2.0 — Scanner Stack + Target-Safety (research candidate)

> **Headline verdict.** The active scanner needs **almost no new crates**. The detection
> engine's hot-path primitives — multi-pattern canary search (`aho-corasick`), fast substring
> (`memchr`), CSPRNG marker entropy (`getrandom`), HTML parsing (`scraper`/`html5ever`), regex
> (`regex`) — are **already compiled into the v1 binary** (transitively; confirmed in `Cargo.lock`).
> Promoting them to direct deps is **zero binary/compile cost and adds no C/OpenSSL**. The single
> genuinely-new dependency worth adding is **`similar` 3.1.1** (pure-Rust text diff) for IDOR
> response comparison — and even that is optional (a hand-rolled token-shingle Jaccard over existing
> crates avoids it). The scanner stays a **single static musl+rustls binary**.

---

## Guiding constraints (recap, from REQUIREMENTS/MILESTONES + task brief)
Rust+tokio · single **static `x86_64-unknown-linux-musl`** binary · **rustls, never OpenSSL/native-tls/C-TLS**
· detectors consume v1's **existing attack surface** (no re-crawl) · reflected + **stored** XSS only
(no browser/DOM this milestone; DOM-XSS deferred to v3 Tier-5) · **active = dangerous**: SEC-01 scope /
SEC-02 cred-safety / destructive-avoidance / rate control MUST hold *during injection* · the
**independent v1 security review is Phase 1 and gates everything**.

---

# PART A — Stack + prior art

## A1. What's already in the tree (reuse-first — this is the whole story)

Verified in `Cargo.lock` on 2026-07-15: these are **already linked** (pulled transitively today), so a
detector using them costs **zero** extra dependency surface, compile time, or binary size, and cannot
introduce a C/TLS regression.

| Concern (scanner) | Crate | Ver in lock | How it's already pulled | musl-static |
|---|---|---|---|---|
| Injection/replay transport | **reqwest** | 0.13 (rustls) | direct dep (v1) | ✅ (rustls+ring) — **do NOT add a 2nd HTTP/TLS stack** |
| HTML context parse (reflection) | **scraper** | 0.27.0 | direct dep (v1 extract) | ✅ pure Rust |
| — its HTML5 tokenizer/tree | **html5ever** | 0.39.0 | via scraper | ✅ pure Rust |
| Reflection-context / marker regex | **regex** | 1.13.0 | direct dep (v1) | ✅ pure Rust |
| Multi-canary simultaneous search | **aho-corasick** | 1.1.4 | via regex/regex-automata | ✅ pure Rust (MSRV 1.60) |
| Fast single-substring canary check | **memchr** | 2.8.3 | via regex/aho-corasick | ✅ pure Rust |
| CSPRNG marker entropy | **getrandom** | 0.2.17 (+0.3.4/0.4.3) | via ring (TLS) / rand | ✅ (ring is already static) |
| RNG (if a distribution is wanted) | **rand** | 0.8.7 / 0.9.5 | transitive (governor jitter, etc.) | ✅ pure Rust |
| Per-host injection rate control | **governor** | 0.10 | direct dep (v1 politeness) | ✅ pure Rust — reuse `HostRateLimiter` |
| Concurrency fan-out | **futures** | 0.3 | direct dep | ✅ `buffer_unordered(N)` |
| Scope checks on injection targets | **url** | 2.5 | direct dep | ✅ reuse `scope::Scope`/`authority` |
| Findings model + output | **serde/serde_json** | 1 | direct dep | ✅ extend `report::AttackSurface` |

> Practical rule for the architect: **before proposing any new detection crate, check `Cargo.lock`.**
> Most "obvious" needs are already satisfied. Promoting a transitive crate to a direct `[dependencies]`
> entry only pins intent; it does not grow the graph.

### Why these specific primitives
- **`aho-corasick` (multi-pattern)** — the scanner tracks *many* live canaries per crawl (one per
  injected input × response). Scanning each response body once for the whole current canary set with a
  single Aho-Corasick automaton is `O(n)` in body length regardless of canary count, vs. N passes.
  This is the exact "look for the unique token in the response body" step ZAP/nuclei perform, done at
  crawl throughput. `memchr` covers the single-canary fast path.
- **`getrandom` for markers** — canary tokens MUST be **unpredictable and collision-free** so a
  reflection can be attributed to *this* injection and not to pre-existing page content or another
  probe (ZAP uses a random token inside its probe, e.g. `alert("147230578")`; nuclei ships
  `rand_str_alpha(n)`). `getrandom` reads the OS CSPRNG with no allocator/event-loop baggage and is
  already present via `ring`. A marker scheme like `evoc{16-hex}` (per injection) + a monotonic
  counter for human-readable correlation is enough; no `uuid` crate needed.
- **`scraper`/`html5ever` for context** — reflection *presence* is necessary but not sufficient:
  exploitability depends on **HTML context** (element text vs. attribute value vs. `<script>` body vs.
  URL/`href` vs. comment). Reusing the v1 HTML parser to locate the canary node and classify its
  context is what separates a real finding from a benign echo (see FP control, §A5). Run in
  `spawn_blocking` as v1 already does for extraction.

### The one new dep worth its weight
| Concern | Crate | Latest ver (verified) | musl-static | Verdict |
|---|---|---|---|---|
| IDOR response-body diff / similarity ratio | **similar** | **3.1.1** (2026-05-23; MSRV **1.85**) | ✅ pure Rust; optional `bstr`/`unicode` features OFF by default | **ADD (optional)** — clean Myers/patience diff + `TextDiff::ratio()` for "are these two responses substantially the same?" MSRV 1.85 ≤ repo toolchain **1.96.0**, edition 2024. |

Alternatives considered (and why `similar` wins or is skippable):
- **`strsim`** (Levenshtein/Jaro/Sørensen) — lighter, but edit distance over whole HTML bodies is
  noisy and `O(n·m)`; better for short strings than page-sized diffs.
- **Hand-rolled token-shingle Jaccard** over the existing tokenizer + a `HashSet` (std only) — the
  *recommended default*: cheap, allocation-light, and good enough for the IDOR "same-shape response"
  test (status + normalized-length band + shingle overlap). Reach for `similar` only if a
  human-readable diff artifact is wanted in the finding evidence.
- **Do NOT** add `ssdeep`/fuzzy-hash C libs (break static/musl cleanliness for marginal gain).

### Explicitly rejected (musl/TLS or scope hazards)
- Any second HTTP client (`ureq`, `hyper` direct, `isahc`/`curl`) — **`isahc`/`curl` pull libcurl+C
  TLS**; `hyper` direct duplicates what reqwest wraps. Reuse the one reqwest 0.13 rustls client.
- `openssl`/`native-tls`/`openssl-sys` in any transitive form — **hard fail** the static-musl goal
  (BUILD-01). CI already builds `--target x86_64-unknown-linux-musl`; keep `cargo tree -e no-dev`
  clean of `*-sys` C-TLS crates as a gate.
- Headless-browser drivers (`chromiumoxide`, `fantoccini`, `thirtyfour`) — **out of scope**: no
  browser this milestone; they need external Chrome and break single-binary. (Belongs to v3 Tier-5.)

## A2. Prior-art scanner architectures — what to borrow as *design* (not code)

| Tool | Reflected-XSS module | IDOR / access-control module | Design to steal |
|---|---|---|---|
| **OWASP ZAP** — *Cross Site Scripting (Reflected)*, **Alert 40012** | Enumerate **input vectors** (query, POST, form fields incl. hidden, headers like `Referer`/`Cookie`); inject a probe carrying a **unique random token**; check the token/script is reflected **unencoded**; do **context analysis** (attribute vs. text vs. `<script>` vs. event handler) and craft **break-out** payloads (`"><script>…`); retry with alternate chars if some are stripped; raise with a **confidence level** by content-type/threshold. | **Access Control Testing add-on**: define users+auth, mark "unauthorized-request" signature, set per-node **Allowed/Denied** rules (URL-tree inference), then request every node **as each user** and flag rule violations. | (1) input-vector taxonomy; (2) **unique-token oracle**; (3) **context-aware confidence** not raw reflection; (4) declarative allow/deny access matrix. |
| **nuclei** (ProjectDiscovery) | **Template-driven fuzzing**: `{{fuzz}}` placeholders mark injection points (query/path/header/cookie/body); `payloads` wordlists; `matchers` (`word`/`regex`) confirm reflection; `extractors` (`regex`/`kval`/`json`/`internal`) capture reflected/dynamic values for multi-step reuse; helpers like `rand_str_alpha(8)`. Behavioral (JS-exec) verification only in optional headless mode. | (indirect) multi-request workflows + extractors enable auth-token reuse across steps. | **Data-driven detector definition** (payload set + injection point + matcher/extractor) → keep XSS/IDOR rules as **declarative config**, not hardcoded, so new payloads don't need code. **`internal` extractors** = the pattern for CSRF-token/session carry-over during injection (v1 already captures CSRF in form login). |
| **Burp Autorize** | — | **Differential replay**: hold a low-priv identity's cookie/token; for each request seen as high-priv, **silently replay with the low-priv creds** and compare; enforcement decided by **status code + headers + body content + regex + response length**; verdicts **enforced/bypassed/uncertain** (green/red/yellow). Covers vertical, horizontal, and unauthenticated access. | **This is the reference IDOR design**: replay the *same* request under *different identities*, decide by a **multi-signal comparator**, and expose a 3-state verdict (never a boolean) — the yellow/uncertain bucket is the FP firewall. |
| **wapiti** | Injects a **unique random string**, then re-parses the response with its own HTML parser to classify the reflection context and pick a working payload family (anomaly/reflection based, no browser). | — | Reflection→context→payload-family selection loop = the reflected-XSS core we can do statically. |
| **Arachni** | "Trainer" re-analyzes responses to discover new vectors; **meta-analysis / verifier** stage re-issues candidate findings to cut false positives; platform fingerprinting trims the payload set. | Has access-control style checks via session/role config. | **Two-phase detect→verify** (candidate then independent re-confirmation) and **fingerprint-driven payload pruning** to cut request volume (a safety win too). |

**Synthesis for EvoCrawl.** Adopt the common skeleton every one of these shares:
`inject unique-marker probe at a typed injection point → observe response → oracle (reflection+context
or differential) → independent verify → evidence-bearing finding`. Keep detectors **declarative**
(payloads + injection-point kind + oracle) like nuclei so the corpus grows without code churn, and make
IDOR a **multi-signal differential replay** like Autorize with an explicit *uncertain* verdict.

## A3. CLI / config integration (`src/cli.rs`, `src/config.rs`)

v1 uses clap-derive with a single `Crawl` subcommand and a figment-layered `Config`
(defaults → TOML → `EVOCRAWL_*` env → CLI), with secrets wrapped in `config::Secret` (redacted
`Debug`, SEC-02). Two viable shapes; **recommend (a)** for continuity, note (b) for a clean scan-only
run over a saved surface:

**(a) Extend `Crawl` with an opt-in scan pass (default OFF — safety):**
```
--scan <kinds>            # comma list: xss,idor (empty/absent = crawl only, v1 behavior)
--scan-max-requests <n>   # hard cap on *injection* requests (separate from --max-pages)
--scan-rate <r>           # req/s for injection, defaults to (and never exceeds) crawl --rate
--scan-dry-run            # plan + count injections, send none (safety preview)
--xss-payloads <file>     # override built-in payload corpus (nuclei-style)
--idor-identity <spec>    # repeatable: name=<cookies-file|cookies-json|headers-file>
--idor-baseline <name>    # which identity's requests are the replay baseline
--no-scan-destructive     # (default) never inject into destructive-flagged actions
```
**(b) New `Scan` subcommand** that reads a v1 `AttackSurface` JSON (`--surface report.json`) and injects
without re-crawling — matches "detectors build on top of v1's output, they do not re-crawl". Good for
re-running detection with new payloads against a captured surface.

**Config additions** (mirror the AUTH pattern: plain fields + `Secret` for anything sensitive):
`scan_kinds: Vec<String>`, `scan_max_requests: usize` (default e.g. 2000), `scan_rate_per_sec: u32`
(default = `rate_per_sec`), `scan_dry_run: bool`, `xss_payloads_path: Option<String>`,
`idor_identities: Vec<Identity>` (each = label + reuse of the **existing `session`/cookie-import
plumbing**: Netscape/JSON cookies, headers-file, or a full auth mechanism), `idor_baseline: Option<String>`.
Multi-identity is the load-bearing new config: **reuse `src/session.rs` + `src/auth.rs`** to build one
authenticated `reqwest` context *per identity* rather than inventing a parallel auth path.

**Defaults must be safe:** scanning is **off unless `--scan` is passed**; injection inherits (and is
capped by) the crawl's scope, rate, robots, and destructive filter.

---

# PART B — Target-safety pitfalls (an active scanner can damage the target)

Active scanners "directly interact … by sending test traffic and probes"; done wrong they cause
**system disruption, destructive/non-idempotent writes, and DoS** (connection-pool / session /
bandwidth / log-disk exhaustion) — Jeremiah Grossman's canonical warning and modern scanner-risk
guidance both stress this. The scanner is a **bigger** liability than the v1 crawler because it
*mutates* requests and *replays* under identities. Every v1 SEC control must therefore hold **at the
moment of injection**, not just during discovery.

## B1. Concrete pitfalls → prevention → owning phase

Owning-phase labels use a proposed v2 phase model (to be firmed in ROADMAP). **P1 = independent
security review (gates all).** Then: **P2 = detection-engine core** (injection/replay harness + safety
gating + evidence + findings model); **P3 = reflected-XSS**; **P4 = stored-XSS**; **P5 = IDOR /
differential access-control**. Cross-cutting safety is owned by **P2** and *audited* by **P1**.

| # | Pitfall (what goes wrong) | Prevention (concrete) | Owns |
|---|---|---|---|
| 1 | **Injecting into destructive/state-changing actions** (delete/logout/purge forms & links) → data loss. | Route **every** injection candidate through `destructive::is_destructive` (path+query blocklist) **before** building the request; also skip forms whose action is destructive. Extend the check to the **form action + submit intent**, not just links. Default-deny; `--no-scan-destructive` gated + logged. | P2 (guard), P1 (audit) |
| 2 | **Non-idempotent method abuse** — blindly injecting into `POST/PUT/PATCH/DELETE` creates/mutates rows, spams inboxes, exhausts resources. | **Default to GET/query-param injection**; treat state-changing methods as **opt-in** and, when enabled, prefer **read-shaped** probes. For XSS, prefer reflected (GET) vectors; **stored-XSS writes are the sharp edge** — see #7. Mark each injection with method-risk in evidence. | P2, P3/P4 |
| 3 | **Scope escape during injection** (SEC-01) — a mutated URL, redirect, or extracted next-hop leaves the authorized authority (SSRF-shaped). | Re-run `scope::in_scope` on the **final** injection URL *and* on any redirect target; reuse v1's redirect-scope enforcement. Never let a payload-derived/`Location` URL widen scope. Injection frontier = **subset** of the crawl scope. | P2, P1 |
| 4 | **Credential leakage while injecting** (SEC-02) — auth headers/cookies/bearer/OAuth follow a cross-origin redirect or get echoed into a stored payload. | Reuse the SEC-02 guard: attach auth material **only** to in-origin requests; on off-origin redirect, strip it. **Never place a real credential inside a payload/marker.** For IDOR, keep each identity's jar isolated (per-identity `reqwest` client / cookie store) so identity A's cookie never rides identity B's request except in the *controlled* replay. | P2, P1 |
| 5 | **DoS by volume** — injection multiplies requests (inputs × payloads × identities); crawler-grade rate is too fast for active probing → connection-pool/CPU/session/log-disk exhaustion. | Reuse `ratelimit::HostRateLimiter` for injection but with a **separate, lower `--scan-rate`** (≤ crawl rate); enforce a **hard `--scan-max-requests` budget** distinct from `--max-pages`; bound concurrency via the existing `buffer_unordered` fan-out; cap payloads-per-input and identities. Provide `--scan-dry-run` to size the blast first. | P2 |
| 6 | **Login/session-storm** — repeatedly re-authing (esp. multi-identity IDOR) spawns sessions/threads server-side → DoS; also risks account lockout. | Authenticate **once per identity**, cache the session (reuse `session.rs`); reuse v1's **bounded re-login (AUTH-06)** backoff — never an unbounded relogin loop under injection. Detect + stop on lockout markers. | P2, P1 |
| 7 | **Persisting harmful stored payloads** — stored-XSS probes leave live `<script>`/beacons in other users' pages; noisy destructive content pollutes the app. | Stored-XSS payloads must be **inert, self-identifying, and non-executing as an oracle**: use a **unique marker whose presence (not execution) is the signal** (e.g. a benign sentinel string / harmless tag attribute), never a live `alert()`/network-beacon. Prefer markers that are trivially greppable and clearly test-authored (`evoc-STOREDXSS-{id}`). Record every write location so a human can find/remove it. Guidance: keep injection payloads "as safe and non-invasive as possible (e.g. avoid injecting live JavaScript)". | P4, P1 |
| 8 | **False positives** flood the report → tool distrust, or **false negatives** hide real bugs. | See §B2 — engine-level: unique-marker attribution, context-aware confirmation, differential *uncertain* bucket, detect→verify two-phase (Arachni), stable dedup on the surface's normalized endpoint template. | P2 (framework), P3/P4/P5 |
| 9 | **No reproducible evidence** — a finding a human can't re-verify is worthless and dangerous to act on. | See §B3 — every finding carries the exact request (method/URL/param/payload, secrets redacted), the response excerpt showing the marker in context, the oracle decision, and a curl-style repro. | P2, all detectors |
| 10 | **Bolting detection onto the crawl loop naively** — reusing the crawl frontier for injection double-fetches, races the visited-set, or re-crawls; injection responses pollute discovery. | Detection is a **separate pass over the finished surface** (`SurfaceInventory`/`PageForm`/`Endpoint`/`DiscoveredEndpoint`), not new frontier edges. Injection responses are **not** fed back into the crawl frontier (avoids amplification + scope drift). Keep the detector engine a distinct module consuming `report::AttackSurface`. | P2 |

## B2. False-positive / false-negative control (engine level)

- **Attribution via unique markers (kills the biggest FP class).** Never conclude "reflected" from a
  generic payload substring; require the **per-injection CSPRNG marker** to appear, so pre-existing
  page text or a sibling probe can't be mistaken for a hit (ZAP's random-token rationale).
- **Context confirmation, not raw reflection (FP↓).** Parse with `scraper` and classify *where* the
  marker landed (text / attribute / `<script>` / URL / comment); only escalate to "likely
  exploitable" when the context + which special chars survived (`< > " ' /`) actually permit
  breakout. Report benign echoes at low/no confidence — mirrors ZAP's confidence tiers.
- **Differential *uncertain* bucket for IDOR (FP↓, FN-visible).** Compare replayed responses on
  **multiple signals** (status, normalized length band, body similarity via shingle-Jaccard or
  `similar::ratio()`, presence of the baseline identity's private marker data). Emit
  **enforced / bypassed / uncertain** (Autorize's 3-state) — the *uncertain* bucket surfaces
  ambiguous cases for human triage instead of silently dropping (controls FN) or over-claiming (FP).
- **Two-phase detect→verify (FP↓).** Candidate hit → **independent re-request** to confirm
  determinism (Arachni's meta-analysis). Flaky/one-shot reflections are demoted.
- **Baseline/negative controls (FP↓).** Send a *non-payload* marker (plain random string) to
  distinguish "input is reflected at all" from "dangerous chars survive"; compare against the
  un-injected baseline response captured during v1 crawl.
- **Dedup on the surface model (noise↓).** Key findings by the v1 **normalized endpoint template +
  param name** (`Endpoint.template`/`params`) so `?id=1` and `?id=2` collapse to one finding — reuse
  `surface::canonical`, don't reinvent.
- **FN guards.** Cover the full **input-vector taxonomy** (query, path, POST body, form fields incl.
  hidden, and relevant headers/cookies) like ZAP — a detector that only tries query params misses
  most surface. Track "tested but no signal" vs. "untested" so coverage gaps are visible, not silent.

## B3. Evidence / reproducibility (extend `report::AttackSurface`)

Add a `findings: Vec<Finding>` arm to the v1 report (keep JSON/NDJSON + human summary; reuse the
`tag()`/`kind` pattern already in `report.rs`). Each **Finding** MUST carry:
- `kind` (`reflected-xss` | `stored-xss` | `idor`), `severity`, `confidence` (tiered, not boolean).
- **The exact probe**: method, final URL, injection point (param/field/header + `Endpoint` template),
  the payload/marker used — **secrets redacted via `Secret`** (SEC-02 must hold in the *report* too).
- **Oracle evidence**: for XSS, the response excerpt showing the marker **with its HTML context** and
  which chars survived; for IDOR, the two/three response signatures (status/len/similarity) + the
  identities involved + the 3-state verdict + what private datum leaked.
- **A repro**: a copy-pasteable request (curl-style) a human can replay, plus the observed vs. expected
  outcome. This is what makes a finding actionable and is itself a safety feature (no acting on
  unverifiable claims). Guidance across scanner-safety sources: document + verify every finding.

## B4. Phase-1 (security review) is the gate — implications for this stack
The independent review targets exactly the surfaces this scanner *reuses and stresses*: the auth
subsystem (SEC-02 taint from creds → outbound request/report), SEC-01 redirect/SSRF containment, the
destructive guard, and the bounded QuickJS sandbox. Because the scanner **replays under multiple
identities and mutates requests**, it multiplies the blast radius of any weakness the review finds.
**Do not build detectors on an unreviewed base**: the review's findings may add required guards
(e.g. stricter per-identity cookie isolation, redirect re-validation on injected URLs) that the P2
engine must honor by construction. SMTC taint specs authored during P1 (source = creds/identity jar,
sink = outbound request to off-origin / report field) should be **re-run against the scanner code** as
a P2 gate.

---

## Open items for the architect (synthesis)
1. **Confirm `similar` vs. hand-rolled Jaccard for IDOR** — recommend starting std-only (shingle
   Jaccard) and adding `similar` 3.1.1 only if diff-artifact evidence is wanted. Either way, **no new
   C/TLS**.
2. **CLI shape** — pick (a) `--scan` on `Crawl` vs. (b) `Scan` subcommand over a saved surface;
   (b) best matches "no re-crawl", (a) best matches one-command UX. Could ship both.
3. **Payload-corpus format** — adopt a nuclei-style declarative payload+matcher file so the XSS corpus
   grows without code (keep a safe built-in default embedded in the binary).
4. **Gate wiring** — add a CI check that `cargo tree -e no-dev --target x86_64-unknown-linux-musl` shows
   **no `openssl*`/`*-native-tls`/libcurl `*-sys`** crate, and that the scan modules add no new C dep.
5. **Owning-phase labels above are a proposal** — reconcile with the final v2 ROADMAP (P1 review is
   fixed as the gate; P2 owns cross-cutting safety + engine + evidence).
