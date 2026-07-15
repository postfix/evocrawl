# v2-XSS.md — Reflected + Stored XSS Detection (no live browser)

> Milestone: v2.0 Scanner. Dimension: **active reflected + stored XSS detection** by injecting into
> the v1 attack surface and confirming with a **response-only oracle** (no browser, no live DOM).
> Consumes v1's attack-surface output; does not re-crawl to build it.
> Constraints honored: single static musl binary (rustls, pure-Rust crates only); reflected+stored
> only (DOM-XSS deferred to v3/Tier-5, justified in §7); target-safety holds during injection (§6).
> External claims cited inline. Crate versions verified against `Cargo.toml` (already in tree) and
> crates.io on 2026-07-15.

---

## TL;DR verdict

Build a **canary-then-context-then-breakout** oracle, exactly the shape Wapiti and Burp use and that
nuclei recently added as a non-headless "context analyzer":

1. **Probe** the injection point with a unique, inert **canary marker** (random alphanumeric, no HTML
   metacharacters). Confirm it reflects at all, and **where** — capture every byte offset.
2. **Classify context** at each reflection offset (HTML text / attribute-quoted / attribute-unquoted
   / `<script>` / URL-attr / comment / CSS) by a local scan around the offset (html5ever tokenizer
   state is the principled version; a bounded byte-scan is the cheap version).
3. **Probe the escaping**: send a second marker wrapped in the *metacharacters that context needs to
   break out* (`< > " ' /` etc.) and check **which of those characters survive verbatim** in the
   response. This is the whole false-positive story: raw-reflected metacharacters ⇒ dangerous;
   HTML-entity-encoded / backslash-escaped / stripped ⇒ safe.
4. **Confirm** with a minimal context-specific payload that would *actually break out*, and verify the
   broken-out markup appears **unencoded** at the reflection offset. Report severity by whether JS
   execution is reachable (breakout confirmed) vs. mere HTML injection.

No JavaScript is executed to reach a verdict — the oracle is *"the exact bytes that would create a new
scriptable node appear raw in the server's HTML."* That is sound for reflected+stored server-rendered
XSS and is precisely the class this milestone owns. It is **unsound for DOM-XSS** (the sink is a live
JS DOM write, invisible in the response body) — see §7.

Everything needed is **already in the v1 dependency tree**: `reqwest` 0.13 (rustls) to issue injected
requests, `scraper` 0.27 (re-exports `html5ever`, pure-Rust, musl-clean) to tokenize for context,
`regex` 1.11 for marker search. **No new heavy or non-musl dependency is required.**

| | verdict |
|---|---|
| **Table-stakes** | Canary reflection probe; context classification for the 6 core contexts; raw-vs-encoded escaping check; context-specific breakout confirmation; stored-XSS inject-here/observe-there tracking; per-parameter dedup; scope+rate-limit+non-destructive injection. |
| **Differentiator** | Tokenizer-grounded context detection (not regex-guess); an explicit "reflected-but-encoded / HTML-injection-only / breakout-confirmed" severity ladder; reuse of v1's normalized `Endpoint`/`Form` surface so we inject each *distinct* param once, not each URL. |
| **Anti-feature (this milestone)** | Headless/browser dialog oracle (nuclei `waitdialog`); DOM source→sink taint; giant polyglot payload spraying; WAF-evasion payload zoos; blind/OOB XSS via external collaborator. All are v3/Tier-5 or out of scope. |

---

## 1. Injection contexts and their response-only recognition logic

For each context: what the reflection looks like, the breakout payload, and **how you confirm success
purely from the response bytes** (no JS run). "Canary" = a unique inert token, e.g. `evoxss9f3a2c7b`.
Recognition is always: *find the canary offset → inspect the surrounding bytes → decide the context →
check whether the breakout metacharacters survive raw.*

### 1.1 HTML text / element content — `<p>…HERE…</p>`, `<div>HERE</div>`
- **Breakout payload:** `<svg onload=evoBRK> ` or classic `<script>…</script>`; minimally `<x>MARK</x>`.
- **Recognition:** canary sits between a `>` and the next `<` with no enclosing quote/tag-open. Success
  = the literal bytes `<` and `>` of your injected tag appear **unencoded** adjacent to the marker
  (i.e. `<x>MARK` present, not `&lt;x&gt;MARK`). If `<`/`>` came back as `&lt;`/`&gt;`, it is encoded ⇒ safe.
- **Note:** even raw `<b>MARK</b>` reflecting proves *HTML injection*; a tag that creates a scriptable
  node (`<script>`, `<svg onload>`, `<img onerror>`) proves *XSS-capable*. Grade accordingly (§4).

### 1.2 HTML attribute value — quoted `<input value="HERE">` and unquoted `<input value=HERE>`
- **Quoted breakout:** `"><svg onload=evoBRK>` (close quote, close tag, new tag) — or, if `<`/`>` are
  filtered but the quote is not, stay inside the tag and add an event handler:
  `" autofocus onfocus=evoBRK x="` (PortSwigger's canonical attribute-injection vector). [PS-contexts]
- **Unquoted breakout:** a single space or `/` ends the attribute, so
  `x onfocus=evoBRK autofocus` needs no quote at all — unquoted attribute values are strictly *more*
  dangerous. Recognition must distinguish quoted vs unquoted because the required breakout char differs.
- **Recognition:** canary is inside `<tag … attr=[?"']?…canary…[?"']?…>`. Determine the delimiter by the
  byte immediately before the value run (`"`, `'`, or none). Success = that delimiter byte (or, for
  unquoted, a raw space/`>`) **survives unencoded** in the escaping probe. If the app encodes `"`→`&quot;`
  (quoted) or space/`<`→encoded (unquoted), the value is trapped ⇒ safe.

### 1.3 Inside an existing `<script>` block — `<script> var x = 'HERE'; </script>`
- **Breakouts, in preference order:**
  - **Close the element (context-independent):** `</script><svg onload=evoBRK>` — works regardless of the
    JS string quoting, because the HTML parser tokenizes `</script>` before the JS parser runs. [PS-contexts]
  - **Break the JS string literal:** `'-evoBRK-'` or `';evoBRK//` when inside `'…'`; backtick `${evoBRK}`
    inside a template literal (no terminator needed). [PS-contexts]
- **Recognition:** canary is within raw-text `<script>…</script>` content. **This is the context where
  naive "did my tag reflect" matchers give false *negatives*** — inside `<script>` the browser does NOT
  HTML-decode, so seeing `&lt;` there is different from HTML context. Confirm by: for the `</script>`
  breakout, the literal bytes `</script>` appear unencoded inside the block; for the string breakout, the
  quote char (`'`/`"`/`` ` ``) survives unescaped (not `\'`, not `&#39;`) at the marker offset.
- **Encoding trap to check:** apps that escape `'`→`\'` are safe *unless* they fail to escape `\` too
  (then `\'` neutralizes their backslash) — test both `'` and `\` survival. [PS-contexts]

### 1.4 URL / `href` / `src` attribute — `<a href="HERE">`, `<iframe src=HERE>`
- **Breakout:** if you control the *whole* URL value, `javascript:evoBRK` (or `data:text/html,…`) is a
  scriptable context **without breaking out of the attribute**. [PS-contexts] Otherwise fall back to the
  attribute breakout in §1.2.
- **Recognition:** canary begins a URL-typed attribute value. Success (pseudo-protocol) = the literal
  prefix `javascript:` survives at the value start and the value is not URL-encoded/prefixed by the app
  (many frameworks force `http://` or encode `:`). This is a **lower-confidence** context for a
  response-only oracle: `javascript:` URLs only fire on navigation/click, so grade as
  *potential/needs-interaction*, never as auto-firing.

### 1.5 HTML comment — `<!-- HERE -->`
- **Breakout:** `--><svg onload=evoBRK><!--` (close the comment, inject a tag, reopen to repair markup).
- **Recognition:** canary lies between `<!--` and `-->`. Success = the literal bytes `-->` and the new
  `<` survive unencoded. If the app encodes `-` sequences or `<`, it is safe. Comment context is common
  where debug/echo of input lands in templated comments.

### 1.6 CSS / `<style>` or `style="…"` — `<style>…HERE…</style>`, `<div style="color:HERE">`
- **Reality check:** modern browsers do **not** execute JS from CSS (`expression()` died with IE). So
  pure CSS context is **HTML-injection / CSS-injection**, not XSS-by-JS. The realistic escalation is to
  **break out of the `<style>`/`style` context back into HTML** (`</style><svg onload=evoBRK>` or, in a
  `style="…"` attribute, `"><svg onload=evoBRK>` which is really §1.2). Recognition = the `</style>` /
  quote breakout bytes survive raw.
- **Grade:** report standalone CSS injection (data-exfil via selectors, UI redress) as a lower-severity
  finding distinct from XSS; only the HTML breakout is XSS. Do not claim JS execution from CSS.

> **Coverage note.** JS template-literal (`${…}`), attribute-name injection (`<input HERE=x>`), and
> client-side template injection (AngularJS `{{…}}`) are real but niche; treat template-literal and
> attribute-name as extensions of §1.2/§1.3, and defer framework template injection (needs the framework
> executing = Tier-5) to v3. Wapiti's context taxonomy — `text`, `attrval`, `attrname`, `tag`, `comment`
> — maps 1:1 onto §1.1/§1.2/§1.5, and is a good enum to mirror. [wapiti-inj]

---

## 2. Oracle design without a browser

### 2.1 Unique canary markers
- Generate a per-injection **unique token**: a fixed inert prefix + random suffix, e.g.
  `evoxss` + 8 hex chars, matching `[a-z0-9]`, containing **no HTML metacharacters**. Wapiti calls this
  `get_random_string_payload()`; the point is the same. [wapiti-inj]
- Uniqueness per (endpoint, param, attempt) is what makes the oracle sound and enables stored-XSS
  attribution (§3): a marker found anywhere maps back to exactly one injection point.
- Keep a map `marker → InjectionPoint{url, param, method, context_probe_state}` for the whole run.

### 2.2 Context-aware reflection detection
- **Probe 1 (reflection):** submit the bare canary. Search the response body for every occurrence
  (`regex`/`memchr`-style scan). Zero occurrences ⇒ param not reflected ⇒ **stop** (no payloads wasted).
- **Classify each occurrence.** Two implementations, pick per cost:
  - **Principled:** feed the response to the **html5ever tokenizer** (re-exported by `scraper` 0.27,
    already a dep). The tokenizer's state when it emits the run containing the marker *is* the context:
    `Data`/`RawData(ScriptData)`/`RawData(Rcdata)`/tag-attribute-value/`Comment`/`RawData(StyleData)`.
    This is exactly the "tokenizer-based context analyzer" nuclei merged for non-headless XSS. [nuclei-ctx]
  - **Cheap:** a bounded byte-scan of, say, 256 bytes each side of the marker offset — track the last
    unclosed `<tag`, whether you're inside `"`/`'`, whether preceding text is `<script`/`<style`/`<!--`.
    Adequate for most cases; use the tokenizer when the cheap scan is ambiguous.
- Record the **delimiter** in play (quote char / none / inside-raw-text) — the escaping probe needs it.

### 2.3 Distinguishing raw-reflected (dangerous) vs encoded/escaped (safe)
This is the crux of FP control and is a **pure string comparison**, no browser:
- **Probe 2 (escaping):** submit a marker sandwiching the *specific metacharacters the classified context
  needs to break out* — e.g. text context: `evoLT<evoGT>evoQ"evoSQ'evoSL/`. Fetch and inspect the run.
- For each metacharacter, decide **survived vs neutralized**:
  - *Survived* = the literal byte is present adjacent to the marker (`<` as `0x3C`).
  - *Neutralized* = HTML-entity-encoded (`&lt;`, `&#60;`, `&#x3c;`), backslash-escaped (`\'` in JS),
    percent-encoded (`%3C` in a URL attr), or stripped/replaced.
- **Verdict rule:** a context is exploitable **iff the set of metacharacters that survived ⊇ the set that
  context's breakout requires.** Text needs `<` `>`; quoted-attr needs its quote (and `<`/`>` for the
  strong form, or just quote+`=`+space for the event-handler form); `<script>` string needs its quote or
  the `</script>` byte-sequence; comment needs `-->`+`<`. If a required char is encoded ⇒ **not
  vulnerable, no finding.** This single rule kills the dominant XSS-scanner FP: "my payload appears in the
  page" when in fact it's fully HTML-encoded.

### 2.4 Confirming the injected markup actually broke out of its context
- **Probe 3 (confirmation):** send a minimal, context-specific *real* breakout payload built from the
  chars proven to survive in Probe 2 — e.g. text: `<evoTAGa9>` (a bogus but well-formed element).
- **Re-tokenize** the confirmation response. Success = the tokenizer now reports a **new element/attribute
  node** (or, for the string-literal case, the marker is no longer inside the original string token) at
  the injection offset — i.e. the parse structure changed in the way the breakout intends. Because Probe 2
  already proved the bytes are raw, Probe 3 confirms they *land in a position that changes parsing*. That
  two-step (chars-survive AND structure-changed) is what separates a real breakout from an echo inside an
  attribute that merely happens to contain `<`.
- Prefer a distinctive nonce tag name (`<evoTAG…>`) so the confirmation match cannot collide with the
  app's own markup.

### 2.5 Keeping false positives low — checklist
1. **Baseline first.** Fetch the endpoint with a benign value; if the app already contains your marker
   pattern or errors identically, discount it. (Wapiti/ZAP both baseline before asserting. [wapiti-inj])
2. **Encoding check is mandatory** (§2.3) — never report on mere substring presence.
3. **Context must match** — the surviving chars must satisfy *that* context's breakout set (§2.3).
4. **Structure-change confirmation** (§2.4) — for the highest-confidence findings.
5. **Nonce tags/attrs** so confirmation can't alias real markup.
6. **Severity honesty:** encoded-reflection = no finding; raw HTML but only non-scriptable tags =
   *HTML-injection* (Wapiti `HtmlInjectionFinding`, Medium); scriptable breakout confirmed = *XSS*
   (reflected Medium, stored High). [wapiti-inj]

---

## 3. Stored XSS: inject here, observe there

Stored XSS breaks the "same request reflects" assumption — the payload is persisted at one endpoint and
surfaces on a *different, later-fetched* page. Design (mirrors Wapiti's `ModulePermanentxss`, which
depends on the reflected module and "checks whether tainted values injected by the XSS module appear in
other pages" [wapiti-inj]):

1. **Inject phase.** For every writable injection point (POST forms, PUT/PATCH endpoints, GET params that
   persist — comments, profiles, names), submit a **unique canary** (§2.1). Persist the map
   `marker → InjectionPoint` durably for the whole scan (survives across page fetches).
2. **Observe phase.** Re-fetch the **known observation surface** — every page in v1's output plus any page
   that the injection likely renders into (the injecting page itself re-fetched, listing/detail pages of
   the same resource). Scan each response for **any** stored marker. A hit whose marker maps to a
   *different* endpoint than the current page ⇒ **stored reflection** across the inject→observe boundary.
3. **Confirm on the observation page.** Run the same context-classify → escaping-check → breakout-confirm
   oracle (§2) **on the observation-point response**, because encoding can differ between the write path
   and the render path (input encoded on store but not on display, or vice-versa). The verdict is made
   where the marker is *rendered*, not where it was submitted.
4. **Attribution.** Report `injection_point` (where the payload was written) and `observation_point`
   (where it executed) as distinct fields — both are needed to fix and to reproduce.

**Cross-page tracking mechanics**
- The `marker → InjectionPoint` table is the join key; because markers are globally unique, a single
  full observation sweep attributes every hit unambiguously — no per-payload re-crawl needed.
- **Ordering:** inject *all* points first, then do *one* observation sweep — O(inject)+O(observe) instead
  of O(inject×observe). This is the efficient shape and matches Wapiti's two-module split.
- **Reachability caveat (state clearly):** we detect stored XSS only where the persisted value renders on
  a page we can reach and fetch with the current session. Payloads that surface only in an admin console,
  an email, or a JS-rendered widget are **not** observable this milestone (the latter is a Tier-5/v3 item,
  §7). Say so in the report rather than implying full stored-XSS coverage.

---

## 4. Payload strategy

### 4.1 Marker-first, then minimal context-specific — not polyglot spraying
- **Phase A: one inert canary probe** per injection point decides reflection + context + encoding
  (Probes 1–2). This is the cheap, safe, high-signal step and it prunes the vast majority of params
  before any HTML-bearing payload is sent.
- **Phase B: a *single* context-matched breakout** built from proven-surviving chars (Probe 3). Because
  context is already known, you send **one** targeted payload, not a list. This is strictly better than
  the classic "fire 50 polyglots and grep" approach: fewer requests, lower FP, and no reliance on a
  monster polyglot that a WAF flags wholesale.
- Keep a **small** context→payload table (one or two vectors per context from §1). A compact polyglot
  (e.g. a `"><svg onload=…>`-style vector that is valid in text *and* quoted-attr) is fine as a
  Phase-B fallback when context classification is ambiguous — but it is the exception, not the strategy.

### 4.2 Payload safety — do not vandalize the target
An active injector is more dangerous than a crawler; safety must hold *during* injection (milestone
constraint). Concretely:
- **Inert markers, not working exploits.** The confirmation payload creates a *bogus* element
  (`<evoTAGa9>`) or a no-op handler; it never calls real functions, never `fetch()`es out, never mutates
  data beyond the field under test. The oracle needs *parse structure*, not code execution.
- **No persistent junk beyond the field.** For stored contexts, write the marker into the *targeted
  input only*; never fan a payload across unrelated fields of a form. Prefer the shortest payload that
  proves the point so persisted content is minimal and easily identified/cleaned by the target owner.
- **Respect the v1 destructive guard.** Do NOT inject into destructive endpoints — reuse
  `destructive::is_destructive` / `DEFAULT_BLOCKLIST` (logout/delete/destroy/…) to *exclude* injection
  targets, exactly as the crawler excludes them from the frontier (CRAWL-06). Never auto-submit a form
  whose action is destructive.
- **Idempotency awareness.** Avoid re-submitting the same create-form repeatedly (see dedup §4.3) so we
  don't create N copies of a record. Prefer editing an existing resource's field over spawning new rows
  where the surface allows.
- **Scope + politeness are non-negotiable.** Every injected request goes through the same
  `scope::Scope::in_scope` check and the same `ratelimit::HostRateLimiter` as the crawler (SEC-01,
  CRAWL-05). Injection must never send auth material off-origin (SEC-02 still applies to injected
  requests — reuse the existing header/redirect guards). An off-scope form `action` is not injected.

### 4.3 Dedup — don't hammer the same parameter
- **Inject each *distinct* parameter once.** v1 already normalizes the surface: `Endpoint.params` is the
  *sorted union of observed param names* for a template with dynamic values collapsed, so `?id=1` and
  `?id=2` are one endpoint. Iterate injection points over the **normalized** surface, not raw URLs —
  this is the built-in dedup and it directly prevents hammering.
- Maintain a `tested: HashSet<(endpoint_template, param, context)>` so a param reached via multiple pages
  is probed once. Forms dedup by `(action, method, input.name)`.
- **Two-phase, not per-payload re-request:** Probe 1/2 can often be folded (send canary+escaping marker in
  one request when the field length allows), and Phase B sends at most one confirmation — so ≤3 requests
  per exploitable param, 1 per non-reflecting param.

---

## 5. Integration into the v1 model (named symbols)

**What feeds the injector (injection points):**
- `surface::Form { method, action, inputs: Vec<Input> }` and `surface::Input { name, kind }`
  (`src/surface.rs`) — each named input is a POST/GET injection point; `method`+`action` say where/how to
  submit. `kind` lets us skip non-injectable controls and prioritize `text`/`textarea`/`search`.
- `surface::PageForm { url, form }` — ties a form to the page it was found on (needed for stored-XSS
  observation: the injecting page is a prime observation point).
- `surface::Endpoint { template, params }` — the **normalized** query/path parameter inventory; iterate
  `params` as GET injection points per `template` (this is also the dedup key, §4.3).
- `surface::DiscoveredEndpoint { url, method, source }` — JS-discovered (Tier-2/3) endpoints, incl.
  POST-only/API endpoints never fetched; inject these too (with method from the record).
- The whole set arrives via `report::AttackSurface { pages, forms, endpoints, discovered_endpoints }`
  (`src/report.rs`) — the scanner reads a completed `AttackSurface`, it does **not** re-crawl to build it.

**Where reflection is observed:**
- The injector **issues its own HTTP requests** with the existing `reqwest` client (rustls, cookies) and
  reads the **response body via `.text()`** — because v1's `crawl::FetchedPage` (`src/crawl.rs`)
  intentionally stores only `{url, status, depth, discovered, auth_state}` and **discards the body**.
  So the scanner captures bodies itself at injection/observation time. (Flag for the architect: if a
  scan-mode wants to reuse crawl fetches, `FetchedPage`/`fetch_one` would need to optionally retain the
  body; the cleaner design is a dedicated injector fetch path that reuses the client + guards but keeps
  bodies only transiently.)
- **Observation surface for stored XSS** = `AttackSurface.pages` (all reachable URLs) re-fetched, joined
  by the global `marker → InjectionPoint` map (§3).

**Safety hooks to reuse (do not reimplement):**
- `scope::Scope::in_scope(&Url)` and `scope::authority` (`src/scope.rs`) — gate every injected request
  (SEC-01).
- `ratelimit::HostRateLimiter::wait(authority)` (`src/ratelimit.rs`) — throttle injection per host
  (CRAWL-05).
- `destructive::is_destructive(&Url, &blocklist)` + `DEFAULT_BLOCKLIST` (`src/destructive.rs`) — exclude
  destructive endpoints/forms from injection (CRAWL-06).
- Auth/session (`src/auth.rs`, `src/session.rs`) supplies the identity; SEC-02's credential-leak guard
  must continue to cover injected requests (never send auth material to an off-scope form action/redirect).

**Where findings go (output):**
- Extend `report::AttackSurface` with a new `findings: Vec<Finding>` (or a sibling report struct)
  serialized through the existing JSON/NDJSON path (`ReportFormat`, `AttackSurface::write*` in
  `src/report.rs`) and summarized by the existing human-summary renderer (OUT-01/OUT-02). A `Finding`
  should carry: `kind` (reflected-xss / stored-xss / html-injection), `severity`, `injection_point`
  (url, param, method), `observation_point` (for stored), `context`, `evidence` (surviving chars +
  matched breakout bytes), and `confidence`. Mirror Wapiti's finding classes:
  `XssFinding`=Medium(reflected), `StoredXssFinding`=High, `HtmlInjectionFinding`=Medium. [wapiti-inj]

---

## 6. Target-safety during active injection (summary of the invariants)

The active scanner must not become the liability v1's SEC-* requirements were written to prevent. Every
injected request MUST: be `in_scope` (SEC-01); go through the per-host rate limiter (CRAWL-05); avoid
destructive endpoints/forms (CRAWL-06); never leak auth material off-origin (SEC-02); use inert
markers/no-op payloads (§4.2); and write the minimum persistent content, deduped per parameter (§4.3).
These are reuses of existing v1 guards, not new policy — which is the point: the injector is a new
*consumer* of the same safety layer, and the v1 security review (phase 1, gating) should confirm those
guards hold on the injection path too.

---

## 7. What DOM-XSS needs that we DON'T have — and why it's a v3/Tier-5 item

DOM-based XSS is **explicitly out of scope this milestone**, and the boundary is defensible on
first principles, not convenience:

- **The sink is invisible in the HTTP response.** DOM-XSS occurs when client JS reads an attacker-
  controlled *source* (`location.hash`, `location.search`, `document.referrer`, `postMessage`, …) and
  passes it to a *sink* (`innerHTML`, `document.write`, `eval`, `setAttribute('href', …)`) **in the live
  DOM, after the page loads.** The server-rendered HTML we inspect **never contains the injected markup** —
  it's constructed in the browser at runtime. A response-only oracle (§2) therefore *cannot observe it*;
  there is nothing to match. PortSwigger classifies DOM XSS as a distinct category precisely because the
  data flow is client-side. [PS-contexts]
- **Confirming it requires executing the page's JS against a real DOM** — i.e. loading the document,
  running its scripts, driving the source, and detecting the sink firing (nuclei's *headless* `waitdialog`
  oracle is exactly this: navigate in a real browser and catch the `alert()` dialog). [nuclei-headless]
  That needs a **real DOM + JS engine + HTML/CSS/event semantics** — which is the v2 **Tier-5 sidecar**
  (WPE/JavaScriptCore or Servo/SpiderMonkey) described in `MILESTONES.md`, and whose **taint
  instrumentation** (source→sink through the live DOM) is the stated substrate for the DOM-XSS detector.
- **QuickJS (v1 Tier-4) cannot substitute.** RENDER-04 is a bounded *logic* engine with no real DOM;
  `MILESTONES.md` states plainly "QuickJS is a bounded logic engine and cannot do a real DOM." So even the
  existing JS tier does not give us a DOM-XSS oracle.
- **Conclusion:** reflected+stored XSS is fully detectable from HTTP responses with the crates we already
  ship (single static binary, no browser). DOM-XSS is a **different oracle** requiring the
  self-containment-breaking Tier-5 renderer + taint — correctly deferred to v3. Attempting a
  response-only DOM-XSS heuristic (e.g. grepping JS for `location→innerHTML`) would be a static-analysis
  *lead generator*, not a *confirming oracle*, and would inflate FPs against this milestone's "confirm
  with an oracle" bar. If any DOM signal is wanted now, emit it as an un-confirmed *hint* feeding v3, never
  as an XSS finding.

---

## 8. Prior art (borrow the ideas; cited)

| tool | reflected oracle | stored oracle | context handling | what we borrow |
|---|---|---|---|---|
| **Wapiti** (`mod_xss`, `mod_permanentxss`, `xss_utils`) | inject `get_random_string_payload()` random marker → `get_context_list()` classifies (`text`/`attrval`/`attrname`/`tag`/`comment`) → `generate_payloads()` context-specific → `check_payload()` confirms [wapiti-inj] | `mod_permanentxss` *depends on* `mod_xss`; checks whether tainted markers appear on **other** pages [wapiti-inj] | explicit context enum + per-context payloads; FP prevention via baseline + context verification + multi-test [wapiti-inj] | **the whole marker→context→payload→confirm pipeline (§2), the two-module reflected/stored split (§3), and the context enum (§1).** Closest match to our design and constraints (pure HTTP, no browser). |
| **OWASP ZAP** (Reflected XSS active rule, alert 40012) | active-scan injection of attack vectors, checks reflected/unescaped in response; passive+active [zap-40012] | separate stored-XSS handling | context-informed vectors | baseline + reflection-in-response confirmation; severity/alert modeling; align finding taxonomy. |
| **Burp Suite** | canary reflection, then per-context probing of which metacharacters survive, then targeted breakout | crawl+audit correlates persisted input | rich per-context breakout library [PS-contexts] | **the "probe which chars survive, then break out" escaping model (§2.3–2.4)** — the FP-control core. |
| **nuclei** | *non-headless:* tokenizer-based **XSS context analyzer** — canary injection, classify HTML context, decide exploitability [nuclei-ctx]; *headless:* `waitdialog` catches real `alert()` [nuclei-headless] | template-driven | tokenizer context classification (non-headless) | **tokenizer-grounded context detection (§2.2)** for the non-headless path; the `waitdialog` headless path is exactly the DOM/browser oracle we defer (§7). |

Key external references:
- Wapiti injection modules (marker, context list, permanent/stored split, FP prevention, finding
  severities): https://deepwiki.com/wapiti-scanner/wapiti/5.2-injection-attack-modules and source
  `wapitiCore/attack/mod_xss.py`, `mod_permanentxss.py`, `net/xss_utils.py`
  (https://github.com/wapiti-scanner/wapiti). [wapiti-inj]
- PortSwigger Web Security Academy — XSS contexts (text/attribute/script/href/comment, breakout vectors,
  encoding traps): https://portswigger.net/web-security/cross-site-scripting/contexts [PS-contexts]
- OWASP ZAP Reflected XSS alert 40012: https://www.zaproxy.org/docs/alerts/40012/ [zap-40012]
- nuclei tokenizer-based XSS **context analyzer** (non-headless, canary + HTML-context classification):
  https://algora.io/claims/ut5FT8LRELnkngNn and https://algora.io/claims/VFAA4hB1S9qdJwbK [nuclei-ctx]
- nuclei headless `waitdialog` XSS detection (the browser oracle we defer to v3):
  https://projectdiscovery.io/blog/simplifying-xss-detection-with-nuclei [nuclei-headless]
- OWASP WSTG — Testing for Reflected XSS (methodology):
  https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/01-Testing_for_Reflected_Cross_Site_Scripting

---

## 9. Risks + prevention

| risk | prevention |
|---|---|
| **False positives from encoded reflection** (payload appears but is `&lt;`-encoded) | Mandatory escaping check (§2.3): report only when the *required* breakout chars survive **raw**; structure-change confirmation (§2.4). Never match on substring alone. |
| **False negatives inside `<script>`** (browser doesn't HTML-decode there) | Context-specific recognition (§1.3): confirm quote/`</script>` byte survival, not HTML-entity state. Use the tokenizer's `ScriptData` state (§2.2). |
| **Vandalizing / corrupting the target** during injection | Inert no-op markers, minimal persisted content, reuse `destructive::is_destructive` to exclude, no auto-submit of destructive forms, dedup to avoid record spam (§4.2–4.3). |
| **Leaving crawl scope / leaking auth via injected requests** | Every injected request through `scope::Scope::in_scope` + SEC-02 credential guard + `HostRateLimiter` (§5–6). Off-scope form actions not injected. |
| **Hammering the same parameter / request blow-up** | Iterate the **normalized** `Endpoint`/`Form` surface; `tested` set keyed by `(template, param, context)`; ≤3 requests per exploitable param (§4.3). |
| **Over-claiming coverage** (DOM-XSS, admin-only render, email-only stored) | Explicit scope statements in the report (§3 caveat, §7); DOM signals emitted as v3 *hints*, never findings. |
| **Body handling** — v1 discards response bodies | Injector owns its fetch path (reuses client+guards), keeps bodies transiently; don't bloat `FetchedPage` (§5). |
| **Tokenizer edge cases / malformed HTML** | html5ever is error-tolerant (spec tokenizer); fall back to the bounded byte-scan when the tokenizer state around the marker is ambiguous (§2.2). |
