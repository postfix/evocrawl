# v7.0 Research — Per-family SOUND in-band black-box injection oracles (7 families)

Researcher: OracleDesign · 2026-07-17 · scope: the core methodology dimension for v7's
injection-oracle suite — for each of the SEVEN families (SSTI, open-redirect, path-traversal/LFI,
SQLi[error+boolean], NoSQLi, header/host, reflected-cmdi) define the **in-band detection signal**,
a **deterministic probe/canary design + confirmation criterion**, the **soundness caveats +
required negative control**, **severity + SARIF rule identity**, and **`Locus` applicability**.
Grounded against the shipped seams (`src/detect/{xss,candidate,relation,harness,findings,sarif}.rs`)
and prior art (tplmap, sqlmap, nuclei/ZAP/Burp, PayloadsAllTheThings, OWASP WSTG). No code changes.

## Verdict

All seven families have a **soundly in-band** core oracle that fits the shipped machinery: reuse the
`xss.rs` **structural/canary discipline** (a `PROBE_COUNTER`-unique marker whose *materialization*
— not a bare substring — is the signal, `xss.rs:32-33,126-130,405-431`) for the reflection families
(SSTI, cmdi, host-reflection, open-redirect), and the `idor.rs` **differential discipline**
(baseline vs trial with noise subtraction, confidence-capped honesty) for the differential families
(SQLi-boolean, NoSQLi, SQLi/NoSQLi error is reflection-with-fingerprint). Every probe rides an
EXISTING gated send door — `Harness::inject` (GET/urlencoded/multipart via `Candidate.locus`),
`inject_json`/`inject_json_read` (JSON body, `proto`), `observe` (GET re-fetch); no family opens a
parallel client.

**Two families need new plumbing and are DEGRADED-at-ship unless it lands:**
- **Header/Host injection** needs a **NEW `Locus` variant (request-header / Host)** and a **new
  gated send door** (`build_request` today substitutes only at URL/form/JSON loci), AND its CRLF
  sub-oracle is blinded by `retain_headers` keeping ONLY `location|set-cookie|content-type|
  content-length` (`harness.rs:1216-1217`) — an injected *novel* header is invisible. Host-reflection
  ships FIRM; CRLF split ships **DEGRADED** (confirmable only via Set-Cookie / body-split).
- **Open-redirect** ships FIRM for `Location`-header + `<meta refresh>`; the **JS-navigation
  variant is DISCOVERY_ONLY** (needs the opt-in Tier-5 browser; `redirect(none())` gives us the raw
  3xx `Location` for free — `harness.rs:55,214-216`).

Ranked in-band soundness (strongest→weakest): **path-traversal ≳ SSTI ≳ reflected-cmdi ≳ SQLi
(error≻boolean) ≳ open-redirect ≻ NoSQLi ≻ header/host**.

---

## Shared infrastructure (applies to every family)

### The canary/marker discipline (mirror `xss.rs`)
The XSS detector already ships the pattern to copy: a process-wide `static PROBE_COUNTER:
AtomicUsize` yields a grep-unique token per probe (`format!("EVOSTORED{id:x}z")`,
`xss.rs:32-33,128-129`), and the oracle reports **only when the token *materializes* in a
semantically live position** (a re-parsed DOM node for XSS), never on `body.contains(marker)`
(`xss.rs:8-15,421-431`). v7 generalizes this to two canary shapes:

- **Computed canary (reflection families).** Embed *randomized operands* so the confirming value is
  unpredictable and cannot coincide with page content: e.g. SSTI `{{<a>*<b>}}` with random 3-4 digit
  `a,b` → confirm the exact product `a*b` appears AND the literal `{{a*b}}` does NOT (proves
  *evaluation*, not reflection). Same shape for cmdi (`echo m1$((a*b))m2`) — the product is only
  producible by the interpreter/shell, so a match distinguishes execution from echo. Fixed `{{7*7}}`
  →`49` (tplmap's canonical probe) is used ONLY as the cheap first-pass screen; confirmation always
  uses the randomized product to defeat a page that literally contains "49".
- **Opaque marker (reflection-in-position families).** A unique host/token
  (`evocrawl<rand>.invalid`, `evocrlf<rand>`) whose appearance **in a specific structural position**
  (a `Location` host, an absolute `<a href>`/`<base href>`, a distinct `Set-Cookie`) is the signal —
  never inert body text.

### The differential discipline (mirror `idor.rs`)
For boolean/result-set families, reuse `idor.rs`'s normalize+similarity+noise-subtraction and its
confidence-capping honesty contract: a finding is **Firm** only when a randomized TRUE variant
tracks the baseline AND a randomized FALSE variant diverges beyond threshold AND the divergence is
*stable* across repeats; otherwise cap at **Tentative/Medium**. Volatile content (CSRF tokens,
timestamps, ads) is stripped by normalize before comparison.

### The honesty contract — REUSE `relation.rs::CoverageStatus` (do NOT invent an enum)
Every family attaches a per-locus `CoverageStatus` (`relation.rs:120-133`) so silence ≠ clean:
- `Assessed` — probe family fully exercised, negative control passed, (differential families)
  baseline stable → a real absence of finding.
- `AssessedControlAbsent` — oracle ran but baseline/negative-control couldn't be established
  (unstable page for boolean SQLi; CRLF header invisible to `retain_headers`) → cap Medium/Tentative.
- `CapabilityUnavailable` — injection plane unreachable (no JSON door without `proto`; no Host-locus
  door; logicless template engine) → applicable-but-not-exercised.
- `NotAssessed` — a dimension deferred by policy (blind cmdi, OOB reset-poisoning, time-based SQLi,
  JS-nav redirect without browser).

> **Modeling note for the roadmap (grounded, `relation.rs:132,189`):** the fifth variant
> `NotAssessedV5` serializes to the wire label `"v5_not_assessed"` and is authz-specific. v7 must
> map its "no oracle ships / deferred" cases onto `NotAssessed` / `CapabilityUnavailable` and NEVER
> emit `NotAssessedV5` for an injection family. The constraint says reuse the enum verbatim (fine),
> but a v7-appropriate wire label for cmdi-blind/OOB-deferred is worth a follow-up (either accept
> `not_assessed`, or add a v7 variant in a later phase — flagged, not decided here).

### The output seam (grounded `sarif.rs`, `findings.rs`)
A finding's **SARIF `ruleId` IS its `finding.kind` string** (`sarif.rs:66,89`), `security-severity`
is derived from `Severity` and `helpUri` from `cwe` (`sarif.rs:43-45,71-74`). So "the SARIF rule
identity per family" = choosing a stable `kind` slug + `Severity` + `cwe`. `Confidence` is
`Firm|Tentative` (`findings.rs:16-21`) — the honest confidence cap lives here. New kinds below do
NOT collide with shipped kinds (`xss`, `xss: taint`, `idor`, …).

### Send-door / locus reality (grounded `candidate.rs`, `harness.rs`)
Shipped `Locus` (`candidate.rs:16-33`): `QueryParam(name)`, `PathSegment(idx)`,
`FormField{field,other_fields}`, `JsonBody{base,path}` (`proto`-gated). Shipped doors:
`inject`/`inject_as` (any of the above via `build_request`), `inject_json`(_read) (JSON body,
`proto`), `ws_send` (`proto-ws`), `observe` (GET re-fetch). `HarnessResult` exposes `status, body,
headers, final_url` with `redirect(none())` so a 3xx `Location` is directly readable
(`harness.rs:204-217,409-422`). **Only header/host injection needs a locus/door that does not yet
exist.**

---

## Family 1 — SSTI (Server-Side Template Injection)

**1. Detection signal (in-band).** Injected template arithmetic is *evaluated by the server-side
template engine* and its numeric product renders into the response — the black-box tell tplmap
documents verbatim: `?name={{7*7}}` → `Hello 49!` where `?name=John` → `Hello John!`
(tplmap README, "From a black box testing perspective … computes basic operation at runtime
disclosing its SSTI nature"). [HIGH — tplmap README, epinna/tplmap]

**2. Probe design + confirmation.**
- *Screen:* the arithmetic polyglot set, one per expression syntax family (from tplmap plugins /
  PayloadsAllTheThings): `{{7*7}}` (Jinja2/Twig/Nunjucks), `${7*7}` (Freemarker/Mako/Thymeleaf
  `${}`), `<%= 7*7 %>` (ERB/EJS), `#set($x=7*7)$x` (Velocity), `{7*7}` (Smarty), `[[${7*7}]]`
  (Thymeleaf inline), `#{7*7}` (older Freemarker). tplmap's own plugin banner shows the per-engine
  tags it renders with: Smarty `{*}`, Mako `${*}`, Jinja2 `{{*}}`, etc. [HIGH — tplmap README]
- *Confirm (the CONFIRMED bar):* pick random `a,b`; inject the engine's arithmetic with `a*b`;
  **CONFIRMED** iff the exact `a*b` product string appears in the response body AND the literal
  injected expression (`{{a*b}}` etc.) does NOT (evaluation, not reflection). Suspicion-only (drop
  or Tentative) if only the fixed-`49` screen matched or the literal expression is echoed.
- *Engine fingerprint disambiguation ladder* (only after screen hits, to label the finding):
  `{{7*7}}`→49 says "a `{{}}` engine"; then `{{7*'7'}}` → **`7777777`** = Jinja2/Nunjucks (Python/JS
  string-repeat), **`49`** = Twig (PHP numeric coercion). `${7*7}`→49 with `${"aaa".length}`
  behavior separates Freemarker/Mako/Thymeleaf; `#set(...)` identifies Velocity; `{7*7}` +
  `{$smarty.version}` identifies Smarty; `<%= 7*7 %>` identifies ERB/EJS. [HIGH — tplmap plugin set;
  MEDIUM — PayloadsAllTheThings SSTI `{{7*'7'}}` fingerprint].

**3. Soundness caveats + negative control.** Sound because evaluation of a *randomized* product is
not reproducible by reflection or by page content. False-negative surface: **logicless engines**
(Handlebars, Mustache) do NOT evaluate `{{7*7}}` — arithmetic renders empty/literal, so the
arithmetic oracle CANNOT fire → mark `CapabilityUnavailable` for those, never "clean". Sandboxed
Jinja2/Twig may block object access but STILL evaluate arithmetic, so detection (not RCE) stays
sound. **Negative control (MUST NOT fire):** (a) send the raw product number `a*b` with NO template
metacharacters — must not be reported; (b) send the payload to a param known to reflect-and-encode
(the XSS-encoded negative-control class) — the braces come back inert; (c) baseline `?name=John`
must not contain the product.

**4. Severity + SARIF rule.** `Severity::Critical` (SSTI→RCE; CVSS ~9.8 when RCE-reachable, but the
oracle only proves *evaluation* → ship **High/Firm** for evaluation-confirmed, reserve Critical for
an RCE-capability confirmation which is a destructive/OOB follow-up = v8). `cwe: 1336` (Server-Side
Template Injection; fall back `94` code-injection). `kind:"ssti"` → SARIF `ruleId "ssti"`.

**5. Loci.** `QueryParam`, `FormField`, `JsonBody` (proto), `PathSegment` — anywhere a value is
concatenated into a template. Strongest on `QueryParam`/`FormField`.

---

## Family 2 — Open redirect

**1. Detection signal.** A user-controlled redirect-target param drives the server to emit an
**off-origin redirect**: a `3xx` with `Location:` to an attacker-chosen host, a
`<meta http-equiv="refresh" content="0;url=//canary">`, or a JS navigation (`location.href=`). With
`redirect(none())` the raw `Location` is in `HarnessResult.headers` (`location` is one of the four
RETAINED headers — `harness.rs:1217`), and `final_url` is the un-followed request URL. [HIGH — shipped
`harness.rs:55,214-217,1216-1217`; OWASP WSTG "Testing for Client-side URL Redirect"].

**2. Probe design + confirmation.** Canary host `evocrawl<rand>.invalid` (unique, off-origin,
unregistrable TLD — safe, string-matchable). Payload family covering normalizer/parser confusions
(PayloadsAllTheThings Open-Redirect): `https://<canary>/`, `//<canary>/`, `/\<canary>`,
`https:/<canary>`, `https://<target>@<canary>` (userinfo), `https://<target>.<canary>` (suffix),
`https://<canary>%2f<target>`. **CONFIRMED** iff `Url::parse(Location).host` (or the `<meta refresh>`
target host) equals/contains `<canary>` and its registrable domain ≠ target's — i.e. the redirect
*resolves off-origin to our canary*. Same-origin `Location` or canary-as-subpath (not host) = not a
finding.

**3. Soundness caveats + negative control.** `Location`-header and `<meta refresh>` confirmations are
sound in-band (parse the host, don't substring). **JS-navigation redirects are DISCOVERY_ONLY** — a
`<script>location=…</script>` cannot be confirmed without executing JS (Tier-5 browser, opt-in) →
`NotAssessed` for the JS dimension, ship the header/meta oracle FIRM. **Negative control:** (a)
inject `<canary>` into a NON-redirect param (search) → must not surface in `Location`; (b) baseline
request must not already redirect off-origin; (c) an allow-listed same-origin redirect must not fire.

**4. Severity + SARIF rule.** `Severity::Medium` (CVSS 3.1 ~6.1, phishing/token-leak vector, no
direct server compromise). `cwe: 601`. `kind:"open-redirect"` → `ruleId "open-redirect"`.

**5. Loci.** `QueryParam` (the dominant case: `?next=`, `?url=`, `?returnTo=`), `FormField`,
`JsonBody` (proto). `PathSegment` rare. Host-header-driven redirects overlap Family 6.

---

## Family 3 — Path traversal / LFI

**1. Detection signal.** A known server-file's **structured content signature** appears in the
response after a traversal payload: POSIX `/etc/passwd` → `root:x:0:0:` (regex `root:x:\d+:\d+:`);
Windows `boot.ini`/`win.ini` → `[boot loader]` / `[fonts]`/`[extensions]`; `/etc/hosts` →
`127.0.0.1`. [HIGH — OWASP WSTG "Testing Directory Traversal / File Include"; PayloadsAllTheThings
Directory-Traversal]. This is the tplmap `cat /etc/passwd` → `root:x:0:0:root:...` shape.

**2. Probe design + confirmation.** Deterministic depth ladder × encoding × OS:
- depth: `../` ×{1..8} then `/etc/passwd`; plus absolute `/etc/passwd`.
- encodings (filter bypasses, PayloadsAllTheThings): plain `../`, `%2e%2e%2f`, double `%252e%252e%252f`,
  `....//`, `..%2f`, `..\`, `%c0%ae%c0%ae/` (overlong UTF-8).
- Windows arm: `..\..\..\windows\win.ini`, `%2e%2e%5c…`.
- **CONFIRMED** iff a *structured* signature (`root:x:\d+:\d+:` — multi-field, not the bare word
  "root") matches AND the signature is **absent from the baseline** response for that same locus
  (differential — kills docs pages that legitimately show passwd examples).

**3. Soundness caveats + negative control.** Among the soundest in-band oracles: the signature is
structured and the differential removes the "page legitimately contains it" FP. Null-byte
truncation (`%00`) is **deferred** (modern runtimes reject; low value). **Negative control:** (a)
baseline (benign filename) must not contain the signature; (b) inject `../../<rand>-nonexistent` →
must 404/empty; (c) a param that merely reflects its value must not match (the signature is server
file content, not our payload text).

**4. Severity + SARIF rule.** `Severity::High` (CVSS ~7.5 confidentiality; can escalate to RCE via
log/LFI chains = v8). `cwe: 22` (path traversal); note `98` for PHP `include()`-style LFI.
`kind:"path-traversal"` → `ruleId "path-traversal"`.

**5. Loci.** `PathSegment` (path-based traversal), `QueryParam` (`?file=`/`?page=` LFI — strongest),
`FormField`, `JsonBody` (proto).

---

## Family 4 — SQLi (error-based + boolean-based; NO time-based)

**1. Detection signal.** Two in-band sub-oracles (both are sqlmap's canonical in-band techniques —
sqlmap defines six techniques; the in-band, deterministic ones are **error-based** "leverages
database error messages … in the response" and **boolean-based blind** "forces the application to
return different HTTP responses for TRUE and FALSE conditions" — DeepWiki/sqlmap `lib/techniques/
error/use.py`, `lib/techniques/blind/inference.py`). [HIGH — sqlmap technique docs]
- **Error fingerprint:** a syntax-break char (`'`, `"`, `)`, `` ` ``, `\`) elicits a DBMS-specific
  error string (sqlmap ships these as `data/xml/errors.xml`). Families:
  - MySQL/MariaDB: `You have an error in your SQL syntax`, `check the manual that corresponds to your
    MySQL server version`, `MySqlException`, `valid MySQL result`, `com.mysql.jdbc`.
  - PostgreSQL: `PSQLException`, `ERROR: syntax error at or near`, `unterminated quoted string`,
    `pg_query()`.
  - MSSQL: `Unclosed quotation mark after the character string`, `Incorrect syntax near`,
    `System.Data.SqlClient.SqlException`, `Microsoft OLE DB Provider for SQL Server`.
  - Oracle: `ORA-01756`, `ORA-00933`, `ORA-00921`, `quoted string not properly terminated`.
  - SQLite: `SQLITE_ERROR`, `unrecognized token`, `sqlite3.OperationalError`, `SQLite.Exception`.
  [HIGH — sqlmap `errors.xml`; MEDIUM — exact strings corroborated via HackTricks SQLi error list].
- **Boolean differential:** baseline vs a truth-preserving vs a truth-breaking injection.

**2. Probe design + confirmation.**
- *Error:* per shipped boundary set, inject `'` (and `"`, `)`, `` ` ``). **CONFIRMED (Firm)** iff a
  DBMS regex matches AND it is **absent from baseline** (differential) AND the matched string is not
  a substring of the injected payload (not reflection). The matched family = the DBMS fingerprint.
- *Boolean:* the sqlmap `AND 1=1 / AND 1=2` differential, hardened with **randomized operands**:
  pick random `r`; send TRUE `... AND <r>=<r>` and FALSE `... AND <r>=<r+1>` (numeric context) plus
  the quoted variants `' AND '<r>'='<r>` / `' AND '<r>'='<s>`. **CONFIRMED (Firm)** iff, after
  `idor.rs`-style normalize, TRUE ≈ baseline (similarity above threshold) AND FALSE materially
  diverges (length/status/structure) AND the direction is **stable across a repeat**. One-sided or
  flaky divergence → **Tentative/Medium** + `AssessedControlAbsent`.

**3. Soundness caveats + negative control.** Error-based is very sound (structured DB strings +
differential); FP risk is a WAF/error page that echoes "SQL syntax" or an app that reflects the
payload → the not-a-substring-of-payload guard + differential handle it. Boolean is the noisier one:
nondeterministic pages (ads, tokens, timestamps) fake divergence → mitigated by normalize + TRUE≈
baseline requirement + repeat-stability. **Time-based is correctly EXCLUDED** (nondeterministic,
violates the determinism constraint) → `NotAssessed` for the blind-no-error/no-boolean case.
**Negative control:** (a) `'` into a non-SQL param → no DB error; (b) `AND 1=1`/`AND 1=2` into a
static param → both ≈ baseline (no divergence); (c) baseline benign value stable across repeats.

**4. Severity + SARIF rule.** `Severity::High` (in-band confirmed; CVSS ~8.6 — Critical 9.8 reserved
for dump/RCE = destructive/OOB, v8). `cwe: 89`. `kind:"sqli"` → `ruleId "sqli"`; the evidence string
carries the sub-technique (`error:mysql` / `boolean`) and DBMS.

**5. Loci.** `QueryParam`, `FormField`, `JsonBody` (proto), `PathSegment`.

---

## Family 5 — NoSQLi

**1. Detection signal.** An injected **query operator / JSON operator object changes the result
set** (broaden-vs-narrow differential) or elicits a NoSQL-driver error. PortSwigger: "Operator
injection … use NoSQL query operators to manipulate queries"; Invicti: "Compare the response for a
condition that should be true against one that should be false. If the responses differ in content,
size, or status code, boolean-based NoSQL injection is confirmed." [HIGH — PortSwigger NoSQL
injection; Invicti NoSQLi cheat sheet; OWASP WSTG 05.6 Testing for NoSQL Injection].

**2. Probe design + confirmation.**
- *JSON-body loci (proto, strongest):* replace a scalar with a broadening operator object
  `{"$ne":null}`, `{"$gt":""}`, `{"$regex":".*"}` (TRUE/broaden) vs a narrowing false control
  `{"$eq":"<rand-nonexistent>"}` (FALSE). Sent via `inject_json_read` (a query = read; mutations stay
  POLICY_BLOCKED — `harness.rs:456-486`).
- *Query-string / form loci:* the Express-`qs`/PHP-array bracket syntax `param[$ne]=x`,
  `param[$gt]=`, `param[$regex]=.*`, and false `param[$eq]=<rand>`.
- *Error probe:* `'`, `"`, `` ` ``, `{`, `\` → `MongoError`, `CastError`, `E11000`,
  `SyntaxError: unexpected token`.
- **CONFIRMED (Firm)** iff broaden differs from FALSE-control in a *consistent broaden↔narrow
  direction* with randomized operands (baseline < broaden, FALSE ≈ empty/narrow), OR a NoSQL error
  fingerprint appears differentially. Operator merely accepted with no differential = Tentative.

**3. Soundness caveats + negative control.** Weaker in-band than SQLi: fewer stable error strings and
result-set counts are naturally variable. Query-string operator injection only reaches the DB if the
server parses nested/bracket params (Express `qs`, PHP arrays) — otherwise it can't fire → mark
`CapabilityUnavailable`, NOT "clean". JSON-operator injection needs the `proto` JSON door → without
it, `CapabilityUnavailable`. **Negative control:** (a) operator into a non-DB param → no
differential; (b) `$eq:<rand>` returns empty/unchanged; (c) baseline result count stable across
repeats (else `AssessedControlAbsent`).

**4. Severity + SARIF rule.** `Severity::High` (auth-bypass/data-exposure; CVSS ~8.1). `cwe: 943`
(Improper Neutralization of Special Elements in Data Query Logic). `kind:"nosqli"` → `ruleId
"nosqli"`.

**5. Loci.** `JsonBody` (proto — strongest), `QueryParam` (bracket syntax), `FormField`. Not
`PathSegment`.

---

## Family 6 — Header / Host injection  ⚠ DEGRADED-at-ship

**1. Detection signal.** Two sub-oracles:
- **Host-header reflection (CWE-644):** a spoofed `Host` / `X-Forwarded-Host` is reflected into a
  server-generated **absolute URL** — an `<a href>`, `<base href>`, `<link rel=canonical>`, or a
  redirect `Location` — enabling password-reset poisoning / cache poisoning. OWASP WSTG 17 "Testing
  for Host Header Injection": unvalidated Host causes redirect to an attacker domain, cache
  poisoning, or password-reset link poisoning. [HIGH — OWASP WSTG 17; PortSwigger Host header
  attacks; nanotesting CWE-644].
- **CRLF header split / response splitting (CWE-113):** an injected `\r\n` in a value that flows into
  a response header splits off a new header/body. OWASP WSTG 15 "Testing for HTTP Response
  Splitting". [HIGH — OWASP WSTG 15; MITRE CWE-113].

**2. Probe design + confirmation.**
- *Host reflection:* set `Host: evocrawl<rand>.invalid` and `X-Forwarded-Host: evocrawl<rand>.invalid`.
  **CONFIRMED (Firm)** iff `<canary>` appears **as the host of an absolute URL / `<base href>` /
  `Location`** in the response AND is absent from the baseline (differential). Canary only as inert
  body text = Tentative (reflection, not header-driven).
- *CRLF split:* inject `value%0d%0aSet-Cookie: evocrlf<rand>=1` (and raw `\r\n`) into params that
  flow into a header (redirect target, cookie-setting). **CONFIRMED (Firm)** iff a distinct
  `set-cookie` header carrying `evocrlf<rand>` materializes, OR a forced full split
  (`%0d%0a%0d%0a<marker>`) puts `<marker>` at the body start.

**3. Soundness caveats + negative control.**
- **CRITICAL harness limitation (grounded `harness.rs:1216-1217`):** `retain_headers` keeps ONLY
  `location|set-cookie|content-type|content-length`. An injected **novel** header (`X-Evo-Canary`)
  is DROPPED before the oracle sees it → generic CRLF-header-split is **not confirmable in-band as
  shipped**. Confirmable subset: CRLF that injects a **`Set-Cookie`** (retained) or splits the
  **body**. → CRLF sub-oracle ships **DEGRADED** (`AssessedControlAbsent` for non-cookie header
  splits) unless `retain_headers` is widened (a roadmap decision).
- **OOB-only variants → v8 (`NotAssessed`):** password-reset poisoning (confirm needs the email =
  OAST collaborator), web-cache poisoning (stateful/second-request), and any confirmation that needs
  a third party.
- **Negative control:** (a) canary Host into a target that uses a configured base URL (ignores Host)
  → no reflection → no finding; (b) baseline body must not contain the canary; (c) CRLF metachars
  that get percent-encoded (`%250d`) must not split.

**4. New plumbing required (grounded `candidate.rs:16-33`, `harness.rs:398-400`).** No shipped `Locus`
addresses request headers or Host, and `build_request` substitutes only at URL/form/JSON loci → this
family needs a **new `Locus::RequestHeader{name}` (with a Host specialization)** and a **new gated
send door** (e.g. `Harness::inject_header`) that reuses the SAME gate chain
(scope→method→destructive→budget→rate) and the sole `send()`. This is the one family that cannot
ship on the existing doors.

**5. Severity + SARIF rule.** Host reflection: `Severity::Medium` (CVSS ~6.1). Full response
splitting: `Severity::High` (~7.4). `cwe: 644` (host injection) / `cwe: 113` (CRLF/response
splitting). `kind:"host-injection"` and `kind:"header-injection"` → `ruleId "host-injection"` /
`"header-injection"` (two rules; the evidence names the sub-oracle).

**6. Loci.** NEW `RequestHeader`/`Host` (both sub-oracles) + `QueryParam`/`FormField` for
value-into-header CRLF.

---

## Family 7 — Reflected command injection (blind cmdi → v8)

**1. Detection signal.** An injected OS command's **output is reflected** in the response: `;id` →
`uid=0(root) gid=0(root)`; Windows `&ver`/`|whoami` → `Windows IP Configuration` / a domain\user.
[HIGH — OWASP WSTG "Testing for Command Injection"; PayloadsAllTheThings Command-Injection]. This is
the reflected analog of tplmap's confirmed-shell `whoami`→`www`.

**2. Probe design + confirmation.** Separator × command matrix: `;id`, `|id`, `||id`, `&&id`,
`` `id` ``, `$(id)`, `%0aid` (newline); Windows `&whoami`, `|whoami`, `&& ver`. Two confirmation
shapes:
- *Structured-output canary:* match `uid=\d+\(\w+\) gid=\d+\(` (the structured `id` shape) —
  **CONFIRMED (Firm)** iff it appears differentially AND the payload text does not itself contain
  `uid=` (execution, not echo).
- *Arithmetic canary (defeats reflection):* inject `;echo m<rand1>$((<a>*<b>))m<rand2>` — the shell
  computes `a*b`; **CONFIRMED** iff `m<rand1><product>m<rand2>` appears (only a shell can produce the
  product between the random markers).

**3. Soundness caveats + negative control.** Reflected cmdi is sound in-band (structured output +
arithmetic canary + not-a-substring guard). **Coverage honesty:** the majority of real cmdi is
**blind** (no reflected output) — those need time-based or OOB confirmation → **v8** → mark the blind
dimension `NotAssessed`, never "clean". So the *reflected* oracle is FIRM but *narrow*. **Negative
control:** (a) payload into a non-executing param → no `uid=`/no product; (b) baseline has no `uid=`;
(c) a param that reflects the literal payload must not match (payload carries no signature);
(d) sanitized separators must not fire.

**4. Severity + SARIF rule.** `Severity::Critical` (RCE; CVSS ~9.8) — reflected output is direct
execution proof, so Critical/Firm is justified here (unlike SSTI, no extra RCE step). `cwe: 78`.
`kind:"cmdi"` → `ruleId "cmdi"`.

**5. Loci.** `QueryParam`, `FormField`, `JsonBody` (proto), `PathSegment`.

---

## Summary table

| # | Family | in-band signal | CONFIRMED bar | negative control | Severity / Confidence | CWE / SARIF `kind` | Loci | in-band strength |
|---|--------|----------------|---------------|------------------|-----------------------|--------------------|------|------------------|
| 1 | SSTI | random arithmetic renders to product | product present & literal absent | raw number / encoded-reflect param no-fire | High(→Crit RCE=v8) / Firm | 1336(·94) / `ssti` | Q,F,J,P | **Strong** (logicless engines → `CapabilityUnavailable`) |
| 2 | Open redirect | 3xx `Location`/`<meta>` off-origin to canary | parsed host = canary, off-origin | canary in non-redirect param no-fire | Medium / Firm | 601 / `open-redirect` | Q,F,J | **Strong** (JS-nav → DISCOVERY_ONLY/`NotAssessed`) |
| 3 | Path traversal/LFI | `root:x:\d+:\d+:` / `[boot loader]` | structured sig, differential vs baseline | benign file / nonexistent path no-fire | High / Firm | 22(·98) / `path-traversal` | P,Q,F,J | **Strongest** |
| 4 | SQLi (error+bool) | DBMS error regex / TRUE≈base∧FALSE≠base | differential + repeat-stable | quote in non-SQL param / static param no-diverge | High / Firm(bool flaky→Tentative) | 89 / `sqli` | Q,F,J,P | **Strong** (error≻boolean; time-based excluded) |
| 5 | NoSQLi | broaden↔narrow result differential / driver error | consistent direction, random operands | operator in non-DB param no-diverge | High / Firm(op-only→Tentative) | 943 / `nosqli` | J,Q,F | **Medium** (needs param-parsing/JSON door) |
| 6 | Header/Host | Host reflected in absolute link/Location; CRLF Set-Cookie/body split | canary in host position / distinct Set-Cookie | Host-ignoring target / encoded CRLF no-fire | Med(host)/High(split) / Firm | 644·113 / `host-injection`·`header-injection` | **NEW Host/RequestHeader**+Q,F | **Weakest** ⚠ DEGRADED |
| 7 | Reflected cmdi | `uid=\d+\(…\)` / arithmetic canary | structured output / product between markers, not echo | non-exec param / literal-reflect no-fire | Critical / Firm | 78 / `cmdi` | Q,F,J,P | **Strong-but-narrow** (blind → v8/`NotAssessed`) |

(Loci key: Q=QueryParam, F=FormField, J=JsonBody[proto], P=PathSegment.)

## Families to ship DEGRADED / honest-status (roadmap must scope)

1. **Header/Host injection — DEGRADED at ship.** Needs a NEW `Locus` (Host/RequestHeader) + a new
   gated send door before ANY of it works, AND its CRLF sub-oracle is blinded by `retain_headers`
   (only 4 headers retained) → CRLF ships confirmable-via-Set-Cookie/body only
   (`AssessedControlAbsent` for other header splits). Host-reflection ships FIRM. Reset-poisoning +
   cache-poisoning = OOB → `NotAssessed`→v8. *This is the family to give a DEGRADED honest status.*
2. **Open-redirect — partial.** Header/`<meta>` FIRM; JS-navigation variant DISCOVERY_ONLY
   (`NotAssessed`, needs Tier-5 browser).
3. **Reflected-cmdi — narrow.** FIRM for reflected output; blind cmdi (the common case) `NotAssessed`
   → v8 (needs time/OOB). Coverage note must say "reflected covered, blind not".
4. **NoSQLi — capped.** Sound but differential-heavy with fewer error fingerprints; where nested-param
   parsing or the JSON door is unavailable → `CapabilityUnavailable`, not "clean".

SSTI, path-traversal, and SQLi ship FIRM with no structural degradation (SSTI only caps to
`CapabilityUnavailable` on logicless engines).

## Confidence grade

**Overall: HIGH.** Detection methods and confirmation bars are grounded in primary/maintainer
sources (tplmap README for SSTI arithmetic + engine tags; sqlmap technique docs + `errors.xml` for
error/boolean SQLi; OWASP WSTG + PortSwigger for host/CRLF/NoSQLi/traversal/redirect; MITRE for every
CWE). Code-integration claims (send doors, `Locus`, `CoverageStatus`, `retain_headers`'s 4-header
limit, `redirect(none())` exposing `Location`, SARIF `ruleId`=`kind`) are verified against the
shipped files and cited by line. **MEDIUM** on two points: (a) exact DBMS/NoSQL error-string sets
should be pinned from sqlmap `data/xml/errors.xml` at implementation time (families cited, verbatim
strings corroborated via secondary sources); (b) `{{7*'7'}}` Jinja2-vs-Twig fingerprint is from
PayloadsAllTheThings (community), not a maintainer doc — validate against fixtures. **Unknowns
stated:** whether the roadmap widens `retain_headers` (decides CRLF strength) and whether it adds a
v7 `CoverageStatus` wire label vs reusing `not_assessed` — both flagged, neither decided here.

## Sources

- tplmap — `https://github.com/epinna/tplmap` (README: `{{7*7}}`→49 black-box tell, per-engine plugin
  tags Smarty `{*}`/Mako `${*}`/Jinja2 `{{*}}`, `cat /etc/passwd`→`root:x:0:0:`). [HIGH]
- sqlmap — `https://deepwiki.com/sqlmapproject/sqlmap/3-sql-injection-techniques` (boolean-based
  blind TRUE/FALSE HTTP differential + bisection; error-based DB-message extraction; six-technique
  taxonomy) + `data/xml/errors.xml`, `data/xml/payloads/boolean_blind.xml`,
  `lib/techniques/{error/use,blind/inference}.py`. [HIGH]
- OWASP WSTG (latest) — Testing for HTTP Response Splitting (15), Host Header Injection (17), NoSQL
  Injection (05.6), Directory Traversal/File Include, Command Injection, Client-side URL Redirect.
  `https://owasp.org/www-project-web-security-testing-guide/latest/`. [HIGH]
- PortSwigger Web Security Academy — Host header attacks (`/web-security/host-header`), NoSQL
  injection (`/web-security/nosql-injection`, operator injection + TRUE/FALSE test). [HIGH]
- Invicti NoSQLi cheat sheet — boolean-condition TRUE-vs-FALSE response comparison. [MEDIUM]
- PayloadsAllTheThings — SSTI (`{{7*'7'}}` engine fingerprint), Directory-Traversal (encoding
  ladder), Open-Redirect (bypass payloads), Command-Injection (separators). [MEDIUM — community]
- MITRE CWE — 1336 (SSTI), 94 (code injection), 601 (open redirect), 22 (path traversal), 98 (PHP
  file inclusion), 89 (SQLi), 943 (NoSQLi data-query-logic), 644 (host/HTTP-header neutralization),
  113 (CRLF/HTTP response splitting), 78 (OS command injection). [HIGH]
- Shipped code (verified this session): `src/detect/xss.rs` (canary/structural oracle),
  `src/detect/candidate.rs:16-33` (`Locus`), `src/detect/relation.rs:120-204` (`CoverageStatus`),
  `src/detect/harness.rs:55,204-217,317-514,1216-1217` (send doors, `HarnessResult`, `redirect(none)`,
  `retain_headers`), `src/detect/findings.rs:5-21` (`Severity`/`Confidence`),
  `src/detect/sarif.rs:43-102` (`ruleId`=`kind`, security-severity, helpUri). [HIGH]
