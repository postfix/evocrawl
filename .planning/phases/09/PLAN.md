# Phase 9 — Plan: Independent Security Review of v1 & Remediation

Requirements: REVIEW-01, REVIEW-02, REVIEW-03.
Gate: no detection code starts until this phase passes verification.
Evidence tier ceiling this session: **Structural** (LSP cold; see CONTEXT.md D-06).

The plan divides into three sequential sections:
1. **Audit** (Steps 1–6): produce the threat model + taint audit for all five targets.
2. **Spec authoring** (Step 7): author two whole-crate SMTC re-runnable specs.
3. **Remediation** (Step 8): fix Critical/High findings with regression tests.
4. **Records** (Step 9): SUMMARY.md + commit.

All five audit targets (Steps 2–6) are logically independent and may be written in parallel,
then merged into the audit artifact. Step 7 depends on Steps 2–6 (specs must reflect real findings,
not assumed ones). Step 8 depends on Step 7 (spec grounding informs remediations). Step 9 is last.

---

## Step 1 — SMTC initial surface scan (pre-audit orientation)

Run the following SMTC structural queries and record their output in the audit artifact
under `## SMTC surface scan` (date-stamped, with ref IDs). These give the Structural-tier
baseline before deeper code-read:

```bash
cd ~/go/src/github.com/postfix/evocrawl
smtc freshness --root .
smtc analyze security --root .
smtc analyze entry-points --root .
smtc analyze sinks --root .
smtc callers --root . --name "send" --detail full
smtc review blast-radius --root . --symbol "AuthContext"
```

Note: SMTC's Rust indexing currently surfaces JS sinks only (see CONTEXT D-07). The callers
and blast-radius queries may return structural hits. Record all output verbatim; annotate which
hits are Rust vs JS.

Verify freshness is not stale before proceeding (expect `status: cached`, `possibly_stale: false`).

---

## Step 2 — SEC-02 audit: credential-origin gate (REVIEW-01 target A)

**Objective**: confirm no credential (Authorization header, API-key header, session cookie,
Digest challenge response) is ever sent to an off-origin URL.

### 2a. Enumerate send sites

Grep all callers of auth-bearing primitives across the Rust source:

```bash
grep -rn "\.send\b\|execute\|basic_auth\|bearer_auth\|header.*AUTHORIZATION\|header.*authorization\|default_headers" src/*.rs
```

**Expected outcome**: zero direct `header(AUTHORIZATION, …)` outside `auth.rs`; zero
`default_headers` calls (they would bypass the per-request gate); the only `send` path in
auth-context is `AuthContext::send()` at `auth.rs:277`.

If unexpected sites are found → record as finding.

### 2b. Trace each auth mechanism through `AuthContext::send()`

Read `src/auth.rs` in full. For each of the five mechanisms, answer:

| Mechanism | Header added by | Gate checked? | Cookie gate? |
|-----------|-----------------|---------------|--------------|
| Basic | `AuthContext::send()` → `rb.basic_auth()` | `AuthScope::check(&url)` | `OriginScopedJar` |
| Bearer | same | same | same |
| ApiKey | same | same | same |
| ImportedSession | extra headers via `send()` | same | same |
| Digest | `AuthContext::send()` → `diqwest::DigestAuthSession` | **verify** diqwest wrapper respects the gate |
| FormLogin | cookies via `OriginScopedJar` shared jar | `OriginScopedJar::cookies()` checks origin | `OriginScopedJar` |
| OAuth2 | `AuthContext::send()` → Bearer | `AuthScope::check()` after token acquired | `OriginScopedJar` |

For **Digest**: `diqwest` sends a preemptive `Authorization: Digest …` on the second request.
Verify: does the `AuthContext::send()` wrapper pass the URL-scoped gate BEFORE calling
`DigestAuthSession::execute()`? If `diqwest` is called with the raw `RequestBuilder` before
scope check → finding. Read `auth.rs` lines around the Digest branch carefully.

For **form-login redirect**: `build_login_client` has `redirect::Policy::limited(n)` (redirects
ON). On a post-login 302 to a different origin, does `OriginScopedJar::cookies()` block the
cookie attach for the off-origin redirect target? Verify by reading `OriginScopedJar::cookies()`
implementation (auth.rs:499–512).

For **OAuth2 token exchange**: `oauth2` crate uses a custom `AsyncHttpClient` closure (oauth.rs).
Verify the closure uses `redirect::Policy::none()` and that the crawler never attaches Bearer to
the token endpoint if it is a different origin than the crawl target. Read oauth.rs fully.

### 2c. `AuthScope` origin key

Read `AuthScope` (auth.rs:156–175). Verify:
- keyed on `authority()` = host + effective-port (port-blind RFC6265 cookies are additionally
  gated by `OriginScopedJar`)
- an empty scope (no auth configured) is handled: `None` → no credentials attached
- a same-host different-port URL is NOT in scope (by design)

### 2d. Verdict

If all above checks pass → **`SEC-02: PASS (Structural/Manual-read tier)`**.
If any unexpected send site, missing gate, or gate bypass found → **`SEC-02: gaps_found`**
with finding severity (Critical if credential can reach off-origin; High if gating is
structurally present but can be bypassed under known conditions).

---

## Step 3 — SEC-01 / SSRF audit: redirect scope + URL-trick resistance (REVIEW-01 target B)

**Objective**: confirm the crawl cannot be redirected out of scope, and that internal-range
URL tricks do not bypass the scope check.

### 3a. Redirect handling in the crawl loop

Read `src/crawl.rs`. Find where HTTP 3xx responses are handled. The crawl client has
`redirect::Policy::none()` (build_crawl_client, fetch.rs:49–70) so redirects are NOT followed
automatically — the crawl code must manually extract the `Location` header and check scope
before fetching the redirect target.

Verify:
- `Location` header is parsed into a `Url`.
- `scope.in_scope(&redirect_url)` is called **before** the redirect URL is fetched.
- If out of scope: redirect is discarded (not queued, not fetched).
- The redirect URL goes through `authority()` normalization so a same-host different-port target
  is correctly treated as off-scope.

If the redirect URL is passed to `fetch()` without a scope check → Critical finding (SSRF).

### 3b. URL-trick resistance

The scope check calls `url::Url::parse()` which uses the WHATWG URL spec parser. Test:
- Does `url::Url::parse("http://2130706433/path")` parse as `127.0.0.1`? (Decimal IP)
- Does `url::Url::parse("http://0177.0.0.1/path")` parse as octal (= 127.0.0.1)?
- Does `url::Url::parse("http://localhost/path")` produce `host="localhost"` while scope is
  keyed on the seed's IP authority?

Write a minimal unit test (or manual trace) to verify that the `url` crate normalizes decimal/
octal/hex IPs to standard dotted notation before `authority()` extracts `host:port`. If it does
not normalize them, then scope check compares "2130706433" ≠ "127.0.0.1" → bypass.

NOTE: This is the most likely non-trivial finding in the SSRF audit. Record the test result as
evidence (the test is a regression candidate if a finding is confirmed).

### 3c. DNS-rebinding note

The scope check is URL-parse-time, not pre-send. DNS rebinding (target resolves to 127.0.0.1
after the scope check passes) cannot be prevented without SSRF-safe DNS resolution. Record this
as a **by-design limitation** with an explicit risk-acceptance note: the crawler is a single-host
tool, not a multi-tenant service; DNS rebinding attacks require an adversarial DNS server. This
is Medium severity at most (note, do not escalate).

### 3d. `robots.txt` fetch scope

`src/robots.rs`: verify the robots.txt fetch URL is derived from the seed's authority, not from
any user-controlled input, and is within scope.

### 3e. Verdict

If scope check precedes redirect fetch and URL parser normalizes decimal IPs → **`SEC-01: PASS (Structural/Manual-read)`**.
If URL-trick bypass confirmed → **`SEC-01: gaps_found (High)`**.

---

## Step 4 — QuickJS Tier-4 sandbox audit (REVIEW-01 target C)

**Objective**: confirm three bounds fire, `rust-alloc` is OFF, host bindings are record-only,
`rquickjs` is CVE-current.

### 4a. Three bounds

Read `src/qjs.rs` `run_inner` / `run_page_logic` (lines 160–230). Confirm:
- `set_memory_limit(memory_bytes)` called before user scripts run.
- `set_max_stack_size(stack_bytes)` called.
- `set_interrupt_handler` with wall-clock deadline called.
- All three are installed on the **same Runtime** that evaluates user scripts.
- Memory limit is set **after** runtime/context setup so setup overhead doesn't eat the budget
  (see qjs.rs line 20 comment — this order matters).

Evidence: line ranges from `src/qjs.rs`. Tier: Manual-read.

### 4b. `rust-alloc`/`allocator` NOT enabled

```bash
grep -n "rquickjs" Cargo.toml
grep -n "rust-alloc\|allocator" Cargo.toml Cargo.lock
```

Expected: `rquickjs = { …, default-features = false }` with no `rust-alloc` or `allocator`
feature anywhere. If either feature appears → Critical finding (memory_limit silently becomes
a no-op per upstream docs).

### 4c. Host bindings record-only

Read the `HARNESS` const (qjs.rs:290–447). For each instrumented shim:
- `fetch`, `XMLHttpRequest.open/send`, `axios`, `$.ajax` → must push to `__ev_req` Rust callback
  (record only); must NOT call any actual HTTP primitive.
- `history.pushState/replaceState`, `location.assign/replace`, `location.href` setter →
  must push to `__ev_route` Rust callback; must NOT trigger actual navigation or fetch.
- `setTimeout/setInterval/requestAnimationFrame` → stubs (call once or no-op); no timer I/O.
- `localStorage/sessionStorage` → stub objects; no persistence.
- `console.log/warn/error` → no-op or stub; no leakage.

Read the HARNESS source (qjs.rs:290–447 in full, the elided range) and confirm no shim
does anything other than push to a Rust callback or return a stub value.

Evidence: HARNESS const line citations. Tier: Manual-read.

### 4d. `rquickjs` CVE check

```bash
grep "rquickjs" Cargo.lock | head -5
cargo audit 2>&1 || true
```

Record the locked version. Check against `https://rustsec.org/advisories/` for rquickjs.
If `cargo audit` is unavailable, record the version and note that CVE check is deferred to
the execution step (the security-engineer must verify before phase close).

### 4e. Verdict

If all three bounds confirmed, `rust-alloc` absent, HARNESS is record-only, rquickjs CVE-clear
→ **`QuickJS Tier-4: PASS (Manual-read/Structural)`**.

---

## Step 5 — Secret non-leak audit (REVIEW-01 target D)

**Objective**: confirm credentials never reach logs, output, or structured report.

### 5a. `Debug` redaction coverage

```bash
grep -n "fn fmt.*Formatter\|impl.*Debug" src/auth.rs src/login.rs src/oauth.rs src/config.rs
grep -n "password\|token\|secret\|credential\|bearer\|api.key\|pass" src/auth.rs src/login.rs src/config.rs | grep -v "//"
```

Read `Auth::Debug` (auth.rs:118–145) and verify every variant's secret field is replaced with
`"[redacted]"` or equivalent. Confirm `FormLogin::Debug` redacts `.password`. Confirm any OAuth2
client-secret field in `Config`/oauth.rs is redacted.

### 5b. `sensitive_value()` — reqwest header marking

Read `auth.rs::sensitive_value` (lines 292–299). Verify it calls `.set_sensitive(true)` on the
`HeaderValue` so reqwest's `Debug` output redacts it (this is the reqwest mechanism for
preventing token log-spill in debug traces).

### 5c. Report output

Read `src/report.rs` and `src/handlers.rs`. Check: do any serialized fields include auth
configuration, passwords, or tokens? The report contains the crawl surface (URLs, endpoints,
scripts) — it should NOT contain credential values from the config.

Check `src/config.rs`'s `Config` struct: does it `#[derive(Serialize)]`? If so, do credential
fields have `#[serde(skip)]` or equivalent redaction?

### 5d. Log/tracing callsites

```bash
grep -rn "tracing::\|log::\|println!\|eprintln!\|dbg!" src/*.rs | grep -iE "password|token|secret|bearer|basic|auth|key" | grep -v "//"
```

Expected: zero results (all secret-bearing fields in log callsites should go through a
`Debug`-impl that redacts them, not raw field access).

### 5e. Verdict

If Debug impls cover all mechanisms and no raw credential in logs/output →
**`Secret non-leak: PASS (Manual-read/Structural)`**.
Any unredacted secret path → **`gaps_found (High)`**.

---

## Step 6 — Parser / resource exhaustion audit (REVIEW-01 target E)

**Objective**: confirm hostile large/deeply-nested inputs cannot hang or OOM the crawler.

### 6a. HTTP body size limit

Read `src/crawl.rs` and `src/fetch.rs`. Find where `Response::text()` or `Response::bytes()` is
called. Check:
- Is there a `Content-Length` check before reading? (`response.content_length()`)
- Is there a `take(max_bytes)` or equivalent applied to the response body stream?
- Is `MAX_BODY` or similar constant defined and enforced?

If the body is read unbounded (`response.text().await?` with no limit) → **High finding**:
a hostile server can send an arbitrarily large body and exhaust memory. Recommended fix:
`response.bytes_stream().take(MAX_BODY_BYTES)` or `response.content_length()` guard.

### 6b. HTML parse — `scraper`

The `scraper` crate calls `Html::parse_document(body)` which has no built-in size ceiling.
If body size is bounded (Step 6a), this is mitigated. Record the dependency: scraper HTML
exhaustion is contingent on body-size gating.

### 6c. JS script size → QuickJS

Scripts fed to `run_page_logic` are drawn from the HTML body (Tier-2 / Tier-3 extraction).
If the body is bounded (6a), script size is implicitly bounded. Additionally, the memory
limit (16 MB) bounds runtime allocation during parse/eval. Record: pre-parse input-size check
is absent but mitigated by the memory ceiling + body-size gate (if 6a passes).

### 6d. `robots.rs` large input

```bash
head -20 src/robots.rs
```

Check: does the robots.txt fetch use the same `build_crawl_client` with the configured
`request_timeout`? Is the body size limited before parsing? If not → Low finding (robots.txt
is typically small; this is a low-probability path).

### 6e. reqwest timeout

Verify `build_crawl_client` passes `connection_verbose(false)` and `timeout(cfg.request_timeout)`
so a hung server cannot stall a crawl worker indefinitely.

### 6f. Verdict

If body-size limit exists (or is added as a finding/fix) → **`Parser exhaustion: PASS/gaps_found`**
with finding for body-unbounded reads.

---

## Step 7 — Author SMTC whole-crate specs (REVIEW-03)

Two specs must be authored and committed to `.smtc/analyzers/`. They must be whole-crate
(file-glob `src/**/*.rs`), not pinned to specific v1 symbols, so Phase 13 re-run catches
new violations in scanner code.

### 7a. Spec A: `sec02-credential-origin`

File: `.smtc/analyzers/sec02-credential-origin.yaml`

This spec verifies the **credential-origin gate** is enforced: no code path attaches
`Authorization`, an API-key custom header, or a `basic_auth` call to a `RequestBuilder` outside
of `AuthContext::send()`.

Spec shape:
```yaml
name: sec02-credential-origin
description: >
  Checks that credential attachment to HTTP requests is gated through AuthContext::send().
  A direct basic_auth(), bearer_auth(), or Authorization header outside that gate is a
  credential-origin violation (SEC-02 / CWE-522).
version: "1"
kind: pattern_search
scope:
  path_glob: "src/**/*.rs"
checks:
  - id: no-direct-basic-auth
    description: "basic_auth() called outside AuthContext::send()"
    pattern: ".basic_auth("
    file_exclude: "src/auth.rs"
    must_not_match: true
    severity: Critical

  - id: no-direct-bearer-auth
    description: "bearer_auth() called outside AuthContext::send()"
    pattern: ".bearer_auth("
    file_exclude: "src/auth.rs"
    must_not_match: true
    severity: Critical

  - id: no-authorization-header-outside-auth
    description: "Authorization header set outside auth.rs"
    pattern: "AUTHORIZATION"
    file_exclude: "src/auth.rs"
    must_not_match: true
    severity: High

  - id: no-default-headers-with-auth
    description: "default_headers() with auth-bearing content"
    pattern: "default_headers"
    must_not_match: true
    severity: High
```

After authoring, run:
```bash
smtc spec run --root . --name sec02-credential-origin
```

Expected: PASS (no violations in v1). Record the run output as Structural-tier evidence.

### 7b. Spec B: `send-monopoly`

File: `.smtc/analyzers/send-monopoly.yaml`

This spec verifies that no module under `detect::` (once it exists in Phase 10+) reaches the
reqwest HTTP client except through the shared injection harness. On v1 (no `detect::` module),
this spec must return PASS as the baseline.

```yaml
name: send-monopoly
description: >
  Verifies the send-monopoly: no code under src/detect/ (except the harness) imports reqwest
  or reaches request-send primitives. Enforces ENGINE-02 by construction.
  Phase 9: PASS expected (no detect/ module exists yet).
  Phase 13: re-run against scanner code to confirm no violation was introduced.
version: "1"
kind: pattern_search
scope:
  path_glob: "src/detect/**/*.rs"
checks:
  - id: no-detect-reqwest-import
    description: "detect:: module imports reqwest directly"
    pattern: "use reqwest"
    file_exclude: "src/detect/harness.rs"
    must_not_match: true
    severity: Critical

  - id: no-detect-client-construction
    description: "detect:: module constructs a reqwest Client"
    pattern: "reqwest::Client"
    file_exclude: "src/detect/harness.rs"
    must_not_match: true
    severity: Critical

  - id: no-detect-direct-send
    description: "detect:: module calls .send() or .execute() on a request"
    pattern: ".send().await"
    file_exclude: "src/detect/harness.rs"
    must_not_match: true
    severity: Critical
```

After authoring, run:
```bash
smtc spec run --root . --name send-monopoly
```

Expected: PASS (no `src/detect/` directory exists). Record output.

**Negative control**: to prove the spec is fireable, create a temporary file:
```bash
mkdir -p src/detect
echo 'use reqwest::Client;' > src/detect/probe.rs
smtc spec run --root . --name send-monopoly
# → expect FAIL (spec detects the violation)
rm -rf src/detect/probe.rs
rmdir src/detect
smtc spec run --root . --name send-monopoly
# → expect PASS again
```

Record all three run outputs (PASS baseline → FAIL on bypass → PASS restored) as evidence.
This proves the spec is fireable (BLOCKER-1 from ROADMAP red-team fold).

---

## Step 8 — Remediate Critical/High findings with regression tests

This step is **conditional**: run only if Steps 2–6 produced Critical or High findings.

For each Critical/High finding:
1. Author a regression test in `tests/sec_regression.rs` (create if absent) that **reproduces
   the vulnerability** (the test must fail before the fix).
2. Implement the fix in the relevant `src/*.rs` file.
3. Run the test suite to confirm the regression test now passes:
   ```bash
   cargo test --test sec_regression 2>&1
   ```
4. Run the full suite to confirm no regression:
   ```bash
   cargo test 2>&1
   ```
5. Record the fix + test in the audit artifact with the finding ID cross-reference.

### Standing-invariant check after any fix

After all remediations:
```bash
cargo zigbuild --release --target x86_64-unknown-linux-musl 2>&1
ldd target/x86_64-unknown-linux-musl/release/evocrawl
grep "openssl-sys\|native-tls\|aws-lc\|boring" Cargo.lock
```

Expected: statically linked, no new C/OpenSSL/TLS dep.

If a finding's fix would require a new HTTP/TLS dependency → escalate to co-driver as a scope
decision; do NOT absorb it silently.

---

## Step 9 — Artifacts + commit

### 9a. Write the audit artifact

Create `.planning/phases/09/AUDIT.md`. Structure:

```
# Phase 9 — Security Audit: v1 Independent Review

Date: <ISO date>
Auditor: security-engineer
Evidence tier ceiling: Structural (LSP cold; smtc inspect type lsp_available: false at session start)

## SMTC surface scan
[Step 1 output verbatim, with ref IDs]

## SEC-02: Credential-origin gate
Verdict: PASS / gaps_found
Evidence: [file:line citations]
Findings: [if any]

## SEC-01 / SSRF: Redirect scope
Verdict: PASS / gaps_found
Evidence: [file:line citations]
URL-trick test result: [output]
DNS-rebinding: by-design limitation (risk-accepted)
Findings: [if any]

## QuickJS Tier-4 sandbox
Verdict: PASS / gaps_found
Evidence: [file:line citations]
rquickjs version: [from Cargo.lock]
CVE status: [cargo audit output / manual check]
Findings: [if any]

## Secret non-leak
Verdict: PASS / gaps_found
Evidence: [file:line citations]
Findings: [if any]

## Parser / resource exhaustion
Verdict: PASS / gaps_found
Evidence: [file:line citations]
Findings: [if any]

## SMTC spec runs (REVIEW-03)
sec02-credential-origin: PASS
send-monopoly: PASS (baseline) → FAIL (negative control) → PASS (restored)

## Findings registry
[Table: ID | Severity | Target | Status | Fix/risk-accept]

## Overall phase verdict
[PASS if no open Critical/High; gaps_found if any remain]
```

### 9b. Typed records

Emit typed `finding` records in AUDIT.md `## Records` section for any Critical/High finding:

```yaml
finding:
  id: F09-01
  severity: Critical | High | Medium | Low
  target: SEC-02 | SEC-01 | QuickJS | SecretLeak | Exhaustion
  statement: "<what is wrong>"
  evidence_tier: Structural | Manual-read | Test
  evidence_ref: "src/auth.rs:277-295"
  status: remediated | risk_accepted
  fix_ref: "tests/sec_regression.rs::<test_name>"
  risk_accept_rationale: "<if risk_accepted>"
```

And emit gate_result records:

```yaml
gate_result:
  gate: REVIEW-01
  verdict: pass | fail
  evaluator: security-engineer
  evidence_summary: "5 targets audited; <N> findings; all Critical/High resolved"

gate_result:
  gate: REVIEW-03
  verdict: pass
  evaluator: security-engineer
  evidence_summary: "sec02-credential-origin and send-monopoly specs authored; fireable proven by negative control"
```

### 9c. Test suite (final check)

```bash
cargo test 2>&1
cargo test --features jstier4_qjs 2>&1
```

Both must pass. Record totals.

### 9d. Write SUMMARY.md

Create `.planning/phases/09/SUMMARY.md` covering:
- Phase goal achieved / not achieved
- Five audit targets + verdicts
- Findings registry (summary table)
- SMTC specs authored + paths
- Test totals
- Standing invariants: ldd clean, no new C/TLS dep, deterministic tests
- Open items (Medium/Low deferred to future phases if any)

### 9e. Commit

```bash
anvil-cc commit "security(09): v1 independent review — audit + specs + remediations" \
  --files .planning/phases/09/AUDIT.md \
          .planning/phases/09/SUMMARY.md \
          .smtc/analyzers/sec02-credential-origin.yaml \
          .smtc/analyzers/send-monopoly.yaml \
          tests/sec_regression.rs \  # if created
          src/*.rs                    # only files modified by remediations
```

---

## Non-goals

- No new feature code, no scanner code (that is Phase 10+).
- No architecture redesign. Structural weaknesses that require a phase-level redesign are
  escalated as scope decisions, not fixed in-phase.
- v3+ deferred items (DOM-XSS, Tier-5) remain deferred.
- Medium/Low findings do not block the phase; they are documented and tracked.
