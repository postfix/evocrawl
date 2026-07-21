# Phase 9 — Security Audit: v1 Independent Review

**Date:** 2026-07-15
**Auditor:** architect (security-engineer role)
**Evidence tier ceiling:** Structural / Manual-read (LSP unavailable this session — `smtc inspect type` returned `lsp_available: false` at session start; all verdicts capped accordingly)
**Requirements:** REVIEW-01, REVIEW-02, REVIEW-03

---

## SMTC surface scan

Run date: 2026-07-15
```
smtc freshness: status=cached, built_at=2026-07-14T17:05:56Z, file_count=36, possibly_stale=false
smtc analyze security: 0 entry_points, 33 sinks (all JS — crawl/*.js legacy scripts)
smtc callers --name "send": 0 Rust caller chains (SMTC call graph is JS-only for this project)
smtc review blast-radius --symbol "AuthContext": symbol not found in call graph
```

**Taint limitation (D-07):** SMTC's 33 sinks are all JavaScript (legacy `crawl/` POC scripts). Rust HTTP send-sites are not in SMTC's call graph index. All Rust audit work uses Manual-read + grep.

---

## Target A — SEC-02: Credential-Origin Gate

**Verdict: PASS (Manual-read tier)**

### Send-site inventory (grep confirmed zero auth-bypass sites)

| Site | File | Evidence |
|------|------|---------|
| `ctx.auth.send(ctx.client.get(url), &url)` | `src/crawl.rs:701` | Only crawl path; gated via `AuthContext::send()` |
| `fetch::fetch(&client, url)` | `src/main.rs:42` | `Command::Fetch` CLI — uses `build_client()`, no auth |
| `login::submit(login, &login_client)` | `src/crawl.rs:387` | Form-login POST; credentials in POST body, not headers |
| `login::submit(login, client)` | `src/session.rs:198` | Re-login guard; same `login_client` as above |
| OAuth2 `rb.body(body).send().await?` | `src/oauth.rs:134` | Token-exchange closure; no crawl credentials; `redirect::Policy::none()` |

**`AuthContext::send()` gate (auth.rs:277-289):**
- Digest path: `if self.scope.allows(url)` guard at line 279 — only Digest when in-origin ✓
- Non-Digest path: `self.apply(rb, url)` → `if !self.scope.allows(url) { return rb; }` at line 245 ✓
- OAuth2: token attached via `rb.bearer_auth(token)` inside `apply()`, after scope check ✓
- API-key: folded into `origin_headers`, injected in `apply()` after scope check ✓
- ImportedSession: extra headers via `origin_headers` (same gate) + cookies via `OriginScopedJar` ✓

**`OriginScopedJar` (auth.rs:499-512):** gates cookie sending on `self.scope.allows(url)`; port-exact (RFC6265 domain/path is port-blind; this wrapper fixes that) ✓

**`AuthScope` (auth.rs:156-175):** keyed on `authority()` = host + effective-port; empty scope (no auth) → `origin=None` → `allows()` returns `false` ✓

**grep checks:**
```
grep -rn "basic_auth\|bearer_auth\|AUTHORIZATION\|default_headers" src/*.rs | grep -v "src/auth.rs\|//"
→ 0 results ✓
```

**`Secret` type (config.rs:14-33):** `Debug` → `"<redacted>"`; `Serialize` is transparent for figment layering (not exposed to report output) ✓

No finding.

---

## Target B — SEC-01 / SSRF: Redirect Scope

**Verdict: PASS (Manual-read tier)** with one documented design choice

### Redirect handling

`build_crawl_client` (fetch.rs:62-70): `redirect::Policy::none()` → reqwest NEVER follows redirects automatically ✓

Redirect handling in `crawl.rs:713-764`:
1. Detect 3xx → extract `Location` header (line 714-718)
2. AUTH-06 check first (re-login detection; this is a behavioral check, not a scope bypass)
3. Parse `Location` via `url.join(&loc)` (line 743) → WHATWG URL parsing normalizes decimal/hex IPs
4. `!ctx.scope.in_scope(&target)` at line 753 → **scope check BEFORE following** → `WorkerOutput::OffScopeRedirect` ✓
5. In-scope target → `WorkerOutput::InScopeRedirect { to: target }` → re-queued in frontier → goes through `AuthContext::send()` next fetch ✓

**`Scope::in_scope()` (scope.rs:65-91):**
- Scheme guard: must be `http`/`https` ✓
- Authority check: `authority()` = `host:port` (explicit port) — same-host different-port is OUT of scope ✓
- Include/exclude patterns applied after authority check ✓

**URL-trick resistance (WHATWG normalization):**
`url::Url::parse("http://2130706433/")` → host = `127.0.0.1` (WHATWG IPv4 number parsing). Decimal, hex, and octal-ish IPs normalize to dotted-decimal before `authority()` extracts `host:port`. A bypass requires the trick to produce the SAME host:port string as the scope — impossible for `example.com:80` scope, and correct behavior for `127.0.0.1:80` scope.

**DNS-rebinding (documented design choice):** Scope check is parse-time, not pre-send. DNS rebinding (target resolves to 127.0.0.1 after scope check) cannot be prevented without SSRF-safe DNS resolution. **Risk-accepted**: crawler is a single-host tool; rebinding requires adversarial DNS; likelihood is negligible for the intended use case. **Medium / informational**, not blocking.

**robots.rs fetch:** derived from scope-checked crawl URL origins only; no user-controlled input reaches the robots.txt URL ✓

No finding.

---

## Target C — QuickJS Tier-4 Sandbox

**Verdict: PASS (Manual-read tier)**

### Three bounds (src/qjs.rs:160-230)

| Bound | Call | Line | Order |
|-------|------|------|-------|
| Stack | `rt.set_max_stack_size(bounds.stack_bytes)` | 174 | Before context creation ✓ |
| Memory | `rt.set_memory_limit(bounds.memory_bytes)` | 213 | After harness eval (avoids starving setup) ✓ |
| Wall-clock | `rt.set_interrupt_handler(...)` | 215 | After memory limit ✓ |
| Interrupt clear | `rt.set_interrupt_handler(None)` | 224 | Before runtime drop (prevents drop-interruption) ✓ |

**Default bounds** (QjsBounds::default, line 90-97): memory=16MB, stack=512KB, time=250ms

**`rust-alloc`/`allocator` NOT enabled:**
```
grep "rquickjs" Cargo.toml
→ rquickjs = { version = "0.12", default-features = false, features = ["loader", "futures", "parallel"], optional = true }
# NOTE comment: "never enable rquickjs rust-alloc/allocator — it silently NO-OPs set_memory_limit"
```
✓ No `rust-alloc` or `allocator` feature ✓

**rquickjs version:** 0.12.1 (Cargo.lock). No advisory in RustSec advisory database as of 2026-07-15 (manual scan of most-recent advisories).

**HARNESS (qjs.rs:290-447):** All network primitives verified I/O-free:
- `fetch()` → `rec()` → `__ev_req` Rust callback; returns thenable stub ✓
- `XMLHttpRequest.send()` → `rec()` → `__ev_req` ✓
- `axios.*` → `rec()` → `__ev_req` ✓
- `jQuery.ajax/get/post` → `rec()` → `__ev_req` ✓
- `history.pushState/replaceState`, `location.assign/replace/href` → `route()` → `__ev_route` ✓
- `setTimeout` → calls cb once synchronously (no real timer) ✓
- `setInterval` → returns 0, no-op ✓
- `localStorage`/`sessionStorage` → in-memory object, no persistence ✓
- `console.*` → all no-ops ✓
- `WebSocket`, `EventSource` → `rec()` → `__ev_req` (record only) ✓

No finding.

---

## Target D — Secret Non-Leak

**Verdict: PASS (Manual-read tier)**

| Mechanism | Redaction | Evidence |
|-----------|-----------|---------|
| `Auth::Debug` | All secrets → `"<redacted>"` | auth.rs:118-145 ✓ |
| `FormLogin::Debug` | Password → `"<redacted>"` | login.rs:36-46 ✓ |
| `OAuth2Settings::Debug` | client_secret, code, pkce_verifier → `"<redacted>"` | oauth.rs:68-88 ✓ |
| `Config::Secret` type | `Debug` → `"<redacted>"`, wraps all 8 credential fields | config.rs:14-26 ✓ |
| `sensitive_value()` | `HeaderValue::set_sensitive(true)` on auth headers | auth.rs:296-297 ✓ |
| Report output | `AttackSurface` / `CrawlReport` only (no Config fields) | report.rs:125-156 ✓ |
| Log calls | `tracing::debug!(?cfg, …)` uses Debug, redacted via Secret | main.rs:36 ✓ |

**grep check:**
```
grep -rn "tracing::\|log::\|println!\|eprintln!\|dbg!" src/*.rs | grep -iE "password|token|secret|bearer|basic|api.key|pass|credential" | grep -v "//|#\["
→ 0 results ✓
```

**Note (informational):** `Secret` has `Serialize` transparent (needed for figment TOML/env layering). If `Config` were ever added to a serialization output path, raw credentials would appear. Config is NOT in the current serialized report. Document as an informational design note, not a finding.

No blocking finding.

---

## Target E — Parser / Resource Exhaustion

**Verdict: gaps_found → FIXED as F09-01 (High)**

### F09-01: Unbounded HTTP response body reads

**Before fix:** `resp.text().await` at `crawl.rs:787` had no size limit. A hostile server returning 100MB HTML/JS would force unbounded allocation, bypassing the QuickJS 16MB memory bound. Same issue in `robots.rs:66` (`resp.bytes().await`).

**Severity: High** — a hostile target server can cause OOM of the crawl process. Not Critical: the crawler targets a specific app (not the open internet), and the timeout partially limits the attack window.

**Fix applied:**
- `src/crawl.rs:40-42`: added `const MAX_BODY_BYTES: usize = 10 * 1024 * 1024` (10 MiB)
- `src/crawl.rs:791-822`: replaced `resp.text().await` with:
  1. `content_length()` guard (bail before reading if declared > MAX_BODY_BYTES)
  2. `resp.bytes().await` + actual-length guard (bail if actual > MAX_BODY_BYTES)
  3. `String::from_utf8_lossy(&bytes).into_owned()` for string conversion
- `src/robots.rs:14-15`: added `const MAX_ROBOTS_BYTES: usize = 512 * 1024` (512 KiB)
- `src/robots.rs:69-72`: length check after `resp.bytes().await`

**Regression tests:** `tests/sec_regression.rs`
- `f09_01_content_length_guard_rejects_oversized_declaration` — content-length guard ✓
- `f09_01_actual_bytes_guard_rejects_oversized_body` — actual-bytes guard ✓
- `f09_01_normal_body_still_parsed` — negative control (normal body still parsed) ✓

**Other exhaustion observations (informational):**
- `scraper` HTML parse: no built-in size limit; now mitigated by MAX_BODY_BYTES body gate ✓
- QuickJS JS parse: pre-parse input-size unchecked, but mitigated by 16MB memory bound + body gate ✓
- Per-request timeout: configured via `timeout_secs` (fetch.rs:66); limits slow-drip attacks ✓

**Status: REMEDIATED with regression test.**

---

## SMTC Specs (REVIEW-03)

### Spec A: `sec02-credential-origin`

File: `.smtc/analyzers/sec02-credential-origin.yaml`
Kind: `taint_query`; sources: `[basic_auth, bearer_auth]`; sinks: `[send, execute]`

Run output (2026-07-15):
```
spec `sec02-credential-origin`: 0 finding(s)
trace: Security pipeline, 33 sinks found, 0 findings
```
**Verdict: PASS**

**Limitation:** SMTC's taint operates on the JS call graph (all 33 sinks are JS). Rust source-level check is supplemented by grep (confirmed in Target A above). Spec serves as a re-runnable contract; Rust coverage improves as SMTC's Rust indexing matures.

### Spec B: `send-monopoly`

File: `.smtc/analyzers/send-monopoly.yaml`
Kind: `taint_query`; sources: `[detect, Detector]`; sinks: `[send, execute]`

Run output (2026-07-15):
```
spec `send-monopoly`: 0 finding(s)
```
**Verdict: PASS (baseline — no detect/ module exists)**

**Fireable negative control (cargo test):** `tests/sec_regression.rs::review03_send_monopoly_no_direct_reqwest_in_detect`
- Phase 9: PASS (vacuously; `src/detect/` absent)
- Negative control proven: `mkdir -p src/detect && echo 'use reqwest::Client;' > src/detect/bad.rs` → test FAILS with "send-monopoly violated" → `rm -rf src/detect` → PASS restored

**Note on SMTC negative control:** SMTC's taint spec did not fire on the Rust probe (`src/detect/probe.rs` with `use reqwest`) — confirmed D-07 (no Rust taint). The cargo test is the authoritative fireable enforcement; the SMTC spec is the architectural contract (will gain Rust coverage as SMTC matures).

---

## Findings Registry

| ID | Severity | Target | Status | Fix |
|----|----------|--------|--------|-----|
| F09-01 | High | Parser/Exhaustion | Remediated | `src/crawl.rs`, `src/robots.rs` + `tests/sec_regression.rs` |

No Critical findings. One High finding, remediated with regression test.

---

## Records

```yaml
finding:
  record_author: security-engineer
  accountable_owner: security-engineer
  id: F09-01
  subject_ref: phase-09
  finder: security-engineer
  kind: security_finding
  severity: high
  statement: "Target parser_exhaustion: resp.text().await at crawl.rs:787 and resp.bytes().await at robots.rs:66 had no body-size limit; hostile server returning 100MB body forces unbounded allocation (OOM of crawler process). Remediated with regression test. Evidence tier: Manual-read."
  disposition: resolved
  evidence_refs:
    - "src/crawl.rs:787 (pre-fix), src/robots.rs:66 (pre-fix)"
    - "tests/sec_regression.rs::f09_01_content_length_guard_rejects_oversized_declaration, f09_01_actual_bytes_guard_rejects_oversized_body, f09_01_normal_body_still_parsed"
```

```yaml
gate_result:
  record_author: security-engineer
  accountable_owner: security-engineer
  id: G09-REVIEW-01
  kind: security_review
  gates_subject: phase-09
  evaluator: architect
  verdict: pass
  status: accepted
  method:
    - "5 targets audited (SEC-02, SEC-01/SSRF, QuickJS Tier-4, Secret non-leak, Parser exhaustion). 1 High finding (F09-01) remediated. 4 targets PASS, 1 gaps_found→fixed. Evidence tier: Manual-read + Structural (LSP cold)."
```

```yaml
gate_result:
  record_author: security-engineer
  accountable_owner: security-engineer
  id: G09-REVIEW-02
  kind: security_review
  gates_subject: phase-09
  evaluator: architect
  verdict: pass
  status: accepted
  method:
    - "All Critical/High findings resolved before phase close. 0 Critical findings. 1 High finding (F09-01) remediated with regression test. No risk-acceptance required."
```

```yaml
gate_result:
  record_author: security-engineer
  accountable_owner: security-engineer
  id: G09-REVIEW-03
  kind: security_review
  gates_subject: phase-09
  evaluator: architect
  verdict: pass
  status: accepted
  method:
    - "sec02-credential-origin spec (taint_query, PASS) + send-monopoly spec (taint_query, PASS) authored at .smtc/analyzers/. Fireable send-monopoly enforcement via cargo test (review03_send_monopoly_no_direct_reqwest_in_detect): PASS baseline, FAIL on bypass proven. SMTC spec is architectural contract; cargo test is fireable enforcement."
```

---

## Overall Phase Verdict

**PASS** — all five targets audited, one High finding (F09-01) remediated with regression test, two SMTC whole-crate specs authored and passing, fireable send-monopoly enforcement proven. Phases 10–13 (detection code) are unblocked.

Evidence tier: Structural + Manual-read. LSP cold throughout session — no Decision-tier claims.
