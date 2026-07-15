# Phase 13 — Independent Security Review: EvoCrawl v2.0 Active Scanner

**Scope:** the v2.0 delta only — `src/detect/{mod,candidate,harness,findings,idor,xss,sarif,test_detector}.rs`
and the v2 changes to `src/auth.rs`, `src/cli.rs`, `src/main.rs`, `src/report.rs`.
Baseline v1 was reviewed in Phase 9 (`.planning/phases/09/SUMMARY.md`).
**Type:** read-only audit — no code modified.
**Date:** 2026-07-15  **Reviewer:** SecurityReviewV2

## Verdict

**gaps_found** — one open **High** finding (F13-01): the injection harness reintroduces the
F09-01 unbounded-response-body allocation that was remediated for the crawler in Phase 9. All
seven target-safety properties otherwise hold, with the send-monopoly and SEC-02 invariants
enforced primarily by passing cargo tests (the SMTC specs are architectural contracts — see the
SMTC-coverage caveat in F13-03).

## Evidence tiers

- **SMTC-grounded** — verified by a spec run / SMTC analyzer output.
- **test-backed** — an existing cargo test enforces the invariant and passes.
- **manual-read** — verified by direct source reading with file:line citations.

## SMTC spec runs (REVIEW-03, actually executed)

| Spec | Command | Result |
|------|---------|--------|
| `send-monopoly` | `smtc spec run --spec-file .smtc/analyzers/send-monopoly.yaml --format pretty` | **[ok] 0 finding(s)** (trace: `find_sinks` matched 0) |
| `sec02-credential-origin` | `smtc spec run --spec-file .smtc/analyzers/sec02-credential-origin.yaml --format pretty` | **[ok] 0 finding(s)** |
| — coverage probe — | `smtc analyze entry-points --root .` | `"total": 0` |

**Caveat (recorded, see F13-03):** `smtc analyze entry-points`/`sinks` index **0 Rust** call
sites in this crate — the taint engine indexes JS sinks only (as Phase 9 already noted). The
send-monopoly trace confirms `find_sinks matched: 0`, i.e. it did not see the real `.send()` calls
in `harness.rs`/`crawl.rs`. The 0-finding SMTC results are therefore true **architectural
contracts** but a weak dynamic signal for Rust. The load-bearing enforcement is the cargo tests
below, which all pass:

| Test | Suite | Result |
|------|-------|--------|
| `review03_send_monopoly_no_direct_reqwest_in_detect` | `tests/sec_regression.rs` | ok |
| `send_monopoly_still_holds` (text-scan + SMTC) | `tests/xss_integration.rs` | ok (8/8) |
| `send_monopoly_still_holds` (text-scan + SMTC) | `tests/idor_integration.rs` | ok (8/8) |

---

## Property-by-property findings

### 1. Send-monopoly (ENGINE-02) — **PASS**
Tiers: test-backed + manual-read (+ SMTC contract).

- `harness.rs` is the ONLY `src/detect/` file that imports `reqwest`, constructs a
  `reqwest::Client`, or calls `.send()`. Grep of `src/detect/` for `reqwest|.send(|.execute(|Client`
  returns real code only in `harness.rs` (client build at `harness.rs:48,73,101`; sends at
  `harness.rs:260,336`, GET builders at `333,386,435,452,469`). `idor.rs`, `xss.rs`, `sarif.rs`,
  `test_detector.rs`, `candidate.rs`, `findings.rs`, `mod.rs` mention these tokens only in
  `//!`/`//` comments.
- The four send entry points are `inject`/`inject_as` (`harness.rs:194,208`), `replay_as`
  (`289`), and `observe` (`354`). `inject` delegates to `inject_as`; every one routes through
  `identity.auth_ctx.send()`. No detector reaches the client directly.
- `xss.rs`/`idor.rs`/`candidate.rs`/`findings.rs`/`sarif.rs` never construct a client — confirmed.
- `review03_send_monopoly_no_direct_reqwest_in_detect` (`sec_regression.rs:209`) scans every
  `.rs` under `src/detect/` except `harness.rs` for `reqwest`/`.send().await`/`.execute().await`
  (skipping comment lines) — PASS. Negative control provable via the `#[cfg(feature="test-bypass")]`
  `_bypass_direct_send` (`harness.rs:511`) and the Phase-9 negative control.

### 2. SEC-03 scope + credential gate on injection — **PASS**
Tiers: manual-read.

- Gate order in `inject_as` is exactly **scope → method → destructive → budget → rate → build →
  send**: `harness.rs:219` (`scope.in_scope`), `225` (method), `232` (`is_destructive`), `238`
  (budget), `251` (`rate_limiter.wait`), `254` (`build_request`), `258` (`auth_ctx.send`).
  `replay_as` mirrors it (`298/304/311/317/330/333`); `observe` runs scope→destructive→budget→rate
  then GET (`359/364/370/383/386`) — method gate N/A (GET-only, documented).
- Off-scope injection is refused **before any send** (`HarnessError::OutOfScope`, `harness.rs:220`).
- Every send goes through `AuthContext::send` (`auth.rs:285`) → `apply` (`auth.rs:252`), which
  returns the builder unmodified when `scope.allows(url)` is false (`auth.rs:253-255`). `AuthScope`
  is keyed on **authority = host+effective port** (`auth.rs:162-182`), so a same-host-different-port
  or off-origin target gets **no** `Authorization`/bearer/OAuth token/API-key header, and
  `OriginScopedJar::cookies` returns `None` off-origin (`auth.rs:513-519`) → no `Cookie`.
- **ENGINE-04a:** `run_scan(surface: AttackSurface, …)` takes the surface **by value / frozen**
  (`mod.rs:118-119`); detectors extract candidates from it and injection responses (`result.body`)
  are only parsed by the oracles — never fed back into any crawl frontier. `stored_pass` re-observes
  only `surface.pages` (`xss.rs:162`), never newly discovered URLs. No re-crawl.

### 3. SEC-04 method + destructive gate — **PASS**
Tiers: manual-read.

- `DESTRUCTIVE_METHODS = [POST,PUT,PATCH,DELETE]` (`harness.rs:173`) are default-denied
  **independent of URL** unless `allow_destructive` (`harness.rs:225-229`, `304-308`).
- `is_destructive(&base_url, blocklist)` is applied as an additional URL-token filter **even for
  GET** (gate 3, `harness.rs:232`, `311`, `364`).
- `--allow-destructive` is required to override (`cli.rs:226-228` → `main.rs:139`).
- IDOR replay is GET-only (IDOR-03): a non-GET candidate is denied by the method gate; and even
  under `allow_destructive`, `replay_as` only ever issues `identity.client.get(...)`
  (`harness.rs:333`) — it never re-issues the candidate's original non-GET verb.

### 4. Multi-identity isolation (MAJOR-2) — **PASS**
Tiers: manual-read.

- Each `Identity` owns its **own** `reqwest::Client` and **own** `OriginScopedJar`:
  `anonymous` (`harness.rs:41-60`), `authenticated` (`63-85`), `authenticated_with_jar` (`92-113`).
  No client or jar is shared across identities.
- In `main.rs`, the owner and the `"other"` IDOR identity are each built via `build_scan_identity`,
  which calls `build_jar(...)` **separately** (`main.rs:64`), yielding a fresh `CookieStoreMutex`
  per identity; `anonymous` gets yet another (`main.rs:201`). No cross-identity jar/client aliasing.
- The anonymous identity provably sends no cookies/auth: `AuthScope::none()` → `origin = None` →
  `allows()` always false (`auth.rs:172-182`), so `apply` attaches nothing and
  `OriginScopedJar::cookies` returns `None`. Confirmed the second IDOR identity (`--idor-*`,
  label `"other"`) is isolated from the owner.

### 5. Credential non-leak in output (OUT-04 / SEC-02) — **PASS**
Tiers: manual-read + test-backed.

- The production finding path never copies real request headers. `build_repr_request`
  (`harness.rs:481-501`) constructs `ReproducibleRequest` from **synthetic** values: it emits only
  `("Authorization","REDACTED")` — and only when `auth_ctx.state_for(url) != "unauthenticated"`
  (`harness.rs:490-492`) — plus a `Content-Type` for form bodies. Real credential values are never
  placed into the finding in the first place.
- The public `ReproducibleRequest::build` (`findings.rs:78`) does redact via `redact_headers` +
  `SENSITIVE_HEADERS` (`authorization, cookie, x-api-key, x-auth-token, proxy-authorization,
  www-authenticate`, `findings.rs:37-44`) and `build_curl_cmd` uses the already-redacted headers
  (`findings.rs:64-73,84-85`). It is exercised only by test `findings_curl_redacts_auth`
  (`detect_integration.rs:484`).
- **SARIF** (`sarif.rs:75-97`, `59-72`) emits only `ruleId/level/message(param,endpoint,evidence)/
  url/severity/cwe/fingerprint` — **no request headers at all**, so no raw header leak.
- Evidence fields carry **response-body** snippets (target HTML) via `snippet_around`/`.take(200)`
  (`xss.rs:296`, `idor.rs:196-209`), not our outbound credentials.
- No JSON/NDJSON/SARIF/log path emits an unredacted Authorization/Cookie/api-key.

### 6. New attack surface from the scanner — **gaps_found (F13-01, High)**
Tiers: manual-read.

- **Payload construction is safe:** query/path substitution uses `url::Url` (`query_pairs_mut`,
  `set_path`, `harness.rs:410-453`) and form bodies use `reqwest`'s `.form()` (`harness.rs:469`),
  so metacharacters are properly encoded. The `curl` string is **display-only** and never executed
  (no `std::process`/shell). No local injection, no SSRF amplification (one gated request per
  candidate; breakout markers are hex counters, `xss.rs:33,127,233,266`).
- **Budget is race-free (ENGINE-03):** all three send paths decrement via atomic
  `budget.fetch_update(AcqRel, Acquire, |n| if n==0 {None} else {Some(n-1)})`
  (`harness.rs:238-246, 317-325, 370-378`) — the `n==0` short-circuit and CAS make it correct
  under concurrency.
- **Stored-XSS re-observation honors scope/budget/rate:** `harness.observe` runs gates 1,3,4,5
  (`harness.rs:359-383`); `stored_pass` only re-fetches surface pages via `observe` (`xss.rs:166`).
- **Fault tolerance does not hide security failures:** `run_scan` logs `Err` and continues
  per-candidate (`mod.rs:137-147`); gate rejections are intentional silent-skips (a refused
  injection is not a finding). No security-relevant failure is masked.
- **F13-01 (High) — unbounded response-body allocation (F09-01 regression):** all three harness
  send paths read the entire response body via `response.text().await.unwrap_or_default()` with
  **no `content_length` pre-check and no byte cap** (`harness.rs:265, 341, 395`). Phase 9 remediated
  exactly this for the crawler with `MAX_BODY_BYTES = 10 MiB` (`crawl.rs:42`, checked at
  `crawl.rs:792` and `812`) and `MAX_ROBOTS_BYTES` (`robots.rs:70`). The active scanner sends
  payloads to a target that is, by design, potentially hostile; multi-identity IDOR replay reads the
  same body up to `1 + 1 + N(others)` times per candidate, multiplying the exposure. See findings
  table for remediation.

### 7. Secret handling in the new CLI flags — **PASS** (Info note F13-02)
Tiers: manual-read + test-backed.

- Scan credentials never enter the logged `cfg`: `cli.crawl_overrides()` returns `None` for the
  `Scan` subcommand (`cli.rs:296-345`), so `main.rs:76` falls back to `cli.overrides()` (log_level
  only). The single config debug-log, `tracing::debug!(?cfg, …)` (`main.rs:79`), therefore contains
  no scan credentials, and `Secret`'s `Debug` is `<redacted>` anyway (`config.rs:22-26`, tested
  `secret_debug_is_redacted_and_deref_exposes`).
- Scan owner + `--idor-*` credentials flow raw-CLI → `build_scan_identity` → `Auth::resolve` →
  `Auth`, whose `Debug` redacts every secret (`auth.rs:118-145`). No `?cli`/`?command`/`?args`
  debug-logging exists (grep found only `?cfg` and `?surface`).

---

## Findings table

| ID | Severity | Title | File:line | Tier | Remediation |
|----|----------|-------|-----------|------|-------------|
| F13-01 | **High** | Unbounded HTTP response-body read in injection harness (F09-01 regression) | `src/detect/harness.rs:265,341,395` | manual-read | Apply the Phase-9 guard in the harness: reject when `response.content_length()` exceeds a cap, and read the body via a capped path (e.g. stream `bytes()` and bail past `MAX_BODY_BYTES = 10 MiB`) instead of unbounded `response.text()`. Cover with a regression test mirroring `tests/sec_regression.rs` F09-01. |
| F13-02 | Info | Scan/IDOR credential flags passed via argv with no env-var alternative (visible in process list / shell history) | `src/cli.rs:242-281` | manual-read | Parity with v1 crawl auth flags (not a regression). Consider `EVOCRAWL_*` env fallbacks for the scan `--auth-*`/`--idor-auth-*`/`--*-api-key` flags, as some OAuth crawl flags already recommend. |
| F13-03 | Info | SMTC `send-monopoly`/`sec02` specs report 0 findings but the analyzer indexes 0 Rust sinks/entry-points; real enforcement is the cargo tests | `.smtc/analyzers/*.yaml`; `smtc analyze entry-points` → total 0 | SMTC-grounded | Treat the specs as architectural contracts. Keep `review03_*` + `send_monopoly_still_holds` as the load-bearing checks until the SMTC daemon gains Rust taint coverage. |

## Summary

The v2.0 active scanner faithfully carries the v1 target-safety model into the injection path:
scope-first gating, port-precise SEC-02 credential/cookie origin gate, default-deny on
non-idempotent methods + destructive-URL filter, provable multi-identity isolation, a frozen
(no-re-crawl) surface, an atomic race-free injection budget, and output that is redacted by
construction. The single material gap is **F13-01**: the harness re-opened the F09-01
unbounded-body-read hole that Phase 9 closed for the crawler — a High-severity DoS/resource
-exhaustion regression on the exact code path that talks to a potentially hostile target. Fixing
F13-01 (and, optionally, tracking F13-02/F13-03) clears the review to **passed**.

---

## Remediation (architect/driver, at v2.0 close)

**F13-01 (High) — REMEDIATED.** Added `MAX_INJECTION_BODY_BYTES = 10 MiB` cap + a shared
`read_capped_body()` helper in `src/detect/harness.rs`; all three read sites
(`inject_as` L265, `replay_as` L341, `observe` L395) now go through it. Content-Length precheck
(before allocation) + actual-bytes cap; an oversized body yields an empty string so oracles observe
no content — never unbounded allocation. Mirrors the Phase-9 `crawl.rs::MAX_BODY_BYTES` remediation.
Regression test: `tests/detect_integration.rs::harness_caps_oversized_injection_body` — a fixture
reflecting the canary inside an 11 MiB body yields NO finding (body discarded). Suite: 137 passed,
0 failed. send-monopoly spec 0 findings; review03 green.

**F13-02 (Info) — ACCEPTED (tech-debt).** Scan/IDOR credential flags via argv mirror v1 crawl auth
flags (not a regression); creds never enter the debug-logged config and Auth Debug is redacted.
Follow-on: add `EVOCRAWL_*` / `EVOCRAWL_IDOR_*` env-var alternatives for parity with v1's secret env
vars. Tracked, not blocking.

**F13-03 (Info) — ACCEPTED (known limitation).** The SMTC analyzer indexes JS sinks, not Rust, so
the whole-crate specs report 0 findings structurally; real send-monopoly / SEC-02 enforcement is the
passing cargo tests (`review03_send_monopoly_no_direct_reqwest_in_detect`, `send_monopoly_still_holds`).
Documented since Phase 9; the specs remain architectural contracts that will gain Rust taint coverage
as the daemon matures.

**Post-remediation verdict: PASS** — no open Critical/High. Two Info findings accepted as tracked
tech-debt.
