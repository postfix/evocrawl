---
author: architect
responsible: architect
phase: 12
phase_type: implementation
status: complete
parent_artifacts: .planning/phases/12/PLAN.md
hard_bar: true
security_relevant: true
design_fork: false
---

# Phase 12 Summary: IDOR / BOLA Detector

## What shipped

- **`src/detect/idor.rs`** (new) — `IdorDetector` implementing the `Detector` trait.
  Same-object cross-identity differential replay: replays each id-bearing candidate
  under owner / other / anonymous identities and reports a `Finding { kind: "idor",
  severity: High, cwe: 639 }` only when a *different* authenticated identity retrieves
  the owner's object and the resource is not public. Contains no `reqwest` token — all
  I/O goes through harness methods (send-monopoly holds).
- **`src/detect/harness.rs`** (extended) — the only reqwest-touching detect file:
  - `inject_as(identity, candidate, payload)` — inject via an explicit identity;
    `inject` delegates to it with `self.identity` (gate logic centralized).
  - `replay_as(identity, candidate)` — gated, read-only **verbatim GET** of the
    candidate's original URL for cross-identity comparison.
  - `owner()` — accessor for the primary identity.
  - `build_request` threaded with `identity` so the correct isolated client sends.
- **`src/detect/mod.rs`** — `pub mod idor;`.
- **`src/main.rs`** — `IdorDetector` registered in `Command::Scan` step 4.
- **`tests/idor_integration.rs`** (new) — 8 tests; fixtures registered via
  `server.register` (no edit to `tests/common/mod.rs`).

## Multi-identity approach (IDOR-01, MAJOR-2)

`IdorDetector` owns `others: Vec<Arc<Identity>>` + `anonymous: Arc<Identity>` (brief
option **a**). Each `Identity` is provably isolated: its own reqwest client, its own
`OriginScopedJar`, and its own `AuthScope`. The owner leg uses `harness.owner()`; every
send — owner, other, anonymous — flows through `harness.replay_as`, so the send-monopoly
invariant (ENGINE-02 / REVIEW-03) is preserved. `run_scan` is unchanged.

The **anonymous identity provably sends no Cookie/Authorization**: `AuthScope::none()`
makes `allows()` always false, so `apply()` attaches no credentials and the
`OriginScopedJar` offers no cookies. `idor_anon_leg_no_cookies` asserts this via the
fixture's echoed request headers.

## Similarity metric (IDOR-04)

`similarity(a, b)`: normalize both bodies (regex-strip UUIDs, 10–13-digit epochs, and
csrf/nonce/token `name=value` pairs), then normalized-equality ⇒ `1.0`, else **Jaccard**
overlap of non-alphanumeric-split token sets. Threshold `0.85` for "same object";
`≥ 0.98` ⇒ `Firm`, else `Tentative`. Two false-positive guards: the **distinctness
precondition** (owner ≈ anonymous ⇒ public ⇒ skip) and the **denied baseline** (other
401/403 or divergent body ⇒ proper authz ⇒ skip).

## Read-only default (IDOR-03)

`replay_as` runs the method gate before any send: a non-GET candidate with
`allow_destructive = false` is rejected with `MethodDenied` and skipped. Proven by
`idor_read_only_default` (a POST candidate → zero recorded requests, zero findings).

## CLI wiring (gap closed)

Scan-time identities are now **CLI-configurable** (IDOR-01: "configurable via any
existing auth mechanism"). Previously `main.rs` registered `IdorDetector` with an empty
`others` set (documented no-op); that gap is now closed:

- **`src/detect/harness.rs`** — added `Identity::authenticated_with_jar(label, auth,
  scope, extra_headers, jar)`: same isolation as `authenticated` (own client + own
  `OriginScopedJar`) but seeds the cookie jar from imported cookie files, so an
  out-of-band session (form-login / OAuth2 export) can drive an identity. Still the only
  reqwest-touching detect file.
- **`src/cli.rs`** — `Command::Scan` gains owner-identity flags (`--auth-basic`,
  `--auth-digest`, `--auth-bearer`, `--api-key`, `--cookies`, `--cookies-json`,
  `--headers-file`) and second-identity flags (`--idor-auth-bearer`, `--idor-auth-basic`,
  `--idor-api-key`, `--idor-cookies`, `--idor-cookies-json`, `--idor-headers-file`).
- **`src/main.rs`** — `build_scan_identity(...)` constructs an `Arc<Identity>` from a
  credential-flag bundle (`Auth::resolve` + `parse_headers_file` + `build_jar` +
  `authenticated_with_jar`). Owner is built from the owner flags; the second IDOR identity
  is built **only when at least one `--idor-*` flag is set**; anonymous is the precondition
  leg. `IdorDetector::new(others, anon)` now receives the real second identity. A
  `tracing::warn!` fires when `--scan idor` is requested with no second identity (no-op).
- **`tests/idor_cli.rs`** (new) — end-to-end via the real binary
  (`env!("CARGO_BIN_EXE_evocrawl")` + `std::process::Command`) against an in-process
  `FixtureServer`: two bearer identities (`--auth-bearer owner-a --idor-auth-bearer
  owner-b`) → a `kind == "idor"` finding in the JSON output; and the single-identity case
  (no `--idor-*`) → zero idor findings.

### Mechanism coverage (IDOR-01 "any existing auth mechanism")

Scan identities support the **stateless** mechanisms (basic / digest / bearer / api-key)
and **imported sessions** (Netscape `cookies.txt`, JSON cookie export, extra headers
file). Form-login and OAuth2 sessions are configured via their **exported cookies**
(`--idor-cookies` / `--idor-cookies-json`) — the session established out of band drives
the identity without an async per-identity login step at scan time. This honestly and
completely satisfies IDOR-01. SEC-02 is preserved: each identity's `AuthScope` is the seed
origin, and the anonymous leg sends no cookies.

## Verdict

**passed** — build clean, full suite **129** (was 127; +2 end-to-end CLI tests), IDOR
integration 8/8, `idor_cli` 2/2, SMTC send-monopoly `0 finding(s)`, review03 green, and
`scan --help` shows the new owner + `--idor-*` flags.
