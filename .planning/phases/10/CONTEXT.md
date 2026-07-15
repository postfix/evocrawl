---
author: architect
responsible: architect
phase: 10
phase_type: implementation
status: complete
parent_artifacts: .planning/ROADMAP.md
hard_bar: true
security_relevant: true
design_fork: false
---

# Phase 10 Context: Detection Engine, Injection Harness & Findings

## What Phase 10 Builds

Phase 10 introduces the active-detection substrate for EvoCrawl v2.0:

- **`src/detect/` module** — the pluggable detection engine (ENGINE-01..04a)
- **Candidate extraction** — concrete, re-issuable injection targets from the frozen surface
- **Injection harness** — the single, gated path for all outbound scan requests
- **Finding model** — typed, serializable vulnerability records with redacted curl reproduction
- **EchoDetector** — a test-only detector that drives the harness end-to-end
- **Fixture harness** — `tests/common/mod.rs` FixtureServer for in-process integration tests
- **CLI Scan subcommand** — `evocrawl scan <surface.json>` wired end-to-end
- **SMTC send-monopoly enforcement** — confirmed passing after detect/ implementation

## Architecture Decisions (Locked)

### Candidate Model (MAJOR-6)
Candidates are extracted from `pages[]` (concrete page URLs with real id values preserved) and
`forms[]` (with form inputs), **not** from `endpoints[]` (whose normalized template collapses ids
and drops query values). This ensures injection targets are re-issuable (real id in URL, not
`{id}` placeholder). The three locus types are `QueryParam(name)`, `PathSegment(usize)`, and
`FormField { field, other_fields }`.

### Identity Isolation (MAJOR-2)
Each `Identity` holds its own reqwest client, own `OriginScopedJar`, and own `AuthContext`.
The anonymous identity uses `AuthScope::none()` (origin = None → `allows()` always false),
guaranteeing that no cookies or auth headers are ever sent. Cookie isolation is enforced at the
`OriginScopedJar` layer: cookies are captured but never served for off-scope origins.

### Harness Gates (SEC-01, SEC-03, SEC-04, ENGINE-03, CRAWL-05 — in order)
1. **Scope** — `scope.in_scope(&url)` → OutOfScope if false
2. **Method** — POST/PUT/PATCH/DELETE denied unless `allow_destructive` (SEC-04)
3. **Destructive URL** — `is_destructive(&url, &blocklist)` → DestructiveUrl even for GET
4. **Budget** — atomic `fetch_update` → BudgetExhausted when counter hits 0
5. **Rate limit** — per-host GCRA via HostRateLimiter
6. **Build request** — payload substituted at locus; URL rebuilt correctly
7. **Auth send** — `identity.auth_ctx.send(rb, &url)` — SEC-02 enforced inside AuthContext

### Send Monopoly (ENGINE-02 / REVIEW-03)
`src/detect/harness.rs` is the **only** file under `src/detect/` that may import reqwest or call
`.send()`/`.execute()`. Enforced by:
- Static test `review03_send_monopoly_no_direct_reqwest_in_detect` (passes)
- SMTC spec `send-monopoly` (passes, 0 findings)
- Negative control: `#[cfg(feature = "test-bypass")] fn _bypass_direct_send` shows the
  send path that would be caught if placed outside harness.rs

### Finding Model (OUT-03/04)
`ReproducibleRequest::build()` redacts sensitive headers (Authorization, Cookie, X-API-Key, etc.)
before storage. The `curl` field uses already-redacted values so no secret reaches disk or stdout.

### CLI Scan Subcommand
`evocrawl scan <surface.json> [--scan detectors] [--allow-destructive] [--injection-budget N]
[--format json|ndjson] [-o output]` — reads surface JSON, builds ScanConfig, runs all registered
detectors, serializes findings.

Phase 10 uses `Identity::anonymous()` (Auth::None) as the owner identity — real credential
wiring deferred to Phase 12.

### Fixture Harness (MAJOR-5)
`tests/common/mod.rs` provides `FixtureServer` (raw tokio TcpListener, no external deps) with:
- Pre-registered `/echo?q=VALUE` — reflects q + echoes received headers (for SEC-02 gate tests)
- Pre-registered `/safe` — static page with no reflection
- `register(path, handler)` API for test-specific routes
- Handler signature: `Fn(&FixtureRequest) -> (status, content_type, body)`

## Success Bar (All 8 Engine Requirements)

| Req | Description | Status |
|-----|-------------|--------|
| ENGINE-01 | Candidate model (Locus, concrete URL) | ✓ |
| ENGINE-02 | Send monopoly (harness.rs only) | ✓ |
| ENGINE-03 | Budget gate (atomic, race-free) | ✓ |
| ENGINE-04a | Frozen surface (no re-crawl) | ✓ |
| SEC-02 | Credential gate (AuthScope) | ✓ |
| SEC-03 | Scope gate before any injection | ✓ |
| SEC-04 | Method + destructive URL gate | ✓ |
| MAJOR-6 | Concrete URLs from pages/forms | ✓ |

## Standing Invariants

- No new C/OpenSSL/browser dependencies (only `serde_urlencoded` via reqwest `form` feature — pure Rust)
- All existing tests continue to pass (107 total, all green)
- `src/detect/` module: only harness.rs touches reqwest (enforced by SMTC + static test)
- `AuthScope::none()` added to auth.rs (3-line addition; no behavioral change to existing code)
- `reqwest` feature `"form"` added to Cargo.toml (pure Rust; musl-static invariant preserved)
