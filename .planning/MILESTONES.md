# Milestones — EvoCrawl (Rust)

## ✅ v1.0 — Foundation Crawler (SHIPPED 2026-07-14)

**Goal:** an authenticated, single-static-binary Rust security crawler with a tiered
content-analysis ladder, emitting a structured attack-surface inventory.

**Shipped (Phases 1–8):**
- P1 Foundation & static-binary proof (`d1ba4c9`) — scaffold, static musl+rustls, QuickJS-bound spike
- P2 Crawl engine (`35bcde1`) — concurrent frontier, scope, limits, politeness, destructive-action + redirect-scope safety
- P3 Extraction & output (`e63e91a`) — forms/inputs, endpoint inventory, JSON/NDJSON + summary
- P4 Stateless auth (`4aa785c`) — Basic/Digest, Bearer/API-key, session import, SEC-02 credential-leak safety
- P5 Stateful auth (`ac87f5d`) — form login (CSRF), OAuth2 (PKCE+client-creds), bounded re-login
- P6 Analysis ladder framework + static JS (`673129c`) — pluggable escalation, Tier-2 oxc, Tier-3 handlers
- P7 Bounded QuickJS Tier 4 (`9a8039d`) — rquickjs, hard memory/stack/interrupt limits
- P8 Release & hardening (`6a0a398`) — reproducible stripped static musl release, feature matrix, tests, docs

**Evidence:** 27/27 requirements met; 106 tests green; static binary 5.46 MB; MILESTONE-AUDIT.md = PASS
(HIGH grounding: build + full suite + live E2E). debt=0.

**Close decision (co-driver):** shipped with the independent **security review deferred to v2** (tracked debt below).

## 📋 v2.0 — Scanner + Security Review (planned)
- **Independent security review of v1.0** (deferred from v1.0 close): threat model + source→sink
  taint of auth/credential handling, SEC-01/02 enforcement, the QuickJS sandbox, redirect/SSRF
  safety. **Do this before relying on the tool against untrusted targets.**
- Evolutionary/genetic state-exploration search; active XSS + IDOR detection; coverage-feedback fitness.
- **Tier-5 heavy real-DOM tier** (replaces the old Servo-only placeholder): a **lazy, out-of-process browser-engine worker** — real DOM + JS engine + HTML/CSS/event semantics + React/Vue/Angular compat + one reusable ephemeral page (spun only on escalation past Tier-4/QuickJS, warm-reused, reset per target). QuickJS is a bounded *logic* engine and cannot do a real DOM — this tier is required for true SPA surface. **Engine = v2 design-fork: WPE WebKit (JavaScriptCore) *or* Servo (Rust/SpiderMonkey).** System WebKit is dynamically linked, so this tier stays a **sidecar** — the only self-containment-breaker; the default crawler binary remains single+static.
  - **DOM-XSS via taint (the payoff):** both WPE (JavaScriptCore) and Servo permit instrumenting JS to track taint **source→sink through the live DOM** — so Tier-5 is also the substrate for the v2 **DOM-based XSS** detector, not merely SPA surface discovery. Taint-instrumentation hook quality is therefore a primary criterion in the WPE-vs-Servo fork.
- persist/redb resumable frontier; non-Linux release targets.
