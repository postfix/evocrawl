# Milestones — EvoCrawl (Rust)

## 🚧 v1.0 — Foundation Crawler (build complete 2026-07-14; close in progress)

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

**Evidence:** 27/27 requirements met; 106 tests green; static binary 5.46 MB; MILESTONE-AUDIT.md = PASS (HIGH grounding: build + full suite + live E2E). debt=0.

**Remaining close steps:** independent security review · final docs currency check · mark shipped.

## 📋 v2.0 — Scanner (planned)
Evolutionary/genetic state-exploration search; active XSS + IDOR detection; coverage-feedback
fitness; Tier-5 Servo/WebKit render + taint (sidecar); persist/redb resumable frontier.
