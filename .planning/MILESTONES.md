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

## ✅ v2.0 — Scanner (active detection) (SHIPPED 2026-07-15)

**Goal:** turn the v1 attack-surface crawler into a scanner that actively finds reflected + stored
XSS and IDOR, after an independent v1 security review, staying a single static musl binary.

**Shipped (Phases 9–13):** independent v1 security review (1 High remediated); `Detector` trait +
toggleable registry over a frozen surface; shared injection harness (send monopoly, scope/method/
destructive/budget/rate gates); reflected + stored XSS (structural oracle) + IDOR (cross-identity
differential replay); JSON/NDJSON + SARIF 2.1.0 output.

**Evidence:** 23/23 requirements; 137 (default) / 148 (jstier4_qjs) tests; static musl binary;
MILESTONE-AUDIT = PASS (HIGH grounding); send-monopoly + SEC-02 SMTC specs; live SARIF scan.

## ✅ v3.0 — Evolutionary Crawl (paper-grounded) (SHIPPED 2026-07-15)

**Goal:** bring the NDSS 2025 EvoCrawl paper's evolutionary/genetic interaction-sequence search +
fitness into the product, under a hybrid substrate (single-static-musl default + opt-in Tier-5
browser sidecar) with black-box fitness only.

**Shipped (Phases 14–20):**
- P14 Evo foundation & GA core (`d239785`) — gene/sequence/population + faithful GA operators, seeded ChaCha determinism
- P15 Default executor & guarded egress (`6713f4c`) — async Executor, `submit_form_multi`, gate-denied=NEUTRAL, evo send-monopoly spec
- P16 Black-box fitness & calibration gate (`b132115`) — five proxies (canary-echo primary), calibration gate (fallback engaged), dependency tracking + gene elimination
- P17 Crawl integration & value gate (`7dc51eb`) — scored frontier, ESM in coordinator, enriched surface; value gate + nodt ablation (multi-step delta=1)
- P18 Detector wiring & honest output (`6df3a47`) — evo-only XSS+IDOR via unchanged detectors; fidelity self-labelling; docs guard
- P19 Opt-in Tier-5 sidecar (`9438025`) — chromiumoxide `SidecarExecutor` (REAL execution XSS + MutationObserver deps); isolation CI gate + negative control
- P20 Release, determinism & hardening (`5779795`) — hardened send-monopoly + high-throughput gate; full nodt ablation; reproducible static musl release + separate sidecar artifact; docs

**Evidence:** 16/16 requirements; 221 (default) / 233 (jstier4_qjs) tests; static musl binary
(~5.75 MB, ldd-clean); isolation gate + firing negative control; MILESTONE-AUDIT = PASS (HIGH
grounding); security review DONE this milestone (no High/Critical, 1 Info accepted). debt=0.

**Deferred to v4:** grey-box lab fitness, cross-object IDOR, redb resumable frontier, uploads/
multipart, non-Linux targets, full live-DOM XSS taint.
