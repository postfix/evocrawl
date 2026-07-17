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

## ✅ v4.0 — Durability & Deep Detection (SHIPPED 2026-07-16)

**Goal:** burn down the v4 backlog on the shipped v1/v2/v3 product — make the crawler *durable*
(redb resumable frontier), the detection *deeper* (cross-object IDOR/BOLA + full live-DOM XSS taint),
and the interaction surface *wider* (file-upload/multipart) — under single-static-musl-default,
send-monopoly, and black-box-fitness discipline.

**Shipped (Phases 21–26):**
- P21 Cross-object IDOR / BOLA (`2eaa04e`) — bounded deterministic sibling-id enumeration over gated GET-only `replay_as_metered`; per-id FP guards; RT:BLOCKER-2 userC-triad honesty (no High without userC + enforcement witness); reserved `EnumBudget` partition; userC as first-class CLI identity
- P22 File-upload / multipart & w3 reward (`a84c3c0`) — gated `submit_form_multipart` inside `harness.rs` + multipart-aware semantic repr; `Action::Upload`/`UploadGen`; `Form.enctype`; paper w3 restored into `R_fill`; only pure-Rust `mime`/`mime_guess` added
- P23 redb resumable frontier (`9406c55`) — off-by-default `persist` feature + `FrontierStore` seam; atomic fail-open checkpoints incl. ChaCha RNG position; byte-identical evo resume; default graph carries NO redb / no url-serde edge
- P24 Full live-DOM XSS taint (`4259754`) — sidecar `INIT_SCRIPT` marker-taint (sources→sinks, full-entropy match); proto `taint_seed`/`WireTaintFlow` (serde-only); distinct `xss: taint` finding (flow+execution=Firm, flow-alone=Tentative)
- P25 Safety spec & determinism suite (`f4910eb`) — send-monopoly re-run + firing negative control + high-throughput multipart/BOLA guard; determinism over all new stochastic paths; tests-only
- P26 Honest output, release & CI gate (`1611663`) — v4 findings in JSON/NDJSON/SARIF 2.1.0 with honest labels; runnable banned-dep-CLASS gate (`scripts/banned-dep-gate.sh`) + firing negative control; docs
- Milestone-close security hardening (`1b89f6c`) — 2 Info security-review findings closed with tests (persist file-clobber guard; sidecar `file:` default-deny)

**Evidence:** 22/22 requirements met; **276 (default) / 283 (`--features persist`)** tests green;
banned-dep-class gate PASS + firing negative control; send-monopoly source-scan + firing bypass;
independent security review **PASSED** (no High/Critical; 2 Info closed); MILESTONE-AUDIT = **PASS**
(HIGH code+tests grounding). debt=0.

**Release verification (COMPLETE):** the static-musl-link + `ldd` + build legs (BUILD-07/08 hardware
half) were **verified locally** after `musl-tools` was installed — `cargo build --release --target
x86_64-unknown-linux-musl` (default AND `--features persist`) both yield **ldd-clean static-PIE**
binaries, the separate `evocrawl-sidecar` release artifact builds, and `scripts/isolation-gate.sh`
PASSES (its ldd check was widened to recognize the static-PIE wording, staying fireable). The
banned-dependency-CLASS half is also verified via `cargo tree` + the runnable gate + firing negative
control. SMTC LSP was warmed (`rustup component add rust-analyzer`); nav/type now `lsp_verified`.

**Deferred to v5+:** grey-box lab-mode fitness (DB-binlog/coverage), byte-precise engine-level DOM
taint, BOLA sibling-id sourcing from index endpoints, non-Linux targets.

## 🚧 v5.0 — State-aware relational authorization (phases 27–31 SHIPPED; close pending)

**Goal:** turn the shipped v1–v4 crawler/scanner into a **state-aware relational-authz** engine —
identities carry relation attributes, the target is pinned to a revision (drift-aware on resume),
control state is separated from per-actor overlays, and the IDOR/BOLA differential widens to three
§13.3 relation rows (cross-tenant isolation, read-only lower-privilege BFLA, operator-gated
lifecycle) under a generalized honesty contract with an honest per-relation coverage table — all
with **no new crate**, staying a single static musl binary under the send-monopoly + black-box +
deterministic-test invariants.

**Shipped (Phases 27–31):**
- P27 Principal & relation model (`src/detect/relation.rs`) — data-only `RelationAttrs` on `Identity`
  (byte-identical v4 when absent) + a pure `RelationClass::derive` encoding the 8 §13.3 rows;
  owner/`--idor-*`/`--idor-userc-*` `--role`/`--tenant`/`--lifecycle` flags (PRINCIPAL-01, -02).
- P28 Target-revision pinning & drift (`src/revision.rs`) — black-box `TargetRevision` pinned at a
  seed-only probe (per-request hot path byte-identical), stamped on the surface, `--deployment-id`
  dominant + deterministic, drift folded into `config_hash` ⇒ shipped fail-open re-crawl on resume
  (REVISION-01..04).
- P29 Control-state vs actor-overlay (`src/state.rs`) — the one new primitive: actor-independent
  `ControlState` + per-actor `ActorStateOverlay` sharing one `state_id`; equality-only collapse
  (over-split impossible by construction; owner+peer share state ⇒ BOLA differential sound); crawl-side
  index at the `apply_esm_batch` barrier; persist `SCHEMA_VERSION` 1→2 (STATE-01..04).
- P30 Widened relational-authz matrix (`src/detect/idor.rs`) — cross-tenant / read-only BFLA /
  operator-gated lifecycle classifiers reusing the v4 differential machinery verbatim, under the
  generalized honesty contract; 8-row `coverage_status()`; 42 new `scan` flags; reserved `EnumBudget`
  partition (AUTHZ-01..05).
- P31 Honest output, safety spec & determinism — renders the 8-row §13.3 coverage table + v5 finding
  classes across JSON/NDJSON/SARIF (OUT-08); fireable detect send-monopoly source-scan + new-identity
  origin-scoping (SEC-06); deterministic net-free suite over every new stochastic path (BUILD-10).

**Requirement roster (19):** PRINCIPAL-01/02 · REVISION-01/02/03/04 · STATE-01/02/03/04 ·
AUTHZ-01/02/03/04/05 · OUT-08 · SEC-06 · BUILD-09 · BUILD-10.

**Evidence (phases 27–31):** 5 phase gates PASS; **341 (default) / 352 (`--features persist`)** tests
green; **no new crate** (`cargo tree` default graph unchanged, persist adds only redb); banned-dep-class
gate PASS + firing negative control; fireable send-monopoly source-scan (fires under `test-bypass`);
clippy == the 17-warning HEAD baseline (zero new). The musl static-link + `ldd` + reproducible-artifact
legs are CI-only (toolchain absent locally); smtc Rust-sink detection = 0 (carried v4 limitation — the
cargo source-scan is the load-bearing gate).

**Phase 32 (BUILD-09 release verification):** COMPLETE for the runnable legs — `cargo tree` triple
selection (no new crate), banned-dep-class gate + firing negative control, `evocrawl` (default +
`--features persist`) + `evocrawl-sidecar` builds, 341/352 suites, docs + MAP + this entry refreshed.
**Close still pending:** the independent **security review** (no High/Critical) and the
**MILESTONE-AUDIT** (built system re-read against the milestone intent) are the co-driver/architect
gate, run after a human pause — NOT yet performed.
