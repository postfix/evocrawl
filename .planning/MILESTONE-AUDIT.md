---
author: architect
responsible: architect
kind: milestone-audit
milestone: v5.0 — State-aware model
verdict: PASS — v5.0 SHIPPED (phases 27-32; 19/19 requirements met; independent security review PASSED, no High/Critical, 3 Info tracked; BUILD-09 no-new-crate driver-confirmed). Milestone-close gate cleared with the co-driver.
date: 2026-07-17
grounding: HIGH (code re-read + tests + dep-graph) — the architect re-read the shipped v5 modules from HEAD (src/detect/relation.rs, src/revision.rs, src/state.rs, the idor.rs oracle extensions, the OUT-08 rendering) and driver-confirmed the suites (341 default / 352 persist green; the 8 control-state invariant tests + the 14 authz FP-defeating fixtures exist by name and pass; the send-monopoly negative control FIRES only under --features test-bypass; banned-dep-gate PASS + firing negative control; Cargo.toml/Cargo.lock byte-unchanged across all of v5). One leg is CI-ONLY and NOT re-run locally (honestly marked, not faked): the musl static-LINK / ldd-clean / reproducible-artifact proof (x86_64-linux-musl-gcc toolchain absent) — the dependency-CLASS gate itself, which selects the triple from Cargo.lock and needs no toolchain, WAS run and passed. smtc Rust-sink detection remains 0 (a spec/smtc limit, not LSP coldness) so the cargo source-scan test carries send-monopoly enforcement. v4.0/v3.0/v2.0/v1.0 audits retained below.
---

# Milestone Audit — EvoCrawl (Rust) v5.0 "State-aware model"

## Milestone intent (from PROJECT.md / REQUIREMENTS.md / ROADMAP.md)
Introduce the north-star's **one new semantic primitive** on the shipped v1-v4 product —
actor-independent **control-state** separated from per-actor **actor-overlay** (§3.2/§6.3) — plus
**target-revision pinning** (§6.1), and **widen the relational-authz matrix** (§13.3: cross-tenant /
role / lifecycle) on v4's BOLA engine. Under three locked constraints (single-static-musl default,
one gated send chokepoint, black-box fitness) and the 8 adoption guardrails, with **no new crate**.
Dependency-forced, risk-first ordering: PRINCIPAL + REVISION (foundations) → STATE (the primitive,
prove the BOLA-fatal split rule early) → AUTHZ (the differentiator + dominant-FP matrix) → output +
safety + determinism → reproducible release + docs + close.

## Refinement check — does the concrete system satisfy the abstract intent?
**Yes.** Verified by independent re-read of the shipped code from HEAD + driver-confirmed test runs
(not by trusting the phase SUMMARYs):
- **The one new primitive is real and sound (P29).** `src/state.rs` models `ControlState`
  (actor-independent) vs `ActorStateOverlay` (per-actor) over a **shared** `state_id`. The
  fatal-if-wrong rule is enforced BY CONSTRUCTION: collapse is `structure_signature` **equality**
  (a `HashMap<state_id,…>`, no τ-fuzzy clustering), and `ActorStateOverlay::observe` takes the shared
  `state_id` so an actor-visible difference cannot split the control state. The BOLA differential
  invariant (owner + peer share one `state_id`) is proven by test. `workflow_phase` is always `None`
  (v5). Golden fixture pins page → signature → `state_id`.
- **Target-revision pinning is black-box + drift-safe (P28).** `src/revision.rs` computes a
  seed-only `revision_id` (RT:BLOCKER-1 — the seed page's own forms/links, asset paths never fetched,
  seed-only build headers), operator `--deployment-id` authoritative, folded into
  `persist::config_hash` so a drifted resume takes the shipped fail-open path — never a silent
  mis-resume.
- **The relation model is conservative + honest (P27).** `src/detect/relation.rs` is pure data + a
  pure derivation fn; the 8 §13.3 rows are encoded verbatim; classification never asserts a boundary
  from an absence (no CrossTenant without the owner's tenant; LowerRole only on an explicit low-trial
  tag; Privileged/Delegated never auto-derived). `relation: None` is byte-identical v4.
- **The widened matrix reuses the v4 differential and defeats its dominant-FP mode (P30).**
  `src/detect/idor.rs` extends `cross_object_pass` with cross-tenant, read-only BFLA, and an
  operator-gated lifecycle oracle, reusing `replay_as_metered`/`normalize`/`similarity`/the guards/
  the userC contract verbatim. The generalized honesty contract holds (no High/Firm without matched
  control + witness; no fabricated POLICY_VIOLATION → SUSPICIOUS_ACCESS_DIFFERENTIAL; ctrlB2-absent
  caps Medium; the BFLA role-restriction witness fires only on trialLow's own denials). 14
  FP-defeating fixtures pass.
- **Output is honest (P31).** All 8 §13.3 coverage rows render in JSON/NDJSON/SARIF 2.1.0 (a
  non-exercised applicable relation is reported, never omitted); the new finding classes render with
  correct kind/CWE/confidence.

## Per-requirement verdict (19/19 met — code + test grounded)
- **PRINCIPAL-01/02** ✅ — RelationAttrs{role,tenant,lifecycle} + 8-row RelationClass; byte-identical
  default; `tests/relation_model.rs` + in-module.
- **REVISION-01..04** ✅ — TargetRevision at seed, deployment-id dominance, drift fail-open;
  `tests/revision.rs` + `tests/revision_drift.rs`.
- **STATE-01..04** ✅ — ControlState/overlay, collapse-by-equality, owner+peer share state_id,
  deterministic index + persist round-trip + SCHEMA_VERSION 1→2; `tests/state_model.rs` (8/8) +
  `tests/persist.rs`.
- **AUTHZ-01..05** ✅ — cross-tenant / read-only BFLA / operator-gated lifecycle + honesty contract +
  budget accounting; `tests/authz_matrix.rs` (12/12, incl. RT:MAJOR-1/2/3 folds).
- **OUT-08** ✅ — 8-row coverage + v5 classes in all three formats; `tests/output_coverage.rs` +
  `tests/sarif_export.rs`.
- **SEC-06** ✅ — all relation reads via `replay_as_metered`; new identities origin-scoped; source-scan
  + negative control (fires under `test-bypass`); `tests/sec06_isolation.rs`.
- **BUILD-09** ✅ (runnable legs) — no new crate (Cargo.lock byte-unchanged; `cargo tree` clean;
  banned-dep-gate PASS + firing negative control); persist + sidecar build clean. musl static-LINK/
  ldd/reproducibility = **CI-only**, not re-run locally (toolchain absent), honestly marked.
- **BUILD-10** ✅ — determinism suite covers control-state assignment, revision fingerprint + drift,
  and each oracle's leak/suppress/witness/cap decision.

## Standing invariants held (every phase)
- **No new crate / single-static-musl default:** Cargo.toml/Cargo.lock byte-unchanged across all of
  v5; banned-dep-class gate PASS + firing negative control (redb rejected in the persist graph).
- **Send-monopoly — one chokepoint:** every new relation read funnels through `replay_as_metered`;
  the source-scan test covers the widened matrix and FIRES on a bypass under `test-bypass`.
- **Black-box only:** operator tenant/role/revoked credentials + `--deployment-id` are configuration,
  not instrumentation; no target instrumentation added.
- **Honesty contract (hard):** no High/Firm without matched control + witness; every applicable
  relation carries a coverage status; no fabricated POLICY_VIOLATION.
- **One primitive at a time:** the over-engineering cluster (belief-state IR, dependency hypergraph,
  resource lineage, Pareto/QD archive, SessionGeneration) stays DEFERRED with earning triggers.

## Independent security review (milestone-close gate)
**PASS** (`.planning/phases/32/SECURITY-REVIEW-v5.md`, commit 68d0728) — no High/Critical; 3 Info,
all non-blocking and tracked: INFO-1 `ActorStateOverlay.observation_evidence` is a latent body-carrier
(inert in v5 — None-only, not persisted, not emitted; good future hardening); INFO-2 an isolation
test uses `authenticated` vs the binary's `authenticated_with_jar` (construction byte-identical);
INFO-3 SARIF/repro URL emitted verbatim (header-only redaction; N/A to the v5 authz oracles — no
creds in URL). All 6 audited security invariants (identity isolation, send-monopoly, honesty contract,
credential redaction, persist-at-rest, no-new-attack-surface) PASS.

## Honest caveats (graded assurance)
- **CI-only (not re-run locally):** the musl static-LINK / ldd-clean / reproducible-artifact leg
  (toolchain absent). The dependency-CLASS gate (no toolchain needed) WAS run and passed — this is
  the load-bearing no-new-crate proof; the physical static-link proof runs in CI.
- **smtc Rust-sink detection = 0** (a spec/smtc limit, not LSP coldness): the `.smtc` send-monopoly
  spec is vacuously 0-finding; the cargo source-scan test (`review03`, fireable under `test-bypass`)
  is the load-bearing send-monopoly gate — carried unchanged from v4.

## Verdict
**PASS — v5.0 SHIPPED.** The built system faithfully refines the v5 intent: the one new primitive
(control-state vs actor-overlay) landed with its BOLA-fatal split rule proven, target-revision pinning
is black-box + drift-safe, and the widened relational-authz matrix ships cross-tenant + read-only BFLA
(operator-gated lifecycle default "not assessed") under a generalized honesty contract — all reusing
v4 machinery with NO new crate and the single-static-musl default + one-gated-chokepoint + black-box
discipline intact. 341 default / 352 persist tests green; security review PASSED. Autonomous run:
phases 27-32, zero design-fork/blocker escalations, each phase driver-confirmed independently.

---

# Milestone Audit — EvoCrawl (Rust) v4.0 "Durability & Deep Detection"

## Milestone intent (from PROJECT.md / REQUIREMENTS.md / ROADMAP.md)
Burn down the v4 backlog on the shipped v1/v2/v3 product: make the crawler **durable** (redb
resumable frontier), the detection **deeper** (cross-object IDOR/BOLA + full live-DOM XSS taint),
and the interaction surface **wider** (file-upload/multipart) — under three locked constraints:
single-static-musl default (banned dependency CLASSES), send-monopoly (one gated chokepoint), and
black-box fitness only. Risk-first ordering: BOLA (highest correctness risk, the paper's dominant-FP
mode) first, then multipart egress, then durability, then the sidecar taint differentiator, then the
mechanical safety/determinism gates, then honest output + release + close.

## Refinement check — does the concrete system satisfy the abstract intent?
**Yes.** Verified by independent re-read + re-run from HEAD (not by trusting SUMMARYs):

| Evidence | Result |
|---|---|
| Default test suite | **276 passed / 0 failed** |
| `--features persist` suite | **283 passed / 0 failed** (redb resume, fail-open, byte-identical decision log, clobber guard) |
| Banned-dep-CLASS gate (BUILD-07) | `cargo tree -p evocrawl -e no-dev` → NO redb / browser / OpenSSL / native-tls / `*-sys`; `scripts/banned-dep-gate.sh` PASS; **negative control FIRES** (redb via `--features persist` rejected). Only new pure-Rust default deps: `mime`/`mime_guess` (multipart). |
| Static musl release (BUILD-07/08) | **default + `persist` `x86_64-unknown-linux-musl` release binaries built; `ldd` → statically linked (static-PIE), stripped**; `scripts/isolation-gate.sh` PASS (default graph clean + ldd static); separate `evocrawl-sidecar` release artifact built; redb present in `persist` graph, ABSENT from default. |
| Send-monopoly (SEC-05) | `review03_`/`evo_send_monopoly_` source scans PASS on real code; **bypass FIRES** under `--features test-bypass` (names `execute.rs:_evo_bypass_direct_send`); high-throughput multipart+BOLA guard holds (scheduling-independent). |
| BOLA honesty (RT:BLOCKER-2) | High/Firm requires the userC triad noise-subtraction AND an enforcement witness; without userC → Medium/Tentative. Personalized-but-not-leaked fixture yields no High without userC. GET-only, reserved `EnumBudget` (no starvation). |
| DOM taint (TAINT) | distinct `xss: taint` finding; flow+execution=Firm, flow-alone=Tentative; **full-marker match required** (short substring does NOT flow); sidecar-isolated (proto serde-only); real-Chrome `#[ignore]` acceptance (location.hash→innerHTML). |
| Honest output (OUT-07) | BOLA → IDOR/CWE-639 with reader/owner-evidence/leaked-id triad; taint → distinct `xss: taint` in JSON/NDJSON/SARIF, labelled NOT server-truth; schema-checked SARIF test. |
| Independent security review | **PASSED** — no High/Critical; 2 Info (persist file-clobber, sidecar file:-scheme) both **CLOSED with tests** (commit 1b89f6c). See `phases/26/SECURITY-REVIEW-v4.md`. |

## Requirement coverage (22/22 v4 requirements)
- **BOLA-01..04** (P21): cross-object enumeration + per-id FP guards + userC-gated honesty + reserved budget — PASS.
- **UPLOAD-01..05** (P22): gated `submit_form_multipart` + semantic repr + `Action::Upload`/`UploadGen` + w3/`R_fill` + Digest×multipart handled — PASS.
- **PERSIST-01..05** (P23): off-by-default `persist` feature + `FrontierStore` + atomic fail-open checkpoints + RNG-position resume + no redb in default graph — PASS.
- **TAINT-01..04** (P24): sidecar marker-taint (sources→sinks) + `xss: taint` tiering + proto browser-free + deterministic minting — PASS.
- **SEC-05 / BUILD-08** (P25): send-monopoly re-run + negative control + high-throughput guard; determinism suite over all new stochastic paths; fixture-reset + per-run db scoping — PASS.
- **OUT-07 / BUILD-07** (P26): honest v4 findings in JSON/NDJSON/SARIF; banned-dep-CLASS CI gate + negative control; docs — PASS. The static-musl-link + ldd + reproducible-binary legs are now VERIFIED LOCALLY (see the static-musl-release row above).

## Findings routed & closed this milestone
- **Security review Info-1 (persist file clobber):** `--persist` could silently delete an operator's non-redb file → guarded (`safe_to_recreate`), fails open. **Closed** (test).
- **Security review Info-2 (sidecar file: scheme):** non-http(s) bypass of the scope gate → `file:` now default-denied; gate refactored to a unit-tested `url_allowed`. **Closed** (test). (Supersedes v3's accepted S7 Info.)

## Honest grade & notes
- **Grade: HIGH (code + tests).** Rests on an actual re-run from HEAD — default (276) + persist (283)
  suites, the banned-dep-class gate + firing negative control, the send-monopoly source-scan + firing
  bypass, and the taint honesty-tiering + full-marker tests. Correctness grounding is the compiler +
  deterministic tests + fireable negative controls (strong, empirical — not a formal proof).
- **Environment note (RESOLVED this session):** the `x86_64-linux-musl` C toolchain
  (`x86_64-linux-musl-gcc`, needed by `ring`) was initially absent, so the static-musl-link + `ldd`
  + reproducible-binary legs (BUILD-07/08 hardware half) were first deferred. After `musl-tools` was
  installed (co-driver ran the sudo step) they were **run and passed locally**: `cargo build
  --release --target x86_64-unknown-linux-musl` (default AND `--features persist`) both produce
  ldd-clean **static-PIE** binaries, the separate `evocrawl-sidecar` release artifact builds, and
  `scripts/isolation-gate.sh` PASSES. Its ldd check was widened to also accept the static-PIE `ldd`
  wording ("statically linked", not only "not a dynamic executable") — a dynamic binary matches
  neither, so the gate stays fireable. The banned-dependency-CLASS half was already verified via
  `cargo tree` + the runnable gate. A stale pre-v4 musl binary in `target/` was never accepted as
  proof; all checks are against freshly-built v4 binaries.
- **SMTC note (RESOLVED this session):** the SMTC semantic (LSP) layer was cold most of the milestone
  because `~/.cargo/bin/rust-analyzer` was a rustup proxy with no installed component. After `rustup
  component add rust-analyzer` + a daemon restart, the LSP is **warm** (`references`/`inspect type`
  return `lsp_verified`). The `.smtc` send-monopoly spec's `find_sinks` still matches 0 — now
  demonstrably a **spec / smtc Rust-sink-detection limitation, NOT LSP coldness** — so the **fireable
  cargo source-scan tests remain the load-bearing send-monopoly enforcement** (they pass + fire on a
  bypass). SMTC nav/type claims may now be graded Decision-tier.
- **Refusal-rate note:** the milestone did not pass frictionlessly — the security review surfaced 2
  Info findings (both routed + fixed, not waved through), and the driver caught the P24 runner's
  stale-binary ldd overclaim and refused to propagate it. The verification spine was exercised.

## Residual v5+ debt (tracked, not blocking)
- Re-express the `.smtc` send-monopoly spec so its `find_sinks` matches Rust reqwest sinks (the
  current smtc build's Rust sink-detection yields 0 even with a warm LSP); the cargo source-scan
  carries enforcement meanwhile.
- Grey-box lab-mode fitness (DB-binlog/coverage); byte-precise engine-level DOM taint; sibling-id
  sourcing from index endpoints for BOLA; non-Linux targets. (Per REQUIREMENTS v5.0+.)

---


# Milestone Audit — EvoCrawl (Rust) v3.0 "Evolutionary Crawl (paper-grounded)"

## Milestone intent (from PROJECT.md / REQUIREMENTS.md / ROADMAP.md)
Bring the NDSS 2025 EvoCrawl paper's core — **evolutionary/genetic search over sequences of web
interactions, guided by a fitness function** — into the shipped v1/v2 product, under a locked
**hybrid substrate** (single-static-musl default + opt-in Tier-5 browser sidecar) and **black-box
fitness** only (no target instrumentation). Risk-first: prove the stochastic core in isolation,
then land guarded egress, then the highest-risk fitness/calibration, then crawl integration + the
make-or-break value gate, then detector payoff + honest labelling, then the differentiator sidecar,
then release/hardening.

## Refinement check — does the concrete system satisfy the abstract intent?
**Yes.** Verified by independent re-read + re-run from HEAD (not by trusting SUMMARYs):

| Evidence | Result |
|---|---|
| Default test suite (native) | **221 passed / 0 failed** |
| `--features jstier4_qjs` suite | **233 passed / 0 failed** |
| Static release binary | `x86_64-unknown-linux-musl` release: `ldd` → **"not a dynamic executable"**, statically linked, stripped (~5.75 MB) |
| Isolation invariant (BUILD-06) | `cargo tree -p evocrawl --target musl` browser/OpenSSL/`*-sys`-free (only pure-Rust `openssl-probe`); `scripts/isolation-gate.sh` PASS; **negative control FIRES** (grafted chromiumoxide → gate exit 1) |
| Send-monopoly (evo, SEC-05) | source-scan over ALL `src/evo/**` (incl. sidecar_executor) → PASS; **bypass FIRES** under `--features test-bypass`; high-throughput gate holds (scope/method/destructive/budget/rate under load) |
| Value gate (make-or-break) | `crawl --evo` reaches evo-only `/deep` BFS cannot; **nodt ablation multi-step delta=1** (dependency tracking earns its keep on the default path) |
| Detector payoff (EVO-08b) | evo-only **XSS (/report, CWE-79) + IDOR (/record/{id}, CWE-639)** via the SHIPPED v2 detectors, NO detector-engine changes; BFS-only control finds neither |
| Tier-5 sidecar (EVO-10) | **execution-confirmed XSS REAL** (headless Chrome, sentinel fired) + real MutationObserver reveal edge, out-of-band; separate `evocrawl-sidecar` crate, disjoint graph |
| Honesty (OUT-06) | fidelity self-labelling (submission:inferred, state/surface:observed, xss:structural|execution); docs guard fireable on paper grey-box headline numbers |

## Requirement coverage (16/16 v3 requirements, per-phase VERIFICATION + independent re-verify)
- **EVO-01/02/03** (P14): gene/sequence/population model + faithful GA operators over an abstract async `Executor`; seeded ChaCha determinism (byte-identical run log) — PASS.
- **EVO-04/09** (P15): `DefaultExecutor` (forms + Tier-4 captures, unique per-input canary tags); shared `Harness::submit_form_multi` (same gate chain); POST default-deny + `--evo-submit-forms`; gate-denied=NEUTRAL; `--evo-max-requests` sub-ceiling; evo send-monopoly spec + negative control — PASS.
- **EVO-05/06** (P16): five black-box proxies (canary-echo primary R_submit; R_fill; R_surface; R_state via `idor::normalize`; P_invalid); down-weighted R_submit; **calibration GATE** (precision 0.750<0.80 → fallback engaged, an honest measured decision); dependency tracking (ObservedRevealMap) + gene elimination — PASS.
- **EVO-07/08a** (P17): scored frontier (default FIFO) + ESM in the coordinator (barriered for determinism) + content-deduped feedback; value gate (evo-only /deep) + mini nodt ablation; frozen additively-enriched `AttackSurface` consumed byte-for-byte unchanged by `run_scan` — PASS. (Architect routed a gap-closure: the mini nodt was inconclusive single-step → added a multi-step fixture showing delta=1.)
- **EVO-08b/11/OUT-06** (P18): evo-only XSS+IDOR via unchanged detectors; documented `--evo` CLI; report-layer fidelity self-labelling; fireable docs guard — PASS. (Juice Shop out-of-band: 0 findings — Angular SPA exposes no HTML forms to the no-browser path — an honest ceiling motivating P19.)
- **EVO-10/BUILD-06** (P19): opt-in chromiumoxide `SidecarExecutor` (execution XSS + MutationObserver deps, REAL); hard isolation CI gate + firing negative control; core stays browser-dep-free — PASS.
- **SEC-05/BUILD-07** (P20): send-monopoly hardened + high-throughput gate; full deterministic suite + full nodt ablation + fixture reset; reproducible static musl release + separate sidecar artifact; docs — PASS.

## Findings routed & closed this milestone
- **P17 nodt-ablation gap** (found by architect at P17 verify): the mini ablation ran on a single-step fixture (delta=0, inconclusive about dependency tracking's value). Routed as a gap-closure → multi-step dependency fixture showing **delta=1** (dep-tracking validated on the default path). **Closed.**
- **R_submit calibration below bar** (P16, expected/flagged): precision 0.750 < 0.80 → the calibration GATE's **fallback** engaged (R_submit down-weighted; R_surface+R_state carry the search). Not a defect — the gate forced an honest measured decision, exactly its purpose. Canary-echo-alone precision = 1.000. **Accepted (by design).**
- **Security review (SEC-05):** no High/Critical; one Info (S7: non-http(s) schemes bypass the sidecar host allowlist — low risk, documented). See `.planning/phases/20/SECURITY-REVIEW-v3.md`. **Closed.**

## Honest grade & notes
- **Grade: HIGH.** Rests on an actual re-run from HEAD — both full suites (221 / 233), the static musl release binary, the isolation gate + firing negative control, the send-monopoly source-scan + firing bypass, and a first-hand re-run of the REAL headless-Chrome execution-XSS. Correctness grounding is the compiler + deterministic tests + fireable negative controls (strong, empirical — not a formal proof).
- **SMTC caveat (honest, all-milestone):** the SMTC semantic (LSP) layer was DOWN the entire milestone; the send-monopoly `.smtc` spec runs only structurally (`find_sinks matched=0`). The **fireable cargo source-scan tests are the load-bearing send-monopoly enforcement**, and they pass + fire on a bypass. Every SMTC-derived claim this milestone was capped at Structural and cross-checked against cargo (authoritative for Rust).
- **Refusal-rate note:** this milestone did NOT pass frictionlessly — the R_submit calibration honestly fell to its fallback, and architect verification caught the nodt-ablation gap (routed + closed with a multi-step fixture). The verification spine was exercised, not rubber-stamped.

## Residual v4 debt (tracked, not blocking)
- Grey-box lab-mode fitness (DB-binlog/coverage), cross-object IDOR, redb resumable frontier,
  file-upload/multipart, non-Linux targets, full live-DOM XSS taint.
- Report-layer parity for the sidecar's discovered forms/nav observations; trusted CDP clicks
  (vs dispatched DOM events); a Juice Shop SPA demo via the sidecar.
- Re-run the send-monopoly `.smtc` spec with a warm LSP once the daemon is healthy (source-scan
  carries enforcement meanwhile).

## Verdict
**v3.0 Evolutionary Crawl is COMPLETE, matches milestone intent, and is SHIPPABLE** — all 16
requirements satisfied and independently re-verified from HEAD (221 + 233 tests, static musl binary,
isolation gate + negative control, send-monopoly source-scan + firing bypass, REAL execution-XSS).
The paper's core (evolutionary sequence search + black-box proxy fitness + dependency tracking) is
faithfully ported under the locked hybrid substrate; the default path is a single static musl binary
and the faithful browser path is the opt-in, isolated sidecar. Honesty is a first-class output
(fidelity labels + docs guard). Security review DONE this milestone (no High/Critical).

---

# Milestone Audit — EvoCrawl (Rust) v2.0 "Scanner (active detection)"

## Milestone intent (from PROJECT.md / REQUIREMENTS.md / ROADMAP.md)
Turn the shipped v1.0 attack-surface crawler into a scanner that actively finds **reflected +
stored XSS** and **IDOR**, after an independent security review hardens v1 — staying a single
static musl binary. Risk-first: retire the deferred v1 security-review debt before any
active-scanning code exists; build a safe shared injection substrate (safety inherited by
construction); add one detector each on it; ship with SARIF + a re-run of the safety specs.

## Refinement check — does the concrete system satisfy the abstract intent?
**Yes.** Verified by independent re-read + re-run from HEAD (not by trusting SUMMARYs):

| Evidence | Result |
|---|---|
| Default test suite (native) | **137 passed / 0 failed** |
| `--features jstier4_qjs` suite | **148 passed / 0 failed** |
| Static release binary | `x86_64-unknown-linux-musl` release: `ldd` → **"not a dynamic executable"**, `file` → statically linked, stripped (~5.4 MB) |
| TLS/dep invariant (BUILD-04) | no `native-tls`/`openssl-sys`/`aws-lc` in tree; only pre-existing pure-Rust `openssl-probe` transitive; one new dep all milestone = pure-Rust `serde_urlencoded` (reqwest `form`) |
| Send-monopoly (ENGINE-02) | `.smtc/analyzers/send-monopoly.yaml` → 0 findings; `review03` cargo test green; **negative control empirically proven** (a bypass in a non-harness detect file makes review03 FAIL; reverted → PASS) |
| SEC-02 spec | `.smtc/analyzers/sec02-credential-origin.yaml` → 0 findings |
| Live scan (real binary) | `evocrawl scan surface.json --format sarif` emits valid SARIF 2.1.0 and completes cleanly even against an unreachable candidate host (fault tolerance) |

## Requirement coverage (23/23, per-phase VERIFICATION.md + independent re-verify)
- **REVIEW-01..03** (P9): independent adversarial review of v1 (SEC-02, SEC-01/SSRF, QuickJS sandbox, secret non-leak, parser exhaustion); the one High (F09-01 unbounded body) remediated with tests; SEC-02 + send-monopoly captured as whole-crate SMTC specs — PASS.
- **ENGINE-01..04a** (P10): `Detector` trait + toggleable registry over a **frozen** surface (no re-crawl); concrete re-issuable `Candidate` (MAJOR-6, from `pages[]`/`forms[]` not the lossy `endpoints[]`); shared harness send-monopoly (ENGINE-02, negative-control proven); atomic injection budget (ENGINE-03) — PASS (test detector drives end-to-end).
- **ENGINE-04b** (P11): stored re-observation pass via `Harness::observe` (gated read-only GET) — PASS (stored-XSS test observes marker on a different page than injection).
- **SEC-03/04** (P10): scope + credential gate on every injection; non-idempotent-method default-deny + `is_destructive` URL filter + `--allow-destructive` — PASS (tests incl. same-host-different-port no-creds, POST denial).
- **XSS-01..04** (P11): per-candidate canary → context-classify → context-fitted breakout; **structural** scraper re-parse oracle (Firm/Tentative); 3 contexts (HTML-text, quoted-attr, script-string) each FIRE with a matching **encoded negative control** yielding no finding; dedup per (endpoint,param,context) — PASS.
- **IDOR-01..04** (P12 + gap-closure): second + anonymous identity, each isolated client+jar (MAJOR-2, anon sends no cookie); same-object cross-identity differential replay with Jaccard similarity + distinctness precondition + denied-baseline; fires both directions on distinct-per-owner fixture; public + proper-authz controls silent; read-only default; **identities CLI-configurable** (`--auth-*` owner + `--idor-*` second) proven by an end-to-end `idor_cli` test — PASS.
- **OUT-03/04/05** (P10/P13): findings as JSON + NDJSON `kind:finding` with severity summary; reproducible request + `curl` with credentials **redacted**; **SARIF 2.1.0** export (deduped rules, level/security-severity mapping, CWE, stable fingerprints) — PASS.
- **BUILD-04/05** (P13): single static musl binary, no new C/TLS/browser dep; deterministic network-free suite (in-process fixtures) — PASS.

## Findings routed & closed this milestone
- **IDOR-01 CLI-configurability gap** (found by architect at P12 verify): the detector was proven but unreachable from the CLI (no second-identity flags). Routed as a gap-closure pass → owner `--auth-*` + `--idor-*` flags + jar-accepting identity + end-to-end `idor_cli` test. **Closed.**
- **Scan fault-tolerance bug** (found by architect at P13 verify via real CLI smoke): one unreachable candidate aborted the whole scan. Fixed centrally in `run_scan` (log-and-continue, flush partials) + regression test. **Closed.**
- **F13-01 (High): unbounded injection-response body read** (found by the independent security review — an F09-01 regression in the new harness). Remediated: 10 MiB cap (`read_capped_body`) on all three harness read sites + regression test. **Closed.**
- **F13-02 / F13-03 (Info):** argv-cred parity with v1 (env-var alt = tracked debt); SMTC-Rust-index limitation (real enforcement is cargo tests). **Accepted as tracked tech-debt.**

## Honest grade & notes
- **Grade: HIGH.** Rests on an actual build + both full test suites (137 / 148) + the static musl binary + the SMTC specs + a live SARIF scan — re-run first-hand at close, not trusted from summaries. Correctness grounding is the compiler + deterministic tests + the structural XSS oracle's per-context negative controls + the empirically-fired send-monopoly negative control (strong, not a formal proof).
- **Refusal-rate note:** this milestone did NOT pass frictionlessly — the independent security review caught a real High (F13-01), and architect verification caught two further gaps (IDOR CLI, scan fault-tolerance). All three were routed and closed with tests. The verification spine was exercised, not rubber-stamped.

## Residual v3 debt (tracked, not blocking)
- DOM/blind XSS + Tier-5 real-DOM rendering + live-DOM taint (the self-containment-breaker).
- Cross-object-id IDOR probing (needs a second identity's crawl surface); evolutionary/coverage-feedback search.
- Env-var alternatives for scan/IDOR credential flags (F13-02); Rust-level SMTC taint coverage once the daemon matures (F13-03).
- redb/persist resumable frontier; non-Linux release targets.

## Verdict
**v2.0 Scanner is COMPLETE, matches milestone intent, and is SHIPPABLE** — all 23 requirements
satisfied and independently re-verified from HEAD (137 + 148 tests, static musl binary, safety specs
clean, live SARIF scan). The independent v1 security review (deferred from v1.0) was **done this
milestone**; the one High it surfaced in the new scanner (F13-01) is remediated with a test. Docs
(README + `docs/ARCHITECTURE.md`/`BUILD.md` + `.planning/codebase/MAP.md`) refreshed to HEAD.

---

# Milestone Audit — EvoCrawl (Rust) v1.0 "Foundation Crawler"

## Milestone intent (from PROJECT.md / REQUIREMENTS.md)
An authenticated, single-static-binary Rust security-testing crawler with a cost-graduated
content-analysis ladder, producing a structured attack-surface inventory. Evolutionary
search + active vuln detection deliberately deferred to v2.

## Refinement check — does the concrete system satisfy the abstract intent?
**Yes.** Verified by independent re-read from HEAD (commit `6a0a398`), not by trusting SUMMARYs:

| Evidence | Result |
|---|---|
| Full test suite (all features, native) | **106 passed / 0 failed** (59 lib + 47 across integration bins) |
| Static release binary `file` | `ELF 64-bit … statically linked, stripped` (5.46 MB) |
| Feature matrix (default/jstier2_ts/jstier4_qjs/perf-alloc/all-on) | all build static+stripped (5.46–6.85 MB); default fully static |
| TLS invariant | `Cargo.lock`: no openssl-sys / native-tls / aws-lc-sys; single reqwest 0.13.4; rustls-ring |
| **Live E2E** (static binary vs local server) | crawled 4 pages, extracted 2 forms + typed inputs, 5 endpoints, valid JSON report; **`/logout` correctly NOT crawled** (CRAWL-06 verified live) |

## Requirement coverage (27/27, per-phase VERIFICATION.md + audit)
- **CRAWL-01..06** (P2): concurrency, normalized-dedup frontier, scope, limits, politeness (robots+rate), destructive-action avoidance — PASS (E2E-confirmed for scope + destructive).
- **EXTRACT-01..03** (P2/P3): links→frontier, forms+typed inputs, normalized param/endpoint inventory — PASS (E2E-confirmed forms+endpoints).
- **AUTH-01..06** (P4/P5): form login (CSRF capture), Basic/Digest, Bearer/API-key, session import, OAuth2 (PKCE+client-creds via closure — no second TLS stack), bounded re-login — PASS (tests).
- **SEC-01/02** (P2/P4): redirect scope-check; no credential/cookie leakage cross-origin (sink-verified, incl. OriginScopedJar closing a port-blind leak) — PASS.
- **RENDER-01..05** (P6/P7): tiered ladder (escalate-only-when-justified), Tier-2 static JS (oxc), Tier-3 handlers, Tier-4 bounded QuickJS (memory/stack/interrupt limits functionally enforced; hostile scripts killed, crawl survives), single-binary invariant across tiers — PASS.
- **OUT-01/02** (P3): structured JSON/NDJSON report + human summary — PASS (E2E-confirmed).
- **BUILD-01..03** (P1/P8): reproducible stripped static musl binary; CLI+config; deterministic network-free test suite — PASS.

## Measurability
- `anvil debt query`: raw_debt=0, normalized=0 (no open coordination debt).
- `anvil roadmap analyze`: all 8 phases disk=complete.
- Ledger validate: clean (warnings only on informational research/reference docs, not typed-record artifacts).
- Every phase produced CONTEXT/PLAN/SUMMARY/VERIFICATION with real command evidence; the roadmap red-team (SHIP-WITH-CHANGES) findings were all folded pre-build.

## Honest grade & notes
- **Grade: HIGH.** The audit rests on an actual build + the full test suite + a live E2E crawl, not on summaries. SMTC LSP-tier deep analysis was not separately run this session; correctness grounding is the compiler + the deterministic test suite + the E2E smoke (strong, but not a formal proof).
- The friction on this milestone was low (all phases passed first-time). Per the refusal-rate signal's intent, that warrants a note: the verification spine here is the compiler + tests + a live E2E + the pre-build red-team — exercised, not rubber-stamped. A dedicated independent security review (below) is the next real adversarial gate.

## Residual v2 debt (tracked, not blocking)
- Evolutionary/genetic state-exploration search; active XSS/IDOR detection; coverage-feedback fitness (POC ideas, deferred by design).
- **Independent security review of v1.0** — deferred to v2 per co-driver decision at close; do it before relying on the tool against untrusted targets (auth/credential taint, SEC-01/02, QuickJS sandbox, redirect/SSRF).
- Tier-5 full rendering (Servo/WebKit) + taint — the only self-containment-breaker; v2 sidecar.
- `persist`/redb resumable frontier — declared v2-optional, not implemented.
- Non-Linux release targets.

## Verdict
**v1.0 foundation is COMPLETE, matches milestone intent, and is SHIPPED** (commit `6a0a398`; audit
grounded in build + 106 tests + live E2E). Per co-driver decision the independent **security review
is deferred to v2** (tracked in v2 debt above and MILESTONES.md) — recommended before the tool is
run against untrusted targets. Docs (README + `docs/`) shipped in Phase 8 and are current to HEAD.
