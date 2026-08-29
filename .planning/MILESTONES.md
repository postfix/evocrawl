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

## ✅ v5.0 — State-aware relational authorization (SHIPPED 2026-07-17)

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

**Phase 32 (BUILD-09 release verification) + close:** COMPLETE — `cargo tree` triple selection (no
new crate), banned-dep-class gate + firing negative control, `evocrawl` (default + `--features
persist`) + `evocrawl-sidecar` builds, 341/352 suites; independent **security review PASSED**
(`68d0728`, no High/Critical, 3 Info tracked) + **MILESTONE-AUDIT PASS** (`f41c48a`, built system
re-read). debt=0. Autonomous run (6 phases, 0 escalations). musl static-link/ldd/reproducible legs
CI-only.

## ✅ v6.0 — Protocol reconstruction (SHIPPED 2026-07-17)

**Goal:** protocol-aware reach — a uniform `ProtocolAdapter` contract (§9.2) under which
OpenAPI/REST (§9.4), GraphQL (§9.5), and a WebSocket adapter recover + (read-only, gated) exercise
surface the BFS/JS crawler can't reach, plus an honest §9.3 capability registry — with every send
behind the ONE harness chokepoint and every adapter feature-gated so the default single-static-musl
binary is byte-unchanged.

**Shipped (Phases 33–39):**
- P33 Adapter seam + §9.3 registry (`src/protocol/{mod,capability}.rs`) — the uniform
  `ProtocolAdapter` trait + 7-status honest capability lattice (no `NotPresent`); send-monopoly
  source-scan + banned-dep gate extended to `src/protocol/**` + `--features proto-*`.
- P34 JSON substrate (`Harness::inject_json`/`inject_json_read`+`_metered`, `Locus::JsonBody`) —
  gated JSON door via `.body()`+header (no reqwest `json` feature); read door exempts ONLY the method
  gate; destructive-gated; neutral-denial.
- P35 OpenAPI/REST adapter (`src/protocol/openapi.rs`) — oas3 import + description-free recovery +
  §9.1 fusion + producer-consumer edges (DEPS-01); recovered GETs fold into detectors; mutating
  POLICY_BLOCKED. `RestOperation` surface type.
- P36 GraphQL adapter (`src/protocol/graphql.rs`) — introspection (roll-your-own serde, no new crate)
  + §9.5 fallback ladder under a reserved `EnumBudget`; read-classified query exercise; four-way
  existence≠reachability distinction. `GraphQlOperation` surface type.
- P37 WebSocket adapter (`src/protocol/ws.rs`) — jstier2 (`new WebSocket()`/`ws://` literals) + qjs
  dynamic discovery into `AttackSurface.ws_endpoints`; `WsAdapter` normalize + gated one-shot
  `Harness::ws_send` (reqwest-websocket upgrade, ring TLS, origin-scoped, bounded read); fixed a
  latent scope-gate bug (ws:// always OutOfScope). `WsEndpoint`/`WsMessage` surface types.
- P38 Honest output & isolation — recovered REST/GraphQL/WS surface + the feature-complete §9.3
  capability table render across JSON/NDJSON/SARIF (feature-disabled adapter ⇒ `Unavailable`, never
  omitted; no `not_present`/`clean`); SEC-07 cross-origin isolation.
- P39 Determinism, release & close — net-free determinism suite; BUILD-11 byte-unchanged default +
  clean adapter graphs; docs refresh; independent security review + MILESTONE-AUDIT.

**Requirement roster:** ADAPTER-01/02 · OPENAPI-01..04 · GRAPHQL-01..03 · WS-01/02 · SEND-03 ·
DEPS-01 · OUT-09 · SEC-07 · BUILD-11/12.

**Evidence:** 7 phase gates PASS; **342 (default) / 360 (proto-ws) / 386 (full proto)** tests green;
**no new crate in the default graph** — `cargo tree -e no-dev` sha256 == v5 baseline
`a7753795…` (byte-unchanged); the v6 adapter deps (`oas3`, `reqwest-websocket`) are feature-gated +
banned-dep-class-clean (ring, no aws-lc/`*-sys`); `tokio-tungstenite` is a dev-dep only. Send-monopoly
source-scan covers `src/protocol/**` + WS-client tokens and FIRES under `test-bypass`; banned-dep +
isolation gates PASS with firing controls; clippy == the pre-existing v5 `sarif.rs:171` baseline
(zero new). Independent **security review PASSED** (no High/Critical, no Info to track; all 5 claims
CONFIRMED); **MILESTONE-AUDIT PASS** (HIGH grounding). musl static-link/ldd/reproducible-byte-hash
legs CI-only. Autonomous run (phases 37-39 completed after a mid-P37 context-window resume).

## ✅ v7.0 — Injection oracle suite (SHIPPED 2026-07-17)

**Goal:** add server-side injection detection breadth — a per-class black-box in-band oracle for
SEVEN families (SSTI, reflected command injection, open redirect, path traversal/LFI, SQLi
error+boolean, NoSQLi, header/host injection) over the shipped HTTP + v6-recovered
OpenAPI/REST/GraphQL/WS surface, reusing the v2 detect engine + the one gated `Harness`. First
detection-breadth increment since v2's XSS/IDOR. Blind/OOB deferred to v8.

**Shipped (Phases 40–45):**
- P40 Foundation & honesty spine (`549ff02`, shared baseline) — `inject` feature, `Locus::Header`+build_request arm, `CapabilityStatus` relocated to `src/capability.rs` under `cfg(any(proto,inject))`, per-family `EnumBudget` partitions, `FamilyCoverage` hook, `all(inject,proto)` synth helper, stability/three-way differential helper, local `nm` cfg-coverage gate
- P41 Reflection oracles (`1103b14`) — SSTI arithmetic-materialization + reflected-cmdi command-output canaries (reuse xss.rs discipline); cmdi ships `Degraded`
- P42 Open-redirect + path-traversal (`2d8a881`) — off-origin `Location`/meta (FIRM; JS-nav DiscoveryOnly) + line-anchored known-file signature + benign-baseline diff; detector-local candidate widening (shared extractor byte-frozen)
- P43 Differential oracles (`964d51e`) — SQLi error-fingerprint (differential + not-substring) + boolean three-way; NoSQLi operator differential + bracket-key round-trip; time-based excluded
- P44 Header/host injection DEGRADED (`0a1963b`) — host-reflection + Set-Cookie/body-split CRLF via `Locus::Header`; `retain_headers` kept bounded; ships `Degraded`
- P45 Honest output, determinism & close (`7f5e7a9`) — per-family coverage table across JSON/NDJSON/SARIF, no-`proto` planes `Unavailable`, banned-dep matrix both feature sets, net-free determinism suite, docs refreshed
- Close fix-tail (`9ea96ed`) — char-boundary-safe slicing fix for the security-review Medium (multibyte-body panic) + 2 regression tests

**Evidence:** 17/17 requirements met; **zero new crates**; default `cargo test` 346/0 (byte-unchanged),
`--features inject` 424/0, `--features inject,proto` 437/0; default binary byte-unchanged (local `nm`
cfg-coverage gate + cargo-tree before==after; binary-hash/ldd/reproducible CI-only); send-monopoly held
(zero egress tokens in the 7 oracle files; `review03` fires under `test-bypass`); honest §9.3 coverage
(cmdi + header/host `Degraded`, `NotObserved`≠`NotPresent`). Independent security review **PASSED** (0
High/Critical; 1 Medium found + fixed at close; 1 Info inherited). MILESTONE-AUDIT = **PASS** (HIGH
grounding, system re-read).

**Close decision (co-driver):** shipped via the autonomous run. Process notes: v6.0 code was never
git-committed before this milestone (v6 + v7-P40 share baseline `549ff02`, disclosed); the `./anvil`
ledger sidecar was absent (records authored to schema, not machine-validated). Evolutionary API/schema
reconstruction scoped as a planned future milestone (co-driver audit).

## ✅ v8.0 — OAST & blind/out-of-band injection (SHIPPED 2026-07-18)

**Goal:** extend the v7 in-band injection suite with the blind / out-of-band families it deferred —
time-based blind SQLi + cmdi (collaborator-independent), OOB-callback blind SQLi + cmdi, SSRF, OOB
XXE, and RFI — confirmed via an opt-in attacker-controlled collaborator the target reaches out to
(external interactsh/Burp-compatible client default + a feature-gated built-in DNS/HTTP listener; both
off the default binary). Over the v6-recovered protocol surface, through the v2 detect engine + the one
gated `Harness`. First out-of-band capability in the product.

**Shipped (Phases 46–52):**
- P46 OAST foundation & deferred-confirmation spine (`9ef0ec2`) — `Collaborator` trait, run-scoped
  `MintedToken`, `PendingRegistry` (register-always + plant + exact-key correlate), `drain_and_correlate`,
  injectable `Clock`, `MockCollaborator`; `run_scan` byte-identical; cfg-coverage carve-out gate.
- P47 Time-based blind SQLi + cmdi (`5adef37`) — `blind_time.rs` dose-response differential over the
  `Clock` + the pinned `oast::timing` statistical contract; collaborator-free; `sqli-blind-time` (89) /
  `cmdi-blind-time` (78).
- P48 Collaborator clients (`5919de2`) — `InteractshClient` (RSA-OAEP + AES-256-CTR, pinned round-trip
  vector) + a hand-rolled capture-only `LocalCollaborator` listener; obligation `v8-design-fork-p48`
  resolved (live-server leg honestly deferred).
- P49 OOB blind SQLi + cmdi (`3b1fd33`) — generic `OobDetector` (mint→plant-through-harness→record→
  drain-correlate); `sqli-blind-oob` (89) / `cmdi-blind-oob` (78).
- P50 SSRF (`aeeb661`) — `OobDetector::ssrf` (918), forgery-prone-param filter, confidence at
  correlation (HTTP⇒Firm/DNS⇒Tentative); metadata/gopher/rebinding out of corpus.
- P51 OOB XXE + RFI (`6ffe5db`) — `xxe-oob` (611) via read-safe `#[cfg(oast)] Locus::XmlBody` POST
  (method-gated behind `--allow-destructive`, no read-classified bypass) + `rfi` (98) via include-param
  GET; `candidate_source` widening; both correlate ByProtocol.
- P52 Honest output, safety, determinism & close (`96281d0` PolicyBlocked fix + `e1fe160` docs) — the
  canonical `[RT:M5]` drain mapping made honest for method-gated probes (`PolicyBlocked`, not a
  misleading `NotObserved`); OUT-11 serialization verified across JSON/NDJSON/SARIF; SEC-09 + BUILD-16
  gates re-asserted; docs (README + ARCHITECTURE) refreshed with scope/consent/RoE.

**Requirement roster (16):** OAST-01/02/03/04/05 · SQLI-02/03 · CMDI-02/03 · SSRF-01 · XXE-01 ·
RFI-01 · OUT-11 · SEC-09 · BUILD-15/16.

**Evidence:** 16/16 requirements met; **zero new crates in the default graph** (`Cargo.lock` unchanged;
crypto only under `oast-interactsh`, gated off default); default `cargo test` **352/0** (byte-unchanged),
`--features oast` **475/0**, `--features oast-interactsh,oast-listener` **483/0**, `--features inject`
(v7 regression) **430/0**; `oast_cfg_coverage` 2/2 (default byte-unchanged). Send-monopoly: probe
source-scan (`sec_regression` 8/8) + the dedicated `src/oast/` carve-out (`oast_send_monopoly` 2/2),
BOTH FIRE under `test-bypass`; the sole egress client is origin-locked (redirects off, confined to
`interactsh.rs`); the listener is capture-only. Banned-dep-class matrix clean across
oast/oast-interactsh/oast-listener. Honest coverage (`Unavailable`/`NotObserved`/`Supported`/
`PolicyBlocked`, never a false clean). Independent-pass **security review PASSED** (`SECURITY-REVIEW-v8.md`;
0 High/Critical/Medium; 1 close-finding fixed, 1 Info carried); **MILESTONE-AUDIT = PASS** (HIGH
grounding, system re-read at HEAD). musl static-link/ldd/reproducible-release legs CI-only.

**Close decision (co-driver):** shipped via the autonomous run, resumed from a mid-P51 user-requested
context-window pause (P46–P50 were already committed+verified pre-pause). The inherited P51 WIP did not
compile (6 missing `Locus::XmlBody` match arms + unregistered families) — completed at resume. One
honesty defect (method-gated XXE mis-reported `NotObserved`) was found by the close audit and fixed.

**Deferred beyond v8 (honest):** mutating/destructive OOB (`INTO OUTFILE`, `xp_cmdshell`, webshell RFI,
XXE file-exfil) behind `allow_destructive` + cleanup; advanced SSRF (cloud-metadata/gopher/rebinding);
in-band XXE; collaborator protocols beyond interactsh/Burp-style; the interactsh live-server crypto
interop leg (net-free pinned vector proves the algorithm).


## ✅ v9.0 — Auth & session-integrity vulnerability families (SHIPPED 2026-07-18)

**Goal:** add the authentication / session-integrity family v8 deferred by name — JWT abuse, OAuth2-flow
abuse, session fixation, CSRF, CORS misconfiguration, and mass-assignment — as black-box `Detector`s
over the shipped HTTP + v6 protocol surface, reusing the v2 detect engine, the one gated `Harness`, the
v5 relational identities, and the shipped login flows. Single-static-musl default byte-unchanged;
read-safe; honest coverage; credential-clean.

**Shipped (Phases 53–59):**
- P53 Foundation & honesty spine (`9eeb9d7`) — the `authvuln` feature (inject+proto+base64/cookie/sha2,
  zero new crate) + `src/detect/authvuln/` (six reserved detectors + budget/coverage substrate) + the
  `retain_headers` CORS additive + the cfg-gated JWT baseline-token accessor + three local gates.
- P54 CORS + CSRF oracles (`9d273cc`) — reflected-Origin ACAC-gated CORS (CWE-942) + structural
  missing-token / cookie-SameSite CSRF (CWE-352); both FP negative controls hold.
- P55 Session fixation (`ba83f5c`) — pre/post-auth cookie rotation diff via the `login`
  `session_fixation_probe` seam (no new replay door); CWE-384; SEC-02 no value leaked.
- P56 OAuth2-flow abuse (`6cebbfd`) — off-origin `redirect_uri` (CWE-601, redirects off, grant never
  completed) + observational flow-integrity Degraded (CWE-1275).
- P57 JWT abuse (`b9362e6`) — zero-crypto alg:none/unverified-sig differential (FP-guarded) + `ring::hmac`
  offline weak-secret crack + alg-confusion Degraded (CWE-347); the HMAC design fork resolved to `ring`.
- P58 Mass-assignment (`9cfa65d`) — method-gated extra-field write + persistence-readback effect witness
  (CWE-915); reflection-only Degraded (FP-killer); all six families now implemented.
- P59 Honest output, safety, determinism & close — OUT-12 (8 kinds + coverage in JSON/NDJSON/SARIF) +
  SEC-10 (credential-hygiene tests + grandchild send-monopoly control) + BUILD-17/18 re-verified; docs
  (README + ARCHITECTURE) refreshed with the six families + scope/consent/RoE; security review + audit.

**Requirement roster (15):** AUTHVULN-01/02/03 · CORS-01 · CSRF-01 · SESSFIX-01 · OAUTH-01/02 ·
JWT-01/02 · MASSASGN-01 · OUT-12 · SEC-10 · BUILD-17/18.

**Evidence:** 15/15 requirements met; **zero new crate in any graph** (default `-e no-dev` == 267
unchanged; `Cargo.lock` gains only cookie/ring direct-edge lines — no new package); default `cargo test`
**357/0** (byte-unchanged; +5 new default-running gates over v8's 352), `--features authvuln` **490/0**;
`authvuln_cfg_coverage` 2/2 (default rlib has no authvuln-only symbols). Send-monopoly: `review03` green
+ FIRES under `test-bypass` incl. the `authvuln/` grandchild control (`_authvuln_bypass_direct_send`).
Banned-dep matrix 8/8 (incl. BUILD-17 authvuln graph adds no crate). Honest coverage
(Unavailable/Degraded/PolicyBlocked/NotObserved/Supported, never a false clean); each family ships a
firing negative control. Credential-clean (SEC-02): no token/cookie/secret in any finding/output
(dedicated hygiene tests). Independent-pass **security review PASSED** (`SECURITY-REVIEW-v9.md`; 0
High/Critical/Medium; 2 Info accepted); **MILESTONE-AUDIT = PASS** (HIGH grounding, system re-read at
HEAD). musl static-link/ldd/reproducible-release legs CI-only (carried v4–v8 caveat).

**Close decision (co-driver):** shipped via the autonomous run (7 phases, 0 escalations; the JWT-HMAC
design fork was pre-resolved in the ROADMAP to `ring` — the byte-unchanged default answer — so it
required no pause). The design fork is recorded as a typed gate_result.

**Deferred beyond v9 (honest):** the userC-triad multi-identity privilege-effect witness for
mass-assignment/session-fixation (single-identity persistence/rotation shipped); a confirmed RS→HS JWT
alg-confusion forge (surface ships Degraded); `jku`/`jwk`/`x5u` OOB JWT (needs `oast`); `kid`-traversal;
the session-fixation privilege-elevation / attacker-set-id variants (need a login-replay door).
## ✅ v10.0 — New protocol families (SHIPPED 2026-07-20)

**Goal:** reach the enterprise/modern/event-driven API surface the crawler was blind to — SOAP/WSDL +
gRPC-Web + AsyncAPI — as feature-gated `ProtocolAdapter`s over the v6 §9.2 contract, through the one
gated Harness, single-static-musl default byte-unchanged (each family off-by-default `proto-*`, ≤1 new
optional pure-Rust banned-class-clean crate each), honest per-binding coverage.

**Shipped (Phases 60–64):**
- P60 Foundation (`c8225c3`) — `proto-soap`/`proto-grpcweb`/`proto-asyncapi` features + adapter
  scaffolds + the generic `Locus::ProtoBody` door (`Harness::inject_proto`) + the nm cfg-coverage /
  banned-dep / send-monopoly gate extensions (3 new default-running gates: 357→360).
- P61 SOAP/WSDL (`a8954a8`) — WSDL 1.1/2.0 import via quick-xml events only (XXE-safe by construction,
  SEC-11 firing control, `MAX_WSDL_ELEMENTS` bound) + synthesize/execute destructive-gated via
  `inject_proto` + honest coverage.
- P62 gRPC-Web (`db7f77b`) — hand-rolled bounds-checked frame codec (NO protobuf crate — co-driver
  design fork), `grpc-web-text` forced, trailers-only `grpc-status` via the 4-combo cfg-materialized
  `retain_headers` additive, import honestly Degraded.
- P63 AsyncAPI (`fac926a`) — 2.6 + 3.0 import (JSON + YAML via serde_norway, never serde_yaml/yml),
  ws exercised via the reused `ws_send` door, broker bindings first-class Unavailable with a
  broker-never-sent firing control.
- P64 Honest output, safety, determinism & close (`d0baeb4`) — OUT-13 (deterministic six-family
  capability table across JSON/NDJSON/SARIF, all 7 statuses incl. `Unassessed` never silently omitted),
  SEC-12 (scan token extension [RT:scan-token] + `tests/v10_parse_safety.rs` hostile-bytes suite),
  BUILD-19 re-verified, BUILD-20 determinism + README/ARCHITECTURE refresh + scope/consent/RoE;
  [RT:unassessed]/[FLAG:findings]/[RT:scan-token] resolved.
- Close fix (`cc19e1e`) — security-review Info-1 (absolute-only AsyncAPI channel fold) + Info-2
  (operator-doc fetch/parse `tracing::warn!`).

**Requirement roster (13):** ADAPTER-03/04 · SOAP-01/02 · SEC-11 · GRPCWEB-01/02 · ASYNCAPI-01/02 ·
OUT-13 · SEC-12 · BUILD-19/20.

**Evidence:** 13/13 requirements met; exactly 2 new crates (quick-xml, serde_norway — both optional,
pure-Rust, OFF the default graph; default `-e no-dev` carries neither); default `cargo test` **360/0**
(byte-unchanged; +3 v10 default-running gates over v9's 357); `--features proto-asyncapi` **391/0**;
trio combined 409/0; `v10_cfg_coverage` 2/2 (default rlib has no v10-only symbols); banned-dep matrix
9/9 (incl. the `serde_yaml|serde_yml|libxml` name-grep); protocol send-monopoly clean + FIRES under
`test-bypass` naming all six per-adapter controls; per-family firing negative controls (XXE entity
bomb, gRPC-Web import-Degraded, broker-never-sent). Honest coverage (import=Degraded /
mutate=PolicyBlocked / broker=Unavailable / SSE=Degraded; recovery never itself a finding).
Independent-pass **security review PASSED** (`SECURITY-REVIEW-v10.md`; 0 Critical/High/Medium; 2 Info
fixed at close `cc19e1e`); **MILESTONE-AUDIT = PASS** (HIGH grounding, system re-read at HEAD).
musl static-link/ldd/reproducible-release legs CI-only (carried v4–v9 caveat).

**Close decision (co-driver):** security review approved at the milestone-close gate and run
(autonomous run: P64 + close; the gRPC-Web protobuf-crate design fork was pre-resolved by the
co-driver to hand-rolled framing at P62 — 0 mid-run escalations).

**Deferred beyond v10 (honest):** body-level injection into SOAP envelopes / protobuf fields
(mutate=PolicyBlocked, [RT:detect-fold] — `Locus::ProtoBody` is a named param locus only); gRPC-Web
descriptor/reflection import (ships Degraded — no field decode without a descriptor); broker-transport
exercise for kafka/mqtt/amqp/nats (Unavailable by construction — no broker transport in a black-box
HTTP/WS crawler); HTTP-streaming/SSE AsyncAPI bindings (Degraded); bidirectional-streaming gRPC-Web
(unreachable over HTTP/1.1 gRPC-Web).

## ✅ v11.0 — Typed-invariant business-logic detection (SHIPPED 2026-07-20)

**Goal:** add the business-logic detection family — **typed invariants** — as black-box `Detector`s:
per-endpoint invariants (numeric bounds, non-negative money/quantity, enum/role-gated fields,
cross-field consistency) declared by the user (`--invariants`) or derived from recovered OpenAPI/SOAP
schemas, checked via differential probes over the shipped HTTP + v6/v10-recovered protocol surface,
reusing the v2 detect engine, the one gated `Harness`, and the v5 relational identities. Off-by-default
`bizlogic` feature (feature-composition only — zero new crates); single-static-musl default
byte-unchanged; honest §9.3 coverage + per-family firing negative control.

**Shipped (Phases 65–69):**
- P65 Foundation, honesty spine & module scaffold (`d77d688`) — `bizlogic = ["inject","proto",
  "proto-openapi","proto-soap"]` (feature-composition only, zero new crate) + `src/detect/bizlogic/`
  (four-part shape: budget/coverage/reserved/mod) + four reserved detectors + separate
  `bizlogic::FamilyBudgets` + `honest_status` ADD+DELEGATE to `capability.rs` + the path-aware
  `sec_regression` tripwire + the `_bizlogic_bypass_direct_send` control + nm cfg-coverage gate.
- P66 Invariant sourcing (`073b59b`) — `--invariants` JSON declarations + OpenAPI facet threading
  + SOAP/WSDL XSD `xs:restriction` extraction (the 4-level join) + the anti-inference type-level
  guard + the additive `declared_invariants` AttackSurface carrier + `request_body_schema`.
- P67 Numeric oracles (`6e4eec9`) — the probe engine (`differential_probe`: 4-way acceptance matrix +
  sentinel-asymmetry) + the exact-decimal `dec` module + numeric-bounds (CWE-1284) + non-negative
  (CWE-681 at P69 re-bind) oracles. Acceptance-only Tentative/Degraded ladder.
- P68 Enum/role-gated + cross-field oracles (`542ca3b`) — enum-role (CWE-20, enum-allowlist + v5
  identity differential; single-identity ⇒ Degraded) + cross-field (CWE-20, solver-free declaration-
  driven typed-AST eval, i128-exact). All four families now real oracles.
- P69 Honest output, safety, determinism & close — OUT-14 (4 kinds + CWE-20/1284/681 across
  JSON/NDJSON/SARIF, never CWE-840; every §9.3 status renders) + SEC-13 (hygiene tests +
  `bizlogic_send_monopoly` grandchild proof + sentinel determinism) + BUILD-22 (determinism +
  byte-unchanged re-verify); docs (README + ARCHITECTURE) refreshed; CWE-681 re-bind.

**Requirement roster (12):** BUILD-21 · BIZLOGIC-01/02/03/04/05/06/07/08 · OUT-14 · SEC-13 ·
BUILD-22.

**Evidence:** 12/12 requirements met; **zero new crates in any graph** (default `-e no-dev` sha256
== `a7753795…` byte-identical to v10; bizlogic = feature-composition only, `oas3`/`quick-xml` already
optional); default `cargo test` **363/0** (byte-unchanged; +3 over v10's 360: +2 P65 default gates,
+1 P69 `bizlogic_send_monopoly`); `--features bizlogic` **590/0**; combined `bizlogic,inject,proto`
**590/0**; `bizlogic_cfg_coverage` 2/2 (default rlib has no bizlogic-only symbols). Send-monopoly:
`review03` green + FIRES under `test-bypass` naming `bizlogic/mod.rs:52` (the grandchild control);
dedicated `bizlogic_send_monopoly` 1/1 default + FIRES. Honest coverage (Unavailable/Degraded/
PolicyBlocked/NotObserved/Supported/Unassessed/DiscoveryOnly, never a false clean); CWE-20/1284/681
(never CWE-840); each family ships a firing negative control. Credential-clean (SEC-13): no captured
secret/PII in any finding/output (dedicated hygiene test). Independent-pass **security review
PASSED** (`SECURITY-REVIEW-v11.md`; 0 Critical/High/Medium/Low/Info); **MILESTONE-AUDIT = PASS**
(HIGH grounding, system re-read at HEAD). musl static-link/ldd/reproducible-release legs CI-only
(carried v4–v10 caveat).

**Close decision (co-driver):** shipped via the autonomous run (P65-P69, 0 escalations; the CWE-681
re-bind + the cross-field solver fork were resolved in-band). Security review approved at the
milestone-close gate.

**Deferred beyond v11.0 (honest):** Firm-witness persistence readback behind `--allow-destructive` +
cleanup (v11.x); decimal-multiplication families needing `rust_decimal`; workflow bypass /
source-to-sink chains / race-TOCTOU (the rest of the business-logic cluster); protocol-general
invariants over gRPC-Web/AsyncAPI bodies (protobuf-field blocked by the no-descriptor honesty
constraint); inference-as-suggestions (Daikon-style, v12+).

## ✅ v12.0 — Multi-step business-logic: workflow bypass + source-to-sink chains (SHIPPED 2026-07-21)

**Goal:** add the two remaining state-aware business-logic families — **workflow bypass** (step
skip/replay/reorder, step-state confusion) and **source-to-sink chains** (stored input reaching non-XSS
sinks on a later request) — as black-box `Detector`s over the shipped HTTP + v6/v10/v11 surface,
reusing the v2 detect engine, the one gated `Harness`, the v5 relational identities + `ControlState`,
the v2 stored-XSS plant→observe discipline, and the v8 `MintedToken`/`PendingRegistry` correlation
discipline. Off-by-default `multistep = ["bizlogic","authvuln"]` feature (feature-composition only —
zero new dep declarations); single-static-musl default byte-unchanged; honest §9.3 coverage + per-family
firing negative control. Race/TOCTOU explicitly OUT. CWE-840 PROHIBITED (MITRE category); bind
CWE-841/837 + 89/78/918/601/639 only.

**Shipped (Phases 70–73):**
- P70 Foundation, honesty spine, replay-flow door + registry (`d118be0`) — `multistep = ["bizlogic",
  "authvuln"]` (feature-composition only, zero new crate) + `src/detect/multistep/` (budget/coverage/
  reserved/mod) + six reserved detectors + the `TaintChainRegistry` + `drain_and_correlate_chains`
  (synchronous sibling to `oast/pending.rs`) + the `Harness::replay_flow` orchestrator door + nm
  cfg-coverage gate + the `_multistep_bypass_direct_send` control.
- P71 Workflow-bypass oracles (`e15b766`) — the `--flows` JSON parser + `WorkflowBypassDetector`
  (SKIP CWE-841 / REPLAY CWE-837 / REORDER CWE-841) with an effect-witness ladder over declared
  `DeclaredFlow`s; probes ride the existing `Harness::inject` door; replay_flow is auth-transition-only.
- P72 Source-to-sink chain oracles (`b68a1be`) — `ChainDetector` parameterized by `ChainClass`
  (SQLi CWE-89, cmdi CWE-78, SSRF CWE-918, redirect CWE-601, authz CWE-639); plant via
  `TaintGen::next_marker` → observe via `Harness::observe` → correlate via `TaintChainRegistry`;
  per-class execution witness for Firm; reflection-only Degraded; `chain-xss` dropped as a finding
  kind.
- P73 Honest output, safety, determinism & close (`49717da` + `985f0eb`) — OUT-15 (8 v12 finding
  kinds + CWE-841/837/89/78/918/601/639, never CWE-840; per-family coverage table across JSON/NDJSON/
  SARIF) + SEC-14 (state-pollution + credential hygiene + `multistep_send_monopoly` grandchild proof +
  `sec_regression` per-module extension + `banned-dep-gate.sh` `--features multistep` block) +
  BUILD-24 (determinism + byte-unchanged re-verify); docs (README + ARCHITECTURE) refreshed with the
  two families + scope/consent/RoE; independent security review + MILESTONE-AUDIT both PASS.

**Requirement roster (12):** MULTISTEP-01/02/03/04/05/06/07/08 · OUT-15 · SEC-14 · BUILD-23/24.

**Evidence:** 12/12 requirements met; **zero new crates in any graph** (default `-e no-dev` sha256
== `a7753795…` byte-identical to v10/v11; multistep = feature-composition only, the union of already-
shipped bizlogic + authvuln graphs); default `cargo test` **367/0** (byte-unchanged; +4 over v11's 363:
+2 P70 default gates, +1 P70 workflow_phase invariant, +1 P73 `multistep_send_monopoly`); `--features
multistep` **702/0**; combined `multistep,bizlogic,authvuln` **702/0** (feature unification);
`multistep_cfg_coverage` 2/2 (default rlib has no multistep-only symbols). Send-monopoly: `review03`
green + FIRES under `test-bypass` naming `multistep/mod.rs:58` (the grandchild control); dedicated
`multistep_send_monopoly` 1/1 default + FIRES. Honest coverage (Unavailable/Degraded/PolicyBlocked/
NotObserved/Supported/Unassessed/DiscoveryOnly, never a false clean); CWE-841/837/89/78/918/601/639
(never CWE-840); each family ships a firing negative control. Credential-clean (SEC-14): no captured
secret/PII in any finding/output (dedicated hygiene test). Independent-pass **security review
PASSED** (`SECURITY-REVIEW-v12.md`; 0 Critical/High/Medium/Low/Info); **MILESTONE-AUDIT = PASS**
(HIGH grounding, system re-read at HEAD). musl static-link/ldd/reproducible-release legs CI-only
(carried v4–v11 caveat).

**Close decision (co-driver):** shipped via the autonomous run (P70-P73, 0 escalations). Security
review approved and run at the milestone-close gate; 0 findings.

**Deferred beyond v12.0 (honest):** race / TOCTOU (concurrent-request double-spend, coupon reuse,
balance TOCTOU); full gRPC over HTTP/2; protocol mutation/fuzzing campaigns (SOAP envelope, protobuf
field, AsyncAPI message) behind `--allow-destructive` + cleanup; non-HTTP broker transports
(Kafka/MQTT/AMQP/NATS); evolutionary API/schema operation discovery; secret-in-JS-bundle static scan;
SAML/OIDC-specific flows; v12.x Firm-witness persistence readback behind `--allow-destructive` +
cleanup; multi-identity userC-triad mass-assignment witness; non-Linux release engineering.

## ✅ v13.0 — Evolutionary API/schema operation discovery (SHIPPED 2026-07-21)

**Goal:** close the feedback loop between the v3 evolutionary GA (interaction-sequence search) and the
v6+ protocol-recovery adapters (OpenAPI/REST, GraphQL, WebSocket) so the crawler **discovers new
operations + parameter schemas + producer-consumer dependencies by evolving against the recovered
surface, feeding discoveries back into the frontier** — implementing the shipped-but-stub
`ProtocolAdapter::normalize`/`correlate`/`discover`, adding an `Action::Invoke` submit-class gene +
extending `SequenceOutcome` + the PM↔ESM reveal machinery to the operation level. Off-by-default
`discover = ["proto-openapi","proto-graphql","proto-ws"]` feature (composition-only — zero new
crates); single-static-musl default byte-unchanged; honest two-axis coverage (SOURCING +
EVIDENCE-STATUS) + firing negative controls; anti-inference hard rule carries (ops/schema/deps
ALLOWED; state-machine probing NOT). Race/TOCTOU + trace-inferred state machines explicitly OUT.

**Shipped (Phases 74–79, autonomous run):**
- P74 Discovery substrate (`ff50189`) — `Action::Invoke` gene + `SequenceOutcome` discovery fields +
  `DiscoveryProvenance` + the `OpRevealMap` reveal-machinery fork (option a: parallel map) + schema-blind
  `realize_invoke` + `discover` feature; RT-10 match-arm audit; nm cfg-coverage 2/2.
- P75 Schema-inference engine (`ff50189`→) — pure `normalize` (uuid/email/ipv4/int/string lattice,
  hand-rolled, NO grammar crate; diff/merge, ghost-param retained; RT-06 stricter-type conflict policy +
  `conflicted:true`), `correlate` (RESTler-style producer-consumer `EffectLink` via run-scoped sentinel),
  schema-aware `synthesize`; openapi/graphql/ws overrides.
- P76 Active-probe + reachability + ghost-op + idempotency-FP (`9c95c94`, twice-gap-closed
  `3c9ed5b`/`b966de1`) — `discover_active` + ≥2-of-3 statistical reachability (K=3), `DiscoveryBudget`
  reserved partition, `classify_probe` (RFC 7231 destructive-gate), `DiscoveryEvidence` honesty matrix.
  **Driver caught three inaccurate self-reports** (flaky determinism, cfg-coverage/trait mismatch, and
  the load-bearing SC4: the real adapter's `execute` charged the shared detect budget via `replay_as` —
  hidden by a stub test); closed correctly via `execute_for_discovery` → `replay_as_metered` (metered
  door spends the reserved partition; detect budget structurally unreachable) + a real-path invariant test.
- P77 Op-level loop closure (`686a2ae`, HIGH-risk) — `ObservedOpRevealMap` + a cfg-gated op-level
  dependency-ordered pass in `Engine::run` (`src/evo/mod.rs:380-431` + persist mirror); RT-01 identifier
  dimension preservation; DISCOVER-05 bounded acceptance; landed clean (no `Engine::run` redesign; v3
  regression guard 5/5, byte-unchanged).
- P78 Discovery-aware fitness (`96accb1`) — `w_discover` NEW cfg-gated `Weights` dimension (RT-14
  isolatable); calibration extended to discovery (uncalibrated ⇒ Degraded, no false Firm); pre-registered
  ablation N=8/≥4 single-reading gate → **delta=6** (discovery 8/8 vs blind 2/8).
- P79 Honest output + safety + determinism + docs (`3b688b9`) — OUT-16 (two axes rendered SEPARATELY
  across JSON/NDJSON/SARIF; ghost-ops retained `Unconfirmed`; per-family coverage table; firing honesty
  lattice control) + SEC-15 final (isolation, hygiene, destructive-gate, send-monopoly control fires) +
  BUILD-26/25 re-verify (determinism, cross-feature serde, banned-dep grammar-generator block, nm
  cfg-coverage) + README/ARCHITECTURE docs.

**Requirement roster (12):** DISCOVER-01/02/03/04/05/06/07 · FIT-01 · OUT-16 · SEC-15 · BUILD-25/26.

**Evidence:** 12/12 requirements validated; **zero new crates in any graph** (default `cargo tree -e
no-dev` sha256 == `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34`, byte-identical to
v10–v12); default `cargo test` **370/0** (byte-unchanged; +3 over v12's 367: 2 cfg-coverage + 1
banned-dep, all dependency/cfg assertions); `--features discover` **528–529/0**; `persist,discover`
**539/0**; `discover_cfg_coverage` 2/2; banned-dep **10/10** (parser-generator block pest/lalrpop/peg +
discover zero-crate-delta); clippy **0 new** (1 pre-existing sarif.rs:171); determinism **5/5**.
Send-monopoly: `sec_regression` 8/8 + 3 controls FIRE under `discover,test-bypass` (naming
`src/evo/discover.rs:1215`). Honest coverage (every §9.3 status; no `TraceInferred`; ghost-ops retained).
Budget non-starvation (DISCOVER-03/RT-13) proven at the REAL adapter path. **Security review PASSED**
(`SECURITY-REVIEW-v13.md`; 0 Critical/High/Medium; 2 Info accepted); **MILESTONE-AUDIT = PASS**
(`MILESTONE-AUDIT-v13.md`; HIGH grounding, loop-closure integration re-read at HEAD). musl
static-link/ldd/reproducible-release legs CI-only (carried v4–v12 caveat).

**Close decision:** shipped via the autonomous run (P74–P79; P76 twice-gap-closed on independent
driver re-verification — the honesty floor working). **Accepted debts (non-blocking, tracked in
MILESTONE-AUDIT-v13):** (D-1) phase-level typed gate witnesses missing for P74/75/76/79 because
`anvil-cc spawn` was unavailable (in-band verification + driver re-verification are the compensating
controls); (D-2) FIT-01 ablation robustness moderate (single-seed, post-hoc fixture correction);
(D-3) `.planning/codebase/MAP.md` had a pre-existing v6–v12 gap (v13 addendum added; ARCHITECTURE.md
is the authoritative current doc); (D-4) KB coverage — only `architect` seat populated (autonomous
mode). Security review + docs done in-band by the driver after subagent spawn hit a usage-limit `403`.

**Deferred beyond v13.0 (honest):** race / TOCTOU (concurrent-request double-spend, coupon reuse,
balance TOCTOU); spec-free grammar inference (full RESTler-style grammar — v13 shipped per-operation
schema + dependency edges); soap/grpcweb/asyncapi discovery `normalize`/`correlate` (v13 shipped
openapi/graphql/ws); protocol mutation/fuzzing campaigns behind `--allow-destructive`; full gRPC over
HTTP/2; non-HTTP broker transports; secret-in-JS-bundle static scan; Firm-witness persistence readback;
multi-identity userC-triad mass-assignment witness; non-Linux release engineering.

## ✅ v14.0 — Race / TOCTOU business-logic detection (SHIPPED 2026-07-21)

**Goal:** add the **last-remaining oracle in the business-logic cluster** — concurrent-request **race /
TOCTOU** detection (limit-overrun: coupon/voucher reuse, double-spend, rate-limit bypass;
duplicate-resource TOCTOU) — over the shipped HTTP + recovered-protocol surface, through the ONE gated
`Harness`, reusing the v2 detect engine, the v8 pure-statistical-verdict discipline, and the v5
relational identities. Completes the cluster after v11 (typed-invariant) + v12 (workflow + source-sink).
Off-by-default `race = ["inject"]` (composition-only — ZERO new crates; `futures` already
direct+default); single-static-musl default byte-unchanged; honest §9.3 coverage + firing negative
controls. **Structural ceiling (research-locked):** naive concurrent burst over HTTP/1.1 only (HTTP/2
single-packet banned — no `h2`; last-byte-sync rejected — would need a second raw-socket egress that
breaks the one-chokepoint invariant); reliable only for coarse (multi-ms) single-endpoint races.

**Shipped (Phases 80–83, autonomous run):**
- P80 Race substrate & honesty spine (`70c4f8f`) — `Harness::race_burst` (K concurrent sends via
  `futures::join_all` through the EXISTING gated `inject_as_gated`; reserved `RaceBudgets`
  non-starvation; round-robin distinct identities + single-identity `Degraded` note); pure
  `RaceContract::verdict → RaceVerdict{Firm,Tentative,NotObserved}`; `is_race_candidate` FP spine;
  net-free rendezvous concurrency spike (concurrent passes / serialized deadlock→FAIL, logical count).
- P81 Limit-overrun / TOCTOU oracle CWE-367 (`c1e2d75`) — `race-limit-overrun` firing detector (warm →
  spaced baseline → N burst rounds → verdict); Firm on reproducible `accepted_count > limit`
  (deterministic redeem-once rendezvous); locked-endpoint control no-fire; spaced control == baseline.
  `--race-k`(cap 30)/`--race-rounds`(floor 2)/`--race-margin`; `PolicyBlocked` without
  `--allow-destructive`; `--rate-limit`→`Degraded` + MI-1 no-stall; `redact.rs` PII/secret redaction.
- P82 Duplicate-resource oracle CWE-362 + Declared balance (`fff1e4f`) — `race-duplicate-resource` Firm
  on duplicate ids (create-unique rendezvous); unique-per-request control no-fire; Declared-only
  balance-TOCTOU leg reuses the v11 `--invariants` carrier (Tentative, anti-inference guard;
  `#[cfg(feature="proto")]` because the carrier is proto-gated at the type level). `RESERVED_RACE_FAMILIES`
  now empty (both v14 families real oracles).
- P83 Honest output, safety, determinism & close (`fff4bf7`) — OUT-17 finding classes + §9.3 race
  coverage row round-trip across JSON/NDJSON/SARIF 2.1.0 (Degraded on observable proxies; distinct-conn
  count declared non-observable; CWE {362,367} never 840; `Unavailable` when race off; secret never
  reaches output); `banned-dep-gate.sh` +`race`/`race,proto` (not `race,multistep`) + firing control;
  net-free deterministic suite; musl static-PIE release default+race; README + ARCHITECTURE refreshed.

**Evidence:** 10/10 requirements (RACE-01..06 / OUT-17 / SEC-16 / BUILD-27/28) validated; default
`cargo test` **375/0** (byte-unchanged, sha `a7753795…`, Cargo.lock diff empty — zero new crates),
`--features race` **520/0**, `--features race,proto` **539/0**; send-monopoly fires under
`race,test-bypass`; clippy 0 new. Independent security review **PASSED** (0 High/Critical/Medium; 2 Info
accepted: RoE residue, token-literal send-monopoly grep completeness); MILESTONE-AUDIT-v14 = **PASS**
(HIGH grounding, driver re-read + full battery re-run). `debt=0`. Autonomous 5-peer driver-loop
(phase-runner → independent qa verifier → driver commit per phase). **Business-logic cluster COMPLETE**
(v11 + v12 + v14). HEAD `fff4bf7`.

**Deferred beyond v14.0 (honest):** HTTP/2 single-packet / last-byte-sync races (need `h2` + a second
egress); sub-state/multi-step race as a firing family (CWE-841 — Degraded coverage only); deferred /
background-thread races; balance inconsistency via inference (v14 is Declared-only); tight sub-ms races;
plus the standing post-v13 cluster (spec-free grammar inference; soap/grpcweb/asyncapi discovery
`normalize`/`correlate`; secret-in-JS-bundle scan; Firm-witness persistence tier; non-Linux release).

## ✅ v15.0 — Evolutionary discovery: runtime loop closure + protocol-family parity (SHIPPED 2026-07-21)

**Goal:** make v13's evolutionary active-discovery loop — which shipped **DORMANT** at runtime
(`Action::Invoke` a no-op in the real executor, `observed_op_reveal` never fed, `calibrated_ops`
hardcoded 0, no coordinator dispatch) — actually **run**, proven end-to-end on the openapi/graphql/ws
trio (`calibrated_ops > 0` in a real net-free scan; `w_discover` ablation > 0), THEN bring the three
v10 protocol families (SOAP / gRPC-Web / AsyncAPI) to discovery parity on that now-real loop at honest
ceilings. Off-by-default `discover` extended to all six families with **zero new crate declarations**
(quick-xml/base64/serde_norway already v10 optional deps); single-static-musl default byte-unchanged;
ONE gated send chokepoint (extended, never forked); black-box / read-safe; honest two-axis coverage +
per-family firing controls. Both independence gates fired + folded at intake
(requirements-interrogator RESHAPED the milestone [BLOCKER F1, co-driver FORK 0]; roadmap-red-team
folded 1 BLOCKER + 5 MAJOR + 4 MINOR).

**Shipped (Phases 84–90, autonomous driver-loop run):**
- P84 Runtime realization foundation (`870e1c7`) — `DefaultExecutor` gains an adapter registry +
  reserved `DiscoveryBudget` + `ObservedOpRevealMap`; realizes `Action::Invoke` via NEW
  `realize_invoke_metered` (adapter TRAIT `synthesize` → `execute_for_discovery` → `replay_as_metered`,
  reserved partition only) — **BLOCKER B1 fixed** (unmetered `realize_invoke` now has zero runtime
  callers); `observed_op_reveal` override feeds `Engine::run`'s op-pass (producer→consumer Invoke;
  byte-identical absent an edge). DISCOVER-08/09.
- P85 Coordinator dispatch + scan-scoped budget (`6e9045a`) — `crawl.rs run_esm` owns the registry,
  seeds producer Invoke genes, plumbs a **scan-scoped shared reserved `DiscoveryBudget`** (one
  `Arc<AtomicUsize>` bounding probe volume ACROSS the concurrent `JoinSet`, red-team M5; detect budget
  untouched); discovered ops fold into the frontier + v2 detect-engine surface. DISCOVER-10 (dispatch).
- P86 End-to-end trio witness + fitness + honesty (`b544d37`) — net-free loopback-fixture scan drives
  the **PRODUCTION `OpenApiAdapter`** over the real gated door to `Confirmed` via an executed ≥2-of-3
  probe (`calibrated_ops > 0`); paired non-reflecting → `Unconfirmed`; FIT-02 ablation delta=25
  (attributable); DISCOVER-11 two-axis honesty. Honest scope (red-team m7): only openapi leg Confirmed;
  graphql (field-name binding) / ws (Mutating→PolicyBlocked) dropped. **Loop proven non-dormant.**
- P87 SOAP discovery parity (`6b44e1e`) — TRAIT normalize/correlate/synthesize + NEW
  `Harness::inject_proto_metered` (via `inject_as_gated`, F6) active leg; SOAP POST → Mutating →
  `PolicyBlocked` without `--allow-destructive`; §9.3 two-axis row + firing control; door-body
  no-new-egress fires. SOAP-03/04.
- P88 AsyncAPI discovery parity — leg-split (`f4a2aa7`) — TRAIT normalize/correlate; http-channel leg
  reaches Confirmed under `--allow-destructive` (new `classify_probe` http arm); **ws-publish
  STRUCTURALLY never-Confirmed** (fire-and-forget, no echo — BLOCKER F2, the discriminating control);
  broker `Unavailable`; NEW `Harness::ws_send_metered` (door-body no-new-egress fires). ASYNCAPI-03/04.
- P89 gRPC-Web observe-only Degraded (`b32f7ce`) — TRAIT normalize (grpc-status:0→Observed) / correlate
  over hand-parsed frames (panic-free on malformed); **NO synthesize override** ⇒ op-loop gets None ⇒
  no protobuf body ever built/sent (source-scoped assertion); §9.3 row `Degraded`; positive
  protobuf-class-absence gate. GRPCWEB-03/04.
- P90 Honest output, safety, determinism, release & close (`03abbf5`) — 6-family discovered-op surface +
  two-axis coverage table round-trip across JSON/NDJSON/SARIF 2.1.0 (run-reachability separate from
  static caps); SEC-17 final (both metered-door body no-new-egress + PII redaction + gate denial);
  BUILD-29 **positive discover-graph membership** (exactly 6 proto-*; zero new crate — Cargo.lock empty
  across v15); determinism + aggregate firing controls; musl static-PIE release default+discover
  ldd-clean; README + docs/ARCHITECTURE v15 refresh. OUT-18/SEC-17/BUILD-29/BUILD-30.

**Evidence:** 15/15 requirements (DISCOVER-08..11 / FIT-02 / SOAP-03/04 / ASYNCAPI-03/04 /
GRPCWEB-03/04 / OUT-18 / SEC-17 / BUILD-29/30) validated; default `cargo test` **375/0** (byte-unchanged,
sha `a7753795…`, Cargo.lock diff empty across ALL of v15 — zero new crates), `--features discover`
**615/0**; nm cfg-coverage 2/2; both metered-door body-scans + send-monopoly FIRE under
`discover,test-bypass`; per-family firing controls + the F2 ws-publish-never-Confirmed control pass;
musl static-PIE release (default + discover) ldd-clean; clippy 0 new. Independent security review
**PASSED** (0 Critical/High/Medium/Low; 3 Info accepted); MILESTONE-AUDIT-v15 = **PASS** (HIGH
grounding — per-phase gate battery re-run firsthand by the driver + code re-read). `debt=0`. Autonomous
driver-loop (fresh per-phase runner → independent driver gate re-verification → driver commit; P86
runner errored post-tests, driver re-verified + authored the artifacts). **The v13 dormant runtime
discovery loop is now real, dispatched, and proven; all six protocol families at honest discovery
ceilings.** HEAD `944406d` (+ close artifacts).

**Deferred beyond v15.0 (honest, co-driver-approved next milestone):** HTTP/2 transport (reqwest
`http2` over rustls+ring — pure-Rust, static-musl-safe) + h2 request-smuggling/desync oracles; a
revisit of the gRPC-Web `Degraded` ceiling (HTTP/2 + gRPC reflection could supply a FileDescriptorSet
for a pure-Rust `prost`-runtime decode of specific methods — the ceiling is descriptor-opacity, not the
dep ban). `tonic` stays banned (2nd egress stack: hyper+h2+aws-lc, can't share the one gated client).
See PROJECT.md backlog.

## ✅ v16.0 — Honest HTTP/2 transport + safe h2 detection (SHIPPED 2026-07-21)

**Scope:** enable HTTP/2 on the ONE gated client (off-by-default `h2probe`) and ship the h2 detection
capabilities a well-behaved reqwest→hyper→h2 client can HONESTLY deliver — nothing it cannot. Reshaped at
intake by 4-dim source-verified research [FORK 0, co-driver-locked]: the named malformed-frame h2-desync
smuggling suite is architecturally unreachable through the single-chokepoint well-behaved client (h2
`check_headers` rejects transfer-encoding; the `http` crate rejects CRLF; pseudo-headers derived from the
Request; a raw codec = a banned 2nd egress). 5 phases (91–95), 11 requirements.

**Delivered:** `h2probe = ["inject","reqwest/http2"]` OFF by default (pure-Rust `h2 0.4`, ring provider, NO
aws-lc); `#[cfg]`-gated ALPN in the shared `rustls_config()`; version-pinned client PAIR through the ONE
gated door; `#[cfg]`-gated `HarnessResult.version` readback. Detection at honest ceilings: hidden-h2
surface = `DiscoveryOnly`; h2→h1 downgrade fingerprint = `DiscoveryOnly`/`Degraded`; h2→h1 tunnelling =
`Unavailable` (P91 net-free feasibility spike recorded `gate_result: infeasible` [FORK 1] → Branch B, no
oracle code path built); rapid-reset bounded resilience = `Degraded` (destructive-gated, error-rate/latency
proxy not GOAWAY, reserved-EnumBudget non-starvation); malformed suite (h2.CL/h2.TE/CRLF/pseudo/
CONTINUATION-flood/rapid-reset-vuln-confirm) = `Unavailable` with source-cited notes + the empirical wall
proof; passive DoS fingerprint `NotObserved`. OUT-19 JSON/NDJSON/SARIF 2.1.0 round-trip; SEC-18
send-monopoly + no-new-egress + safe-by-construction; BUILD-31/32 byte-unchanged + banned-dep + release.
CWE-444 (smuggling) / CWE-400 (DoS), never CWE-840.

**Evidence:** 11/11 requirements (H2-01/02/03 · H2DESYNC-01/02/03/04 · OUT-19 · SEC-18 · BUILD-31/32)
validated; default `cargo tree -e no-dev` sha **`a7753795…` byte-unchanged** across all 5 phases; `--features
h2probe` suite green (lib 236/0 + every integration suite 0-failed; security-review reproduced default 382/0,
h2probe 516/0); h2probe graph adds **exactly {fnv, h2, tokio-util}** (banned-dep gate + inverse firing
control PASS; aws-lc/`*-sys` empty); nm cfg-coverage 2/2; per-family firing negative controls discriminate;
`_h2_bypass`/`_h2desync_bypass` + burst controls FIRE under `h2probe,test-bypass`; musl static-PIE release
(default + h2probe) ldd-clean (reproducible-hash leg CI-only, carried caveat); clippy 0 new. Independent
security review **PASSED** (0 Critical/High/Medium/Low; 3 Info accepted); MILESTONE-AUDIT-v16 = **PASS**
(HIGH grounding — driver re-ran the gate battery + full suite firsthand + code re-read). `debt=0`.
Autonomous driver-loop (fresh isolated per-phase runner → independent driver gate re-verification → driver
commit). **The malformed smuggling suite is honestly `Unavailable` by construction — the milestone's thesis,
proven not faked.** HEAD `85c40aa` (+ close artifacts).

**Deferred beyond v16.0:** a genuine h2-desync tunnelling oracle would require a 2nd raw-framing egress
stack (h2 `SendStream`) — a hard single-chokepoint violation; remains architecturally out of scope while
the one-gated-client invariant holds. See PROJECT.md backlog.

## ✅ v17.0 — gRPC-Web descriptor lift (SHIPPED 2026-07-23)

**Scope:** lift the gRPC-Web adapter above its observe-only `Degraded` ceiling to an honest `Supported` by
recovering the protobuf message SCHEMA via gRPC server-reflection + a schema-aware detection oracle.
Reshaped at intake (FORK 0, co-driver "detection/Supported"); the transport wall was resolved EMPIRICALLY at
the P96 feasibility spike. 5 phases (96–100), 12 requirements.

**Delivered:** off-by-default `proto-grpcweb-reflect` (adds prost/prost-reflect ONLY to that graph — default
binary byte-unchanged). Hand-rolled bounds-checked panic-free ServerReflection wire codec + `prost-reflect`
`DescriptorPool` runtime decode (NO codegen/protoc/tonic). NEW read-classified gated door `inject_proto_read`
(mirrors `inject_json_read`); read-safe reflection recon (`reflect_service`, v1→v1alpha) lifts RUNTIME
per-endpoint `schema_coverage` `degraded`→`supported` for grpc-go-class targets (STATIC `import` row stays
Degraded). Schema-aware `synthesize`+destructive-gated `execute`; a NEW Scan-path cross-tenant BOLA/IDOR
oracle (reusing v5 `RelationTrials`) that FIRES on a decoded cross-tenant witness (`Supported` only on the
fired hit; PERMISSION_DENIED/identical-data firing negative control); `Locus::ProtoBody` made ID-bearing.
Names-only producer-consumer `correlate` EffectLinks; §9.3 static/runtime honesty matrix across
JSON/NDJSON/SARIF. GRPCWEB-04 rewritten (send-monopoly delegated to the `sec_regression` scan). SEC-02:
decoded field VALUES never enter evidence/logs/output (names+types+grpc-status+boolean verdict only).

**FORK 1 = Option A (co-driver-ratified):** `ServerReflectionInfo` is bidi-streaming and grpc-web cannot
invoke bidi methods ⇒ grpc-web-text reflection is viable ONLY against grpc-go's permissive wrapper,
infeasible over spec-compliant grpc-web (Envoy/grpcwebproxy). Accepted the grpc-web-text `Degraded` ceiling
— NO native-h2 client, `no_smuggle` intact; reflection-off/non-grpc-go/spec-compliant targets stay
`Degraded` by construction. (Native-h2 reflection = deferred post-v17.)

**Evidence:** 12/12 requirements (GRPCWEB-05/06/07/08/09/10/11/12 · SEC-18 · OUT-19 · BUILD-31/32) validated;
default `cargo tree -e no-dev` sha **`a7753795…` byte-unchanged** across all 5 phases (empty `Cargo.lock`
diff — prost family only in the reflect graph); `--features discover,proto-grpcweb-reflect` suite green
(666/0; default 388/0); banned-dep gate + positive membership + firing controls PASS + `PROTOBUF_BANNED`
intact; nm cfg-coverage 5/5; `sec_regression` 14/0 + `no_smuggle` 1/0 with `test-bypass` firing controls;
the honest-`Supported` oracle FIRES end-to-end through the real Scan production path
(`oracle_fires_end_to_end_through_scan_path` — anti-stub proven, not a unit-test mock); determinism leg
byte-identical; musl static-PIE release (default + reflect) built locally + ldd-verified static; clippy 0
new. Independent security review **PASSED** (0 Critical/High/Medium/Low; 3 Info accepted/tracked);
MILESTONE-AUDIT-v17 = **PASS** (HIGH grounding — driver re-verified gates per-phase + qa 5×passed + code
re-read). Autonomous driver-loop (per-phase execute→verify subagents → independent driver gate
re-verification → driver commit; 2 in-flight architecture forks resolved to the Scan path). **Carried
caveat:** ledger-witness typed records partial (OMP `agents_installed:false` ⇒ VERIFICATION.md verdicts on
disk, machine-typed `gate_result` not emitted); Info-01 `inject_proto_read` door-body scan-parity tracked;
musl reproducible-hash leg CI-only. HEAD `d898cf3` (+ close artifacts).

**Deferred beyond v17.0:** native-h2 gRPC reflection transport (FORK 1 Option B — reaches spec-compliant
grpc-web but requires a 2nd egress revising `no_smuggle`); `.proto`/FileDescriptorSet file import for
reflection-off targets; protobuf-body mutation/fuzzing. See PROJECT.md backlog.

---

## v18.0 gRPC completion — SHIPPED+CLOSED (2026-07-23)

**Intent:** Complete the gRPC story from the v17 backlog via three legs, each earning only what it can
honestly deliver: (1) native-h2 gRPC server-reflection to reach spec-compliant grpc-web; (2)
`.proto`/FileDescriptorSet local-file import; (3) destructive-gated protobuf-body mutation/fuzzing.

**Evidence:** 17/17 requirements (H2GRPC-01/02/03/04 · IMPORT-01/02/03/04 · MUTATE-01/02/03/04/05 · OUT-20 ·
SEC-19 · BUILD-33/34) validated at honest ceilings; default `cargo tree -e no-dev` sha **`a7753795…`
byte-unchanged** across all 6 phases + gap-closure (empty `Cargo.lock` default diff); `proto-h2-reflect`
delta = EXACTLY the 9-crate union `{either,fnv,h2,itertools,prost,prost-derive,prost-reflect,prost-types,
tokio-util}` (import-FDS/mutate zero-delta over reflect+discover); full default `cargo test` = 126 binaries
`ok`, 0 failed; banned-dep + nm cfg-coverage per-feature marker sets PASS + `PROTOBUF_BANNED` intact;
`sec_regression` + `h2desync_no_smuggle` hold with ALL `test-bypass` firing controls (transport
send-monopoly + `h2grpc` caller-scope + re-export/alias ban + no-abuse companion) FIRING; the mutation
family sends only through the destructive-gated `inject_proto` (`PolicyBlocked` w/o `--allow-destructive`);
SEC-02 decoded VALUES never enter evidence; static §9.3 `import`=Degraded / `mutate`=PolicyBlocked stay
honest ceilings (goldens untouched) while lifts ride RUNTIME axes; native-h2 reflection is reached ONLY
through the gated `inject_h2_reflect` door (returns a non-transport type) over a DISCLOSED, machine-enforced
second physical egress socket outside `src/detect/**`, with a 10 MiB drain cap + 30s timeout; musl static-PIE
`--release` (default + all 3 features) built + ldd-verified static; clippy 0 new. Leg 1 P0 feasibility spike
(P104) recorded `protocol_viable=true` / `reachability=UNSETTLED-BY-SPIKE` → VIABLE build branch.

**Independent security review** (`.planning/SECURITY-REVIEW-v18.md`) = **gaps_found** (0 Critical/High;
1 Medium DoS + 1 Low defense-in-depth) → **both RESOLVED** in a gap-closure pass
(`.planning/phases/105/GAP-CLOSURE.md`); post-resolution: **no open findings ≥ medium**.
**MILESTONE-AUDIT-v18** = **PASS** (HIGH grounding — driver re-verified gates per-phase + 6× VERIFICATION.md
`passed` + code re-read + gap-closure). Autonomous driver-loop (fresh per-phase runner subagents → typed
summaries → independent driver gate re-verification → driver commit; P104-CLOSE fork auto-resolved per
co-driver LOCK; security gaps routed UP to the driver + closed).

**Honest deferrals/cuts (documented, not faked):** `.proto`-text import (IMPORT-04) deferred as a +4-crate
cost choice (a clean parser EXISTS); NoSQLi (CWE-943) CUT (no clean protobuf operator-differential control —
no half-oracle shipped).

**Carried caveats (non-blocking):** ledger-witness typed records partial (OMP `agents_installed:false` ⇒
VERIFICATION.md verdicts on disk, machine-typed `gate_result` not emitted); fixed 30s transport timeout +
static-substring LOW-01 scan (both tracked); musl reproducible-hash leg CI-only. Commits `3f99649→7b3cee9`.

**Deferred beyond v18.0:** native-h2 for the execute/mutation path (v18 native-h2 is reflection-recon-only);
reaching a dedicated grpc-web-only proxy (structurally unreachable, stays Degraded); full gRPC client/bidi
streaming exercise; protobuf cleanup automation for destructive mutation. See PROJECT.md backlog.

## ✅ v19.0 — Evolutionary undocumented-operation discovery (SHIPPED+CLOSED 2026-07-24)

**Goal:** reuse the shipped evolutionary GA engine to actively SEARCH for undocumented REST
operations/parameters/methods + GraphQL query-fields/arguments on the recovered OpenAPI/REST + GraphQL
surface — a new candidate/gene-source + a fitness term + a Confirmed-only-on-differential-witness oracle
steering the EXISTING populations; NOT a second search engine (co-driver FORK-0 lock: reuse-not-rebuild).

**Shipped (Phases 107–111):**
- P107 Foundation — opt-in `--undoc-discovery` (OFF by default, `discover`-gated); `seed_undoc_op_genes`
  mints REST + GraphQL guessed candidates; ✎RT-B1 QUARANTINE (non-canary bindings + `DiscoveryProvenance::Guessed`
  + executor guard) keeps guessed candidates behaviourally inert; named gated corpus in `DISCOVER_MARKERS`;
  candidate-cap C on the single shared reserved budget; U1 GraphQL error-string decision (D107-U1).
- P108 REST oracle — NEW calibrated status/body differential (`undoc_oracle_confirm`): op K≥3 miss-set
  variance, param ≥2-of-3 reflection + non-param control, method 405-vs-404 status differential
  (D108-METHOD); confirm LIFTS the quarantine; `status!=404`/`confirm_reachable` spec path untouched.
- P109 GraphQL oracle — 04a field-existence → **Confirmed for the first time** via a suggestion-independent
  type-error differential (D107-U1 set); 04b argument-rendering built in `graphql_synthesize` (was value-
  discarding), honestly `Degraded`-when-thin, never conflated with 04a; v15 discover unregressed.
- P110 Cooperative loop — `#[cfg(discover)] w_novel_ops` fitness term appended via the `let-f` rebind
  (default fitness PROVEN byte-stable); only-confirmed-rewarded; confirmed-only fold-back into the crawl
  frontier + v2 detect surface, `Guessed`-tagged, `(method,path)` non-collision; in-phase ablation Δ=24.0.
- P111 Honest output + release — OUT-21 two-axis coverage round-trips JSON/NDJSON/SARIF 2.1.0 (surface
  facts, not results) with an honest per-family ceiling; BUILD-36 comprehensive net-free E2E witness
  (production adapters over real metered doors, attributable ablation, full firing controls); musl
  static-PIE release (default + discover) ldd-clean; README + docs/ARCHITECTURE refreshed.

**Evidence:** 10/10 requirements mapped + driver-verified; DEFAULT dep-graph sha `a7753795…` **unchanged**;
zero new `[dependencies]`; zero new lattice variant; ONE gated send chokepoint (send-monopoly GREEN + fires
under `test-bypass`); default 401/0, discover 684/0 tests; debt=0. musl release binary inspected
(`ELF static-pie linked, stripped, ldd: statically linked`). **MILESTONE-AUDIT-v19 = PASS** (HIGH grounding:
per-phase driver gate re-verification + 5× VERIFICATION.md passed + code re-read).

**Independent security review** (`.planning/SECURITY-REVIEW-v19.md`) = **PASSED** — no finding ≥ medium; all
7 locked invariants upheld (HIGH grounding: source read + cargo/git executed). Two INFO-level defense-in-depth
notes accepted (04b arg-name unquoted but value-escaped + tool-constant, same class as accepted v18 LOW-01;
unlimited-reserved-budget operator caveat mirroring pre-existing detect semantics) — neither a shipped vuln.

**Ratified deviations (co-driver, both toward honesty):** D108-METHOD (method witness = 405-vs-404 status
differential, not Allow-header — observation retains no headers); D110-DOUBLE-CREDIT (confirmed undoc op
rewarded by both `w_discover` + `w_novel_ops`, emergent + opt-in-only, `w_novel_ops` contribution isolable).

**Autonomous driver-loop:** fresh per-phase runner subagents → typed summaries → independent driver gate
re-verification (dep-graph sha re-computed, load-bearing tests re-run, release binary inspected) → STATE
update; two design deviations surfaced UP to the co-driver + ratified; security review PASSED. OMP
`agents_installed:false` ⇒ subagents via OMP `task`, VERIFICATION.md verdicts on disk are the record.

**Carried caveats (non-blocking):** machine-typed `gate_result` records partial (OMP `agents_installed:false`);
SECURITY-REVIEW-v19 record blocks fail the strict schema like v18's (prose authoritative; findings mirrored
as valid `finding` records in MILESTONE-AUDIT-v19); pre-existing record-schema drift in historical
MILESTONE-AUDIT-v14/SECURITY-REVIEW-v18; musl reproducible-hash leg CI-only; pre-existing clippy
`manual_contains` in `src/detect/sarif.rs:171` (0 NEW). Uncommitted v19 tree on branch `AE` (not yet committed).

**Optional follow-ups (backlog):** 405/Allow-header method witness (would extend `retain_headers`); tune
`w_novel_ops` to replace-not-add for undoc ops if the double-credit steering proves too aggressive; 04b arg-name
validation if ever server-sourced.

## ✅ v20.0 — Deep DOM-XSS: evolutionary taint, SPA reach & client-side gadget chains (SHIPPED+CLOSED 2026-07-25)

**Goal:** deepen the ALREADY-SHIPPED v4 Tier-5 chromiumoxide sidecar into first-class deep client-side
DOM-XSS detection — **NO engine swap** — across four axes: a `w_dom` GA fitness term (closing the
v4-deferred detection↔fitness loop), SPA/framework-aware reach, a broadened sink/source oracle +
client-side gadget families, and higher-fidelity taint (co-driver FORK-0 lock: deepen-not-swap).

**Shipped (Phases 112–118):**
- P112 Foundation — off-by-default `dom-xss` feature; `#[cfg(dom-xss)] SequenceOutcome.taint_flow_count`
  = Firm-only per-eval delta via `firm_flow_count()`; `Weights.w_dom` (15.0) + a `let-f`-rebind score
  term; DEFAULT fitness/`Weights`/dep-graph PROVEN byte-stable; net-free synthetic ablation.
- P113 SPA/shadow reach — pushState/replaceState + hashchange/popstate → `spa_routes` merged into the
  frontier through the single scope gate; open shadow-DOM sink coverage (closed-root → `NotObserved`);
  event-driven bounded settle replacing the 120 ms sleep; per-sequence incognito context isolation;
  the `SidecarResponse.spa_routes` + `capabilities` wire channel (serde-default, skip-if-empty).
- P114 Broadened oracle — 9 broadened NATIVE sinks (JS); NAMED `#[cfg(dom-xss)] static DOM_XSS_TAINT_SOURCES`
  (cookie/opener/searchParams) nm-enrolled, default `TAINT_SOURCES`/`.rodata` byte-unchanged;
  Trusted-Types-aware honest downgrade (enforcing → `NotObserved`) with a report-only FIRING control.
- P115 DOM-clobbering gadget — per-candidate execution-gated oracle → `proto::WireGadgetStep` +
  `WireTaintFlow.gadget_chain` (excluded from the dedup key); `firm_flow_count()` narrowed to
  `gadget_chain.is_empty()` (✎RT-B1); FIRING control proves decoupling from the per-run stamp;
  clobbered-form POST DENIED w/o `--allow-destructive`.
- P116 Prototype-pollution gadget + flagship completion — two-kind oracle (source-primitive vs full
  chain); `gadget_firm_count()` = `Firm && !gadget_chain.is_empty()` feeds a SEPARATE `w_dom` sub-term
  (`gadget_flow_count`) counting ONLY per-candidate confirmations; ablation `delta==(k+g)·w_dom`;
  cross-eval no-leak. (Genuine in-phase bug found+fixed: `Object.create(null)` sentinel recursion.)
- P117 Higher-fidelity taint — char/substring provenance with a NON-LEAKING `WireTaintMarker.anchor`
  (offset+length + one-way FNV-1a digest, NEVER marker bytes; redaction test proves it); `partial` →
  Tentative; `sanitizer_bypassed` Firm ONLY on an executing bypass; both firing controls green.
- P118 Honest output + close — two-axis §9.3 (`DomCapabilityRow`, no `NotPresent` variant) across
  JSON/NDJSON/SARIF 2.1.0, feature-gated so default output byte-identical; consolidated SEC-21 denial
  suite (file:/off-scope/web-component/clobbered-form + gate order); net-free E2E witness; musl
  static-PIE release (default + dom-xss + dom-xss,sidecar) ldd-clean; README/ARCHITECTURE/MAP refreshed.

**Evidence:** 15/15 requirements mapped + driver-verified; DEFAULT dep-graph sha `a7753795…` **unchanged**;
`Cargo.lock` default diff EMPTY; ZERO new crate any graph (only the `dom-xss=[]` feature); still
chromiumoxide (no engine swap); the sidecar remains the ONLY self-containment breaker. default 414/0,
dom-xss 424/0 tests; every real-Chrome test `#[cfg(sidecar)]`+`#[ignore]` (clobber/pp/taint/tt/spa +
the P112 firm witness all EXECUTED green on Chrome 150); debt=0; clippy 0 new. musl release inspected
(`ELF static-pie linked, stripped; ldd: statically linked`). **MILESTONE-AUDIT-v20 = PASS** (HIGH
grounding: per-phase driver gate re-verification + code re-read + close battery re-run).

**Independent security review** (`.planning/SECURITY-REVIEW-v20.md`) = **PASSED** (posture; zero shipped
vuln at any severity; v20 more locked-down than v19 — the new `file:`-deny closes a local-file vector).
The sole finding **F-01** (a P112 `#[ignore]` real-Chrome E2E loading over `file://`, correctly aborted
by the egress gate) was RESOLVED at close by the architect — the TEST now serves over the loopback HTTP
harness, gate untouched — re-verified GREEN on Chrome 150 (`taint_flow_count=1`). 2 INFO notes accepted.

**Ratified deviations (roadmap-consistent, in-phase):** DEC-114-1 (`static` not `const` for nm-enrollability);
DEC-116-1 (separate `gadget_flow_count` sub-term for clean ✎RT-B1 separation + ablation attributability);
DEC-118-1/2 (black-box `String` capability status to avoid a dep-graph breach; SARIF property cfg-gated for
the v18 source-diff guard).

**Autonomous driver-loop:** fresh per-phase runner subagents → typed summaries → independent driver gate
re-verification (dep-graph sha re-computed every phase, load-bearing tests re-run, musl binary inspected,
denial suite + redaction test re-run) → STATE update; full close (independent security review + docs pass +
MILESTONE-AUDIT) with the F-01 finding routed UP and fixed by the driver. OMP `agents_installed:false` ⇒
subagents via OMP `task`, VERIFICATION.md verdicts on disk are the record.

**Carried caveats (non-blocking):** pre-existing clippy `manual_contains` in `src/detect/sarif.rs:171`
(0 NEW); real-Chrome tests need clean `/tmp/chromiumoxide-runner` + `--test-threads=1` (shared-profile
SingletonLock is a test-harness artifact, not a defect); uncommitted v20 tree on branch `AE` (not yet
committed); machine-typed record blocks partial like v18/v19 (prose authoritative).
