# Project: EvoCrawl (Rust rewrite)

> Working name; binary name TBD. A real product, not the research POC. The original
> EvoCrawl (JS/Python, `.planning/reference/evocrawl-poc/`) is **reference for ideas only**
> — we do not touch or ship it.

## What This Is

A fast, self-contained **security-testing web crawler** written in **Rust**, distributed as
a single statically-linked binary. It crawls a target web application — reaching
**authenticated** surface and, when needed, **JavaScript-rendered** surface — and enumerates
the application's attack surface (reachable URLs, forms, inputs, parameters, endpoints) as
structured output that a scanner layer can act on.

It **borrows the ideas** proven in the EvoCrawl research POC — coverage/state-guided
exploration, auth-aware crawling of real web apps, input exercising, and (later) XSS/IDOR
detection — and turns them into a deployable, maintainable engineering product with none of
the POC's reproducibility, packaging, or hygiene debt.

## Core Value

**Reach the surface other crawlers can't — authenticated and JS-rendered — and do it as one
fast, dependency-free binary.** A security crawler is only as good as the surface it can
actually see; auth support and a browser fallback are what separate a toy from a tool. The
single-static-binary constraint is what makes it deployable anywhere (CI, containers, air-
gapped) without a runtime babysitter.

For **v1.0 (foundation milestone)** the core value is concrete and shippable: **an
authenticated crawler with a **tiered content-analysis ladder** (HTTP → static-JS → bounded QuickJS) that produces a complete,
structured attack-surface inventory of a target app, as a single static Rust binary.** The
evolutionary state-exploration and the active vuln detectors (XSS/IDOR) are the product
vision built ON this foundation — later milestones.

## Current Milestone: v21.0 — Secret / credential exposure detection

**Goal:** A black-box, **passive** detection family that flags secrets the target itself exposes to the
crawler — provider API keys/tokens, cloud credentials, private-key blocks, hardcoded internal endpoints —
by scanning **already-fetched** served responses (JS bundles via the shipped Tier-2 oxc ladder, inline
HTML scripts, JSON/config bodies) through the existing crawl surface with **no new egress**.

**Co-driver scope LOCK (kickoff, 2026-07-25, FORK 0):**
- **Passive / read-only:** analyze response bodies the crawler already fetched; NO active probing, NO new
  egress path (the one gated `Harness` is untouched). The cleanest invariant fit to date.
- **Reuse, don't rebuild:** v2 `Detector` trait + registry (plug point), Tier-2 oxc JS string/assignment
  extraction (`jstier2`, default), the `src/detect/race/redact.rs` credential-redaction primitive, and the
  hard SEC-02 no-secret-in-evidence invariant.

**Target features:**
- **Provider-signature detectors** — a corpus of known-provider secret formats (AWS AKIA/ASIA + checksum,
  GCP, Azure, GitHub `ghp_`/`gho_`, Slack `xox*`, Stripe `sk_live`, Google `AIza`, PEM private keys, JWT,
  …) with structural validators (prefix + length + checksum where the format defines one) ⇒ **Firm**, low FP.
- **Entropy heuristic** — Shannon-entropy + charset/length gating on candidate strings for unknown/custom
  secrets ⇒ honest **Tentative/Degraded** ceiling (heuristic ≠ verified).
- **Source-aware scanning** — reuse Tier-2 oxc for JS literals/assignments; scan inline `<script>`,
  JSON/config response bodies; classify location (external bundle vs inline vs API response).
- **Redaction & honesty (SEC-02 extension)** — evidence carries only provider-class + location + a
  **redacted fingerprint**, NEVER the raw secret (reuse/extend `race/redact.rs`); Firm = structurally
  validated, Tentative = entropy heuristic; `NotObserved` ≠ `NotPresent`; per-class firing negative control.
- **Honest output** — a new `secret: exposed` finding (CWE-798 / CWE-312 / CWE-200) across JSON/NDJSON/SARIF
  with the §9.3 coverage table.

**Locked invariants (carried):** passive/read-only ⇒ **zero new egress** (one gated `Harness` untouched);
off-by-default `secretscan` feature ⇒ **DEFAULT single-static-musl binary + dep-graph sha `a7753795…`
byte-unchanged + nm cfg-coverage; zero new default-graph crate** (regex-vs-hand-rolled matchers is a plan
call); black-box / read-safe; honest coverage vocabulary preserved (`NotObserved` ≠ `NotPresent`; Firm =
structurally validated, Tentative = entropy heuristic); deterministic net-free tests; SEC-02
no-secret-in-evidence is a HARD gate with a firing redaction control.

**Anti-features (explicit, out of scope):** active secret *validation* by calling the provider API (a new
egress + third-party contact — honestly `NotObserved`, never called out); git-history / source-repo
scanning (gitleaks' domain, not a black-box crawler); secret rotation / remediation.

**Status:** KICKOFF IN PROGRESS (2026-07-25). Scope + FORK-0 (passive/read-only) LOCKED. Research-first
selected — 4-agent intake research RUNNING (Stack / Features / Architecture / Pitfalls). Requirements +
roadmap NEXT. Phases number from **119**. **NEXT (after research): define requirements → roadmap.**

## Backlog (post-v15 candidates — co-driver 2026-07-21)

- **HTTP/2 transport (client + h2-desync detection)** — **SHIPPED as v16.0** ("Honest HTTP/2 transport
  + safe h2 detection"): off-by-default `h2probe` (pure-Rust `h2 0.4`, NO aws-lc), hidden-h2 discovery,
  downgrade fingerprint, tunnelling `Unavailable` (P91 infeasible), rapid-reset `Degraded`. See MILESTONES.md.
- **Revisit gRPC-Web `Degraded` ceiling** — **NOW v17.0 (in progress).** Reshaped at intake: the naive
  "decode ⇒ Supported" premise is false (gRPC-Web is deliberately observe-only, GRPCWEB-04). Co-driver
  scoped "detection/Supported": read-safe reflection recon (grpc-web-text through the gated door, NOT
  native-h2) → `prost-reflect` runtime decode → a schema-aware detection oracle to an honest `Supported`.
  reflection-off stays `Degraded`. `tonic`/`prost-build`/`protoc` stay banned. See ROADMAP.md / REQUIREMENTS.md.


## Product Constraints (locked)

- **Language:** Rust, async (tokio ecosystem).
- **Distribution:** single **statically-linked binary** (`x86_64-unknown-linux-musl`); rustls, not native OpenSSL. Self-contained default build.
- **Performance:** high-concurrency, memory-efficient crawling.
- **Rendering:** a **tiered analysis ladder**, not a browser bolt-on — cheapest-first, escalate only when justified: (1) HTML extraction → (2) static JS analysis → (3) deterministic handlers → (4) **bounded QuickJS execution** (instrumented JS logic engine, hard memory/stack/time limits — not a browser; embeds statically). **Tier 5** (real-DOM render via CDP/WebDriver or WPE/Servo + taint) enters v3.0 as an **opt-in out-of-process sidecar**: the default build stays single-static, the sidecar is the only component that breaks self-containment, and it is **never required**.
- **Authentication (first-class, all five):** form login (capture+reuse session cookies), HTTP Basic/Digest, Bearer token / API key, cookie/session import, OAuth2.

## Requirements

### Validated

**v1.0 Foundation Crawler (SHIPPED 2026-07-14)** — all 27 requirements validated (CRAWL / EXTRACT / AUTH ×5 / SEC-01/02 / RENDER tiers 1–4 / OUT / BUILD): authenticated concurrent crawler, attack-surface extraction, tiered analysis ladder (HTTP → static-JS → handlers → bounded QuickJS), structured JSON/summary output, single static musl binary. See MILESTONES.md / MILESTONE-AUDIT.md.

**v2.0 Scanner (SHIPPED 2026-07-15)** — all 23 requirements validated (REVIEW ×3 / ENGINE ×5 / XSS ×4 / IDOR ×4 / SEC-03/04 / OUT-03/04/05 / BUILD-04/05): independent v1 security review (1 High F13-01 remediated), pluggable detection engine + send-monopoly harness, reflected/stored XSS (structural oracle), IDOR/BOLA cross-identity replay, SARIF 2.1.0 output, single static musl binary held. See MILESTONES.md / MILESTONE-AUDIT.md.

**v3.0 Evolutionary Crawl (SHIPPED 2026-07-15)** — all 16 requirements validated: paper-grounded GA interaction-sequence search (genes/crossover/mutation/fitness), black-box fitness proxies (canary-echo primary + calibration gate), dependency tracking + gene elimination, evo-discovered surface integrated into crawl frontier + v2 detection engine, hybrid substrate (single-static default + opt-in Tier-5 chromiumoxide sidecar with execution XSS + MutationObserver deps), seeded-RNG determinism. See MILESTONES.md / MILESTONE-AUDIT.md.

### Validated (v4.0 — Durability & Deep Detection, SHIPPED 2026-07-16)

**v4.0 (22 requirements)** — all validated: cross-object IDOR/BOLA (userC-triad honesty contract),
file-upload/multipart interaction (paper w3 restored), redb resumable frontier (off-by-default
`persist` feature), full live-DOM XSS taint (opt-in sidecar), honest v4 output + banned-dep-class CI
gate. Single-static-musl default + send-monopoly + black-box discipline held throughout. 276
(default) / 283 (`persist`) tests green; independent security review **PASSED** (no High/Critical, 2
Info closed with tests); MILESTONE-AUDIT = **PASS**. **ldd/reproducible-musl-release legs deferred to
CI (musl C toolchain absent in the build env; banned-dep-CLASS verified via `cargo tree`).** See
MILESTONES.md / MILESTONE-AUDIT.md.

### Validated (v5.0 — State-aware relational authorization, SHIPPED 2026-07-17)

**v5.0 (19 requirements)** — all validated (PRINCIPAL ×2 / REVISION ×4 / STATE ×4 / AUTHZ ×5 / OUT-08 /
SEC-06 / BUILD-09/10): principal relation model (`RelationAttrs` + `RelationClass::derive` over the 8 §13.3
rows), target-revision pinning + drift-aware resume, the one new primitive (actor-independent `ControlState`
vs per-actor `ActorStateOverlay`, equality-only collapse ⇒ BOLA differential sound), and a widened
relational-authz matrix (cross-tenant / read-only BFLA / operator-gated lifecycle) under a generalized
honesty contract with an 8-row coverage table. **No new crate** (Cargo.lock byte-unchanged; persist adds
only redb); 341 (default) / 352 (`persist`) tests green; send-monopoly + banned-dep-class gates held with
firing negative controls; independent security review **PASSED** (no High/Critical; 3 Info tracked);
MILESTONE-AUDIT = **PASS**. See MILESTONES.md / MILESTONE-AUDIT.md.

### Validated (v6.0 — Protocol reconstruction, SHIPPED 2026-07-17)

**v6.0 (7 phases, 33–39)** — protocol-aware reach delivered: a uniform `ProtocolAdapter` contract (§9.2,
no adapter bypasses the gated send chokepoint) + OpenAPI/REST recovery (§9.4) + GraphQL recovery (§9.5) +
WebSocket adapter + honest §9.3 capability registry; typed dependency edges grown finding-gated from
`evo/deps.rs`. All adapters feature-gated so the single-static-musl default binary is byte-unchanged; a
latent `ws_send` scope-gate bug was found + regression-tested during P37. default 342/0, proto-ws 360/0,
full-proto 386/0; graph byte-unchanged; banned-dep + isolation gates PASS; independent security review
**PASSED** (no High/Critical); MILESTONE-AUDIT = **PASS**. See MILESTONES.md / MILESTONE-AUDIT.md.

### Validated (v7.0 — Injection oracle suite, SHIPPED 2026-07-17)

**v7.0 (6 phases, 40–45)** — server-side injection detection breadth delivered: seven in-band black-box
oracles (SSTI / reflected-cmdi / open-redirect / path-traversal / SQLi error+boolean / NoSQLi /
header-host) over the shipped + v6-recovered protocol surface, reusing the v2 detect engine + the one gated
`Harness` (zero new egress). **Zero new crates**; one off-by-default `inject` feature ⇒ default binary
byte-unchanged (local `nm` cfg-coverage gate; cargo-tree before==after). Honest §9.3 coverage (cmdi +
header/host `Degraded`; `NotObserved`≠`NotPresent`); blind/OOB deferred to v8. default 346/0, inject 424/0,
inject,proto 437/0; send-monopoly held (fires under `test-bypass`). Independent security review **PASSED**
(0 High/Critical; 1 Medium — char-boundary panic on hostile bodies — found + fixed at close 9ea96ed;
1 Info inherited); MILESTONE-AUDIT = **PASS**. See MILESTONES.md / MILESTONE-AUDIT.md.

### Validated (v8.0 — OAST & blind/out-of-band injection, SHIPPED 2026-07-18)

**v8.0 (7 phases, 46–52; 16 requirements)** — all validated (OAST-01..05 / SQLI-02,03 / CMDI-02,03 /
SSRF-01 / XXE-01 / RFI-01 / OUT-11 / SEC-09 / BUILD-15,16): the product's first out-of-band
capability — time-based blind SQLi/cmdi (collaborator-free), OOB-callback blind SQLi/cmdi, SSRF, OOB
XXE, RFI — confirmed via an opt-in attacker-controlled collaborator (external interactsh/Burp-compatible
client default + a feature-gated capture-only DNS/HTTP listener; both off the default binary), on a
deferred-confirmation spine (`Collaborator` trait, run-scoped `MintedToken`, `PendingRegistry`,
injectable `Clock`). **Zero new crates in the default graph** (Cargo.lock unchanged; crypto only under
`oast-interactsh`); 352 (default) / 475 (`oast`) / 483 (`oast-interactsh,oast-listener`) tests green;
send-monopoly probe scan + `src/oast/` carve-out both fire under `test-bypass`; origin-locked
collaborator + capture-only listener; honest coverage (`PolicyBlocked` for method-gated XXE);
independent security review **PASSED** (0 High/Critical/Medium; 1 close-finding fixed, 1 Info carried);
MILESTONE-AUDIT = **PASS**. See MILESTONES.md / MILESTONE-AUDIT.md.

### Validated (v9.0 — Auth & session-integrity vulnerability families, SHIPPED 2026-07-18)

**v9.0 (7 phases, 53–59; 15 requirements)** — all validated (AUTHVULN-01/02/03 / CORS-01 / CSRF-01 /
SESSFIX-01 / OAUTH-01/02 / JWT-01/02 / MASSASGN-01 / OUT-12 / SEC-10 / BUILD-17/18): six black-box
auth/session oracles — CORS misconfig, CSRF (missing/weak-token + SameSite), session fixation
(pre/post-auth cookie rotation differential), OAuth2-flow abuse (`redirect_uri`/state/PKCE), JWT abuse
(`alg:none`/claim-tamper/weak-secret/alg-confusion, 3-way differential), mass-assignment (v5
userC-triad effectiveness witness) — over the shipped HTTP + v6 protocol surface, through the one
gated `Harness`. **Zero new crates in the default graph** (Cargo.lock byte-unchanged; JWT-HMAC fork
resolved to `ring`); off-by-default `authvuln` feature ⇒ default byte-unchanged (`nm` cfg-coverage).
default 357/0, `authvuln` 490/0; send-monopoly held (`authvuln/**` covered by construction, fires under
`test-bypass`); honest coverage + per-family firing negative controls; independent security review
**PASSED**; MILESTONE-AUDIT = **PASS**. Autonomous run (0 escalations). See MILESTONES.md / MILESTONE-AUDIT.md.

### Validated (v10.0 — New protocol families, SHIPPED 2026-07-20)

**v10.0 (5 phases, 60–64; 13 requirements)** — all validated (ADAPTER-03/04 / SOAP-01/02 / SEC-11 /
GRPCWEB-01/02 / ASYNCAPI-01/02 / OUT-13 / SEC-12 / BUILD-19/20): three new feature-gated
`ProtocolAdapter` families — SOAP/WSDL (XXE-safe quick-xml import + gated `inject_proto` execute),
gRPC-Web (hand-rolled bounds-checked framing, NO protobuf crate — co-driver fork; import Degraded),
AsyncAPI (2.6/3.0 JSON+YAML via serde_norway; ws via the reused `ws_send` door; broker bindings
first-class Unavailable) — over the v6 §9.2 contract, through the one gated Harness. Exactly 2 new
crates (quick-xml, serde_norway), both optional + OFF the default graph ⇒ default byte-unchanged
(`nm` cfg-coverage 2/2). default 360/0 (+3 v10 gates), `proto-asyncapi` 391/0, trio 409/0; banned-dep
9/9; send-monopoly fires under `test-bypass` (six per-adapter controls); honest coverage
(import=Degraded / mutate=PolicyBlocked / broker=Unavailable); adapters emit ZERO findings (recovery
is never itself an authz finding); independent security review **PASSED** (2 Info fixed at close
`cc19e1e`); MILESTONE-AUDIT = **PASS**. Autonomous run (0 escalations). See MILESTONES.md /
MILESTONE-AUDIT.md.

### Validated (v11.0 — Typed-invariant business-logic detection, SHIPPED 2026-07-20)

**v11.0 (5 phases, 65–69; 12 requirements)** — all validated (BUILD-21 / BIZLOGIC-01..08 / OUT-14 /
SEC-13 / BUILD-22): four black-box typed-invariant oracles — numeric-bounds (CWE-1284), non-negative
money/quantity (CWE-681), enum/role-gated (CWE-20), cross-field consistency (CWE-20) — over the
shipped HTTP + v6/v10-recovered protocol surface, through the one gated Harness. Invariants sourced
from user declarations (`--invariants`) or spec-derived (OpenAPI/SOAP facets); trace-inferred
constraints are an explicit anti-feature (type-level guard). Acceptance-only ⇒ Tentative/Degraded
(Firm deferred to v11.x); honest §9.3 coverage; CWE-20/1284/681 (never CWE-840); every §9.3 status
renders; independent security review **PASSED** (0 findings); MILESTONE-AUDIT = **PASS**. Autonomous
run (0 escalations). See MILESTONES.md / MILESTONE-AUDIT-v11.md.

### Validated (v12.0 — Multi-step business-logic: workflow bypass + source-to-sink chains, SHIPPED 2026-07-21)

**v12.0 (4 phases, 70–73; 12 requirements)** — all validated (MULTISTEP-01..08 / OUT-15 / SEC-14 /
BUILD-23/24): two black-box state-aware business-logic families — **workflow bypass** (SKIP CWE-841,
REPLAY CWE-837, REORDER CWE-841) and **source-to-sink chains** (SQLi CWE-89, cmdi CWE-78, SSRF CWE-918,
open-redirect CWE-601, authz CWE-639) — over the shipped HTTP + v6/v10/v11-recovered protocol surface,
through the one gated Harness. `multistep = ["bizlogic","authvuln"]` (feature-composition only — zero new
dep declarations); the whole `src/detect/multistep/**` tree is `#[cfg(feature="multistep")]`-gated so the
default binary is byte-unchanged. The new `Harness::replay_flow` orchestrator is auth-transition-only
and routes through the existing `inject_as_gated` chokepoint; the `TaintChainRegistry` is a run-scoped
synchronous correlation map with `take`-on-correlate dedup. Acceptance-only / reflection-only ⇒
Tentative/Degraded; Firm requires an effect/execution witness; CWE-840 never emitted; every §9.3 status
renders; state-changing probes are `PolicyBlocked` without `--allow-destructive`. Default `cargo test`
367/0 (byte-unchanged; +4 over v11's 363), `--features multistep` 702/0, combined
`multistep,bizlogic,authvuln` 702/0; `cargo tree -e no-dev` default sha256 == `a7753795…`;
`multistep_cfg_coverage` 2/2; send-monopoly + banned-dep-gate extensions both fire under test-bypass;
no captured secret/PII in findings/logs. Independent security review **PASSED** (0 findings);
MILESTONE-AUDIT = **PASS**. Autonomous run (0 escalations). See MILESTONES.md / MILESTONE-AUDIT-v12.md.

### Out of Scope for v12.0 (deferred to later milestones)

- **Race / TOCTOU** (concurrent-request double-spend, coupon reuse, balance TOCTOU) — the hardest oracle in the business-logic cluster; FP-prone, timing-sensitive; deferred to a later milestone with bounded-concurrency + statistical discipline (mirrors v8 time-based blind). v12.0 ships workflow bypass + source-to-sink only (co-driver scope call).
- **Full gRPC over HTTP/2** — needs the banned `h2`/`aws-lc` transport class (+ reqwest has no http2 compiled); gRPC-**Web** over HTTP/1.1 is the v10 scope.
- **Protocol mutation / fuzzing campaigns** (SOAP envelope, protobuf field, AsyncAPI message) — destructive; `PolicyBlocked` in v10, a future family behind `allow_destructive` + cleanup.
- **Non-HTTP broker transports** (Kafka / MQTT / AMQP / NATS for AsyncAPI channels) — no broker transport in a black-box HTTP/WS crawler; first-class `Unavailable`, never faked.
- **Evolutionary API/schema operation discovery** (GA ↔ protocol-recovery cooperative loop, north-star §8) — still a planned future milestone.
- **Secret-in-JS-bundle static scan** — candidate family, still deferred.
- **SAML / OIDC-specific flows and assertion attacks** — ship only when a target demands it.
- **Full typed dependency hypergraph** (§6.8) + the rest of the over-engineering cluster — deferred until a finding earns it (guardrail 4).
- **Grey-box target instrumentation** (DB-binlog / coverage fitness) — still black-box only.
- **Windows/macOS / non-Linux release engineering** — Linux musl static default remains the target.

### Validated (v13.0 — Evolutionary API/schema operation discovery, SHIPPED 2026-07-21)

**v13.0 (6 phases, 74–79; 12 requirements)** — all validated (DISCOVER-01..07 / FIT-01 / OUT-16 / SEC-15 /
BUILD-25/26): closed the loop between the v3 evolutionary GA and the v6 protocol-recovery adapters — the
crawler discovers new operations + parameter schemas + producer-consumer dependencies by evolving against
the recovered surface and feeds discoveries back into the frontier. Schema-inference (`normalize`/`correlate`),
active-probe ≥2-of-3 reachability (ghost-op prevention), `Action::Invoke` gene + op-level PM↔ESM loop
closure, `w_discover` fitness dimension (pre-registered ablation), two honesty axes (SOURCING vs
EVIDENCE-STATUS; closed `DiscoveryProvenance`, no `TraceInferred`). Off-by-default `discover` feature ⇒
default byte-unchanged (sha `a7753795…`); default `cargo test` 370/0, `--features discover` 528–529/0,
`persist,discover` 539/0; banned-dep 10/10; determinism 5/5. Independent security review **PASSED** (0
High/Critical/Medium; 2 Info accepted); MILESTONE-AUDIT-v13 = **PASS** (HIGH grounding). Autonomous run.
See MILESTONES.md / MILESTONE-AUDIT-v13.md.

### Validated (v14.0 — Race / TOCTOU business-logic detection, SHIPPED 2026-07-21)

**v14.0 (4 phases, 80–83; 10 requirements)** — all validated (RACE-01..06 / OUT-17 / SEC-16 /
BUILD-27/28): added the last-remaining oracle in the business-logic cluster — concurrent-request race /
TOCTOU detection over the shipped + recovered surface, through the ONE gated `Harness`, reusing the v2
detect engine, the v8 pure-statistical-verdict discipline, and the v5 relational identities.
`Harness::race_burst` (K concurrent sends via `futures::join_all` through the EXISTING `inject_as_gated`;
reserved `RaceBudgets` non-starvation; round-robin distinct identities), pure `RaceContract::verdict →
RaceVerdict{Firm,Tentative,NotObserved}`, `is_race_candidate` FP spine; `race-limit-overrun` (CWE-367) +
`race-duplicate-resource` (CWE-362) firing oracles with discriminating rendezvous negative controls;
Declared-only balance-TOCTOU leg (reuses the v11 `--invariants` carrier, Tentative, anti-inference,
proto-gated); honest §9.3 coverage (Degraded on observable proxies only; distinct-connection count
declared non-observable; CWE {362,367} never 840); `--race-*` knobs + `--allow-destructive` gate +
PII/secret redaction. Off-by-default `race = ["inject"]` (ZERO new crates — `futures` already
direct+default) ⇒ default byte-unchanged (sha `a7753795…`); default `cargo test` 375/0, `--features
race` 520/0, `--features race,proto` 539/0; send-monopoly fires under `race,test-bypass`; clippy 0 new;
musl static-PIE release default+race. Independent security review **PASSED** (0 High/Critical/Medium; 2
Info accepted); MILESTONE-AUDIT-v14 = **PASS** (HIGH grounding). Autonomous run. See MILESTONES.md /
MILESTONE-AUDIT-v14.md.

### Validated (v15.0 — Evolutionary discovery: runtime loop closure + protocol-family parity, SHIPPED 2026-07-21)

**v15.0 (7 phases, 84–90; 15 requirements)** — all validated (DISCOVER-08..11 / FIT-02 / SOAP-03/04 /
ASYNCAPI-03/04 / GRPCWEB-03/04 / OUT-18 / SEC-17 / BUILD-29/30): turned v13's DORMANT runtime
active-discovery loop into a real, dispatched, and end-to-end-PROVEN capability, then brought SOAP /
AsyncAPI / gRPC-Web to discovery parity at honest ceilings. P84 realizes `Action::Invoke` through the
metered door (BLOCKER B1 fixed) + feeds `observed_op_reveal` into `Engine::run`'s op-pass; P85
coordinator dispatch + scan-scoped shared reserved `DiscoveryBudget` + detect-surface fold-back; P86
net-free trio witness (production `OpenApiAdapter` over the real gated door → `Confirmed` via an
executed ≥2-of-3 probe, `calibrated_ops>0`) + FIT-02 ablation (delta attributable) + DISCOVER-11
two-axis honesty (only openapi leg Confirmed — graphql/ws honestly dropped); P87 SOAP full active leg
(destructive-gated `inject_proto_metered`); P88 AsyncAPI leg-split (http Confirmed-under-destructive,
ws-publish STRUCTURALLY never-Confirmed [F2], broker `Unavailable`, `ws_send_metered`); P89 gRPC-Web
observe-only `Degraded` (no synthesize ⇒ no protobuf body built/sent); P90 honest cross-format output +
safety + determinism + musl release. Default byte-unchanged (sha `a7753795…`, Cargo.lock empty across
v15 — zero new crate declarations; `discover` extended to the 6 proto-* families, pulling only the
already-vetted quick-xml/base64/serde_norway[/unsafe-libyaml-norway]); `--features discover` **615/0**;
both metered doors + send-monopoly fire under `discover,test-bypass`; musl static-PIE (default+discover)
ldd-clean; clippy 0 new. Independent security review **PASSED** (0 Critical/High/Medium/Low; 3 Info
accepted); MILESTONE-AUDIT-v15 = **PASS** (HIGH grounding). `debt=0`. Autonomous driver-loop. See
MILESTONES.md / MILESTONE-AUDIT-v15.md.

### Validated (v16.0 — Honest HTTP/2 transport + safe h2 detection, SHIPPED 2026-07-21)

**v16.0 (5 phases, 91–95; 11 requirements)** — all validated (H2-01/02/03 / H2DESYNC-01..04 / OUT-19 /
SEC / BUILD): HTTP/2 enabled on the ONE gated client (off-by-default `h2probe`; pure-Rust `h2 0.4`, NO
aws-lc; cfg-gated ALPN ⇒ default ClientHello byte-identical) + hidden-h2 discovery (`DiscoveryOnly`) +
h2→h1 downgrade fingerprint (`DiscoveryOnly`/`Degraded`) + rapid-reset resilience (`Degraded`,
destructive-gated) + honest `Unavailable` for the malformed smuggling + tunnelling suites (P91
feasibility spike = infeasible [FORK 1] → Branch B). h2probe graph adds exactly {fnv,h2,tokio-util};
default byte-unchanged (sha `a7753795…`); `--features h2probe` suite green; nm cfg-coverage 2/2;
banned-dep gate + inverse firing control PASS; send-monopoly fires under `h2probe,test-bypass`; clippy 0
new. Independent security review **PASSED** (0 Critical/High/Medium/Low; 3 Info accepted);
MILESTONE-AUDIT-v16 = **PASS** (HIGH grounding). `debt=0`. Autonomous driver-loop. See MILESTONES.md /
MILESTONE-AUDIT-v16.md.

### Validated (v17.0 — gRPC-Web descriptor lift, SHIPPED 2026-07-23)

**v17.0 (5 phases, 96–100; 12 requirements)** — all validated (GRPCWEB-05..12 / SEC-18 / OUT-19 /
BUILD-31/32): lifted the gRPC-Web adapter from observe-only `Degraded` to honest `Supported` by recovering
the protobuf message SCHEMA via read-safe gRPC server-reflection (grpc-web-text through a NEW
read-classified gated door `inject_proto_read`) + a `prost-reflect` runtime `DescriptorPool` decode (NO
protoc/prost-build/tonic) + a schema-aware detection oracle incl. a cross-tenant BOLA/IDOR witness (reusing
v5 `RelationTrials`). Off-by-default `proto-grpcweb-reflect` (prost family in that graph only) ⇒ default
`cargo tree` sha `a7753795…` byte-unchanged; `discover,proto-grpcweb-reflect` 666/0 (default 388/0);
`PROTOBUF_BANNED` intact; nm cfg-coverage 5/5; oracle FIRES end-to-end through the real Scan path. FORK 1 =
Option A (co-driver): reflection viable only vs grpc-go's permissive wrapper — spec-compliant grpc-web
(Envoy/grpcwebproxy) stays `Degraded` by construction (no native-h2 client, `no_smuggle` intact); decoded
field VALUES never enter evidence (SEC-02). Independent security review **PASSED** (0 Critical/High/
Medium/Low; 3 Info); MILESTONE-AUDIT-v17 = **PASS** (HIGH grounding). See MILESTONES.md.

### Validated (v18.0 — gRPC completion, SHIPPED 2026-07-23)

**v18.0 (6 phases, 101–106; 17 requirements)** — all validated (H2GRPC-01..04 / IMPORT-01..04 /
MUTATE-01..05 / OUT-20 / SEC-19 / BUILD-33/34): completed the gRPC story via three legs — native-h2 gRPC
server-reflection (reaching spec-compliant grpc-web over a DISCLOSED, machine-enforced second physical
egress OUTSIDE `src/detect/**`, via the gated `inject_h2_reflect` door, 10 MiB drain cap + 30s timeout),
`.proto`/FileDescriptorSet local-file import (`prost-reflect`, zero codegen), and destructive-gated
protobuf-body mutation/fuzzing (`inject_proto`, `PolicyBlocked` w/o `--allow-destructive`). Default sha
`a7753795…` byte-unchanged; `proto-h2-reflect` delta = exactly the 9-crate prost/h2 union; full default
`cargo test` 126 binaries green; `PROTOBUF_BANNED` intact; send-monopoly + `h2desync_no_smuggle` +
transport controls all FIRE under `test-bypass`. Independent security review = **gaps_found** (0
Critical/High; 1 Medium DoS + 1 Low) → **both RESOLVED** in a gap-closure pass (no open findings ≥ medium);
MILESTONE-AUDIT-v18 = **PASS** (HIGH grounding). Honest cuts: `.proto`-text import + NoSQLi (CWE-943)
deferred/CUT (no half-oracle shipped). See MILESTONES.md.

### Validated (v19.0 — Evolutionary undocumented-operation discovery, SHIPPED 2026-07-24)

**v19.0 (5 phases, 107–111; 10 requirements)** — all validated (UNDOC ×6 incl. 04a/04b split / SEC /
OUT-21 / BUILD-35/36): reused the shipped evolutionary GA (`src/evo/*` + v13/v15 discovery loop) to
actively SEARCH for undocumented REST ops/params/methods + GraphQL fields/args on the recovered
OpenAPI/REST + GraphQL surface — a new opt-in `--undoc-discovery` candidate/gene-source + a calibrated
Confirmed-only-on-differential-witness oracle + a `w_novel_ops` fitness term steering the EXISTING
populations (NOT a second engine; co-driver FORK-0 reuse-not-rebuild). Guessed candidates QUARANTINED
(non-canary bindings + `DiscoveryProvenance::Guessed` + executor guard) until the oracle Confirms; GraphQL
04a field-existence Confirmed for the first time via a suggestion-independent type-error differential;
confirmed-only fold-back into the crawl frontier + v2 detect surface. Off-by-default `discover` ⇒ default
dep-graph sha `a7753795…` unchanged; zero new `[dependencies]`; default 401/0, discover 684/0; ONE gated
chokepoint (send-monopoly green + fires under `test-bypass`); debt=0. Two co-driver-ratified honesty
deviations (D108-METHOD, D110-DOUBLE-CREDIT). Independent security review **PASSED** (no finding ≥ medium;
2 Info accepted); MILESTONE-AUDIT-v19 = **PASS** (HIGH grounding). Autonomous run. See MILESTONES.md /
MILESTONE-AUDIT-v19.md.

### Validated (v20.0 — Deep DOM-XSS: evolutionary taint, SPA reach & client-side gadget chains, SHIPPED 2026-07-25)

**v20.0 (7 phases, 112–118; 15 requirements)** — all validated (DOMFIT-01/02 · DOMSPA-01/02/03 ·
DOMSINK-01/02/03/04 · DOMTAINT-01/02 · OUT-22 · SEC-21 · BUILD-37/38): deepened the shipped Tier-5
chromiumoxide sidecar into deep client-side DOM-XSS detection (NO engine swap) across four axes — a
`w_dom` GA fitness term (base Firm-delta + separate per-candidate gadget sub-term) closing the
v4-deferred detection↔fitness loop; SPA/shadow reach (pushState/hashchange routing merged through the
single scope gate, open shadow-DOM sinks, event-driven settle, per-sequence incognito isolation);
broadened native sinks + nm-enrolled `DOM_XSS_TAINT_SOURCES` + Trusted-Types downgrade; DOM-clobbering +
prototype-pollution gadget oracles (per-candidate execution-gated Firm decoupled from the per-run stamp,
✎RT-B1); and higher-fidelity taint (char/substring provenance via a NON-LEAKING `WireTaintMarker.anchor`
+ sanitizer-bypass witnesses). Off-by-default `dom-xss` (dep-free) ⇒ DEFAULT dep-graph sha `a7753795…`
byte-unchanged, Cargo.lock empty, zero new crate any graph; still chromiumoxide (the sidecar remains the
ONLY self-containment breaker). default 414/0, dom-xss 424/0; every real-Chrome test `#[cfg(sidecar)]` +
`#[ignore]` (executed green on Chrome 150); debt=0. Independent security review **PASSED** (F-01 resolved
at close); MILESTONE-AUDIT-v20 = **PASS** (HIGH grounding). Autonomous driver-loop. See MILESTONES.md /
MILESTONE-AUDIT-v20.md.

## Key Decisions

| Decision | Rationale | Outcome |
|---|---|---|
| Greenfield Rust rewrite, POC = reference only | POC is a non-reproducible research artifact; we borrow ideas, not code | Accepted |
| v1.0 = crawler + auth + tiered analysis (HTTP→static-JS→QuickJS) + attack-surface output; detection deferred | Risk-first: the scanner is worthless without a crawler that reaches the surface | Accepted |
| Single static musl binary, rustls | Deployability + the user's headline constraint; avoids OpenSSL/C-lib coupling | Accepted |
| Rendering is a cost-graduated ladder ending in bounded QuickJS, not a headless browser | Headless Chrome is slow/memory-hungry and breaks single-binary; QuickJS runs bounded JS logic and links statically. Full browser (Servo/WebKit) deferred to Tier 5/v2 | Accepted |
| Tier-5 real-DOM tier = a lazy WPE WebKit (JavaScriptCore) *or* Servo out-of-process worker | QuickJS (Tier-4) is a bounded logic engine and can't render a real DOM / SPA (React/Vue/Angular); a real browser engine is required. WPE (headless embedded WebKit, no GTK) or Servo, run as a reusable-ephemeral-page sidecar so the default binary stays single+static. Engine choice = design-fork; also the DOM-XSS taint substrate | **Deferred to v3** (was slated v2) — recorded; pairs with the v3 DOM-XSS detector |
| Support all 5 auth mechanisms in v1 | Auth was the user's explicit headline requirement; auth surface is the whole point | Accepted |
| v2.0 = independent v1 security review (first, gating) + active reflected/stored XSS + IDOR detection on the existing surface; DOM-XSS/Tier-5/evo-search deferred to v3 | Risk-first close-out of the deferred review before untrusted-target use; detection stays single-static-binary by covering only server-observable contexts (no live DOM) | Accepted |
| v3.0 = paper-grounded evolutionary crawl (NDSS 2025 EvoCrawl); hybrid substrate — single-static default + opt-in Tier-5 browser sidecar; black-box fitness proxies only | "Stay close to the paper," but the paper is intrinsically browser+grey-box (TestCafe/rrweb/DB-binlog/coverage-agent); the hybrid keeps the deployability guarantee by default while making the faithful DOM search available via an opt-in sidecar; black-box fitness keeps it a general-purpose scanner (no target instrumentation) | Accepted (v3.0 kickoff 2026-07-15, co-driver design-fork resolution) |
| v4.0 = burn down the v4 backlog: redb resumable frontier (opt-in) + cross-object IDOR (object-enumeration BOLA) + file-upload/multipart interaction + full live-DOM XSS taint (sidecar) | Extends each v3 subsystem at its known limitation: crawl gains durability, IDOR gains sibling-object enumeration (v2 is same-object only), the evo/send harness gains a multipart send path (restores the paper's w3 reward), the Tier-5 sidecar gains real taint. Single-static-musl default + black-box discipline both held; grey-box lab fitness stays deferred | Accepted (v4.0 kickoff 2026-07-16, co-driver) |
| **North-star:** unified evolutionary DAST platform (`docs/ideal_modern_dast_architecture_unified_evolutionary_v3.md`) adopted as *directional* vision, NOT as-written conformance | 3 converging independent red-teams (`docs/ideal_modern_dast_architecture_REVIEW.md`): the spine (evolutionary reconstruction, relational authz §13, family oracles, coverage honesty) is right and mostly already shipped, but as-written it silently requires the browser (breaks single-static-musl), leaves "all DAST vulns" unearned, and mandates a 21-crate data-plane rewrite. Adopt incrementally under 8 guardrails; grow vuln coverage per-class; IDOR/BOLA = first campaign family, not the center | Accepted (2026-07-16, co-driver) — governs v5+ trajectory |
| v6.0 = protocol reconstruction: uniform `ProtocolAdapter` contract (§9.2) + OpenAPI/REST recovery (§9.4) + GraphQL recovery (§9.5) + WebSocket adapter + honest capability registry (§9.3); typed dependency edges grown finding-gated | Next capability-dependency increment on the north-star trajectory (v3 evo + v5 model): the crawler can now reach relational/state surface but is blind to API/WS surface a modern app exposes. Adapters are feature-gated so the single-static-musl default is byte-unchanged; "no adapter bypasses the universal execution service" folds directly into the send-monopoly guardrail; honest capability status folds into the coverage guardrail. gRPC/AsyncAPI/hypergraph deferred until earned | Accepted (v6.0 kickoff 2026-07-17, co-driver) |
| v7.0 = injection oracle suite: per-class black-box oracles (SSTI / open-redirect / path-traversal-LFI / SQLi error+boolean / NoSQLi / header-host / reflected-cmdi) over the v6-recovered protocol surface; blind/OOB deferred to v8 | First detection-breadth increment since v2 (XSS/IDOR). Each family ships only with a real in-band oracle + honest coverage status; reuses the v2 detect engine + send-monopoly harness so the single-static-musl default stays byte-unchanged; deterministic/differential/reflection oracles only keeps the FP contract honest before OAST (v8) unlocks blind/OOB | Accepted (v7.0 kickoff 2026-07-17, co-driver) — north-star §v7 |
| v8.0 = OAST & blind/out-of-band injection: opt-in collaborator (external interactsh/Burp-compatible client default + feature-gated built-in listener) unlocking time-based blind SQLi/cmdi, OOB blind SQLi/cmdi, SSRF, OOB XXE, RFI | Completes the injection story v7 deferred BY NAME; the product's first OOB capability. Kept opt-in/feature-gated so the single-static-musl default stays byte-unchanged and deployable (the collaborator is the only component that reaches outside, like the Tier-5 sidecar); every OOB send still executes through the one harness chokepoint; each family ships only with a real oracle + honest coverage + a firing negative control | Accepted (v8.0 kickoff 2026-07-18, co-driver) — north-star §v8 |
| v9.0 = auth & session-integrity vulnerability families: black-box oracles for JWT abuse / OAuth2-flow abuse / session fixation / CSRF / CORS misconfig / mass-assignment over the v6 protocol surface, reusing the v2 detect engine + v5 relational identities | Next detection-breadth increment after v7 (in-band injection) + v8 (blind/OOB) — closes the auth/session family v8 deferred BY NAME. Each family ships only with a real black-box oracle + honest coverage + a firing negative control; new detection code feature-gated with zero new crates in the default graph so the single-static-musl default stays byte-unchanged; mass-assignment reuses the v5 userC-triad enforcement-witness honesty (no High without proof the field was effective) | Accepted (v9.0 kickoff 2026-07-18, co-driver) — north-star §v9 |
| v10.0 = new protocol families: SOAP/WSDL + gRPC-Web + AsyncAPI as feature-gated `ProtocolAdapter`s over the v6 contract | Next capability/reach increment on the north-star trajectory — the crawler reached relational/state (v5), API/WS (v6), and grew injection (v7/v8) + auth/session (v9) detection, but is blind to enterprise SOAP, modern gRPC-Web, and event-driven (AsyncAPI) surface. Each family is one adapter on the shipped §9.2 contract behind its own off-by-default `proto-*` feature (at most one new optional pure-Rust banned-class-clean crate each) so the single-static-musl default is byte-unchanged; all I/O through the one gated Harness (no parallel client); honest per-binding coverage (protobuf-without-descriptor + broker transports `Degraded`/`Unavailable`, never faked); the scanner's own untrusted-XML parse is XXE-safe. gRPC-over-HTTP/2 + mutation-fuzzing deferred | Accepted (v10.0 kickoff 2026-07-18, co-driver) — north-star §protocol-families |
| **Planned milestone — evolutionary protocol reconstruction** (not v7) | Audit finding (co-driver, 2026-07-17): v6's spec-free/introspection-free API recovery is **deterministic evidence-fusion + bounded probing** (`openapi.rs`/`graphql.rs::recover_from_surface`, `probe_fallback`), NOT the evolutionary search algorithm — which was correct per v6's OPENAPI-02/GRAPHQL-02 + the north-star's evidence-fusion framing for API recovery (the evo engine reconstructs STATE/sequences, shipped v3). GA-driven API/schema **operation discovery** (north-star §8 cooperative loop, evolved candidate ops/fields ↔ protocol recovery) is a genuine deferred capability | Scoped as a planned future milestone (ROADMAP trajectory table); NOT part of v7 injection suite |
| v11.0 = typed-invariant business-logic detection: black-box oracles for numeric-bounds / non-negative money/quantity / enum-role-gated / cross-field invariants over the shipped + recovered protocol surface, reusing the v2 detect engine + one gated Harness + v5 identities | Next detection-depth increment — business-logic is the least-automatable class (CWE-840 mapping-prohibited; OWASP WSTG-BUSL manual), but typed invariants are the one subclass with an app-independent oracle shape ("a value the API's own contract forbids was accepted"). Sourcing honesty: Declared \| SpecDerived ONLY — trace-inferred/Daikon-style invariants are an explicit anti-feature (type-level guard). Acceptance-only ⇒ Tentative/Degraded; Firm deferred to v11.x. Feature-composition only (zero new crate); default byte-unchanged | Accepted (v11.0 kickoff 2026-07-20, co-driver) — scoped to typed invariants only (workflow bypass / source-to-sink / race-TOCTOU OUT) |
| v14.0 = race / TOCTOU business-logic detection: naive-concurrent-burst (HTTP/1.1) black-box oracles for limit-overrun (CWE-367) + duplicate-resource (CWE-362) over the shipped + recovered surface, through the ONE gated Harness, reusing the v2 detect engine + v5 identities + v8 statistical discipline | Completes the business-logic cluster (v11 typed-invariant + v12 workflow/source-sink → v14 race, the hardest/last oracle). Structurally capped: HTTP/2 single-packet is banned (no h2, reqwest has no HTTP/2) and last-byte-sync is rejected (needs a raw-socket egress that breaks the one-chokepoint invariant) ⇒ naive burst via join_all through the existing gate, reliable only for coarse multi-ms races; tight/sub-ms/multi-endpoint honestly Degraded. Off-by-default `race = ["inject"]` (zero new crates) ⇒ default byte-unchanged; the concurrency proof is a logical rendezvous fixture (never wall-clock); destructive ⇒ `--allow-destructive` (PolicyBlocked else) | Accepted (v14.0 kickoff 2026-07-21, co-driver) — north-star business-logic cluster complete |
| v15.0 = evolutionary discovery: runtime loop closure + protocol-family parity. FIRST wire v13's dormant active-discovery loop (realize `Action::Invoke` + feed `observed_op_reveal` + coordinator dispatch), proven end-to-end on the openapi/graphql/ws trio (`calibrated_ops>0` in a real scan); THEN bring SOAP/gRPC-Web/AsyncAPI to parity on it | Requirements-interrogator (code-verified) found v13 shipped the discovery MACHINERY + static recovery + unit tests but never wired the active loop into a scan — `default_executor.rs:594 Action::Invoke => {}`, `observed_op_reveal` never overridden in src, `calibrated_ops` hardcoded 0, `crawl.rs` has no dispatch ⇒ `w_discover` moot at runtime for ALL families. 'Parity' can't extend a loop that doesn't run. Ceilings: gRPC-Web synthesis `Degraded` (no descriptor; protobuf banned); AsyncAPI ws-publish unconfirmable (fire-and-forget, no echo) + broker `Unavailable`; SOAP/AsyncAPI-http active leg destructive-gated. Extends off-by-default `discover` (zero new crate declaration; default byte-unchanged; discover graph gains 3 already-vetted v10 crates) | Accepted (v15.0 kickoff 2026-07-21, co-driver ruling FORK 0 on interrogator BLOCKER F1) |
| v16.0 = honest HTTP/2 transport + safe h2 detection: enable reqwest `http2` on the ONE gated client (off-by-default `h2probe`; pure-Rust `h2 0.4`, NO aws-lc; cfg-gated ALPN so the default ClientHello is byte-identical) + hidden-h2 discovery (`Supported`) + h2→h1 downgrade fingerprint (`DiscoveryOnly`/`Degraded`) + a P0-gated self-referential tunnelling oracle | 4-dim research (HIGH, source-verified) found the named malformed-frame desync suite (h2.CL/h2.TE/CONTINUATION-flood/rapid-reset) INFEASIBLE/unsafe through the spec-compliant reqwest→hyper→h2 client (`h2 check_headers` hard-rejects transfer-encoding; `http` rejects CRLF/colon; pseudo-headers derived; reqwest derives content-length) — a raw codec = a banned 2nd egress = the exact single-chokepoint wall v14 hit. Malformed suite ships `Unavailable` by construction (never fake `Supported`); tunnelling oracle P0-gated (Phase-91 net-free feasibility spike decides `Firm`-if-reproduced vs `Unavailable`); rapid-reset = bounded resilience `Degraded` / vuln-confirm `Unavailable`. Every DANGEROUS oracle safe-by-construction. Default binary byte-unchanged (h2 added ONLY in the h2probe graph) | Accepted (v16.0 kickoff 2026-07-21, co-driver FORK 0) |
| v17.0 = gRPC-Web descriptor lift: recover the protobuf message SCHEMA via gRPC server-reflection (read-safe, over grpc-web-text through the ONE gated door — NOT native-h2) + a pure-Rust `prost-reflect` runtime decode (NO protoc/prost-build/tonic) + a schema-aware detection oracle to an honest `Supported` | The real gRPC-Web ceiling is DESCRIPTOR-OPACITY, not the dep ban (v10 FORK). v16's HTTP/2 transport unblocked it. 4-agent intake reshaped the naive "decode ⇒ Supported" premise: interrogator F1 (BLOCKER) found gRPC-Web is deliberately observe-only (GRPCWEB-04 forbids adapter sends; no synthesize; POST destructive-gated) ⇒ decode alone changes nothing. Co-driver chose "detection/Supported": add a destructive-gated exercise path + a real oracle + firing negative control, revise GRPCWEB-04. Transport resolved conservatively to grpc-web-text through the existing gated door (native-h2 raw client is banned by the no_smuggle scan); P96 feasibility spike gates the milestone, and a failed transport leg forces the native-h2 fork back to the co-driver [FORK 1]. prost/prost-reflect land ONLY in a new `proto-grpcweb-reflect` graph (default byte-unchanged) | Accepted (v17.0 kickoff 2026-07-23, co-driver) — north-star §9.3 honesty; backlog "gRPC-Web ceiling revisit" |
| v18.0 = gRPC completion (3 legs): native-h2 gRPC server-reflection (reach spec-compliant grpc-web via a tonic-free `h2` client, single-request-half-close, feasibility-spike-gated with Branch-B fallback) + `.proto`/FileDescriptorSet local-file import (`prost-reflect`, zero codegen) + destructive-gated protobuf-body mutation/fuzzing (`DynamicMessage`, firing oracles) | Completes the v17 gRPC backlog. Co-driver LOCKED all three legs; native-h2 is spike-gated with an honest-`Degraded` fallback (v16-P91 Branch-B discipline). Load-bearing fork: native-h2 needs `h2::client`/`SendStream` which `no_smuggle` bans across `src/detect/**` ⇒ the client lives OUTSIDE that tree (`src/transport/h2grpc.rs`), reached only via a new gated harness door — invariant holds literally, disclosed cost = a 2nd physical egress socket (machine-enforced via extended send-monopoly coverage + caller-scope control). Red-team RESHAPE: the §9.3 STATIC table is stateless (golden bans `import != Supported`) ⇒ honest lift is the RUNTIME per-endpoint/per-family axis (v17 GRPCWEB-12 pattern), not a static-row flip. Legs 2/3 zero-new-crate; default byte-unchanged. Intake research + requirements-interrogation (GO-WITH-FOLDS) + roadmap-red-team (RESHAPE-NEEDED, narrow) all folded. 17 reqs / 6 phases (101–106). Kickoff 2026-07-23 |
| v19.0 = evolutionary undocumented-operation discovery: REUSE the shipped GA engine (`src/evo/*` + v13/v15 discovery loop) to actively SEARCH for undocumented operations/parameters/schema-fields on the recovered OpenAPI/REST + GraphQL surface — a new candidate/gene-source + `w_discover`-class fitness term + a Confirmed-only-on-differential-witness oracle steering the EXISTING populations; NOT a second search engine | North-star §8 GA ↔ protocol-recovery cooperative op-discovery, the post-v6 audit's still-open item: v6 API recovery is deterministic evidence-fusion + bounded probing, v15 wired the runtime dispatch loop but discovery is over KNOWN (spec/introspection) ops — the GA never searched for UNDOCUMENTED surface. Co-driver LOCK (FORK 0): reuse-not-rebuild; scope OpenAPI/REST + GraphQL only (GraphQL field-name binding, v15's drop reason, revisited); honest ceiling `Confirmed` only on an executed differential witness; default binary byte-unchanged; ONE gated chokepoint on the reserved DiscoveryBudget; black-box/read-safe. Intake research + requirements-interrogation + roadmap-red-team pending |

## Context

- **Regime:** brownfield (Rust); a real, shipped codebase in `src/` (≈27 modules incl. `detect/` + `evo/`; 221 default / 233 jstier4_qjs tests as of v3.0 close). The POC remains idea-reference only. The codebase-archaeologist is active.
- **Reference:** `.planning/reference/evocrawl-poc/` — the SMTC-grounded map of the original EvoCrawl (what its crawl engine, auth, feedback loop, and detectors actually do). Mine it for *ideas* (fitness signals, IDOR triad diffing, form/input exercising, per-app login) and for *anti-patterns to avoid* (no dep pinning, hardcoded env, silent-failure orchestration — see its LANDMINES.md).
- **North-star architecture:** `docs/ideal_modern_dast_architecture_unified_evolutionary_v3.md` (vision) + `docs/ideal_modern_dast_architecture_REVIEW.md` (architect review + adopt/defer guardrails) + `.planning/architecture-review/` (3 red-team passes). v4.0 is the first increment; the post-v4 trajectory is sketched in ROADMAP.md. Guardrails: browser/OAST/persistence stay opt-in; send-monopoly stays one chokepoint; every vuln family ships only with a real black-box oracle + honest coverage status; the unified model grows one primitive at a time (no big-bang rewrite); over-engineering deferred until a finding earns it.
- **Config:** interactive mode, standard granularity, full quality gates (research + plan-check + verifier), planning docs committed. `.planning/config.json`.
- **Substrate note:** SMTC first-classes Rust; daemon up. LSP semantic layer was cold through v3 — re-probe at phase-execution start and cap cert tiers at Structural if still cold (cargo build/test/clippy is authoritative for Rust).

## Evolution

Evolves at phase transitions and milestone boundaries.

**After each phase transition:** requirements validated → move to Validated with phase ref;
invalidated → Out of Scope with reason; new ones → Active; decisions → Key Decisions;
"What This Is" drifted → update.

**After each milestone:** full review; Core Value still right?; audit Out of Scope; update Context.

---
*Last updated: 2026-07-25 — v21.0 (Secret / credential exposure detection) KICKOFF. Co-driver scope LOCK (FORK 0): PASSIVE / read-only — scan already-fetched served responses (JS bundles via Tier-2 oxc, inline scripts, JSON/config bodies) for exposed provider secrets, cloud creds, private keys, hardcoded endpoints; ZERO new egress (one gated Harness untouched). Provider-signature detectors (structural validators ⇒ Firm) + entropy heuristic (⇒ Tentative) + SEC-02 redacted-fingerprint honesty (reuse race/redact.rs) + honest §9.3 coverage. Off-by-default `secretscan` ⇒ DEFAULT dep-graph sha `a7753795…` + binary byte-unchanged + nm cfg-coverage + zero new default-graph crate. Anti-features: active provider-API validation, git-history scanning, rotation/remediation. v20.0 moved to Validated. Research-first selected. Phases number from 119.*
