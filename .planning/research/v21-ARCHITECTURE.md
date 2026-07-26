# Architecture Research

**Domain:** Passive secret / credential-exposure detection integrated into a shipped Rust DAST crawler (EvoCrawl v21.0)
**Researched:** 2026-07-26
**Confidence:** HIGH — every integration claim below cites a module/symbol read directly from `src/` at HEAD.

> Scope: how the NEW **passive** secret-scan family plugs into EvoCrawl's *shipped* architecture. This is
> not a from-scratch design — it maps the family onto the existing `Detector` trait, the ladder, the
> redaction primitive, the §9.3 honesty lattice, the output layer, and the feature-gating gates. All four
> LOCKED invariants (passive/no-egress, default byte-unchanged, SEC-02 no-secret-in-evidence, honest
> vocabulary) are reconciled against real code.

---

## The one load-bearing architectural finding (read this first)

**The frozen `AttackSurface` handed to the scan does NOT retain response bodies.** This is THE fact that
shapes the whole family.

- `report::AttackSurface` (`src/report.rs:311-385`) carries `pages: Vec<PageEntry>`, `forms`, `endpoints`,
  `discovered_endpoints`, and feature-gated protocol/invariant carriers — but **no body**.
- `report::PageEntry` (`src/report.rs:22-30`) is exactly `{ url, status, auth_state }`. No content.
- In the crawl worker, the fetched body is bounded to `MAX_BODY_BYTES` (10 MiB, `src/crawl.rs:57`), wrapped
  into `ladder::ResponseCtx { url, status, content_type, body }` (`src/ladder.rs:28-37`), handed to
  `ladder.run(&rctx)` inside `tokio::task::spawn_blocking` (`src/crawl.rs:1760-1785`), and the outcome is
  destructured to `(links, forms, endpoints[, ws])` — **the body string is dropped when `rctx` goes out of
  scope.** Inline `<script>` JS lives on `ladder::Discovered.scripts: Vec<JsChunk>` (`src/ladder.rs:139`),
  documented as "inter-tier scratch (Tier 1 fills it, Tier 2 drains it) and is **never serialized**".

**Consequence:** a secret scanner that runs as a post-crawl `Detector` (the scope-locked plug point) has
*nothing to scan* unless served content is deliberately retained. So v21 MUST add one new capability the
prior families never needed — **feature-gated content retention** — and everything else reuses shipped
machinery. Every prior detect family re-fetched through the harness (`xss.rs::stored_pass` re-observes via
`harness.observe`, `src/detect/xss.rs:170-183`); v21 CANNOT do that (no egress), so retention is the pivot.

---

## Standard Architecture

### System Overview (v21 additions overlaid on the shipped pipeline)

```
┌──────────────────────────────────────────────────────────────────────────┐
│ CRAWL ENGINE  (src/crawl.rs)                                               │
│   worker fetch → bounded body (MAX_BODY_BYTES) → ResponseCtx               │
│        │                                                                    │
│        ├─► Ladder (src/ladder.rs) ── Tier1 HTML ─ Tier2 oxc JS ─ Tier3/4   │
│        │        └ Discovered.scripts (JS chunks) ─┐                         │
│        │                                          │                         │
│   [NEW #[cfg(secretscan)]] ─────────────────────┐│                         │
│        └─► RETAIN served content ───────────────►│▼  (body kept in-memory) │
│              (JS bundle text, inline scripts,    RetainedContent           │
│               JSON/config bodies) + classify     (skip-serialized: SEC-02) │
├──────────────────────────────────────────────────────────────────────────┤
│ SURFACE  (src/report.rs::AttackSurface)                                     │
│   pages/forms/endpoints  +  [NEW #[cfg(secretscan)] retained_content]      │
├──────────────────────────────────────────────────────────────────────────┤
│ SCAN  (src/detect/mod.rs::run_scan)  — the plug point                       │
│   DetectorRegistry ── XssDetector ── IdorDetector ── …                     │
│                    └─ [NEW] SecretScanDetector : Detector                   │
│                          candidates(&surface)  → content-bearing Candidates│
│                          run(candidate, _harness)  ── NEVER touches harness│
│                             ├ provider-signature match (regex, default dep) │
│                             ├ structural validator (checksum) → Firm        │
│                             ├ Shannon-entropy heuristic       → Tentative   │
│                             └ redact_evidence(...) → redacted fingerprint   │
├──────────────────────────────────────────────────────────────────────────┤
│ EVIDENCE / HONESTY                                                          │
│   race/redact.rs (extended)   §9.3 CapabilityStatus (widened cfg)          │
├──────────────────────────────────────────────────────────────────────────┤
│ OUTPUT  (src/report.rs / src/detect/sarif.rs)                               │
│   Finding{kind:"secret: exposed", cwe:798/312/200} → JSON / NDJSON / SARIF  │
│   + [NEW] secret_coverage rows (mirrors family_coverage)                    │
└──────────────────────────────────────────────────────────────────────────┘
```

### Component Responsibilities

| Component | Responsibility | Shipped anchor / new-vs-modified |
| --- | --- | --- |
| `Detector` trait | The plug point: `name()`, `candidates(&surface)`, `run(candidate, harness)` | `src/detect/mod.rs:142-176` — **reused as-is** |
| `DetectorRegistry` | Ordered, `--scan`-filterable detector list | `src/detect/mod.rs:181-212`, registered in `src/main.rs:944-1231` — **reused** |
| `run_scan` | Drives `candidates()` then per-candidate `run()`, collects `Finding`s + coverage | `src/detect/mod.rs:438-525` — **byte-identical** (secretscan needs no new state through it) |
| Content retention | Keep served bodies + JS in memory for passive scan | `src/crawl.rs` worker + `AttackSurface` — **NEW, feature-gated** |
| oxc string/assignment extraction | Harvest JS string literals + assignment RHS as candidate sources | `src/jsanalyze.rs` `UrlVisitor`/`Visit` (`:124-232`) — **extended (new visitor arm)** |
| `SecretScanDetector` | Provider-signature + entropy analysis over retained content; emits findings | `src/detect/secretscan/` — **NEW module tree** |
| `redact_evidence` | Redact any secret bytes to a fingerprint before evidence | `src/detect/race/redact.rs:49-55` — **reused + extended** |
| §9.3 `CapabilityStatus` | Honest per-class coverage vocabulary | `src/capability.rs:28-45` — **reused; gate widened** |
| Output layer | Render `secret: exposed` findings + coverage across 3 formats | `src/report.rs` / `src/detect/sarif.rs` — **extended (additive, gated)** |
| Feature gates | Keep default binary byte-unchanged | `Cargo.toml` features + `tests/*_cfg_coverage.rs` + `scripts/banned-dep-gate.sh` — **new `secretscan` clauses** |

---

## Reconciling the passive (no-send) family with the `Detector` trait

The `Detector` trait (`src/detect/mod.rs:142-176`) is send-oracle-shaped: `run()` receives a `&Harness` and
its doc says *"Detectors MUST NOT issue HTTP requests directly; they MUST go through `harness.inject()`"*
(`:151-152`). A passive scanner emits findings **without any send**. The reconciliation:

- **The trait already permits a no-send `run()`.** Nothing forces a detector to *call* the harness — the
  contract only forbids bypassing it *when sending*. `SecretScanDetector::run()` simply ignores its
  `harness: &Harness` argument (bind it `_harness`) and does pure CPU analysis on data carried by the
  `Candidate`. This is strictly *weaker* than the shipped contract, so it cannot violate the send monopoly.
- **The send-monopoly SMTC/text gate is satisfied by construction.** `tests/sec_regression.rs` recursively
  scans `src/detect/**` for `reqwest`/`.send()`/`.execute()` tokens (the "review03" scan referenced in
  `src/detect/xss.rs:3-6`). `src/detect/secretscan/**` will contain **zero** egress tokens — the family
  literally has no network code — so the monopoly holds trivially, and the grandchild firing control
  `_secretscan_bypass_direct_send` (mirroring `authvuln`/`bizlogic`/`multistep` controls) still ships under
  `test-bypass` for parity/non-vacuity.
- **Minimal trait surface needed:** `name()` + `candidates()` + `run()`. Optionally a coverage hook (see
  §9.3 below). NO `coverage()` (that is the v5 relational-authz axis) and NO change to the `run()` signature.
- **How content reaches `run()`:** two shipped-idiomatic options — both keep the trait unchanged.
  - **(a) A feature-gated `Locus` variant** carrying the content, exactly how every prior family added its
    own gated variant: `Locus::JsonBody` (`proto`), `Locus::Header` (`inject`), `Locus::XmlBody` (`oast`),
    `Locus::ProtoBody` (`proto-soap`/`proto-grpcweb`) — all `#[cfg]`-gated in `src/detect/candidate.rs:31-65`.
    v21 adds `#[cfg(feature="secretscan")] Locus::RetainedBody { content, content_type, source_kind, origin }`
    plus its `Locus::key()` arm (`src/detect/candidate.rs:68-100`). `candidates()` yields one candidate per
    retained blob (or per extracted JS-literal batch); `run()` reads `candidate.locus` and never sends.
  - **(b) A secretscan-internal candidate carrier** built by the detector's own `candidates()` from the
    retained field, avoiding a shared-enum edit. Cleaner blast radius (see [RT] note below), but diverges
    from the "one shared `Candidate`" convention. **Recommendation: (a)** — it matches the established
    per-family gated-variant pattern and keeps the extractor/report code uniform.

**Net:** the passive family is a *legal, weaker* `Detector`. No trait change; the plug point is reused verbatim.

---

## Where served content + JS AST are reachable (the data-source trace)

Three source classes, three reach mechanisms:

1. **External JS bundles (`.js`/`.mjs`)** — a fetched response with `ResponseCtx::is_javascript()` true
   (`src/ladder.rs:41-48`). Body is the JS source. Tier-2 (`jsanalyze::StaticJsTier`, `src/jsanalyze.rs:40`,
   default feature `jstier2`) already parses it into an **oxc AST** and walks it with `UrlVisitor`
   (`src/jsanalyze.rs:124-232`). Today it collects only URL-shaped string/template literals + request-call
   URLs. **v21 extends the AST walk** to also emit *all* string literals + assignment RHS values as candidate
   secret sources (a sibling visitor arm or an additive collector on `UrlVisitor`), gated `secretscan`. This
   is the "reuse Tier-2 oxc string/assignment extraction" the scope LOCK calls for — structural extraction,
   not regexing raw JS. The degraded/`jstier2_ts` tree-sitter path (`src/jsanalyze.rs:329-448`) is the
   fallback for unparseable/minified bundles and can mirror the literal harvest.
2. **Inline `<script>` bodies** — Tier 1 harvests them onto `Discovered.scripts` as `JsChunk{source,origin}`
   (`src/ladder.rs:120-126`, `push_script` `:167-170`). Same oxc harvest applies once retained.
3. **JSON / config / plain response bodies** — non-HTML/non-JS bodies (`is_html()`/`is_javascript()` both
   false) are today "recorded as terminal fetches" with **no body kept** (`src/crawl.rs:1705-1707`). For
   these there is no AST; the retained raw body string is scanned directly by signature+entropy.

**Is there an existing extracted-content structure to hook?** No — `Discovered.scripts` is transient scratch
drained by Tier 2 and never serialized, and `ResponseCtx.body` dies after `ladder.run`. So **content
retention must be threaded** (the load-bearing finding). The retention is deliberately narrow and gated:

- Add `#[cfg(feature="secretscan")] pub retained_content: Vec<RetainedResponse>` to `AttackSurface`
  (`src/report.rs:311-385`), following the exact idiom of the other gated carriers there
  (`#[cfg(feature="proto")] rest_operations`, `#[cfg(feature="multistep")] declared_flows`, etc.) — but with
  **`#[serde(skip)]`, NOT `skip_serializing_if`**: the raw served body must **never be written to the output
  file** (SEC-02 hygiene — the surface JSON is persisted; a retained secret-bearing body on disk is exactly
  what SEC-02 forbids). It lives only in-memory between crawl and scan.
- Populate it in the crawl worker where the body is still live (`src/crawl.rs:1760-1785`), under
  `#[cfg(feature="secretscan")]`, capturing `{url, content_type, source_kind, body-or-extracted-literals}`.
  `RetainedResponse` classifies `source_kind ∈ {ExternalBundle, InlineScript, ApiJson, ConfigBody}` — this is
  the "classify location (external bundle vs inline vs API response)" the scope requires.

---

## Evidence + honesty integration

### Redaction (SEC-02, the HARD gate)

`src/detect/race/redact.rs` is the reuse target and it is a near-perfect fit:
- `redact_evidence(body: &str) -> String` (`:49-55`) is *"Net-free, pure, deterministic"* and already scrubs
  the credential families v21 cares about — `SENSITIVE_KEYS` covers session/token/csrf/auth/password/secret/
  api-key/cookie (`:21-45`), plus `scrub_bearer` (`:127-157`) and `scrub_emails` (`:159-170`), bounded to
  `EVIDENCE_MAX = 200` chars (`:19`) with placeholder `REDACTED` (`:16`).
- **Extension needed:** the v21 secret classes not yet covered by the key/bearer/email families — provider
  token *shapes* that appear as bare literals (AWS `AKIA…`, GitHub `ghp_…`, Slack `xox…`, Stripe `sk_live_…`,
  Google `AIza…`, PEM `-----BEGIN … PRIVATE KEY-----` blocks, JWTs). Add a `redact_secret(matched: &str) ->
  fingerprint` helper (same module) that emits a **redacted fingerprint** — e.g. `provider-class + length +
  first/last N chars masked + a one-way FNV digest of the value` — reusing the FNV-1a already in
  `src/detect/sarif.rs:47-56` for a non-reversible anchor (mirrors the v20 `WireTaintMarker.anchor` design:
  offset+length+one-way digest, *never the bytes* — MILESTONE-AUDIT-v20 DOMTAINT-01).
- **The invariant, restated in code terms:** the captured secret VALUE must never reach `Finding.evidence`,
  `Finding.payload`, `Finding.request.body`, or any `tracing` log. Concretely:
  - `Finding.payload = ""` (passive — nothing was sent; there is no payload).
  - `Finding.evidence = "<provider-class> in <source_kind> at <url> — <redacted fingerprint>"` — our-side
    facts (class, location, URL we fetched) + fingerprint only.
  - `Finding.request = ReproducibleRequest::build("GET", serving_url, our_headers, None)`
    (`src/detect/findings.rs:83-98`) — `body: None` (never echo the served body); the constructor already
    redacts sensitive request headers (`:51-62`).
  - **Mandatory firing negative control** (per-class): a test that feeds a body containing a real-shaped
    secret and asserts the serialized `ScanReport` contains the fingerprint but **not** the secret bytes —
    and that a *deliberately un-redacted* path WOULD leak (proving the control is non-vacuous), mirroring the
    v14 `redact.rs` tests (`src/detect/race/redact.rs:227-281`) and v15 `…redact_captured_secrets`.

### Finding kind + CWE flow through the output layer

`Finding` (`src/detect/findings.rs:118-137`) is already generic: `kind: String` (free), `cwe: Option<u32>`,
`severity`, `confidence` (`Firm`/`Tentative`, `:16-21`), `evidence`, `payload`, `request`. No struct change
needed. v21 emits:
- `kind: "secret: exposed"` (colon-suffixed kind, matching the shipped `xss: taint` convention).
- `cwe: Some(798)` hardcoded-credentials (primary), or `312` cleartext-storage / `200` exposure per subclass
  — chosen per finding, honestly (a provider key in a bundle = 798; a hardcoded internal endpoint = 200).
- `confidence: Firm` iff a structural validator (prefix+length+checksum) passed; `Tentative` for the entropy
  heuristic — the honesty spine (see below).

Rendering is automatic and additive:
- **JSON / NDJSON** — `AttackSurface`/`ScanReport` serialize via serde (`src/report.rs`,
  `src/detect/mod.rs:227-290`); a new `kind` needs no code. NDJSON per-finding rows already flow through
  `report.rs`'s emitter.
- **SARIF 2.1.0** — `to_sarif` (`src/detect/sarif.rs:166-296`) builds rules deduped by `finding.kind`
  (`rule_for` `:64-77`) and one `result` per finding (`result_for` `:80-102`); `cwe_help_uri`
  (`:43-45`) already turns `cwe: Some(798)` into the MITRE URL, and `confidence_str` (`:35-40`) renders
  `firm|tentative`. A `secret: exposed` finding renders with **zero SARIF code change** — it is data-driven.
  (Only if a bespoke `security-severity` score is wanted would `security_severity`/`sarif_level`
  (`:14-32`) need a case — otherwise it inherits the severity mapping.)

### §9.3 coverage row (the honest-vocabulary render)

The §9.3 lattice is `CapabilityStatus` (`src/capability.rs:28-45`), and the render pattern is the manual
snake_case serde used by `FamilyCoverage` (`src/detect/inject/coverage.rs:17-76`) and `AdapterCapability`
(`src/capability.rs:83-124`). v21 renders one coverage row per provider class + one for the entropy
heuristic, using **exactly this honesty vocabulary**:
- `Supported` — a provider class with a validator that FIRED and confirmed (Firm hit observed).
- `Degraded` — the entropy heuristic (structural, no validator) — the honest ceiling for unknown/custom
  secrets (heuristic ≠ verified).
- `NotObserved` — a class assessed on this scan with no hit (**never** conflated with "not present";
  `src/capability.rs:40-42`).
- `Unavailable` — feature/precondition absent (e.g. `jstier2` off ⇒ no JS-literal source).

Two integration choices for carrying the rows through `run_scan`:
- **Reuse the `#[cfg(feature="inject")] family_coverage()` hook** (`src/detect/mod.rs:172-175`,
  threaded at `src/detect/mod.rs:492-505`) — but that hook is gated on `inject`, which secretscan should
  NOT pull. So either (i) widen that hook's gate to `any(inject, secretscan)`, or (ii) add a dedicated
  `#[cfg(feature="secretscan")] fn secret_coverage(&self) -> Vec<SecretCoverage>` trait default (empty) +
  a `#[cfg(feature="secretscan")] pub secret_coverage: Vec<SecretCoverage>` field on `ScanReport`
  (`src/detect/mod.rs:227-290`), populated in `run_scan` (`:483-505`) and attached like `family_coverage`.
  **Recommendation: (ii)** — a dedicated hook/field keeps secretscan independent of `inject` and mirrors
  the shipped one-hook-per-family shape; `SecretCoverage` is a 3-field data struct (`class`, `status`,
  `note`) with the same manual snake_case serde as `FamilyCoverage`. This forces widening the
  `capability.rs` module gate (next section).

---

## Feature gating (default binary byte-unchanged)

### The two gates and their DIFFERENT blind spots (critical)

- **`cargo tree -e no-dev` sha `a7753795…`** — a **dependency-graph** hash. It is *graph-blind to
  intra-crate code*: adding gated Rust code changes no crate, so this gate alone does not prove neutrality.
  (Confirmed: `REQUIREMENTS-INTERROGATION-v19.md:42` — "there is no compiled-binary byte-diff gate".)
- **`nm` cfg-coverage** (`tests/*_cfg_coverage.rs`) — a **named-symbol** diff: build the default rlib,
  assert it contains NONE of the feature's named symbols; a negative-control build `--features secretscan`
  asserts they ARE present (non-vacuity). Pattern: `tests/dom_xss_cfg_coverage.rs:30,79-112`.
- **THE TRAP (must design around):** a provider-signature corpus written as `const SIGS: &[&str] = &[…]`
  is **inlined into anonymous `.rodata` with no named nm symbol** → it would slip past BOTH gates while
  changing the default binary's `.rodata` (the v19 ✎I-M4 / v20 DOMSINK-01↔BUILD-37 trap,
  `REQUIREMENTS-INTERROGATION-v20.md:49-56`; resolved in `tests/dom_xss_cfg_coverage.rs:21-26` by making
  the corpus a **`static` (not `const`)** so it emits an nm data symbol, gated + enrolled).
  **v21 rule:** the provider-signature corpus + entropy tables MUST be `#[cfg(feature="secretscan")] static`
  (never a default-path `const`), enrolled in a new `tests/secretscan_cfg_coverage.rs` marker list, and
  guarded by a source-diff/`.rodata` check as v20 did.

### `secretscan` feature wiring

```toml
# Cargo.toml [features]
secretscan = []   # dep-free umbrella (see dependency call below); OFF by default
```
- **`default = ["jstier2"]`** (`Cargo.toml:161`) is UNCHANGED. `secretscan` is off-by-default; compiling it
  is the explicit opt-in, exactly as `inject`/`authvuln`/`race`/`dom-xss` work.
- **Zero new default-graph crate.** The scope LOCK notes `regex = "1.11"` is ALREADY a non-optional DEFAULT
  dependency (`Cargo.toml:96`) — provider signatures compile it at **zero graph cost**. Entropy is
  hand-rolled Shannon (pure arithmetic, no crate). So `secretscan = []` adds **no `dep:`** and the
  `-e no-dev` sha stays `a7753795…`. (The "regex-vs-hand-rolled matchers is a plan call" in PROJECT.md:64 —
  regex is the zero-cost default; a hand-rolled matcher is only needed if a plan wants to avoid even
  compiling more regex programs, but adds no crate either way.)
- **Module gating** (`src/lib.rs`, `src/detect/mod.rs`): add `#[cfg(feature="secretscan")] pub mod
  secretscan;` under `detect/` (mirroring `#[cfg(feature="race")] pub mod race;` at `src/detect/mod.rs:96`).
  The whole `src/detect/secretscan/**` tree, the `Locus::RetainedBody` variant + its `key()` arm, the
  `AttackSurface.retained_content` field, the `ScanReport.secret_coverage` field, the crawl-retention hunk,
  and the oxc literal-harvest arm are ALL `#[cfg(feature="secretscan")]`.
- **`capability.rs` gate widened.** It is `#[cfg(any(feature="proto", feature="inject"))]`
  (`src/lib.rs:55-56`) so the §9.3 lattice compiles in a proto- or inject-only build. secretscan reuses
  `CapabilityStatus`, so widen to `#[cfg(any(feature="proto", feature="inject", feature="secretscan"))]`.
  (Small modified component; the wire encoding is unchanged — a golden test already enforces byte-identity,
  `src/capability.rs:9-10`.)
- **Registration** (`src/main.rs`): a `#[cfg(feature="secretscan")] { registry.register(Box::new(
  SecretScanDetector::new())); }` block beside the other gated registrations (`src/main.rs:1077-1231`
  pattern). `--scan secret-exposure` narrows to it via `DetectorRegistry::filter_by_names`
  (`src/detect/mod.rs:200-211`).
- **Banned-dep gate** (`scripts/banned-dep-gate.sh`): add a `secretscan` per-feature clause asserting the
  graph carries NO banned class and — since v21 adds no crate — that the `secretscan` graph delta over
  default is **empty** (mirrors the positive-membership assertions for `h2probe`/`discover`/reflect,
  `scripts/banned-dep-gate.sh:311-335,193-217`). Any NEW crate (if a plan ever adds one) must be pure-Rust,
  musl-clean, no `*-sys`/OpenSSL/`aws-lc` (the class regex `scripts/banned-dep-gate.sh:26`), and OFF the
  default graph.

---

## Data Flow

### The v21 passive-scan flow (end to end)

```
crawl worker fetch (src/crawl.rs:1707-1785)
    │  body live in ResponseCtx (src/ladder.rs:28-37)
    ├─► ladder.run  → links/forms/endpoints  (UNCHANGED default path)
    │        └ Tier-2 oxc AST walk (src/jsanalyze.rs:124-232)
    │                └─[#cfg secretscan]─► harvest string-literals + assignment RHS
    └─[#cfg secretscan]─► retain {url, content_type, source_kind, body/literals}
             ▼
   AttackSurface.retained_content  (src/report.rs — #cfg, #[serde(skip)])  ── in-memory only, SEC-02
             ▼
   run_scan (src/detect/mod.rs:438-525)  ── byte-identical
     └ SecretScanDetector.candidates(&surface)  → Vec<Candidate{ Locus::RetainedBody }>
          └ for each candidate: run(candidate, _harness)   ── NO SEND
                ├ provider-signature match      (regex, default dep)
                │     └ structural validator (prefix+len+checksum) ─pass→ Firm
                ├ Shannon-entropy + charset/len gate on residual strings ── Tentative
                ├ redact_secret(...) (src/detect/race/redact.rs extended) → fingerprint
                └ push Finding{ kind:"secret: exposed", cwe:798/312/200,
                                confidence: Firm|Tentative, payload:"",
                                evidence: class+location+fingerprint,
                                request: GET serving_url, body:None }
     └ secret_coverage()  → Vec<SecretCoverage{class,status,note}>   (§9.3 honest rows)
             ▼
   ScanReport { findings, secret_coverage, … }
             ▼
   JSON / NDJSON (serde, src/report.rs)   +   SARIF (src/detect/sarif.rs:166-296, data-driven)
```

### Key data flows

1. **Content retention (NEW):** live body/JS-literals → gated in-memory `retained_content` → consumed by
   `candidates()`. `#[serde(skip)]` guarantees no raw body is written to the persisted surface (SEC-02).
2. **Firm vs Tentative gating:** a candidate string routes to `provider-signature+validator` first
   (→ `Firm` on checksum pass, low FP); only *residual* high-entropy strings with no validator route to the
   entropy heuristic (→ `Tentative`). This ordering is the honesty spine: a validator hit is structurally
   verified; entropy is a heuristic and is NEVER labeled `Firm`.
3. **Redaction chokepoint:** every path from a matched value to a `Finding` field passes through
   `redact_secret`/`redact_evidence` — there is exactly one place secret bytes exist (inside `run()`), and
   they are consumed into a fingerprint before the `Finding` is constructed.

---

## Suggested phase build order (foundation / honesty-spine first)

EvoCrawl's shipped milestone shape is **foundation+honesty-spine phase first, then per-family oracle phases,
then honest-output+safety+gates last** (v7 P40 foundation → P41-44 families; v9 P53 reserve → P54-58; v11
P65 substrate → P67-68; v14 P80 spine → P81-82; MILESTONES.md). Mirror it:

1. **P(n) — Foundation & honesty spine (byte-unchanged from day one).**
   - `secretscan` feature (`Cargo.toml`); `capability.rs` gate widened; `src/detect/secretscan/` skeleton
     (`SecretScanDetector` reserving `name()="secret-exposure"`, returning an honest `NotObserved`/
     `Unavailable` coverage roster — never a false clean); `Locus::RetainedBody` variant + `key()` arm;
     `AttackSurface.retained_content` (`#[serde(skip)]`) + `ScanReport.secret_coverage`; crawl retention
     hunk; oxc literal-harvest arm (`jsanalyze`); registration in `main.rs`.
   - **Gates land here:** `tests/secretscan_cfg_coverage.rs` (nm markers on the `static` corpus +
     source-diff/`.rodata` guard), `banned-dep-gate.sh` secretscan clause, `sec_regression` extended to
     `src/detect/secretscan/**` + `_secretscan_bypass_direct_send` grandchild control, `cargo tree` sha ==
     `a7753795…`. Prove neutrality BEFORE any oracle exists (the v20/v19 discipline).
2. **P(n+1) — Provider-signature detectors (Firm).** The corpus (AWS AKIA/ASIA+checksum, GCP, Azure, GitHub
   `ghp_`/`gho_`, Slack `xox*`, Stripe `sk_live`, Google `AIza`, PEM private-key blocks, JWT, …) as a gated
   `static`; structural validators (prefix+length+checksum where defined) → `Firm`; per-class `NotObserved`
   roster + per-class firing negative control; redaction extended (`redact_secret`) with its mandatory
   no-leak firing control.
3. **P(n+2) — Entropy heuristic (Tentative/Degraded ceiling).** Shannon-entropy + charset/length gating on
   residual strings for unknown/custom secrets; honest `Degraded` coverage row; FP-suppression (skip
   validated-clean shapes, minified-identifier noise) with a discriminating control.
4. **P(n+3) — Source-aware scanning + location classification.** Wire the oxc JS-literal source, inline
   `<script>`, and JSON/config-body sources to `source_kind` classification (ExternalBundle / InlineScript /
   ApiJson / ConfigBody); hardcoded-internal-endpoint detection (CWE-200).
5. **P(n+4) — Honest output + §9.3 coverage + safety + determinism + release.** `secret: exposed` across
   JSON/NDJSON/SARIF (data-driven, verify SARIF rule/result render); full §9.3 coverage table (every class
   rendered, `NotObserved`≠`NotPresent`); SEC-02 end-to-end no-leak proof on the serialized report;
   deterministic net-free tests; musl static-PIE release default+secretscan; docs.

**Dependency rationale:** the honesty spine + gates (P n) are the prerequisite every oracle builds on and
have nothing to run beside them, so they are one inline foundation phase; provider-signatures (P n+1) precede
entropy (P n+2) because entropy scans only the *residual* after signatures claim their hits; source-aware
classification (P n+3) needs both matchers present; output/safety (P n+4) is the cleanup phase, gated on the
family demonstrably firing.

---

## Anti-Patterns (v21-specific, grounded)

### Anti-Pattern 1: Provider corpus as a default-path `const`
**What people do:** `const SECRET_SIGS: &[&str] = &[…]` in an always-compiled file.
**Why it's wrong:** inlined into anonymous `.rodata`, no named nm symbol → passes the graph-blind sha gate
AND the symbol-blind nm gate while changing the default binary (the v19 ✎I-M4 / v20 DOMSINK-01 trap,
`REQUIREMENTS-INTERROGATION-v20.md:49-56`).
**Do this instead:** `#[cfg(feature="secretscan")] static SECRET_SIGS: …` enrolled in
`tests/secretscan_cfg_coverage.rs` (as `DOM_XSS_TAINT_SOURCES` was, `tests/dom_xss_cfg_coverage.rs:21-30`).

### Anti-Pattern 2: Re-fetching to "confirm" a secret
**What people do:** call the provider API (or re-GET the bundle) through the harness to validate a key.
**Why it's wrong:** new egress + third-party contact — violates the passive/no-egress LOCK; it is an
explicit anti-feature (PROJECT.md:69-71). The one gated `Harness` (`src/detect/harness.rs`) stays untouched.
**Do this instead:** structural validation only (checksum on the captured bytes, in-process). Provider-side
validity is honestly `NotObserved`, never claimed.

### Anti-Pattern 3: Quoting the served body in evidence
**What people do:** `evidence = snippet_around(&body, hit)` (the `xss.rs` pattern, `:192-198`).
**Why it's wrong:** the snippet IS the secret — a SEC-02 violation.
**Do this instead:** evidence = provider-class + `source_kind` + URL + one-way fingerprint; `request.body =
None`; run every value through `redact_secret` before the `Finding` exists; ship the firing no-leak control.

### Anti-Pattern 4: Persisting retained bodies to the surface JSON
**What people do:** `#[serde(default, skip_serializing_if="Vec::is_empty")] retained_content` (the shipped
carrier idiom, `src/report.rs:342-384`).
**Why it's wrong:** that idiom *serializes* when non-empty — writing raw secret-bearing bodies to disk.
**Do this instead:** `#[serde(skip)]` — retained content is in-memory-only, alive between crawl and scan,
never rendered.

---

## Integration Points

### Internal Boundaries

| Boundary | Communication | Notes |
| --- | --- | --- |
| crawl worker ↔ retention | direct field write, `#[cfg(secretscan)]` | body live at `src/crawl.rs:1760-1785`; retain before it drops |
| `jsanalyze` oxc walk ↔ literal harvest | additive visitor arm | reuse `UrlVisitor`/`Visit` (`src/jsanalyze.rs:124-232`); default URL harvest unchanged |
| `AttackSurface` ↔ `SecretScanDetector` | `retained_content` field read in `candidates()` | `#[serde(skip)]`, in-memory only |
| `SecretScanDetector` ↔ `Harness` | **none** (passive) | `run(candidate, _harness)` ignores the harness; send-monopoly holds by construction |
| detector ↔ redaction | function call | `redact_evidence`/`redact_secret` (`src/detect/race/redact.rs`) — the single value→fingerprint chokepoint |
| `run_scan` ↔ output | `ScanReport.findings` + `secret_coverage` | serde JSON/NDJSON + `to_sarif` (`src/detect/sarif.rs:166-296`), data-driven |
| feature gates ↔ CI | `cfg`-coverage + banned-dep + sha | `tests/secretscan_cfg_coverage.rs`, `scripts/banned-dep-gate.sh`, `a7753795…` |

### External Services
None. The family is passive/read-only by construction — no external service integration exists or is
permitted (that is the LOCK). Active provider-API validation is an explicit anti-feature.

---

## Open questions for the plan (design forks, not blockers)

1. **`Locus::RetainedBody` variant (shared enum) vs secretscan-internal candidate carrier.** Recommendation:
   the gated `Locus` variant (matches the per-family precedent `src/detect/candidate.rs:31-65`), but a
   plan may prefer the internal carrier to shrink the shared-enum blast radius. Either keeps the trait
   unchanged.
2. **Coverage hook: dedicated `secret_coverage()` + `ScanReport.secret_coverage` vs widening the
   `inject`-gated `family_coverage()`.** Recommendation: dedicated (keeps secretscan free of `inject`).
3. **Retention granularity: full body vs oxc-extracted literals only.** For JSON/config there is no AST, so
   the raw (bounded, in-memory, skip-serialized) body is retained; for JS, retaining extracted literals is
   leaner and SEC-02-safer (less secret-bearing text held) but loses non-literal context — a plan call.
4. **regex vs hand-rolled matchers** (PROJECT.md:64) — regex is zero graph cost (default dep,
   `Cargo.toml:96`); hand-rolled adds no crate either way. Purely a compile-footprint/perf call, not an
   architecture one.

## Sources

- `src/detect/mod.rs` — `Detector` trait (`:142-176`), `DetectorRegistry` (`:181-212`), `run_scan`
  (`:438-525`), gated module tree (`:26-121`), `family_coverage` hook (`:172-175`, `:492-505`).
- `src/detect/candidate.rs` — `Locus` gated variants (`:14-100`), `Candidate` (`:102-115`).
- `src/detect/findings.rs` — `Finding` (`:118-137`), `ReproducibleRequest` (`:23-116`), `Confidence`.
- `src/detect/race/redact.rs` — `redact_evidence` (`:49-55`), `SENSITIVE_KEYS` (`:21-45`), `scrub_bearer`
  (`:127-157`), `scrub_emails`, `REDACTED`/`EVIDENCE_MAX` (`:16-19`), tests (`:227-281`).
- `src/detect/xss.rs` — a shipped `Detector` impl + `stored_pass` re-fetch pattern (`:106-215`).
- `src/detect/inject/coverage.rs` — `FamilyCoverage` manual-serde coverage-row pattern (`:17-76`).
- `src/detect/sarif.rs` — `to_sarif` (`:166-296`), `rule_for`/`result_for`/`cwe_help_uri`/`confidence_str`
  (`:35-102`), FNV-1a anchor (`:47-56`).
- `src/capability.rs` — `CapabilityStatus` 7-status lattice (`:28-75`), `AdapterCapability` (`:83-124`),
  `honest_status` (`:169-186`), NotObserved≠NotPresent (`:40-42`).
- `src/report.rs` — `AttackSurface` (`:311-385`), `PageEntry` (`:22-30`), gated carrier idiom
  (`:327-384`).
- `src/crawl.rs` — `MAX_BODY_BYTES` (`:57`), body→ladder→drop (`:1705-1785`).
- `src/ladder.rs` — `ResponseCtx` (`:28-58`), `Discovered.scripts`/`JsChunk` (`:119-179`), `Tier` trait
  (`:261-267`).
- `src/jsanalyze.rs` — Tier-2 oxc `StaticJsTier`/`UrlVisitor`/`Visit` (`:40-232`), tree-sitter fallback
  (`:329-448`).
- `src/main.rs` — `DetectorRegistry` build + per-feature registration (`:944-1231`), post-scan attach
  precedent (`:1239-1272`).
- `src/lib.rs` — module gating incl. `capability` gate (`:40-83`).
- `Cargo.toml` — features (`:158-183`), `regex = "1.11"` default dep (`:96`).
- `scripts/banned-dep-gate.sh` — banned-class regex (`:26`), per-feature + positive-membership clauses
  (`:109-460`).
- `tests/dom_xss_cfg_coverage.rs` — the `.rodata`-trap-safe `static`-corpus + nm marker + negative-control
  pattern (`:21-112`).
- `.planning/PROJECT.md` (v21 scope LOCK `:34-75`), `REQUIREMENTS-INTERROGATION-v19.md:42`,
  `REQUIREMENTS-INTERROGATION-v20.md:49-56`, `MILESTONE-AUDIT-v14/v15/v20.md` (redaction + `.rodata` +
  byte-unchanged discipline).

---
*Architecture research for: EvoCrawl v21.0 passive secret / credential-exposure detection*
*Researched: 2026-07-26*
