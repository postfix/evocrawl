# Requirements: EvoCrawl (Rust) — v20.0 Deep DOM-XSS: evolutionary taint, SPA reach & client-side gadget chains

> **STATUS: LOCKED — 2026-07-24 (co-driver approved).** Scope LOCKED by the co-driver (FORK 0):
> **"deepen the shipped Tier-5 chromiumoxide sidecar into deep client-side DOM-XSS detection across all
> four depth axes — KEEP chromiumoxide, NO engine swap."** Shaped by a 4-agent intake research pass
> (`.planning/research/v20-{STACK,FEATURES,ARCHITECTURE,PITFALLS,SUMMARY}.md`, all HIGH-confidence) and an
> adversarial **requirements-interrogation (RESHAPE-NEEDED; 1 BLOCKER + 6 MAJOR + 7 MINOR —
> `.planning/REQUIREMENTS-INTERROGATION-v20.md`; ✎I)** and a **roadmap-red-team (RESHAPE-NEEDED; 1 BLOCKER
> + 5 MAJOR + 5 MINOR — `.planning/ROADMAP-REDTEAM-v20.md`; ✎RT — 8/8 reuse anchors re-verified)** — all
> folded (see the roadmap for phase-level ✎RT folds; ✎RT-B1 reflected in DOMFIT-01 below).

Milestone type: **brownfield build** on the shipped v1.0–v19.0 foundation. Extends the v4 (phase 24)
Tier-5 DOM-taint capability from *detection-only* to *deep client-side detection that steers the GA*.

## Frame (intake research + interrogation — source-verified, HIGH confidence)

The v4 sidecar ships DOM-taint as **detection-only**: it observes execution-XSS, MutationObserver reveal
edges, and FULL-marker source→sink taint flows, but taint has **never fed the GA** (`SequenceOutcome`
carries no taint count; `sidecar_executor.rs` returns 0 for every fitness counter). v20 deepens this across
four axes, holding every locked invariant. **Research verdict: all four axes need ZERO new crates and leave
the DEFAULT dependency-graph sha `a7753795…` byte-unchanged** — every capability is a CDP command already
generated in `chromiumoxide_cdp-0.9.1` or richer injected `INIT_SCRIPT` JS, wired through the dep-free
`proto` crate via `#[serde(default)]` fields (the v4 `taint_markers` pattern). The two milestone-invalidating
hazards are **client-side gadget-family false positives** (reachability ≠ exploitability — the most FP-prone
DAST class) and **real-Chrome non-determinism**; both are mitigated by the shipped discipline (per-family
real oracle + FIRING negative control; `Firm`=flow+execution; `#[cfg(sidecar)]`+`#[ignore]` real-Chrome
partition; event-driven settle).

**Feature carrier (✎I-m2, pinned):** an off-by-default **`dom-xss`** feature gates the core-side
client-observation carriers — the `w_dom` fitness field, its `SequenceOutcome.taint_flow_count` counter, and
the `dom-xss`-gated `TAINT_SOURCES` extension (✎I-B1). All three carriers sit behind this ONE flag. The
real-Chrome worker path stays behind the existing off-by-default **`sidecar`** feature; real-Chrome `w_dom`
tests require the composition `--features dom-xss,sidecar`. The `sidecar/` crate + chromiumoxide remain the
ONLY self-containment breaker, disjoint from the default graph (BUILD-06).

---

## v20.0 Requirements

### DOM-XSS-reveal GA fitness (Axis 1 — flagship)

- [ ] **DOMFIT-01**: The evolutionary GA rewards newly-surfaced client-side DOM-XSS flows via a
  `w_dom`-class fitness term over the **per-eval delta of NEW `Firm`-tier flows** — `Firm` = flow **+**
  execution on the same run (`sidecar_executor.rs:279-283`) — **filtered on `confidence == Firm`, NOT the
  raw `taint_findings.len()` delta** (✎I-M1). A `Tentative` flow-alone contributes **zero** weight
  (mirrors `w_discover`/`w_novel_ops` rewarding only the confirmed subset). Steering intent (honest
  wording): the term **reinforces execution-confirmed client-side-injectable lineages** so the GA revisits
  and elaborates them; because v4 Firm-tiering is **per-run** (one executing XSS marks all co-occurring
  flows `Firm`), run-level attribution is a **documented ceiling** — optionally tightened by adding
  per-flow execution linkage to the wire (planning decides; not required for v20). `w_dom` is wired to a
  gadget family (Axis 3) ONLY after that family's oracle is proven non-vacuous, and — **✎RT-B1
  (load-bearing)** — a gadget-family flow earns `Firm` by **per-candidate oracle execution** recorded on
  `WireTaintFlow.gadget_chain` with its OWN confidence, **decoupled from the coarse per-run global
  `xss_execution`**; `w_dom`'s gadget contribution counts ONLY those per-candidate-confirmed executions,
  never the run-level `taint_flow_count` Firm delta (which would falsely reward a benign gadget
  co-occurring with any unrelated executing XSS). (Base `w_dom` has the shipped v4 marker flows to reward
  at the foundation phase — no bootstrapping gap.)
- [ ] **DOMFIT-02**: The `w_dom` term is `#[cfg(feature="dom-xss")]`-gated and appended as a `let-f` rebind
  (v19-P110 pattern) so the DEFAULT scalar fitness and `Weights` struct are byte-identical (no `dom-xss`
  feature). Proven by **TWO separate proofs** (✎I-M6): (1) a **net-free synthetic-outcome fitness
  ablation** — deterministic, multi-seed, over synthetic `SequenceOutcome{taint_flow_count:k}`, asserting
  ON−OFF delta == `count·w_dom` exactly with `w_dom=0` as the blind control (the byte-stable-default
  centerpiece, in the DEFAULT gate, clones the `discover_fitness.rs` shape); and (2) a SEPARATE
  `#[cfg(feature="sidecar")]`+`#[ignore]` real-Chrome E2E asserting the sidecar produces a non-zero **Firm**
  `taint_flow_count` on a known-injectable fixture (set-membership, NOT in the default gate). No new RNG
  draw (persist-resume determinism holds). The `skip_serializing_if` helper is re-gated
  `#[cfg(any(feature="discover", feature="dom-xss"))]` so `dom-xss`-without-`discover` compiles (✎I-m1).

### SPA / framework-aware reach (Axis 2)

- [ ] **DOMSPA-01**: The sidecar reveals client-side routes reached during gene execution —
  `history.pushState`/`replaceState`, `hashchange`, `popstate` — and folds them (scope-filtered through the
  existing gate) into the crawl frontier. In-document navigations issue no network request; the requests a
  route then triggers ride the existing CDP Fetch interceptor (SEC-21). Navigation is driven **in-page**
  (dispatched events / history API) — never a `page.goto` to a guessed URL that skips the gate.
- [ ] **DOMSPA-02**: The sidecar traverses **open** shadow-DOM roots + web-component subtrees to hook their
  sinks. Honesty is scoped precisely (✎I-m4): shared-prototype sink hooks (`Element.prototype.innerHTML`
  etc.) fire **mode-agnostically**, so a marker→sink flow inside a `mode:'closed'` root IS observed; only
  the genuinely-unobservable slice — closed-root **introspection / per-root sink discovery**
  (`element.shadowRoot === null`) — renders `NotObserved` with a reason (never `NotPresent`).
  Closed-shadow tree-walk is an anti-feature.
- [ ] **DOMSPA-03**: Route/DOM settling uses a **quiescence-based bounded wait** — MutationObserver
  quiescence + microtask-drain under a hard cap — optionally keyed on a framework-router completion signal
  **where one is reliably exposed** (research grades that signal MEDIUM/unknown, so no acceptance hinges on
  it — ✎I-m3), with idempotent append-dedup flow accumulation. The DEFAULT test suite stays deterministic +
  net-free and asserts flow **set membership**, never order.

### Broadened sink/source oracle + client-side gadget families (Axis 3)

- [ ] **DOMSINK-01**: The taint oracle hooks a broadened **native** sink set — `document.writeln`,
  `Range.createContextualFragment`, iframe `srcdoc`, `script.text`/`.textContent`, `Element.setAttributeNS`,
  `window.open`, `fetch()`/`XMLHttpRequest.open` URLs — in the sidecar `INIT_SCRIPT` (disjoint graph). The
  expanded **sources** — `document.cookie`, `window.opener`, `location.searchParams` — extend
  `TAINT_SOURCES` **only under `#[cfg(feature="dom-xss")]`** (✎I-B1): the DEFAULT `TAINT_SOURCES` stays the
  5-entry shipped const and default `.rodata` is byte-unchanged; the new `dom-xss` source symbols are
  enrolled in the nm cfg-coverage marker list (BUILD-37). (Resolves the DOMSINK-01 ↔ BUILD-37
  self-contradiction: a content change to an always-compiled core const would silently pass the graph-blind
  sha gate + the symbol-blind nm gate while changing default `.rodata` — the v19 ✎I-M4 trap.)
- [ ] **DOMSINK-02**: The sidecar observes the target's **Trusted-Types** enforcement mode and downgrades
  honestly, WITH a paired oracle + **FIRING negative control** (✎I-M3): (a) an **enforcing**
  `require-trusted-types-for 'script'` fixture where a marker→sink flow stays `NotObserved` (TT-blocked) —
  detected by throw-on-string-sink-write — the downgrade fires; (b) a **report-only** (or no-TT) fixture
  where the same flow IS reported live + note — detected via `SecurityPolicyViolationEvent.disposition ===
  "report"` — the control that turns red if the downgrade over-fires. Neither "always downgrade" nor "never
  downgrade" passes both.
- [ ] **DOMSINK-03**: A **DOM-clobbering** named-collision oracle detects clobberable `document`/`window`
  named properties that feed a sink; a **finding requires execution confirmation** (a clobberable name with
  no consuming gadget is surface fact / `Tentative`, never a `Firm` finding); ships a real oracle + a FIRING
  negative control (benign fixture with the name but no gadget stays `NotObserved`).
- [ ] **DOMSINK-04**: A **prototype-pollution** oracle detects client-side pollution and known-gadget
  reachability across **two distinct finding kinds** (✎I-m5): (a) a `dom: prototype-pollution-source`
  finding whose `Firm` basis is the **pollution primitive observably executing** (a confirmed write to
  `Object.prototype.x`) — NOT rendered as an XSS finding; and (b) a gadget **chain** that is a finding ONLY
  when the full source→gadget→sink path executes (`__xss` fires). **Novel-gadget discovery is an explicit
  anti-feature.** Ships a real oracle + a FIRING negative control.

### Higher-fidelity taint (Axis 4)

- [ ] **DOMTAINT-01**: Taint matching adds **char/substring provenance** and **partial-flow** detection
  (recorded as `Tentative`), above a high-entropy sub-window threshold; below-threshold matches are
  `NotObserved` (the FP-flood / determinism guard). The anchor is a **non-leaking representation — matched
  **span offset + length** (and/or a redacted source-prefix token), NEVER the literal high-entropy marker
  substring** (✎I-M2, SEC-21). It needs only match-span **position/length**, NOT the deferred value-context
  classification (✎I-m6). Ships a firing negative control (a benign string near a sink stays `NotObserved`).
- [ ] **DOMTAINT-02**: **Sanitizer-bypass witnesses** raise confidence to `Firm` ONLY when the bypass
  payload actually executes; a fixture where the sanitizer CORRECTLY neutralizes the payload (e.g.
  `encodeURI` / HTML-encode) MUST stay `NotObserved`/`Tentative` (firing control). Never `Firm` on a
  partial/char-provenance flow without execution.

### Honest output, security, build (invariants)

- [ ] **OUT-22**: Two-axis §9.3 coverage — per-family **capability** status × per-observation **fidelity** —
  renders across JSON / NDJSON / SARIF 2.1.0. A **capability-status + reason wire channel** is added to
  `SidecarResponse` (a `Vec<{family, status, reason}>`, `serde(default, skip_serializing_if="Vec::is_empty")`)
  so sidecar-only reasons (closed-shadow-introspection opacity / settle-timeout / un-traversed-framework)
  cross the stdio boundary (✎I-M4). The DOM-family §9.3 rows are **feature-gated (present only under
  `dom-xss`/`sidecar`)** — an explicit, documented divergence from the always-present detect-family
  convention — so DEFAULT (sidecar-off) output stays **byte-identical** (skip-if-empty carriers). `xss:
  taint` stays distinct from `xss: structural` / `xss: execution`; `Firm`=flow+execution,
  `Tentative`=flow-alone. `NotObserved` ≠ `NotPresent` is an **anti-status honesty rule** (there is no
  `NotPresent` enum variant by design), rendered with a reason.
- [ ] **SEC-21**: ALL sidecar egress (incl. SPA-nav-triggered, web-component-internal, clobbered-form
  requests) routes through the CDP Fetch interceptor mirroring the ONE core `Harness` gate order — the true
  order **scope → destructive-URL → method/destructive-default-deny** (`sidecar/src/main.rs:435-472`,
  ✎I-m7); mutating/destructive client actions stay `PolicyBlocked` without `--allow-destructive`; the core
  half (`src/evo/**`) issues no HTTP and the send-monopoly scan covers new files + FIRES under
  `test-bypass`; `url_allowed` unit tests add denial cases for the new pushState/clobber/web-component
  vectors. **Marker hygiene:** minted markers never leak into evidence/logs/output — including the
  DOMTAINT-01 anchor, which carries position/length metadata only, with a redaction test in the marker
  battery (✎I-M2). **Per-sequence isolation (✎I-M5):** because `w_dom`'s per-eval delta is corruptible by
  context-persisted sources (`localStorage`/`sessionStorage`/`document.cookie`/`window.name` persist across
  pages in the same browser context; markers are minted once per run), each sequence uses a **fresh browser
  context** (incognito) OR clears storage/cookies before each eval OR excludes context-persisted sources
  from the `Firm` delta. (A fresh *page* alone defeats only realm-scoped prototype-pollution carryover.)
- [ ] **BUILD-37**: The DEFAULT `cargo tree -e no-dev` sha stays **`a7753795…`** with **zero new
  default-graph crate** (cargo-tree gate) + empty default `Cargo.lock` diff; nm cfg-coverage enrolls every
  new named `dom-xss`-carrier symbol (incl. the gated `TAINT_SOURCES` extension); the banned-dep-class gate
  holds; any embedded JS payload / corpus on a default-carrier path is under the `dom-xss` cfg (the
  `.rodata` blind-spot guard — sha is graph-blind, nm is symbol-blind); any unavoidable new crate lands ONLY
  in the disjoint sidecar graph + is pure-Rust + banned-class-clean (research verdict: none needed).
- [ ] **BUILD-38**: The DEFAULT test suite is deterministic (seeded ChaCha) + net-free with every
  real-Chrome test partitioned `#[cfg(feature="sidecar")]` + `#[ignore]` (v4 `sidecar_exec_xss.rs` pattern)
  — the default `cargo test` count never depends on real Chrome; per-family FIRING negative controls ship
  with their family; musl static-PIE release (default + `sidecar`) is ldd-clean; clippy 0 new.

---

## Future Requirements (deferred to v20.x / later)

- **jQuery-family sink hooks** (`$()`, `.html()`, `.attr()`) — conditional-load hooks, dedup against native.
- **Trusted-Types policy-violation event capture + default-policy fallback** — differentiator beyond mode
  observation.
- **Value-context classification at every sink** (HTML / attribute / URL / code) — broad capture refactor;
  DOMTAINT-01 deliberately does NOT depend on it (✎I-m6).
- **Per-flow execution linkage on the wire** — would lift DOMFIT-01's run-level Firm attribution to per-flow
  (✎I-M1); optional.
- **Curated known-gadget PP reachability corpus expansion** — beyond a minimal seeded set.

## Out of Scope (explicit exclusions — cannot be claimed honestly, or engine-locked)

- **Engine swap to WPE-WebKit / Servo, or an engine-trait / remote-browser transport** — co-driver FORK-0
  lock: KEEP chromiumoxide.
- **Novel-gadget discovery** (vs known-gadget reachability) — not black-box-honest.
- **Closed shadow-DOM introspection / tree-walk** — `mode:'closed'` is a web-platform impossibility (shared
  sink hooks still fire; only introspection is opaque — ✎I-m4).
- **Full dynamic taint-tracking VM** — needs an instrumented JS engine; engine LOCKED to chromiumoxide.
- **Lowering the substring threshold to "catch more"** — FP flood; determinism hazard.
- **`Firm` on flow-alone / gadget-chain without execution** — breaks the shipped fidelity contract.
- **New DEFAULT-graph crate of any kind** — the sha `a7753795…` invariant.

## Traceability

| Requirement | Phase | Status |
|---|---|---|
| DOMFIT-01 | 112 (base term) + 116 (gadget-family wiring) | pending |
| DOMFIT-02 | 112 | pending |
| DOMSPA-01, DOMSPA-02, DOMSPA-03 | 113 | pending |
| DOMSINK-01, DOMSINK-02 | 114 | pending |
| DOMSINK-03 | 115 | pending |
| DOMSINK-04 | 116 | pending |
| DOMTAINT-01, DOMTAINT-02 | 117 | pending |
| OUT-22 | 118 (capability channel built P113) | pending |
| SEC-21 | 118 (isolation P113; egress-denial P113/P115; spine) | pending |
| BUILD-37, BUILD-38 | 118 (spine re-asserted every phase) | pending |

*15 requirements across 6 families, mapped to 7 phases (112–118). Both independence gates folded:
requirements-interrogation (1 BLOCKER + 6 MAJOR + 7 MINOR, ✎I) + roadmap-red-team (1 BLOCKER + 5 MAJOR +
5 MINOR, ✎RT — 8/8 reuse anchors re-verified). Phases number from 112.*
