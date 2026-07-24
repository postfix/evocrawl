# Requirements Interrogation — EvoCrawl v20.0 Deep DOM-XSS (DRAFT under test)

> **Independent critic pass — 2026-07-24.** Interrogates `.planning/REQUIREMENTS.md` (15 reqs:
> DOMFIT-01/02, DOMSPA-01/02/03, DOMSINK-01/02/03/04, DOMTAINT-01/02, OUT-22, SEC-21, BUILD-37/38)
> against the REAL code + the 4-agent research pass. Every finding is grounded in a `file:line` or a
> cited source. The milestone SCOPE (4 axes, keep chromiumoxide) is FORK-0-locked and NOT relitigated;
> its REALIZABILITY under the locked invariants is.

## HEADLINE VERDICT: **RESHAPE-NEEDED** — 1 BLOCKER · 6 MAJOR · 7 MINOR

The draft is careful and mostly honest — the fidelity vocabulary, the anti-feature list, and the
`w_dom` cfg/let-f discipline are correct. But it carries **one internal self-contradiction that
blocks lock** (DOMSINK-01 vs BUILD-37 over an always-compiled core const), and six overclaim /
missing-witness / hidden-dependency defects that must reshape wording before the roadmap is cut.
A rubber-stamp would have missed the TAINT_SOURCES `.rodata` trap, the marker-leak conflict, the
Trusted-Types missing control, the storage/cookie cross-eval contamination of the flagship delta,
and the OUT-22 capability-status wire gap.

---

## Per-requirement verdict table

| Req | Verdict | Findings |
|---|---|---|
| DOMFIT-01 | RESHAPE | M1 (confirmed-subset definition + steering overclaim) |
| DOMFIT-02 | RESHAPE | M6 (ablation determinism/clarity); m1 (helper cfg); m2 (carrier hedge) |
| DOMSPA-01 | SOUND | — (egress correctly rides interceptor; same-origin-by-construction) |
| DOMSPA-02 | RESHAPE | m4 (traversal-opacity vs sink-visibility conflation) |
| DOMSPA-03 | RESHAPE | m3 (router-complete signal overclaim) |
| DOMSINK-01 | **BLOCKER** | B1 (TAINT_SOURCES expansion changes default `.rodata`; contradicts BUILD-37) |
| DOMSINK-02 | RESHAPE | M3 (missing FIRING negative control for the TT family) |
| DOMSINK-03 | SOUND | — (oracle + firing control + execution-gated Firm all present) |
| DOMSINK-04 | RESHAPE | m5 (Firm pollution-source vs Firm XSS-chain kind conflation) |
| DOMTAINT-01 | RESHAPE | M2 (anchor span may leak marker bytes → SEC-21); m7 (value-context dependency) |
| DOMTAINT-02 | SOUND | — (Firm-only-on-execution + correct-sanitize firing control specified) |
| OUT-22 | RESHAPE | M4 (no wire channel for per-family capability status; byte-identical-default tension) |
| SEC-21 | RESHAPE | M5 (fresh *page* ≠ fresh *context*: storage/cookie carryover games the delta); m8 (gate-order text) |
| BUILD-37 | RESHAPE (via B1) | B1 (must gate the TAINT_SOURCES corpus); m1 |
| BUILD-38 | SOUND | — (matches shipped `#[cfg(sidecar)]`+`#[ignore]` partition, `sidecar_exec_xss.rs`) |

---

## BLOCKER

### B1 — DOMSINK-01 expands `TAINT_SOURCES`, an always-compiled non-cfg-gated core const, and thereby contradicts BUILD-37's own `.rodata`-guard clause

**Evidence.** `TAINT_SOURCES` is a `pub const &[&str]` in the **core** crate, `src/evo/default_executor.rs:282-288`, with **no `#[cfg]` gate** — it is on an always-compiled default-carrier path. It is read by `TaintGen::mint_markers` (`default_executor.rs:338-344`), which mints one marker per entry. DOMSINK-01 requires "expanded **sources** — `document.cookie`, `window.opener`, `location.searchParams` … beyond the shipped … 5 sources", i.e. extend this const from 5 to 8 entries. The research states this literally: "extend `TAINT_SOURCES` from 5 to 8" (`v20-SUMMARY.md:37`).

**Why it blocks.** This is the exact `.rodata` blind-spot the milestone pre-registered against, and BUILD-37 (a requirement in *this same draft*) explicitly forbids it: *"any embedded JS payload / **corpus** on a default-carrier path is under the `dom-xss` cfg (the `.rodata` blind-spot guard — sha is graph-blind, nm is symbol-blind)."* A content change to an existing const:
- does **not** change the `cargo tree -e no-dev` graph → the `a7753795…` sha gate PASSES (graph-blind);
- adds **no** new named symbol → the `nm` cfg-coverage gate PASSES (symbol-blind);
- yet **changes the default binary's `.rodata`** (three new strings) and the default-compiled `mint_markers` output — the v19 ✎I-M4 trap verbatim (`v20-PITFALLS.md:104,111`).

So the draft contains two requirements in direct conflict: DOMSINK-01 mandates the unconditional expansion; BUILD-37 forbids un-gated default-carrier corpora. A self-contradictory spec cannot be locked.

**RESHAPE.** DOMSINK-01 MUST state that the three new source entries are added **under `#[cfg(feature="dom-xss")]`** — i.e. `TAINT_SOURCES` (or a `dom-xss`-gated extension slice) grows only when the client-side carrier is compiled; the DEFAULT `TAINT_SOURCES` stays the 5-entry shipped const and the default `.rodata` is byte-unchanged. Add the new `dom-xss` symbols to the cfg-coverage marker list (BUILD-37 already asks for symbol enrollment). Note that the broadened **sink** set of DOMSINK-01 (`document.writeln`, `Range.createContextualFragment`, iframe `srcdoc`, `setAttributeNS`, `window.open`, `fetch`/`XHR.open`) is JS in `sidecar/src/main.rs` `INIT_SCRIPT` (disjoint graph) and is NOT affected — only the SOURCE list touches the core const.

---

## MAJOR

### M1 — DOMFIT-01: "confirmed" is under-specified, the flagship risks rewarding the wrong quantity, and the steering claim overreaches

**Evidence.**
- The v4 tiering is **per-run, not per-flow**: `flow_confidence` is computed **once** from the global `resp.xss_execution` and applied to *every* flow in the response (`src/evo/sidecar_executor.rs:279-298`). The wire carries no per-flow execution linkage — `WireTaintFlow` is `{source, sink}` only (`proto/src/lib.rs:108-116`); `xss_execution` is a separate global bool (`proto/src/lib.rs:165`). So a run with **one** executing XSS marks **all** co-occurring taint flows `Firm`.
- `TaintFinding` derives `Eq` **including `confidence`** (`sidecar_executor.rs:54-64`), so a `Tentative` (eval N) and a `Firm` (eval M) record for the *same* source→sink are DISTINCT findings — the dedup at `:295` does not collapse a Tentative→Firm promotion.
- The architecture sketch feeds `w_dom` the **raw** new-flow count (`v20-ARCHITECTURE.md:132-138`: `new_count = self.taint_findings.len() - pre_len`), i.e. Firm AND Tentative — directly contradicting Pitfall 3's mandate to "reward ONLY the confirmed subset … never raw `taint_flows`" (`v20-PITFALLS.md:84`).
- Fitness today has **no** execution/taint term at all (`src/evo/fitness.rs:108-135`), so `w_dom` is the first client-side steering term — but if it rewards only `Firm` (execution-gated) flows, `Tentative` flow-alone (the common early case) yields **zero** steering signal, so it reinforces already-confirmed lineages rather than *discovering* unexplored injectable surface. The prose "steering the existing populations toward client-side-injectable surface" overstates that.

**Why it matters.** The ablation gate (`delta == count·w_dom`, DOMFIT-02) requires a clean, attributable count. A raw count double-counts Tentative→Firm promotions and rewards runs where an *unrelated* execution flipped every flow to Firm — un-attributable noise, the precise Pitfall-3 failure.

**RESHAPE.** DOMFIT-01 MUST (a) define "confirmed" as **`Firm`-tier (flow + execution on the same run)** explicitly, (b) require the `SequenceOutcome` counter to be the **Firm-only** new-flow delta (filter `pre_len`/`new_count` on `confidence == Firm`, NOT total `len()`), (c) acknowledge the **per-run Firm coarseness** — either accept run-level attribution as a documented ceiling OR add per-flow execution linkage to the wire, and (d) tighten the steering prose to "reinforces execution-confirmed client-side lineages" rather than "discovers injectable surface" (Tentative gets zero weight by mandate).

### M2 — DOMTAINT-01 anchor provenance can leak minted-marker bytes into evidence/output, violating SEC-21

**Evidence.** SEC-21 requires "minted markers never leak into evidence/logs/output" — and today they don't: `TaintFinding` carries only canonical `source`/`sink` names, never the marker value (`sidecar_executor.rs:289-294`; the high-entropy token `esmtaint…+32hex` is minted at `default_executor.rs:333` and never surfaced). DOMTAINT-01 introduces "**char/substring provenance** (longest-matched **anchor span**)" and the research proposes carrying it on the wire (`WireTaintMarker.anchor`, `v20-SUMMARY.md:26`; `v20-ARCHITECTURE.md:88`). A "longest-matched anchor span" **is a substring of the marker** — recording/rendering it re-introduces marker bytes into the output the shipped discipline deliberately keeps clean (`v20-PITFALLS.md:211`).

**RESHAPE.** DOMTAINT-01 MUST pin the anchor to a **non-leaking representation** — matched-span **offset + length** (and/or a redacted `esmtaint{source}…` prefix-only token), never the literal high-entropy substring. Add an explicit SEC-21 clause: "the anchor provenance carries position/length metadata only; the matched marker bytes are never serialized." Add a redaction test to SEC-21's marker-hygiene battery.

### M3 — DOMSINK-02 (Trusted-Types) has NO FIRING negative control, violating the "every family ships a real oracle + a FIRING negative control" invariant

**Evidence.** The locked invariant (and every other v20 family — DOMSINK-03 `:75`, DOMSINK-04 `:80`, DOMTAINT-01 `:87`, DOMTAINT-02 `:90`) ships an explicit FIRING negative control. DOMSINK-02 ships **none** — it specifies the enforce→`NotObserved` downgrade and the report-only→reported case, but never labels either as the control that proves the downgrade is non-vacuous. The shipped `§9.3` discipline is explicit that a status decision needs a firing control or it is vacuous (`src/detect/authvuln/coverage.rs:22,58-65`).

**Why it matters.** A TT downgrade with no control can silently become "always downgrade" (hiding real findings on non-TT pages) or "never downgrade" (over-claiming XSS on TT-protected sinks) — a classic vacuous oracle. Detecting enforce-vs-report-only black-box is itself non-trivial (the clean signals are throw-on-string-sink for *enforce* and `SecurityPolicyViolationEvent.disposition === "report"` for *report-only*); without a control neither path is proven.

**RESHAPE.** DOMSINK-02 MUST require a **paired oracle + FIRING negative control**: (a) a fixture enforcing `require-trusted-types-for 'script'` where a marker→sink flow stays `NotObserved` (TT-blocked) — the downgrade fires; (b) a report-only (or no-TT) fixture where the same flow IS reported live + note — the control that turns red if the downgrade over-fires. State the detection mechanism (throw-on-write for enforce; `securitypolicyviolation` disposition for report-only) so the acceptance is observable.

### M4 — OUT-22 assumes a per-family capability-status wire channel that the design does not provide, and its "byte-identical default" clause collides with the always-present §9.3 convention

**Evidence.**
- OUT-22 demands "**per-family capability status** × per-observation fidelity … with reason on closed-shadow / un-traversed-framework / settle-timeout." Those reasons are only knowable inside the **sidecar** (it alone hits a closed root / times out). But the sidecar↔core wire additions the research enumerates are `spa_routes`, `anchor`, `partial`, `sanitizer_bypassed`, `gadget_chain` (`v20-SUMMARY.md:26`, `v20-ARCHITECTURE.md:71-93`) — **no capability-status / reason field**. The `§9.3` `CapabilityStatus` lattice (`Supported`/`Degraded`/`NotObserved`/`Unavailable`/`PolicyBlocked`) lives entirely in `crate::capability` / `detect::` (`src/detect/authvuln/coverage.rs`), and **no** DOM-XSS/taint family produces a coverage row today (the sidecar path emits only per-finding `Confidence::{Firm,Tentative}`, `src/report.rs:66-84`; `Confidence` has exactly two variants, `src/detect/findings.rs:18-21`). So "per-family capability status" for the DOM families is NEW production + a NEW wire channel, not a rendering task.
- The shipped `§9.3` table lists **every** family **always** (never omitted — the "absence-of-evidence is a first-class status" rule, `src/detect/authvuln/reserved.rs:4-9`, `coverage.rs:5-6`). If DOM-XSS families join that always-present table, they appear as `NotObserved` rows in **DEFAULT** output → default output is **no longer byte-identical**, contradicting OUT-22's own "Default … output byte-identical" clause.

**RESHAPE.** OUT-22 MUST (a) add a `SidecarResponse` capability-status+reason channel to the wire scope (a `Vec<{family, status, reason}>`, `serde(default, skip_if_empty)`) so closed-shadow/settle-timeout/un-traversed reasons cross the stdio boundary; (b) resolve the byte-identical tension explicitly — the DOM-family `§9.3` rows are **feature-gated / skip-when-sidecar-off** (diverging from the always-present detect-family convention, and stated as such), OR reconcile by documenting that the DOM rows appear only under `dom-xss`/`sidecar`. Also note there is **no `NotPresent` variant** in the lattice by design (`coverage.rs:62-65`); OUT-22's "`NotObserved` ≠ `NotPresent`" is correct as an anti-status, not a rendered enum value — keep that phrasing.

### M5 — SEC-21 "fresh page per sequence" does NOT isolate the new context-persisted sources, so the flagship per-eval delta can be gamed by prior-eval seeding

**Evidence.** The sidecar opens `self.browser.new_page("about:blank")` per request (`sidecar/src/main.rs:266-270`) — a fresh **page/realm** in the **default browser context**, NOT a fresh context (`grep` confirms no `create_browser_context`/incognito). Fresh realm defeats *prototype-pollution* carryover (SEC-21's stated case — correct). But `localStorage`/`sessionStorage`/cookies are **per-origin-per-context** and **persist across pages** in the same context. The `storage` source seeds `localStorage.setItem('evocrawl_taint', marker)` (`main.rs:538-541`); DOMSINK-01 adds `document.cookie` as a source. Markers are minted **once per run** (`SidecarExecutor::spawn` → `mint_markers`, `sidecar_executor.rs:126`), so the *same* marker persists across evals. A `storage`/`cookie` flow first surfaced in eval N therefore re-appears in eval N+1's post-settle poll (`read_flows`, `main.rs:508`), and — because it's a "new" finding for that eval's delta — **inflates `taint_flow_count`** (DOMFIT-01). This directly games `w_dom` with cross-eval carryover, the Pitfall-1/3 gaming warned about (`v20-PITFALLS.md:41-43,79`).

**Why it matters.** v4 tolerated this (detection-only, no delta). v20's `w_dom` per-eval delta makes it harmful: the flagship's attributability (the whole DOMFIT-02 ablation) is corrupted by context-persisted markers.

**RESHAPE.** SEC-21 MUST require per-sequence isolation of **context-scoped** state for the seeded sources: use a fresh **browser context** (incognito) per sequence, OR explicitly clear `localStorage`/`sessionStorage`/cookies before each eval, OR exclude context-persisted sources (`storage`, `cookie`, `windowName`) from the per-eval `Firm` delta. Update SEC-21's wording — "fresh page per sequence prevents cross-eval **prototype-pollution** contamination" is true only for realm-scoped pollution; state the storage/cookie carryover explicitly and how it's neutralized.

### M6 — DOMFIT-02's ablation ("multi-seed panel", "no fixture-noise", deterministic) cannot exercise the real, non-deterministic, `#[ignore]` sidecar; it conflates two different proofs

**Evidence.** `taint_flow_count` is produced ONLY by the sidecar path (real Chrome). The default/`EchoExecutor`/`DefaultExecutor` paths produce zero taint flows (`sidecar_executor.rs:305-332` is the only writer; `DefaultExecutor` has no taint output). Real-Chrome tests are non-deterministic and MUST be `#[cfg(feature="sidecar")]`+`#[ignore]` (BUILD-38, `tests/sidecar_exec_xss.rs` pattern). So a "deterministic net-free multi-seed **panel**" that also proves "`w_dom`-ON reaches it" (a GA run reaching a surface) is impossible — the two clauses fight. The clean part — `delta == count·w_dom` — is an arithmetic property of `WeightedFitness::score` (`fitness.rs:108-135`) over a **synthetic** `SequenceOutcome{taint_flow_count: k}`, exactly the shipped `discover_fitness.rs` ablation shape (`v20-PITFALLS.md:85`).

**RESHAPE.** DOMFIT-02 MUST split the two proofs: (1) a **net-free synthetic-outcome fitness ablation** (deterministic, multi-seed, `delta == count·w_dom` exactly, `w_dom=0` blind control) — the byte-stable-default centerpiece; (2) a SEPARATE `#[cfg(sidecar)]`+`#[ignore]` real-Chrome E2E asserting the sidecar actually produces a non-zero Firm `taint_flow_count` on a known-injectable fixture (set-membership, not order). State that the real-Chrome ablation is NOT in the default gate. Remove the implication that a deterministic GA panel drives Chrome.

---

## MINOR

### m1 — `usize_is_default` helper is `discover`-only; reusing it for a `dom-xss`-gated counter breaks compilation
The serde helper `taint_flow_count` would use for `skip_serializing_if` is `#[cfg(feature = "discover")]` (`src/evo/execute.rs:91-95`); the architecture sketch proposes `#[serde(default, skip_serializing_if = "usize_is_default")]` on the new field (`v20-ARCHITECTURE.md:115-117`). Under `--features dom-xss` **without** `discover`, the helper does not exist → compile error. **RESHAPE:** re-gate the helper to `#[cfg(any(feature = "discover", feature = "dom-xss"))]` (or add a `dom-xss`-local helper). Fold into BUILD-37/DOMFIT-02.

### m2 — Feature-carrier hedge contradicts the pin
The Frame says "Planning confirms the exact single carrier feature for the three fitness changes (must be ONE flag)" (`REQUIREMENTS.md:28`), while DOMFIT-02 firmly pins `#[cfg(feature="dom-xss")]` (`:43`). It IS pinnable now (no `dom-xss` feature exists yet — `grep` confirms — and all three carriers, field/counter/term, sit under one new flag; `SidecarExecutor` compiles unconditionally per `Cargo.toml:174`, so the `absorb` write is always-compiled behind the `dom-xss` cfg). **RESHAPE:** drop the hedge, and state that the real-Chrome `w_dom` tests require `--features dom-xss,sidecar` (the composition is currently unstated).

### m3 — DOMSPA-03 overstates a "framework-router completion signal" as available
Research grades a deterministic router-complete signal MEDIUM/**unknown** and names the reliable fallback: MutationObserver-quiescence + microtask-drain + hard cap (`v20-SUMMARY.md:131`, `v20-PITFALLS.md:268`). DOMSPA-03 leads with "framework-router / lifecycle signal" as if obtainable. The DEFAULT-suite determinism is NOT at risk (the real settle is `#[ignore]`; the default suite asserts pure-Rust set-membership). **RESHAPE:** tighten to "quiescence-based bounded wait (MutationObserver + microtask-drain under a hard cap), optionally keyed on a framework-router signal where one is reliably exposed" so no acceptance hinges on an unobtainable signal.

### m4 — DOMSPA-02 conflates traversal-opacity with sink-invisibility for closed shadow roots
`hookSetter(Element.prototype, 'innerHTML', …)` (`sidecar/src/main.rs:96`) is a **shared-prototype** hook; elements inside a `mode:'closed'` shadow root are still `Element` instances, so a marker→`innerHTML` flow inside a closed root **IS** observed mode-agnostically. What is genuinely opaque is **tree-walk/introspection** (`element.shadowRoot === null`) and **per-root re-hook**. DOMSPA-02's blanket "closed shadow roots render `NotObserved`" is a (conservative) false-negative honesty claim that under-states real capability. **RESHAPE:** render `NotObserved` only for the genuinely-unobservable slice (introspection / per-root sink discovery), and note that shared-prototype sink hooks still fire inside closed roots.

### m5 — DOMSINK-04 "pollution-source-only is Firm-able as a source finding" risks Firm-without-execution conflation
The honesty ceiling is `Firm` = flow+execution (`sidecar_executor.rs:279-283`). A "Firm source finding" is defensible ONLY if it is a **distinct kind** (e.g. `dom: prototype-pollution-source`) whose Firm rests on the **pollution primitive observably executing** (the write to `Object.prototype.x` was confirmed), NOT rendered as `xss: taint`/`xss: execution` Firm. As worded it could read as a Firm XSS claim without a firing chain. **RESHAPE:** pin the source finding to its own kind and state its Firm basis (pollution primitive executed) is separate from the gadget-chain Firm (`__xss` fires). Keep the (correct) "gadget chain is a finding ONLY with execution."

### m6 — DOMTAINT-01 may depend on the DEFERRED "value-context classification"
Phase rationale says char-provenance "depends on the sink **value-context capture** from the breadth phases" (`v20-SUMMARY.md:98`), yet "value-context classification at every sink (HTML/attribute/URL/code)" is in **Future Requirements** (deferred, `REQUIREMENTS.md:127-128`). If DOMTAINT-01 needs only match **position/length** within the sink value (lighter than context classification), the deferral is fine. **RESHAPE:** clarify in DOMTAINT-01 that the anchor needs only match-span position/length, NOT the deferred value-context class — otherwise it has an unbuilt dependency.

### m7 — SEC-21 gate-order text vs actual code order (cosmetic)
SEC-21 says "scope→method→destructive"; `url_allowed` actually orders `file:`-deny → scope → destructive-URL blocklist → destructive-method default-deny (`sidecar/src/main.rs:435-472`). This mirrors the invariant text and is pre-existing (not v20-introduced), but the description is imprecise. **RESHAPE (optional):** state the true order (scope → destructive-URL → method) so the new `url_allowed` denial tests (pushState/clobber/web-component) assert against the real sequence.

---

## What is genuinely sound (verified, not assumed)

- **DOMSPA-01 egress:** in-page pushState/hashchange issue no request; the interceptor is spawned *before* the top `page.goto` (`main.rs:290` before `:296`) and the fully-qualified nav URL is operator-supplied (`taint_nav_url`, `:295`), so no `page.goto` to a guessed URL. `history.pushState` is same-origin by browser constraint, so frontier scope-filtering is satisfied by construction. Correct.
- **DOMSINK-03 (clobbering)** and **DOMTAINT-02 (sanitizer-bypass):** both specify a real oracle + FIRING negative control + `Firm`-only-on-execution, matching the shipped per-family discipline (`v20-PITFALLS.md:35-37,156-159`). Honest.
- **DOMFIT `let-f` + cfg discipline:** `score()` uses the shadowing `let f = f + …` rebind at the END of the chain (`fitness.rs:126-133`), `Weights` cfg-gates every added field (`:39-49,67-73`), `Default` stays 5 fields under `default` (`:57-62`). Appending a `dom-xss`-gated `w_dom` link is byte-safe. `score()` is pure → "no new RNG draw" (DOMFIT-02) is accurate.
- **BUILD-38:** the `sidecar` feature gates only the non-deterministic real-Chrome test out of the default gate and the test is also `#[ignore]` (`Cargo.toml:173-177`); the DEFAULT suite tests the pure-Rust `absorb`/tier/`url_allowed` halves — matches the requirement.
- **No bootstrapping gap for the BASE `w_dom`:** the v4 marker flows (`taint_findings`) already exist, so `w_dom` has a confirmed subset to reward at the foundation phase before any Axis-3 family lands; DOMFIT-01's "wire to a gadget family only after its oracle is non-vacuous" correctly defers gadget-family reward.

---

## Reshape summary (for the fold)

| ID | Grade | One-line reshape |
|---|---|---|
| B1 | BLOCKER | Gate the `TAINT_SOURCES` 3-source extension under `#[cfg(dom-xss)]`; resolve DOMSINK-01 ↔ BUILD-37. |
| M1 | MAJOR | Define "confirmed" = Firm-tier; count Firm-only delta; confront per-run Firm coarseness; tighten steering prose. |
| M2 | MAJOR | Anchor = offset/length (non-leaking), never marker substring; add SEC-21 redaction test. |
| M3 | MAJOR | Add TT paired oracle + FIRING negative control (enforce→NotObserved fires; report-only→reported). |
| M4 | MAJOR | Add capability-status+reason wire channel; feature-gate DOM `§9.3` rows to keep default byte-identical. |
| M5 | MAJOR | Fresh browser CONTEXT (or clear storage/cookies) per sequence; exclude carryover from the delta. |
| M6 | MAJOR | Split ablation: net-free synthetic-outcome fitness test (delta==count·w) + separate `#[ignore]` real-Chrome E2E. |
| m1–m7 | MINOR | helper cfg; drop carrier hedge; soften router signal; closed-shadow nuance; PP source kind; value-context dep; gate-order text. |

*Interrogation complete. Verdict: **RESHAPE-NEEDED** (1 BLOCKER · 6 MAJOR · 7 MINOR). Re-interrogate after fold, before co-driver LOCK.*
