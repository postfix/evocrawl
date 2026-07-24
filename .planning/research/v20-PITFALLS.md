# Pitfalls Research — v20.0 Deep DOM-XSS

**Domain:** DAST security crawler — adding *deep client-side DOM-XSS detection* (evolutionary taint feedback, SPA reach, client-side gadget families, higher-fidelity taint) to a mature Rust engine driving **chromiumoxide 0.9.1** over CDP in a **disjoint opt-in `sidecar/` crate**.
**Researched:** 2026-07-24
**Confidence:** HIGH (headline FP + determinism + invariant sections read against real code `sidecar/src/main.rs`, `src/evo/{sidecar_executor,fitness}.rs`, `tests/sidecar_exec_xss.rs`, and external technique literature); MEDIUM on exact phase numbering (v20 roadmap not yet cut — phases start at **112**).
**Grounding key:** internal cites are `file:line`; external cites are named sources in the Sources section.

---

## Executive frame — what makes v20 structurally different from v4

v4 shipped the sidecar as a **detection-only** Tier-5 capability: it *observes* execution-XSS (`window.__xss`/alert hooks, `main.rs:40-47`), MutationObserver reveal edges (`main.rs:110-138`), and **FULL-marker** source→sink taint flows (`taintCheck`, `main.rs:51-68`, esp. `:60` "FULL marker match only"), then maps them to `xss: execution` / `xss: taint` findings in `absorb` (`sidecar_executor.rs:256-333`). Taint has **never fed the GA** — the sidecar's `absorb` returns `calibrated_ops=0 … confirmed_undoc_ops=0` (`sidecar_executor.rs:320-331`), so `w_discover`/`w_novel_ops` are inert on the sidecar path and there is **no `w_dom` term at all**.

v20's four axes each attack a different hard boundary:
1. **Axis 1 (`w_dom` fitness term)** closes the detection↔fitness loop — the first time a *client-side observation* steers GA selection. That is where determinism, ablation-attributability, and byte-stable-default fitness collide.
2. **Axis 2 (SPA reach)** adds client-side navigation (hash/history/pushState) + shadow-DOM/web-component traversal — the first time the sidecar mutates the *client route* and reaches into *closed/opaque* DOM regions, which is where new egress paths and honesty-opacity traps live.
3. **Axis 3 (gadget families)** adds Trusted-Types-aware detection, DOM clobbering, and prototype-pollution→gadget chains — **the single most FP-prone class in the whole DAST literature** (DOM Invader, USENIX'25 DOMino). This is the headline false-positive risk.
4. **Axis 4 (higher-fidelity taint)** replaces FULL-marker-only matching with char/substring provenance + partial-flow + sanitizer-bypass witnesses — which *raises* the honest ceiling but also multiplies the ways to over-claim `Firm`.

Every pitfall below traces to one of these. **False-positive discipline (§Pitfall 1) and real-Chrome determinism (§Pitfall 2) are the headline sections** — they are the two risks that can silently invalidate the entire milestone.

---

## Critical Pitfalls

### Pitfall 1: Gadget-family over-claim — "reachability ≠ exploitability" (THE CENTRAL RISK)

**What goes wrong:**
A DOM-clobbering / prototype-pollution / Trusted-Types finding is emitted (or worse, fed to `w_dom`) when the engine only proved a *source reaches a gadget-relevant name/property*, not that a script actually **executes**. Client-side gadget families are the most FP-prone class in DAST: a polluted `Object.prototype.x` or a clobberable `id=foo` is only a vulnerability **if a downstream gadget consumes it into a code/HTML sink under attacker control** — and most do not. Scanners routinely report "prototype pollution source found" / "clobberable name found" as if it were XSS.

**Why it happens:**
The three gadget families are *two-stage*: stage 1 is a **source** (pollutable `__proto__`, clobberable `name`/`id`, a TT-guarded sink), stage 2 is a **gadget** (code that reads the polluted/clobbered value and passes it to `eval`/`innerHTML`/`script.src`). Tools over-claim by firing on stage 1 alone. The current `taintCheck` (`main.rs:51-68`) records a *source→sink pair* — it has **no notion of a gadget chain**, so a naive v20 extension that just adds `__proto__`/clobbering "sources" to `st.markers` would emit a flow the moment the marker *appears near* a sink, with zero proof the chain fires. The literature is explicit that gadget **exploitation** (stage 2) "remains underdeveloped" even in research tools (USENIX'25 DOMino), and that Burp's DOM Invader only claims a prototype-pollution XSS after it **auto-generates a PoC that actually calls `alert`** (PortSwigger DOM Invader docs) — i.e. execution confirmation, not reachability.

**How to avoid:**
- **Per-family real oracle + FIRING negative control is load-bearing, not ceremony.** Every family ships (a) a fixture where the full chain genuinely fires `window.__xss`/`alert` (the shipped execution sentinel, `main.rs:40-47`) and (b) a *firing* negative control — a benign fixture that has the stage-1 source but **no consuming gadget**, which MUST stay `NotObserved`. If the negative control ever turns "positive," the oracle is vacuous and the build fails. This mirrors the shipped per-family discipline ("every family ships a real oracle + a FIRING negative control", locked invariant; existing pattern `discover_witness.rs:223-258` in the HTTP world).
- **Tier the confidence exactly as v4 does.** A gadget chain corroborated by real JS execution on the same run = `Firm` (flow+execution, `sidecar_executor.rs:279-283`). A gadget **reachability** without execution = at most `Tentative`, and a *clobberable-name-only* / *pollutable-property-only* observation is **surface fact, never a finding** (mirror the v19 "discovered ops are SURFACE facts, not SARIF results" rule). NEVER let a stage-1-only observation contribute to `w_dom` at `Firm` weight.
- **Prefer PoC-execution confirmation over static gadget matching.** The sidecar already owns a live Chrome; the cheapest sound oracle is to *drive the polluted/clobbered state and observe whether `__xss` fires*, exactly like DOM Invader's PoC generation — not to pattern-match "dangerous property present."

**Warning signs:**
- A new gadget "finding" that fires on a fixture with the source present but no sink-consuming gadget.
- `w_dom` reward correlating with the number of *clobberable names* rather than *confirmed executions*.
- A per-family firing negative control that passes even when you comment out the real gadget.
- Finding counts jumping by 10× on framework-heavy SPAs (Object.prototype is polluted by many benign libraries).

**Phase to address:** **Axis 3 (gadget families) — the first gadget-family phase (≈P114–P116).** Each family's oracle+control ships in the same phase that adds the family; no family lands without its firing control. Axis 1 (`w_dom`) must not be wired to a family until that family's oracle is proven non-vacuous.

---

### Pitfall 2: Real-Chrome non-determinism leaking into the default test gate (THE HEADLINE DETERMINISM RISK)

**What goes wrong:**
Async DOM settle, event-loop races, MutationObserver microtask timing, framework re-render batching, and post-navigation reflow make sink observation **flaky**. If any of this is exercised by the DEFAULT `cargo test`, the deterministic net-free suite becomes flaky and the byte-stable-default guarantee is dead. Concretely: v20's SPA reach (Axis 2) waits for a client route transition to *settle* before reading `st.flows`; get the wait wrong and the same page yields a flow on one run and not the next.

**Why it happens:**
The shipped sidecar reads sinks with a **single post-settle poll** — `read_flows` does one `eval` of `window.__evocrawl.flows` (`main.rs:506-518`) after a **fixed 120 ms `settle()` sleep** (`main.rs:599-602`). That fixed sleep is already a race: `<img onerror>` and MutationObserver microtasks *usually* land inside 120 ms, but SPA route transitions (history/pushState → framework router → async data fetch → re-render → sink) routinely exceed it. Widening the sleep slows every run and still races; the deterministic fix is *event-driven*, not *longer sleep*. The literature confirms async flows in modern frameworks are a first-class gap for taint tools ("no benchmark covers … asynchronous flows", Taintaru/IJRASET). The determinism trap is that a real-Chrome test *feels* like the right way to prove Axis 2, but real Chrome is inherently non-deterministic and MUST stay out of the default gate.

**How to avoid:**
- **Mirror the v4 real-Chrome test partition exactly.** Real-browser acceptance tests are `#![cfg(feature = "sidecar")]` **and** every test `#[ignore]` (`tests/sidecar_exec_xss.rs:4-13,45-47`). v20's SPA/gadget/taint-fidelity real-Chrome tests go in the same partition — never in the default suite. The DEFAULT gate tests the *pure Rust* halves: `absorb` flow→finding mapping, tier logic, egress `url_allowed` decisions, corpus/marker minting — all seeded ChaCha, net-free (the existing `sidecar_executor.rs` unit tests + `sidecar_ipc.rs` are the template).
- **Replace fixed `settle()` sleeps with bounded event-driven waits inside the sidecar JS.** Poll `st.flows.length`/a "route settled" flag with a hard timeout cap, or hook the framework's `popstate`/router-complete + a `requestIdleCallback`/microtask-drain barrier, rather than trusting a wall-clock sleep. Determinism of the *core* is unaffected (the sidecar's non-determinism is quarantined behind the stdio boundary and the `#[ignore]` partition); what matters is the DEFAULT suite never depends on real timing.
- **Post-settle polling race is a KNOWN failure mode:** a single poll can read `st.flows` before the async sink fires. Use *idempotent accumulation* — `st.flows` is append-with-dedup (`main.rs:61-66`), so multiple bounded polls that converge are safe; a one-shot read is not.
- **Keep every real-Chrome assertion tolerant of ordering** (assert *set membership* of flows, never Vec order/index) — real Chrome will not reproduce insertion order across runs.

**Warning signs:**
- A sidecar test that passes locally but flakes in CI or under load.
- Any real-Chrome test *not* behind both `#[cfg(feature="sidecar")]` and `#[ignore]`.
- `settle()` durations being tuned upward to "fix" flakiness (symptom of a race, not a fix).
- Default `cargo test` count changing between runs, or a default test that spawns a browser.

**Phase to address:** **Axis 2 (SPA reach) — the SPA-navigation phase (≈P113) owns the event-driven settle replacement; the test-partition discipline is a cross-cutting acceptance clause on EVERY v20 phase.** The determinism ablation (Pitfall 3) and this partition together are the milestone's "determinism/FP-control central hazard."

---

### Pitfall 3: Fitness-contract destabilization — `w_dom` shifts GA selection / breaks byte-stable default fitness

**What goes wrong:**
Adding a sixth/seventh fitness term (`w_dom`) perturbs the linear sum `f = Σ oᵢ·wᵢ` (`fitness.rs:108-135`). Done wrong it (a) changes the DEFAULT scalar fitness → default GA selection shifts → default binary behaviour changes (byte-stability violated), (b) makes the "GA steers toward DOM-injectable surface" claim un-attributable to the term (fixture noise, not the term, drives the delta), or (c) introduces a `let mut f` / reordered RNG draw that breaks determinism and `persist` resume.

**Why it happens:**
Fitness is on the always-compiled `src/evo/fitness.rs` path. The shipped `Weights` struct is byte-identical under `default` *only because* every new field is `#[cfg(feature = "discover")]` (`fitness.rs:39-49,67-73`) and every new term is appended as a **shadowing `let f = f + …` rebind** (`fitness.rs:126-133`), which "compiles to nothing under `default` … `let f = expr; f` is a trivial binding" (`fitness.rs:124-125`). A naive `w_dom` added as a struct field without cfg-gating, or as `let mut f; f += …`, or inserted mid-expression, changes the default `Weights` layout and/or the default score. Attribution fails the same way v13's original moot-fitness gap did — rewarding a raw count instead of a *confirmed* subset lets fixture noise carry the ablation.

**How to avoid:**
- **`w_dom` is a `#[cfg(feature = "sidecar")]` (or the appropriate client-side feature) field**, appended to `Weights` AFTER the existing cfg-gated fields, so the DEFAULT `Weights` stays the 5-field byte-identical struct (`fitness.rs:57-62`). Confirm the default-graph carrier feature: the fitness field must be gated on whatever feature carries the sidecar client-side observation into `SequenceOutcome`, and the corresponding `SequenceOutcome` counter (e.g. `confirmed_dom_flows`) added under the same cfg (mirror `sidecar_executor.rs:320-331`).
- **Use the v19-P110 `let-f` rebind pattern verbatim.** Append `#[cfg(feature="…")] let f = f + (o.confirmed_dom_flows as f64) * w.w_dom;` at the END of the rebind chain (`fitness.rs:126-133`) — never `let mut f`, never mid-expression. Under `default` it is dead code → shipped fitness byte-identical.
- **Reward ONLY the confirmed subset.** `w_dom` reads a **confirmed-execution / Firm** DOM-flow count, never raw `taint_flows` or stage-1 reachability (ties directly to Pitfall 1). A `Tentative` flow contributes zero, exactly as `w_discover` rewards only `calibrated_ops` and `w_novel_ops` only `confirmed_undoc_ops` (`fitness.rs:121-133`).
- **Pre-register the ablation BEFORE the run (v13/v15 discipline).** A net-free (or `#[ignore]`d real-Chrome) fixture with a known DOM-injectable surface: `w_dom`-ON reaches it and the fitness delta == `confirmed_dom_flows·w_dom`; `w_dom=0` (blind control) does not. Single-reading gate + multi-seed panel (clone `discover_fitness.rs` ablation shape). Weight default should sit BELOW `w_surface(20)` (the calibration fallback — if the DOM signal is noisy, surface exploration still leads) and be justified in the pre-registration, mirroring `w_discover=12.0`/`w_novel_ops=12.0` (`fitness.rs:63-73`).
- **Preserve RNG-call order.** The GA operator sequence must be unchanged; `w_dom` is a *scoring* term, it must not add an RNG draw. `persist` resume determinism test must stay green.

**Warning signs:**
- Default `cargo test` count or any default fitness/selection golden changing.
- `Weights` `Default::default()` no longer 5 fields under `default`.
- An ablation whose ON−OFF delta ≠ exactly `count·weight` (noise leaking in).
- `let mut f` anywhere in `score`, or a term inserted before the `default`-live sum.

**Phase to address:** **Axis 1 (`w_dom` fitness term) — the fitness phase (≈P112, foundation).** The pre-registered ablation is that phase's centerpiece acceptance; the byte-stable-default proof (cfg-coverage + fitness golden) is its gate.

---

### Pitfall 4: Dependency-graph / self-containment leak

**What goes wrong:**
A new crate (a JS parser, an HTML sanitizer, a CDP helper, a fuzzing lib) accidentally enters the **DEFAULT** dependency graph — breaking the `a7753795…` sha invariant — OR a sidecar-only crate is added that is NOT banned-class-clean (OpenSSL / native-tls / `*-sys` / aws-lc / protoc), breaking the sidecar's pure-Rust guarantee.

**Why it happens:**
Two subtle mis-framings. First, the invariant is **not** "compiled default binary byte-identical" — `a7753795…` is a **cargo-tree DEP-GRAPH sha of the DEFAULT `-e no-dev` graph** (`REQUIREMENTS-INTERROGATION-v19.md:42`; `banned_dep_gate.rs:397`). Intra-crate neutrality is proven separately by **`nm` cfg-coverage on NAMED symbols** — and cfg-coverage is *blind to anonymous `.rodata`* (a `const &[&str]` corpus inlined with no named symbol passes both gates silently — the v19 ✎I-M4 trap, `REQUIREMENTS-INTERROGATION-v19.md:54`). Second, the sidecar graph is **physically disjoint** — `evocrawl` never lists `evocrawl-sidecar` or chromiumoxide (BUILD-06, `sidecar_executor.rs:1-18`, `main.rs:14-16`) — so it is tempting to think "sidecar can pull anything." It cannot: sidecar deps must be pure-Rust + banned-class-clean, because the sidecar is the ONLY self-containment breaker and it must not drag in native crypto/FFI.

**How to avoid:**
- **Prefer ZERO new crates.** Most of v20's depth is achievable in injected JS (`INIT_SCRIPT`, `main.rs:35-179`) + the existing dep-free wire types (`WireTaintMarker`/`WireTaintFlow`, `proto/src/lib.rs`). Trusted-Types detection, DOM clobbering probes, prototype-pollution PoC, char-provenance markers, SPA route-driving — all are *JS strings the sidecar injects*, not Rust crates. This is the single strongest lever.
- **Any unavoidable new crate lands ONLY in the sidecar graph**, and is verified pure-Rust + banned-class-clean *before* recommendation: no OpenSSL/native-tls, no `*-sys`, no aws-lc, no protoc/prost-build, no C toolchain. State which graph it lands in and cite the audit.
- **Re-assert the DEFAULT sha at every phase boundary** — `cargo tree -e no-dev | sha256sum == a7753795…` + `git diff -- Cargo.lock` empty for the default graph (the shipped keystone check, held across v10–v19).
- **Add every new default-carrier symbol to the cfg-coverage marker list.** If Axis 1's `w_dom`/`confirmed_dom_flows` add named symbols to an always-compiled crate, they must be `#[cfg]`-gated AND enrolled in the marker gate (`discover_cfg_coverage.rs` pattern) or the gate is vacuous for them.
- **Guard against the `.rodata` blind spot:** any embedded JS payload / wordlist compiled into a default-carrier path must be under the client-side feature cfg so it is absent from default; don't rely on the sha (graph-blind) or nm (symbol-blind) alone to catch an inlined `const &str`.

**Warning signs:**
- `Cargo.lock` default diff non-empty at a phase boundary.
- `cargo tree -e no-dev` sha ≠ `a7753795…`.
- A sidecar `Cargo.toml` line pulling a `-sys` / native-tls / openssl crate.
- New JS payload constants living outside a client-side cfg block.

**Phase to address:** **Cross-cutting — the BUILD requirement (every phase's gate).** The final BUILD phase (milestone close) re-asserts the full battery; but the sha + Cargo.lock check is a per-phase acceptance clause because a leak is cheapest to catch at the phase that introduces it.

---

### Pitfall 5: Egress-policy bypass via new client-side navigation or shadow-DOM sinks

**What goes wrong:**
Axis 2's SPA navigation (pushState / hashchange / history) or Axis 3's shadow-DOM / web-component sink traversal creates a **client-side send path that skips the CDP-Fetch-interception gate**, or a destructive/mutating client action (a clobbered form auto-submit, a router-triggered POST) fires without `--allow-destructive`. Result: the sidecar makes off-scope or state-changing requests the core would have blocked — violating black-box/read-safe.

**Why it happens:**
The egress gate is the **CDP Fetch domain interceptor** (`spawn_interceptor`/`request_allowed`/`url_allowed`, `main.rs:396-472`) mirroring the ONE core `Harness` gate order (scope → destructive-URL → method/destructive default-deny, `main.rs:432-472`). It gates *network requests*. But SPA navigation is subtle: `history.pushState`/`hashchange` change the URL **without a network request** — so a router that then issues a `fetch()` IS intercepted, but a naive v20 implementation that drives navigation by calling `page.goto()` or by clicking cross-origin links could route around the interceptor, or a client action could trigger a same-page form submit that the dispatcher (`__evocrawl_do`, `main.rs:141-177`) fires via `form.requestSubmit()` (`main.rs:170`) — which the interceptor DOES catch, but only if interception is active and the gate covers the method. Shadow DOM adds opacity: a sink inside a closed shadow root may be *unreachable* to the hook (Pitfall 6) but a web-component's internal `fetch` still egresses.

**How to avoid:**
- **Every new client action routes through the DOM dispatcher and every egress rides the Fetch interceptor — extend, never bypass.** New SPA navigation must be driven *inside the page* (dispatched events / router API) so any resulting request hits `spawn_interceptor`; NEVER add a `page.goto()` to an operator-uncontrolled/guessed URL that skips the gate. Client-route changes that issue no request need no gate; the *request* they eventually trigger is what must be intercepted.
- **Re-assert the gate order for the new surface.** `url_allowed` (`main.rs:432-472`) is unit-testable without live CDP — add cases proving a pushState-triggered off-scope `fetch`, a clobbered-form POST, and a web-component internal request are all DENIED (scope/method/destructive), mirroring the core `harness.rs` order. Destructive/mutating client actions stay `PolicyBlocked` without `--allow-destructive`.
- **Send-monopoly discipline extends to new sidecar code.** The core half (`sidecar_executor.rs`) issues no HTTP (`:16-18`); keep it that way — the ONLY egress is the browser's, gated client-side. The send-monopoly scan must cover any new `src/evo/**` / sidecar-carrier files and FIRE under `test-bypass`.
- **Hook sinks even inside open shadow roots**, but treat closed shadow roots as opaque (Pitfall 6) — do not "solve" opacity by disabling interception or widening scope.

**Warning signs:**
- A `page.goto`/`Page::navigate` call in the sidecar taking a guessed or page-derived URL without a prior scope check.
- A real-Chrome run making a request to an off-scope host (visible in Chrome's netlog / the interceptor's deny count staying zero when it should fire).
- A new client action that mutates target state on a read-safe run.
- `url_allowed` unit tests not covering the pushState/clobber/web-component vectors.

**Phase to address:** **Axis 2 (SPA reach) — the SPA-navigation phase (≈P113) owns the interceptor-coverage extension + its firing denial tests; the SEC requirement re-asserts it at close.** Shadow-DOM sink egress is owned by the shadow-DOM/web-component sub-phase.

---

### Pitfall 6: Honesty-ceiling traps — Firm without execution, chain-that's-only-reachability, NotObserved≡NotPresent, closed-shadow opacity

**What goes wrong:**
The finding claims more than the evidence supports: (a) `Firm` on a taint flow with no confirmed execution; (b) a "gadget chain" that is only *reachability* (source → gadget-relevant name) with no proven sink execution; (c) conflating `NotObserved` (we didn't see it) with `NotPresent` (it isn't there) — especially when a **closed shadow root** or a framework we don't traverse hid the sink; (d) Axis 4's char/substring provenance inflating confidence by matching a *partial* marker that a sanitizer actually neutralized.

**Why it happens:**
The fidelity vocabulary is load-bearing and easy to erode. `Firm` is defined as **flow + execution on the SAME run** (`sidecar_executor.rs:279-283`); `Tentative` is flow-alone. Axis 4 deliberately relaxes the *matching* (FULL-marker → substring/char provenance, replacing the `main.rs:60` full-match) — which is correct for *detection sensitivity* but dangerous for *confidence*: a substring of a marker appearing at a sink is weaker evidence than the full marker, and a sanitizer that HTML-encodes or `encodeURI`s the payload (the classic NDSS'18 DOMsday `encodeURI` example) produces a *partial* match that is NOT exploitable. Closed shadow DOM is genuinely opaque — `element.shadowRoot` returns `null` for `mode:'closed'`, so a sink inside it is invisible to the hooks; reporting its absence as `NotPresent` is a false negative dressed as a clean result.

**How to avoid:**
- **Keep the tier definitions exactly.** `Firm` REQUIRES execution corroboration on the same run (`sidecar_executor.rs:279-283`) — Axis 4's richer matching must NOT promote a flow to `Firm` without `xss_execution`. A partial/char-provenance flow with no execution is `Tentative` at most; a *sanitizer-bypass witness* is `Firm` ONLY when the bypass payload actually executes.
- **A gadget chain is a finding ONLY with execution.** Reachability of a gadget-relevant name/property is `Tentative`/surface fact, never a claimed "chain." Emit the chain as `Firm` only when the full source→gadget→sink→`__xss` path fires (Pitfall 1 discipline).
- **`NotObserved ≠ NotPresent` is a rendered distinction, not a mood.** When a closed shadow root, an un-traversed framework, or a settle-timeout prevented observation, render `NotObserved` (with the reason) — never `NotPresent`. Add explicit "closed shadow root encountered — contents opaque" honesty output; do not pretend closed shadow DOM was scanned. This mirrors the shipped `§9.3` honest-ceiling pattern (import=Degraded / mutate=PolicyBlocked honesty from v10/v18).
- **Sanitizer-bypass witnesses need a firing control too:** a fixture where the sanitizer CORRECTLY neutralizes the payload MUST stay `NotObserved`/`Tentative` (the sanitizer worked), and only a genuine bypass fires `Firm`. Without this control, char-provenance will over-claim on every sanitized-but-reflected value.
- **Trusted-Types-aware detection is a NEGATIVE signal to honor:** if `require-trusted-types-for 'script'` is enforced (W3C TT spec; web.dev), string sinks THROW a `TypeError` and the injection is blocked — so a taint flow into a TT-guarded sink is `NotObserved`/not-exploitable, not a finding. Detect the TT enforcement state and downgrade accordingly; over-claiming XSS on a TT-protected sink is a classic FP.

**Warning signs:**
- Any `Firm` finding whose run has `xss_execution == false`.
- A "gadget chain" finding with no execution sentinel.
- Zero `NotObserved` results on a site known to use closed shadow DOM or a framework you don't traverse (suspicious — implies everything was claimed observed).
- Char-provenance findings on values that a sanitizer demonstrably encoded.
- XSS claimed on a page sending `Content-Security-Policy: require-trusted-types-for 'script'`.

**Phase to address:** **Axis 4 (higher-fidelity taint) — the char-provenance / partial-flow / sanitizer-bypass phase (≈P117) owns the tier-preservation + sanitizer-bypass control; Axis 3 owns the Trusted-Types-aware downgrade + gadget-chain-needs-execution rule; the closed-shadow opacity honesty is owned by the shadow-DOM sub-phase of Axis 2.**

---

## Technical Debt Patterns

| Shortcut | Immediate Benefit | Long-term Cost | When Acceptable |
| --- | --- | --- | --- |
| Widen the fixed `settle()` sleep (`main.rs:600`) instead of event-driven waits | Fewer flakes today | Every run slower; still races on slow SPAs; masks the real settle bug | **Never** for the settle mechanism; OK as a *cap* on a bounded event-driven poll |
| Feed raw `taint_flows` (not confirmed subset) to `w_dom` | Simpler wiring | GA gamed by fixture noise; ablation un-attributable; FP inflation | **Never** — reward only Firm/confirmed (Pitfall 3) |
| Emit stage-1 gadget observation (clobberable name, pollutable prop) as a finding | Bigger "coverage" number | Massive FP rate on framework SPAs; erodes trust; violates honest-status invariant | **Never** as a finding; OK as clearly-labelled surface fact |
| Report closed-shadow-DOM regions as clean/`NotPresent` | Cleaner-looking output | False negatives sold as assurance | **Never** — render `NotObserved` with reason |
| Drive SPA navigation via `page.goto()` to a page-derived URL | Easy reach | Can bypass the Fetch-interception gate → SSRF/off-scope egress | **Never** — route through in-page events so requests hit the interceptor |
| Add a small JS-parser/sanitizer crate to the sidecar for gadget analysis | Faster gadget matching | Risk of banned-class dep; grows the only self-containment breaker | Only if pure-Rust + banned-class-clean AND JS-injection can't do it |
| Put a real-Chrome assertion in the default suite "just this once" | Proves Axis 2 end-to-end now | Flaky default gate; byte-stable-default dead | **Never** — `#[cfg(feature="sidecar")]` + `#[ignore]` |

## Integration Gotchas

| Integration | Common Mistake | Correct Approach |
| --- | --- | --- |
| chromiumoxide / CDP Fetch domain | Assuming interception covers navigation URL changes | pushState/hashchange issue NO request; gate the `fetch`/XHR they trigger — drive navigation in-page so requests hit `spawn_interceptor` (`main.rs:396-420`) |
| MutationObserver + framework re-renders | One-shot `read_flows` poll after fixed sleep | Idempotent append-dedup accumulation (`main.rs:61-66`) + bounded event-driven poll; assert set membership, not order |
| Closed shadow DOM | Traversing `element.shadowRoot` and assuming it's non-null | `mode:'closed'` → `shadowRoot === null`; hook at attach time for *open* roots, render `NotObserved` for closed |
| Trusted Types enforcement | Reporting XSS on a TT-guarded string sink | Detect `require-trusted-types-for 'script'`; a blocked (throwing) sink is not exploitable → downgrade (W3C TT; web.dev) |
| Prototype pollution across libraries | Treating any `Object.prototype` write as attacker-controlled | Only a *source-reachable* pollution feeding a *consuming gadget* to an execution sink; confirm with a firing PoC (DOM Invader model) |
| Core↔sidecar wire (`proto/src/lib.rs`) | Adding a browser type to the wire crate | Wire stays dep-free; new provenance rides `WireTaintFlow`-shaped additive fields only |

## Performance Traps

| Trap | Symptoms | Prevention | When It Breaks |
| --- | --- | --- | --- |
| Per-candidate real-Chrome navigation cost | Sidecar throughput collapses on large populations | The sidecar drives one request at a time (`Driver`, `main.rs:228-234`); keep GA population/gene budgets bounded; sidecar is opt-in, not the default path | Large SPA + big GA population |
| Unbounded settle polling | Each evaluation waits full timeout even when flow already fired | Poll-until-converged with early exit + hard cap, not fixed max sleep | Every slow-network SPA |
| Prototype-pollution scan on framework-heavy pages | Combinatorial gadget search over many polluted props | Cap candidate props to a seeded corpus; confirm-by-execution instead of exhaustive matching | React/Vue/Angular apps with many libs |
| Char/substring provenance over long strings | O(markers × sink-value-length) matching per sink call | Bound marker count (seeded); use fixed-window substring, not all-substrings | Very large innerHTML assignments |

## Security Mistakes

| Mistake | Risk | Prevention |
| --- | --- | --- |
| SPA navigation reaching off-scope origin via `page.goto` | SSRF / off-scope egress from the crawler | Route all navigation-triggered requests through the Fetch interceptor; scope-check like `url_allowed` (`main.rs:432-472`) |
| Clobbered/router-triggered mutating request on a read-safe run | Target state change without `--allow-destructive` | Destructive/method gate in the interceptor stays `PolicyBlocked` by default (`main.rs:454-472` order) |
| Marker payload leaking into evidence/logs | Secret/PII or high-entropy marker in output | Keep the shipped redaction/hygiene discipline; markers are minted per-run, sources dropped if unminted (`sidecar_executor.rs:285-288`) |
| Web-component internal `fetch` un-gated | Hidden egress path | Interception is page-global (covers component-internal requests); assert with a firing denial test |
| Trusted-Types PoC that actually mutates Object.prototype on a shared page | Pollutes subsequent evaluations (cross-run contamination) | Fresh page per sequence (`main.rs:6` "opens a fresh page"); never persist pollution across evaluations |

## UX Pitfalls

| Pitfall | User Impact | Better Approach |
| --- | --- | --- |
| Reporting gadget *reachability* as "XSS" | Operator chases non-exploitable noise, loses trust | Only execution-confirmed chains are findings; reachability is labelled surface fact |
| Silent `NotObserved` (no reason) on closed shadow / un-traversed framework | Operator assumes "clean" | Render the reason ("closed shadow root — opaque", "framework X not traversed") |
| Firm/Tentative used loosely in output | Operator can't triage | Preserve `xss: taint` vs `xss: structural` vs `xss: execution`; Firm=flow+execution only |
| No indication the sidecar is opt-in / non-default | Operator confused why default build lacks DOM-XSS | Document sidecar as opt-in Tier-5; honest §9.3 coverage rows |

## "Looks Done But Isn't" Checklist

- [ ] **`w_dom` fitness term:** Often missing the **cfg-gate + let-f rebind** — verify default `Weights` is still 5 fields and default fitness golden byte-identical (`fitness.rs:57-62,126-133`).
- [ ] **Each gadget family:** Often missing the **FIRING negative control** — verify the control turns red when the real gadget is removed (not just that the positive fires).
- [ ] **SPA settle:** Often missing **event-driven wait** — verify flows are read after a bounded convergence poll, not a fixed sleep; assert set-membership.
- [ ] **Real-Chrome tests:** Often missing the **partition** — verify every one is `#[cfg(feature="sidecar")]` AND `#[ignore]` and NONE run in default `cargo test`.
- [ ] **Egress gate:** Often missing **pushState/clobber/web-component denial cases** — verify `url_allowed` unit tests cover off-scope + destructive for the new vectors.
- [ ] **Trusted Types:** Often missing the **TT-enforced downgrade** — verify a TT-guarded sink yields `NotObserved`, not a finding.
- [ ] **Closed shadow DOM:** Often missing the **opacity honesty** — verify closed roots render `NotObserved` with reason, never `NotPresent`.
- [ ] **Dep graph:** Often missing the **per-phase sha re-assert** — verify `cargo tree -e no-dev` sha `a7753795…` + empty default `Cargo.lock` diff at the boundary; any new crate is sidecar-only + banned-class-clean.
- [ ] **cfg-coverage:** Often missing **new symbol enrollment** — verify every new default-carrier symbol is in the marker list (else the gate is vacuous).
- [ ] **Ablation:** Often missing **pre-registration** — verify the ablation protocol + threshold were written before the run; delta == `count·weight`.

## Recovery Strategies

| Pitfall | Recovery Cost | Recovery Steps |
| --- | --- | --- |
| Gadget-family over-claim shipped | HIGH | Demote family to surface-fact/`Tentative`; add the missing firing control; re-baseline findings; audit any `w_dom` reward it fed |
| Real-Chrome flake in default suite | MEDIUM | Move the test behind `#[cfg(feature="sidecar")]`+`#[ignore]`; replace sleep with event-driven wait; re-confirm default count stable |
| `w_dom` destabilized default fitness | MEDIUM | Re-gate the field + rebind; restore 5-field default `Weights`; re-run default fitness golden + determinism |
| New default-graph crate leaked | HIGH | Revert dep; move to sidecar graph if pure-Rust; re-assert `a7753795…`; if impossible, JS-inject instead |
| Egress bypass found | HIGH | Route the path through the interceptor; add the denial test; re-run send-monopoly under `test-bypass`; audit any off-scope requests made |
| Honesty over-claim (Firm w/o execution) | MEDIUM | Re-tier to Tentative; add execution requirement to the oracle; re-baseline |

## Pitfall-to-Phase Mapping

| Pitfall | Prevention Phase (from P112) | Verification |
| --- | --- | --- |
| 1. Gadget over-claim (FP headline) | Axis 3 gadget phases (≈P114–P116) | Per-family real oracle fires + firing negative control turns red when gadget removed; stage-1-only stays surface fact |
| 2. Real-Chrome non-determinism (determinism headline) | Axis 2 SPA phase (≈P113) + cross-cutting | Every real-Chrome test `#[cfg(sidecar)]`+`#[ignore]`; default count stable across runs; event-driven settle |
| 3. Fitness destabilization | Axis 1 fitness phase (≈P112) | Default `Weights` 5 fields; default fitness golden byte-identical; pre-registered ablation delta == count·weight; multi-seed panel |
| 4. Dep-graph leak | Every phase (BUILD clause) + close | `cargo tree -e no-dev` sha `a7753795…`; empty default `Cargo.lock` diff; new crates sidecar-only + banned-class-clean; cfg-coverage enrolls new symbols |
| 5. Egress bypass | Axis 2 SPA phase (≈P113) + SEC close | `url_allowed` denial cases for pushState/clobber/web-component; send-monopoly fires under `test-bypass`; no off-scope request on read-safe run |
| 6. Honesty-ceiling traps | Axis 4 taint-fidelity phase (≈P117) + Axis 3 (TT) + Axis 2 (closed-shadow) | No `Firm` without execution; sanitizer-bypass control; TT-guarded sink downgraded; closed shadow → `NotObserved` with reason |

*(Phase numbers are advisory — the v20 roadmap/red-team will finalize the cut; the axis→pitfall ownership is the load-bearing mapping.)*

---

## Confidence ledger

- **HIGH** (read against real code + external literature): FP gadget-family discipline (Pitfall 1 — DOM Invader/USENIX'25/PortSwigger), real-Chrome test partition + settle race (Pitfall 2 — `main.rs:506-602`, `tests/sidecar_exec_xss.rs`), fitness cfg+let-f discipline (Pitfall 3 — `fitness.rs:39-133`), dep-graph sha nature + `.rodata`/nm blind spots (Pitfall 4 — `REQUIREMENTS-INTERROGATION-v19.md:42,54`), egress interceptor gate order (Pitfall 5 — `main.rs:396-472`), Firm/Tentative + Trusted-Types semantics (Pitfall 6 — `sidecar_executor.rs:279-283`, W3C TT/web.dev).
- **MEDIUM** (inference from shipped patterns): exact `w_dom` default weight, event-driven-settle implementation details, per-phase numbering (roadmap not cut), closed-shadow honesty rendering surface.
- **LOW:** none load-bearing.
- **Unknowns for downstream research:** whether char/substring provenance can be done purely in injected JS or needs a Rust-side matcher (affects Pitfall 4 dep decision — flag to the stack/features research); which framework routers (React Router / Vue Router / Angular) expose a settle-complete signal usable for deterministic waits; whether the sanitizer-bypass witness needs a DOM sanitizer corpus (potential sidecar-only dep — must be pure-Rust or JS-injected).

## Sources

- **PortSwigger DOM Invader** — prototype-pollution/DOM-clobbering gadget detection confirmed by auto-generated PoC that fires `alert` (execution, not reachability): https://portswigger.net/burp/documentation/desktop/tools/dom-invader/prototype-pollution ; https://portswigger.net/web-security/prototype-pollution/client-side
- **USENIX Security 2025 — "The DOMino Effect: Detecting and Exploiting DOM Clobbering Gadgets"** (Liu et al.): gadget *exploitation* underdeveloped; reachability ≠ exploit. https://www.usenix.org/system/files/conference/usenixsecurity25/sec25cycle1-prepub-858-liu-zhengyu.pdf
- **NDSS 2018 — "Riding out DOMsday: Toward Detecting and Preventing DOM Cross-Site Scripting"** (Steffens et al.): byte-precise provenance; `encodeURI` sanitizer neutralizes a partial-match flow (the char-provenance FP trap). https://mahmoods01.github.io/files/ndss18-dom-xss.pdf
- **W3C Trusted Types spec** + **web.dev "Prevent DOM-based XSS with Trusted Types"** + **Chrome/Lighthouse**: `require-trusted-types-for 'script'` throws on string sinks → a TT-guarded sink is not exploitable. https://www.w3.org/TR/trusted-types/ ; https://web.dev/articles/trusted-types ; https://developer.chrome.com/docs/lighthouse/best-practices/trusted-types-xss
- **TT-XSS (JPDC 2018)** & **Taintaru (IJRASET)**: dynamic taint tracking with automatic verification; async flows + context-sensitive sanitization verification are known gaps (SPA settle relevance). https://dl.acm.org/doi/10.1016/j.jpdc.2017.07.006 ; https://www.ijraset.com/best-journal/taintaru-dombased-xss-detection-using-taint-tracking-863
- **ACM WWW 2021 — hybrid ML DOM-XSS**: labels via taint tracking + PoC exploit confirmation (execution-confirmed ground truth). https://dl.acm.org/doi/fullHtml/10.1145/3442381.3450062
- **Internal (this repo, read at HEAD):** `sidecar/src/main.rs` (INIT_SCRIPT/taintCheck/settle/read_flows/interceptor), `src/evo/sidecar_executor.rs` (absorb/Firm-Tentative/fidelity-ceiling), `src/evo/fitness.rs` (Weights/let-f rebind), `tests/sidecar_exec_xss.rs` (`#[cfg(sidecar)]`+`#[ignore]` partition), `.planning/PROJECT.md:34-74` (v20 axes + locked invariants), `.planning/REQUIREMENTS-INTERROGATION-v19.md:42,54` (sha nature + cfg-coverage blind spots).

---
*Pitfalls research for: EvoCrawl v20.0 — Deep DOM-XSS (evolutionary taint, SPA reach, client-side gadget chains)*
*Researched: 2026-07-24*
