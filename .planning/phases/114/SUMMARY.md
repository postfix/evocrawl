---
author: architect
responsible: engineer
phase: 114
status: complete
verdict: passed
phase_type: implementation
hard_bar: true
security_relevant: true
requirements: [DOMSINK-01, DOMSINK-02]
---

# Phase 114 — Summary (Broadened sink/source oracle + Trusted-Types awareness)

**The taint surface on the now-reachable DOM is widened: nine broadened NATIVE sinks are hooked as
distinct labelled JS sinks (disjoint graph); the taint SOURCES are extended by a NAMED
`#[cfg(feature="dom-xss")] static DOM_XSS_TAINT_SOURCES` (nm-enrolled under dom-xss, ABSENT from
default, default `TAINT_SOURCES` byte-unchanged 5-entry); and Trusted-Types enforcement is observed
with an honest downgrade PLUS a paired FIRING negative control.** All four criteria met, exercised
against real Chrome 150. **DEFAULT dep-graph sha `a7753795…` unchanged; `Cargo.lock` default diff
empty; ZERO new crate any graph (sinks are pure JS, the source item is a named Rust `static`, no
dep); default output byte-identical (TT reasons ride the P113 skip-if-empty capability channel);
default suite 405/0 (unchanged); dom-xss 410/0 (unchanged); sidecar unit tests 6→7; clippy 0 new.**

## What was built (criterion → edit)

- **SC1 — broadened NATIVE sinks (DOMSINK-01):** `sidecar/src/main.rs` `INIT_SCRIPT` adds distinct
  labelled sink hooks: `document.writeln` (`:166`), `Range.createContextualFragment` (`:167`),
  `iframe.srcdoc` (`:168`), `script.text` (`:169`), `script.textContent` (`:172` — hooked on
  `HTMLScriptElement.prototype`, which has its OWN textContent accessor shadowing Node.prototype;
  verified in a live browser), `Element.setAttributeNS` (`:175`), `window.open` (`:179`), `fetch()`
  URL (`:180`), `XMLHttpRequest.open` URL (`:181`). Pure sidecar JS — disjoint graph. **Real-Chrome
  witness:** all nine observed as `location→<sink>` flows in one eval.
- **SC2 — NAMED dom-xss source extension (DOMSINK-01, ✎RT-M4/✎I-B1):** `src/evo/default_executor.rs`
  adds `#[cfg(feature="dom-xss")] pub static DOM_XSS_TAINT_SOURCES: &[&str] =
  &["cookie","opener","searchParams"]` (`:299`) — a **`static`**, not a `const` (DEC-114-1: a const
  is inlined and nm-invisible; a static emits a data symbol). `mint_markers` (`:349`) chains it under
  a cfg branch (default = the 5-entry `TAINT_SOURCES` slice, byte-identical). `taint_seed_script`
  seeds `cookie` (`document.cookie=`, `:709`) + `opener` (assign + defineProperty getter fallback,
  `:711`); `taint_nav_url` (`:726`) appends the `searchParams` marker as a read-safe GET query param
  (location stays fragment-only). Source-order assertions made cfg-aware in both `default_executor.rs`
  and `sidecar_executor.rs`. **nm:** `DOM_XSS_TAINT_SOURCES` present under `--features dom-xss`
  (`D …DOM_XSS_TAINT_SOURCES…`), 0 hits in default; default `TAINT_SOURCES` stays 5-entry.
  **Real-Chrome witness:** cookie/opener/searchParams each observed flowing to a sink.
- **SC3 — Trusted-Types honest downgrade + FIRING control (DOMSINK-02, ✎I-M3):** `INIT_SCRIPT` adds
  `st.tt={enforce,report}` (`:38`), a `securitypolicyviolation` listener (`:67`) mapping
  `require-trusted-types-for` × `disposition` → enforce/report + a `trusted-types` capability row, and
  a TT-aware `sinkGuard` (`:118`) that runs the real sink op first and records the flow only on
  success; a throw-on-string-sink (matched by `ttError` or the enforce flag) records a
  `trusted-types`/`NotObserved` row and leaves the flow unrecorded. `hookMethod`/`hookSetter`/`eval`/
  `Function` route through it. TT reasons cross the boundary on the P113 capability channel (already
  read back). **Real-Chrome witnesses:** enforcing `require-trusted-types-for 'script'` ⇒ the
  `location→innerHTML` flow is `NotObserved` + two `trusted-types`/`NotObserved` caps (throw +
  disposition="enforce"); report-only ⇒ the SAME flow IS observed live + a `trusted-types`/`Observed`
  report-only cap (disposition="report") — the control that turns red if the downgrade over-fires.
- **SC4 — invariants:** DEFAULT sha `a7753795…` + `Cargo.lock` empty re-asserted; nm cfg-coverage
  green over `DOM_XSS_TAINT_SOURCES` (`tests/dom_xss_cfg_coverage.rs:27`); per-family firing controls
  green (broadened sinks; TT enforce/report pair; new-source oracle).

## Files touched

| File | Change |
|---|---|
| `src/evo/default_executor.rs` | NEW `#[cfg(feature="dom-xss")] pub static DOM_XSS_TAINT_SOURCES` (`:299`); `mint_markers` cfg-chains it (`:349`, default byte-identical); mint source-order test made cfg-aware. |
| `src/evo/sidecar_executor.rs` | request source-order test made cfg-aware (chains `DOM_XSS_TAINT_SOURCES` under dom-xss). |
| `sidecar/src/main.rs` | `INIT_SCRIPT`: `st.tt` (`:38`), `securitypolicyviolation` TT listener (`:67`), `ttError`+`sinkGuard` (`:118`), `hookMethod`/`hookSetter`/`eval`/`Function` routed through `sinkGuard`, nine broadened sink hooks (`:166-181`). `taint_seed_script` cookie/opener branches (`:709-712`). `taint_nav_url` searchParams query param (`:726`). NEW `taint_nav_url` unit test (`:939`). |
| `tests/dom_xss_cfg_coverage.rs` | `DOM_XSS_MARKERS` enrolls `DOM_XSS_TAINT_SOURCES` (`:27`) + rationale doc. |
| `tests/dom_xss_sink_tt.rs` | NEW `#[cfg(feature="sidecar")]`+`#[ignore]` real-Chrome E2E: broadened sinks, TT enforce/report firing pair, new-source oracle (loopback http server with per-path CSP). |
| `tests/fixtures/broadened_sinks.html`, `tt_flow.html`, `dom_sources.html` | NEW fixtures. |

## Honest statuses / decisions / deferrals

- **DEC-114-1 (`static` not `const`) — not a design fork.** A Rust `const` emits no nm symbol
  (verified against `TAINT_SOURCES`); the nm-enrollability requirement (✎RT-M4/✎I-B1) is met only by
  a `static`. The named item ships as `pub static DOM_XSS_TAINT_SOURCES`. Default `.rodata`
  byte-unchanged (the item is dom-xss-gated; default `TAINT_SOURCES` untouched).
- **DEC-114-2 (searchParams=query, location=fragment).** searchParams inherently reads the query
  string → one read-safe GET marker param; location stays fragment-only (client-only, black-box).
- **DEC-114-3 (TT downgrade = write-first + throw-detect + SPV disposition).** Both detection
  mechanisms fire in the enforcing E2E; the report-only branch is the firing control.
- **Fidelity:** all P114 flows are `Tentative` (flow alone; no co-run execution-XSS on these fixtures)
  — the `NotObserved`≠`NotPresent` / `Firm`=flow+execution contract is preserved untouched.
- **Test-env note:** chromiumoxide uses a shared `/tmp/chromiumoxide-runner` profile; leftover Chrome
  instances from rapid repeated `--ignored` runs hold its SingletonLock and make a later launch
  return empty. All four E2E tests pass individually AND sequentially against a clean profile (the
  real-Chrome non-determinism the milestone flags; not a code defect).
- **Deferred (per roadmap):** gadget families P115/P116; char/substring provenance P117; §9.3 output
  rendering P118 (consumes the TT capability rows this phase records).
- Working tree left as-is (prior-session dirty state); no commit/stash/revert performed.
