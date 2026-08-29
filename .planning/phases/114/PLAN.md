---
author: architect
responsible: engineer
phase: 114
status: complete
phase_type: implementation
hard_bar: true
security_relevant: true
requirements: [DOMSINK-01, DOMSINK-02]
---

# Phase 114 — PLAN (Broadened sink/source oracle + Trusted-Types awareness)

Each success criterion → concrete edits (verified file:line at authoring), sink labels, TT detection
mechanism, tests, verification commands.

## SC1 — broadened NATIVE sinks (DOMSINK-01) — pure sidecar JS, disjoint graph

`sidecar/src/main.rs` `INIT_SCRIPT`. Add distinct labelled sink hooks (all via the existing
`hookMethod`/`hookSetter`, now TT-aware — see SC3):
- `document.writeln` → `hookMethod(Document.prototype,'writeln','document.writeln',0)`
- `Range.createContextualFragment` → `hookMethod(Range.prototype,'createContextualFragment',…,0)`
- iframe `srcdoc` → `hookSetter(HTMLIFrameElement.prototype,'srcdoc','iframe.srcdoc')`
- `script.text` → `hookSetter(HTMLScriptElement.prototype,'text','script.text')`
- `script.textContent` → `hookSetter(HTMLScriptElement.prototype,'textContent','script.textContent')`
  (HTMLScriptElement.prototype has its OWN textContent accessor shadowing Node.prototype — hook it
  directly; inherently script-only)
- `Element.setAttributeNS` → `hookMethod(Element.prototype,'setAttributeNS','setAttributeNS',2)`
- `window.open` → `hookMethod(window,'open','window.open',0)`
- `fetch()` URL → wrap `window.fetch`, `taintCheck('fetch', urlOf(arg0))`
- `XMLHttpRequest.open` URL → `hookMethod(XMLHttpRequest.prototype,'open','XMLHttpRequest.open',1)`

## SC2 — NAMED dom-xss source extension (DOMSINK-01, ✎RT-M4/✎I-B1)

`src/evo/default_executor.rs` (after `TAINT_SOURCES` ~L288): add
`#[cfg(feature="dom-xss")] pub static DOM_XSS_TAINT_SOURCES: &[&str] = &["cookie","opener","searchParams"];`
(**static** not const — nm-enrollability, DEC-114-1). Chain into `mint_markers` via two cfg'd `let
sources` bindings (default = `&[&str]` = `TAINT_SOURCES`; dom-xss = `Vec<&str>` chaining the two) so
the default path is byte-identical. Seed branches: `taint_seed_script` gains `cookie`
(`document.cookie=`) + `opener` (assign + defineProperty getter fallback); `taint_nav_url` appends
the `searchParams` marker as a query param (`location` stays fragment-only). Update the two
source-order assertions (`default_executor.rs` mint test, `sidecar_executor.rs` request test) to be
cfg-aware. Enroll `DOM_XSS_TAINT_SOURCES` in `tests/dom_xss_cfg_coverage.rs` `DOM_XSS_MARKERS`.

## SC3 — Trusted-Types honest downgrade + FIRING control (DOMSINK-02, ✎I-M3)

`sidecar/src/main.rs` `INIT_SCRIPT`: `st.tt = {enforce,report}`; a `securitypolicyviolation` listener
maps `effectiveDirective ~ require-trusted-types-for` × `disposition` → enforce/report + a
`trusted-types` capability row. A `sinkGuard(sinkName, doWrite, record)` runs the real op first,
records the flow only on success; on a TT throw (throw-on-string-sink, matched by `ttError` or the
enforce flag) it records a `trusted-types`/`NotObserved` row and leaves the flow unrecorded.
`hookMethod`/`hookSetter`/`eval`/`Function` route through `sinkGuard`. TT reason flows over the P113
capability channel (already read back + carried to the core).

## SC4 — invariants re-asserted

DEFAULT sha `a7753795…` + `Cargo.lock` empty; nm cfg-coverage green over `DOM_XSS_TAINT_SOURCES`;
per-family FIRING controls green (broadened sinks; TT enforce/report pair; new-source oracle).

## Tests

- DEFAULT/net-free: `tests/dom_xss_cfg_coverage.rs` (extended marker); `sidecar/src/main.rs`
  `taint_nav_url` unit test (searchParams query + location fragment).
- Real-Chrome `#[cfg(feature="sidecar")]`+`#[ignore]` (`tests/dom_xss_sink_tt.rs` + fixtures
  `broadened_sinks.html` / `tt_flow.html` / `dom_sources.html`), served over an in-scope `127.0.0.1`
  loopback http origin with per-path CSP: broadened-sink membership; TT enforce (flow NotObserved +
  cap) ; TT report-only (flow observed live — firing control); new-source oracle (cookie/opener/
  searchParams flow).

## Verification commands

`cargo tree -e no-dev | sha256sum` == a7753795…; `git diff Cargo.lock`; `git diff Cargo.toml
proto/Cargo.toml sidecar/Cargo.toml`; `cargo test` (405/0); `cargo test --features dom-xss` (410/0)
+ `--test dom_xss_cfg_coverage`; `nm` default vs `--features dom-xss` for `DOM_XSS_TAINT_SOURCES`;
`cargo build -p evocrawl-sidecar` + `cargo test -p evocrawl --features sidecar,dom-xss --test
dom_xss_sink_tt -- --ignored`; `cargo clippy` + `--features dom-xss` (0 new).
