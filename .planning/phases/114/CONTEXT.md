---
author: architect
responsible: architect
phase: 114
status: complete
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
parent_artifacts:
  - .planning/ROADMAP.md
  - .planning/REQUIREMENTS.md
  - .planning/phases/112/SUMMARY.md
  - .planning/phases/113/SUMMARY.md
requirements: [DOMSINK-01, DOMSINK-02]
---

# Phase 114 — CONTEXT (Broadened sink/source oracle + Trusted-Types awareness)

## Contract (Hoare P/Q)

**P (pre):** P112/P113 shipped and verified. The v4 taint machinery — `INIT_SCRIPT`
`taintCheck`/`hookMethod`/`hookSetter`, `taint_seed_script`, `taint_nav_url`, `read_flows`,
`read_capabilities` (`sidecar/src/main.rs`) — plus the un-gated 5-entry `TAINT_SOURCES` const and
`TaintGen::mint_markers` (`src/evo/default_executor.rs`), the dep-free `proto::WireCapability`
capability channel (P113), and the nm cfg-coverage gate `tests/dom_xss_cfg_coverage.rs` all exist.
DEFAULT dep-graph sha == `a7753795…`, `Cargo.lock` clean, default suite 405/0, dom-xss 410/0.

**Q (post):** the taint oracle observes a broadened NATIVE **sink** set as distinct labelled JS
sinks (disjoint graph); the taint **sources** are extended by a NAMED `#[cfg(feature="dom-xss")]`
item nm-enrolled under `--features dom-xss` and ABSENT from default (default `TAINT_SOURCES` stays a
byte-unchanged 5-entry const, default `.rodata` byte-unchanged); Trusted-Types enforcement is
observed with an **honest downgrade** (enforcing ⇒ flow `NotObserved` + reason on the capability
channel) paired with a **FIRING negative control** (report-only ⇒ flow observed live); DEFAULT
dep-graph sha / `Cargo.lock` / output byte-identical; zero new crate any graph.

## Decisions / gate_result

- **DEC-114-1 (`static`, not `const`) — load-bearing, NOT a design fork.** The roadmap/REQUIREMENTS
  spell the source extension `#[cfg(feature="dom-xss")] const DOM_XSS_TAINT_SOURCES`. The BINDING
  requirement (✎RT-M4 / ✎I-B1, DOMSINK-01↔BUILD-37) is that the item be **nm-enrollable**: it must
  emit an `nm` symbol so the cfg-coverage gate can prove present-under-dom-xss / absent-from-default.
  **A Rust `const` is inlined and emits NO nm symbol** — empirically confirmed against the existing
  `TAINT_SOURCES` const (0 nm hits). Only a `static` emits a named data symbol. Therefore the item
  ships as `#[cfg(feature="dom-xss")] pub static DOM_XSS_TAINT_SOURCES: &[&str]` — the faithful
  realization of "NAMED nm-enrollable item `DOM_XSS_TAINT_SOURCES`". Verified: nm under
  `--features dom-xss` shows `D …DOM_XSS_TAINT_SOURCES…`; default nm = 0. This is a spelling
  correction demanded by the stated intent, not a scope/design change → NOT a design fork.

- **DEC-114-2 (searchParams vector = query param, location = fragment).** The `location` marker rides
  the client-only URL **fragment** (never sent to the server — black-box, unchanged from v4). The
  `searchParams` source inherently reads `location.search`/`URLSearchParams`, whose value lives in
  the **query string**; its marker is therefore a single read-safe GET query param
  (`?evocrawl_taint=…`) appended by `taint_nav_url`. `document.cookie` / `window.opener` are seeded
  fully client-side in `taint_seed_script`. Read-safe (no mutation).

- **DEC-114-3 (TT downgrade = write-first + throw-detect + SPV disposition).** The TT-aware sink
  guard runs the real sink op FIRST and records the flow ONLY if it did not throw. Enforcing
  `require-trusted-types-for 'script'` makes a string write to a script/HTML sink THROW
  (throw-on-string-sink) ⇒ the flow stays `NotObserved` and the reason is recorded on the P113
  capability channel; a `SecurityPolicyViolationEvent` listener corroborates via
  `disposition==="enforce"`. Report-only ⇒ the write succeeds (flow observed live) and
  `disposition==="report"` records an `Observed`/report-only note. Neither "always downgrade" nor
  "never downgrade" passes both — the report-only branch is the FIRING control that turns red if the
  downgrade over-fires.

**No design fork.** All four criteria are mechanically realizable on the shipped seams; the only
open question (const vs static) resolves to the nm-enrollability requirement (DEC-114-1). Verdict:
proceed → PLAN → execute.
