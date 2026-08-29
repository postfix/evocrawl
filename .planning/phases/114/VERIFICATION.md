---
author: architect
responsible: architect
phase: 114
status: complete
verdict: passed
phase_type: implementation
hard_bar: true
security_relevant: true
requirements: [DOMSINK-01, DOMSINK-02]
---

# Phase 114 — VERIFICATION (Broadened sink/source oracle + Trusted-Types awareness)

**Verdict: passed.** All four success criteria met with captured evidence; DEFAULT byte-stability
invariants re-asserted; per-family FIRING controls green against real Chrome 150. Tiered honestly:
the broadened-sink / TT / new-source witnesses are **Firm (real-Chrome oracle actually executed)**;
the byte-stability + nm proofs are **Firm (cargo/nm authoritative)**.

## Gate outputs (verbatim, cargo/nm authoritative)

```
cargo tree -e no-dev | sha256sum
  → a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34  -   ✓ (== pinned a7753795…)

git diff --stat Cargo.lock                → (empty) ✓
git diff Cargo.toml proto/Cargo.toml sidecar/Cargo.toml
  → Cargo.toml only: the P112 `dom-xss = []` FEATURE line (no dependency); proto/sidecar manifests
    UNCHANGED. ZERO new dependency line. ✓

cargo test (DEFAULT)                       → passed=405 failed=0 ✓ (== baseline 405; additive delta 0
    — the new dom_xss_sink_tt.rs is #[cfg(feature="sidecar")] ⇒ 0 default tests; the new taint_nav_url
    unit test is in the evocrawl-sidecar crate, not the default `cargo test` sum)
cargo test --features dom-xss              → passed=410 failed=0 ✓ (== P113 baseline 410)
cargo test --features dom-xss --test dom_xss_cfg_coverage
  → running 2 tests
    test negative_control_dom_xss_rlib_contains_dom_xss_symbols ... ok
    test default_rlib_has_no_dom_xss_only_symbols ... ok
    test result: ok. 2 passed; 0 failed ✓

nm default rlib | grep -c DOM_XSS_TAINT_SOURCES        → 0    ✓ (ABSENT from default)
nm dom-xss  rlib | grep    DOM_XSS_TAINT_SOURCES
  → 0000000000000000 D _ZN8evocrawl3evo16default_executor21DOM_XSS_TAINT_SOURCES17h37837d3ce1cca992E ✓
default `pub const TAINT_SOURCES` entry count           → 5   ✓ (byte-unchanged 5-entry const)

cargo build -p evocrawl-sidecar            → Finished ✓
cargo test -p evocrawl-sidecar             → 7 passed; 0 failed ✓ (6→7: +taint_nav_url unit test)

cargo clippy                → 1 warning src/detect/sarif.rs:171:12 (UNTOUCHED, pre-existing) → 0 NEW ✓
cargo clippy --features dom-xss → same 1 pre-existing warning → 0 NEW ✓
(sidecar clippy: the only 2 warnings — main.rs:13 doc-list, main.rs:603 match — are PRE-EXISTING code
 untouched by P114; the one P114-introduced doc-list warning was fixed → 0 NEW.)
```

## Real-Chrome E2E (`tests/dom_xss_sink_tt.rs`, `#[cfg(feature="sidecar")]`+`#[ignore]`)

Chrome present (`/usr/bin/google-chrome`, v150). Served over an in-scope `127.0.0.1` loopback http
origin with per-path CSP (file:// is SEC-21-denied by design). `cargo test -p evocrawl --features
sidecar,dom-xss --test dom_xss_sink_tt -- --ignored --test-threads=1`:

```
test broadened_native_sinks_are_each_observed_via_sidecar ... ok
test dom_xss_extended_sources_are_each_seeded_and_observed ... ok
test trusted_types_enforcing_downgrades_flow_to_notobserved ... ok
test trusted_types_report_only_still_observes_flow_firing_control ... ok
test result: ok. 4 passed; 0 failed; 0 ignored ✓
```

Observed evidence (nocapture):
- **broadened sinks:** all 9 as `location→<sink>`: window.open, fetch, XMLHttpRequest.open,
  setAttributeNS, iframe.srcdoc, Range.createContextualFragment, script.text, script.textContent,
  document.writeln.
- **new sources:** `cookie→setAttribute`, `opener→setAttribute`, `searchParams→setAttribute`.
- **TT enforcing:** `flows = []` (downgrade FIRES) + 2× `trusted-types`/`NotObserved` caps
  (throw-on-string-sink AND `SecurityPolicyViolationEvent.disposition="enforce"`).
- **TT report-only (FIRING control):** `flows = [location→innerHTML (Tentative)]` observed live +
  `trusted-types`/`Observed` report-only cap (`disposition="report"`) — turns red if the downgrade
  over-fires.

## Per-criterion verdict

| SC | Requirement | Verdict | Evidence |
|---|---|---|---|
| 1 | DOMSINK-01 sinks | passed (Firm) | 9 broadened sinks observed in real Chrome; pure JS, disjoint graph (sha/lock unchanged) |
| 2 | DOMSINK-01 sources | passed (Firm) | `DOM_XSS_TAINT_SOURCES` nm-present under dom-xss / absent default; default `TAINT_SOURCES` 5-entry; cfg-coverage 2/2; cookie/opener/searchParams flow in real Chrome |
| 3 | DOMSINK-02 TT | passed (Firm) | enforcing ⇒ NotObserved downgrade fires (throw + SPV enforce); report-only ⇒ flow observed live (firing control) |
| 4 | invariants | passed (Firm) | sha a7753795…, Cargo.lock empty, zero new crate, default 405/0, nm cfg-coverage green, clippy 0 new |

## Notes

- **DEC-114-1 (static vs const):** the roadmap spelled the item `const`; a Rust `const` emits no nm
  symbol (verified: `TAINT_SOURCES` const = 0 nm hits), so the nm-enrollability requirement
  (✎RT-M4/✎I-B1) is realized only by a `static`. Shipped as `pub static DOM_XSS_TAINT_SOURCES`.
  Default `.rodata` byte-unchanged (the item is dom-xss-gated; default const untouched). Not a design
  fork — a spelling correction demanded by the stated intent.
- Real-Chrome flakiness is the shared `/tmp/chromiumoxide-runner` profile SingletonLock under rapid
  repeated `--ignored` runs (leftover Chrome holds the lock ⇒ later launch returns empty). Cleared
  between runs; all 4 pass individually and sequentially. Documented; not a code defect.
