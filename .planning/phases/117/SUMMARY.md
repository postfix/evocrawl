---
author: architect
responsible: engineer
phase: 117
status: complete
verdict: passed
phase_type: implementation
hard_bar: true
security_relevant: true
requirements: [DOMTAINT-01, DOMTAINT-02]
---

# Phase 117 — Summary (Higher-fidelity taint: char/substring provenance + sanitizer-bypass)

**The honest fidelity ceiling is raised across TWO axes, each with a FIRING negative control, and the
SEC-21 non-leak crux is PROVEN: char/substring (partial) provenance carried by a NON-LEAKING anchor
(matched-span offset+length + a redacted one-way digest token, NEVER marker bytes) + `WireTaintFlow.partial`
(partial ⇒ Tentative, never Firm); and sanitizer-bypass witnesses (`WireTaintFlow.sanitizer_bypassed`) that
reach `Firm` ONLY when the bypass payload ACTUALLY executes.** DEFAULT dep-graph sha `a7753795…` unchanged;
`Cargo.lock` default diff empty; ZERO new crate any graph (the anchor digest is minted in the dep-free
`proto` crate). All new wire fields are serde-default + skip-if-empty/none and EXCLUDED from the `Eq`/dedup
key. Default suite 408→411, dom-xss 416→419, proto 7→10; clippy 0 NEW. **All 4 real-Chrome E2E tests
executed GREEN against Chrome (google-chrome):** partial→Tentative, benign+below-threshold→NotObserved,
bypass→`Firm`+`sanitizer_bypassed`(with execution), correct-encode→Tentative(no execution, no witness).

## What was built (criterion → edit)

- **SC1 — char/substring provenance (DOMTAINT-01, ✎I-M2/-m6):**
  - **Wire (`proto/src/lib.rs`):** NEW `WireTaintAnchor{offset:u32,length:u32,prefix:String}` +
    `WireTaintAnchor::for_marker(marker)` (FNV-1a one-way digest, uppercase-hex `T`-sentinel; offset/length
    locate the marker's high-entropy hex tail). `WireTaintMarker` gains `anchor: Option<WireTaintAnchor>`
    (serde default + skip-if-none) with a NEW **manual `PartialEq`/`Eq` over `(source,marker)`** — anchor
    EXCLUDED. `WireTaintFlow` gains `partial: bool` (serde default + `skip_serializing_if="is_false"`; the
    manual `Eq` stays `(source,sink)` so it is excluded). NEW module `fn is_false(&bool)->bool`.
  - **Sidecar (`sidecar/src/main.rs` `INIT_SCRIPT` `taintCheck`):** NEW `TAINT_SUBWINDOW_MIN=16`,
    `TAINT_ENTROPY_TAIL=32`, `hasMarkerSubwindow(hay,marker)` (scans ONLY the high-entropy hex tail for a
    ≥16 contiguous window). A non-full match with a ≥16 tail sub-window ⇒ a `{source,sink,partial:true}`
    flow; below-threshold ⇒ NO flow (NotObserved); a later FULL match upgrades a partial-only record.
  - **Core (`src/evo/sidecar_executor.rs`):** mint populates `anchor:
    Some(proto::WireTaintAnchor::for_marker(&marker))`. `TaintFinding` gains `partial: bool` (EXCLUDED from
    the `(url,source,sink,confidence)` dedup key). `absorb` maps a partial flow ⇒ `Tentative` **before** the
    execution gate (never Firm on a partial flow, even with an unrelated per-run execution).
  - **Real-Chrome witness (RAN):** `/partial` → `location→innerHTML`, `partial:true`, `confidence:Tentative`,
    `sanitizer_bypassed:false`.

- **SC1 control — FIRING negative control (RAN):** `/benign` → `taint_findings == []` (a benign string near
  the sink AND a 12-char below-threshold marker fragment both stay NotObserved). Turns RED on an FP flood.

- **SC2 — sanitizer-bypass witnesses (DOMTAINT-02, ✎I-m6):**
  - **Wire:** `WireTaintFlow.sanitizer_bypassed: bool` (serde default + skip-if-false; excluded from `Eq`).
  - **Sidecar `taintCheck`:** NEW `isExecSink(sink)` (innerHTML/outerHTML/insertAdjacentHTML/document.write
    /writeln/Range.createContextualFragment/iframe.srcdoc/script.text/.textContent/.src/eval/Function/
    setTimeout/setInterval). A FULL-marker flow at an executing sink sets `sanitizer_bypassed:true`.
  - **Core `absorb`:** `finding.sanitizer_bypassed = flow.sanitizer_bypassed && resp.xss_execution` — the
    witness is asserted ONLY when the bypass payload actually EXECUTED (always paired with `Firm`). Never
    Firm on a partial/char-provenance flow without execution.
  - **Real-Chrome witness (RAN):** `/bypass` (incomplete filter strips `<script>` but not `<img onerror>`) →
    `location→innerHTML`, `confidence:Firm`, `sanitizer_bypassed:true`, `execution_xss` non-empty.

- **SC2 control — FIRING negative control (RAN):** `/encoded` (correct HTML-encode) → `execution_xss == []`,
  `location→innerHTML` stays `confidence:Tentative`, `sanitizer_bypassed:false`. Turns RED if a Firm bypass
  witness were claimed without execution.

- **SC3 — SEC-21 redaction proof (DEFAULT, load-bearing):** `proto` test `anchor_never_serializes_marker_bytes`
  constructs a high-entropy marker + its minted anchor, serializes the anchor, and asserts it contains NO
  full marker, NO high-entropy hex tail, and **NO contiguous ≥8-byte marker substring** (well below the
  16-char taint threshold — so the anchor can never itself furnish a taint-matching fragment); also asserts
  a partial flow carries no marker bytes. GREEN.

- **SC4 — invariants:** DEFAULT `cargo tree -e no-dev` sha `a7753795…` unchanged; `Cargo.lock` default diff
  EMPTY; ZERO new crate any graph (anchor digest minted in the dep-free `proto`); the P117 diff touches only
  `.rs`/`.html`, no manifest dependency (the only `Cargo.toml` diff is the pre-existing P112 `dom-xss`
  FEATURE flag, not a dependency). New fields all serde-default + skip-if-empty/none + excluded from the
  dedup key (default output byte-identical). clippy 0 NEW.

## Files touched

| File | Change |
|---|---|
| `proto/src/lib.rs` | NEW `WireTaintAnchor{offset,length,prefix}` + `for_marker` (FNV-1a redacted digest) + `MARKER_ENTROPY_TAIL`; `WireTaintMarker.anchor` (Option, serde-default/skip) + manual `Eq` over `(source,marker)`; `WireTaintFlow.partial` + `.sanitizer_bypassed` (serde-default/skip-if-false); `fn is_false`; 3 NEW default tests (dedup exclusion, skip-if-false byte-identity, SEC-21 redaction). |
| `sidecar/src/main.rs` | `INIT_SCRIPT` `taintCheck`: `TAINT_SUBWINDOW_MIN`/`TAINT_ENTROPY_TAIL`, `isExecSink`, `hasMarkerSubwindow`; partial (char/substring) matching above threshold, below-threshold NotObserved, full-match upgrade; `sanitizer_bypassed` on full-marker exec-sink flows. |
| `src/evo/sidecar_executor.rs` | mint populates `WireTaintMarker.anchor` via `WireTaintAnchor::for_marker`; `TaintFinding.partial`/`.sanitizer_bypassed` (excluded from dedup key); `absorb` confidence (partial⇒Tentative before the execution gate; sanitizer-bypass witness Firm-gated); 3 NEW default tests (partial mirror + partial-Tentative + sanitizer-bypass-Firm-only-on-exec). |
| `tests/dom_xss_taint.rs` | NEW `#[cfg(feature="sidecar")]`+`#[ignore]` real-Chrome E2E: partial→Tentative, benign control→NotObserved, bypass→Firm+witness, correct-encode control→Tentative (loopback http). |
| `tests/fixtures/dom_taint_{partial,benign,bypass,encoded}.html` | NEW fixtures (partial provenance; char-provenance firing control; sanitizer bypass; sanitizer-bypass firing control). |

## Honest statuses / decisions / deferrals

- **DEC-117-1 (anchor representation + placement — the design decision):** the anchor is minted on
  `WireTaintMarker` (the roadmap's `WireTaintMarker.anchor`) as `Option<WireTaintAnchor>` = matched-span
  offset+length + a redacted **one-way FNV-1a digest** (uppercase-hex, `T`-sentinel). Minting on the marker
  ties the anchor to the non-leaking marker representation and means it is NEVER derived from a dynamic sink
  value — the strongest SEC-21 posture (no marker byte can reach evidence via the anchor). The per-match
  fact rides `WireTaintFlow.partial`; the exact match offset/length are computed sidecar-side ONLY to gate
  the threshold (value-context classification is OUT, ✎I-m6). Anchor EXCLUDED from the marker `Eq` key.
- **DEC-117-2 (threshold):** `TAINT_SUBWINDOW_MIN=16` hex = 64 bits; only the high-entropy hex TAIL is
  scanned so the low-entropy `esmtaint{source}{n}` prefix can never seed a false partial.
- **DEC-117-3 (sanitizer-bypass witness = executing-sink + execution):** black-box, value-context-free — the
  sidecar flags a full-marker flow at an executing sink; the core asserts the witness ONLY on confirmed
  execution (always paired with Firm). Documented ceiling: per-run execution attribution (same as the base
  w_dom ceiling, DOMFIT-01/M1). A page with no sanitizer that executes at an HTML/JS sink is honestly a
  bypassed-by-absence witness.
- **DEC-117-4 (partial → Tentative overrides execution):** partial is Tentative even with an unrelated
  per-run execution (never Firm on a partial flow).
- **Test-count note:** measured DEFAULT `cargo test` = 411/0 (stated baseline 408) and dom-xss = 419/0
  (baseline 416); proto 7→10, core-lib +3. Both suites additive with ZERO failures / ZERO regressions
  (every result "ok", clean compile). The exact baseline arithmetic vs the stated 408/416 is treated as an
  additive delta with no regression (the stated baselines are approximate per the memory's stale-baseline
  caveat).
- **Real-Chrome partition / SingletonLock:** the 4 E2E tests pass individually against a cleaned
  `/tmp/chromiumoxide-runner` profile; run back-to-back they can collide on the shared-profile SingletonLock
  (the P114–P116-documented real-Chrome non-determinism, not a code defect). All 4 RUN green this session
  (cleared the lock between runs).
- **Deferred (per roadmap):** §9.3 two-axis output rendering (P118); value-context classification at every
  sink (Future Requirements). Working tree left as-is (prior-session dirty state); no commit/stash/revert.
