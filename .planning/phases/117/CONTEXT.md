---
author: architect
responsible: architect
phase: 117
status: complete
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
parent_artifacts:
  - .planning/ROADMAP.md
  - .planning/REQUIREMENTS.md
  - .planning/phases/112/SUMMARY.md
  - .planning/phases/115/SUMMARY.md
  - .planning/phases/116/SUMMARY.md
---

# Phase 117 — Context (Higher-fidelity taint: char/substring provenance + sanitizer-bypass)

## P (precondition — the ground truth on disk, verified against source)

- **Wire crate (`proto/src/lib.rs`):** `WireTaintMarker{source,marker}` (request-side seed, derive-Eq);
  `WireTaintFlow{source,sink,gadget_chain}` with a **manual `PartialEq`/`Eq` over `(source,sink)` ONLY**
  (P115 ✎RT-m4) — `gadget_chain` excluded; `SidecarResponse.taint_flows` serde-default/skip-if-empty.
- **Sidecar (`sidecar/src/main.rs` `INIT_SCRIPT`):** `taintCheck(sink,val)` recorded a flow ONLY on a
  **FULL** marker match (`s.indexOf(m.marker) !== -1`; RT:MINOR-4). `read_flows` polls
  `window.__evocrawl.flows` → `Vec<WireTaintFlow>`. Markers minted core-side via `TaintGen::mint_markers`
  → `esmtaint{source}{n}` + 32-hex tail (`MIN_ENTROPY_HEX=32`).
- **Core (`src/evo/sidecar_executor.rs`):** `TaintFinding{url,source,sink,confidence,gadget_chain}` with
  manual `Eq` over `(url,source,sink,confidence)`; `absorb` maps flows Firm(flow+execution)/Tentative,
  gadget flows per-candidate (`gadget_chain[].executed`) decoupled from per-run `xss_execution` (✎RT-B1);
  `firm_flow_count`=`Firm && gadget_chain.is_empty()` (P115), `gadget_firm_count`=`Firm && !is_empty()`
  (P116). `Confidence` has ONLY `Firm`/`Tentative` — **`NotObserved` = "no flow recorded"** (dropped) /
  a `WireCapability` row, NOT a confidence variant.
- Baseline (RE-CONFIRMED this session): DEFAULT `cargo tree -e no-dev | sha256sum` ==
  `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34`; `git diff Cargo.lock` empty; default
  `cargo test` green; dom-xss suite green.

## Q (postcondition — the phase contract, Hoare-style)

Q1 (DOMTAINT-01): `taintCheck` records a **char/substring (partial)** flow when a HIGH-ENTROPY
sub-window (≥ threshold) of the marker reaches a sink but the FULL marker does not; below-threshold →
NO flow (NotObserved). A partial flow is **Tentative, never Firm**. `WireTaintFlow.partial` +
`WireTaintMarker.anchor` (non-leaking) carry it; FIRING control: a benign string near a sink stays
NotObserved.

Q2 (DOMTAINT-02): a full flow reaching an HTML/JS-executing sink is a sanitizer-bypass **witness** that
reaches `Firm` ONLY when the bypass payload ACTUALLY executes; a fixture where the sanitizer correctly
neutralizes (HTML-encode) stays Tentative/NotObserved (FIRING control). `WireTaintFlow.sanitizer_bypassed`
carries it. Never Firm on a partial/char-provenance flow without execution.

Q3 (SEC-21): the anchor is a **non-leaking representation — matched-span offset+length + a redacted
one-way digest token, NEVER marker bytes**. A redaction test proves the serialized anchor contains no
marker bytes.

Q4: all new wire fields serde-default + skip-if-empty/none + EXCLUDED from the `Eq`/dedup key; DEFAULT
dep-graph sha + `Cargo.lock` + output byte-identical; zero new crate.

## Typed decisions (roadmap-consistent implementation choices — DEC-117-*)

- **DEC-117-1 (anchor representation + placement):** `WireTaintMarker.anchor: Option<WireTaintAnchor>`
  where `WireTaintAnchor{offset:u32, length:u32, prefix:String}`. `offset`/`length` locate the marker's
  high-entropy hex tail (position/length metadata only); `prefix` is a **redacted one-way FNV-1a digest**
  of the marker, uppercase-hex with a `T` sentinel (structurally disjoint from a lowercase-hex taint
  sub-window). Core-minted alongside the marker (`WireTaintAnchor::for_marker`). The anchor is minted on
  the marker (the roadmap's `WireTaintMarker.anchor`) so it is **structurally tied to the non-leaking
  marker representation and NEVER derived from a dynamic sink value** — the strongest SEC-21 posture: no
  marker byte can ever reach evidence via the anchor. The dynamic per-match provenance (that a partial
  match occurred) rides `WireTaintFlow.partial`; the exact match offset/length are computed sidecar-side
  ONLY to gate the threshold (not needed on the wire — ✎I-m6 defers value-context). `anchor` EXCLUDED
  from `WireTaintMarker`'s `Eq`/dedup key `(source,marker)` (manual impl).
- **DEC-117-2 (sub-window threshold):** `TAINT_SUBWINDOW_MIN = 16` hex chars = **64 bits of entropy** ⇒
  collision-improbable (the FP-flood / determinism guard, roadmap "high-entropy sub-window"). Only the
  marker's high-entropy hex TAIL (last 32 chars, `MIN_ENTROPY_HEX`) is scanned, so the low-entropy
  `esmtaint{source}{n}` prefix can never seed a false partial. Detecting any length-MIN tail window
  suffices (a longer run contains one; a length-MIN window IS a ≥MIN run).
- **DEC-117-3 (sanitizer-bypass = executing-sink + execution):** black-box, value-context-free (✎I-m6):
  the sidecar flags a full-marker flow reaching an HTML/JS-**executing** sink (`isExecSink`) as a witness
  CANDIDATE (`sanitizer_bypassed` on the wire); the CORE asserts the witness ONLY when execution is ALSO
  confirmed (`flow.sanitizer_bypassed && resp.xss_execution`), so it is always paired with `Firm`. A
  correctly-neutralized payload doesn't execute ⇒ stays Tentative, no witness (the firing control).
  Documented ceiling: per-run execution attribution (same as the base w_dom ceiling, DOMFIT-01/M1).
- **DEC-117-4 (partial → Tentative overrides execution):** in `absorb`, a partial flow is Tentative even
  if an unrelated execution XSS fired on the run (never Firm on a partial flow). New fields on
  `TaintFinding` excluded from its `(url,source,sink,confidence)` dedup key.

No genuine unresolvable fork appeared (DEC-117-1 is a roadmap-consistent representation/placement choice,
resolved above): `design_fork: false`.
