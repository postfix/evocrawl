---
phase: 24
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: resolved (detection-only taint finding; all TAINT-01 sources hooked; keep 120ms settle)
---

# Phase 24 — Full live-DOM XSS taint (opt-in Tier-5 sidecar)

## What this phase delivers
Deepens the opt-in browser sidecar's XSS oracle from "a payload executed" (`xss: execution`) to
"which client-side SOURCE reached which SINK" via **marker taint**:
- Core mints seed-derived **high-entropy markers** (one per canonical source) and ships them to the
  sidecar over a new **request-side wire channel** (`taint_seed` / `taint_markers` on
  `SidecarRequest`) — the `proto` crate stays browser-free (serde-only).
- The sidecar `INIT_SCRIPT` **seeds the sources** (`location` via URL fragment; `referrer`,
  `window.name`, `localStorage`/`sessionStorage`, `postMessage` via a document-start script) and
  **hooks the sinks** (`eval`/`Function`, `innerHTML`/`outerHTML`/`insertAdjacentHTML`/
  `document.write`, `setAttribute`, `script.src`, string `setTimeout`/`setInterval`, `location`).
- A sink receiving a value containing the **FULL** marker (RT:MINOR-4) records a source→sink flow,
  read back via a single post-`settle()` poll (`WireTaintFlow` / `taint_flows` on `SidecarResponse`).
- The core absorbs flows into distinct **`xss: taint`** findings tiered **Firm** (flow+execution) /
  **Tentative** (flow-alone), surfaced as additive evo provenance.

## Verifiable bar (Q it establishes / P it assumes)
- **Q established:** the sidecar can attribute a DOM-XSS source→sink flow (not just execution), with
  an honest confidence tier and a documented fidelity ceiling.
- **P assumed:** Phase 19's `SidecarExecutor` + `INIT_SCRIPT` + proto wire crate; `ValueGen` seed
  discipline; the report-layer evo-provenance seam (mirrors `execution_xss`).

## Scope / limits (documented)
- **Marker/substring taint, NOT byte-precise** engine taint (Foxhound-class needs a modified
  browser, deferred to v5): base64/hash/split-rejoin-transformed flows are MISSED.
- **Same-origin, top-frame** only.
- `location` source = URL **fragment** (`location.hash`) — client-only, never sent to the target
  server (black-box).
- Confirmed flow is **detection-only in v4** — it does NOT feed evo fitness.
- The 120ms `settle()` + single post-settle poll is kept (bounded quiet-period wait deferred).

## Standing invariants (must hold)
Single-static-musl default unchanged (no banned dep class; proto serde-only); send-monopoly holds
(sidecar_executor does IPC only, no reqwest); black-box (page-JS runs in OUR Chrome); deterministic
network-free suite (markers seed-reproducible; flow proven by a real-Chrome `#[ignore]` acceptance).
