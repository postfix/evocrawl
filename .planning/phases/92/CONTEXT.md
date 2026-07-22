---
phase: 92
title: Hidden-h2 discovery + h2→h1 downgrade fingerprint (DiscoveryOnly)
phase_type: implementation
requirements: [H2-03, H2DESYNC-01, OUT-19, SEC-18]
hard_bar: true
security_relevant: true
design_fork: false
depends_on: [91]
---

# Phase 92 — CONTEXT

## Substrate (P91, committed b875f0a)
- `h2probe = ["inject", "reqwest/http2"]` OFF-by-default umbrella; adds EXACTLY `{fnv, h2, tokio-util}`
  to the h2probe graph, default `-e no-dev` graph byte-unchanged (`a7753795…`).
- Version-pinned client **PAIR**: `fetch::build_h2_client` (ALPN h2-preferring) / `build_h1_pinned_client`
  (`http1_only`) on the shared `rustls_config()` (ALPN `[h2, http/1.1]` gated). The h1 leg is a SEPARATE
  `http1_only` client (red-team MAJOR-2 — a per-request `.version()` cannot downgrade a pooled h2 conn).
- `Identity::anonymous_with_client(client)` routes ANY pinned client through the ONE gated door
  `Harness::inject_as → inject_as_gated` (scope → method → destructive → budget → rate) — an extension,
  never a 2nd egress.
- `HarnessResult.version` `#[cfg(h2probe)]`-gated owned-`String` = `response.version()` — the ground-truth
  negotiated protocol the oracles key on (NEVER the requested version).
- P91 **H2DESYNC-02 feasibility verdict = `infeasible`** (tunnelling transmit side is walled): so the
  malformed / tunnelling families stay `Unavailable` (P93/P94), NOT built here.
- Byte-unchanged local proofs: `tests/h2probe_cfg_coverage.rs` (nm cfg-coverage 2/2 + dep-sha pin +
  no-always-compiled-source-diff over fetch.rs/harness.rs/idor.rs); SEC send-monopoly recursive scan in
  `tests/sec_regression.rs::review03_…` (path-aware, per-module control assertions, fires under `test-bypass`).

## Goal
Ship the two well-formed, read-safe h2 discovery capabilities that survive the P91 wall, plus the
`h2desync` module skeleton + reserved-name detector so EVERY family renders honestly in §9.3 from the
first file:
1. **H2-03 hidden-h2 discovery** — a benign h2 prior-knowledge GET through the ONE gated door
   (read-classified, passes gate 2 WITHOUT `--allow-destructive`) surfaces an origin speaking h2 that the
   normal crawl did not advertise ⇒ `DiscoveryOnly` (identified, not execute/mutate-exercised — MINOR-3
   pins the SINGLE status).
2. **H2DESYNC-01 downgrade fingerprint** — a well-formed h2-vs-h1 differential via the P91 version-pinned
   client PAIR (NOT a per-request `.version()` on one pooled client — MAJOR-2), keyed on
   `HarnessResult.version` + status/header/timing deltas, benign-normalization baselined first ⇒
   `DiscoveryOnly`/`Degraded`. Honest scope: "this origin speaks h2 and appears to downgrade/diverges",
   NEVER "this origin is smuggleable". Both-legs-unobtained ⇒ `Degraded`/`NotObserved`, never a false clean.

## Verifiable bar (acceptance)
- `src/detect/h2desync/**` created, ENTIRELY `#[cfg(feature="h2probe")]`-gated (parent mod in
  `detect/mod.rs`, mirroring `race`): `mod.rs` (+ `_h2desync_bypass_direct_send` control), `reserved.rs`
  (honest-`Unavailable` reserved-name detector — every family `--scan`-selectable + §9.3-rendered from the
  first file), `coverage.rs` (per-family two-axis rows), `hidden.rs` (H2-03), `downgrade.rs` (H2DESYNC-01).
  Registered in `main.rs` beside the race registrations.
- Firing controls (positive fires, negative does NOT): hidden-h2 → h2c fixture fires, h1-only does not;
  downgrade → divergent-signal vector fires (`Diverges`), non-divergent vector does not (`NotObserved`).
  Net-free (loopback fixtures + pure verdict fns).
- Rendering: hidden-h2 + downgrade coverage rows render their honest status (OUT-19 per-family ROWS only;
  cross-format serialization is P95's job).
- Byte-unchanged default held: `cargo tree -e no-dev` sha == `a7753795…`; nm cfg-coverage 2/2; NO new
  crates in EITHER graph (beyond P91's {fnv,h2,tokio-util}).
- SEC-18: the recursive `tests/sec_regression.rs` send-monopoly scan covers `src/detect/h2desync/**`
  path-aware (added to the `required` list + per-module `_h2desync_bypass_direct_send` control assertion)
  and FIRES under `--features h2probe,test-bypass`.
- Builds green: `cargo build` (default), `cargo build --features h2probe`; `cargo test --features h2probe`
  green (X passed / 0 failed). Clippy 0-new vs the inject baseline.

## Non-goals (out of scope — later phases)
- Tunnelling oracle (P93 — Branch B `Unavailable` per the P91 infeasible verdict).
- Rapid-reset resilience `Degraded` oracle (P94).
- The malformed h2.CL/h2.TE/CRLF/pseudo/CONTINUATION families as REAL oracles (P94 — `Unavailable` here,
  served by the reserved detector).
- Cross-format JSON/NDJSON/SARIF serialization + round-trip of the h2 findings (P95, OUT-19 owns it).

## Design decisions (no open fork)
- **hidden-h2 status = `DiscoveryOnly` (single, pinned)** — `honest_status()` cannot yield `DiscoveryOnly`,
  so the hidden-h2/downgrade coverage maps status directly (surfaced ⇒ `DiscoveryOnly`; not surfaced ⇒
  `NotObserved`). The 8 reserved families use `honest_status(precondition_absent=true,…) ⇒ Unavailable`.
- **Family names** rendered from the first file: `hidden-h2`, `downgrade`, `tunnelling`, `rapid-reset`,
  `h2.CL`, `h2.TE`, `h2-header-injection`, `h2-pseudo-injection`, `continuation-flood`,
  `rapid-reset-vuln-confirm`. The two CRLF-adjacent names are h2-namespaced to avoid colliding with the v7
  `inject` `header-injection` family (which h2probe pulls in) — a duplicate `--scan` selector / double §9.3
  row would be a real bug. All others are already h2-unique.
- **Prior-knowledge builder** — a new `fetch::build_h2_prior_knowledge_client()` (h2probe-gated) is added so
  the hidden-h2 detector can issue the requirement's literal *prior-knowledge* GET (cleartext h2c) through
  the gated door, and the net-free h2c/h1 loopback fixtures can fire the real detector. Fully gated ⇒ passes
  the nm + no-source-diff byte-unchanged guards; adds NO new crate.
