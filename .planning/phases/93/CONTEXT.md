---
phase: 93
title: h2→h1 tunnelling oracle — close per P91 verdict (Branch B, honest Unavailable)
phase_type: implementation
requirements: [H2DESYNC-02, OUT-19, SEC-18]
hard_bar: true
security_relevant: true
design_fork: false
depends_on: [91, 92]
---

# Phase 93 — CONTEXT

## The fork is already decided — this is BRANCH B
The P91 H2DESYNC-02 feasibility spike recorded a **typed `gate_result: verdict: infeasible`**
(`.planning/phases/91/SUMMARY.md`). Re-read + confirmed: the transmit side is WALLED. Per the
ROADMAP Phase 93 success criteria (`.planning/ROADMAP.md:131-133`), the infeasible verdict selects
**Branch B**: **NO oracle code path is built.** The `tunnelling` family renders `Unavailable` with a
precise, source-cited note (the walled planting vector) + the H2DESYNC-04 wall proof (planted in P91)
as its evidence. This is the EXPECTED outcome (red-team MINOR-1). Phase 93 is therefore a
**rendering + safety-assertion + honest-documentation** phase, not an oracle build.

## The recorded P91 gate_result (the basis to cite)
```yaml
gate: H2DESYNC-02-feasibility   fork: FORK-1   phase: 91   verdict: infeasible   net_free: true
evidence:
  wall_proof_cl_te:            tests/h2probe_feasibility.rs::contradictory_cl_te_is_walled_on_h2
  crlf_request_line_injection: tests/h2probe_feasibility.rs::crlf_header_value_injection_is_rejected_by_http_crate
  self_canary_observability:   tests/h2probe_feasibility.rs::self_canary_is_observable_only_as_body_bytes
rationale: the ONE gated well-behaved reqwest→hyper→h2 client cannot emit ANY caller-influenced
  request-framing ambiguity a downgrading back-end could tunnel — h2 rejects connection-specific
  headers on send, the `http` crate rejects CRLF, pseudo-headers/content-length are derived from the
  Request; the self-canary is observable only as inert h2 DATA-frame body bytes. Verdict: infeasible.
```

## Substrate already in place (P92, committed af3b77b)
- `src/detect/h2desync/**` (entirely `#[cfg(feature="h2probe")]`-gated): `mod.rs` spine +
  `_h2desync_bypass_direct_send` control, `reserved.rs` (`H2desyncReservedDetector` honest-`Unavailable`
  for **8** families incl. `tunnelling`, with `H2DESYNC_FAMILY_CWES`; tunnelling CWE-444),
  `coverage.rs`, `hidden.rs` (H2-03), `downgrade.rs` (H2DESYNC-01).
- `tunnelling` is ALREADY a reserved `Unavailable` name from P92 (`RESERVED_H2DESYNC_FAMILIES`);
  P93 makes its status + note AUTHORITATIVE and cited (renders `Unavailable` via
  `honest_status(true,false,false,false)`; §9.3 lattice `CapabilityStatus::Unavailable`).
- Byte-unchanged local proofs: `tests/h2probe_cfg_coverage.rs` (nm cfg-coverage 2/2 + dep-sha pin
  `a7753795…` + no-always-compiled-source-diff over fetch.rs/harness.rs/idor.rs/detect/mod.rs/main.rs).
- SEC send-monopoly recursive scan `tests/sec_regression.rs::review03_…` covers `h2desync/**`
  path-aware + per-module control; fires under `test-bypass`.

## Goal
Close H2DESYNC-02 at the true ceiling the P91 verdict established (Branch B): render `tunnelling`
`Unavailable` with the cited note, PROVE by static source scan that no smuggling primitive exists
anywhere under `src/detect/**`, and record the SEC-18 safe-by-construction (architecturally-absent)
review. No oracle. No new egress. Byte-unchanged default.

## Success criteria (Branch B)
- **SC1** — No oracle code path. The `tunnelling` row renders `Unavailable` with the precise
  source-cited note (walled planting vector: h2 rejects `transfer-encoding`; `http` crate rejects
  CRLF; pseudo-headers/content-length derived from Request; self-canary observable only as inert
  DATA-frame body bytes) + the P91 wall-proof test as evidence. A **source-scoped assertion**
  (greps/parses `src/detect/**`) confirms NO code constructs a smuggling prefix (no
  queueable-request-prefix builder, no raw `h2` `SendStream` framing in `detect::`).
- **SC2** — The `h2desync` `tunnelling` coverage row renders `Unavailable`; the recorded P91
  `gate_result` is cited as the basis (in SUMMARY.md AND in the code note string).
- **SC3** — SEC-18 DANGEROUS-family safe-by-construction review: architecturally ABSENT (Branch B) —
  no third-party-poisoning path exists because no smuggling code exists; the burst/door no-new-egress
  assertion holds; byte-unchanged default held.

## Constraints (inviolable)
1. Default `cargo tree -e no-dev` sha == `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34`.
   Feature-gate everything behind `h2probe`. nm cfg-coverage 2/2. No new crates (either graph).
2. ONE gated send chokepoint (`harness.rs`); no new UNGATED egress. Black-box/read-safe. Honest
   7-status `CapabilityStatus`.
3. Banned deps unchanged. Cargo authoritative (SMTC LSP may be cold). Do NOT sweep untracked
   `.smtc/memories/*`.

## Non-goals
- Any tunnelling oracle (Branch A) — the verdict is infeasible.
- Rapid-reset resilience `Degraded` oracle → P94. Malformed h2.CL/TE/CRLF/pseudo/CONTINUATION real
  oracles → P94 (`Unavailable` here). Cross-format JSON/NDJSON/SARIF round-trip → P95 (OUT-19).
