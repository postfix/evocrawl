---
phase: 93
title: h2→h1 tunnelling oracle — closed per P91 verdict (Branch B, honest Unavailable) — summary
requirements: [H2DESYNC-02, OUT-19, SEC-18]
status: complete
---

# Phase 93 — SUMMARY

## Branch decision
The P91 H2DESYNC-02 feasibility spike recorded a typed `gate_result: verdict: infeasible`
(re-read + confirmed). Per the ROADMAP Phase 93 SC, the infeasible verdict selects **Branch B**:
**NO oracle code path is built.** The `tunnelling` family renders `Unavailable` with a precise
source-cited note + the P91 wall proof as evidence. Phase 93 is a rendering + safety-assertion +
honest-documentation phase (the EXPECTED outcome, red-team MINOR-1) — right-sized accordingly.

## The cited P91 gate_result (basis for the Unavailable verdict)
```yaml
gate: H2DESYNC-02-feasibility   fork: FORK-1   evaluator: Phase91Runner   phase: 91
verdict: infeasible   net_free: true
consequence: "P93 renders the h2->h1 tunnelling family Unavailable (Branch B) — NO oracle code path built."
evidence:
  wall_proof_cl_te:            tests/h2probe_feasibility.rs::contradictory_cl_te_is_walled_on_h2
  crlf_request_line_injection: tests/h2probe_feasibility.rs::crlf_header_value_injection_is_rejected_by_http_crate
  self_canary_observability:   tests/h2probe_feasibility.rs::self_canary_is_observable_only_as_body_bytes
rationale: the ONE gated well-behaved reqwest→hyper→h2 client cannot emit ANY caller-influenced
  request-framing ambiguity a downgrading back-end could tunnel — h2 rejects the connection-specific
  transfer-encoding header on send, the `http` crate rejects CRLF, pseudo-headers/content-length are
  derived from the Request; the self-canary is observable only as inert h2 DATA-frame body bytes.
```

## What shipped (Branch B)
- **`src/detect/h2desync/reserved.rs`** — the `tunnelling` `Unavailable` note is now AUTHORITATIVE and
  cited: it names the walled planting vector (h2 rejects `transfer-encoding`; `http` crate rejects
  CRLF; pseudo-headers/content-length derived from the Request; self-canary observable only as inert
  h2 DATA-frame body bytes), cites the P91 wall proof `tests/h2probe_feasibility.rs`, states
  "Branch B … NO oracle path built", carries CWE-444. Row status unchanged: `Unavailable`
  (`honest_status(true,false,false,false)`). New unit test
  `tunnelling_note_cites_p91_infeasible_gate_result`.
- **`tests/h2desync_no_smuggle.rs`** (NEW, ungated source scan) — `no_smuggling_prefix_in_detect`
  recurses `src/detect/**` and proves NO smuggling primitive exists: (1) no raw `h2` frame control
  (`SendStream`/`send_data(`/`send_trailers(`/`h2::client`/`h2::server`) ANYWHERE under `detect::`;
  (2) no raw CRLF wire prefix `\r\n` inside `src/detect/h2desync/**` (the CRLF-response-splitting
  oracle in `header_injection.rs` uses `\r\n` as a gated query-param PAYLOAD — a different CWE-113
  family — so clause (2) is scoped to the h2desync family). Genuinely fireable via the planted
  `#[cfg(feature="test-bypass")]` control.
- **`src/detect/h2desync/mod.rs`** — `_h2desync_smuggle_prefix_control` (`#[cfg(feature="test-bypass")]`)
  carrying both banned shapes so the source scan FIRES under `test-bypass` (never in production).
  Mirrors `_h2desync_bypass_direct_send`.

NO oracle. NO manifest edit. NO always-compiled source file edited. NO new crate. NO new egress.

## Gate evidence
- **Default dep sha**: `cargo tree -e no-dev | sha256sum` ==
  `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34` — UNCHANGED (HARD gate).
- **nm cfg-coverage 2/2** (`h2probe_cfg_coverage` 4/0): default rlib lacks the h2probe markers, the
  `--features h2probe` rlib has all; no-always-compiled-source-diff green (no always-compiled file
  edited this phase).
- **No new crate**: `banned_dep_gate` 11/0; h2probe graph delta over default still EXACTLY
  `{fnv, h2, tokio-util}`.
- **SEC-18 no-new-egress**: `sec_regression::review03_…` covers `h2desync/**` path-aware (1/0);
  ONE gated door unchanged.
- **Builds**: `cargo build` (default) green; `cargo build --features h2probe` green.
- **Tests** (`--features h2probe`): `h2desync_no_smuggle` 1/0, `h2probe_cfg_coverage` 4/0,
  `h2desync_detect` 3/0, `h2probe_feasibility` 3/0, `h2probe_transport` 3/0, `banned_dep_gate` 11/0,
  `--lib h2desync` 22/0, `sec_regression::review03` 1/0 — all 0-failed. Fireability:
  `--features h2probe,test-bypass --test h2desync_no_smuggle` FAILS (control fires; scan not vacuous).
- **Clippy** (`--features h2probe --lib`): 2 warnings (sarif.rs `contains`, inject/budget.rs
  `unused_mut`) == inject baseline, **0 new**.

## Status rendering (honest §9.3)
- `tunnelling` ⇒ `unavailable`, note cites the P91 `gate_result: verdict: infeasible` + wall proof;
  CWE-444. Architecturally absent — no third-party-poisoning path because no smuggling code exists.

## Deferred (later phases)
- Rapid-reset resilience `Degraded` oracle → P94. Malformed h2.CL/TE/CRLF/pseudo/CONTINUATION real
  oracles → P94 (`Unavailable` here). Cross-format JSON/NDJSON/SARIF round-trip of the h2 findings +
  the completed §9.3 table → P95 (OUT-19).
